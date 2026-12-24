//! Fixed-capacity, zero-heap reassemblers for SG-UDP v1:
//! - `AudioSliceReassembler`: channel-aligned planar audio reassembly with graceful
//!   partial-loss zero-fill flush on timeout.
//! - `CtrlFragReassembler`: out-of-order byte-fragment reassembly for oversized `CTRL_RAW`.

#![forbid(unsafe_code)]

use soundflex_protocol::eth::Mac;

use crate::wire::{
    reconstruct_audio_eth, reconstruct_ctrl_eth, AudioSliceMeta, FlowTuple,
    MAX_CHANNELS_PER_FRAME, MAX_L2_CTRL_BODY,
};

const AUDIO_SLICE_SLOTS: usize = 16;
const CTRL_FRAG_SLOTS: usize = 8;
const MAX_AUDIO_SAMPLE_BYTES: usize = 1472;

#[derive(Clone)]
struct AudioSliceSlot {
    active: bool,
    flow_id: u16,
    sample_time: u32,
    tuple: FlowTuple,
    first_seen_us: u64,
    received_mask: u128,
    expected_mask: u128,
    sample_bytes_total: usize,
    samples: [u8; MAX_AUDIO_SAMPLE_BYTES],
}

impl Default for AudioSliceSlot {
    fn default() -> Self {
        Self {
            active: false,
            flow_id: 0,
            sample_time: 0,
            tuple: FlowTuple {
                dst_mac: Mac::ZERO,
                src_mac: Mac::ZERO,
                config_token: 0,
                fpp: 0,
                stream_id: 0,
                total_ch: 0,
            },
            first_seen_us: 0,
            received_mask: 0,
            expected_mask: 0,
            sample_bytes_total: 0,
            samples: [0u8; MAX_AUDIO_SAMPLE_BYTES],
        }
    }
}

#[inline]
const fn channel_mask(offset: u8, count: u8) -> u128 {
    let off = offset as usize;
    let cnt = count as usize;
    if cnt == 0 || off >= 128 {
        return 0;
    }
    let width = if off + cnt > 128 { 128 - off } else { cnt };
    let bits = if width >= 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    };
    bits << offset
}

/// Reassembles channel-aligned `F_SLICE` audio packets back into full Ethernet II frames.
pub struct AudioSliceReassembler {
    slots: [AudioSliceSlot; AUDIO_SLICE_SLOTS],
}

impl Default for AudioSliceReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioSliceReassembler {
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| AudioSliceSlot::default()),
        }
    }

    pub fn clear(&mut self) {
        for s in &mut self.slots {
            s.active = false;
        }
    }

    /// Insert one channel slice. Returns `Some(eth_len)` into `out_eth` as soon as all
    /// channels `[0..total_ch)` have arrived.
    pub fn insert(
        &mut self,
        flow_id: u16,
        sample_time: u32,
        tuple: FlowTuple,
        slice: AudioSliceMeta,
        nch_in_pkt: u8,
        samples: &[u8],
        now_us: u64,
        out_eth: &mut [u8],
    ) -> Option<usize> {
        let total_ch = usize::from(slice.total_ch);
        let ch_off = usize::from(slice.ch_offset);
        let nch = usize::from(nch_in_pkt);
        if total_ch == 0
            || total_ch > MAX_CHANNELS_PER_FRAME
            || nch == 0
            || ch_off + nch > total_ch
            || tuple.fpp == 0
        {
            return None;
        }
        let ch_bytes = usize::from(tuple.fpp).checked_mul(4)?;
        let expected_slice_bytes = nch.checked_mul(ch_bytes)?;
        let total_sample_bytes = total_ch.checked_mul(ch_bytes)?;
        if samples.len() != expected_slice_bytes || total_sample_bytes > MAX_AUDIO_SAMPLE_BYTES {
            return None;
        }

        // Find existing slot or allocate empty / oldest slot.
        let mut slot_idx = None;
        let mut empty_idx = None;
        let mut oldest_idx = 0usize;
        let mut oldest_us = u64::MAX;

        for (i, s) in self.slots.iter().enumerate() {
            if s.active && s.flow_id == flow_id && s.sample_time == sample_time {
                slot_idx = Some(i);
                break;
            }
            if !s.active && empty_idx.is_none() {
                empty_idx = Some(i);
            }
            if s.active && s.first_seen_us < oldest_us {
                oldest_us = s.first_seen_us;
                oldest_idx = i;
            }
        }

        let idx = if let Some(i) = slot_idx {
            i
        } else {
            let i = empty_idx.unwrap_or(oldest_idx);
            let slot = &mut self.slots[i];
            slot.active = true;
            slot.flow_id = flow_id;
            slot.sample_time = sample_time;
            slot.tuple = FlowTuple {
                total_ch: slice.total_ch,
                ..tuple
            };
            slot.first_seen_us = now_us;
            slot.received_mask = 0;
            slot.expected_mask = channel_mask(0, slice.total_ch);
            slot.sample_bytes_total = total_sample_bytes;
            // Pre-zero full planar buffer so missing slices gracefully decode as silence.
            slot.samples[..total_sample_bytes].fill(0);
            i
        };

        let slot = &mut self.slots[idx];
        let byte_off = ch_off * ch_bytes;
        slot.samples[byte_off..byte_off + expected_slice_bytes].copy_from_slice(samples);
        slot.received_mask |= channel_mask(slice.ch_offset, nch_in_pkt);

        if slot.received_mask == slot.expected_mask {
            let len = reconstruct_audio_eth(
                &slot.tuple,
                slot.sample_time,
                &slot.samples[..slot.sample_bytes_total],
                out_eth,
            );
            slot.active = false;
            return len;
        }
        None
    }

    /// Flush the oldest expired incomplete sliced audio frame (zeroing only missing channels,
    /// preserving all received channels intact).
    pub fn flush_expired(
        &mut self,
        now_us: u64,
        timeout_us: u64,
        out_eth: &mut [u8],
    ) -> Option<usize> {
        let mut pick: Option<usize> = None;
        let mut oldest_us = u64::MAX;
        for (i, s) in self.slots.iter().enumerate() {
            if s.active
                && now_us.saturating_sub(s.first_seen_us) >= timeout_us
                && s.first_seen_us < oldest_us
            {
                oldest_us = s.first_seen_us;
                pick = Some(i);
            }
        }
        let idx = pick?;
        let slot = &mut self.slots[idx];
        let len = reconstruct_audio_eth(
            &slot.tuple,
            slot.sample_time,
            &slot.samples[..slot.sample_bytes_total],
            out_eth,
        );
        slot.active = false;
        len
    }
}

#[derive(Clone)]
struct CtrlFragSlot {
    active: bool,
    ctrl_seq: u16,
    has_vlan: bool,
    total_frags: u8,
    received_mask: u16,
    total_len: usize,
    first_seen_us: u64,
    body: [u8; MAX_L2_CTRL_BODY],
}

impl Default for CtrlFragSlot {
    fn default() -> Self {
        Self {
            active: false,
            ctrl_seq: 0,
            has_vlan: false,
            total_frags: 0,
            received_mask: 0,
            total_len: 0,
            first_seen_us: 0,
            body: [0u8; MAX_L2_CTRL_BODY],
        }
    }
}

/// Reassembles out-of-order `CTRL_RAW` fragments (`F_FRAG=1`) into a complete Ethernet II frame.
pub struct CtrlFragReassembler {
    slots: [CtrlFragSlot; CTRL_FRAG_SLOTS],
}

impl Default for CtrlFragReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl CtrlFragReassembler {
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| CtrlFragSlot::default()),
        }
    }

    pub fn clear(&mut self) {
        for s in &mut self.slots {
            s.active = false;
        }
    }

    /// Expire stale incomplete control fragments older than `timeout_us`.
    pub fn expire(&mut self, now_us: u64, timeout_us: u64) {
        for s in &mut self.slots {
            if s.active && now_us.saturating_sub(s.first_seen_us) >= timeout_us {
                s.active = false;
            }
        }
    }

    /// Insert one control fragment. Returns `Some(eth_len)` into `out_eth` once all fragments
    /// `0..total_frags` have arrived (regardless of arrival order).
    pub fn insert(
        &mut self,
        ctrl_seq: u16,
        has_vlan: bool,
        total_frags: u8,
        frag_idx: u8,
        frag_offset: u16,
        chunk: &[u8],
        now_us: u64,
        out_eth: &mut [u8],
    ) -> Option<usize> {
        if !(2..=15).contains(&total_frags) || frag_idx >= total_frags {
            return None;
        }
        let off = usize::from(frag_offset);
        let end = off.checked_add(chunk.len())?;
        if end > MAX_L2_CTRL_BODY {
            return None;
        }

        let mut slot_idx = None;
        let mut empty_idx = None;
        let mut oldest_idx = 0usize;
        let mut oldest_us = u64::MAX;

        for (i, s) in self.slots.iter().enumerate() {
            if s.active && s.ctrl_seq == ctrl_seq && s.total_frags == total_frags {
                slot_idx = Some(i);
                break;
            }
            if !s.active && empty_idx.is_none() {
                empty_idx = Some(i);
            }
            if s.active && s.first_seen_us < oldest_us {
                oldest_us = s.first_seen_us;
                oldest_idx = i;
            }
        }

        let idx = if let Some(i) = slot_idx {
            i
        } else {
            let i = empty_idx.unwrap_or(oldest_idx);
            let slot = &mut self.slots[i];
            slot.active = true;
            slot.ctrl_seq = ctrl_seq;
            slot.has_vlan = has_vlan;
            slot.total_frags = total_frags;
            slot.received_mask = 0;
            slot.total_len = 0;
            slot.first_seen_us = now_us;
            i
        };

        let slot = &mut self.slots[idx];
        slot.body[off..end].copy_from_slice(chunk);
        if end > slot.total_len {
            slot.total_len = end;
        }
        slot.received_mask |= 1u16 << frag_idx;

        let expected_mask = (1u16 << total_frags) - 1;
        if slot.received_mask == expected_mask {
            let min_hdr = if slot.has_vlan { 14 } else { 12 };
            if slot.total_len < min_hdr {
                slot.active = false;
                return None;
            }
            let b = &slot.body[..slot.total_len];
            let dst_mac = Mac([b[0], b[1], b[2], b[3], b[4], b[5]]);
            let src_mac = Mac([b[6], b[7], b[8], b[9], b[10], b[11]]);
            let (vlan_tci, payload_off) = if slot.has_vlan {
                (Some(u16::from_le_bytes([b[12], b[13]])), 14)
            } else {
                (None, 12)
            };
            let len = reconstruct_ctrl_eth(dst_mac, src_mac, vlan_tci, &b[payload_off..], out_eth);
            slot.active = false;
            return len;
        }
        None
    }
}
