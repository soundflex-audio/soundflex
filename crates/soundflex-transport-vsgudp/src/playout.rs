//! `no_std`, zero-allocation, Master-Clock-paced fixed-delay downlink TX playout ring.
//!
//! Designed so both `soundflex-debug edge-bridge` (Linux/Windows) and future ESP32-S31
//! bare-metal edge bridges share the exact same deterministic playout logic:
//! - Uplink frames cross L3 with **0 static delay** carrying original `sample_time = T`.
//! - Returned downlink frames from the datacenter DSP enter this ring with target release
//!   timestamp `T_playout = T + D_samples` (aligned to `fpp`).
//! - Every time the local Field L2 Master Clock emits `T_now`, `on_master_tick(T_now)`
//!   releases the exact frame due at `T_now` (with `sample_time` rewritten to `T_now` and
//!   `NaN / ±Inf` zeroed, never hard-clipped), achieving crystal-locked zero-drift pacing.

#![forbid(unsafe_code)]

use soundflex_protocol::audio::{parse_audio_packet, AUDIO_HEADER_LEN};
use soundflex_protocol::eth::{
    parse_eth_frame, Mac, ETH_HEADER_LEN, MAX_ETH_FRAME_LEN, MIN_ETH_FRAME_LEN,
};

use crate::wire::copy_samples_sanitize_nan;

/// Compute block-aligned sample delay `D_samples = align_up(ceil(delay_ms * sample_rate / 1000), fpp)`.
#[inline]
pub const fn delay_ms_to_samples(delay_ms: u32, sample_rate: u32, fpp: u16) -> u32 {
    if delay_ms == 0 || sample_rate == 0 {
        return 0;
    }
    let raw = ((delay_ms as u64) * (sample_rate as u64) + 999) / 1_000;
    let step = if fpp == 0 { 1 } else { fpp as u64 };
    let aligned = ((raw + step - 1) / step) * step;
    aligned as u32
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnqueueResult {
    /// Stored in playout ring awaiting `target_ts`.
    Queued { target_ts: u32, slack_us: i64 },
    /// Frame arrived after its `target_ts` deadline had already passed.
    LateDropped { target_ts: u32 },
    /// Not a valid SoundGrid `stream.audio` frame or no free stream slot.
    Ignored,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlayoutStats {
    pub enqueued: u64,
    pub emitted_on_time: u64,
    pub late_underruns: u64,
    pub late_drops: u64,
    pub config_resets: u64,
    pub nan_sanitized: u64,
    pub min_slack_us: i64,
    pub last_slack_us: i64,
    pub slack_samples: u64,
}

impl PlayoutStats {
    pub fn reset_window(&mut self) {
        self.min_slack_us = i64::MAX;
        self.slack_samples = 0;
    }
}

#[derive(Clone)]
struct RingSlot {
    valid: bool,
    target_ts: u32,
    len: usize,
    frame: [u8; MAX_ETH_FRAME_LEN],
}

impl RingSlot {
    const fn empty() -> Self {
        Self {
            valid: false,
            target_ts: 0,
            len: 0,
            frame: [0u8; MAX_ETH_FRAME_LEN],
        }
    }
}

#[derive(Clone)]
struct DownlinkStream<const SLOTS: usize> {
    active: bool,
    armed: bool,
    src_mac: Mac,
    dst_mac: Mac,
    stream_id: u16,
    config_token: u32,
    fpp: u16,
    frame_len: usize,
    last_rx_us: u64,
    last_emitted_ts: u32,
    has_emitted: bool,
    template_hdr: [u8; ETH_HEADER_LEN + AUDIO_HEADER_LEN],
    #[cfg(feature = "std")]
    slots: Vec<RingSlot>,
    #[cfg(not(feature = "std"))]
    slots: [RingSlot; SLOTS],
}

impl<const SLOTS: usize> DownlinkStream<SLOTS> {
    fn new() -> Self {
        Self {
            active: false,
            armed: false,
            src_mac: Mac::ZERO,
            dst_mac: Mac::ZERO,
            stream_id: 0,
            config_token: 0,
            fpp: 0,
            frame_len: MIN_ETH_FRAME_LEN,
            last_rx_us: 0,
            last_emitted_ts: 0,
            has_emitted: false,
            template_hdr: [0u8; ETH_HEADER_LEN + AUDIO_HEADER_LEN],
            #[cfg(feature = "std")]
            slots: vec![RingSlot::empty(); SLOTS],
            #[cfg(not(feature = "std"))]
            slots: core::array::from_fn(|_| RingSlot::empty()),
        }
    }

    fn clear_slots(&mut self) {
        for s in &mut self.slots {
            s.valid = false;
        }
        self.armed = false;
        self.has_emitted = false;
    }
}

/// Fixed-capacity `no_std` downlink playout ring keyed by `(src_mac, dst_mac, stream_id)`.
pub struct FixedDelayPlayoutRing<const STREAMS: usize, const SLOTS: usize> {
    delay_ms: u32,
    sample_rate: u32,
    sanitize_nan: bool,
    stream_idle_timeout_us: u64,
    last_master_ts: Option<u32>,
    last_master_us: u64,
    streams: [DownlinkStream<SLOTS>; STREAMS],
    silence_scratch: [u8; MAX_ETH_FRAME_LEN],
    pub stats: PlayoutStats,
}

impl<const STREAMS: usize, const SLOTS: usize> FixedDelayPlayoutRing<STREAMS, SLOTS> {
    /// Construct a new ring directly (on `std`, prefer [`Self::new_boxed`] to avoid stack pressure).
    pub fn new(delay_ms: u32, sample_rate: u32, sanitize_nan: bool) -> Self {
        let mut stats = PlayoutStats::default();
        stats.min_slack_us = i64::MAX;
        Self {
            delay_ms,
            sample_rate,
            sanitize_nan,
            stream_idle_timeout_us: 500_000, // 500 ms idle expires torn-down route
            last_master_ts: None,
            last_master_us: 0,
            streams: core::array::from_fn(|_| DownlinkStream::new()),
            silence_scratch: [0u8; MAX_ETH_FRAME_LEN],
            stats,
        }
    }

    #[cfg(feature = "std")]
    pub fn new_boxed(delay_ms: u32, sample_rate: u32, sanitize_nan: bool) -> Box<Self> {
        Box::new(Self::new(delay_ms, sample_rate, sanitize_nan))
    }

    pub const fn delay_ms(&self) -> u32 {
        self.delay_ms
    }

    pub fn set_delay_ms(&mut self, delay_ms: u32) {
        if self.delay_ms != delay_ms {
            self.delay_ms = delay_ms;
            for s in &mut self.streams {
                s.clear_slots();
            }
        }
    }

    pub fn set_sample_rate(&mut self, sample_rate: u32) {
        if sample_rate > 0 && self.sample_rate != sample_rate {
            self.sample_rate = sample_rate;
            for s in &mut self.streams {
                s.clear_slots();
            }
        }
    }

    pub const fn delay_samples_for_fpp(&self, fpp: u16) -> u32 {
        delay_ms_to_samples(self.delay_ms, self.sample_rate, fpp)
    }

    /// Enqueue one downlink `stream.audio` Ethernet II frame returned from the datacenter DSP.
    pub fn enqueue_downlink(&mut self, eth_raw: &[u8], now_us: u64) -> EnqueueResult {
        if eth_raw.len() < ETH_HEADER_LEN + AUDIO_HEADER_LEN || eth_raw.len() > MAX_ETH_FRAME_LEN {
            return EnqueueResult::Ignored;
        }
        let Some(eth) = parse_eth_frame(eth_raw) else {
            return EnqueueResult::Ignored;
        };
        if eth.vlan_tci.is_some() {
            return EnqueueResult::Ignored;
        }
        let Some(aud) = parse_audio_packet(eth.payload) else {
            return EnqueueResult::Ignored;
        };
        let fpp = aud.header.fpp;
        if fpp == 0 {
            return EnqueueResult::Ignored;
        }

        let d_samples = self.delay_samples_for_fpp(fpp);
        let target_ts = aud.header.sample_time.wrapping_add(d_samples);

        // Find matching stream or allocate free/oldest slot.
        let mut idx = None;
        let mut empty = None;
        let mut oldest_idx = 0usize;
        let mut oldest_us = u64::MAX;

        for (i, s) in self.streams.iter().enumerate() {
            if s.active
                && s.src_mac == eth.src
                && s.dst_mac == eth.dst
                && s.stream_id == aud.header.stream_id
            {
                idx = Some(i);
                break;
            }
            if !s.active && empty.is_none() {
                empty = Some(i);
            }
            if s.active && s.last_rx_us < oldest_us {
                oldest_us = s.last_rx_us;
                oldest_idx = i;
            }
        }

        let si = idx.or(empty).unwrap_or(oldest_idx);
        let st = &mut self.streams[si];
        let hdr_len = ETH_HEADER_LEN + AUDIO_HEADER_LEN;

        if !st.active
            || st.src_mac != eth.src
            || st.dst_mac != eth.dst
            || st.stream_id != aud.header.stream_id
            || st.config_token != aud.header.config_token
            || st.fpp != fpp
            || st.frame_len != eth_raw.len()
        {
            if st.active {
                self.stats.config_resets += 1;
            }
            st.active = true;
            st.src_mac = eth.src;
            st.dst_mac = eth.dst;
            st.stream_id = aud.header.stream_id;
            st.config_token = aud.header.config_token;
            st.fpp = fpp;
            st.frame_len = eth_raw.len().max(MIN_ETH_FRAME_LEN);
            st.template_hdr.copy_from_slice(&eth_raw[..hdr_len]);
            st.clear_slots();
        }
        st.last_rx_us = now_us;

        // Reject frames whose target playout deadline has already passed.
        if st.has_emitted {
            let diff = target_ts.wrapping_sub(st.last_emitted_ts) as i32;
            if diff <= 0 {
                self.stats.late_drops += 1;
                return EnqueueResult::LateDropped { target_ts };
            }
        } else if let Some(m_now) = self.last_master_ts {
            let diff = target_ts.wrapping_sub(m_now) as i32;
            if diff < 0 {
                self.stats.late_drops += 1;
                return EnqueueResult::LateDropped { target_ts };
            }
        }

        // Estimate slack relative to latest observed Field Master Clock timestamp.
        let slack_us = if let Some(m_now) = self.last_master_ts {
            let ahead_samples = target_ts.wrapping_sub(m_now) as i32;
            let dt_since_master = now_us.saturating_sub(self.last_master_us) as i64;
            let ahead_us = (i64::from(ahead_samples) * 1_000_000) / i64::from(self.sample_rate.max(1));
            ahead_us - dt_since_master
        } else {
            0
        };
        if self.last_master_ts.is_some() {
            self.stats.last_slack_us = slack_us;
            if slack_us < self.stats.min_slack_us {
                self.stats.min_slack_us = slack_us;
            }
            self.stats.slack_samples += 1;
        }

        let slot_idx = ((target_ts / u32::from(fpp)) as usize) % SLOTS;
        let slot = &mut st.slots[slot_idx];
        slot.valid = true;
        slot.target_ts = target_ts;
        slot.len = eth_raw.len();
        slot.frame[..hdr_len].copy_from_slice(&eth_raw[..hdr_len]);
        // Rewrite SoundGrid wire sample_time (offset 14 + 26 = 40) to T_playout = T + D.
        slot.frame[40..44].copy_from_slice(&target_ts.to_le_bytes());

        if self.sanitize_nan {
            let scrubbed = copy_samples_sanitize_nan(
                &eth_raw[hdr_len..],
                &mut slot.frame[hdr_len..eth_raw.len()],
            );
            self.stats.nan_sanitized += scrubbed;
        } else {
            slot.frame[hdr_len..eth_raw.len()].copy_from_slice(&eth_raw[hdr_len..]);
        }

        self.stats.enqueued += 1;
        EnqueueResult::Queued {
            target_ts,
            slack_us,
        }
    }

    /// Drive downlink playout on every Field Master Clock uplink packet (`sample_time = master_ts`).
    pub fn on_master_tick<F: FnMut(&[u8])>(&mut self, master_ts: u32, now_us: u64, mut emit: F) {
        // Detect large backward/forward master clock jump (e.g. master clock reboot) and flush.
        if let Some(prev_m) = self.last_master_ts {
            let delta = master_ts.wrapping_sub(prev_m) as i32;
            if delta <= 0 || delta > 4096 {
                for s in &mut self.streams {
                    if s.active {
                        s.clear_slots();
                    }
                }
            }
        }
        self.last_master_ts = Some(master_ts);
        self.last_master_us = now_us;

        let hdr_len = ETH_HEADER_LEN + AUDIO_HEADER_LEN;

        for st in &mut self.streams {
            if !st.active || st.fpp == 0 {
                continue;
            }
            // Expire torn-down streams so we don't emit silence forever.
            if now_us.saturating_sub(st.last_rx_us) >= self.stream_idle_timeout_us {
                st.active = false;
                st.clear_slots();
                continue;
            }
            // Only trigger on this stream's block boundary (supports mixed fpp=8 master + fpp=32 stream).
            if (master_ts % u32::from(st.fpp)) != 0 {
                continue;
            }
            // Avoid double-emitting the exact same master_ts if duplicate master packets occur.
            if st.has_emitted && st.last_emitted_ts == master_ts {
                continue;
            }

            let slot_idx = ((master_ts / u32::from(st.fpp)) as usize) % SLOTS;
            let slot = &mut st.slots[slot_idx];
            if slot.valid && slot.target_ts == master_ts {
                st.armed = true;
                st.has_emitted = true;
                st.last_emitted_ts = master_ts;
                emit(&slot.frame[..slot.len]);
                slot.valid = false;
                self.stats.emitted_on_time += 1;
            } else if st.armed {
                // Deadline reached without returned frame: emit valid silence frame on time.
                st.has_emitted = true;
                st.last_emitted_ts = master_ts;
                let len = st.frame_len.clamp(MIN_ETH_FRAME_LEN, MAX_ETH_FRAME_LEN);
                self.silence_scratch[..hdr_len].copy_from_slice(&st.template_hdr);
                self.silence_scratch[40..44].copy_from_slice(&master_ts.to_le_bytes());
                self.silence_scratch[hdr_len..len].fill(0);
                emit(&self.silence_scratch[..len]);
                self.stats.late_underruns += 1;
            }
        }
    }
}
