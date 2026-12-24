//! Per-peer SG-UDP v1 protocol state machine:
//! - Independent TX/RX flow tables (`boot_epoch`-salted 16-bit `flow_id`)
//! - Cold-start `AUDIO_FULL` / `FLOW_DEF` & rate-limited `FLOW_NACK` self-healing
//! - Channel-aligned audio slicing (`F_SLICE`) & out-of-order control fragmentation (`F_FRAG`)
//! - Lightweight PLPMTUD ladder (`1472 -> 1452 -> 1392 -> 1340 -> 1232 -> 1200`)
//! - Per-peer L2 MAC learning table for Hub-Spoke forwarding without broadcast loops.

#![forbid(unsafe_code)]

#[cfg(feature = "std")]
use std::collections::{HashMap, HashSet};
#[cfg(feature = "std")]
use std::net::SocketAddr;

use soundflex_protocol::eth::{self, Mac};

use crate::error::TransportError;
use crate::reasm::{AudioSliceReassembler, CtrlFragReassembler};
use crate::stats::PeerStats;
use crate::wire::{
    self, AudioSliceMeta, FlowTuple, Packet, AUDIO_COMPACT_HDR_LEN, AUDIO_COMPACT_SLICE_HDR_LEN,
    AUDIO_FULL_HDR_LEN, AUDIO_FULL_SLICE_HDR_LEN, CTRL_RAW_FRAG_HDR_LEN, CTRL_RAW_UNFRAG_HDR_LEN,
    MAX_L2_CTRL_BODY, MAX_UDP_PAYLOAD, MIN_SAFE_UDP_PAYLOAD,
};

/// Ordered PLPMTUD probe ladder (UDP payload bytes).
pub const PMTU_LADDER: [u16; 6] = [1200, 1232, 1340, 1392, 1452, 1472];

const COLD_START_FULL_PKTS: u8 = 4;
const FLOW_NACK_COOLDOWN_US: u64 = 50_000;
const PMTU_PROBE_INTERVAL_US: u64 = 250_000;
const PMTU_REPROBE_INTERVAL_US: u64 = 30_000_000;
const PMTU_PROBE_RETRIES: u8 = 2;

/// Target UDP channel for an outbound datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpChannel {
    Audio,
    Control,
}

/// One encoded UDP datagram ready to transmit on `channel`.
#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub struct OutboundDatagram {
    pub channel: UdpChannel,
    pub bytes: Vec<u8>,
}

#[cfg(feature = "std")]
#[derive(Clone, Copy, Debug)]
struct TxFlowEntry {
    flow_id: u16,
    full_remaining: u8,
    last_def_us: u64,
}

#[cfg(feature = "std")]
#[derive(Clone, Debug)]
struct PmtuState {
    enabled: bool,
    effective_mtu: u16,
    max_mtu: u16,
    peer_rx_cap: u16,
    next_probe_idx: usize,
    probe_id: u8,
    inflight_probe: Option<(u8, u16, u64, u8)>, // (id, len, sent_us, retries)
    last_completed_us: u64,
}

#[cfg(feature = "std")]
impl PmtuState {
    fn new(enabled: bool, initial_mtu: u16, max_mtu: u16) -> Self {
        let clamped_init = initial_mtu.clamp(512, MAX_UDP_PAYLOAD as u16);
        let clamped_max = max_mtu.clamp(clamped_init, MAX_UDP_PAYLOAD as u16);
        let next_probe_idx = PMTU_LADDER
            .iter()
            .position(|&m| m > clamped_init && m <= clamped_max)
            .unwrap_or(PMTU_LADDER.len());
        Self {
            enabled,
            effective_mtu: clamped_init,
            max_mtu: clamped_max,
            peer_rx_cap: MAX_UDP_PAYLOAD as u16,
            next_probe_idx,
            probe_id: 0,
            inflight_probe: None,
            last_completed_us: 0,
        }
    }

    fn effective_cap(&self) -> u16 {
        self.effective_mtu.min(self.peer_rx_cap).max(512)
    }

    fn on_emsgsize(&mut self, attempted_len: usize) {
        let lower = PMTU_LADDER
            .iter()
            .rev()
            .copied()
            .find(|&m| usize::from(m) < attempted_len)
            .unwrap_or_else(|| (attempted_len.saturating_sub(64)).max(512) as u16);
        if lower < self.effective_mtu {
            self.effective_mtu = lower;
        }
        self.inflight_probe = None;
        self.next_probe_idx = PMTU_LADDER.len();
    }

    fn on_probe_ack(&mut self, probe_id: u8, probe_len: u16) -> bool {
        if let Some((id, len, _, _)) = self.inflight_probe {
            if id == probe_id && len == probe_len {
                if probe_len > self.effective_mtu && probe_len <= self.max_mtu {
                    self.effective_mtu = probe_len;
                }
                self.inflight_probe = None;
                self.next_probe_idx = PMTU_LADDER
                    .iter()
                    .position(|&m| m > self.effective_mtu && m <= self.max_mtu)
                    .unwrap_or(PMTU_LADDER.len());
                return true;
            }
        }
        false
    }

    fn poll_next_probe(&mut self, now_us: u64) -> Option<(u8, u16)> {
        if !self.enabled {
            return None;
        }
        if let Some((id, len, sent_us, retries)) = self.inflight_probe {
            if now_us.saturating_sub(sent_us) < PMTU_PROBE_INTERVAL_US {
                return None;
            }
            if retries < PMTU_PROBE_RETRIES {
                self.inflight_probe = Some((id, len, now_us, retries + 1));
                return Some((id, len));
            }
            // Probe timed out: stop climbing above current confirmed effective_mtu.
            self.inflight_probe = None;
            self.next_probe_idx = PMTU_LADDER.len();
            self.last_completed_us = now_us;
            return None;
        }

        if self.next_probe_idx >= PMTU_LADDER.len() {
            // Periodic re-probe if below max_mtu.
            if self.effective_mtu < self.max_mtu
                && self.last_completed_us > 0
                && now_us.saturating_sub(self.last_completed_us) >= PMTU_REPROBE_INTERVAL_US
            {
                self.next_probe_idx = PMTU_LADDER
                    .iter()
                    .position(|&m| m > self.effective_mtu && m <= self.max_mtu)
                    .unwrap_or(PMTU_LADDER.len());
            } else {
                return None;
            }
        }

        while self.next_probe_idx < PMTU_LADDER.len() {
            let candidate = PMTU_LADDER[self.next_probe_idx];
            self.next_probe_idx += 1;
            if candidate > self.effective_mtu && candidate <= self.max_mtu {
                self.probe_id = self.probe_id.wrapping_add(1);
                let id = self.probe_id;
                self.inflight_probe = Some((id, candidate, now_us, 0));
                return Some((id, candidate));
            }
        }
        self.last_completed_us = now_us;
        None
    }
}

/// Complete per-peer SG-UDP v1 protocol state.
#[cfg(feature = "std")]
pub struct PeerState {
    pub audio_addr: SocketAddr,
    pub ctrl_addr: SocketAddr,
    local_boot_epoch: u8,
    peer_boot_epoch: Option<u8>,
    next_flow_idx: u16,
    next_ctrl_seq: u16,
    next_ping_seq: u16,
    last_keepalive_tx_us: u64,

    tx_flows: HashMap<FlowTuple, TxFlowEntry>,
    tx_flow_by_id: HashMap<u16, FlowTuple>,
    rx_flows: HashMap<u16, FlowTuple>,
    rx_nack_last_us: HashMap<u16, u64>,

    audio_reasm: AudioSliceReassembler,
    ctrl_reasm: CtrlFragReassembler,
    pmtu: PmtuState,
    learned_macs: HashSet<Mac>,

    pub stats: PeerStats,
}

#[cfg(feature = "std")]
impl PeerState {
    pub fn new(
        audio_addr: SocketAddr,
        ctrl_addr: SocketAddr,
        local_boot_epoch: u8,
        enable_pmtud: bool,
        initial_mtu: u16,
        max_mtu: u16,
    ) -> Self {
        let pmtu = PmtuState::new(enable_pmtud, initial_mtu, max_mtu);
        let mut stats = PeerStats::default();
        stats.effective_udp_mtu = pmtu.effective_cap();
        Self {
            audio_addr,
            ctrl_addr,
            local_boot_epoch: local_boot_epoch & 0x0F,
            peer_boot_epoch: None,
            next_flow_idx: 1,
            next_ctrl_seq: 1,
            next_ping_seq: 1,
            last_keepalive_tx_us: 0,
            tx_flows: HashMap::new(),
            tx_flow_by_id: HashMap::new(),
            rx_flows: HashMap::new(),
            rx_nack_last_us: HashMap::new(),
            audio_reasm: AudioSliceReassembler::new(),
            ctrl_reasm: CtrlFragReassembler::new(),
            pmtu,
            learned_macs: HashSet::new(),
            stats,
        }
    }

    pub fn effective_udp_mtu(&self) -> usize {
        usize::from(self.pmtu.effective_cap())
    }

    pub fn owns_mac(&self, mac: Mac) -> bool {
        self.learned_macs.contains(&mac)
    }

    pub fn on_emsgsize(&mut self, attempted_len: usize) {
        self.pmtu.on_emsgsize(attempted_len);
        self.stats.tx_emsgsize_fallbacks += 1;
        self.stats.effective_udp_mtu = self.pmtu.effective_cap();
    }

    fn get_or_alloc_tx_flow(&mut self, tuple: FlowTuple, now_us: u64) -> (u16, bool, bool) {
        if let Some(entry) = self.tx_flows.get_mut(&tuple) {
            let use_full = if entry.full_remaining > 0 {
                entry.full_remaining -= 1;
                true
            } else {
                false
            };
            return (entry.flow_id, false, use_full);
        }
        let idx = self.next_flow_idx;
        self.next_flow_idx = if idx >= 0x0FFF { 1 } else { idx + 1 };
        let flow_id = wire::make_flow_id(self.local_boot_epoch, idx);
        // Evict any ancient flow with same recycled id.
        if let Some(old_tuple) = self.tx_flow_by_id.insert(flow_id, tuple) {
            self.tx_flows.remove(&old_tuple);
        }
        self.tx_flows.insert(
            tuple,
            TxFlowEntry {
                flow_id,
                full_remaining: COLD_START_FULL_PKTS.saturating_sub(1),
                last_def_us: now_us,
            },
        );
        (flow_id, true, true)
    }

    /// Encode one Ethernet II SoundGrid frame into 1..N outbound UDP datagrams for this peer.
    pub fn encode_eth_frame(
        &mut self,
        eth_raw: &[u8],
        sanitize_nan: bool,
        now_us: u64,
        out: &mut Vec<OutboundDatagram>,
    ) -> Result<(), TransportError> {
        let mtu = self.effective_udp_mtu();

        if let Some(aud) = wire::parse_compressible_sg_audio(eth_raw) {
            let (flow_id, is_new, want_full) = self.get_or_alloc_tx_flow(aud.tuple, now_us);
            let sample_bytes = aud.samples.len();

            // Check if unsplit AUDIO_FULL fits during cold start (zero extra RTT!).
            if want_full && AUDIO_FULL_HDR_LEN + sample_bytes <= mtu {
                let mut pkt = vec![0u8; AUDIO_FULL_HDR_LEN + sample_bytes];
                let (len, scrubbed) = wire::encode_audio_full(
                    flow_id,
                    aud.sample_time,
                    &aud.tuple,
                    aud.tuple.total_ch,
                    None,
                    aud.samples,
                    sanitize_nan,
                    &mut pkt,
                )
                .ok_or(TransportError::PayloadTooLarge {
                    size: AUDIO_FULL_HDR_LEN + sample_bytes,
                    limit: mtu,
                })?;
                pkt.truncate(len);
                out.push(OutboundDatagram {
                    channel: UdpChannel::Audio,
                    bytes: pkt,
                });
                self.stats.tx_audio_frames += 1;
                self.stats.tx_audio_udp_pkts += 1;
                self.stats.tx_nan_sanitized += scrubbed;

                if is_new {
                    let mut def = vec![0u8; wire::FLOW_DEF_LEN];
                    wire::encode_flow_def(flow_id, &aud.tuple, &mut def);
                    out.push(OutboundDatagram {
                        channel: UdpChannel::Control,
                        bytes: def,
                    });
                    self.stats.tx_flow_defs += 1;
                }
                return Ok(());
            }

            // If new flow didn't fit AUDIO_FULL unsplit, emit 2x FLOW_DEF on control immediately.
            if is_new {
                for _ in 0..2 {
                    let mut def = vec![0u8; wire::FLOW_DEF_LEN];
                    wire::encode_flow_def(flow_id, &aud.tuple, &mut def);
                    out.push(OutboundDatagram {
                        channel: UdpChannel::Control,
                        bytes: def,
                    });
                    self.stats.tx_flow_defs += 1;
                }
            }

            // Check if unsplit AUDIO_COMPACT fits (covers 45ch@fpp8 on 1500 MTU IPv4 & IPv6!).
            if AUDIO_COMPACT_HDR_LEN + sample_bytes <= mtu {
                let mut pkt = vec![0u8; AUDIO_COMPACT_HDR_LEN + sample_bytes];
                let (len, scrubbed) = wire::encode_audio_compact(
                    flow_id,
                    aud.sample_time,
                    aud.tuple.total_ch,
                    None,
                    aud.samples,
                    sanitize_nan,
                    &mut pkt,
                )
                .ok_or(TransportError::PayloadTooLarge {
                    size: AUDIO_COMPACT_HDR_LEN + sample_bytes,
                    limit: mtu,
                })?;
                pkt.truncate(len);
                out.push(OutboundDatagram {
                    channel: UdpChannel::Audio,
                    bytes: pkt,
                });
                self.stats.tx_audio_frames += 1;
                self.stats.tx_audio_udp_pkts += 1;
                self.stats.tx_nan_sanitized += scrubbed;
                return Ok(());
            }

            // Exceeds effective UDP MTU: slice strictly on SoundGrid planar channel boundaries!
            let ch_bytes = usize::from(aud.tuple.fpp) * 4;
            let total_ch = usize::from(aud.tuple.total_ch);
            let use_full_first = want_full && mtu >= AUDIO_FULL_SLICE_HDR_LEN + ch_bytes;
            let compact_cap_ch = mtu.saturating_sub(AUDIO_COMPACT_SLICE_HDR_LEN) / ch_bytes;
            if compact_cap_ch == 0 {
                return Err(TransportError::PayloadTooLarge {
                    size: AUDIO_COMPACT_SLICE_HDR_LEN + ch_bytes,
                    limit: mtu,
                });
            }

            let mut ch_off = 0usize;
            let mut slice_count = 0u64;
            let mut scrubbed_total = 0u64;
            while ch_off < total_ch {
                let is_first_full = ch_off == 0 && use_full_first;
                let max_ch = if is_first_full {
                    mtu.saturating_sub(AUDIO_FULL_SLICE_HDR_LEN) / ch_bytes
                } else {
                    compact_cap_ch
                };
                let nch = (total_ch - ch_off).min(max_ch.max(1));
                let byte_start = ch_off * ch_bytes;
                let byte_end = byte_start + nch * ch_bytes;
                let sm = AudioSliceMeta {
                    ch_offset: ch_off as u8,
                    total_ch: aud.tuple.total_ch,
                };
                if is_first_full {
                    let mut pkt = vec![0u8; AUDIO_FULL_SLICE_HDR_LEN + (byte_end - byte_start)];
                    let (len, scrubbed) = wire::encode_audio_full(
                        flow_id,
                        aud.sample_time,
                        &aud.tuple,
                        nch as u8,
                        Some(sm),
                        &aud.samples[byte_start..byte_end],
                        sanitize_nan,
                        &mut pkt,
                    )
                    .ok_or(TransportError::PayloadTooLarge {
                        size: pkt.len(),
                        limit: mtu,
                    })?;
                    pkt.truncate(len);
                    scrubbed_total += scrubbed;
                    out.push(OutboundDatagram {
                        channel: UdpChannel::Audio,
                        bytes: pkt,
                    });
                } else {
                    let mut pkt = vec![0u8; AUDIO_COMPACT_SLICE_HDR_LEN + (byte_end - byte_start)];
                    let (len, scrubbed) = wire::encode_audio_compact(
                        flow_id,
                        aud.sample_time,
                        nch as u8,
                        Some(sm),
                        &aud.samples[byte_start..byte_end],
                        sanitize_nan,
                        &mut pkt,
                    )
                    .ok_or(TransportError::PayloadTooLarge {
                        size: pkt.len(),
                        limit: mtu,
                    })?;
                    pkt.truncate(len);
                    scrubbed_total += scrubbed;
                    out.push(OutboundDatagram {
                        channel: UdpChannel::Audio,
                        bytes: pkt,
                    });
                }
                ch_off += nch;
                slice_count += 1;
            }
            self.stats.tx_audio_frames += 1;
            self.stats.tx_audio_sliced_frames += 1;
            self.stats.tx_audio_udp_pkts += slice_count;
            self.stats.tx_nan_sanitized += scrubbed_total;
            return Ok(());
        }

        // Control / sync.beacon / non-standard 0x8908 frame -> CTRL_RAW (transparent L2 + VLAN).
        let eth = eth::parse_eth_frame(eth_raw).ok_or(TransportError::InvalidConfig(
            "expected SoundGrid 0x8908 Ethernet frame",
        ))?;
        let ctrl_seq = self.next_ctrl_seq;
        self.next_ctrl_seq = self.next_ctrl_seq.wrapping_add(1);

        let unfrag_hdr = if eth.vlan_tci.is_some() {
            CTRL_RAW_UNFRAG_HDR_LEN + 2
        } else {
            CTRL_RAW_UNFRAG_HDR_LEN
        };
        if unfrag_hdr + eth.payload.len() <= mtu {
            let mut pkt = vec![0u8; unfrag_hdr + eth.payload.len()];
            let len = wire::encode_ctrl_raw(
                ctrl_seq,
                eth.dst,
                eth.src,
                eth.vlan_tci,
                eth.payload,
                &mut pkt,
            )
            .ok_or(TransportError::PayloadTooLarge {
                size: unfrag_hdr + eth.payload.len(),
                limit: mtu,
            })?;
            pkt.truncate(len);
            out.push(OutboundDatagram {
                channel: UdpChannel::Control,
                bytes: pkt,
            });
            self.stats.tx_ctrl_frames += 1;
            self.stats.tx_ctrl_udp_pkts += 1;
            return Ok(());
        }

        // Oversized control frame -> deterministic byte fragmentation with frag_offset.
        let mut logical = Vec::with_capacity(14 + eth.payload.len());
        logical.extend_from_slice(&eth.dst.0);
        logical.extend_from_slice(&eth.src.0);
        if let Some(tci) = eth.vlan_tci {
            logical.extend_from_slice(&tci.to_le_bytes());
        }
        logical.extend_from_slice(eth.payload);
        if logical.len() > MAX_L2_CTRL_BODY {
            return Err(TransportError::PayloadTooLarge {
                size: logical.len(),
                limit: MAX_L2_CTRL_BODY,
            });
        }
        let max_chunk = mtu.saturating_sub(CTRL_RAW_FRAG_HDR_LEN);
        if max_chunk == 0 {
            return Err(TransportError::PayloadTooLarge {
                size: logical.len(),
                limit: mtu,
            });
        }
        let total_frags = logical.len().div_ceil(max_chunk);
        if total_frags < 2 || total_frags > 15 {
            return Err(TransportError::PayloadTooLarge {
                size: logical.len(),
                limit: max_chunk * 15,
            });
        }
        let has_vlan = eth.vlan_tci.is_some();
        for (frag_idx, chunk) in logical.chunks(max_chunk).enumerate() {
            let offset = (frag_idx * max_chunk) as u16;
            let mut pkt = vec![0u8; CTRL_RAW_FRAG_HDR_LEN + chunk.len()];
            let len = wire::encode_ctrl_frag(
                ctrl_seq,
                has_vlan,
                total_frags as u8,
                frag_idx as u8,
                offset,
                chunk,
                &mut pkt,
            )
            .ok_or(TransportError::PayloadTooLarge {
                size: pkt.len(),
                limit: mtu,
            })?;
            pkt.truncate(len);
            out.push(OutboundDatagram {
                channel: UdpChannel::Control,
                bytes: pkt,
            });
        }
        self.stats.tx_ctrl_frames += 1;
        self.stats.tx_ctrl_fragged_frames += 1;
        self.stats.tx_ctrl_udp_pkts += total_frags as u64;
        Ok(())
    }

    fn handle_peer_epoch(&mut self, epoch: u8) {
        let ep = epoch & 0x0F;
        match self.peer_boot_epoch {
            Some(prev) if prev != ep => {
                self.peer_boot_epoch = Some(ep);
                self.rx_flows.clear();
                self.rx_nack_last_us.clear();
                self.audio_reasm.clear();
                self.ctrl_reasm.clear();
            }
            None => {
                self.peer_boot_epoch = Some(ep);
            }
            _ => {}
        }
    }

    /// Ingest one incoming UDP datagram from this peer.
    ///
    /// - Reconstructs at most one Ethernet II SoundGrid frame into `out_eth`, returning `Some(len)`.
    /// - Appends any immediate protocol replies (`FLOW_NACK`, `FLOW_DEF`, `KEEPALIVE Pong`,
    ///   `PMTU_PROBE Ack`) to `replies`.
    pub fn ingest_udp(
        &mut self,
        datagram: &[u8],
        now_us: u64,
        out_eth: &mut [u8],
        replies: &mut Vec<OutboundDatagram>,
    ) -> Option<usize> {
        let pkt = match wire::decode_packet(datagram) {
            Some(p) => p,
            None => {
                self.stats.rx_malformed += 1;
                return None;
            }
        };

        match pkt {
            Packet::AudioFull {
                flow_id,
                sample_time,
                tuple,
                nch_in_pkt,
                slice,
                samples,
            } => {
                self.stats.rx_audio_udp_pkts += 1;
                self.handle_peer_epoch(wire::flow_id_epoch(flow_id));
                self.rx_flows.insert(flow_id, tuple);
                self.learned_macs.insert(tuple.src_mac);
                self.complete_rx_audio(
                    flow_id,
                    sample_time,
                    tuple,
                    nch_in_pkt,
                    slice,
                    samples,
                    now_us,
                    out_eth,
                )
            }
            Packet::AudioCompact {
                flow_id,
                sample_time,
                nch_in_pkt,
                slice,
                samples,
            } => {
                self.stats.rx_audio_udp_pkts += 1;
                let ep = wire::flow_id_epoch(flow_id);
                if let Some(prev) = self.peer_boot_epoch {
                    if prev != ep {
                        self.handle_peer_epoch(ep);
                    }
                }
                let Some(&tuple) = self.rx_flows.get(&flow_id) else {
                    self.stats.rx_audio_unknown_flow += 1;
                    let allow_nack = self
                        .rx_nack_last_us
                        .get(&flow_id)
                        .map_or(true, |&last| now_us.saturating_sub(last) >= FLOW_NACK_COOLDOWN_US);
                    if allow_nack {
                        self.rx_nack_last_us.insert(flow_id, now_us);
                        let mut nack = vec![0u8; wire::FLOW_NACK_LEN];
                        wire::encode_flow_nack(flow_id, &mut nack);
                        replies.push(OutboundDatagram {
                            channel: UdpChannel::Control,
                            bytes: nack,
                        });
                        self.stats.tx_flow_nacks += 1;
                    }
                    return None;
                };
                self.complete_rx_audio(
                    flow_id,
                    sample_time,
                    tuple,
                    nch_in_pkt,
                    slice,
                    samples,
                    now_us,
                    out_eth,
                )
            }
            Packet::FlowDef { flow_id, tuple } => {
                self.stats.rx_ctrl_udp_pkts += 1;
                self.handle_peer_epoch(wire::flow_id_epoch(flow_id));
                self.rx_flows.insert(flow_id, tuple);
                self.learned_macs.insert(tuple.src_mac);
                None
            }
            Packet::FlowNack { flow_id } => {
                self.stats.rx_ctrl_udp_pkts += 1;
                if let Some(&tuple) = self.tx_flow_by_id.get(&flow_id) {
                    let allow = self.tx_flows.get(&tuple).map_or(true, |e| {
                        now_us.saturating_sub(e.last_def_us) >= FLOW_NACK_COOLDOWN_US
                    });
                    if allow {
                        if let Some(e) = self.tx_flows.get_mut(&tuple) {
                            e.last_def_us = now_us;
                        }
                        let mut def = vec![0u8; wire::FLOW_DEF_LEN];
                        wire::encode_flow_def(flow_id, &tuple, &mut def);
                        replies.push(OutboundDatagram {
                            channel: UdpChannel::Control,
                            bytes: def,
                        });
                        self.stats.tx_flow_defs += 1;
                    }
                }
                None
            }
            Packet::CtrlRaw {
                dst_mac,
                src_mac,
                vlan_tci,
                payload,
                ..
            } => {
                self.stats.rx_ctrl_udp_pkts += 1;
                self.learned_macs.insert(src_mac);
                let len = wire::reconstruct_ctrl_eth(dst_mac, src_mac, vlan_tci, payload, out_eth)?;
                self.stats.rx_ctrl_frames += 1;
                Some(len)
            }
            Packet::CtrlFrag {
                ctrl_seq,
                has_vlan,
                total_frags,
                frag_idx,
                frag_offset,
                chunk,
            } => {
                self.stats.rx_ctrl_udp_pkts += 1;
                let len = self.ctrl_reasm.insert(
                    ctrl_seq,
                    has_vlan,
                    total_frags,
                    frag_idx,
                    frag_offset,
                    chunk,
                    now_us,
                    out_eth,
                )?;
                if let Some(eth) = eth::parse_eth_frame(&out_eth[..len]) {
                    self.learned_macs.insert(eth.src);
                }
                self.stats.rx_ctrl_frames += 1;
                self.stats.rx_ctrl_frags_reassembled += 1;
                Some(len)
            }
            Packet::Keepalive {
                is_pong,
                boot_epoch,
                ping_seq,
                tx_mono_us,
                rx_mtu_cap,
            } => {
                self.stats.rx_ctrl_udp_pkts += 1;
                self.stats.keepalives_rx += 1;
                self.handle_peer_epoch(boot_epoch);
                if rx_mtu_cap >= 512 {
                    self.pmtu.peer_rx_cap = rx_mtu_cap.min(MAX_UDP_PAYLOAD as u16);
                    self.stats.effective_udp_mtu = self.pmtu.effective_cap();
                }
                if is_pong {
                    let rtt = now_us.saturating_sub(tx_mono_us);
                    self.stats.rtt_us = rtt.min(u64::from(u32::MAX)) as u32;
                } else {
                    let mut pong = vec![0u8; wire::KEEPALIVE_LEN];
                    wire::encode_keepalive(
                        true,
                        self.local_boot_epoch,
                        ping_seq,
                        tx_mono_us,
                        self.pmtu.max_mtu,
                        &mut pong,
                    );
                    replies.push(OutboundDatagram {
                        channel: UdpChannel::Control,
                        bytes: pong,
                    });
                }
                None
            }
            Packet::PmtuProbe {
                is_ack,
                probe_id,
                probe_udp_len,
            } => {
                self.stats.rx_ctrl_udp_pkts += 1;
                if is_ack {
                    if self.pmtu.on_probe_ack(probe_id, probe_udp_len) {
                        self.stats.pmtu_probes_acked += 1;
                        self.stats.effective_udp_mtu = self.pmtu.effective_cap();
                    }
                } else {
                    let mut ack = vec![0u8; wire::PMTU_PROBE_HDR_LEN];
                    wire::encode_pmtu_probe(true, probe_id, probe_udp_len, &mut ack);
                    replies.push(OutboundDatagram {
                        channel: UdpChannel::Control,
                        bytes: ack,
                    });
                }
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_rx_audio(
        &mut self,
        flow_id: u16,
        sample_time: u32,
        tuple: FlowTuple,
        nch_in_pkt: u8,
        slice: Option<AudioSliceMeta>,
        samples: &[u8],
        now_us: u64,
        out_eth: &mut [u8],
    ) -> Option<usize> {
        let expected_len = usize::from(tuple.fpp)
            .checked_mul(4)?
            .checked_mul(usize::from(nch_in_pkt))?;
        if samples.len() != expected_len {
            self.stats.rx_malformed += 1;
            return None;
        }
        if let Some(sm) = slice {
            let len = self.audio_reasm.insert(
                flow_id,
                sample_time,
                tuple,
                sm,
                nch_in_pkt,
                samples,
                now_us,
                out_eth,
            )?;
            self.stats.rx_audio_frames += 1;
            self.stats.rx_audio_sliced_reassembled += 1;
            Some(len)
        } else {
            let len = wire::reconstruct_audio_eth(&tuple, sample_time, samples, out_eth)?;
            self.stats.rx_audio_frames += 1;
            Some(len)
        }
    }

    /// Periodic housekeeping: emit keepalive ping, PLPMTUD probe, expire stale control frags,
    /// and optionally flush one expired partial sliced audio frame into `out_eth`.
    pub fn housekeeping(
        &mut self,
        now_us: u64,
        keepalive_interval_us: u64,
        audio_slice_timeout_us: u64,
        ctrl_frag_timeout_us: u64,
        out_eth: &mut [u8],
        replies: &mut Vec<OutboundDatagram>,
    ) -> Option<usize> {
        self.ctrl_reasm.expire(now_us, ctrl_frag_timeout_us);

        if keepalive_interval_us > 0
            && (self.last_keepalive_tx_us == 0
                || now_us.saturating_sub(self.last_keepalive_tx_us) >= keepalive_interval_us)
        {
            self.last_keepalive_tx_us = now_us;
            let seq = self.next_ping_seq;
            self.next_ping_seq = self.next_ping_seq.wrapping_add(1);
            let mut ping = vec![0u8; wire::KEEPALIVE_LEN];
            wire::encode_keepalive(
                false,
                self.local_boot_epoch,
                seq,
                now_us,
                self.pmtu.max_mtu,
                &mut ping,
            );
            replies.push(OutboundDatagram {
                channel: UdpChannel::Control,
                bytes: ping,
            });
        }

        if let Some((probe_id, probe_len)) = self.pmtu.poll_next_probe(now_us) {
            let mut probe = vec![0u8; usize::from(probe_len)];
            if wire::encode_pmtu_probe(false, probe_id, probe_len, &mut probe).is_some() {
                replies.push(OutboundDatagram {
                    channel: UdpChannel::Control,
                    bytes: probe,
                });
                self.stats.pmtu_probes_tx += 1;
            }
        }

        if let Some(len) = self
            .audio_reasm
            .flush_expired(now_us, audio_slice_timeout_us, out_eth)
        {
            self.stats.rx_audio_frames += 1;
            self.stats.rx_audio_partial_flushed += 1;
            return Some(len);
        }
        None
    }

    /// Lower-bound sanity helper exposed for tests.
    pub const fn min_safe_udp_mtu() -> usize {
        MIN_SAFE_UDP_PAYLOAD
    }
}
