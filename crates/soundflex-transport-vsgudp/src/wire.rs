//! Zero-allocation `no_std` wire codec for SG-UDP v1.
//!
//! Layout matches `.local/dsp_pool_research/03_sg_over_udp_spec.md`:
//! - All multi-byte fields are little-endian.
//! - Audio steady-state (`AUDIO_COMPACT`) header is 8 bytes (10 bytes when channel-sliced),
//!   saving 40 bytes over the 48-byte Ethernet + SoundGrid audio header.
//! - Audio self-describing cold-start (`AUDIO_FULL`) & `FLOW_DEF` share an identical
//!   28-byte header layout (30 bytes when `AUDIO_FULL` is channel-sliced).
//! - Control (`CTRL_RAW`) transparently carries any `0x8908` frame, preserves optional
//!   802.1Q `vlan_tci` (e.g. `0xE000` for `sync.beacon`), and supports out-of-order
//!   byte fragmentation with `frag_offset`.

#![forbid(unsafe_code)]

use soundflex_protocol::audio::{self, AudioPacketHeader, AUDIO_HEADER_LEN};
use soundflex_protocol::eth::{
    self, Mac, ETH_HEADER_LEN, ETH_TYPE_SOUNDGRID, ETH_TYPE_VLAN, MIN_ETH_FRAME_LEN,
};

pub const PROTO_VER_V1: u8 = 0;
pub const DEFAULT_AUDIO_PORT: u16 = 58908;
pub const DEFAULT_CTRL_PORT: u16 = 58909;

pub const MIN_SAFE_UDP_PAYLOAD: usize = 1200;
pub const MAX_UDP_PAYLOAD: usize = 1472;
pub const MAX_L2_CTRL_BODY: usize = 1520;
pub const MAX_CHANNELS_PER_FRAME: usize = 128;

pub const COMMON_HDR_LEN: usize = 4;
pub const AUDIO_COMPACT_HDR_LEN: usize = 8;
pub const AUDIO_COMPACT_SLICE_HDR_LEN: usize = 10;
pub const FLOW_TUPLE_WIRE_LEN: usize = 20;
pub const AUDIO_FULL_HDR_LEN: usize = 28;
pub const AUDIO_FULL_SLICE_HDR_LEN: usize = 30;
pub const FLOW_DEF_LEN: usize = 28;
pub const FLOW_NACK_LEN: usize = 4;
pub const CTRL_RAW_UNFRAG_HDR_LEN: usize = 16;
pub const CTRL_RAW_FRAG_HDR_LEN: usize = 6;
pub const KEEPALIVE_LEN: usize = 14;
pub const PMTU_PROBE_HDR_LEN: usize = 4;

/// Audio flag bit 0: channel-aligned slice metadata (`ch_offset`, `total_ch`) follows header.
pub const FLAG_AUDIO_SLICE: u8 = 0x01;
/// Control flag bit 0: byte-level fragmentation active (`frag_offset` follows common header).
pub const FLAG_CTRL_FRAG: u8 = 0x01;
/// Control flag bit 1: 802.1Q VLAN TCI (`u16 LE`) present after `src_mac`.
pub const FLAG_CTRL_VLAN: u8 = 0x02;
/// Keepalive / PMTU flag bit 0: 0 = request/ping, 1 = ack/pong.
pub const FLAG_IS_REPLY: u8 = 0x01;

/// Exact constant prefix of a standard SoundGrid `stream.audio` header (`bytes[0..14]`).
/// `01 05` (proto_ver), `03 00` (ctx=3), `01 10` (svc_ver), `01 00` (src_port),
/// `01 00` (dst_port), `00` (opcode=0), `00` (msgclass=0), `00 00` (reserved).
const SG_AUDIO_PREFIX_14: [u8; 14] = [
    0x01, 0x05, 0x03, 0x00, 0x01, 0x10, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    AudioCompact = 0,
    AudioFull = 1,
    FlowDef = 2,
    FlowNack = 3,
    CtrlRaw = 4,
    Keepalive = 5,
    PmtuProbe = 6,
}

impl MsgType {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::AudioCompact),
            1 => Some(Self::AudioFull),
            2 => Some(Self::FlowDef),
            3 => Some(Self::FlowNack),
            4 => Some(Self::CtrlRaw),
            5 => Some(Self::Keepalive),
            6 => Some(Self::PmtuProbe),
            _ => None,
        }
    }
}

/// Flow-invariant 20-byte audio routing tuple (+ channel count).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowTuple {
    pub dst_mac: Mac,
    pub src_mac: Mac,
    pub config_token: u32,
    pub fpp: u16,
    pub stream_id: u16,
    pub total_ch: u8,
}

/// Optional channel-aligned slice metadata when an audio frame exceeds `effective_udp_mtu`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioSliceMeta {
    pub ch_offset: u8,
    pub total_ch: u8,
}

/// Decoded SG-UDP v1 packet view (zero-copy).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Packet<'a> {
    AudioCompact {
        flow_id: u16,
        sample_time: u32,
        nch_in_pkt: u8,
        slice: Option<AudioSliceMeta>,
        samples: &'a [u8],
    },
    AudioFull {
        flow_id: u16,
        sample_time: u32,
        tuple: FlowTuple,
        nch_in_pkt: u8,
        slice: Option<AudioSliceMeta>,
        samples: &'a [u8],
    },
    FlowDef {
        flow_id: u16,
        tuple: FlowTuple,
    },
    FlowNack {
        flow_id: u16,
    },
    CtrlRaw {
        ctrl_seq: u16,
        dst_mac: Mac,
        src_mac: Mac,
        vlan_tci: Option<u16>,
        payload: &'a [u8],
    },
    CtrlFrag {
        ctrl_seq: u16,
        has_vlan: bool,
        total_frags: u8,
        frag_idx: u8,
        frag_offset: u16,
        chunk: &'a [u8],
    },
    Keepalive {
        is_pong: bool,
        boot_epoch: u8,
        ping_seq: u16,
        tx_mono_us: u64,
        rx_mtu_cap: u16,
    },
    PmtuProbe {
        is_ack: bool,
        probe_id: u8,
        probe_udp_len: u16,
    },
}

/// Parsed compressible SoundGrid `stream.audio` Ethernet frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompressibleAudio<'a> {
    pub tuple: FlowTuple,
    pub sample_time: u32,
    /// Tight sample bytes (`4 * fpp * total_ch`), excluding Ethernet minimum-frame zero padding.
    pub samples: &'a [u8],
}

#[inline]
const fn pack_vtf(msg_type: MsgType, flags: u8) -> u8 {
    ((PROTO_VER_V1 & 0x03) << 6) | (((msg_type as u8) & 0x07) << 3) | (flags & 0x07)
}

#[inline]
const fn unpack_vtf(b: u8) -> Option<(MsgType, u8)> {
    let ver = b >> 6;
    if ver != PROTO_VER_V1 {
        return None;
    }
    let mt = match MsgType::from_u8((b >> 3) & 0x07) {
        Some(m) => m,
        None => return None,
    };
    Some((mt, b & 0x07))
}

#[inline]
pub const fn make_flow_id(boot_epoch: u8, index_12bit: u16) -> u16 {
    (((boot_epoch & 0x0F) as u16) << 12) | (index_12bit & 0x0FFF)
}

#[inline]
pub const fn flow_id_epoch(flow_id: u16) -> u8 {
    (flow_id >> 12) as u8
}

/// Inspect a raw Ethernet II frame and return `Some(CompressibleAudio)` if it is a standard
/// SoundGrid `stream.audio` frame with zero reserved header bytes (`[12..14]` & `[18..26]`)
/// eligible for 8-byte semantic header compression.
///
/// Non-standard audio frames (e.g. non-zero reserved fields or VLAN-tagged audio) return `None`
/// and seamlessly fall back to lossless `CTRL_RAW` passthrough.
pub fn parse_compressible_sg_audio(eth_raw: &[u8]) -> Option<CompressibleAudio<'_>> {
    if eth_raw.len() < ETH_HEADER_LEN + AUDIO_HEADER_LEN {
        return None;
    }
    // Audio frames never carry 802.1Q; if one does, fall back to CTRL_RAW.
    let eth_type = u16::from_be_bytes([eth_raw[12], eth_raw[13]]);
    if eth_type != ETH_TYPE_SOUNDGRID {
        return None;
    }
    let payload = &eth_raw[ETH_HEADER_LEN..];
    if payload[..14] != SG_AUDIO_PREFIX_14 {
        return None;
    }
    // Verify reserved bytes [18..26] are all zero to guarantee lossless reconstruction.
    if payload[18..26] != [0u8; 8] {
        return None;
    }

    let config_token = u32::from_le_bytes([payload[14], payload[15], payload[16], payload[17]]);
    let sample_time = u32::from_le_bytes([payload[26], payload[27], payload[28], payload[29]]);
    let fpp = u16::from_le_bytes([payload[30], payload[31]]);
    let stream_id = u16::from_le_bytes([payload[32], payload[33]]);
    if fpp == 0 {
        return None;
    }

    let ch_bytes = usize::from(fpp).checked_mul(4)?;
    let raw_tail = &payload[AUDIO_HEADER_LEN..];
    let nch = raw_tail.len() / ch_bytes;
    if nch > MAX_CHANNELS_PER_FRAME {
        return None;
    }
    let sample_bytes = nch.checked_mul(ch_bytes)?;
    // If trailing bytes beyond `sample_bytes` exist, allow them ONLY when frame was Ethernet
    // minimum-length padded (<= 60 B total) and all pad bytes are 0.
    let trailing = &raw_tail[sample_bytes..];
    if !trailing.is_empty() {
        if eth_raw.len() > MIN_ETH_FRAME_LEN || trailing.iter().any(|&b| b != 0) {
            return None;
        }
    }

    let dst_mac = Mac([
        eth_raw[0], eth_raw[1], eth_raw[2], eth_raw[3], eth_raw[4], eth_raw[5],
    ]);
    let src_mac = Mac([
        eth_raw[6], eth_raw[7], eth_raw[8], eth_raw[9], eth_raw[10], eth_raw[11],
    ]);

    Some(CompressibleAudio {
        tuple: FlowTuple {
            dst_mac,
            src_mac,
            config_token,
            fpp,
            stream_id,
            total_ch: nch as u8,
        },
        sample_time,
        samples: &raw_tail[..sample_bytes],
    })
}

/// Check whether an Ethernet II frame carries SoundGrid (`0x8908` or `0x8100 + 0x8908`).
#[inline]
pub fn is_soundgrid_eth(eth_raw: &[u8]) -> bool {
    if eth_raw.len() < ETH_HEADER_LEN {
        return false;
    }
    let et = u16::from_be_bytes([eth_raw[12], eth_raw[13]]);
    if et == ETH_TYPE_SOUNDGRID {
        return true;
    }
    if et == ETH_TYPE_VLAN && eth_raw.len() >= 18 {
        return u16::from_be_bytes([eth_raw[16], eth_raw[17]]) == ETH_TYPE_SOUNDGRID;
    }
    false
}

/// Copy `float32 LE` sample bytes while zeroing `NaN / ±Inf` (never hard-clipping).
/// Returns number of non-finite samples scrubbed.
#[inline]
pub fn copy_samples_sanitize_nan(src: &[u8], dst: &mut [u8]) -> u64 {
    let mut scrubbed = 0u64;
    for (s, d) in src.chunks_exact(4).zip(dst.chunks_exact_mut(4)) {
        let bits = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
        if (bits & 0x7F80_0000) == 0x7F80_0000 {
            d.copy_from_slice(&0u32.to_le_bytes());
            scrubbed += 1;
        } else {
            d.copy_from_slice(s);
        }
    }
    scrubbed
}

fn write_flow_tuple(tuple: &FlowTuple, dst: &mut [u8]) {
    dst[0..6].copy_from_slice(&tuple.dst_mac.0);
    dst[6..12].copy_from_slice(&tuple.src_mac.0);
    dst[12..16].copy_from_slice(&tuple.config_token.to_le_bytes());
    dst[16..18].copy_from_slice(&tuple.fpp.to_le_bytes());
    dst[18..20].copy_from_slice(&tuple.stream_id.to_le_bytes());
}

fn read_flow_tuple(src: &[u8], total_ch: u8) -> FlowTuple {
    FlowTuple {
        dst_mac: Mac([src[0], src[1], src[2], src[3], src[4], src[5]]),
        src_mac: Mac([src[6], src[7], src[8], src[9], src[10], src[11]]),
        config_token: u32::from_le_bytes([src[12], src[13], src[14], src[15]]),
        fpp: u16::from_le_bytes([src[16], src[17]]),
        stream_id: u16::from_le_bytes([src[18], src[19]]),
        total_ch,
    }
}

/// Encode `AUDIO_COMPACT` (8 B header, or 10 B when `slice.is_some()`).
pub fn encode_audio_compact(
    flow_id: u16,
    sample_time: u32,
    nch_in_pkt: u8,
    slice: Option<AudioSliceMeta>,
    samples: &[u8],
    sanitize_nan: bool,
    out: &mut [u8],
) -> Option<(usize, u64)> {
    let hdr_len = if slice.is_some() {
        AUDIO_COMPACT_SLICE_HDR_LEN
    } else {
        AUDIO_COMPACT_HDR_LEN
    };
    let total = hdr_len.checked_add(samples.len())?;
    if total > out.len() {
        return None;
    }
    let flags = if slice.is_some() { FLAG_AUDIO_SLICE } else { 0 };
    out[0] = pack_vtf(MsgType::AudioCompact, flags);
    out[1] = nch_in_pkt;
    out[2..4].copy_from_slice(&flow_id.to_le_bytes());
    out[4..8].copy_from_slice(&sample_time.to_le_bytes());
    if let Some(sm) = slice {
        out[8] = sm.ch_offset;
        out[9] = sm.total_ch;
    }
    let scrubbed = if sanitize_nan {
        copy_samples_sanitize_nan(samples, &mut out[hdr_len..total])
    } else {
        out[hdr_len..total].copy_from_slice(samples);
        0
    };
    Some((total, scrubbed))
}

/// Encode `AUDIO_FULL` (28 B header, or 30 B when `slice.is_some()`).
pub fn encode_audio_full(
    flow_id: u16,
    sample_time: u32,
    tuple: &FlowTuple,
    nch_in_pkt: u8,
    slice: Option<AudioSliceMeta>,
    samples: &[u8],
    sanitize_nan: bool,
    out: &mut [u8],
) -> Option<(usize, u64)> {
    let hdr_len = if slice.is_some() {
        AUDIO_FULL_SLICE_HDR_LEN
    } else {
        AUDIO_FULL_HDR_LEN
    };
    let total = hdr_len.checked_add(samples.len())?;
    if total > out.len() {
        return None;
    }
    let flags = if slice.is_some() { FLAG_AUDIO_SLICE } else { 0 };
    out[0] = pack_vtf(MsgType::AudioFull, flags);
    out[1] = nch_in_pkt;
    out[2..4].copy_from_slice(&flow_id.to_le_bytes());
    out[4..8].copy_from_slice(&sample_time.to_le_bytes());
    write_flow_tuple(tuple, &mut out[8..28]);
    if let Some(sm) = slice {
        out[28] = sm.ch_offset;
        out[29] = sm.total_ch;
    }
    let scrubbed = if sanitize_nan {
        copy_samples_sanitize_nan(samples, &mut out[hdr_len..total])
    } else {
        out[hdr_len..total].copy_from_slice(samples);
        0
    };
    Some((total, scrubbed))
}

/// Encode `FLOW_DEF` (28 B).
pub fn encode_flow_def(flow_id: u16, tuple: &FlowTuple, out: &mut [u8]) -> Option<usize> {
    if out.len() < FLOW_DEF_LEN {
        return None;
    }
    out[0] = pack_vtf(MsgType::FlowDef, 0);
    out[1] = tuple.total_ch;
    out[2..4].copy_from_slice(&flow_id.to_le_bytes());
    out[4..8].copy_from_slice(&0u32.to_le_bytes());
    write_flow_tuple(tuple, &mut out[8..28]);
    Some(FLOW_DEF_LEN)
}

/// Encode `FLOW_NACK` (4 B).
pub fn encode_flow_nack(flow_id: u16, out: &mut [u8]) -> Option<usize> {
    if out.len() < FLOW_NACK_LEN {
        return None;
    }
    out[0] = pack_vtf(MsgType::FlowNack, 0);
    out[1] = 0;
    out[2..4].copy_from_slice(&flow_id.to_le_bytes());
    Some(FLOW_NACK_LEN)
}

/// Encode an unfragmented `CTRL_RAW` packet (16 B header, or 18 B with VLAN).
pub fn encode_ctrl_raw(
    ctrl_seq: u16,
    dst_mac: Mac,
    src_mac: Mac,
    vlan_tci: Option<u16>,
    sg_payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let hdr_len = if vlan_tci.is_some() {
        CTRL_RAW_UNFRAG_HDR_LEN + 2
    } else {
        CTRL_RAW_UNFRAG_HDR_LEN
    };
    let total = hdr_len.checked_add(sg_payload.len())?;
    if total > out.len() {
        return None;
    }
    let flags = if vlan_tci.is_some() { FLAG_CTRL_VLAN } else { 0 };
    out[0] = pack_vtf(MsgType::CtrlRaw, flags);
    out[1] = 0;
    out[2..4].copy_from_slice(&ctrl_seq.to_le_bytes());
    out[4..10].copy_from_slice(&dst_mac.0);
    out[10..16].copy_from_slice(&src_mac.0);
    if let Some(tci) = vlan_tci {
        out[16..18].copy_from_slice(&tci.to_le_bytes());
    }
    out[hdr_len..total].copy_from_slice(sg_payload);
    Some(total)
}

/// Encode one fragment of a fragmented `CTRL_RAW` packet (6 B header + chunk).
///
/// The logical body being fragmented is `[dst_mac(6) | src_mac(6) | opt vlan_tci_le(2) | sg_payload]`.
pub fn encode_ctrl_frag(
    ctrl_seq: u16,
    has_vlan: bool,
    total_frags: u8,
    frag_idx: u8,
    frag_offset: u16,
    chunk: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    if !(2..=15).contains(&total_frags) || frag_idx >= total_frags {
        return None;
    }
    let total = CTRL_RAW_FRAG_HDR_LEN.checked_add(chunk.len())?;
    if total > out.len() {
        return None;
    }
    let flags = FLAG_CTRL_FRAG | if has_vlan { FLAG_CTRL_VLAN } else { 0 };
    out[0] = pack_vtf(MsgType::CtrlRaw, flags);
    out[1] = ((total_frags & 0x0F) << 4) | (frag_idx & 0x0F);
    out[2..4].copy_from_slice(&ctrl_seq.to_le_bytes());
    out[4..6].copy_from_slice(&frag_offset.to_le_bytes());
    out[6..total].copy_from_slice(chunk);
    Some(total)
}

/// Encode `KEEPALIVE` Ping or Pong (14 B).
pub fn encode_keepalive(
    is_pong: bool,
    boot_epoch: u8,
    ping_seq: u16,
    tx_mono_us: u64,
    rx_mtu_cap: u16,
    out: &mut [u8],
) -> Option<usize> {
    if out.len() < KEEPALIVE_LEN {
        return None;
    }
    out[0] = pack_vtf(MsgType::Keepalive, if is_pong { FLAG_IS_REPLY } else { 0 });
    out[1] = boot_epoch & 0x0F;
    out[2..4].copy_from_slice(&ping_seq.to_le_bytes());
    out[4..12].copy_from_slice(&tx_mono_us.to_le_bytes());
    out[12..14].copy_from_slice(&rx_mtu_cap.to_le_bytes());
    Some(KEEPALIVE_LEN)
}

/// Encode `PMTU_PROBE` request (padded to `probe_udp_len`) or ACK (4 B).
pub fn encode_pmtu_probe(
    is_ack: bool,
    probe_id: u8,
    probe_udp_len: u16,
    out: &mut [u8],
) -> Option<usize> {
    let len = if is_ack {
        PMTU_PROBE_HDR_LEN
    } else {
        usize::from(probe_udp_len)
    };
    if len < PMTU_PROBE_HDR_LEN || len > out.len() {
        return None;
    }
    out[0] = pack_vtf(MsgType::PmtuProbe, if is_ack { FLAG_IS_REPLY } else { 0 });
    out[1] = probe_id;
    out[2..4].copy_from_slice(&probe_udp_len.to_le_bytes());
    if !is_ack && len > PMTU_PROBE_HDR_LEN {
        out[PMTU_PROBE_HDR_LEN..len].fill(0);
    }
    Some(len)
}

/// Decode any SG-UDP v1 datagram without heap allocation.
pub fn decode_packet(buf: &[u8]) -> Option<Packet<'_>> {
    if buf.len() < COMMON_HDR_LEN {
        return None;
    }
    let (msg_type, flags) = unpack_vtf(buf[0])?;
    let aux = buf[1];
    let id_or_seq = u16::from_le_bytes([buf[2], buf[3]]);

    match msg_type {
        MsgType::AudioCompact => {
            if buf.len() < AUDIO_COMPACT_HDR_LEN {
                return None;
            }
            let sample_time = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            if (flags & FLAG_AUDIO_SLICE) != 0 {
                if buf.len() < AUDIO_COMPACT_SLICE_HDR_LEN {
                    return None;
                }
                let sm = AudioSliceMeta {
                    ch_offset: buf[8],
                    total_ch: buf[9],
                };
                Some(Packet::AudioCompact {
                    flow_id: id_or_seq,
                    sample_time,
                    nch_in_pkt: aux,
                    slice: Some(sm),
                    samples: &buf[AUDIO_COMPACT_SLICE_HDR_LEN..],
                })
            } else {
                Some(Packet::AudioCompact {
                    flow_id: id_or_seq,
                    sample_time,
                    nch_in_pkt: aux,
                    slice: None,
                    samples: &buf[AUDIO_COMPACT_HDR_LEN..],
                })
            }
        }
        MsgType::AudioFull => {
            if buf.len() < AUDIO_FULL_HDR_LEN {
                return None;
            }
            let sample_time = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            if (flags & FLAG_AUDIO_SLICE) != 0 {
                if buf.len() < AUDIO_FULL_SLICE_HDR_LEN {
                    return None;
                }
                let sm = AudioSliceMeta {
                    ch_offset: buf[28],
                    total_ch: buf[29],
                };
                let tuple = read_flow_tuple(&buf[8..28], sm.total_ch);
                Some(Packet::AudioFull {
                    flow_id: id_or_seq,
                    sample_time,
                    tuple,
                    nch_in_pkt: aux,
                    slice: Some(sm),
                    samples: &buf[AUDIO_FULL_SLICE_HDR_LEN..],
                })
            } else {
                let tuple = read_flow_tuple(&buf[8..28], aux);
                Some(Packet::AudioFull {
                    flow_id: id_or_seq,
                    sample_time,
                    tuple,
                    nch_in_pkt: aux,
                    slice: None,
                    samples: &buf[AUDIO_FULL_HDR_LEN..],
                })
            }
        }
        MsgType::FlowDef => {
            if buf.len() < FLOW_DEF_LEN {
                return None;
            }
            let tuple = read_flow_tuple(&buf[8..28], aux);
            Some(Packet::FlowDef {
                flow_id: id_or_seq,
                tuple,
            })
        }
        MsgType::FlowNack => Some(Packet::FlowNack { flow_id: id_or_seq }),
        MsgType::CtrlRaw => {
            let has_vlan = (flags & FLAG_CTRL_VLAN) != 0;
            if (flags & FLAG_CTRL_FRAG) != 0 {
                if buf.len() < CTRL_RAW_FRAG_HDR_LEN {
                    return None;
                }
                let total_frags = aux >> 4;
                let frag_idx = aux & 0x0F;
                if !(2..=15).contains(&total_frags) || frag_idx >= total_frags {
                    return None;
                }
                let frag_offset = u16::from_le_bytes([buf[4], buf[5]]);
                Some(Packet::CtrlFrag {
                    ctrl_seq: id_or_seq,
                    has_vlan,
                    total_frags,
                    frag_idx,
                    frag_offset,
                    chunk: &buf[CTRL_RAW_FRAG_HDR_LEN..],
                })
            } else {
                let hdr_len = if has_vlan {
                    CTRL_RAW_UNFRAG_HDR_LEN + 2
                } else {
                    CTRL_RAW_UNFRAG_HDR_LEN
                };
                if buf.len() < hdr_len {
                    return None;
                }
                let dst_mac = Mac([buf[4], buf[5], buf[6], buf[7], buf[8], buf[9]]);
                let src_mac = Mac([buf[10], buf[11], buf[12], buf[13], buf[14], buf[15]]);
                let vlan_tci = if has_vlan {
                    Some(u16::from_le_bytes([buf[16], buf[17]]))
                } else {
                    None
                };
                Some(Packet::CtrlRaw {
                    ctrl_seq: id_or_seq,
                    dst_mac,
                    src_mac,
                    vlan_tci,
                    payload: &buf[hdr_len..],
                })
            }
        }
        MsgType::Keepalive => {
            if buf.len() < KEEPALIVE_LEN {
                return None;
            }
            Some(Packet::Keepalive {
                is_pong: (flags & FLAG_IS_REPLY) != 0,
                boot_epoch: aux & 0x0F,
                ping_seq: id_or_seq,
                tx_mono_us: u64::from_le_bytes([
                    buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
                ]),
                rx_mtu_cap: u16::from_le_bytes([buf[12], buf[13]]),
            })
        }
        MsgType::PmtuProbe => {
            let is_ack = (flags & FLAG_IS_REPLY) != 0;
            if !is_ack && buf.len() < usize::from(id_or_seq) {
                return None;
            }
            Some(Packet::PmtuProbe {
                is_ack,
                probe_id: aux,
                probe_udp_len: id_or_seq,
            })
        }
    }
}

/// Reconstruct a complete bit-identical SoundGrid `stream.audio` Ethernet II frame
/// (padded to `>= 60` bytes for `0ch clock-only`).
pub fn reconstruct_audio_eth(
    tuple: &FlowTuple,
    sample_time: u32,
    samples: &[u8],
    out_eth: &mut [u8],
) -> Option<usize> {
    let raw_len = ETH_HEADER_LEN
        .checked_add(AUDIO_HEADER_LEN)?
        .checked_add(samples.len())?;
    let total_len = raw_len.max(MIN_ETH_FRAME_LEN);
    if total_len > out_eth.len() {
        return None;
    }

    out_eth[0..6].copy_from_slice(&tuple.dst_mac.0);
    out_eth[6..12].copy_from_slice(&tuple.src_mac.0);
    out_eth[12..14].copy_from_slice(&ETH_TYPE_SOUNDGRID.to_be_bytes());
    let hdr = AudioPacketHeader {
        config_token: tuple.config_token,
        sample_time,
        fpp: tuple.fpp,
        stream_id: tuple.stream_id,
    };
    // Write 34-byte SG audio header directly after Ethernet header.
    let p = &mut out_eth[ETH_HEADER_LEN..ETH_HEADER_LEN + AUDIO_HEADER_LEN];
    p[..14].copy_from_slice(&SG_AUDIO_PREFIX_14);
    p[14..18].copy_from_slice(&hdr.config_token.to_le_bytes());
    p[18..26].fill(0);
    p[26..30].copy_from_slice(&hdr.sample_time.to_le_bytes());
    p[30..32].copy_from_slice(&hdr.fpp.to_le_bytes());
    p[32..34].copy_from_slice(&hdr.stream_id.to_le_bytes());

    let sample_start = ETH_HEADER_LEN + AUDIO_HEADER_LEN;
    out_eth[sample_start..raw_len].copy_from_slice(samples);
    if total_len > raw_len {
        out_eth[raw_len..total_len].fill(0);
    }
    debug_assert!(audio::parse_audio_packet(&out_eth[ETH_HEADER_LEN..total_len]).is_some());
    Some(total_len)
}

/// Reconstruct a complete SoundGrid control/beacon Ethernet II frame (preserving optional 802.1Q).
pub fn reconstruct_ctrl_eth(
    dst_mac: Mac,
    src_mac: Mac,
    vlan_tci: Option<u16>,
    sg_payload: &[u8],
    out_eth: &mut [u8],
) -> Option<usize> {
    eth::encode_eth_frame(src_mac, dst_mac, vlan_tci, sg_payload, out_eth)
}
