//! SoundGrid `Service 2, op = 0x16` (`iobox_node_tunnel_get`) protocol helpers,
//! common Waves SPI-over-Tunnel codec, and unified [`IoControlBackend`] abstraction.

use crate::header::STATUS_TUNNEL_UNSUPPORTED;

/// Standard `iobox_node_tunnel_get` (`Service 2, op = 0x16`) `access_flags` values.
pub const TUNNEL_FLAG_READ: u16 = 0x0001;
pub const TUNNEL_FLAG_METER: u16 = 0x0004;
pub const TUNNEL_FLAG_FALLBACK_TABLE: u16 = 0x0006;
pub const TUNNEL_FLAG_WRITE: u16 = 0x0008;

/// Decoded `Service 2, op = 0x16` (`iobox_node_tunnel_get`) request slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunnelRequest<'a> {
    pub property_id: u32,
    pub flags: u16,
    pub data: &'a [u8],
}

/// Dispatch result for a `Service 2, op = 0x16` (`iobox_node_tunnel_get`) handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelResult {
    /// Request handled; `usize` payload bytes written into `reply` (`STATUS_OK`).
    Handled(usize),
    /// Recognized endpoint rejected the flag or payload; emit this non-zero status with `len = 0`.
    Error(u32),
    /// Property ID does not belong to this handler; continue fallback lookup.
    Unhandled,
}

/// Data-driven FPGA tunnel endpoint specification embedded in [`crate::node::HardwareProfile`].
///
/// Covers all pure-digital SoundGrid FPGA endpoints without per-model boilerplate:
/// - `flags == TUNNEL_FLAG_READ (1)`: returns 4-byte LE `protocol_version` (`1` or `2`).
/// - `flags == TUNNEL_FLAG_FALLBACK_TABLE (6)` (when `echo_fallback_table == true`): echoes the
///   12/16-byte clock fallback priority table verbatim.
/// - Any other flag on `prop_id`: returns [`TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED)`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FpgaTunnelSpec {
    pub prop_id: u32,
    pub protocol_version: u32,
    pub echo_fallback_table: bool,
}

impl FpgaTunnelSpec {
    /// Standard Waves Tunnel v1 FPGA endpoint (`flags=1 -> 1`, optional `flags=6` fallback echo).
    pub const fn v1(prop_id: u32, echo_fallback_table: bool) -> Self {
        Self {
            prop_id,
            protocol_version: 1,
            echo_fallback_table,
        }
    }

    /// Standard Waves Tunnel v2 FPGA endpoint (`flags=1 -> 2`, e.g. DiGiGrid IOC/IOX/IOS).
    pub const fn v2(prop_id: u32, echo_fallback_table: bool) -> Self {
        Self {
            prop_id,
            protocol_version: 2,
            echo_fallback_table,
        }
    }

    /// Attempt to answer a [`TunnelRequest`] for this FPGA tunnel endpoint.
    pub fn handle(&self, req: &TunnelRequest<'_>, reply: &mut [u8]) -> TunnelResult {
        if req.property_id != self.prop_id {
            return TunnelResult::Unhandled;
        }
        match req.flags {
            TUNNEL_FLAG_READ => {
                if reply.len() < 4 {
                    return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
                }
                reply[..4].copy_from_slice(&self.protocol_version.to_le_bytes());
                TunnelResult::Handled(4)
            }
            TUNNEL_FLAG_FALLBACK_TABLE if self.echo_fallback_table => {
                if req.data.is_empty() || req.data.len() > reply.len() {
                    return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
                }
                reply[..req.data.len()].copy_from_slice(req.data);
                TunnelResult::Handled(req.data.len())
            }
            _ => TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED),
        }
    }
}

/// Waves `0x03 / 0x02` interleaved SPI-over-Tunnel framing codec.
///
/// Shared across `DSPro StageGrid 4000/1000` (variable-length `2*N + 6`),
/// `DiGiGrid IOC/IOX/IOS` (fixed 20 B), `SoundStudio STG` (fixed 52 B), and `IONIC` (fixed 68 B).
pub mod waves_spi {
    pub const SYNC_SOF: u8 = 0x03;
    pub const SYNC_CONT: u8 = 0x02;

    /// Compute the 8-bit sum of all odd-indexed data bytes before the trailing checksum byte.
    ///
    /// For a valid frame of even length `L >= 4`, sums `frame[1] + frame[3] + ... + frame[L - 3]`.
    #[inline]
    pub fn checksum_odd(frame: &[u8]) -> u8 {
        if frame.len() < 4 || !frame.len().is_multiple_of(2) {
            return 0;
        }
        let mut sum = 0u8;
        let mut i = 1;
        while i + 2 < frame.len() {
            sum = sum.wrapping_add(frame[i]);
            i += 2;
        }
        sum
    }

    /// Validate `0x03 / 0x02` interleaved sync framing and trailing odd-byte checksum.
    #[inline]
    pub fn validate(frame: &[u8]) -> bool {
        if frame.len() < 6 || !frame.len().is_multiple_of(2) {
            return false;
        }
        if frame[0] != SYNC_SOF {
            return false;
        }
        let mut i = 2;
        while i < frame.len() {
            if frame[i] != SYNC_CONT {
                return false;
            }
            i += 2;
        }
        frame[frame.len() - 1] == checksum_odd(frame)
    }

    /// Decode a variable-length `2*N + 6` Waves SPI frame (DSPro StageGrid layout).
    ///
    /// Wire layout:
    /// `[0x03, hdr, 0x02, cmd, 0x02, payload[0], ..., 0x02, payload[N-1], 0x02, checksum]`.
    /// Returns `(hdr, cmd, payload_len)` having written `payload[..payload_len]` into `out_payload`.
    pub fn decode_var(frame: &[u8], out_payload: &mut [u8]) -> Option<(u8, u8, usize)> {
        if !validate(frame) {
            return None;
        }
        let payload_len = (frame.len() - 6) / 2;
        if payload_len > out_payload.len() {
            return None;
        }
        let hdr = frame[1];
        let cmd = frame[3];
        for (idx, dst) in out_payload[..payload_len].iter_mut().enumerate() {
            *dst = frame[5 + idx * 2];
        }
        Some((hdr, cmd, payload_len))
    }

    /// Encode a variable-length `2*N + 6` Waves SPI frame (DSPro StageGrid layout).
    ///
    /// Returns the total encoded byte count (`payload.len() * 2 + 6`).
    pub fn encode_var(hdr: u8, cmd: u8, payload: &[u8], out: &mut [u8]) -> Option<usize> {
        let total = payload.len() * 2 + 6;
        if out.len() < total {
            return None;
        }
        out[0] = SYNC_SOF;
        out[1] = hdr;
        out[2] = SYNC_CONT;
        out[3] = cmd;
        let mut sum = hdr.wrapping_add(cmd);
        for (idx, &b) in payload.iter().enumerate() {
            let off = 4 + idx * 2;
            out[off] = SYNC_CONT;
            out[off + 1] = b;
            sum = sum.wrapping_add(b);
        }
        out[total - 2] = SYNC_CONT;
        out[total - 1] = sum;
        Some(total)
    }

    /// Decode a fixed-length interleaved Waves SPI frame (DiGiGrid IOC 20B / STG 52B / IONIC 68B).
    ///
    /// Wire layout:
    /// `[0x03, cmd, 0x02, data[0], 0x02, data[1], ..., 0x02, data[N-1], 0x02, checksum]`.
    /// Returns `(cmd, data_len)` having written `data[..data_len]` into `out_data`.
    pub fn decode_fixed(frame: &[u8], out_data: &mut [u8]) -> Option<(u8, usize)> {
        if !validate(frame) {
            return None;
        }
        let data_len = (frame.len() - 4) / 2;
        if data_len > out_data.len() {
            return None;
        }
        let cmd = frame[1];
        for (idx, dst) in out_data[..data_len].iter_mut().enumerate() {
            *dst = frame[3 + idx * 2];
        }
        Some((cmd, data_len))
    }

    /// Encode a fixed-length interleaved Waves SPI frame (DiGiGrid IOC 20B / STG 52B / IONIC 68B).
    ///
    /// Wire layout:
    /// `[0x03, cmd, 0x02, data[0], 0x02, data[1], ..., 0x02, data[N-1], 0x02, checksum]`.
    /// Returns the total encoded byte count (`data.len() * 2 + 4`).
    pub fn encode_fixed(cmd: u8, data: &[u8], out: &mut [u8]) -> Option<usize> {
        let total = data.len() * 2 + 4;
        if out.len() < total {
            return None;
        }
        out[0] = SYNC_SOF;
        out[1] = cmd;
        let mut sum = cmd;
        for (idx, &b) in data.iter().enumerate() {
            let off = 2 + idx * 2;
            out[off] = SYNC_CONT;
            out[off + 1] = b;
            sum = sum.wrapping_add(b);
        }
        out[total - 2] = SYNC_CONT;
        out[total - 1] = sum;
        Some(total)
    }
}

/// Standardized analog output headroom / operating level across SoundGrid stageboxes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputHeadroom {
    /// `+18 dBu` (Tactus Stage, STG/IONIC)
    Plus18Dbu,
    /// `+24 dBu` (Tactus Stage, STG/IONIC)
    Plus24Dbu,
    /// Consumer `-10 dBV` (DiGiGrid IOC/IOX/IOS)
    ConsumerLine,
    /// Pro `+4 dBu` (DiGiGrid IOC/IOX/IOS)
    ProLine,
}

/// Hardware-agnostic preamp and I/O control command emitted by any [`crate::device::SoundGridDevice`].
///
/// Decouples SoundGrid wire encodings (`Tactus 10B`, `DSPro SPI`, `DiGiGrid IOC SPI`, etc.)
/// from concrete hardware backends (digital stagebox bridges, embedded I2C/SPI codecs, host UI/logger).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoControlCommand {
    /// Set Mic/Line preamp gain in `0.1 dB` fixed-point units (supports both 1 dB and 0.5 dB steps).
    /// `ch` is 0-based physical preamp channel index.
    SetPreampGain { ch: u16, tenth_db: i16 },
    /// Toggle `+48 V` phantom power on 0-based physical input channel `ch`.
    SetPhantom48v { ch: u16, on: bool },
    /// Set analog output headroom / reference level on 0-based physical output channel `ch`.
    SetOutputHeadroom { ch: u16, headroom: OutputHeadroom },
    /// Set peak clip indicator threshold in dBFS (e.g. DSPro `0x08`).
    SetClipLevel { level_db: i8 },
    /// Set peak clip LED hold time mode (e.g. DSPro `0x09`).
    SetClipHoldTime { mode: u8 },
    /// Select external digital clock port / minor clock source (e.g. DSPro `0x0A`, IOC `0x49`).
    SetDigitalClock { port: u8 },
    /// Toggle hardware identify / blink LED (`Service 0, op = 0x08` `point_eth_led_set`).
    SetIdentifyLed { blink: bool },
}

/// Sink and telemetry source for physical hardware I/O backends (AES50, Codec I2C/SPI, debug logger).
pub trait IoControlBackend {
    /// Apply a decoded control command coming from a SoundGrid host controller (e.g. eMotion LV1).
    fn on_command(&mut self, _cmd: IoControlCommand) {}

    /// Return current 24-bit unsigned linear peak amplitude (`0..=0x00FF_FFFF`) for 0-based input `ch`.
    fn input_meter_24bit(&self, _ch: usize) -> u32 {
        0
    }

    /// Return current 24-bit unsigned linear peak amplitude (`0..=0x00FF_FFFF`) for 0-based output `slot`.
    fn output_meter_24bit(&self, _slot: usize) -> u32 {
        0
    }
}

/// Zero-overhead no-op backend for audio-only or pure-digital nodes.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopIoControl;

impl IoControlBackend for NoopIoControl {}
