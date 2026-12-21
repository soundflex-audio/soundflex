//! Waves / DSPro `StageGrid 4000 v2` (32 preamps) & `StageGrid 1000 v2` (8 preamps).
//!
//! Verified against `DSPro SG4000 Control.dll`, `Dspro_sg4k_v2.wfi`, and `Dspro_sg1k_v2.wfi`:
//! - Artix-7 v2 (`HW_V2_SERVICES`, no MIDI Service 6), `64x64 @ 44.1/48/88.2/96 kHz`.
//! - `prop_id = 60 (0x3C)` (FPGA):
//!   - `flags = 1`: 4-byte LE protocol version (`1`).
//!   - `flags = 4`: 16-byte `[in_off, in_cnt, out_off, out_cnt]` request -> contiguous
//!     288-byte reply (`16 B header + 40 input + 28 output` 24-bit peak words, no gap).
//!   - `flags = 6`: 28-byte Clocks Fallback priority table verbatim echo (SG4000 v2).
//! - `prop_id = 59 (0x3B)` (MCU): variable-length `waves_spi` (`2*N + 6`), 6 commands:
//!   `0x8A` version (`1.1.27`), `0x01` Gain (`-4..+60 dB`, 1 dB step), `0x02` 48V,
//!   `0x08` Clip level, `0x09` Clip hold, `0x0A` AES minor clock.
//! - `clock.get_status` (`Service 2, op = 0x12`): 116-byte `IOBoxStatusEx` reply carrying
//!   8 telemetry `(id, value)` pairs (`Power A/B`, temperature, fan, 4 AES pairs).

use soundflex_protocol::control::{FirmwareProfile, StreamCapsProfile};
use soundflex_protocol::device::SoundGridDevice;
use soundflex_protocol::eth::Mac;
use soundflex_protocol::header::{HW_V2_SERVICES, STATUS_TUNNEL_UNSUPPORTED};
use soundflex_protocol::node::{HardwareProfile, NodeProfile};
use soundflex_protocol::tunnel::{
    waves_spi, FpgaTunnelSpec, IoControlBackend, IoControlCommand, TunnelRequest, TunnelResult,
    TUNNEL_FLAG_METER, TUNNEL_FLAG_READ,
};

pub const DSPRO_VENDOR_ID: u16 = 19;
pub const DSPRO_SG4000_V2_DEVICE_ID: u16 = 2;
pub const DSPRO_SG1000_V2_DEVICE_ID: u16 = 3;

pub const DSPRO_MCU_PROP_ID: u32 = 59;
pub const DSPRO_FPGA_PROP_ID: u32 = 60;

pub const DSPRO_CMD_GET_MCU_VERSION: u8 = 0x8A;
pub const DSPRO_CMD_PREAMP_GAIN: u8 = 0x01;
pub const DSPRO_CMD_PHANTOM_48V: u8 = 0x02;
pub const DSPRO_CMD_CLIP_LEVEL: u8 = 0x08;
pub const DSPRO_CMD_CLIP_HOLD: u8 = 0x09;
pub const DSPRO_CMD_AES_CLOCK: u8 = 0x0A;

pub const DSPRO_GAIN_MIN_DB: i8 = -4;
pub const DSPRO_GAIN_MAX_DB: i8 = 60;

pub const DSPRO_METER_MAX_INPUTS: usize = 40;
pub const DSPRO_METER_MAX_OUTPUTS: usize = 28;
/// Full SG4000 v2 meter reply payload (`16 B header + (40 + 28) * 4 B = 288 B`).
pub const DSPRO_METER_REPLY_LEN: usize =
    16 + (DSPRO_METER_MAX_INPUTS + DSPRO_METER_MAX_OUTPUTS) * 4;

/// Default MCU firmware version `1.1.27` (`(major << 24) | (minor << 16) | build_u16` = `0x0101_001B`,
/// wire LE `[0x1B, 0x00, 0x01, 0x01]`; `DSPro SG4000 Control.dll` requires `ver >> 24 == 1`).
pub const DSPRO_DEFAULT_MCU_VERSION_U32: u32 = 0x0101_001B;

/// DSPro StageGrid 4000 v2 FPGA firmware build date string.
pub const DSPRO_SG4000_V2_BUILD_DATE: &[u8] = b"Nov 23 2023, 11:18:22 (xilinx4)";

/// Housekeeping telemetry reported in `clock.get_status` `IOBoxStatusEx` (`id = 1..=8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DsProTelemetry {
    pub power_a: u32,
    pub power_b: u32,
    pub temperature_c: u32,
    /// `0` off, `1` low, `2` high.
    pub fan: u32,
    /// AES pairs 1-2 .. 7-8: `0` no signal, `1` rate mismatch, `2` slip, `3` synced.
    pub aes: [u32; 4],
}

impl DsProTelemetry {
    /// Default healthy panel telemetry (both PSU LEDs green, 35 C, low fan).
    pub const DEFAULT: Self = Self {
        power_a: 1,
        power_b: 1,
        temperature_c: 35,
        fan: 1,
        aes: [0; 4],
    };

    /// Encode the 8 `IOBoxStatusEx` `(id, value)` pairs.
    pub const fn status_ex_pairs(&self) -> [(u32, u32); 8] {
        [
            (1, self.power_a),
            (2, self.power_b),
            (3, self.temperature_c),
            (4, self.fan),
            (5, self.aes[0]),
            (6, self.aes[1]),
            (7, self.aes[2]),
            (8, self.aes[3]),
        ]
    }
}

impl Default for DsProTelemetry {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Simulated DSPro `StageGrid 4000 v2` or `StageGrid 1000 v2` stagebox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DsProStageGrid {
    profile: HardwareProfile,
    preamp_channels: u16,
    mcu_version: u32,
    telemetry: DsProTelemetry,
}

impl DsProStageGrid {
    /// `StageGrid 4000 v2` (`vendor=19, device=2`, 32 Mic preamps / 16 outs, `64x64 @ 44.1-96 kHz`).
    pub const fn sg4000(mac: Mac) -> Self {
        let fw = FirmwareProfile::new(
            [1, 13, 4, 1],
            [17, 25, 48, 0],
            [
                0,
                48,
                DSPRO_VENDOR_ID,
                DSPRO_SG4000_V2_DEVICE_ID,
                0xabcd,
                2,
                DSPRO_VENDOR_ID,
                DSPRO_SG4000_V2_DEVICE_ID,
                1,
            ],
            DSPRO_SG4000_V2_BUILD_DATE,
            true,
        );
        let profile = HardwareProfile::new(
            mac,
            b"Dspro_sg4k ",
            &HW_V2_SERVICES,
            fw,
            StreamCapsProfile::hardware_default(),
            64,
            64,
        )
        .with_fpga_tunnel(FpgaTunnelSpec::v1(DSPRO_FPGA_PROP_ID, true));
        Self {
            profile,
            preamp_channels: 32,
            mcu_version: DSPRO_DEFAULT_MCU_VERSION_U32,
            telemetry: DsProTelemetry::DEFAULT,
        }
    }

    /// `StageGrid 1000 v2` (`vendor=19, device=3`, 8 Mic preamps / 4 outs, `64x64 @ 44.1-96 kHz`).
    pub const fn sg1000(mac: Mac) -> Self {
        let fw = FirmwareProfile::new(
            [1, 13, 4, 1],
            [17, 23, 48, 0],
            [
                0,
                48,
                DSPRO_VENDOR_ID,
                DSPRO_SG1000_V2_DEVICE_ID,
                0xabcd,
                2,
                DSPRO_VENDOR_ID,
                DSPRO_SG1000_V2_DEVICE_ID,
                1,
            ],
            b"Oct 23 2023, 10:32:39 (xilinx4)",
            true,
        );
        let profile = HardwareProfile::new(
            mac,
            b"Dspro_sg1k ",
            &HW_V2_SERVICES,
            fw,
            StreamCapsProfile::hardware_default(),
            64,
            64,
        )
        .with_fpga_tunnel(FpgaTunnelSpec::v1(DSPRO_FPGA_PROP_ID, true));
        Self {
            profile,
            preamp_channels: 8,
            mcu_version: DSPRO_DEFAULT_MCU_VERSION_U32,
            telemetry: DsProTelemetry::DEFAULT,
        }
    }

    pub fn hardware_profile(&self) -> HardwareProfile {
        self.profile
    }

    pub fn hardware_profile_mut(&mut self) -> &mut HardwareProfile {
        &mut self.profile
    }

    pub const fn telemetry(&self) -> &DsProTelemetry {
        &self.telemetry
    }

    pub fn telemetry_mut(&mut self) -> &mut DsProTelemetry {
        &mut self.telemetry
    }
}

fn read_le_u32(data: &[u8], off: usize) -> usize {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize
}

fn handle_fpga_meters(
    data: &[u8],
    backend: &dyn IoControlBackend,
    reply: &mut [u8],
) -> TunnelResult {
    if data.len() < 16 {
        return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
    }
    let in_off = read_le_u32(data, 0);
    let in_cnt = read_le_u32(data, 4).min(DSPRO_METER_MAX_INPUTS);
    let out_off = read_le_u32(data, 8);
    let out_cnt = read_le_u32(data, 12).min(DSPRO_METER_MAX_OUTPUTS);
    let total = 16 + (in_cnt + out_cnt) * 4;
    if reply.len() < total {
        return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
    }
    reply[..16].copy_from_slice(&data[..16]);
    let mut off = 16;
    for i in 0..in_cnt {
        let v = backend.input_meter_24bit(in_off.saturating_add(i));
        reply[off..off + 4].copy_from_slice(&v.to_le_bytes());
        off += 4;
    }
    for i in 0..out_cnt {
        let v = backend.output_meter_24bit(out_off.saturating_add(i));
        reply[off..off + 4].copy_from_slice(&v.to_le_bytes());
        off += 4;
    }
    TunnelResult::Handled(total)
}

impl SoundGridDevice for DsProStageGrid {
    fn profile(&self) -> NodeProfile {
        NodeProfile::HardwareIo(self.profile)
    }

    fn handle_tunnel(
        &mut self,
        req: &TunnelRequest<'_>,
        backend: &mut dyn IoControlBackend,
        reply: &mut [u8],
    ) -> TunnelResult {
        if req.property_id == DSPRO_FPGA_PROP_ID {
            if req.flags == TUNNEL_FLAG_METER {
                return handle_fpga_meters(req.data, backend, reply);
            }
            return TunnelResult::Unhandled;
        }
        if req.property_id != DSPRO_MCU_PROP_ID {
            return TunnelResult::Unhandled;
        }
        if req.flags != TUNNEL_FLAG_READ {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        }
        let mut payload = [0u8; 80];
        let Some((hdr, cmd, n)) = waves_spi::decode_var(req.data, &mut payload) else {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        };

        match cmd {
            DSPRO_CMD_GET_MCU_VERSION => {
                let ver_bytes = self.mcu_version.to_le_bytes();
                match waves_spi::encode_var(hdr, cmd, &ver_bytes, reply) {
                    Some(len) => TunnelResult::Handled(len),
                    None => TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED),
                }
            }
            DSPRO_CMD_PREAMP_GAIN => {
                let pairs = usize::from(hdr).min(n / 2);
                for i in 0..pairs {
                    let ch = u16::from(payload[i * 2]);
                    let gain_db = payload[i * 2 + 1] as i8;
                    if ch < self.preamp_channels
                        && (DSPRO_GAIN_MIN_DB..=DSPRO_GAIN_MAX_DB).contains(&gain_db)
                    {
                        backend.on_command(IoControlCommand::SetPreampGain {
                            ch,
                            tenth_db: i16::from(gain_db) * 10,
                        });
                    }
                }
                if req.data.len() > reply.len() {
                    return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
                }
                reply[..req.data.len()].copy_from_slice(req.data);
                TunnelResult::Handled(req.data.len())
            }
            DSPRO_CMD_PHANTOM_48V => {
                let pairs = usize::from(hdr).min(n / 2);
                for i in 0..pairs {
                    let ch = u16::from(payload[i * 2]);
                    let on = payload[i * 2 + 1] != 0;
                    if ch < self.preamp_channels {
                        backend.on_command(IoControlCommand::SetPhantom48v { ch, on });
                    }
                }
                if req.data.len() > reply.len() {
                    return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
                }
                reply[..req.data.len()].copy_from_slice(req.data);
                TunnelResult::Handled(req.data.len())
            }
            DSPRO_CMD_CLIP_LEVEL => {
                if n >= 1 {
                    backend.on_command(IoControlCommand::SetClipLevel {
                        level_db: payload[0] as i8,
                    });
                }
                if req.data.len() > reply.len() {
                    return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
                }
                reply[..req.data.len()].copy_from_slice(req.data);
                TunnelResult::Handled(req.data.len())
            }
            DSPRO_CMD_CLIP_HOLD => {
                if n >= 1 {
                    backend.on_command(IoControlCommand::SetClipHoldTime { mode: payload[0] });
                }
                if req.data.len() > reply.len() {
                    return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
                }
                reply[..req.data.len()].copy_from_slice(req.data);
                TunnelResult::Handled(req.data.len())
            }
            DSPRO_CMD_AES_CLOCK => {
                if n >= 1 {
                    backend.on_command(IoControlCommand::SetDigitalClock { port: payload[0] });
                }
                if req.data.len() > reply.len() {
                    return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
                }
                reply[..req.data.len()].copy_from_slice(req.data);
                TunnelResult::Handled(req.data.len())
            }
            _ => TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED),
        }
    }

    fn clock_status_ex(&self, out: &mut [(u32, u32)]) -> Option<usize> {
        let pairs = self.telemetry.status_ex_pairs();
        if out.len() < pairs.len() {
            return None;
        }
        out[..pairs.len()].copy_from_slice(&pairs);
        Some(pairs.len())
    }
}

/// Convenience constructor for DSPro `StageGrid 4000 v2`.
pub const fn sg4000(mac: Mac) -> DsProStageGrid {
    DsProStageGrid::sg4000(mac)
}

/// Convenience constructor for DSPro `StageGrid 1000 v2`.
pub const fn sg1000(mac: Mac) -> DsProStageGrid {
    DsProStageGrid::sg1000(mac)
}
