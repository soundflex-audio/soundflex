//! Crest Audio / Peavey `Tactus Stage` (`vendor=3, device=0`) SoundGrid preamp stagebox model.
//!
//! Verified against `PV_SB.wfi` (MicroBlaze BE), `PV_SB_micro.wfi` (Blackfin LDR),
//! `Tactus_Stage_FOH_Control.dll`, and `MixerCoreSG.dll`:
//! - Four-rate `stream.get_caps`: `rx_channels = 22` (physical outputs), `tx_channels = 32` (Mic/Line inputs).
//! - `prop_id = 2` (FPGA): `flags = 1 -> 1`, `flags = 6 -> 12 B fallback echo`, `flags = 4 -> peak meters`.
//! - `prop_id = 1` (Blackfin MCU, 10 B `0x55` frames): `0xFF` version (`55 FF 00 02 00 1B 00 01 01 1E`),
//!   `0x01` Gain (`-8..+60 dB`, 1 dB step), `0x02` Output Headroom (`+18/+24 dBu`), `0x03` 48V Phantom.
//! - Does NOT implement Pad, HPF, Polarity, or Mute.

use soundflex_protocol::control::{FirmwareProfile, StreamCapsProfile};
use soundflex_protocol::device::SoundGridDevice;
use soundflex_protocol::eth::Mac;
use soundflex_protocol::header::{HW_V1_MIDI_SERVICES, STATUS_TUNNEL_UNSUPPORTED};
use soundflex_protocol::node::{HardwareProfile, NodeProfile};
use soundflex_protocol::tunnel::{
    FpgaTunnelSpec, IoControlBackend, IoControlCommand, OutputHeadroom, TunnelRequest,
    TunnelResult, TUNNEL_FLAG_METER, TUNNEL_FLAG_READ,
};

pub const TACTUS_VENDOR_ID: u16 = 3;
pub const TACTUS_STAGE_DEVICE_ID: u16 = 0;

pub const TACTUS_MCU_PROP_ID: u32 = 1;
pub const TACTUS_FPGA_PROP_ID: u32 = 2;

pub const TACTUS_MCU_SOF: u8 = 0x55;
pub const TACTUS_MCU_FRAME_LEN: usize = 10;

pub const TACTUS_CMD_PREAMP_GAIN: u8 = 0x01;
pub const TACTUS_CMD_OUTPUT_HEADROOM: u8 = 0x02;
pub const TACTUS_CMD_PHANTOM_48V: u8 = 0x03;
pub const TACTUS_CMD_GET_MCU_VERSION: u8 = 0xFF;

pub const TACTUS_STAGE_PREAMP_CHANNELS: usize = 32;
pub const TACTUS_STAGE_OUTPUT_CHANNELS: usize = 22;
/// Output meter slots: `0..15` analog, `16..17` phones, `18..19` AES 1L/1R, `20` gap, `21..22` AES 2L/2R.
pub const TACTUS_STAGE_METER_OUT_SLOTS: usize = 23;
/// `16 B header + (32 + 23) * 4 B = 236 B` (safely inside host's 512 B receive buffer).
pub const TACTUS_STAGE_METER_REPLY_LEN: usize =
    16 + (TACTUS_STAGE_PREAMP_CHANNELS + TACTUS_STAGE_METER_OUT_SLOTS) * 4;

pub const TACTUS_GAIN_MIN_DB: i8 = -8;
pub const TACTUS_GAIN_MAX_DB: i8 = 60;
pub const TACTUS_HEADROOM_18_DBU: u8 = 18;
pub const TACTUS_HEADROOM_24_DBU: u8 = 24;

/// Default `PV_SB_micro.wfi` version (`1.1.27`, status byte `0x02`).
pub const TACTUS_DEFAULT_MCU_VERSION: (u8, u8, u16) = (1, 1, 27);
/// Byte 3 emitted by real `PV_SB_micro.wfi` Blackfin SPI0 ISR (`55 FF 00 02 00 1B 00 01 01 1E`).
pub const TACTUS_MCU_VER_HW_FLAG: u8 = 0x02;

/// Compute the 8-bit Tactus MCU checksum (`sum(frame[1..9]) & 0xFF`, excluding `frame[0] = 0x55`).
#[inline]
pub const fn checksum(frame: &[u8; TACTUS_MCU_FRAME_LEN]) -> u8 {
    let mut sum = 0u8;
    let mut i = 1;
    while i < TACTUS_MCU_FRAME_LEN - 1 {
        sum = sum.wrapping_add(frame[i]);
        i += 1;
    }
    sum
}

/// Encode the exact 10-byte Blackfin `PV_SB_micro` version reply.
///
/// For `1.1.27` produces `55 FF 00 02 00 1B 00 01 01 1E` (byte-for-byte verified against `PV_SB_micro.wfi`).
pub const fn encode_mcu_version_reply(
    major: u8,
    minor: u8,
    build: u16,
) -> [u8; TACTUS_MCU_FRAME_LEN] {
    let b = build.to_le_bytes();
    let mut f = [
        TACTUS_MCU_SOF,
        TACTUS_CMD_GET_MCU_VERSION,
        0,
        TACTUS_MCU_VER_HW_FLAG,
        0,
        b[0],
        b[1],
        minor,
        major,
        0,
    ];
    f[9] = checksum(&f);
    f
}

/// Simulated `Tactus Stage` (`vendor=3, device=0`) 32-preamp / 22-output stagebox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TactusStage {
    profile: HardwareProfile,
    mcu_major: u8,
    mcu_minor: u8,
    mcu_build: u16,
}

impl TactusStage {
    pub const fn new(mac: Mac) -> Self {
        let fw = FirmwareProfile::new(
            [1, 13, 4, 1],
            [17, 29, 26, 0],
            [
                0,
                26,
                TACTUS_VENDOR_ID,
                TACTUS_STAGE_DEVICE_ID,
                0xabcd,
                2,
                TACTUS_VENDOR_ID,
                TACTUS_STAGE_DEVICE_ID,
                1,
            ],
            b"Oct 28 2021, 09:10:20 (bs-linux15)",
            true,
        );
        // Verified against `PV_SB.wfi` offset `0x184631`:
        // All 4 rates report `rx_channels = 22` (physical outputs), `tx_channels = 32` (Mic/Line inputs).
        let profile = HardwareProfile::new(
            mac,
            b"Peavey StageBox ",
            &HW_V1_MIDI_SERVICES,
            fw,
            StreamCapsProfile::hardware_default(),
            TACTUS_STAGE_OUTPUT_CHANNELS as u16,
            TACTUS_STAGE_PREAMP_CHANNELS as u16,
        )
        .with_fpga_tunnel(FpgaTunnelSpec::v1(TACTUS_FPGA_PROP_ID, true));

        Self {
            profile,
            mcu_major: TACTUS_DEFAULT_MCU_VERSION.0,
            mcu_minor: TACTUS_DEFAULT_MCU_VERSION.1,
            mcu_build: TACTUS_DEFAULT_MCU_VERSION.2,
        }
    }

    pub fn hardware_profile(&self) -> HardwareProfile {
        self.profile
    }

    pub fn hardware_profile_mut(&mut self) -> &mut HardwareProfile {
        &mut self.profile
    }

    fn handle_mcu(
        &self,
        req: &[u8],
        backend: &mut dyn IoControlBackend,
        reply: &mut [u8],
    ) -> TunnelResult {
        if req.len() != TACTUS_MCU_FRAME_LEN || reply.len() < TACTUS_MCU_FRAME_LEN {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        }
        let mut frame = [0u8; TACTUS_MCU_FRAME_LEN];
        frame.copy_from_slice(req);
        if frame[0] != TACTUS_MCU_SOF || frame[9] != checksum(&frame) {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        }

        match frame[1] {
            TACTUS_CMD_GET_MCU_VERSION => {
                let ver = encode_mcu_version_reply(self.mcu_major, self.mcu_minor, self.mcu_build);
                reply[..TACTUS_MCU_FRAME_LEN].copy_from_slice(&ver);
                TunnelResult::Handled(TACTUS_MCU_FRAME_LEN)
            }
            TACTUS_CMD_PREAMP_GAIN => {
                let hw_ch = frame[2];
                if hw_ch == 0 || usize::from(hw_ch) > TACTUS_STAGE_PREAMP_CHANNELS {
                    return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
                }
                let sensitivity = i16::from_be_bytes([frame[3], frame[4]]);
                let gain_db = 18i16.saturating_sub(sensitivity);
                if gain_db < i16::from(TACTUS_GAIN_MIN_DB)
                    || gain_db > i16::from(TACTUS_GAIN_MAX_DB)
                {
                    return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
                }
                backend.on_command(IoControlCommand::SetPreampGain {
                    ch: u16::from(hw_ch - 1),
                    tenth_db: gain_db * 10,
                });
                reply[..TACTUS_MCU_FRAME_LEN].copy_from_slice(&frame);
                TunnelResult::Handled(TACTUS_MCU_FRAME_LEN)
            }
            TACTUS_CMD_PHANTOM_48V => {
                let hw_ch = frame[2];
                if hw_ch == 0 || usize::from(hw_ch) > TACTUS_STAGE_PREAMP_CHANNELS {
                    return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
                }
                backend.on_command(IoControlCommand::SetPhantom48v {
                    ch: u16::from(hw_ch - 1),
                    on: frame[4] != 0,
                });
                reply[..TACTUS_MCU_FRAME_LEN].copy_from_slice(&frame);
                TunnelResult::Handled(TACTUS_MCU_FRAME_LEN)
            }
            TACTUS_CMD_OUTPUT_HEADROOM => {
                let hw_ch = frame[2];
                if hw_ch == 0 || usize::from(hw_ch) > TACTUS_STAGE_OUTPUT_CHANNELS {
                    return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
                }
                let headroom = match frame[4] {
                    TACTUS_HEADROOM_18_DBU => OutputHeadroom::Plus18Dbu,
                    TACTUS_HEADROOM_24_DBU => OutputHeadroom::Plus24Dbu,
                    _ => return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED),
                };
                backend.on_command(IoControlCommand::SetOutputHeadroom {
                    ch: u16::from(hw_ch - 1),
                    headroom,
                });
                reply[..TACTUS_MCU_FRAME_LEN].copy_from_slice(&frame);
                TunnelResult::Handled(TACTUS_MCU_FRAME_LEN)
            }
            _ => TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED),
        }
    }

    fn write_meters(
        req_data: &[u8],
        backend: &dyn IoControlBackend,
        reply: &mut [u8],
    ) -> TunnelResult {
        if req_data.len() < 16 {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        }
        let in_start = u32::from_le_bytes([req_data[0], req_data[1], req_data[2], req_data[3]]) as usize;
        let in_count = u32::from_le_bytes([req_data[4], req_data[5], req_data[6], req_data[7]]) as usize;
        let out_start = u32::from_le_bytes([req_data[8], req_data[9], req_data[10], req_data[11]]) as usize;
        let out_count_req = u32::from_le_bytes([req_data[12], req_data[13], req_data[14], req_data[15]]) as usize;

        // Standard host full-table poll requests `(0, 32, 0, 22)`; extend output slots to 23 (236 B)
        // so AES 2L/2R (`meter_idx = 21/22` after the slot-20 remapping gap) remain readable in LV1.
        let out_count = if in_start == 0
            && in_count == TACTUS_STAGE_PREAMP_CHANNELS
            && out_start == 0
            && out_count_req == TACTUS_STAGE_OUTPUT_CHANNELS
        {
            TACTUS_STAGE_METER_OUT_SLOTS
        } else {
            out_count_req
        };

        let Some(in_end) = in_start.checked_add(in_count) else {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        };
        let Some(out_end) = out_start.checked_add(out_count) else {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        };
        if in_end > TACTUS_STAGE_PREAMP_CHANNELS || out_end > TACTUS_STAGE_METER_OUT_SLOTS {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        }
        let Some(total_slots) = in_count.checked_add(out_count) else {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        };
        let Some(total_len) = total_slots.checked_mul(4).and_then(|n| n.checked_add(16)) else {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        };
        if reply.len() < total_len {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        }

        reply[..16].fill(0);
        let mut off = 16;
        for ch in in_start..in_end {
            let masked = backend.input_meter_24bit(ch) & 0x00FF_FFFF;
            reply[off..off + 4].copy_from_slice(&masked.to_le_bytes());
            off += 4;
        }
        for slot in out_start..out_end {
            let masked = backend.output_meter_24bit(slot) & 0x00FF_FFFF;
            reply[off..off + 4].copy_from_slice(&masked.to_le_bytes());
            off += 4;
        }
        TunnelResult::Handled(total_len)
    }
}

impl SoundGridDevice for TactusStage {
    fn profile(&self) -> NodeProfile {
        NodeProfile::HardwareIo(self.profile)
    }

    fn handle_tunnel(
        &mut self,
        req: &TunnelRequest<'_>,
        backend: &mut dyn IoControlBackend,
        reply: &mut [u8],
    ) -> TunnelResult {
        match (req.property_id, req.flags) {
            (TACTUS_MCU_PROP_ID, TUNNEL_FLAG_READ) => self.handle_mcu(req.data, backend, reply),
            (TACTUS_MCU_PROP_ID, _) => TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED),
            (TACTUS_FPGA_PROP_ID, TUNNEL_FLAG_METER) => Self::write_meters(req.data, backend, reply),
            _ => TunnelResult::Unhandled, // `prop_id = 2, flags = 1/6` handled natively by `FpgaTunnelSpec`
        }
    }
}

pub const fn stage(mac: Mac) -> TactusStage {
    TactusStage::new(mac)
}
