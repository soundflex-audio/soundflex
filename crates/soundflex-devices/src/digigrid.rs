//! DiGiGrid (`D / M / Q / IOC / IOX / IOS`) and DiGiCo (`SD IO 64CH`) SoundGrid hardware models.

use soundflex_protocol::control::{FirmwareProfile, StreamCapsProfile};
use soundflex_protocol::device::{SoundGridDevice, StaticDevice};
use soundflex_protocol::eth::{Mac, SYNC_VLAN_TCI};
use soundflex_protocol::header::{
    HW_MINIMAL_SERVICES, HW_V1_MIDI_SERVICES, STATUS_TUNNEL_UNSUPPORTED,
};
use soundflex_protocol::node::{HardwareProfile, NodeProfile};
use soundflex_protocol::tunnel::{
    waves_spi, FpgaTunnelSpec, IoControlBackend, IoControlCommand, OutputHeadroom, TunnelRequest,
    TunnelResult, TUNNEL_FLAG_READ,
};

pub const DIGIGRID_VENDOR_ID: u16 = 2;

// DiGiGrid D / M / Q (`prop_id = 32`, Tunnel v1, no fallback table, 6 minimal services)
pub const DIGIGRID_D_FPGA_PROP_ID: u32 = 32;

// DiGiGrid IOC / IOX / IOS (Tunnel v2, 16-byte fallback echo, 20-byte fixed Waves SPI MCU frames)
pub const DIGIGRID_IOS_MCU_PROP_ID: u32 = 7;
pub const DIGIGRID_IOS_FPGA_PROP_ID: u32 = 8;
pub const DIGIGRID_IOX_MCU_PROP_ID: u32 = 9;
pub const DIGIGRID_IOX_FPGA_PROP_ID: u32 = 10;
pub const DIGIGRID_IOC_MCU_PROP_ID: u32 = 11;
pub const DIGIGRID_IOC_FPGA_PROP_ID: u32 = 12;

pub const DIGIGRID_SPI_FRAME_LEN: usize = 20;
pub const DIGIGRID_CMD_GET_VERSION: u8 = 0x01;
pub const DIGIGRID_CMD_PHANTOM_MASK: u8 = 0x40; // '@'
pub const DIGIGRID_CMD_PREAMP_GAIN: u8 = 0x45; // 'E'
pub const DIGIGRID_CMD_HEADROOM_MASK: u8 = 0x48; // 'H'
pub const DIGIGRID_CMD_EXT_CLOCK: u8 = 0x49; // 'I'

/// Default MCU firmware versions (`(major << 24) | (minor << 16) | build_u16`) from WFI manifests.
pub const DIGIGRID_IOC_MCU_VERSION_U32: u32 = 0x0101_0010; // 1.1.16
pub const DIGIGRID_IOX_MCU_VERSION_U32: u32 = 0x0101_0008; // 1.1.8
pub const DIGIGRID_IOS_MCU_VERSION_U32: u32 = 0x0101_0023; // 1.1.35

const fn portable_profile(
    mac: Mac,
    presence_name: &[u8],
    device_id: u16,
    rx_channels: u16,
    tx_channels: u16,
) -> StaticDevice {
    let fw = FirmwareProfile::new(
        [1, 13, 8, 1],
        [17, 15, 16, 0],
        [
            0,
            1,
            DIGIGRID_VENDOR_ID,
            device_id,
            0xabcd,
            2,
            DIGIGRID_VENDOR_ID,
            device_id,
            0,
        ],
        b"Oct 30 2021, 22:04:56",
        false,
    );
    let profile = HardwareProfile::new(
        mac,
        presence_name,
        &HW_MINIMAL_SERVICES,
        fw,
        StreamCapsProfile::hardware_compact(),
        rx_channels,
        tx_channels,
    )
    .with_sync_vlan(Some(SYNC_VLAN_TCI))
    .with_fpga_tunnel(FpgaTunnelSpec::v1(DIGIGRID_D_FPGA_PROP_ID, false))
    .with_clock_switch_lead_48k(soundflex_protocol::clock::DEFAULT_CLOCK_SWITCH_LEAD_48K);
    StaticDevice::hardware(profile)
}

/// DiGiGrid D (`vendor=2, device=13`, 4×4, 6 minimal services, `prop_id = 32`).
pub const fn d(mac: Mac) -> StaticDevice {
    portable_profile(mac, b"DigiGridD", 13, 4, 4)
}

/// DiGiGrid M (`vendor=2, device=12`, 2×2, 6 minimal services, `prop_id = 32`).
pub const fn m(mac: Mac) -> StaticDevice {
    portable_profile(mac, b"DigiGridM", 12, 2, 2)
}

/// DiGiGrid Q (`vendor=2, device=11`, 4×0, 6 minimal services, `prop_id = 32`).
pub const fn q(mac: Mac) -> StaticDevice {
    portable_profile(mac, b"DigiGridQ", 11, 4, 0)
}

/// DiGiGrid IOC / IOX / IOS Tunnel-v2 rack I/O device (`vendor=2, device=9/8/7`).
///
/// Decodes 20-byte fixed `waves_spi` preamp/headroom/48V/clock commands into [`IoControlBackend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DigiGridRack {
    profile: HardwareProfile,
    mcu_prop_id: u32,
    mcu_version: u32,
    phantom_mask: u32,
    headroom_mask: u32,
}

impl DigiGridRack {
    pub const fn ioc(mac: Mac) -> Self {
        Self::new_rack(
            mac,
            b"IOC ",
            9,
            DIGIGRID_IOC_MCU_PROP_ID,
            DIGIGRID_IOC_FPGA_PROP_ID,
            DIGIGRID_IOC_MCU_VERSION_U32,
            64,
            64,
        )
    }

    pub const fn iox(mac: Mac) -> Self {
        Self::new_rack(
            mac,
            b"IOX ",
            8,
            DIGIGRID_IOX_MCU_PROP_ID,
            DIGIGRID_IOX_FPGA_PROP_ID,
            DIGIGRID_IOX_MCU_VERSION_U32,
            64,
            64,
        )
    }

    pub const fn ios(mac: Mac) -> Self {
        Self::new_rack(
            mac,
            b"IOS ",
            7,
            DIGIGRID_IOS_MCU_PROP_ID,
            DIGIGRID_IOS_FPGA_PROP_ID,
            DIGIGRID_IOS_MCU_VERSION_U32,
            64,
            64,
        )
    }

    #[allow(clippy::too_many_arguments)]
    const fn new_rack(
        mac: Mac,
        presence_name: &[u8],
        device_id: u16,
        mcu_prop_id: u32,
        fpga_prop_id: u32,
        mcu_version: u32,
        rx_channels: u16,
        tx_channels: u16,
    ) -> Self {
        let fw = FirmwareProfile::new(
            [1, 13, 6, 1],
            [17, 28, 26, 0],
            [
                0,
                26,
                DIGIGRID_VENDOR_ID,
                device_id,
                0xabcd,
                2,
                DIGIGRID_VENDOR_ID,
                device_id,
                1,
            ],
            b"Oct 28 2021, 01:18:07 (bs-linux15)",
            true,
        );
        let profile = HardwareProfile::new(
            mac,
            presence_name,
            &HW_V1_MIDI_SERVICES,
            fw,
            StreamCapsProfile::hardware_default(),
            rx_channels,
            tx_channels,
        )
        .with_clock_priority(1, 3)
        .with_fpga_tunnel(FpgaTunnelSpec::v2(fpga_prop_id, true));
        Self {
            profile,
            mcu_prop_id,
            mcu_version,
            phantom_mask: 0,
            headroom_mask: 0,
        }
    }

    pub fn hardware_profile(&self) -> HardwareProfile {
        self.profile
    }

    pub fn hardware_profile_mut(&mut self) -> &mut HardwareProfile {
        &mut self.profile
    }
}

impl SoundGridDevice for DigiGridRack {
    fn profile(&self) -> NodeProfile {
        NodeProfile::HardwareIo(self.profile)
    }

    fn handle_tunnel(
        &mut self,
        req: &TunnelRequest<'_>,
        backend: &mut dyn IoControlBackend,
        reply: &mut [u8],
    ) -> TunnelResult {
        if req.property_id != self.mcu_prop_id {
            return TunnelResult::Unhandled;
        }
        if req.flags != TUNNEL_FLAG_READ
            || req.data.len() != DIGIGRID_SPI_FRAME_LEN
            || reply.len() < DIGIGRID_SPI_FRAME_LEN
        {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        }
        let mut payload = [0u8; 8];
        let Some((cmd, n)) = waves_spi::decode_fixed(req.data, &mut payload) else {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        };
        if n != 8 {
            return TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED);
        }
        match cmd {
            DIGIGRID_CMD_GET_VERSION => {
                let mut ver_data = [0u8; 8];
                let v = self.mcu_version.to_le_bytes();
                ver_data[0..4].copy_from_slice(&v);
                ver_data[4..8].copy_from_slice(&v);
                return match waves_spi::encode_fixed(cmd, &ver_data, reply) {
                    Some(len) => TunnelResult::Handled(len),
                    None => TunnelResult::Error(STATUS_TUNNEL_UNSUPPORTED),
                };
            }
            DIGIGRID_CMD_PHANTOM_MASK => {
                let mask = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let diff = mask ^ self.phantom_mask;
                self.phantom_mask = mask;
                for ch in 0..32u16 {
                    if (diff & (1u32 << ch)) != 0 {
                        backend.on_command(IoControlCommand::SetPhantom48v {
                            ch,
                            on: (mask & (1u32 << ch)) != 0,
                        });
                    }
                }
            }
            DIGIGRID_CMD_PREAMP_GAIN => {
                let ch = u16::from(payload[0]);
                // Encoded as `(gain_db + 20.0) * 2.0` (`0..=159` -> `-20.0..=+59.5 dB` in 0.5 dB steps).
                let steps = i16::from(payload[1]);
                let tenth_db = steps * 5 - 200;
                backend.on_command(IoControlCommand::SetPreampGain { ch, tenth_db });
            }
            DIGIGRID_CMD_HEADROOM_MASK => {
                let mask = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let diff = mask ^ self.headroom_mask;
                self.headroom_mask = mask;
                for ch in 0..32u16 {
                    if (diff & (1u32 << ch)) != 0 {
                        let headroom = if (mask & (1u32 << ch)) != 0 {
                            OutputHeadroom::ConsumerLine
                        } else {
                            OutputHeadroom::ProLine
                        };
                        backend.on_command(IoControlCommand::SetOutputHeadroom { ch, headroom });
                    }
                }
            }
            DIGIGRID_CMD_EXT_CLOCK => {
                backend.on_command(IoControlCommand::SetDigitalClock { port: payload[0] });
            }
            _ => {}
        }
        // Host requires exact 20-byte echo for all IOC/IOX/IOS SPI commands.
        reply[..DIGIGRID_SPI_FRAME_LEN].copy_from_slice(req.data);
        TunnelResult::Handled(DIGIGRID_SPI_FRAME_LEN)
    }
}

pub const fn ioc(mac: Mac) -> DigiGridRack {
    DigiGridRack::ioc(mac)
}

pub const fn iox(mac: Mac) -> DigiGridRack {
    DigiGridRack::iox(mac)
}

pub const fn ios(mac: Mac) -> DigiGridRack {
    DigiGridRack::ios(mac)
}

/// DiGiCo SD IO 64CH (`vendor=2, device=2`, 64×64 pure digital).
pub const fn sd_io_64(mac: Mac) -> StaticDevice {
    let fw = FirmwareProfile::new(
        [1, 13, 8, 1],
        [17, 31, 16, 0],
        [
            0,
            1,
            DIGIGRID_VENDOR_ID,
            2,
            0xabcd,
            2,
            DIGIGRID_VENDOR_ID,
            2,
            0,
        ],
        b"Oct 30 2021, 22:04:56",
        false,
    );
    let profile = HardwareProfile::new(
        mac,
        b"DiGiCo64",
        &HW_MINIMAL_SERVICES,
        fw,
        StreamCapsProfile::hardware_compact().with_bundle_max(64, 64),
        64,
        64,
    )
    .with_sync_vlan(Some(SYNC_VLAN_TCI))
    .with_fpga_tunnel(FpgaTunnelSpec::v1(0x0e, false));
    StaticDevice::hardware(profile)
}
