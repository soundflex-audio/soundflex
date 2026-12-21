//! MusicTribe / Klark Teknik `DN32-WSG` (`X-WSG`) and `Behringer WING v2` SoundGrid cards.
//!
//! Pure-digital FPGA bridges (zero MCU, `prop_id = 0x2c / 44`):
//! - `dn32_wsg` (`11:1`, `"XWSG_DN32 "`, 8 services): 32×32 @ 44.1/48 kHz, 0×0 @ 88.2/96 kHz.
//! - `wing_v2` (`11:5`, `"Behringer WING ver2 "`, Artix-7 v2 7 services): 64×64 @ 44.1/48 kHz, 0×0 @ 88.2/96 kHz.

use soundflex_protocol::control::{FirmwareProfile, StreamCapsProfile};
use soundflex_protocol::device::StaticDevice;
use soundflex_protocol::eth::Mac;
use soundflex_protocol::header::{HW_V1_MIDI_SERVICES, HW_V2_SERVICES};
use soundflex_protocol::node::HardwareProfile;
use soundflex_protocol::tunnel::FpgaTunnelSpec;

pub const MUSICTRIBE_VENDOR_ID: u16 = 11;
pub const MUSICTRIBE_FPGA_PROP_ID: u32 = 0x2c;

/// `Klark Teknik DN32-WSG` / `Behringer X-WSG` (`vendor=11, device=1`).
///
/// Verified byte-for-byte against live `DN32-WSG-1` captures and `X_WSG_DN32.wfi`.
pub const fn dn32_wsg(mac: Mac) -> StaticDevice {
    let fw = FirmwareProfile::new(
        [1, 13, 4, 1],
        [17, 34, 26, 0],
        [
            0,
            26,
            MUSICTRIBE_VENDOR_ID,
            1,
            0xabcd,
            2,
            MUSICTRIBE_VENDOR_ID,
            1,
            0,
        ],
        b"Oct 28 2021, 16:22:21 (bs-linux15)",
        true,
    );
    let caps = StreamCapsProfile::hardware_default()
        .with_bundle_max(32, 32)
        .with_four_rate_channels((32, 32), (32, 32), (0, 0), (0, 0));
    let profile = HardwareProfile::new(
        mac,
        b"XWSG_DN32 ",
        &HW_V1_MIDI_SERVICES,
        fw,
        caps,
        32,
        32,
    )
    .with_fpga_tunnel(FpgaTunnelSpec::v1(MUSICTRIBE_FPGA_PROP_ID, true));
    StaticDevice::hardware(profile)
}

/// `Behringer WING v2` (`vendor=11, device=5`, Artix-7 v2, 64×64 @ 44.1/48 kHz).
pub const fn wing_v2(mac: Mac) -> StaticDevice {
    let fw = FirmwareProfile::new(
        [1, 13, 4, 1],
        [17, 35, 48, 0],
        [
            0,
            48,
            MUSICTRIBE_VENDOR_ID,
            5,
            0xabcd,
            2,
            MUSICTRIBE_VENDOR_ID,
            5,
            1,
        ],
        b"Sep 19 2023, 08:01:26 (xilinx4)",
        true,
    );
    let caps = StreamCapsProfile::hardware_default().with_four_rate_channels(
        (64, 64),
        (64, 64),
        (0, 0),
        (0, 0),
    );
    let profile = HardwareProfile::new(
        mac,
        b"Behringer WING ver2 ",
        &HW_V2_SERVICES,
        fw,
        caps,
        64,
        64,
    )
    .with_fpga_tunnel(FpgaTunnelSpec::v1(MUSICTRIBE_FPGA_PROP_ID, true));
    StaticDevice::hardware(profile)
}
