//! Yamaha `WSG-HY128 v2` (128×128), `WSG-PY64` (64×64), and `MY16 v3` (16/8 ch) SoundGrid cards.
//!
//! Pure-digital FPGA bridges (zero MCU, `prop_id = 20 / 0x14`) supporting all 4 sample rates
//! (44.1 / 48 / 88.2 / 96 kHz).

use soundflex_protocol::control::{FirmwareProfile, StreamCapsProfile};
use soundflex_protocol::device::StaticDevice;
use soundflex_protocol::eth::Mac;
use soundflex_protocol::header::{HW_V1_MIDI_SERVICES, HW_V2_SERVICES};
use soundflex_protocol::node::HardwareProfile;
use soundflex_protocol::tunnel::FpgaTunnelSpec;

pub const YAMAHA_VENDOR_ID: u16 = 1;
pub const YAMAHA_FPGA_PROP_ID: u32 = 20;

/// `Yamaha WSG-HY128 v2` (`vendor=1, device=4`, 128×128 @ 44.1-96 kHz, Artix-7 v2 7 services).
pub const fn hy128(mac: Mac) -> StaticDevice {
    let fw = FirmwareProfile::new(
        [1, 13, 4, 1],
        [17, 35, 48, 0],
        [
            0,
            48,
            YAMAHA_VENDOR_ID,
            4,
            0xabcd,
            2,
            YAMAHA_VENDOR_ID,
            4,
            0,
        ],
        b"Sep 19 2023, 08:01:26 (xilinx4)",
        true,
    );
    let profile = HardwareProfile::new(
        mac,
        b"Hy ",
        &HW_V2_SERVICES,
        fw,
        StreamCapsProfile::hardware_default().with_bundle_max(128, 128),
        128,
        128,
    )
    .with_fpga_tunnel(FpgaTunnelSpec::v1(YAMAHA_FPGA_PROP_ID, true));
    StaticDevice::hardware(profile)
}

/// `Yamaha WSG-PY64` (`vendor=1, device=5`, 64×64 @ 44.1-96 kHz, Artix-7 v2 7 services).
pub const fn py64(mac: Mac) -> StaticDevice {
    let fw = FirmwareProfile::new(
        [1, 13, 4, 1],
        [17, 35, 48, 0],
        [
            0,
            48,
            YAMAHA_VENDOR_ID,
            5,
            0xabcd,
            2,
            YAMAHA_VENDOR_ID,
            5,
            0,
        ],
        b"Sep 19 2023, 08:01:26 (xilinx4)",
        true,
    );
    let profile = HardwareProfile::new(
        mac,
        b"WSG-PY64 ",
        &HW_V2_SERVICES,
        fw,
        StreamCapsProfile::hardware_default(),
        64,
        64,
    )
    .with_fpga_tunnel(FpgaTunnelSpec::v1(YAMAHA_FPGA_PROP_ID, true));
    StaticDevice::hardware(profile)
}

/// `Yamaha WSG-MY16 v3` (`vendor=1, device=3`, 16×16 @ 44.1/48 kHz, 8×8 @ 88.2/96 kHz, 8 services).
pub const fn my16(mac: Mac) -> StaticDevice {
    let fw = FirmwareProfile::new(
        [1, 13, 4, 1],
        [17, 34, 26, 0],
        [
            0,
            26,
            YAMAHA_VENDOR_ID,
            3,
            0xabcd,
            2,
            YAMAHA_VENDOR_ID,
            3,
            0,
        ],
        b"Oct 28 2021, 16:22:21 (bs-linux15)",
        true,
    );
    let caps = StreamCapsProfile::hardware_default()
        .with_bundle_max(16, 16)
        .with_four_rate_channels((16, 16), (16, 16), (8, 8), (8, 8));
    let profile = HardwareProfile::new(
        mac,
        b"SG Y16 ver3 ",
        &HW_V1_MIDI_SERVICES,
        fw,
        caps,
        16,
        16,
    )
    .with_fpga_tunnel(FpgaTunnelSpec::v1(YAMAHA_FPGA_PROP_ID, true));
    StaticDevice::hardware(profile)
}
