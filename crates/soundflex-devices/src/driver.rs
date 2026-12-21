//! SoundGrid Software Driver (`SG driver`) device model.

use soundflex_protocol::device::StaticDevice;
use soundflex_protocol::driver::DriverIdentity;
use soundflex_protocol::eth::Mac;

/// Construct a simulated SoundGrid Software Driver (`SG driver`).
pub fn new(mac: Mac, hostname: &str, version: &str, channels: u16) -> Option<StaticDevice> {
    let id = DriverIdentity::new(mac, hostname, version, channels)?;
    Some(StaticDevice::driver(id))
}
