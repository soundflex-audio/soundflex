//! Device simulation abstraction plugging concrete SoundGrid hardware or driver models
//! (from `soundflex-devices` or custom user code) into [`crate::node::NodeCore`].

use crate::driver::DriverIdentity;
use crate::node::{HardwareProfile, NodeProfile};
use crate::tunnel::{IoControlBackend, TunnelRequest, TunnelResult};

/// SoundGrid device behavior plugged into [`crate::node::NodeCore`].
///
/// `soundflex-protocol` itself stays vendor-agnostic; concrete device implementations live
/// in `soundflex-devices` (e.g. `devices::driver`, `devices::digigrid::d`,
/// `devices::yamaha::py64`, `devices::tactus::stage`, `devices::dspro::sg4000`).
pub trait SoundGridDevice {
    /// Static SoundGrid Layer-2 wire profile (`SoftwareDriver` or `HardwareIo`).
    fn profile(&self) -> NodeProfile;

    /// Handle a `Service 2, op = 0x16` (`iobox_node_tunnel_get`) tunnel request.
    ///
    /// Return [`TunnelResult::Handled`] when handled, [`TunnelResult::Error`] when the
    /// endpoint recognizes `property_id` but rejects `flags`/payload, or
    /// [`TunnelResult::Unhandled`] to fall back to `HardwareProfile::fpga_tunnel`.
    fn handle_tunnel(
        &mut self,
        _req: &TunnelRequest<'_>,
        _backend: &mut dyn IoControlBackend,
        _reply: &mut [u8],
    ) -> TunnelResult {
        TunnelResult::Unhandled
    }

    /// Optional `IOBoxStatusEx` `(id, value)` telemetry pairs appended to `clock.get_status`
    /// (`Service 2, op = 0x12`).
    ///
    /// Return `Some(count)` having populated `out[..count]` to emit an extended
    /// `52 + 8 * count`-byte reply body (e.g. `DSPro StageGrid 4000 v2` 8-entry 116 B reply),
    /// or `None` for the standard 52-byte reply with `ex_count = 0`.
    fn clock_status_ex(&self, _out: &mut [(u32, u32)]) -> Option<usize> {
        None
    }
}

/// Stateless [`SoundGridDevice`] backed purely by a [`NodeProfile`].
///
/// Sufficient for `SoftwareDriver` and all zero-MCU pure-digital FPGA devices whose
/// `HardwareProfile::fpga_tunnel` handles `flags = 1` and `flags = 6` natively.
#[derive(Clone, Debug)]
pub struct StaticDevice {
    profile: NodeProfile,
}

impl StaticDevice {
    pub const fn new(profile: NodeProfile) -> Self {
        Self { profile }
    }

    pub const fn hardware(profile: HardwareProfile) -> Self {
        Self {
            profile: NodeProfile::HardwareIo(profile),
        }
    }

    pub const fn driver(identity: DriverIdentity) -> Self {
        Self {
            profile: NodeProfile::SoftwareDriver(identity),
        }
    }

    pub fn hardware_profile(&self) -> Option<HardwareProfile> {
        match self.profile {
            NodeProfile::HardwareIo(hw) => Some(hw),
            NodeProfile::SoftwareDriver(_) => None,
        }
    }

    pub fn hardware_profile_mut(&mut self) -> Option<&mut HardwareProfile> {
        match &mut self.profile {
            NodeProfile::HardwareIo(hw) => Some(hw),
            NodeProfile::SoftwareDriver(_) => None,
        }
    }
}

impl SoundGridDevice for StaticDevice {
    fn profile(&self) -> NodeProfile {
        self.profile.clone()
    }
}
