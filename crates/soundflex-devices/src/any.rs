use crate::digigrid::DigiGridRack;
use crate::dspro::DsProStageGrid;
use crate::tactus::TactusStage;
use soundflex_protocol::device::{SoundGridDevice, StaticDevice};
use soundflex_protocol::node::{HardwareProfile, NodeProfile};
use soundflex_protocol::tunnel::{IoControlBackend, TunnelRequest, TunnelResult};

/// Runtime-selectable SoundGrid device wrapper for dynamic CLIs and unified firmwares.
#[derive(Clone, Debug)]
pub enum AnyDevice {
    Static(StaticDevice),
    DigiGridRack(DigiGridRack),
    TactusStage(TactusStage),
    DsProStageGrid(DsProStageGrid),
}

impl AnyDevice {
    pub fn hardware_profile_mut(&mut self) -> Option<&mut HardwareProfile> {
        match self {
            Self::Static(d) => d.hardware_profile_mut(),
            Self::DigiGridRack(d) => Some(d.hardware_profile_mut()),
            Self::TactusStage(d) => Some(d.hardware_profile_mut()),
            Self::DsProStageGrid(d) => Some(d.hardware_profile_mut()),
        }
    }
}

impl SoundGridDevice for AnyDevice {
    fn profile(&self) -> NodeProfile {
        match self {
            Self::Static(d) => d.profile(),
            Self::DigiGridRack(d) => d.profile(),
            Self::TactusStage(d) => d.profile(),
            Self::DsProStageGrid(d) => d.profile(),
        }
    }

    fn handle_tunnel(
        &mut self,
        req: &TunnelRequest<'_>,
        backend: &mut dyn IoControlBackend,
        reply: &mut [u8],
    ) -> TunnelResult {
        match self {
            Self::Static(d) => d.handle_tunnel(req, backend, reply),
            Self::DigiGridRack(d) => d.handle_tunnel(req, backend, reply),
            Self::TactusStage(d) => d.handle_tunnel(req, backend, reply),
            Self::DsProStageGrid(d) => d.handle_tunnel(req, backend, reply),
        }
    }

    fn clock_status_ex(&self, out: &mut [(u32, u32)]) -> Option<usize> {
        match self {
            Self::Static(d) => d.clock_status_ex(out),
            Self::DigiGridRack(d) => d.clock_status_ex(out),
            Self::TactusStage(d) => d.clock_status_ex(out),
            Self::DsProStageGrid(d) => d.clock_status_ex(out),
        }
    }
}
