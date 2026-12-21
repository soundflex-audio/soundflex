//! Cross-platform SoundGrid runtime launcher and glue layer.
//!
//! `soundflex-runtime` connects `soundflex-protocol` (`AudioDatapath` / `NodeCore` / `AudioStage`),
//! `soundflex-devices`, and platform Layer-2 transports (Windows Npcap; Linux AF_XDP and
//! `/dev/wsgnf`) into a thin, zero-third-party-dependency runtime:
//!
//! - [`transport`]: cross-platform Layer-2 [`Link`], automatic Linux transport fallback chain,
//!   real-time thread guards, CPU affinity, and interface enumeration.
//! - [`runner`]: single-thread real-time `Link` + `AudioDatapath` loop, lock-free telemetry
//!   ([`DatapathMetrics`]), latency [`Histogram`], and planar slice [`AudioStage`] bridge.
//! - [`block_adapter`]: general-purpose zero-allocation planar `f32` [`BlockAdapter`].
//! - [`pipe`]: lock-free duplex SPSC [`AudioPipe`] implementing `AudioStage` to decouple heavy or
//!   large-block upper-layer processing from the NIC packet loop.
//! - [`passive`]: strictly ZERO-TX passive SoundGrid capture loop
//!   ([`run_passive_capture_loop`] / [`PassiveAudioEngine`]) over `PassiveTopologyObserver`.
//! - [`signal`]: optional cross-platform Ctrl-C / `SIGTERM` shutdown helper.

pub mod block_adapter;
pub mod passive;
pub mod pipe;
pub mod runner;
pub mod signal;
pub mod transport;

pub use block_adapter::{BlockAdapter, BlockAdapterError};
pub use passive::{
    run_passive_capture_loop, PassiveAudioEngine, PassiveCaptureExit, PassiveCaptureParams,
    PassiveStats,
};
pub use pipe::{
    AudioBlock, AudioPipe, AudioPipeConfig, AudioPipeEndpoint, AudioPipeError, AudioPipeStage,
    AudioPipeStats,
};
pub use runner::{
    lin_to_dbfs, parse_cpu_mask, run_datapath_loop, DatapathExit, DatapathLoopParams,
    DatapathMetrics, Histogram, Options, PlanarProcessor, PlanarStage,
};
pub use signal::{install_ctrl_c_handler, stop_flag};
#[cfg(target_os = "linux")]
pub use transport::iface_hardware_mac;
pub use transport::{
    list_interfaces, set_current_thread_affinity, Link, RtGuard, RxFrame, TransportChoice,
    TransportConfig, TransportError, TransportPurpose, TransportStats,
};
