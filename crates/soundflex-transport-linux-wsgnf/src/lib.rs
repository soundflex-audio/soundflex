//! Linux `/dev/wsgnf` Layer-2 transport for SoundFlex (`openwsgnf.ko` Raw L2 Fast Path
//! and Waves V17.3 `wsgnf.ko` Legacy compatibility mode).
//!
//! # Architecture
//! - **Runtime dual-backend auto-probing**: opens `/dev/wsgnf` and probes `OPENWSGNF_IOC_GET_CAPS`:
//!   - On `openwsgnf.ko`: activates `FastPath` (mmap'd lock-free raw L2 RX/TX rings,
//!     `netdev_rx_handler_register` with `dev_add_pack` fallback, `poll()` + `NEED_WAKEUP`,
//!     mixed-network filtering, non-promiscuous `dev_mc_add`, and batch `TX_KICK`).
//!   - On stock Waves V17.3 `wsgnf.ko` (`-EINVAL` / `-ENOTTY`), or when forced via
//!     `BackendMode::LegacyCompat`: runs lightweight `AF_PACKET` (`0x8908` + 7-instruction cBPF)
//!     for control/clock + `/dev/wsgnf` `0x1EC00` shared state & 128 MiB VRB double-mapped sample
//!     ring for high-rate `stream.audio`.
//! - **Cross-platform workspace safe**: configuration, error, stats, and ABI layout definitions
//!   compile cleanly on non-Linux hosts (zero `compile_error!`).

pub mod abi;
pub mod config;
pub mod error;
pub mod stats;

#[cfg(target_os = "linux")]
mod fast_path;
#[cfg(target_os = "linux")]
mod legacy_compat;
#[cfg(target_os = "linux")]
mod link;
#[cfg(target_os = "linux")]
mod sys;

pub use config::{
    ActiveBackend, ActiveHook, BackendMode, FastRingConfig, HookPreference, InterfaceInfo,
    MixedNetFilter, SoundGridFilter, WsgnfConfig, DEFAULT_DEVICE_PATH,
    DEFAULT_SOUNDGRID_MULTICAST_MACS,
};
pub use error::TransportError;
pub use stats::{KernelStats, UserspaceStats, WsgnfStats};

#[cfg(target_os = "linux")]
pub use link::{RxFrame, WsgnfLink};
#[cfg(target_os = "linux")]
pub use sys::{
    iface_flags, iface_mac, list_interfaces, set_current_thread_affinity, IFF_ALLMULTI,
    IFF_PROMISC, IFF_RUNNING, IFF_UP,
};

#[cfg(test)]
mod tests {
    use super::*;
    use soundflex_protocol::eth::Mac;

    #[test]
    fn config_presets_and_ring_validation() {
        let mac = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x11]);
        let lb = WsgnfConfig::loopback("ens19", mac);
        assert_eq!(lb.local_mac, Some(mac));
        assert_eq!(lb.backend, BackendMode::Auto);
        assert_eq!(lb.timeout_ms, 1);
        assert!(lb.drop_self_src);
        assert!(lb.mixed_net.drop_unrelated_noise);
        assert!(lb.fast_ring.validate().is_ok());

        let bad_slot = FastRingConfig {
            slot_size: 1500,
            ..Default::default()
        };
        assert!(bad_slot.validate().is_err());

        let bad_entries = FastRingConfig {
            rx_entries: 300,
            ..Default::default()
        };
        assert!(bad_entries.validate().is_err());
    }

    #[test]
    fn legacy_cbpf_matches_v17_ag_nsserver_filter() {
        assert_eq!(abi::LEGACY_CTRL_CBPF.len(), 7);
        assert_eq!(abi::LEGACY_CTRL_CBPF[1].k, 0x8908);
        assert_eq!(abi::LEGACY_CTRL_CBPF[3].k, 0x0000);
        assert_eq!(abi::LEGACY_CTRL_CBPF[4].k, 0x1a03);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wsgnf_link_implements_frame_transport() {
        fn assert_ft<T: soundflex_protocol::transport::FrameTransport<Error = TransportError>>() {}
        assert_ft::<WsgnfLink>();
    }
}
