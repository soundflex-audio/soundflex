//! Linux production Layer-2 `AF_XDP` transport for SoundFlex (`0x8908` / 802.1Q `0x8100 + 0x8908`).
//!
//! # Architecture
//! - **Zero BTF dependency**: emits raw eBPF instructions directly (`Dual MPL/GPL` program
//!   license metadata, MPL-2.0-licensed Rust crate) without `/sys/kernel/btf/vmlinux`, `clang`,
//!   or `libbpf`.
//! - **Non-promiscuous reception**: never sets `IFF_PROMISC` or `IFF_ALLMULTI`; relies on
//!   local unicast MAC, broadcast, and kernel-refcounted `PACKET_MR_MULTICAST` SoundGrid MACs.
//! - **Event-driven wakeup**: uses `poll()` + `XDP_USE_NEED_WAKEUP` instead of busy-waiting.
//! - **Automatic mode fallback**: probes `XDP_DRV + XDP_ZEROCOPY` -> `XDP_DRV + XDP_COPY` ->
//!   `XDP_SKB + XDP_COPY` with 4096-byte page-aligned UMEM chunks, supporting single-queue and
//!   multi-queue NICs.
//! - **Clean lifecycle**: prefers `BPF_LINK_CREATE` (kernel auto-detach on exit) with netlink
//!   `IFLA_XDP` fallback + explicit `Drop` cleanup.
//! - **Cross-platform workspace safe**: configuration, error, stats, and eBPF bytecode modules
//!   compile cleanly on non-Linux hosts so workspace checks on Windows never fail.

pub mod bpf_prog;
pub mod config;
pub mod error;
pub mod stats;

#[cfg(target_os = "linux")]
mod bpf_loader;
#[cfg(target_os = "linux")]
mod link;
#[cfg(target_os = "linux")]
mod ring;
#[cfg(target_os = "linux")]
mod sys;
#[cfg(target_os = "linux")]
mod umem;

pub use bpf_prog::{
    build_xdp_program, BpfFilterConfig, BpfFilterStatsRaw, BpfInsn, XdpMapFds, EBPF_LICENSE,
};
pub use config::{
    ActiveXdpMode, AttachMethod, AttachMode, AttachPreference, CopyMode, InterfaceInfo,
    MixedNetFilter, QueueSelection, RingConfig, SoundGridFilter, XdpConfig, XdpMode,
    DEFAULT_SOUNDGRID_MULTICAST_MACS, UMEM_CHUNK_SIZE,
};
pub use error::TransportError;
pub use stats::{KernelStats, UserspaceRingStats, XdpFilterStats, XdpKernelRingStats, XdpStats};

#[cfg(target_os = "linux")]
pub use link::{RxFrame, XdpLink};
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
    fn config_presets_and_validation() {
        let mac = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x11]);
        let lb = XdpConfig::loopback("ens19", mac);
        assert_eq!(lb.local_mac, Some(mac));
        assert_eq!(lb.timeout_ms, 1);
        assert!(lb.drop_self_src);
        assert!(lb.mixed_net.drop_unrelated_noise);
        assert_eq!(lb.soundgrid_filter, SoundGridFilter::ControlAndUnicastAudio);
        assert_eq!(lb.mode, XdpMode::Auto);
        assert_eq!(
            lb.mode.candidates(),
            &[
                (AttachMode::Driver, CopyMode::ZeroCopy),
                (AttachMode::Driver, CopyMode::Copy),
                (AttachMode::Skb, CopyMode::Copy),
            ]
        );
        assert!(lb.ring.validate().is_ok());
        assert_eq!(lb.ring.umem_bytes() % (UMEM_CHUNK_SIZE as usize), 0);

        let bad_ring = RingConfig {
            rx_ring_size: 300,
            ..Default::default()
        };
        assert!(bad_ring.validate().is_err());

        let bad_ring2 = RingConfig {
            rx_frames: RingConfig::default().fill_ring_size + 1,
            ..Default::default()
        };
        assert!(bad_ring2.validate().is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn xdp_link_implements_frame_transport() {
        fn assert_frame_transport<T: soundflex_protocol::transport::FrameTransport<Error = TransportError>>() {}
        assert_frame_transport::<XdpLink>();
    }
}
