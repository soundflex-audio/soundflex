//! Configuration types for Linux `AF_XDP` Layer-2 transport.
//!
//! All types in this module are platform-independent so workspace builds and tests
//! on Windows/macOS compile cleanly without `compile_error!`.

use soundflex_protocol::eth::Mac;

/// Fixed page-aligned UMEM chunk size (4096 bytes) for maximum compatibility across
/// modern LTS and frozen/patched kernels (including single-queue `e1000e` and `virtio_net`).
pub const UMEM_CHUNK_SIZE: u32 = 4096;

/// Default SoundGrid fixed Layer-2 multicast MACs joined via `PACKET_MR_MULTICAST`
/// (without enabling `IFF_PROMISC` or `IFF_ALLMULTI`).
pub const DEFAULT_SOUNDGRID_MULTICAST_MACS: &[Mac] = &[Mac([0x01, 0x1c, 0xd1, 0x00, 0x00, 0x01])];

/// Requested XDP attach + UMEM copy mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum XdpMode {
    /// Automatic fallback chain:
    /// `DrvZeroCopy` -> `DrvCopy` -> `SkbCopy`.
    #[default]
    Auto,
    /// Require native driver XDP + zero-copy UMEM (`XDP_FLAGS_DRV_MODE` + `XDP_ZEROCOPY`).
    DrvZeroCopy,
    /// Require native driver XDP + copy mode (`XDP_FLAGS_DRV_MODE` + `XDP_COPY`).
    DrvCopy,
    /// Require generic SKB XDP + copy mode (`XDP_FLAGS_SKB_MODE` + `XDP_COPY`).
    SkbCopy,
}

impl XdpMode {
    /// Return the ordered list of `(AttachMode, CopyMode)` candidates to probe.
    pub const fn candidates(self) -> &'static [(AttachMode, CopyMode)] {
        match self {
            Self::Auto => &[
                (AttachMode::Driver, CopyMode::ZeroCopy),
                (AttachMode::Driver, CopyMode::Copy),
                (AttachMode::Skb, CopyMode::Copy),
            ],
            Self::DrvZeroCopy => &[(AttachMode::Driver, CopyMode::ZeroCopy)],
            Self::DrvCopy => &[(AttachMode::Driver, CopyMode::Copy)],
            Self::SkbCopy => &[(AttachMode::Skb, CopyMode::Copy)],
        }
    }
}

/// Active XDP program attach mode on the interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachMode {
    /// Native driver XDP (`XDP_FLAGS_DRV_MODE`).
    Driver,
    /// Generic SKB XDP (`XDP_FLAGS_SKB_MODE`).
    Skb,
}

/// Active AF_XDP UMEM copy mode on bound sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyMode {
    /// Zero-copy DMA directly into UMEM (`XDP_ZEROCOPY`).
    ZeroCopy,
    /// Kernel copy between skb/xdp_buff and UMEM (`XDP_COPY`).
    Copy,
}

/// Mechanism used to attach the XDP eBPF program to the interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachMethod {
    /// Modern `BPF_LINK_CREATE` (`BPF_XDP`): kernel auto-detaches when the link fd closes.
    BpfLink,
    /// Legacy netlink `RTM_SETLINK` (`IFLA_XDP`): explicitly detached in `Drop`.
    Netlink,
}

/// Preferred attachment mechanism.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AttachPreference {
    /// Try `BPF_LINK_CREATE` first and fall back to netlink `IFLA_XDP` if unsupported.
    #[default]
    Auto,
    /// Force legacy netlink `IFLA_XDP` (primarily useful for testing the fallback/detach path).
    NetlinkOnly,
}

/// Negotiated runtime mode reported by `XdpLink::active_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveXdpMode {
    pub attach_mode: AttachMode,
    pub copy_mode: CopyMode,
    pub attach_method: AttachMethod,
    pub need_wakeup: bool,
}

/// Which NIC hardware queues to bind with `AF_XDP` sockets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum QueueSelection {
    /// Automatically query the interface's combined/RX channel count and bind all queues `0..N`
    /// (falls back to `[0]` when `ETHTOOL_GCHANNELS` is unsupported, e.g. single-queue `e1000e`).
    #[default]
    All,
    /// Bind a single queue (e.g. `Single(0)` for single-queue `e1000e` or pinned flow steering).
    Single(u32),
    /// Bind an explicit non-empty list of queue IDs.
    Explicit(Vec<u32>),
}

/// AF_XDP ring and UMEM sizing parameters (per bound queue).
///
/// All ring capacities must be powers of two. Chunk size is fixed at 4096 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingConfig {
    /// Number of 4096-byte UMEM chunks reserved for RX (Fill + RX rings).
    pub rx_frames: u32,
    /// Number of 4096-byte UMEM chunks reserved for TX (TX + Completion rings).
    pub tx_frames: u32,
    /// Fill ring descriptor count (power of 2, `>= rx_frames`).
    pub fill_ring_size: u32,
    /// Completion ring descriptor count (power of 2, `>= tx_frames`).
    pub comp_ring_size: u32,
    /// RX ring descriptor count (power of 2).
    pub rx_ring_size: u32,
    /// TX ring descriptor count (power of 2).
    pub tx_ring_size: u32,
    /// UMEM chunk headroom in bytes (default `0`; kernel adds `XDP_PACKET_HEADROOM` automatically).
    pub headroom: u32,
}

impl Default for RingConfig {
    fn default() -> Self {
        Self {
            rx_frames: 512,
            tx_frames: 512,
            fill_ring_size: 1024,
            comp_ring_size: 1024,
            rx_ring_size: 512,
            tx_ring_size: 512,
            headroom: 0,
        }
    }
}

impl RingConfig {
    /// Compact single-queue profile (~4 MiB UMEM) suited to embedded / low-memory hosts.
    pub const fn compact() -> Self {
        Self {
            rx_frames: 256,
            tx_frames: 256,
            fill_ring_size: 512,
            comp_ring_size: 512,
            rx_ring_size: 256,
            tx_ring_size: 256,
            headroom: 0,
        }
    }

    /// Validate ring power-of-two invariants and non-zero frame counts.
    pub fn validate(&self) -> Result<(), String> {
        let check_pow2 = |name: &str, v: u32| -> Result<(), String> {
            if v == 0 || !v.is_power_of_two() {
                Err(format!("{name} ({v}) must be a non-zero power of two"))
            } else {
                Ok(())
            }
        };
        check_pow2("fill_ring_size", self.fill_ring_size)?;
        check_pow2("comp_ring_size", self.comp_ring_size)?;
        check_pow2("rx_ring_size", self.rx_ring_size)?;
        check_pow2("tx_ring_size", self.tx_ring_size)?;
        if self.rx_frames == 0 || self.tx_frames == 0 {
            return Err("rx_frames and tx_frames must both be > 0".into());
        }
        if self.rx_frames > self.fill_ring_size {
            return Err(format!(
                "rx_frames ({}) must be <= fill_ring_size ({})",
                self.rx_frames, self.fill_ring_size
            ));
        }
        if self.tx_frames > self.comp_ring_size {
            return Err(format!(
                "tx_frames ({}) must be <= comp_ring_size ({})",
                self.tx_frames, self.comp_ring_size
            ));
        }
        if self.headroom >= UMEM_CHUNK_SIZE - 1522 {
            return Err(format!(
                "headroom ({}) leaves insufficient space for 1522-byte Ethernet frames in {}-byte chunks",
                self.headroom, UMEM_CHUNK_SIZE
            ));
        }
        Ok(())
    }

    /// Total number of 4096-byte UMEM chunks per queue.
    pub const fn total_frames(&self) -> u32 {
        self.rx_frames + self.tx_frames
    }

    /// Total UMEM byte size per queue (always a multiple of 4096).
    pub const fn umem_bytes(&self) -> usize {
        (self.total_frames() as usize) * (UMEM_CHUNK_SIZE as usize)
    }
}

/// Optional SoundGrid (`0x8908` / `0x8100 + 0x8908`) sub-filter applied inside eBPF
/// before `XDP_REDIRECT`, mirroring `soundflex-transport-npcap` presets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SoundGridFilter {
    /// Redirect all SoundGrid frames (bare `0x8908` and 802.1Q `0x8100 + 0x8908`).
    #[default]
    All,
    /// Redirect only SoundGrid control frames (`opcode != 0`), dropping `stream.audio` (`opcode == 0`).
    ControlOnly,
    /// Redirect all SoundGrid control frames plus `stream.audio` addressed to our local unicast MAC.
    ControlAndUnicastAudio,
}

/// eBPF policy for non-SoundGrid frames on mixed L2 networks (Art-Net, NDI, IP/ARP, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MixedNetFilter {
    /// When `true` (default), drop unrelated broadcast and mixed-network multicast frames
    /// (e.g. Art-Net broadcast, NDI/mDNS multicast, stray non-local unicast) with `XDP_DROP`.
    /// Local unicast IPv4/ARP/IPv6 addressed to the interface MAC ALWAYS returns `XDP_PASS`.
    pub drop_unrelated_noise: bool,
    /// When `true`, also `XDP_PASS` broadcast ARP (`ff:ff:ff:ff:ff:ff`, EtherType `0x0806`)
    /// even when `drop_unrelated_noise` is `true`. Default `false`.
    pub pass_broadcast_arp: bool,
}

impl Default for MixedNetFilter {
    fn default() -> Self {
        Self {
            drop_unrelated_noise: true,
            pass_broadcast_arp: false,
        }
    }
}

/// Configuration for opening a Linux `XdpLink`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XdpConfig {
    /// Linux network interface name (e.g. `"ens19"`, `"enp3s0"`).
    pub iface: String,
    /// Optional explicit local MAC for eBPF unicast filtering.
    /// When `None`, `XdpLink::open` queries the interface's hardware MAC via `SIOCGIFHWADDR`.
    pub local_mac: Option<Mac>,
    /// Requested XDP attach + copy mode (default: `XdpMode::Auto`).
    pub mode: XdpMode,
    /// Preferred program attachment mechanism (default: `AttachPreference::Auto`).
    pub attach_preference: AttachPreference,
    /// Queue binding selection (default: `QueueSelection::All`).
    pub queues: QueueSelection,
    /// Per-queue ring and 4096-byte UMEM chunk parameters.
    pub ring: RingConfig,
    /// `poll()` timeout in milliseconds for `recv_borrowed` / `recv_into` (`0` = non-blocking,
    /// `-1` = block indefinitely). Default: `1` ms for loopback, `5` ms for control+audio, `10` ms for control-only.
    pub timeout_ms: i32,
    /// Optional SoundGrid eBPF sub-filter.
    pub soundgrid_filter: SoundGridFilter,
    /// Drop SoundGrid frames whose source MAC equals our local MAC inside eBPF (prevents self-echo).
    pub drop_self_src: bool,
    /// Policy for non-SoundGrid mixed-network traffic.
    pub mixed_net: MixedNetFilter,
    /// Fixed SoundGrid L2 multicast MACs registered via `PACKET_MR_MULTICAST` without `IFF_PROMISC`.
    pub multicast_macs: Vec<Mac>,
}

impl XdpConfig {
    /// Default configuration accepting all SoundGrid control + audio frames with mixed-network
    /// noise filtering enabled and `XdpMode::Auto` fallback.
    pub fn new(iface: impl Into<String>) -> Self {
        Self {
            iface: iface.into(),
            local_mac: None,
            mode: XdpMode::Auto,
            attach_preference: AttachPreference::Auto,
            queues: QueueSelection::All,
            ring: RingConfig::default(),
            timeout_ms: 1,
            soundgrid_filter: SoundGridFilter::All,
            drop_self_src: false,
            mixed_net: MixedNetFilter::default(),
            multicast_macs: DEFAULT_SOUNDGRID_MULTICAST_MACS.to_vec(),
        }
    }

    /// Preset matching `NpcapConfig::control_only`.
    pub fn control_only(iface: impl Into<String>) -> Self {
        Self {
            timeout_ms: 10,
            soundgrid_filter: SoundGridFilter::ControlOnly,
            ..Self::new(iface)
        }
    }

    /// Preset matching `NpcapConfig::control_and_rx_audio`.
    pub fn control_and_rx_audio(iface: impl Into<String>, dst_mac: Mac) -> Self {
        Self {
            local_mac: Some(dst_mac),
            timeout_ms: 5,
            soundgrid_filter: SoundGridFilter::ControlAndUnicastAudio,
            ..Self::new(iface)
        }
    }

    /// Preset matching `NpcapConfig::loopback` (low-latency 1 ms poll timeout, self-echo filtered,
    /// non-promiscuous).
    pub fn loopback(iface: impl Into<String>, our_mac: Mac) -> Self {
        Self {
            local_mac: Some(our_mac),
            timeout_ms: 1,
            soundgrid_filter: SoundGridFilter::ControlAndUnicastAudio,
            drop_self_src: true,
            ..Self::new(iface)
        }
    }

    pub fn with_mode(mut self, mode: XdpMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_attach_preference(mut self, pref: AttachPreference) -> Self {
        self.attach_preference = pref;
        self
    }

    pub fn with_queues(mut self, queues: QueueSelection) -> Self {
        self.queues = queues;
        self
    }

    pub fn with_ring(mut self, ring: RingConfig) -> Self {
        self.ring = ring;
        self
    }

    pub fn with_timeout_ms(mut self, timeout_ms: i32) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn with_local_mac(mut self, mac: Mac) -> Self {
        self.local_mac = Some(mac);
        self
    }

    pub fn with_soundgrid_filter(mut self, filter: SoundGridFilter) -> Self {
        self.soundgrid_filter = filter;
        self
    }

    pub fn with_drop_self_src(mut self, drop_self: bool) -> Self {
        self.drop_self_src = drop_self;
        self
    }

    pub fn with_mixed_net(mut self, mixed_net: MixedNetFilter) -> Self {
        self.mixed_net = mixed_net;
        self
    }

    pub fn with_multicast_macs(mut self, macs: Vec<Mac>) -> Self {
        self.multicast_macs = macs;
        self
    }
}

/// Network interface summary returned by `list_interfaces` (Linux).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub index: u32,
    pub mac: Mac,
    pub flags: u32,
    pub combined_queues: u32,
}
