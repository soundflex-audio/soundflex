//! Cross-platform configuration types for Linux `/dev/wsgnf` transport.
//!
//! Compiles cleanly on non-Linux hosts so workspace checks on Windows never fail.

use soundflex_protocol::eth::Mac;

/// Default device path exposed by both `openwsgnf.ko` and stock Waves `wsgnf.ko`.
pub const DEFAULT_DEVICE_PATH: &str = "/dev/wsgnf";

/// Default SoundGrid fixed Layer-2 multicast MACs subscribed without `IFF_PROMISC`.
pub const DEFAULT_SOUNDGRID_MULTICAST_MACS: &[Mac] = &[Mac([0x01, 0x1c, 0xd1, 0x00, 0x00, 0x01])];

/// Backend selection policy for opening `/dev/wsgnf`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BackendMode {
    /// Probe `OPENWSGNF_IOC_GET_CAPS`: use `FastPath` on `openwsgnf.ko`, or automatically
    /// fall back to `LegacyCompat` if the kernel returns `-EINVAL` / `-ENOTTY` (stock `wsgnf.ko`).
    #[default]
    Auto,
    /// Require `openwsgnf.ko` Raw L2 Fast Path (fail if unavailable).
    FastPath,
    /// Force Waves V17.3 Legacy compatibility mode (`AF_PACKET` control + `/dev/wsgnf` audio ring).
    LegacyCompat,
}

/// Kernel ingress hook preference for `FastPath` mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HookPreference {
    /// Prefer `netdev_rx_handler_register` and fall back to `dev_add_pack` if unavailable.
    #[default]
    Auto,
    /// Require `netdev_rx_handler_register`.
    RxHandler,
    /// Force `dev_add_pack` (useful for bridge/bond slave devices or testing fallback).
    PacketType,
}

/// Active kernel ingress hook reported by `openwsgnf.ko` in `FastPath` mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveHook {
    None,
    RxHandler,
    PacketType,
}

/// Active negotiated backend reported by `WsgnfLink::active_backend`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveBackend {
    FastPath {
        hook: ActiveHook,
        slot_size: u32,
        rx_entries: u32,
        tx_entries: u32,
    },
    LegacyCompat,
}

/// Shared RX/TX ring geometry for `FastPath` mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FastRingConfig {
    /// RX ring entry count (power of 2 in `64..=4096`).
    pub rx_entries: u32,
    /// TX ring entry count (power of 2 in `64..=4096`).
    pub tx_entries: u32,
    /// Per-slot stride in bytes (`2048` or `4096`).
    pub slot_size: u32,
}

impl Default for FastRingConfig {
    fn default() -> Self {
        Self {
            rx_entries: 1024,
            tx_entries: 512,
            slot_size: 2048,
        }
    }
}

impl FastRingConfig {
    pub fn validate(&self) -> Result<(), String> {
        let check_ring = |name: &str, v: u32| -> Result<(), String> {
            if !(64..=4096).contains(&v) || !v.is_power_of_two() {
                Err(format!("{name} ({v}) must be a power of two in 64..=4096"))
            } else {
                Ok(())
            }
        };
        check_ring("rx_entries", self.rx_entries)?;
        check_ring("tx_entries", self.tx_entries)?;
        if self.slot_size != 2048 && self.slot_size != 4096 {
            return Err(format!(
                "slot_size ({}) must be 2048 or 4096",
                self.slot_size
            ));
        }
        Ok(())
    }
}

/// Optional SoundGrid sub-filter applied inside `openwsgnf.ko` Fast Path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SoundGridFilter {
    /// Deliver all SoundGrid frames (bare `0x8908` and 802.1Q `0x8100 + 0x8908`).
    #[default]
    All,
    /// Deliver only control/clock frames (`opcode != 0`), dropping `stream.audio` (`opcode == 0`).
    ControlOnly,
    /// Deliver all control/clock frames plus `stream.audio` addressed to our local unicast MAC.
    ControlAndUnicastAudio,
}

/// Mixed-network noise filter policy for `FastPath` `rx_handler` mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MixedNetFilter {
    /// Drop unrelated broadcast/multicast/stray non-SoundGrid frames (default `true`).
    /// Local unicast IPv4/ARP/IPv6 addressed to the interface MAC always passes to the stack.
    pub drop_unrelated_noise: bool,
    /// Also pass broadcast ARP (`ff:ff:ff:ff:ff:ff`, `0x0806`) when `drop_unrelated_noise == true`.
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

/// Configuration for opening a Linux `WsgnfLink`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsgnfConfig {
    /// Linux network interface name (e.g. `"ens19"`).
    pub iface: String,
    /// Device node path (default `"/dev/wsgnf"`).
    pub device_path: String,
    /// Optional explicit local MAC (auto-queried from interface hardware MAC when `None`).
    pub local_mac: Option<Mac>,
    /// Backend selection policy (default `BackendMode::Auto`).
    pub backend: BackendMode,
    /// Kernel ingress hook preference in `FastPath` mode.
    pub hook_preference: HookPreference,
    /// Shared ring sizing in `FastPath` mode.
    pub fast_ring: FastRingConfig,
    /// `poll()` / receive timeout in milliseconds (`0` = non-blocking, `-1` = block indefinitely).
    pub timeout_ms: i32,
    /// Optional SoundGrid sub-filter in `FastPath` mode.
    pub soundgrid_filter: SoundGridFilter,
    /// Drop self-sourced SoundGrid frames in `FastPath` mode.
    pub drop_self_src: bool,
    /// Mixed-network non-SoundGrid filter policy in `FastPath` mode.
    pub mixed_net: MixedNetFilter,
    /// Fixed SoundGrid L2 multicast MACs registered without enabling `IFF_PROMISC`.
    pub multicast_macs: Vec<Mac>,
}

impl WsgnfConfig {
    pub fn new(iface: impl Into<String>) -> Self {
        Self {
            iface: iface.into(),
            device_path: DEFAULT_DEVICE_PATH.to_string(),
            local_mac: None,
            backend: BackendMode::Auto,
            hook_preference: HookPreference::Auto,
            fast_ring: FastRingConfig::default(),
            timeout_ms: 1,
            soundgrid_filter: SoundGridFilter::All,
            drop_self_src: false,
            mixed_net: MixedNetFilter::default(),
            multicast_macs: DEFAULT_SOUNDGRID_MULTICAST_MACS.to_vec(),
        }
    }

    pub fn control_only(iface: impl Into<String>) -> Self {
        Self {
            timeout_ms: 10,
            soundgrid_filter: SoundGridFilter::ControlOnly,
            ..Self::new(iface)
        }
    }

    pub fn control_and_rx_audio(iface: impl Into<String>, dst_mac: Mac) -> Self {
        Self {
            local_mac: Some(dst_mac),
            timeout_ms: 5,
            soundgrid_filter: SoundGridFilter::ControlAndUnicastAudio,
            ..Self::new(iface)
        }
    }

    pub fn loopback(iface: impl Into<String>, our_mac: Mac) -> Self {
        Self {
            local_mac: Some(our_mac),
            timeout_ms: 1,
            soundgrid_filter: SoundGridFilter::ControlAndUnicastAudio,
            drop_self_src: true,
            ..Self::new(iface)
        }
    }

    pub fn with_device_path(mut self, path: impl Into<String>) -> Self {
        self.device_path = path.into();
        self
    }

    pub fn with_backend(mut self, backend: BackendMode) -> Self {
        self.backend = backend;
        self
    }

    pub fn with_hook_preference(mut self, pref: HookPreference) -> Self {
        self.hook_preference = pref;
        self
    }

    pub fn with_fast_ring(mut self, ring: FastRingConfig) -> Self {
        self.fast_ring = ring;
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
}
