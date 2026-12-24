//! Cross-platform Layer-2 transport adapter for `soundflex-runtime`.
//!
//! - **Windows**: wraps `soundflex-transport-npcap` (`NpcapLink`, `MmcssGuard`, `list_adapters`).
//! - **Linux**: wraps `soundflex-transport-linux-xdp` (`XdpLink`) and
//!   `soundflex-transport-linux-wsgnf` (`WsgnfLink`) with the deterministic `--transport auto`
//!   selection chain:
//!   1. Native XDP: `XDP_DRV + XDP_ZEROCOPY` -> `XDP_DRV + XDP_COPY`
//!   2. `/dev/wsgnf` (`WsgnfLink` `BackendMode::Auto`: `openwsgnf` FastPath -> stock `LegacyCompat`;
//!      `meter` skips `LegacyCompat` because stock/legacy `/dev/wsgnf` cannot capture unconfigured
//!      third-party audio streams)
//!   3. Generic XDP fallback: `XDP_SKB + XDP_COPY`

use soundflex_protocol::eth::Mac;
use std::fmt;

/// Unified transport error type across Windows Npcap and Linux XDP / `/dev/wsgnf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError(pub String);

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TransportError {}

/// Compact kernel capture/drop summary across all backends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportStats {
    pub recv: u64,
    pub drop_kernel: u64,
    pub drop_iface: u64,
}

/// Zero-copy borrowed Ethernet frame returned by [`Link::recv_borrowed`].
pub struct RxFrame<'a> {
    pub data: &'a [u8],
    pub timestamp_us: u64,
}

/// User-selected `--transport <mode>` policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TransportChoice {
    /// Platform automatic selection (`Npcap` on Windows; `DRV+ZC -> DRV+COPY -> /dev/wsgnf -> SKB+COPY` on Linux).
    #[default]
    Auto,
    /// Explicit Windows Npcap transport.
    Npcap,
    /// Linux AF_XDP with full XDP fallback (`DRV+ZC -> DRV+COPY -> SKB+COPY`, never `/dev/wsgnf`).
    Xdp,
    /// Linux AF_XDP requiring native driver + zero-copy (`XDP_DRV + XDP_ZEROCOPY`).
    XdpZc,
    /// Linux AF_XDP requiring native driver (`XDP_DRV + XDP_ZEROCOPY` -> `XDP_DRV + XDP_COPY`, no SKB).
    XdpDrv,
    /// Linux AF_XDP forcing generic SKB mode (`XDP_SKB + XDP_COPY`).
    XdpSkb,
    /// Linux `/dev/wsgnf` automatic backend (`openwsgnf` FastPath -> stock `wsgnf.ko` LegacyCompat).
    Wsgnf,
    /// Linux `/dev/wsgnf` requiring `openwsgnf.ko` Raw L2 Fast Path.
    WsgnfFast,
    /// Linux `/dev/wsgnf` forcing Waves V17.3 LegacyCompat backend.
    WsgnfLegacy,
    /// Cross-platform SoundGrid-over-UDP (SG-UDP v1) Layer-3 transport (Windows & Linux).
    VsgUdp,
}

impl TransportChoice {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "npcap" => Ok(Self::Npcap),
            "xdp" => Ok(Self::Xdp),
            "xdp-zc" => Ok(Self::XdpZc),
            "xdp-drv" => Ok(Self::XdpDrv),
            "xdp-skb" => Ok(Self::XdpSkb),
            "wsgnf" => Ok(Self::Wsgnf),
            "wsgnf-fast" => Ok(Self::WsgnfFast),
            "wsgnf-legacy" => Ok(Self::WsgnfLegacy),
            "vsgudp" | "udp" => Ok(Self::VsgUdp),
            other => Err(format!(
                "invalid --transport `{other}` (expected auto|vsgudp|xdp|xdp-zc|xdp-drv|xdp-skb|wsgnf|wsgnf-fast|wsgnf-legacy|npcap)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Npcap => "npcap",
            Self::Xdp => "xdp",
            Self::XdpZc => "xdp-zc",
            Self::XdpDrv => "xdp-drv",
            Self::XdpSkb => "xdp-skb",
            Self::Wsgnf => "wsgnf",
            Self::WsgnfFast => "wsgnf-fast",
            Self::WsgnfLegacy => "wsgnf-legacy",
            Self::VsgUdp => "vsgudp",
        }
    }
}

/// Semantic capture/filter purpose for opening a Layer-2 SoundGrid [`Link`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportPurpose {
    /// Zero TX, non-promiscuous, SoundGrid control frames only.
    Passive,
    /// Zero TX, non-promiscuous capture of SoundGrid control/sync frames (including replies
    /// sourced by `target_mac`) plus unicast `stream.audio` addressed to `target_mac`.
    PassiveCapture { target_mac: Mac },
    /// Zero TX, non-promiscuous, observe all incoming SoundGrid audio streams.
    Meter,
    /// Zero audio TX, control frames for `our_mac` (excludes self-source echo).
    Control { our_mac: Mac },
    /// Zero audio TX, control + unicast audio addressed to `our_mac`.
    RxWav { our_mac: Mac },
    /// Low-latency 1 ms wakeup, control + unicast audio for `our_mac`.
    Loopback { our_mac: Mac },
    /// Low-latency 1 ms wakeup, promiscuous capture of ALL SoundGrid `0x8908` / `0x8100+0x8908`
    /// control and audio frames (for L2 <-> L3 edge bridges).
    Bridge,
}

/// Cross-platform transport open parameters.
#[derive(Clone, Debug)]
pub struct TransportConfig {
    pub iface: String,
    pub choice: TransportChoice,
    pub purpose: TransportPurpose,
}

impl TransportConfig {
    pub fn new(iface: impl Into<String>, choice: TransportChoice, purpose: TransportPurpose) -> Self {
        Self {
            iface: iface.into(),
            choice,
            purpose,
        }
    }
}

/// Platform-abstracted real-time scheduling guard (Windows MMCSS `Pro Audio`; no-op on Linux
/// because Linux transports use event-driven `poll()` rather than busy-wait `SCHED_FIFO`).
pub struct RtGuard {
    #[cfg(windows)]
    _inner: Option<soundflex_transport_npcap::MmcssGuard>,
}

impl RtGuard {
    pub fn enter_pro_audio() -> Option<Self> {
        #[cfg(windows)]
        {
            soundflex_transport_npcap::MmcssGuard::enter_pro_audio()
                .map(|g| Self { _inner: Some(g) })
        }
        #[cfg(not(windows))]
        {
            None
        }
    }
}

/// Pin the current thread to the given logical-CPU affinity bitmask.
pub fn set_current_thread_affinity(mask: usize) -> Result<usize, TransportError> {
    #[cfg(windows)]
    {
        soundflex_transport_npcap::set_current_thread_affinity(mask)
            .map_err(|e| TransportError(e.0))
    }
    #[cfg(target_os = "linux")]
    {
        soundflex_transport_linux_xdp::set_current_thread_affinity(mask)
            .map_err(|e| TransportError(e.0))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = mask;
        Err(TransportError(
            "CPU affinity is not supported on this platform".into(),
        ))
    }
}

/// Return the hardware MAC address of `iface` on Linux (used to default `--mac` in non-promisc
/// modes and to warn on mismatch).
#[cfg(target_os = "linux")]
pub fn iface_hardware_mac(iface: &str) -> Result<Mac, TransportError> {
    soundflex_transport_linux_xdp::iface_mac(iface).map_err(|e| TransportError(e.0))
}

/// Print available network interfaces in the platform-appropriate format.
pub fn list_interfaces() -> Result<(), String> {
    #[cfg(windows)]
    {
        let devs = soundflex_transport_npcap::list_adapters().map_err(|e| e.to_string())?;
        for (i, d) in devs.iter().enumerate() {
            println!("[{i:2}] {} | {}", d.description, d.name);
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let devs = soundflex_transport_linux_xdp::list_interfaces().map_err(|e| e.to_string())?;
        for (i, d) in devs.iter().enumerate() {
            let operstate = std::fs::read_to_string(format!("/sys/class/net/{}/operstate", d.name))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            let driver = std::fs::read_link(format!("/sys/class/net/{}/device/driver", d.name))
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .unwrap_or_else(|| "-".to_string());
            let up_tag = if (d.flags & soundflex_transport_linux_xdp::IFF_UP) != 0 {
                "UP"
            } else {
                "DOWN"
            };
            println!(
                "[{i:2}] {:<12} idx={:<2} mac={} state={:<7} ({up_tag}) flags=0x{:04x} driver={driver}",
                d.name, d.index, d.mac, operstate, d.flags
            );
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err("list-ifaces is only supported on Windows and Linux".into())
    }
}

// ============================================================================
// Linux `--transport auto` deterministic probe state machine (platform-portable
// so the decision chain itself is unit-tested unconditionally on every OS).
// ============================================================================

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsgnfProbeKind {
    FastPath,
    LegacyCompat,
}

#[cfg(any(target_os = "linux", test))]
pub trait AutoProbeOps {
    type Link;

    fn open_xdp_drv_zc(&mut self) -> Result<(Self::Link, String), TransportError>;
    fn open_xdp_drv_copy(&mut self) -> Result<(Self::Link, String), TransportError>;
    fn wsgnf_device_exists(&self) -> bool;
    fn open_wsgnf_auto(&mut self) -> Result<(Self::Link, WsgnfProbeKind, String), TransportError>;
    fn open_xdp_skb(&mut self) -> Result<(Self::Link, String), TransportError>;
}

/// Deterministic Linux `--transport auto` selection chain:
/// 1. `XDP_DRV + XDP_ZEROCOPY`
/// 2. `XDP_DRV + XDP_COPY`
/// 3. `/dev/wsgnf` (`BackendMode::Auto`: `FastPath` or `LegacyCompat`, skipping `LegacyCompat` for `Meter`)
/// 4. `XDP_SKB + XDP_COPY`
#[cfg(any(target_os = "linux", test))]
pub fn open_auto_with_ops<P: AutoProbeOps>(
    purpose: TransportPurpose,
    ops: &mut P,
) -> Result<(P::Link, String), TransportError> {
    let mut attempts: Vec<String> = Vec::with_capacity(4);

    match ops.open_xdp_drv_zc() {
        Ok(hit) => return Ok(hit),
        Err(e) => attempts.push(format!("xdp(DRV+ZC): {e}")),
    }

    match ops.open_xdp_drv_copy() {
        Ok(hit) => return Ok(hit),
        Err(e) => attempts.push(format!("xdp(DRV+COPY): {e}")),
    }

    if ops.wsgnf_device_exists() {
        match ops.open_wsgnf_auto() {
            Ok((link, WsgnfProbeKind::LegacyCompat, _))
                if matches!(
                    purpose,
                    TransportPurpose::Meter | TransportPurpose::PassiveCapture { .. } | TransportPurpose::Bridge
                ) =>
            {
                drop(link);
                attempts.push(
                    "wsgnf(LegacyCompat): skipped for passive/meter capture (cannot capture unconfigured third-party audio streams)"
                        .to_string(),
                );
            }
            Ok((link, _, desc)) => return Ok((link, desc)),
            Err(e) => attempts.push(format!("wsgnf(Auto): {e}")),
        }
    } else {
        attempts.push("wsgnf: /dev/wsgnf not present".to_string());
    }

    match ops.open_xdp_skb() {
        Ok(hit) => return Ok(hit),
        Err(e) => attempts.push(format!("xdp(SKB+COPY): {e}")),
    }

    Err(TransportError(format!(
        "auto transport selection failed all candidates: {}",
        attempts.join(" | ")
    )))
}

// ============================================================================
// Platform `Link` implementations
// ============================================================================

#[cfg(windows)]
mod platform {
    use super::*;
    use soundflex_protocol::eth::MAX_ETH_FRAME_LEN;
    use soundflex_protocol::transport::FrameTransport;
    use soundflex_transport_npcap::{
        bpf_control_and_rx_audio, bpf_control_only, bpf_loopback, NpcapConfig, NpcapLink,
    };
    use soundflex_transport_vsgudp::{VsgUdpConfig, VsgUdpTransport};

    enum WindowsBackend {
        Npcap(NpcapLink),
        VsgUdp {
            transport: Box<VsgUdpTransport>,
            rx_buf: Box<[u8; MAX_ETH_FRAME_LEN]>,
        },
    }

    pub struct Link {
        inner: WindowsBackend,
        summary: String,
    }

    impl Link {
        pub fn open(cfg: &TransportConfig) -> Result<Self, TransportError> {
            if cfg.choice == TransportChoice::VsgUdp {
                let ucfg =
                    VsgUdpConfig::parse_spec(&cfg.iface).map_err(|e| TransportError(e.to_string()))?;
                let transport =
                    VsgUdpTransport::open(ucfg).map_err(|e| TransportError(e.to_string()))?;
                let summary = format!(
                    "[TRANSPORT] vsgudp (audio={}, ctrl={})",
                    transport.local_audio_addr(),
                    transport.local_ctrl_addr()
                );
                return Ok(Self {
                    inner: WindowsBackend::VsgUdp {
                        transport: Box::new(transport),
                        rx_buf: Box::new([0u8; MAX_ETH_FRAME_LEN]),
                    },
                    summary,
                });
            }

            match cfg.choice {
                TransportChoice::Auto | TransportChoice::Npcap => {}
                other => {
                    return Err(TransportError(format!(
                        "--transport {} is only supported on Linux (Windows uses auto|npcap|vsgudp)",
                        other.as_str()
                    )));
                }
            }

            let npcap_cfg = match cfg.purpose {
                TransportPurpose::Passive => NpcapConfig::control_only(&cfg.iface, false),
                TransportPurpose::PassiveCapture { target_mac } => NpcapConfig {
                    iface: cfg.iface.clone(),
                    promisc: false,
                    timeout_ms: 5,
                    buffer_bytes: 8 * 1024 * 1024,
                    immediate_mode: true,
                    bpf_filter: bpf_control_and_rx_audio(target_mac),
                    mintocopy: Some(0),
                },
                TransportPurpose::Meter => NpcapConfig {
                    iface: cfg.iface.clone(),
                    promisc: false,
                    timeout_ms: 10,
                    buffer_bytes: 8 * 1024 * 1024,
                    immediate_mode: true,
                    bpf_filter: "(ether[12:2] == 0x8908 and ether[24] == 0) or \
                                 (ether[12:2] == 0x8100 and ether[16:2] == 0x8908 and ether[28] == 0)"
                        .to_string(),
                    mintocopy: Some(0),
                },
                TransportPurpose::Control { our_mac } => NpcapConfig {
                    iface: cfg.iface.clone(),
                    promisc: true,
                    timeout_ms: 5,
                    buffer_bytes: 4 * 1024 * 1024,
                    immediate_mode: true,
                    bpf_filter: format!(
                        "not ether src {our_mac} and ({})",
                        bpf_control_only()
                    ),
                    mintocopy: Some(0),
                },
                TransportPurpose::RxWav { our_mac } => NpcapConfig {
                    iface: cfg.iface.clone(),
                    promisc: true,
                    timeout_ms: 5,
                    buffer_bytes: 8 * 1024 * 1024,
                    immediate_mode: true,
                    bpf_filter: bpf_loopback(our_mac),
                    mintocopy: Some(0),
                },
                TransportPurpose::Loopback { our_mac } => {
                    NpcapConfig::loopback(cfg.iface.clone(), our_mac)
                }
                TransportPurpose::Bridge => NpcapConfig {
                    iface: cfg.iface.clone(),
                    promisc: true,
                    timeout_ms: 1,
                    buffer_bytes: 8 * 1024 * 1024,
                    immediate_mode: true,
                    bpf_filter: "(ether[12:2] == 0x8908) or (ether[12:2] == 0x8100 and ether[16:2] == 0x8908)".to_string(),
                    mintocopy: Some(0),
                }
            };

            let inner = NpcapLink::open(&npcap_cfg).map_err(|e| TransportError(e.0))?;
            let summary = format!("[TRANSPORT] npcap (iface={})", cfg.iface);
            Ok(Self {
                inner: WindowsBackend::Npcap(inner),
                summary,
            })
        }

        pub fn summary(&self) -> &str {
            &self.summary
        }

        pub fn recv_borrowed(&mut self) -> Result<Option<RxFrame<'_>>, TransportError> {
            match &mut self.inner {
                WindowsBackend::Npcap(l) => l
                    .recv_borrowed()
                    .map(|opt| {
                        opt.map(|f| RxFrame {
                            data: f.data,
                            timestamp_us: f.timestamp_us,
                        })
                    })
                    .map_err(|e| TransportError(e.0)),
                WindowsBackend::VsgUdp { transport, rx_buf } => {
                    match transport.recv_frame(rx_buf.as_mut_slice()) {
                        Ok(Some((len, ts))) => Ok(Some(RxFrame {
                            data: &rx_buf[..len],
                            timestamp_us: ts,
                        })),
                        Ok(None) => Ok(None),
                        Err(e) => Err(TransportError(e.to_string())),
                    }
                }
            }
        }

        pub fn recv_into(&mut self, dst: &mut [u8]) -> Result<Option<(usize, u64)>, TransportError> {
            match &mut self.inner {
                WindowsBackend::Npcap(l) => l.recv_into(dst).map_err(|e| TransportError(e.0)),
                WindowsBackend::VsgUdp { transport, .. } => transport
                    .recv_frame(dst)
                    .map_err(|e| TransportError(e.to_string())),
            }
        }

        pub fn send_raw(&mut self, frame: &[u8]) -> Result<(), TransportError> {
            match &mut self.inner {
                WindowsBackend::Npcap(l) => l.send_raw(frame).map_err(|e| TransportError(e.0)),
                WindowsBackend::VsgUdp { transport, .. } => transport
                    .send_frame(frame)
                    .map_err(|e| TransportError(e.to_string())),
            }
        }

        pub fn kernel_stats(&self) -> Option<TransportStats> {
            match &self.inner {
                WindowsBackend::Npcap(l) => l.kernel_stats().map(|st| TransportStats {
                    recv: u64::from(st.recv),
                    drop_kernel: u64::from(st.drop_kernel),
                    drop_iface: u64::from(st.drop_iface),
                }),
                WindowsBackend::VsgUdp { transport, .. } => {
                    let st = transport.stats();
                    Some(TransportStats {
                        recv: st.rx_frames_out,
                        drop_kernel: st.rx_whitelist_dropped + st.rx_unknown_peer_dropped,
                        drop_iface: st.tx_non_sg_dropped + st.tx_no_peer_dropped,
                    })
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use soundflex_transport_linux_wsgnf::{
        ActiveBackend, ActiveHook, BackendMode, SoundGridFilter as WsgnfSgFilter, WsgnfConfig,
        WsgnfLink, DEFAULT_DEVICE_PATH,
    };
    use soundflex_transport_linux_xdp::{
        AttachMethod, AttachMode, CopyMode, SoundGridFilter as XdpSgFilter, XdpConfig, XdpLink,
        XdpMode,
    };
    use std::path::Path;

    use soundflex_protocol::eth::MAX_ETH_FRAME_LEN;
    use soundflex_protocol::transport::FrameTransport;
    use soundflex_transport_vsgudp::{VsgUdpConfig, VsgUdpTransport};

    enum LinuxBackend {
        Xdp(Box<XdpLink>),
        Wsgnf(Box<WsgnfLink>),
        VsgUdp {
            transport: Box<VsgUdpTransport>,
            rx_buf: Box<[u8; MAX_ETH_FRAME_LEN]>,
        },
    }

    pub struct Link {
        inner: LinuxBackend,
        summary: String,
    }

    fn format_xdp_summary(link: &XdpLink) -> String {
        let m = link.active_mode();
        let mode_str = match (m.attach_mode, m.copy_mode) {
            (AttachMode::Driver, CopyMode::ZeroCopy) => "DRV+ZC",
            (AttachMode::Driver, CopyMode::Copy) => "DRV+COPY",
            (AttachMode::Skb, CopyMode::Copy) => "SKB+COPY",
            (AttachMode::Skb, CopyMode::ZeroCopy) => "SKB+ZC",
        };
        let method_str = match m.attach_method {
            AttachMethod::BpfLink => "bpf_link",
            AttachMethod::Netlink => "netlink",
        };
        format!(
            "[TRANSPORT] xdp ({mode_str}, queues={:?}, {method_str})",
            link.bound_queues()
        )
    }

    fn format_wsgnf_summary(link: &WsgnfLink) -> String {
        match link.active_backend() {
            ActiveBackend::FastPath { hook, .. } => {
                let hook_str = match hook {
                    ActiveHook::RxHandler => "RxHandler",
                    ActiveHook::PacketType => "PacketType",
                    ActiveHook::None => "None",
                };
                format!("[TRANSPORT] wsgnf (FastPath/{hook_str})")
            }
            ActiveBackend::LegacyCompat => "[TRANSPORT] wsgnf (LegacyCompat)".to_string(),
        }
    }

    fn build_xdp_config(iface: &str, purpose: TransportPurpose, mode: XdpMode) -> XdpConfig {
        let base = match purpose {
            TransportPurpose::Passive => XdpConfig::new(iface)
                .with_soundgrid_filter(XdpSgFilter::ControlOnly)
                .with_drop_self_src(true)
                .with_timeout_ms(10),
            TransportPurpose::PassiveCapture { target_mac } => XdpConfig::new(iface)
                .with_local_mac(target_mac)
                .with_soundgrid_filter(XdpSgFilter::ControlAndUnicastAudio)
                .with_drop_self_src(false)
                .with_timeout_ms(5),
            TransportPurpose::Meter => XdpConfig::new(iface)
                .with_soundgrid_filter(XdpSgFilter::All)
                .with_drop_self_src(false)
                .with_timeout_ms(10),
            TransportPurpose::Control { our_mac } => XdpConfig::new(iface)
                .with_local_mac(our_mac)
                .with_soundgrid_filter(XdpSgFilter::ControlOnly)
                .with_drop_self_src(true)
                .with_timeout_ms(5),
            TransportPurpose::RxWav { our_mac } => XdpConfig::new(iface)
                .with_local_mac(our_mac)
                .with_soundgrid_filter(XdpSgFilter::ControlAndUnicastAudio)
                .with_drop_self_src(true)
                .with_timeout_ms(5),
            TransportPurpose::Loopback { our_mac } => XdpConfig::loopback(iface, our_mac),
            TransportPurpose::Bridge => XdpConfig::new(iface)
                .with_soundgrid_filter(XdpSgFilter::All)
                .with_drop_self_src(false)
                .with_timeout_ms(1),
        };
        base.with_mode(mode)
    }

    fn build_wsgnf_config(
        iface: &str,
        purpose: TransportPurpose,
        backend: BackendMode,
    ) -> WsgnfConfig {
        let base = match purpose {
            TransportPurpose::Passive => WsgnfConfig::new(iface)
                .with_soundgrid_filter(WsgnfSgFilter::ControlOnly)
                .with_drop_self_src(true)
                .with_timeout_ms(10),
            TransportPurpose::PassiveCapture { target_mac } => WsgnfConfig::new(iface)
                .with_local_mac(target_mac)
                .with_soundgrid_filter(WsgnfSgFilter::ControlAndUnicastAudio)
                .with_drop_self_src(false)
                .with_timeout_ms(5),
            TransportPurpose::Meter => WsgnfConfig::new(iface)
                .with_soundgrid_filter(WsgnfSgFilter::All)
                .with_drop_self_src(false)
                .with_timeout_ms(10),
            TransportPurpose::Control { our_mac } => WsgnfConfig::new(iface)
                .with_local_mac(our_mac)
                .with_soundgrid_filter(WsgnfSgFilter::ControlOnly)
                .with_drop_self_src(true)
                .with_timeout_ms(5),
            TransportPurpose::RxWav { our_mac } => WsgnfConfig::new(iface)
                .with_local_mac(our_mac)
                .with_soundgrid_filter(WsgnfSgFilter::ControlAndUnicastAudio)
                .with_drop_self_src(true)
                .with_timeout_ms(5),
            TransportPurpose::Loopback { our_mac } => WsgnfConfig::loopback(iface, our_mac),
            TransportPurpose::Bridge => WsgnfConfig::new(iface)
                .with_soundgrid_filter(WsgnfSgFilter::All)
                .with_drop_self_src(false)
                .with_timeout_ms(1),
        };
        base.with_backend(backend)
    }

    struct RealLinuxProbe<'a> {
        iface: &'a str,
        purpose: TransportPurpose,
    }

    impl AutoProbeOps for RealLinuxProbe<'_> {
        type Link = LinuxBackend;

        fn open_xdp_drv_zc(&mut self) -> Result<(Self::Link, String), TransportError> {
            let cfg = build_xdp_config(self.iface, self.purpose, XdpMode::DrvZeroCopy);
            let link = XdpLink::open(&cfg).map_err(|e| TransportError(e.0))?;
            let desc = format_xdp_summary(&link);
            Ok((LinuxBackend::Xdp(Box::new(link)), desc))
        }

        fn open_xdp_drv_copy(&mut self) -> Result<(Self::Link, String), TransportError> {
            let cfg = build_xdp_config(self.iface, self.purpose, XdpMode::DrvCopy);
            let link = XdpLink::open(&cfg).map_err(|e| TransportError(e.0))?;
            let desc = format_xdp_summary(&link);
            Ok((LinuxBackend::Xdp(Box::new(link)), desc))
        }

        fn wsgnf_device_exists(&self) -> bool {
            Path::new(DEFAULT_DEVICE_PATH).exists()
        }

        fn open_wsgnf_auto(
            &mut self,
        ) -> Result<(Self::Link, WsgnfProbeKind, String), TransportError> {
            let cfg = build_wsgnf_config(self.iface, self.purpose, BackendMode::Auto);
            let link = WsgnfLink::open(&cfg).map_err(|e| TransportError(e.0))?;
            let kind = match link.active_backend() {
                ActiveBackend::FastPath { .. } => WsgnfProbeKind::FastPath,
                ActiveBackend::LegacyCompat => WsgnfProbeKind::LegacyCompat,
            };
            let desc = format_wsgnf_summary(&link);
            Ok((LinuxBackend::Wsgnf(Box::new(link)), kind, desc))
        }

        fn open_xdp_skb(&mut self) -> Result<(Self::Link, String), TransportError> {
            let cfg = build_xdp_config(self.iface, self.purpose, XdpMode::SkbCopy);
            let link = XdpLink::open(&cfg).map_err(|e| TransportError(e.0))?;
            let desc = format_xdp_summary(&link);
            Ok((LinuxBackend::Xdp(Box::new(link)), desc))
        }
    }

    impl Link {
        pub fn open(cfg: &TransportConfig) -> Result<Self, TransportError> {
            let (inner, summary) = match cfg.choice {
                TransportChoice::Npcap => {
                    return Err(TransportError(
                        "--transport npcap is only supported on Windows (use auto|vsgudp|xdp|xdp-zc|xdp-drv|xdp-skb|wsgnf|wsgnf-fast|wsgnf-legacy)".into(),
                    ));
                }
                TransportChoice::VsgUdp => {
                    let ucfg = VsgUdpConfig::parse_spec(&cfg.iface)
                        .map_err(|e| TransportError(e.to_string()))?;
                    let transport =
                        VsgUdpTransport::open(ucfg).map_err(|e| TransportError(e.to_string()))?;
                    let desc = format!(
                        "[TRANSPORT] vsgudp (audio={}, ctrl={})",
                        transport.local_audio_addr(),
                        transport.local_ctrl_addr()
                    );
                    (
                        LinuxBackend::VsgUdp {
                            transport: Box::new(transport),
                            rx_buf: Box::new([0u8; MAX_ETH_FRAME_LEN]),
                        },
                        desc,
                    )
                }
                TransportChoice::Auto => {
                    let mut probe = RealLinuxProbe {
                        iface: &cfg.iface,
                        purpose: cfg.purpose,
                    };
                    open_auto_with_ops(cfg.purpose, &mut probe)?
                }
                TransportChoice::Xdp => {
                    let xcfg = build_xdp_config(&cfg.iface, cfg.purpose, XdpMode::Auto);
                    let link = XdpLink::open(&xcfg).map_err(|e| TransportError(e.0))?;
                    let desc = format_xdp_summary(&link);
                    (LinuxBackend::Xdp(Box::new(link)), desc)
                }
                TransportChoice::XdpZc => {
                    let xcfg = build_xdp_config(&cfg.iface, cfg.purpose, XdpMode::DrvZeroCopy);
                    let link = XdpLink::open(&xcfg).map_err(|e| TransportError(e.0))?;
                    let desc = format_xdp_summary(&link);
                    (LinuxBackend::Xdp(Box::new(link)), desc)
                }
                TransportChoice::XdpDrv => {
                    let zc_cfg = build_xdp_config(&cfg.iface, cfg.purpose, XdpMode::DrvZeroCopy);
                    match XdpLink::open(&zc_cfg) {
                        Ok(link) => {
                            let desc = format_xdp_summary(&link);
                            (LinuxBackend::Xdp(Box::new(link)), desc)
                        }
                        Err(e_zc) => {
                            let cp_cfg = build_xdp_config(&cfg.iface, cfg.purpose, XdpMode::DrvCopy);
                            let link = XdpLink::open(&cp_cfg).map_err(|e_cp| {
                                TransportError(format!(
                                    "xdp-drv failed: DRV+ZC ({e_zc}) | DRV+COPY ({e_cp})"
                                ))
                            })?;
                            let desc = format_xdp_summary(&link);
                            (LinuxBackend::Xdp(Box::new(link)), desc)
                        }
                    }
                }
                TransportChoice::XdpSkb => {
                    let xcfg = build_xdp_config(&cfg.iface, cfg.purpose, XdpMode::SkbCopy);
                    let link = XdpLink::open(&xcfg).map_err(|e| TransportError(e.0))?;
                    let desc = format_xdp_summary(&link);
                    (LinuxBackend::Xdp(Box::new(link)), desc)
                }
                TransportChoice::Wsgnf => {
                    let wcfg = build_wsgnf_config(&cfg.iface, cfg.purpose, BackendMode::Auto);
                    let link = WsgnfLink::open(&wcfg).map_err(|e| TransportError(e.0))?;
                    if matches!(
                        cfg.purpose,
                        TransportPurpose::Meter | TransportPurpose::PassiveCapture { .. } | TransportPurpose::Bridge
                    ) && matches!(link.active_backend(), ActiveBackend::LegacyCompat)
                    {
                        drop(link);
                        return Err(TransportError(
                            "passive/meter capture cannot run on `/dev/wsgnf` LegacyCompat (stock wsgnf.ko only delivers configured unicast audio bundles); use `--transport auto`, `wsgnf-fast`, or `xdp-skb`".into(),
                        ));
                    }
                    let desc = format_wsgnf_summary(&link);
                    (LinuxBackend::Wsgnf(Box::new(link)), desc)
                }
                TransportChoice::WsgnfFast => {
                    let wcfg = build_wsgnf_config(&cfg.iface, cfg.purpose, BackendMode::FastPath);
                    let link = WsgnfLink::open(&wcfg).map_err(|e| TransportError(e.0))?;
                    let desc = format_wsgnf_summary(&link);
                    (LinuxBackend::Wsgnf(Box::new(link)), desc)
                }
                TransportChoice::WsgnfLegacy => {
                    if matches!(
                        cfg.purpose,
                        TransportPurpose::Meter | TransportPurpose::PassiveCapture { .. } | TransportPurpose::Bridge
                    ) {
                        return Err(TransportError(
                            "passive/meter capture is incompatible with `--transport wsgnf-legacy` (LegacyCompat only receives configured unicast audio bundles, not unconfigured third-party streams); use `--transport auto`, `wsgnf-fast`, or `xdp-skb`".into(),
                        ));
                    }
                    let wcfg =
                        build_wsgnf_config(&cfg.iface, cfg.purpose, BackendMode::LegacyCompat);
                    let link = WsgnfLink::open(&wcfg).map_err(|e| TransportError(e.0))?;
                    let desc = format_wsgnf_summary(&link);
                    (LinuxBackend::Wsgnf(Box::new(link)), desc)
                }
            };

            Ok(Self { inner, summary })
        }

        pub fn summary(&self) -> &str {
            &self.summary
        }

        pub fn recv_borrowed(&mut self) -> Result<Option<RxFrame<'_>>, TransportError> {
            match &mut self.inner {
                LinuxBackend::Xdp(l) => l
                    .recv_borrowed()
                    .map(|opt| {
                        opt.map(|f| RxFrame {
                            data: f.data,
                            timestamp_us: f.timestamp_us,
                        })
                    })
                    .map_err(|e| TransportError(e.0)),
                LinuxBackend::Wsgnf(l) => l
                    .recv_borrowed()
                    .map(|opt| {
                        opt.map(|f| RxFrame {
                            data: f.data,
                            timestamp_us: f.timestamp_us,
                        })
                    })
                    .map_err(|e| TransportError(e.0)),
                LinuxBackend::VsgUdp { transport, rx_buf } => {
                    match transport.recv_frame(rx_buf.as_mut_slice()) {
                        Ok(Some((len, ts))) => Ok(Some(RxFrame {
                            data: &rx_buf[..len],
                            timestamp_us: ts,
                        })),
                        Ok(None) => Ok(None),
                        Err(e) => Err(TransportError(e.to_string())),
                    }
                }
            }
        }

        pub fn recv_into(&mut self, dst: &mut [u8]) -> Result<Option<(usize, u64)>, TransportError> {
            match &mut self.inner {
                LinuxBackend::Xdp(l) => l.recv_into(dst).map_err(|e| TransportError(e.0)),
                LinuxBackend::Wsgnf(l) => l.recv_into(dst).map_err(|e| TransportError(e.0)),
                LinuxBackend::VsgUdp { transport, .. } => transport
                    .recv_frame(dst)
                    .map_err(|e| TransportError(e.to_string())),
            }
        }

        pub fn send_raw(&mut self, frame: &[u8]) -> Result<(), TransportError> {
            match &mut self.inner {
                LinuxBackend::Xdp(l) => l.send_raw(frame).map_err(|e| TransportError(e.0)),
                LinuxBackend::Wsgnf(l) => l.send_raw(frame).map_err(|e| TransportError(e.0)),
                LinuxBackend::VsgUdp { transport, .. } => transport
                    .send_frame(frame)
                    .map_err(|e| TransportError(e.to_string())),
            }
        }

        pub fn kernel_stats(&self) -> Option<TransportStats> {
            match &self.inner {
                LinuxBackend::Xdp(l) => l.kernel_stats().map(|st| TransportStats {
                    recv: st.recv,
                    drop_kernel: st.drop_kernel,
                    drop_iface: st.drop_iface,
                }),
                LinuxBackend::Wsgnf(l) => l.kernel_stats().map(|st| TransportStats {
                    recv: st.recv,
                    drop_kernel: st.drop_kernel,
                    drop_iface: st.drop_iface,
                }),
                LinuxBackend::VsgUdp { transport, .. } => {
                    let st = transport.stats();
                    Some(TransportStats {
                        recv: st.rx_frames_out,
                        drop_kernel: st.rx_whitelist_dropped + st.rx_unknown_peer_dropped,
                        drop_iface: st.tx_non_sg_dropped + st.tx_no_peer_dropped,
                    })
                }
            }
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    use super::*;

    pub struct Link;

    impl Link {
        pub fn open(_cfg: &TransportConfig) -> Result<Self, TransportError> {
            Err(TransportError(
                "soundflex-runtime transport is only supported on Windows and Linux".into(),
            ))
        }

        pub fn summary(&self) -> &str {
            "[TRANSPORT] unsupported"
        }

        pub fn recv_borrowed(&mut self) -> Result<Option<RxFrame<'_>>, TransportError> {
            Ok(None)
        }

        pub fn recv_into(&mut self, _dst: &mut [u8]) -> Result<Option<(usize, u64)>, TransportError> {
            Ok(None)
        }

        pub fn send_raw(&mut self, _frame: &[u8]) -> Result<(), TransportError> {
            Ok(())
        }

        pub fn kernel_stats(&self) -> Option<TransportStats> {
            None
        }
    }
}

pub use platform::Link;

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockProbe {
        drv_zc_ok: bool,
        drv_copy_ok: bool,
        wsgnf_dev: bool,
        wsgnf_result: Option<WsgnfProbeKind>,
        skb_ok: bool,
        calls: Vec<&'static str>,
    }

    impl AutoProbeOps for MockProbe {
        type Link = &'static str;

        fn open_xdp_drv_zc(&mut self) -> Result<(Self::Link, String), TransportError> {
            self.calls.push("drv_zc");
            if self.drv_zc_ok {
                Ok(("drv_zc", "[TRANSPORT] xdp (DRV+ZC, queues=[0], bpf_link)".into()))
            } else {
                Err(TransportError("EOPNOTSUPP".into()))
            }
        }

        fn open_xdp_drv_copy(&mut self) -> Result<(Self::Link, String), TransportError> {
            self.calls.push("drv_copy");
            if self.drv_copy_ok {
                Ok((
                    "drv_copy",
                    "[TRANSPORT] xdp (DRV+COPY, queues=[0], bpf_link)".into(),
                ))
            } else {
                Err(TransportError("EOPNOTSUPP".into()))
            }
        }

        fn wsgnf_device_exists(&self) -> bool {
            self.wsgnf_dev
        }

        fn open_wsgnf_auto(
            &mut self,
        ) -> Result<(Self::Link, WsgnfProbeKind, String), TransportError> {
            self.calls.push("wsgnf_auto");
            match self.wsgnf_result {
                Some(WsgnfProbeKind::FastPath) => Ok((
                    "wsgnf_fast",
                    WsgnfProbeKind::FastPath,
                    "[TRANSPORT] wsgnf (FastPath/RxHandler)".into(),
                )),
                Some(WsgnfProbeKind::LegacyCompat) => Ok((
                    "wsgnf_legacy",
                    WsgnfProbeKind::LegacyCompat,
                    "[TRANSPORT] wsgnf (LegacyCompat)".into(),
                )),
                None => Err(TransportError("EBUSY".into())),
            }
        }

        fn open_xdp_skb(&mut self) -> Result<(Self::Link, String), TransportError> {
            self.calls.push("skb");
            if self.skb_ok {
                Ok((
                    "skb",
                    "[TRANSPORT] xdp (SKB+COPY, queues=[0], bpf_link)".into(),
                ))
            } else {
                Err(TransportError("EPERM".into()))
            }
        }
    }

    #[test]
    fn transport_choice_parses_all_cli_values() {
        assert_eq!(TransportChoice::parse("auto").unwrap(), TransportChoice::Auto);
        assert_eq!(
            TransportChoice::parse("npcap").unwrap(),
            TransportChoice::Npcap
        );
        assert_eq!(TransportChoice::parse("xdp").unwrap(), TransportChoice::Xdp);
        assert_eq!(
            TransportChoice::parse("xdp-zc").unwrap(),
            TransportChoice::XdpZc
        );
        assert_eq!(
            TransportChoice::parse("xdp-drv").unwrap(),
            TransportChoice::XdpDrv
        );
        assert_eq!(
            TransportChoice::parse("xdp-skb").unwrap(),
            TransportChoice::XdpSkb
        );
        assert_eq!(
            TransportChoice::parse("wsgnf").unwrap(),
            TransportChoice::Wsgnf
        );
        assert_eq!(
            TransportChoice::parse("wsgnf-fast").unwrap(),
            TransportChoice::WsgnfFast
        );
        assert_eq!(
            TransportChoice::parse("wsgnf-legacy").unwrap(),
            TransportChoice::WsgnfLegacy
        );
        assert!(TransportChoice::parse("bogus").is_err());
    }

    #[test]
    fn auto_prefers_native_xdp_drv_zc_over_everything() {
        let mut m = MockProbe {
            drv_zc_ok: true,
            drv_copy_ok: true,
            wsgnf_dev: true,
            wsgnf_result: Some(WsgnfProbeKind::FastPath),
            skb_ok: true,
            ..Default::default()
        };
        let (link, desc) = open_auto_with_ops(
            TransportPurpose::Loopback { our_mac: Mac::ZERO },
            &mut m,
        )
        .unwrap();
        assert_eq!(link, "drv_zc");
        assert!(desc.contains("DRV+ZC"));
        assert_eq!(m.calls, vec!["drv_zc"]);
    }

    #[test]
    fn auto_falls_back_drv_zc_to_drv_copy_without_probing_wsgnf() {
        let mut m = MockProbe {
            drv_zc_ok: false,
            drv_copy_ok: true,
            wsgnf_dev: true,
            wsgnf_result: Some(WsgnfProbeKind::FastPath),
            skb_ok: true,
            ..Default::default()
        };
        let (link, desc) = open_auto_with_ops(
            TransportPurpose::Loopback { our_mac: Mac::ZERO },
            &mut m,
        )
        .unwrap();
        assert_eq!(link, "drv_copy");
        assert!(desc.contains("DRV+COPY"));
        assert_eq!(m.calls, vec!["drv_zc", "drv_copy"]);
    }

    #[test]
    fn auto_uses_wsgnf_when_native_xdp_unsupported() {
        let mut m = MockProbe {
            drv_zc_ok: false,
            drv_copy_ok: false,
            wsgnf_dev: true,
            wsgnf_result: Some(WsgnfProbeKind::FastPath),
            skb_ok: true,
            ..Default::default()
        };
        let (link, desc) = open_auto_with_ops(
            TransportPurpose::Loopback { our_mac: Mac::ZERO },
            &mut m,
        )
        .unwrap();
        assert_eq!(link, "wsgnf_fast");
        assert!(desc.contains("FastPath"));
        assert_eq!(m.calls, vec!["drv_zc", "drv_copy", "wsgnf_auto"]);
    }

    #[test]
    fn auto_falls_back_to_xdp_skb_when_wsgnf_absent_or_failed() {
        let mut m = MockProbe {
            drv_zc_ok: false,
            drv_copy_ok: false,
            wsgnf_dev: false,
            wsgnf_result: None,
            skb_ok: true,
            ..Default::default()
        };
        let (link, desc) = open_auto_with_ops(
            TransportPurpose::Loopback { our_mac: Mac::ZERO },
            &mut m,
        )
        .unwrap();
        assert_eq!(link, "skb");
        assert!(desc.contains("SKB+COPY"));
        assert_eq!(m.calls, vec!["drv_zc", "drv_copy", "skb"]);

        let mut m2 = MockProbe {
            drv_zc_ok: false,
            drv_copy_ok: false,
            wsgnf_dev: true,
            wsgnf_result: None,
            skb_ok: true,
            ..Default::default()
        };
        let (link2, _) = open_auto_with_ops(
            TransportPurpose::Loopback { our_mac: Mac::ZERO },
            &mut m2,
        )
        .unwrap();
        assert_eq!(link2, "skb");
        assert_eq!(m2.calls, vec!["drv_zc", "drv_copy", "wsgnf_auto", "skb"]);
    }

    #[test]
    fn auto_meter_skips_legacy_wsgnf_and_falls_back_to_xdp_skb() {
        let mut m = MockProbe {
            drv_zc_ok: false,
            drv_copy_ok: false,
            wsgnf_dev: true,
            wsgnf_result: Some(WsgnfProbeKind::LegacyCompat),
            skb_ok: true,
            ..Default::default()
        };
        let (link, desc) = open_auto_with_ops(TransportPurpose::Meter, &mut m).unwrap();
        assert_eq!(link, "skb");
        assert!(desc.contains("SKB+COPY"));
        assert_eq!(m.calls, vec!["drv_zc", "drv_copy", "wsgnf_auto", "skb"]);

        let mut m_lb = MockProbe {
            drv_zc_ok: false,
            drv_copy_ok: false,
            wsgnf_dev: true,
            wsgnf_result: Some(WsgnfProbeKind::LegacyCompat),
            skb_ok: true,
            ..Default::default()
        };
        let (link_lb, _) = open_auto_with_ops(
            TransportPurpose::Loopback { our_mac: Mac::ZERO },
            &mut m_lb,
        )
        .unwrap();
        assert_eq!(link_lb, "wsgnf_legacy");
        assert_eq!(m_lb.calls, vec!["drv_zc", "drv_copy", "wsgnf_auto"]);

        let mut m_fast = MockProbe {
            drv_zc_ok: false,
            drv_copy_ok: false,
            wsgnf_dev: true,
            wsgnf_result: Some(WsgnfProbeKind::FastPath),
            skb_ok: true,
            ..Default::default()
        };
        let (link_fast, _) = open_auto_with_ops(TransportPurpose::Meter, &mut m_fast).unwrap();
        assert_eq!(link_fast, "wsgnf_fast");

        // PassiveCapture follows the same rule: skip LegacyCompat, accept FastPath.
        let mut m_pc_leg = MockProbe {
            drv_zc_ok: false,
            drv_copy_ok: false,
            wsgnf_dev: true,
            wsgnf_result: Some(WsgnfProbeKind::LegacyCompat),
            skb_ok: true,
            ..Default::default()
        };
        let (link_pc_leg, _) = open_auto_with_ops(
            TransportPurpose::PassiveCapture {
                target_mac: Mac::ZERO,
            },
            &mut m_pc_leg,
        )
        .unwrap();
        assert_eq!(link_pc_leg, "skb");

        let mut m_pc_fast = MockProbe {
            drv_zc_ok: false,
            drv_copy_ok: false,
            wsgnf_dev: true,
            wsgnf_result: Some(WsgnfProbeKind::FastPath),
            skb_ok: true,
            ..Default::default()
        };
        let (link_pc_fast, _) = open_auto_with_ops(
            TransportPurpose::PassiveCapture {
                target_mac: Mac::ZERO,
            },
            &mut m_pc_fast,
        )
        .unwrap();
        assert_eq!(link_pc_fast, "wsgnf_fast");
    }

    #[test]
    fn auto_returns_combined_error_when_all_candidates_fail() {
        let mut m = MockProbe::default();
        let err = open_auto_with_ops(TransportPurpose::Passive, &mut m).unwrap_err();
        assert!(err.0.contains("DRV+ZC"));
        assert!(err.0.contains("DRV+COPY"));
        assert!(err.0.contains("SKB+COPY"));
    }
}
