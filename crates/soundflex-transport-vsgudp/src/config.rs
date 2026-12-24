//! Configuration for `soundflex-transport-vsgudp`.

#[cfg(feature = "std")]
use std::net::{IpAddr, SocketAddr};

use crate::error::TransportError;
use crate::wire::{DEFAULT_AUDIO_PORT, DEFAULT_CTRL_PORT, MAX_UDP_PAYLOAD, MIN_SAFE_UDP_PAYLOAD};

/// Static peer endpoint definition.
#[cfg(feature = "std")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerConfig {
    /// Remote peer UDP endpoint for high-priority audio datagrams.
    pub audio_addr: SocketAddr,
    /// Remote peer UDP endpoint for control/keepalive/PMTU datagrams.
    pub ctrl_addr: SocketAddr,
    /// Initial safe UDP payload limit in bytes (default `1200`; PLPMTUD probes upward).
    pub initial_udp_mtu: u16,
    /// Maximum UDP payload limit PLPMTUD may probe up to (default `1472` IPv4 / `1452` IPv6).
    pub max_udp_mtu: u16,
}

#[cfg(feature = "std")]
impl PeerConfig {
    /// Create a peer config where `ctrl_addr` defaults to `audio_addr.port() + 1`.
    pub fn from_audio_addr(audio_addr: SocketAddr) -> Self {
        let ctrl_port = audio_addr.port().saturating_add(1);
        let ctrl_addr = SocketAddr::new(audio_addr.ip(), ctrl_port);
        let max_udp_mtu = if audio_addr.is_ipv6() { 1452 } else { 1472 };
        Self {
            audio_addr,
            ctrl_addr,
            initial_udp_mtu: MIN_SAFE_UDP_PAYLOAD as u16,
            max_udp_mtu,
        }
    }

    /// Create a peer config with explicit audio and control endpoints.
    pub fn new(audio_addr: SocketAddr, ctrl_addr: SocketAddr) -> Self {
        let max_udp_mtu = if audio_addr.is_ipv6() { 1452 } else { 1472 };
        Self {
            audio_addr,
            ctrl_addr,
            initial_udp_mtu: MIN_SAFE_UDP_PAYLOAD as u16,
            max_udp_mtu,
        }
    }
}

/// Top-level configuration for `VsgUdpTransport`.
#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub struct VsgUdpConfig {
    /// Local UDP bind address for high-priority audio datagrams.
    pub local_audio_addr: SocketAddr,
    /// Local UDP bind address for control/keepalive/PMTU datagrams.
    pub local_ctrl_addr: SocketAddr,
    /// Pre-configured remote peers (point-to-point uses 1 peer; hub can list N peers).
    pub peers: Vec<PeerConfig>,
    /// Allow dynamically learning new peers by `(src_ip, src_port)` (subject to `allowed_ips`).
    pub allow_dynamic_peers: bool,
    /// Optional source IP whitelist (empty = allow any IP when `allow_dynamic_peers` is true).
    pub allowed_ips: Vec<IpAddr>,
    /// Poll/recv timeout in milliseconds for `FrameTransport::recv_frame`.
    pub poll_timeout_ms: u64,
    /// DSCP value applied to Audio UDP socket (`46` = Expedited Forwarding).
    pub dscp_audio: u8,
    /// DSCP value applied to Control UDP socket (`18` = AF21).
    pub dscp_ctrl: u8,
    /// Set `DF` (`IP_PMTUDISC_DO` on Linux) to prohibit kernel IP fragmentation.
    pub enable_df: bool,
    /// Enable lightweight RFC 8899 PLPMTUD probing.
    pub enable_pmtud: bool,
    /// Drop non-SoundGrid (`!= 0x8908`, incl. ARP/IPv4/IPv6) Ethernet frames on TX.
    pub drop_non_soundgrid: bool,
    /// Replace non-finite (`NaN`/`±Inf`) f32 samples with `0.0` at audio TX boundary (no hard clipping).
    pub sanitize_nan_tx: bool,
    /// Timeout in microseconds before a partially received sliced audio frame flushes with zeroed missing slices.
    pub audio_slice_timeout_us: u64,
    /// Timeout in microseconds before an incomplete fragmented control frame is discarded.
    pub ctrl_frag_timeout_us: u64,
    /// Keepalive interval in milliseconds.
    pub keepalive_interval_ms: u64,
    /// Socket receive buffer size for audio socket (bytes).
    pub audio_rcvbuf_bytes: usize,
    /// Socket send buffer size for audio socket (bytes).
    pub audio_sndbuf_bytes: usize,
}

#[cfg(feature = "std")]
impl VsgUdpConfig {
    /// Standard point-to-point tunnel config (`ctrl_port = audio_port + 1`).
    pub fn point_to_point(local_audio_addr: SocketAddr, remote_audio_addr: SocketAddr) -> Self {
        let local_ctrl_addr = SocketAddr::new(
            local_audio_addr.ip(),
            if local_audio_addr.port() == 0 {
                0
            } else {
                local_audio_addr.port().saturating_add(1)
            },
        );
        Self {
            local_audio_addr,
            local_ctrl_addr,
            peers: vec![PeerConfig::from_audio_addr(remote_audio_addr)],
            allow_dynamic_peers: false,
            allowed_ips: Vec::new(),
            poll_timeout_ms: 1,
            dscp_audio: 46,
            dscp_ctrl: 18,
            enable_df: true,
            enable_pmtud: true,
            drop_non_soundgrid: true,
            sanitize_nan_tx: true,
            audio_slice_timeout_us: 2_000,
            ctrl_frag_timeout_us: 200_000,
            keepalive_interval_ms: 1_000,
            audio_rcvbuf_bytes: 4 * 1024 * 1024,
            audio_sndbuf_bytes: 1024 * 1024,
        }
    }

    /// Hub-mode config listening on `local_audio_addr` / `local_ctrl_addr` for multiple edge peers.
    pub fn hub(
        local_audio_addr: SocketAddr,
        local_ctrl_addr: SocketAddr,
        allowed_ips: Vec<IpAddr>,
    ) -> Self {
        Self {
            local_audio_addr,
            local_ctrl_addr,
            peers: Vec::new(),
            allow_dynamic_peers: true,
            allowed_ips,
            poll_timeout_ms: 1,
            dscp_audio: 46,
            dscp_ctrl: 18,
            enable_df: true,
            enable_pmtud: true,
            drop_non_soundgrid: true,
            sanitize_nan_tx: true,
            audio_slice_timeout_us: 2_000,
            ctrl_frag_timeout_us: 200_000,
            keepalive_interval_ms: 1_000,
            audio_rcvbuf_bytes: 4 * 1024 * 1024,
            audio_sndbuf_bytes: 1024 * 1024,
        }
    }

    /// Default IPv4 bind ports (`0.0.0.0:58908` / `0.0.0.0:58909`).
    pub fn default_ports() -> (u16, u16) {
        (DEFAULT_AUDIO_PORT, DEFAULT_CTRL_PORT)
    }

    /// Parse a portable endpoint specification string for CLI / runtime `--iface`:
    /// - Point-to-point: `"<local_ip>:<port>[/<ctrl_port>]-><remote_ip>:<port>[/<ctrl_port>]"`
    ///   or shorthand `"<remote_ip>:<port>"` (binds `0.0.0.0:<port>` / `[::]:<port>`).
    /// - Hub mode: `"listen=<local_ip>:<port>[/<ctrl_port>][,allow=<ip1>;<ip2>...]"`.
    /// - Optional trailing options: `,mtu=<N>`, `,max_mtu=<N>`, `,pmtud=<0|1>`.
    pub fn parse_spec(spec: &str) -> Result<Self, TransportError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(TransportError::InvalidConfig("empty vsgudp endpoint spec"));
        }

        fn parse_addr_pair(s: &str) -> Result<(SocketAddr, SocketAddr), TransportError> {
            let s = s.trim();
            if let Some((main, ctrl_str)) = s.rsplit_once('/') {
                let audio: SocketAddr = main
                    .parse()
                    .map_err(|_| TransportError::InvalidConfig("invalid socket address"))?;
                let ctrl_port: u16 = ctrl_str
                    .parse()
                    .map_err(|_| TransportError::InvalidConfig("invalid control port"))?;
                Ok((audio, SocketAddr::new(audio.ip(), ctrl_port)))
            } else {
                let audio: SocketAddr = s
                    .parse()
                    .map_err(|_| TransportError::InvalidConfig("invalid socket address"))?;
                let ctrl_port = if audio.port() == 0 {
                    0
                } else {
                    audio.port().saturating_add(1)
                };
                Ok((audio, SocketAddr::new(audio.ip(), ctrl_port)))
            }
        }

        let mut parts = trimmed.split(',');
        let primary = parts
            .next()
            .ok_or(TransportError::InvalidConfig("missing primary vsgudp endpoint"))?
            .trim();

        let mut cfg = if let Some(listen_part) = primary.strip_prefix("listen=") {
            let (local_audio, local_ctrl) = parse_addr_pair(listen_part)?;
            Self::hub(local_audio, local_ctrl, Vec::new())
        } else if let Some((local_part, remote_part)) = primary.split_once("->") {
            let (local_audio, local_ctrl) = parse_addr_pair(local_part)?;
            let (remote_audio, remote_ctrl) = parse_addr_pair(remote_part)?;
            let mut c = Self::point_to_point(local_audio, remote_audio);
            c.local_ctrl_addr = local_ctrl;
            c.peers[0].ctrl_addr = remote_ctrl;
            c
        } else {
            let (remote_audio, remote_ctrl) = parse_addr_pair(primary)?;
            let bind_ip = if remote_audio.is_ipv6() {
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            };
            let local_audio = SocketAddr::new(bind_ip, remote_audio.port());
            let local_ctrl = SocketAddr::new(bind_ip, remote_ctrl.port());
            let mut c = Self::point_to_point(local_audio, remote_audio);
            c.local_ctrl_addr = local_ctrl;
            c.peers[0].ctrl_addr = remote_ctrl;
            c
        };

        for opt in parts {
            let opt = opt.trim();
            if opt.is_empty() {
                continue;
            }
            let (k, v) = opt
                .split_once('=')
                .ok_or(TransportError::InvalidConfig("expected key=value option in vsgudp spec"))?;
            match k.trim() {
                "allow" => {
                    for ip_s in v.split(';').filter(|s| !s.trim().is_empty()) {
                        let ip: IpAddr = ip_s
                            .trim()
                            .parse()
                            .map_err(|_| TransportError::InvalidConfig("invalid allow IP"))?;
                        cfg.allowed_ips.push(ip);
                    }
                }
                "mtu" => {
                    let mtu: u16 = v
                        .trim()
                        .parse()
                        .map_err(|_| TransportError::InvalidConfig("invalid mtu value"))?;
                    for p in &mut cfg.peers {
                        p.initial_udp_mtu = mtu;
                        if p.max_udp_mtu < mtu {
                            p.max_udp_mtu = mtu;
                        }
                    }
                }
                "max_mtu" => {
                    let mtu: u16 = v
                        .trim()
                        .parse()
                        .map_err(|_| TransportError::InvalidConfig("invalid max_mtu value"))?;
                    for p in &mut cfg.peers {
                        p.max_udp_mtu = mtu;
                        if p.initial_udp_mtu > mtu {
                            p.initial_udp_mtu = mtu;
                        }
                    }
                }
                "pmtud" => {
                    cfg.enable_pmtud = match v.trim() {
                        "0" | "false" | "off" => false,
                        "1" | "true" | "on" => true,
                        _ => return Err(TransportError::InvalidConfig("invalid pmtud flag")),
                    };
                }
                _ => {
                    return Err(TransportError::InvalidConfig(
                        "unknown option key in vsgudp spec",
                    ));
                }
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate configuration parameters before opening sockets.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.local_audio_addr.port() != 0 && self.local_audio_addr == self.local_ctrl_addr {
            return Err(TransportError::InvalidConfig(
                "local_audio_addr and local_ctrl_addr must be distinct",
            ));
        }
        if !self.allow_dynamic_peers && self.peers.is_empty() {
            return Err(TransportError::InvalidConfig(
                "at least one static peer is required when allow_dynamic_peers is false",
            ));
        }
        for p in &self.peers {
            if usize::from(p.initial_udp_mtu) < 256
                || usize::from(p.max_udp_mtu) > MAX_UDP_PAYLOAD
                || p.initial_udp_mtu > p.max_udp_mtu
            {
                return Err(TransportError::InvalidConfig(
                    "peer MTU bounds must satisfy 256 <= initial_udp_mtu <= max_udp_mtu <= 1472",
                ));
            }
        }
        Ok(())
    }
}
