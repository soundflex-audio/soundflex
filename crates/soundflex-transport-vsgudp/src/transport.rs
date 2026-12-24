//! Dual-socket `VsgUdpTransport` implementing `soundflex_protocol::transport::FrameTransport`.

#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use soundflex_protocol::eth::{self, Mac, MAX_ETH_FRAME_LEN};
use soundflex_protocol::transport::FrameTransport;

use crate::config::{PeerConfig, VsgUdpConfig};
use crate::error::TransportError;
use crate::peer::{OutboundDatagram, PeerState, UdpChannel};
use crate::sockopt;
use crate::stats::{PeerStats, TransportStats};
use crate::wire::{self, MAX_UDP_PAYLOAD, MIN_SAFE_UDP_PAYLOAD};

/// SoundGrid-over-UDP v1 transport supporting both point-to-point and multi-peer hub mode.
pub struct VsgUdpTransport {
    config: VsgUdpConfig,
    audio_sock: UdpSocket,
    ctrl_sock: UdpSocket,
    local_audio_addr: SocketAddr,
    local_ctrl_addr: SocketAddr,
    local_boot_epoch: u8,
    epoch_start: Instant,
    peers: Vec<PeerState>,
    tx_scratch: Vec<OutboundDatagram>,
    reply_scratch: Vec<OutboundDatagram>,
    rx_udp_buf: [u8; 2048],
    last_housekeeping_us: u64,
    stats: TransportStats,
}

impl VsgUdpTransport {
    /// Bind Audio and Control UDP sockets and initialize all configured peers.
    pub fn open(config: VsgUdpConfig) -> Result<Self, TransportError> {
        config.validate()?;

        let audio_sock = UdpSocket::bind(config.local_audio_addr)?;
        let ctrl_sock = UdpSocket::bind(config.local_ctrl_addr)?;
        let local_audio_addr = audio_sock.local_addr()?;
        let local_ctrl_addr = ctrl_sock.local_addr()?;

        sockopt::tune_udp_socket(
            &audio_sock,
            local_audio_addr.is_ipv6(),
            config.audio_rcvbuf_bytes,
            config.audio_sndbuf_bytes,
            config.dscp_audio,
            config.enable_df,
        );
        sockopt::tune_udp_socket(
            &ctrl_sock,
            local_ctrl_addr.is_ipv6(),
            512 * 1024,
            256 * 1024,
            config.dscp_ctrl,
            config.enable_df,
        );

        audio_sock.set_nonblocking(true)?;
        ctrl_sock.set_nonblocking(true)?;

        // Derive a non-zero 4-bit boot epoch from wall-clock subsec nanos + port so restarts
        // immediately distinguish new flow_ids from stale receiver cache entries.
        let seed_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(1);
        let local_boot_epoch = (((seed_ns ^ u32::from(local_audio_addr.port())) & 0x0F) as u8).max(1);

        let mut peers = Vec::with_capacity(config.peers.len());
        for p in &config.peers {
            peers.push(PeerState::new(
                p.audio_addr,
                p.ctrl_addr,
                local_boot_epoch,
                config.enable_pmtud,
                p.initial_udp_mtu,
                p.max_udp_mtu,
            ));
        }

        let mut stats = TransportStats::default();
        stats.active_peers = peers.len();

        Ok(Self {
            config,
            audio_sock,
            ctrl_sock,
            local_audio_addr,
            local_ctrl_addr,
            local_boot_epoch,
            epoch_start: Instant::now(),
            peers,
            tx_scratch: Vec::with_capacity(8),
            reply_scratch: Vec::with_capacity(4),
            rx_udp_buf: [0u8; 2048],
            last_housekeeping_us: 0,
            stats,
        })
    }

    pub fn local_audio_addr(&self) -> SocketAddr {
        self.local_audio_addr
    }

    pub fn local_ctrl_addr(&self) -> SocketAddr {
        self.local_ctrl_addr
    }

    pub fn stats(&self) -> TransportStats {
        let mut s = self.stats;
        s.active_peers = self.peers.len();
        s
    }

    pub fn peer_stats(&self) -> Vec<(SocketAddr, SocketAddr, PeerStats)> {
        self.peers
            .iter()
            .map(|p| (p.audio_addr, p.ctrl_addr, p.stats))
            .collect()
    }

    /// Add a peer dynamically at runtime (e.g. from control-plane management).
    pub fn add_peer(&mut self, p: PeerConfig) -> usize {
        if let Some(idx) = self
            .peers
            .iter()
            .position(|e| e.audio_addr == p.audio_addr && e.ctrl_addr == p.ctrl_addr)
        {
            return idx;
        }
        self.peers.push(PeerState::new(
            p.audio_addr,
            p.ctrl_addr,
            self.local_boot_epoch,
            self.config.enable_pmtud,
            p.initial_udp_mtu,
            p.max_udp_mtu,
        ));
        self.peers.len() - 1
    }

    #[inline]
    fn now_us(&self) -> u64 {
        self.epoch_start.elapsed().as_micros() as u64
    }

    fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        if self.config.allowed_ips.is_empty() {
            return true;
        }
        self.config.allowed_ips.contains(&ip)
    }

    fn resolve_rx_peer(&mut self, src: SocketAddr, channel: UdpChannel) -> Option<usize> {
        if !self.is_ip_allowed(src.ip()) {
            self.stats.rx_whitelist_dropped += 1;
            return None;
        }
        // 1. Exact endpoint match.
        if let Some(idx) = self.peers.iter().position(|p| match channel {
            UdpChannel::Audio => p.audio_addr == src,
            UdpChannel::Control => p.ctrl_addr == src,
        }) {
            return Some(idx);
        }

        // 2. Pair audio/control sockets from the same dynamic peer IP using conventional
        //    `ctrl_port == audio_port + 1` or sole-peer-on-IP matching.
        if self.config.allow_dynamic_peers {
            let matching_idx = self.peers.iter().position(|p| {
                p.audio_addr.ip() == src.ip()
                    && match channel {
                        UdpChannel::Audio => {
                            p.ctrl_addr.port() == src.port().saturating_add(1)
                                || p.audio_addr.port() == 0
                        }
                        UdpChannel::Control => {
                            p.audio_addr.port().saturating_add(1) == src.port()
                                || p.ctrl_addr.port() == 0
                        }
                    }
            });
            if let Some(idx) = matching_idx {
                match channel {
                    UdpChannel::Audio => self.peers[idx].audio_addr = src,
                    UdpChannel::Control => self.peers[idx].ctrl_addr = src,
                }
                return Some(idx);
            }

            let max_mtu = if src.is_ipv6() { 1452 } else { MAX_UDP_PAYLOAD as u16 };
            let (audio_addr, ctrl_addr) = match channel {
                UdpChannel::Audio => (src, SocketAddr::new(src.ip(), src.port().saturating_add(1))),
                UdpChannel::Control => (
                    SocketAddr::new(src.ip(), src.port().saturating_sub(1)),
                    src,
                ),
            };
            self.peers.push(PeerState::new(
                audio_addr,
                ctrl_addr,
                self.local_boot_epoch,
                self.config.enable_pmtud,
                MIN_SAFE_UDP_PAYLOAD as u16,
                max_mtu,
            ));
            return Some(self.peers.len() - 1);
        }

        self.stats.rx_unknown_peer_dropped += 1;
        None
    }

    fn send_datagrams_to_peer(
        audio_sock: &UdpSocket,
        ctrl_sock: &UdpSocket,
        peer: &mut PeerState,
        dgrams: &[OutboundDatagram],
    ) -> Result<bool, TransportError> {
        let mut hit_emsgsize = false;
        for d in dgrams {
            let (sock, dst) = match d.channel {
                UdpChannel::Audio => (audio_sock, peer.audio_addr),
                UdpChannel::Control => (ctrl_sock, peer.ctrl_addr),
            };
            if dst.port() == 0 {
                continue;
            }
            match sock.send_to(&d.bytes, dst) {
                Ok(_) => {}
                Err(err) if sockopt::is_emsgsize(&err) => {
                    peer.on_emsgsize(d.bytes.len());
                    hit_emsgsize = true;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(err) => return Err(TransportError::Io(err)),
            }
        }
        Ok(hit_emsgsize)
    }

    /// Transmit one Ethernet II SoundGrid frame to a specific peer index (with EMSGSIZE auto-retry).
    pub fn send_frame_to_peer(
        &mut self,
        peer_idx: usize,
        frame: &[u8],
    ) -> Result<(), TransportError> {
        let now = self.now_us();
        let sanitize = self.config.sanitize_nan_tx;
        for attempt in 0..2 {
            self.tx_scratch.clear();
            let peer = &mut self.peers[peer_idx];
            peer.encode_eth_frame(frame, sanitize, now, &mut self.tx_scratch)?;
            let hit_emsgsize = Self::send_datagrams_to_peer(
                &self.audio_sock,
                &self.ctrl_sock,
                peer,
                &self.tx_scratch,
            )?;
            if !hit_emsgsize || attempt == 1 {
                break;
            }
        }
        Ok(())
    }

    /// Run periodic keepalives, PLPMTUD probes, and expired partial audio slice flushes.
    pub fn drive_housekeeping(&mut self, out_eth: &mut [u8]) -> Result<Option<(usize, u64)>, TransportError> {
        let now = self.now_us();
        let keepalive_us = self.config.keepalive_interval_ms.saturating_mul(1_000);
        let slice_to = self.config.audio_slice_timeout_us;
        let ctrl_to = self.config.ctrl_frag_timeout_us;

        for idx in 0..self.peers.len() {
            self.reply_scratch.clear();
            let flushed = self.peers[idx].housekeeping(
                now,
                keepalive_us,
                slice_to,
                ctrl_to,
                out_eth,
                &mut self.reply_scratch,
            );
            if !self.reply_scratch.is_empty() {
                let _ = Self::send_datagrams_to_peer(
                    &self.audio_sock,
                    &self.ctrl_sock,
                    &mut self.peers[idx],
                    &self.reply_scratch,
                );
            }
            if let Some(len) = flushed {
                self.stats.rx_frames_out += 1;
                return Ok(Some((len, now)));
            }
        }
        self.last_housekeeping_us = now;
        Ok(None)
    }

    /// Try to receive one frame immediately (Audio socket strictly prioritized over Control socket),
    /// returning `(eth_len, timestamp_us, peer_idx)` for Hub-Spoke bridges that need peer identity.
    pub fn try_recv_frame_with_peer(
        &mut self,
        buf: &mut [u8],
    ) -> Result<Option<(usize, u64, usize)>, TransportError> {
        if buf.len() < MAX_ETH_FRAME_LEN {
            return Err(TransportError::BufferTooSmall {
                required: MAX_ETH_FRAME_LEN,
                actual: buf.len(),
            });
        }

        // Priority 1: Audio UDP socket.
        loop {
            match self.audio_sock.recv_from(&mut self.rx_udp_buf) {
                Ok((n, src)) => {
                    let now = self.now_us();
                    let Some(peer_idx) = self.resolve_rx_peer(src, UdpChannel::Audio) else {
                        continue;
                    };
                    self.reply_scratch.clear();
                    let out_len = self.peers[peer_idx].ingest_udp(
                        &self.rx_udp_buf[..n],
                        now,
                        buf,
                        &mut self.reply_scratch,
                    );
                    if !self.reply_scratch.is_empty() {
                        let _ = Self::send_datagrams_to_peer(
                            &self.audio_sock,
                            &self.ctrl_sock,
                            &mut self.peers[peer_idx],
                            &self.reply_scratch,
                        );
                    }
                    if let Some(len) = out_len {
                        self.stats.rx_frames_out += 1;
                        return Ok(Some((len, now, peer_idx)));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue
                }
                Err(err) => return Err(TransportError::Io(err)),
            }
        }

        // Priority 2: Control UDP socket.
        loop {
            match self.ctrl_sock.recv_from(&mut self.rx_udp_buf) {
                Ok((n, src)) => {
                    let now = self.now_us();
                    let Some(peer_idx) = self.resolve_rx_peer(src, UdpChannel::Control) else {
                        continue;
                    };
                    self.reply_scratch.clear();
                    let out_len = self.peers[peer_idx].ingest_udp(
                        &self.rx_udp_buf[..n],
                        now,
                        buf,
                        &mut self.reply_scratch,
                    );
                    if !self.reply_scratch.is_empty() {
                        let _ = Self::send_datagrams_to_peer(
                            &self.audio_sock,
                            &self.ctrl_sock,
                            &mut self.peers[peer_idx],
                            &self.reply_scratch,
                        );
                    }
                    if let Some(len) = out_len {
                        self.stats.rx_frames_out += 1;
                        return Ok(Some((len, now, peer_idx)));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue
                }
                Err(err) => return Err(TransportError::Io(err)),
            }
        }

        Ok(None)
    }
}

impl FrameTransport for VsgUdpTransport {
    type Error = TransportError;

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), Self::Error> {
        self.stats.tx_frames_in += 1;
        if self.config.drop_non_soundgrid && !wire::is_soundgrid_eth(frame) {
            self.stats.tx_non_sg_dropped += 1;
            return Ok(());
        }
        if self.peers.is_empty() {
            self.stats.tx_no_peer_dropped += 1;
            return Ok(());
        }

        // Point-to-point fast path: single peer receives all SoundGrid frames directly.
        if self.peers.len() == 1 {
            return self.send_frame_to_peer(0, frame);
        }

        // Multi-peer Hub routing by learned L2 destination MAC (broadcast/multicast/unknown fans out).
        let dst = eth::parse_eth_frame(frame)
            .map(|e| e.dst)
            .unwrap_or(Mac::BROADCAST);
        let is_mcast_or_bcast = dst.is_broadcast() || (dst.0[0] & 0x01) != 0;

        if !is_mcast_or_bcast {
            if let Some(idx) = self.peers.iter().position(|p| p.owns_mac(dst)) {
                return self.send_frame_to_peer(idx, frame);
            }
        }

        for idx in 0..self.peers.len() {
            self.send_frame_to_peer(idx, frame)?;
        }
        Ok(())
    }

    fn recv_frame(&mut self, buf: &mut [u8]) -> Result<Option<(usize, u64)>, Self::Error> {
        let deadline = Instant::now() + Duration::from_millis(self.config.poll_timeout_ms);
        loop {
            if let Some((len, ts, _peer_idx)) = self.try_recv_frame_with_peer(buf)? {
                return Ok(Some((len, ts)));
            }

            let now = self.now_us();
            if now.saturating_sub(self.last_housekeeping_us) >= 1_000 {
                if let Some((len, ts)) = self.drive_housekeeping(buf)? {
                    return Ok(Some((len, ts)));
                }
            }

            if Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_micros(100));
        }
    }
}
