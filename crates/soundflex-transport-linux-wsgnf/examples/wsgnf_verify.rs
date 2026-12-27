//! Comprehensive live verification and benchmark suite for `openwsgnf.ko` and
//! `soundflex-transport-linux-wsgnf` on isolated dual NICs (e.g. `ens19 <-> ens20`).
//!
//! Covers:
//! 1. Legacy V17.3 kernel ABI contract (`ioctl` error codes, 128 MiB VRB double-map,
//!    `0x1EC00` shared page, `shellinfo` 4-slot ring, `/proc/net/wsgnf/{debug,stats}`);
//! 2. FastPath mode probe, `RxHandler` + `PacketType` fallback, and idle `poll()` CPU;
//! 3. FastPath `NodeCore + AudioDatapath` (`TxClockMode::Recovered`) bare `0x8908` & 802.1Q;
//! 4. FastPath mixed-network noise filtering, unicast IP/ARP passthrough, & non-promisc RX;
//! 5. LegacyCompat (`AF_PACKET` 7-insn cBPF + `/dev/wsgnf` VRB) `NodeCore + AudioDatapath` closed-loop;
//! 6. FastPath & LegacyCompat throughput, latency, jitter, and CPU benchmarks.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("wsgnf_verify requires Linux (/dev/wsgnf).");
}

#[cfg(target_os = "linux")]
mod linux_main {
    use core::ffi::{c_char, c_int, c_long, c_ulong, c_void};
    use core::mem::size_of;
    use core::ptr;
    use soundflex_protocol::audio::{encode_audio_packet, parse_audio_packet, AudioPacketHeader};
    use soundflex_protocol::clock::encode_sync_beacon_payload;
    use soundflex_protocol::control::SyncBeacon;
    use soundflex_protocol::datapath::{
        AudioDatapath, AudioStorage, DatapathStats, Ingest, Processing, TxClockMode,
    };
    use soundflex_protocol::driver::DriverIdentity;
    use soundflex_protocol::eth::{
        encode_eth_frame, parse_eth_frame, Mac, ETH_TYPE_SOUNDGRID, ETH_TYPE_VLAN,
        MAX_ETH_FRAME_LEN, SYNC_VLAN_TCI,
    };
    use soundflex_protocol::header::{
        CommonHeader, HEADER_LEN, OP_DEV_CLAIM, OP_DEV_LIST_SERVICES, OP_DEV_PRESENCE,
        OP_STREAM_GET_CAPS, OP_STREAM_SET_CONFIG, PROTO_VERSION, SVC_DEV, SVC_STREAM,
        SVC_VER_DEV, SVC_VER_STREAM,
    };
    use soundflex_protocol::node::NodeProfile;
    use soundflex_protocol::transport::FrameTransport;
    use soundflex_transport_linux_wsgnf::abi::*;
    use soundflex_transport_linux_wsgnf::{
        iface_mac, list_interfaces, set_current_thread_affinity, ActiveBackend, ActiveHook,
        BackendMode, HookPreference, MixedNetFilter, SoundGridFilter, TransportError, WsgnfConfig,
        WsgnfLink, WsgnfStats, DEFAULT_DEVICE_PATH, DEFAULT_SOUNDGRID_MULTICAST_MACS,
        IFF_ALLMULTI, IFF_PROMISC,
    };
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    static STOP_FLAG: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_signal(_sig: c_int) {
        STOP_FLAG.store(true, Ordering::SeqCst);
    }

    #[repr(C)]
    struct Timeval {
        tv_sec: c_long,
        tv_usec: c_long,
    }

    #[repr(C)]
    struct Rusage {
        ru_utime: Timeval,
        ru_stime: Timeval,
        _rest: [c_long; 14],
    }

    #[repr(C)]
    struct SockAddrLl {
        sll_family: u16,
        sll_protocol: u16,
        sll_ifindex: c_int,
        sll_hatype: u16,
        sll_pkttype: u8,
        sll_halen: u8,
        sll_addr: [u8; 8],
    }

    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: i16,
        revents: i16,
    }

    const AF_PACKET: c_int = 17;
    const SOCK_RAW: c_int = 3;
    const SOCK_CLOEXEC: c_int = 0x80000;
    const SOL_SOCKET: c_int = 1;
    const SO_RCVBUF: c_int = 8;
    const POLLIN: i16 = 0x0001;
    const RUSAGE_SELF: c_int = 0;
    const RUSAGE_THREAD: c_int = 1;
    const SIGINT: c_int = 2;
    const SIGTERM: c_int = 15;
    const PR_SET_TIMERSLACK: c_int = 29;
    const O_RDWR: c_int = 2;
    const O_CLOEXEC: c_int = 0x80000;
    const PROT_NONE: c_int = 0;
    const PROT_READ: c_int = 1;
    const PROT_WRITE: c_int = 2;
    const MAP_SHARED: c_int = 0x01;
    const MAP_PRIVATE: c_int = 0x02;
    const MAP_FIXED: c_int = 0x10;
    const MAP_ANONYMOUS: c_int = 0x20;
    const MAP_FAILED: *mut c_void = !0usize as *mut c_void;
    const ETH_TYPE_IPV4: u16 = 0x0800;
    const ETH_TYPE_ARP: u16 = 0x0806;

    extern "C" {
        fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
        fn prctl(option: c_int, a2: c_long, a3: c_long, a4: c_long, a5: c_long) -> c_int;
        fn getrusage(who: c_int, usage: *mut Rusage) -> c_int;
        fn open(path: *const c_char, flags: c_int, ...) -> c_int;
        fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: c_int,
            flags: c_int,
            fd: c_int,
            off: i64,
        ) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> c_int;
        fn socket(domain: c_int, ty: c_int, proto: c_int) -> c_int;
        fn setsockopt(
            fd: c_int,
            level: c_int,
            optname: c_int,
            optval: *const c_void,
            optlen: u32,
        ) -> c_int;
        fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
        fn sendto(
            fd: c_int,
            buf: *const c_void,
            len: usize,
            flags: c_int,
            dest: *const c_void,
            addrlen: u32,
        ) -> isize;
        fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
        fn poll(fds: *mut PollFd, nfds: u64, timeout: c_int) -> c_int;
        fn if_nametoindex(name: *const c_char) -> u32;
    }

    fn cpu_time_us(who: c_int) -> (u64, u64) {
        let mut ru: Rusage = unsafe { core::mem::zeroed() };
        if unsafe { getrusage(who, &mut ru) } == 0 {
            (
                (ru.ru_utime.tv_sec as u64) * 1_000_000 + (ru.ru_utime.tv_usec as u64),
                (ru.ru_stime.tv_sec as u64) * 1_000_000 + (ru.ru_stime.tv_usec as u64),
            )
        } else {
            (0, 0)
        }
    }

    struct Histogram {
        bins: Vec<u64>,
        max: u64,
        count: u64,
    }

    impl Histogram {
        fn new() -> Self {
            Self {
                bins: vec![0u64; 16_384],
                max: 0,
                count: 0,
            }
        }
        fn add(&mut self, us: u64) {
            let idx = (us as usize).min(self.bins.len() - 1);
            self.bins[idx] += 1;
            self.max = self.max.max(us);
            self.count += 1;
        }
        fn percentile(&self, per_mille: u64) -> usize {
            if self.count == 0 {
                return 0;
            }
            let mut left = (self.count * per_mille).div_ceil(1000);
            for (us, &n) in self.bins.iter().enumerate() {
                if n >= left {
                    return us;
                }
                left -= n;
            }
            self.bins.len() - 1
        }
        fn summary(&self) -> String {
            format!(
                "n={} p50={}us p99={}us p99.9={}us max={}us",
                self.count,
                self.percentile(500),
                self.percentile(990),
                self.percentile(999),
                self.max
            )
        }
    }

    fn open_raw_packet_socket(iface: &str, eth_proto: Option<u16>) -> Result<(OwnedFd, u32), String> {
        let cname = CString::new(iface).map_err(|e| e.to_string())?;
        let ifindex = unsafe { if_nametoindex(cname.as_ptr()) };
        if ifindex == 0 {
            return Err(format!("if_nametoindex({iface}) failed"));
        }
        let proto = eth_proto.map_or(0, |p| p.to_be() as c_int);
        let fd = unsafe { socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, proto) };
        if fd < 0 {
            return Err(format!(
                "raw AF_PACKET socket failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        if let Some(p) = eth_proto {
            let rcvbuf: c_int = 4 * 1024 * 1024;
            unsafe {
                setsockopt(
                    owned.as_raw_fd(),
                    SOL_SOCKET,
                    SO_RCVBUF,
                    (&rcvbuf as *const c_int).cast(),
                    size_of::<c_int>() as u32,
                );
            }
            let sll = SockAddrLl {
                sll_family: AF_PACKET as u16,
                sll_protocol: p.to_be(),
                sll_ifindex: ifindex as c_int,
                sll_hatype: 0,
                sll_pkttype: 0,
                sll_halen: 0,
                sll_addr: [0; 8],
            };
            if unsafe {
                bind(
                    owned.as_raw_fd(),
                    (&sll as *const SockAddrLl).cast(),
                    size_of::<SockAddrLl>() as u32,
                )
            } != 0
            {
                return Err(format!(
                    "AF_PACKET bind({iface}) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok((owned, ifindex))
    }

    fn send_raw_packet(fd: &OwnedFd, ifindex: u32, frame: &[u8]) -> Result<(), String> {
        let mut sll = SockAddrLl {
            sll_family: AF_PACKET as u16,
            sll_protocol: 0,
            sll_ifindex: ifindex as c_int,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 6,
            sll_addr: [0; 8],
        };
        sll.sll_addr[..6].copy_from_slice(&frame[..6]);
        let n = unsafe {
            sendto(
                fd.as_raw_fd(),
                frame.as_ptr().cast(),
                frame.len(),
                0,
                (&sll as *const SockAddrLl).cast(),
                size_of::<SockAddrLl>() as u32,
            )
        };
        if n < 0 || (n as usize) != frame.len() {
            return Err(format!(
                "AF_PACKET sendto failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    const MSG_DONTWAIT: c_int = 0x40;

    /// Peer simulator transport: prefers `openwsgnf` FastPath (proving simultaneous dual-NIC
    /// `openwsgnf.ko`), and automatically falls back to raw `AF_PACKET` (`0x8908` / `ETH_P_ALL`)
    /// when running against stock Waves `wsgnf.ko` (which is exclusive single-open per netns and
    /// does not expose FastPath).
    enum PeerLink {
        FastPath(WsgnfLink),
        RawPacket {
            fd: OwnedFd,
            ifindex: u32,
            local_mac: Mac,
            timeout_ms: i32,
            buf: Box<[u8; MAX_ETH_FRAME_LEN]>,
        },
    }

    impl PeerLink {
        fn open(iface: &str, local_mac: Mac, vlan: Option<u16>) -> Result<Self, String> {
            match WsgnfLink::open(
                &WsgnfConfig::new(iface)
                    .with_backend(BackendMode::FastPath)
                    .with_drop_self_src(true)
                    .with_timeout_ms(1),
            ) {
                Ok(link) => Ok(Self::FastPath(link)),
                Err(_) => {
                    let proto = if vlan.is_some() {
                        0x0003u16 // ETH_P_ALL for 802.1Q + 0x8908
                    } else {
                        ETH_TYPE_SOUNDGRID
                    };
                    let (fd, ifindex) = open_raw_packet_socket(iface, Some(proto))?;
                    Ok(Self::RawPacket {
                        fd,
                        ifindex,
                        local_mac,
                        timeout_ms: 1,
                        buf: Box::new([0u8; MAX_ETH_FRAME_LEN]),
                    })
                }
            }
        }

        fn set_timeout_ms(&mut self, ms: i32) {
            match self {
                Self::FastPath(l) => l.set_timeout_ms(ms),
                Self::RawPacket { timeout_ms, .. } => *timeout_ms = ms,
            }
        }

        fn send_raw(&mut self, frame: &[u8]) -> Result<(), TransportError> {
            match self {
                Self::FastPath(l) => l.send_raw(frame),
                Self::RawPacket { fd, ifindex, .. } => {
                    send_raw_packet(fd, *ifindex, frame).map_err(TransportError)
                }
            }
        }

        fn recv_borrowed(&mut self) -> Result<Option<&[u8]>, TransportError> {
            match self {
                Self::FastPath(l) => l.recv_borrowed().map(|opt| opt.map(|rx| rx.data)),
                Self::RawPacket {
                    fd,
                    local_mac,
                    timeout_ms,
                    buf,
                    ..
                } => loop {
                    let n = unsafe {
                        recv(
                            fd.as_raw_fd(),
                            buf.as_mut_ptr().cast(),
                            buf.len(),
                            MSG_DONTWAIT,
                        )
                    };
                    if n > 0 {
                        let len = n as usize;
                        if len >= 12 && buf[6..12] == local_mac.0 {
                            continue;
                        }
                        return Ok(Some(&buf[..len]));
                    }
                    let err = std::io::Error::last_os_error();
                    let raw = err.raw_os_error().unwrap_or(0);
                    if raw != 11 && raw != 4 {
                        return Err(TransportError(format!("peer AF_PACKET recv failed: {err}")));
                    }
                    if *timeout_ms == 0 {
                        return Ok(None);
                    }
                    let mut pfd = PollFd {
                        fd: fd.as_raw_fd(),
                        events: POLLIN,
                        revents: 0,
                    };
                    let pr = unsafe { poll(&mut pfd, 1, *timeout_ms) };
                    if pr <= 0 {
                        return Ok(None);
                    }
                },
            }
        }
    }

    fn ip_checksum(hdr: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut i = 0;
        while i + 1 < hdr.len() {
            sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
            i += 2;
        }
        if i < hdr.len() {
            sum += (hdr[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn make_udp_ipv4_eth(
        dst_mac: Mac,
        src_mac: Mac,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let tot_len = 20 + udp_len;
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&tot_len.to_be_bytes());
        ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&src_ip);
        ip[16..20].copy_from_slice(&dst_ip);
        let csum = ip_checksum(&ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());

        let mut f = Vec::with_capacity(64);
        f.extend_from_slice(&dst_mac.0);
        f.extend_from_slice(&src_mac.0);
        f.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        f.extend_from_slice(&ip);
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        f.extend_from_slice(&udp_len.to_be_bytes());
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(payload);
        if f.len() < 60 {
            f.resize(60, 0);
        }
        f
    }

    fn make_udp_ipv6_eth(
        dst_mac: Mac,
        src_mac: Mac,
        src_ip: [u8; 16],
        dst_ip: [u8; 16],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let mut f = Vec::with_capacity(80);
        f.extend_from_slice(&dst_mac.0);
        f.extend_from_slice(&src_mac.0);
        f.extend_from_slice(&0x86ddu16.to_be_bytes());
        f.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        f.extend_from_slice(&udp_len.to_be_bytes());
        f.push(17);
        f.push(1);
        f.extend_from_slice(&src_ip);
        f.extend_from_slice(&dst_ip);
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        f.extend_from_slice(&udp_len.to_be_bytes());
        f.extend_from_slice(&0xffffu16.to_be_bytes());
        f.extend_from_slice(payload);
        if f.len() < 60 {
            f.resize(60, 0);
        }
        f
    }

    fn make_unicast_arp_eth(dst_mac: Mac, src_mac: Mac, src_ip: [u8; 4], dst_ip: [u8; 4]) -> Vec<u8> {
        let mut f = Vec::with_capacity(60);
        f.extend_from_slice(&dst_mac.0);
        f.extend_from_slice(&src_mac.0);
        f.extend_from_slice(&ETH_TYPE_ARP.to_be_bytes());
        f.extend_from_slice(&1u16.to_be_bytes());
        f.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        f.push(6);
        f.push(4);
        f.extend_from_slice(&2u16.to_be_bytes());
        f.extend_from_slice(&src_mac.0);
        f.extend_from_slice(&src_ip);
        f.extend_from_slice(&dst_mac.0);
        f.extend_from_slice(&dst_ip);
        f.extend_from_slice(b"UNI_ARP_PASS");
        if f.len() < 60 {
            f.resize(60, 0);
        }
        f
    }

    fn make_raw_eth(dst: Mac, src: Mac, vlan: Option<u16>, eth_type: u16, marker: &[u8]) -> Vec<u8> {
        let mut f = Vec::with_capacity(64);
        f.extend_from_slice(&dst.0);
        f.extend_from_slice(&src.0);
        if let Some(tci) = vlan {
            f.extend_from_slice(&ETH_TYPE_VLAN.to_be_bytes());
            f.extend_from_slice(&tci.to_be_bytes());
        }
        f.extend_from_slice(&eth_type.to_be_bytes());
        f.extend_from_slice(marker);
        if f.len() < 60 {
            f.resize(60, 0);
        }
        f
    }

    #[allow(clippy::too_many_arguments)]
    fn build_ctrl_frame(
        src: Mac,
        dst: Mac,
        vlan: Option<u16>,
        svc: u16,
        svc_ver: u16,
        opcode: u8,
        cookie: u32,
        body: &[u8],
    ) -> Vec<u8> {
        let hdr = CommonHeader {
            proto_version: PROTO_VERSION,
            context_id: 0x8a36,
            service_version: svc_ver,
            src_port: svc,
            dst_port: 0x64 + svc,
            opcode,
            msg_class: 0,
            reserved: 0,
            cookie_a: cookie,
            cookie_b: 0x5566_7788,
        };
        let mut payload = vec![0u8; HEADER_LEN + body.len()];
        hdr.encode(&mut payload[..HEADER_LEN]).unwrap();
        payload[HEADER_LEN..].copy_from_slice(body);
        let mut wire = vec![0u8; MAX_ETH_FRAME_LEN];
        let n = encode_eth_frame(src, dst, vlan, &payload, &mut wire).unwrap();
        wire.truncate(n);
        wire
    }

    #[allow(clippy::too_many_arguments)]
    fn build_set_config_body(
        token: u32,
        rate: u32,
        master: Mac,
        peer: Mac,
        fpp: u16,
        channels: u16,
        rx_stream_id: u16,
        tx_dst_stream_id: u16,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&token.to_le_bytes());
        b.extend_from_slice(&rate.to_le_bytes());
        b.extend_from_slice(&master.0);
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&[0x11u8; 16]);
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes()); // 1 TX
        b.extend_from_slice(&1u16.to_le_bytes()); // 1 RX

        let start = b.len();
        b.extend_from_slice(&peer.0);
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&tx_dst_stream_id.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&fpp.to_le_bytes());
        b.extend_from_slice(&0x0380u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&channels.to_le_bytes());
        for ch in 0..channels {
            b.extend_from_slice(&ch.to_le_bytes());
        }
        while (b.len() - start) % 4 != 0 {
            b.push(0);
        }

        b.extend_from_slice(&peer.0);
        b.extend_from_slice(&rx_stream_id.to_le_bytes());
        b.extend_from_slice(&0x0004u16.to_le_bytes());
        b.extend_from_slice(&fpp.to_le_bytes());
        b.extend_from_slice(&0x0380u16.to_le_bytes());
        b.extend_from_slice(&channels.to_le_bytes());
        for ch in 0..channels {
            b.extend_from_slice(&ch.to_le_bytes());
            b.extend_from_slice(&ch.to_le_bytes());
        }
        b
    }

    fn build_beacon_frame(
        master: Mac,
        sample_time: u32,
        rate: u32,
        token: u32,
        vlan: Option<u16>,
    ) -> Vec<u8> {
        let beacon = SyncBeacon {
            sample_time,
            sample_rate: rate,
            config_token: token,
            transition_state: 0,
            transition_value: 0,
            ..SyncBeacon::default()
        };
        let mut payload = [0u8; 128];
        let plen = encode_sync_beacon_payload(&beacon, &mut payload).unwrap();
        let mut wire = vec![0u8; MAX_ETH_FRAME_LEN];
        let wlen =
            encode_eth_frame(master, Mac::BROADCAST, vlan, &payload[..plen], &mut wire).unwrap();
        wire.truncate(wlen);
        wire
    }

    #[allow(clippy::too_many_arguments)]
    fn build_audio_frame(
        src: Mac,
        dst: Mac,
        vlan: Option<u16>,
        token: u32,
        sample_time: u32,
        fpp: u16,
        stream_id: u16,
        channels: usize,
    ) -> Vec<u8> {
        let mut planar_bufs = vec![vec![0.0f32; fpp as usize]; channels];
        for (c, buf) in planar_bufs.iter_mut().enumerate() {
            for (s, v) in buf.iter_mut().enumerate() {
                let idx = sample_time.wrapping_add(s as u32) & 0x3ff;
                *v = ((idx as f32) / 1024.0) - 0.5 + (c as f32) * 0.05;
            }
        }
        let slices: Vec<&[f32]> = planar_bufs.iter().map(|v| v.as_slice()).collect();
        let hdr = AudioPacketHeader {
            config_token: token,
            sample_time,
            fpp,
            stream_id,
        };
        let mut payload = [0u8; MAX_ETH_FRAME_LEN];
        let plen = encode_audio_packet(&hdr, &slices, &mut payload).unwrap();
        let mut wire = vec![0u8; MAX_ETH_FRAME_LEN];
        let wlen = encode_eth_frame(src, dst, vlan, &payload[..plen], &mut wire).unwrap();
        wire.truncate(wlen);
        wire
    }

    fn verify_audio_samples(
        pkt_wire: &[u8],
        expected_st: u32,
        expected_fpp: u16,
        channels: usize,
    ) -> Result<(), String> {
        let eth = parse_eth_frame(pkt_wire).ok_or("parse eth failed")?;
        let pkt = parse_audio_packet(eth.payload).ok_or("parse audio failed")?;
        if pkt.header.fpp != expected_fpp || pkt.available_channels() < channels {
            return Err(format!(
                "audio header mismatch: fpp={} ch={}",
                pkt.header.fpp,
                pkt.available_channels()
            ));
        }
        let mut buf = vec![0.0f32; expected_fpp as usize];
        for c in 0..channels {
            pkt.read_channel_f32(c, &mut buf)
                .ok_or("read_channel_f32 failed")?;
            for (s, &got) in buf.iter().enumerate() {
                let idx = expected_st.wrapping_add(s as u32) & 0x3ff;
                let expect = ((idx as f32) / 1024.0) - 0.5 + (c as f32) * 0.05;
                if got.to_bits() != expect.to_bits() {
                    return Err(format!(
                        "sample mismatch ch={c} s={s} st={expected_st}: got {got} expected {expect}"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Test 1: Direct Legacy V17.3 ABI contract verification on `/dev/wsgnf`.
    fn test_legacy_v17_abi(dut_iface: &str, peer_iface: &str) -> Result<(), String> {
        println!("\n=== [1/6] Legacy V17.3 Kernel ABI Contract Verification ===");

        let cpath = CString::new(DEFAULT_DEVICE_PATH).unwrap();
        // Verify release-without-enable never underflows enable_refcnt.
        {
            let fd = unsafe { open(cpath.as_ptr(), O_RDWR | O_CLOEXEC) };
            if fd < 0 {
                return Err(format!(
                    "open(/dev/wsgnf) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let _owned = unsafe { OwnedFd::from_raw_fd(fd) };
        }

        let fd_raw = unsafe { open(cpath.as_ptr(), O_RDWR | O_CLOEXEC) };
        if fd_raw < 0 {
            return Err(format!(
                "second open(/dev/wsgnf) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd_raw) };

        // 1a. Invalid ifindex -> must return -40 (WSGNF_IOCTL_ERR_BAD_ETH_INDEX).
        let rc_bad_if = unsafe { ioctl(fd.as_raw_fd(), WSGNF_IOCTL_SET_ETH_INDEX as c_ulong, 0xDEADu64) };
        let err_bad_if = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if rc_bad_if != -1 || err_bad_if != WSGNF_IOCTL_ERR_BAD_ETH_INDEX {
            return Err(format!(
                "invalid ifindex returned rc={rc_bad_if} errno={err_bad_if}, expected -1 / {WSGNF_IOCTL_ERR_BAD_ETH_INDEX}"
            ));
        }

        // 1b. Unknown ioctl -> -EINVAL (22).
        let rc_unk = unsafe { ioctl(fd.as_raw_fd(), 0x7799u64 as c_ulong, 0u64) };
        let err_unk = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if rc_unk != -1 || err_unk != 22 {
            return Err(format!("unknown ioctl returned rc={rc_unk} errno={err_unk}, expected EINVAL"));
        }

        // 1c. Out-of-bounds TX slot (>= 128) -> -EINVAL (22).
        let rc_oob = unsafe { ioctl(fd.as_raw_fd(), WSGNF_IOCTL_TX_TRIGGER as c_ulong, 128u64) };
        let err_oob = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if rc_oob != -1 || err_oob != 22 {
            return Err(format!(
                "TX slot=128 returned rc={rc_oob} errno={err_oob}, expected EINVAL"
            ));
        }

        // 1d. mmap pgoff == 0x1000 and unconfigured pgoff == 0x2000 -> -EFAULT (14).
        for bad_off in [0x0100_0000i64, OPENWSGNF_MMAP_OFF_META] {
            let p = unsafe {
                mmap(
                    ptr::null_mut(),
                    4096,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED,
                    fd.as_raw_fd(),
                    bad_off,
                )
            };
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if p != MAP_FAILED || errno != 14 {
                return Err(format!(
                    "mmap(off=0x{bad_off:x}) expected EFAULT(14), got errno={errno}"
                ));
            }
        }

        // 1e. Single-page sample map (4096 B) + 128 MiB VRB double-map alias proof.
        let p_single = unsafe {
            mmap(
                ptr::null_mut(),
                4096,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd.as_raw_fd(),
                7 * 4096,
            )
        };
        if p_single == MAP_FAILED {
            return Err(format!(
                "single-page sample mmap failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        unsafe { munmap(p_single, 4096) };

        let vrb = unsafe {
            mmap(
                ptr::null_mut(),
                WSGNF_VRB_TOTAL_SIZE,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if vrb == MAP_FAILED {
            return Err("VRB 128 MiB reservation failed".into());
        }
        for ch in 0..WSGNF_MAX_CHANNELS {
            let off = (ch as i64) * 4096;
            for copy in 0..2 {
                let target = unsafe {
                    (vrb as *mut u8).add(ch * WSGNF_VRB_CHANNEL_STRIDE_BYTES + copy * WSGNF_CHANNEL_STRIDE_BYTES)
                };
                let p = unsafe {
                    mmap(
                        target.cast(),
                        WSGNF_CHANNEL_STRIDE_BYTES,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_FIXED,
                        fd.as_raw_fd(),
                        off,
                    )
                };
                if p == MAP_FAILED {
                    unsafe { munmap(vrb, WSGNF_VRB_TOTAL_SIZE) };
                    return Err(format!("VRB map failed ch={ch} copy={copy}"));
                }
            }
        }
        // Write magic u32 into first 16 KiB half of channel 42, read back from second 16 KiB half!
        let ch42 = 42 * WSGNF_VRB_CHANNEL_STRIDE_BYTES;
        let sentinel = 0xCAFE_BEEFu32;
        unsafe {
            ptr::write_volatile((vrb as *mut u8).add(ch42 + 128).cast::<u32>(), sentinel);
            let mirrored = ptr::read_volatile(
                (vrb as *mut u8)
                    .add(ch42 + WSGNF_CHANNEL_STRIDE_BYTES + 128)
                    .cast::<u32>(),
            );
            if mirrored != sentinel {
                munmap(vrb, WSGNF_VRB_TOTAL_SIZE);
                return Err(format!(
                    "VRB double-map mirror mismatch: 0x{mirrored:08x} != 0x{sentinel:08x}"
                ));
            }
        }

        // 1f. Map 0x1EC00 shared state page & verify procfs + shellinfo 4-slot ring.
        let shared_p = unsafe {
            mmap(
                ptr::null_mut(),
                WSGNF_SHARED_SIZE,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd.as_raw_fd(),
                WSGNF_MMAP_OFF_SHARED,
            )
        };
        if shared_p == MAP_FAILED {
            unsafe { munmap(vrb, WSGNF_VRB_TOTAL_SIZE) };
            return Err("shared 0x1EC00 mmap failed".into());
        }

        let dut_cname = CString::new(dut_iface).unwrap();
        let dut_ifindex = unsafe { if_nametoindex(dut_cname.as_ptr()) };
        if unsafe { ioctl(fd.as_raw_fd(), WSGNF_IOCTL_SET_ETH_INDEX as c_ulong, dut_ifindex as c_ulong) } != 0 {
            return Err("SET_ETH_INDEX on dut failed".into());
        }
        if unsafe { ioctl(fd.as_raw_fd(), WSGNF_IOCTL_ENABLE as c_ulong, 0u64) } != 0 {
            return Err("Legacy ENABLE failed".into());
        }

        // Inject 6 shellinfo frames from peer -> dut and verify 4-slot ring wrap & atomic write_idx.
        let dut_mac = iface_mac(dut_iface).map_err(|e| e.0)?;
        let peer_mac = iface_mac(peer_iface).map_err(|e| e.0)?;
        let (inj_fd, peer_ifindex) = open_raw_packet_socket(peer_iface, None)?;
        for seq in 1u8..=6 {
            let mut pkt = vec![0u8; 14 + 0x16 + WSGNF_SHELLINFO_ENTRY_SIZE];
            pkt[0..6].copy_from_slice(&dut_mac.0);
            pkt[6..12].copy_from_slice(&peer_mac.0);
            pkt[12..14].copy_from_slice(&ETH_TYPE_SOUNDGRID.to_be_bytes());
            pkt[14..22].copy_from_slice(&WSGNF_SHELLINFO_MAGIC.to_le_bytes());
            pkt[22..26].copy_from_slice(&WSGNF_SHELLINFO_OPCODE.to_le_bytes());
            for (j, byte) in pkt[14 + 0x16..14 + 0x16 + WSGNF_SHELLINFO_ENTRY_SIZE]
                .iter_mut()
                .enumerate()
            {
                *byte = seq.wrapping_mul(17).wrapping_add(j as u8);
            }
            send_raw_packet(&inj_fd, peer_ifindex, &pkt)?;
        }
        std::thread::sleep(Duration::from_millis(20));

        let shared = shared_p.cast::<WsgnfShared>();
        let (sh_idx, sh_cnt, latest_entry) = unsafe {
            let s = &*shared;
            let idx = ptr::read_volatile(&s.shellinfo_write_idx);
            let cnt = ptr::read_volatile(&s.stats.shellinfo_rx_frames);
            let entry = ptr::read_volatile(&s.shellinfo_ring[(idx as usize) & 3]);
            (idx, cnt, entry.data)
        };
        if sh_idx != 6 || sh_cnt != 6 {
            return Err(format!(
                "shellinfo ring mismatch: write_idx={sh_idx} rx_frames={sh_cnt}, expected 6/6"
            ));
        }
        for (j, &b) in latest_entry.iter().enumerate() {
            let expect = 6u8.wrapping_mul(17).wrapping_add(j as u8);
            if b != expect {
                return Err(format!("shellinfo payload mismatch at byte {j}: {b} != {expect}"));
            }
        }

        let proc_debug = std::fs::read_to_string("/proc/net/wsgnf/debug")
            .map_err(|e| format!("read /proc/net/wsgnf/debug failed: {e}"))?;
        let proc_stats = std::fs::read_to_string("/proc/net/wsgnf/stats")
            .map_err(|e| format!("read /proc/net/wsgnf/stats failed: {e}"))?;
        if !proc_debug.contains("timestamp: 0x1")
            || !proc_stats.contains("shellinfo_rx_frames: 6")
        {
            return Err(format!(
                "unexpected procfs output:\ndebug={proc_debug}\nstats={proc_stats}"
            ));
        }

        let _ = unsafe { ioctl(fd.as_raw_fd(), WSGNF_IOCTL_DISABLE as c_ulong, 0u64) };
        unsafe {
            munmap(shared_p, WSGNF_SHARED_SIZE);
            munmap(vrb, WSGNF_VRB_TOTAL_SIZE);
        }
        drop(fd);

        let proc_closed = std::fs::read_to_string("/proc/net/wsgnf/debug").unwrap_or_default();
        if !proc_closed.contains("Device not opened") {
            return Err(format!("procfs after close unexpected: {proc_closed}"));
        }

        println!("  bad_ifindex=-40, unknown=-EINVAL, oob_slot=-EINVAL, bad_mmap=-EFAULT: PASS");
        println!("  128 MiB VRB double-map mirror + 0x1EC00 shared page: PASS");
        println!("  shellinfo 4-slot ring (6/6 wrapped, payload exact) + /proc/net/wsgnf/{{debug,stats}}: PASS");
        Ok(())
    }

    /// Test 2: FastPath auto-probe, `RxHandler` + `PacketType` fallback, & idle `poll()` CPU.
    fn test_fast_modes_and_idle(dut_iface: &str, peer_iface: &str) -> Result<(), String> {
        println!("\n=== [2/6] FastPath Auto-Probe, Hook Fallback & Idle poll() Verification ===");

        {
            let link = WsgnfLink::open(&WsgnfConfig::new(dut_iface).with_backend(BackendMode::Auto))
                .map_err(|e| format!("Auto open failed: {e}"))?;
            let b = link.active_backend();
            let promisc = link.is_promisc().map_err(|e| e.0)?;
            println!("  Auto probe negotiated: {b:?} promisc={promisc}");
            match b {
                ActiveBackend::FastPath {
                    hook: ActiveHook::RxHandler,
                    ..
                } => {}
                other => return Err(format!("expected FastPath(RxHandler), got {other:?}")),
            }
            if promisc {
                return Err("IFF_PROMISC must be false".into());
            }
        }

        // Verify dev_add_pack fallback path via HookPreference::PacketType + FrameTransport ping.
        {
            let mut dut = WsgnfLink::open(
                &WsgnfConfig::new(dut_iface)
                    .with_backend(BackendMode::FastPath)
                    .with_hook_preference(HookPreference::PacketType)
                    .with_timeout_ms(5),
            )
            .map_err(|e| format!("PacketType fallback open failed: {e}"))?;
            let mut peer = WsgnfLink::open(&WsgnfConfig::new(peer_iface))
                .map_err(|e| format!("peer open failed: {e}"))?;
            match dut.active_backend() {
                ActiveBackend::FastPath {
                    hook: ActiveHook::PacketType,
                    ..
                } => {}
                other => return Err(format!("expected PacketType hook, got {other:?}")),
            }
            let frame = make_raw_eth(
                dut.local_mac(),
                peer.local_mac(),
                Some(SYNC_VLAN_TCI),
                ETH_TYPE_SOUNDGRID,
                b"PT_VLAN_PING",
            );
            FrameTransport::send_frame(&mut peer, &frame).map_err(|e| e.0)?;
            let mut buf = [0u8; MAX_ETH_FRAME_LEN];
            let mut got = false;
            for _ in 0..20 {
                if let Some((len, _)) = FrameTransport::recv_frame(&mut dut, &mut buf).map_err(|e| e.0)? {
                    if len >= 30 && &buf[18..30] == b"PT_VLAN_PING" {
                        got = true;
                        break;
                    }
                }
            }
            if !got {
                return Err("PacketType fallback failed to receive 802.1Q SoundGrid ping".into());
            }
            println!("  PacketType fallback + 802.1Q FrameTransport ping: PASS");
        }

        // Idle event-driven poll(10ms) CPU check.
        {
            let mut idle = WsgnfLink::open(
                &WsgnfConfig::new(dut_iface)
                    .with_backend(BackendMode::FastPath)
                    .with_timeout_ms(10),
            )
            .map_err(|e| e.0)?;
            let c0 = cpu_time_us(RUSAGE_THREAD);
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_millis(500) {
                let _ = idle.recv_borrowed().map_err(|e| e.0)?;
            }
            let c1 = cpu_time_us(RUSAGE_THREAD);
            let cpu_pct = (((c1.0 - c0.0) + (c1.1 - c0.1)) as f64)
                / (t0.elapsed().as_micros() as f64)
                * 100.0;
            println!(
                "  Idle FastPath poll(10ms) CPU: {cpu_pct:.2}% (poll_calls={})",
                idle.wsgnf_stats().userspace.poll_calls
            );
            if cpu_pct > 5.0 {
                return Err(format!("idle poll() CPU too high ({cpu_pct:.2}%)"));
            }
        }

        Ok(())
    }

    /// Tests 3 & 5: Full `NodeCore + AudioDatapath` (`TxClockMode::Recovered`) closed-loop
    /// over either `FastPath` (bare `0x8908` / 802.1Q) or `LegacyCompat` (`AF_PACKET` + VRB).
    #[allow(clippy::too_many_arguments)]
    fn test_protocol_audio_closed_loop(
        label: &str,
        dut_iface: &str,
        peer_iface: &str,
        dut_backend: BackendMode,
        vlan: Option<u16>,
        duration_sec: f64,
        sample_rate: u32,
        fpp: u16,
        channels: u16,
    ) -> Result<(), String> {
        println!(
            "\n=== [Closed-Loop: {label}] backend={dut_backend:?} vlan={vlan:?} \
             {sample_rate}Hz fpp={fpp} ch={channels} dur={duration_sec:.1}s ==="
        );

        let dut_mac = iface_mac(dut_iface).map_err(|e| e.0)?;
        let peer_mac = iface_mac(peer_iface).map_err(|e| e.0)?;
        let token: u32 = match (dut_backend, vlan) {
            (BackendMode::LegacyCompat, _) => 0x5152_1703,
            (_, Some(_)) => 0x5152_8100,
            (_, None) => 0x5152_8908,
        };
        // Standard 0-based RX stream_id = 0 (matches wsgnf bundle_handle 0 -> immediate all_frame_arrived).
        let rx_stream_id: u16 = 0;
        let tx_dst_stream_id: u16 = 1;

        let done = Arc::new(AtomicBool::new(false));
        let done_dut = Arc::clone(&done);
        let ready = Arc::new(AtomicBool::new(false));
        let ready_dut = Arc::clone(&ready);
        let dut_iface_owned = dut_iface.to_string();

        struct DutOutcome {
            dp_stats: DatapathStats,
            wsgnf_stats: WsgnfStats,
            pres_replies: u64,
            active_backend: ActiveBackend,
            promisc: bool,
            dut_cpu_us: (u64, u64),
        }

        let dut_handle = std::thread::Builder::new()
            .name("wsgnf-dut".into())
            .spawn(move || -> Result<DutOutcome, String> {
                let _ = set_current_thread_affinity(1 << 1);
                let cfg = WsgnfConfig::loopback(&dut_iface_owned, dut_mac)
                    .with_backend(dut_backend)
                    .with_timeout_ms(1);
                let mut link = WsgnfLink::open(&cfg).map_err(|e| format!("DUT open failed: {e}"))?;
                let active_backend = link.active_backend();
                let promisc = link.is_promisc().map_err(|e| e.0)?;

                let id = DriverIdentity::new(dut_mac, "sf-wsgnf-dut", "17.0.0.1", channels)
                    .ok_or("DriverIdentity::new failed")?;
                let profile = NodeProfile::software_driver(id);
                let width = profile.channel_width();
                let mut rx_ring = vec![0.0f32; width * AudioStorage::RECOMMENDED_RING_LEN];
                let mut tx_ring = vec![0.0f32; rx_ring.len()];
                let mut dp = Box::new(AudioDatapath::new_unconfigured());
                let storage = AudioStorage::try_new(
                    &mut rx_ring,
                    &mut tx_ring,
                    width,
                    AudioStorage::RECOMMENDED_RING_LEN,
                )
                .ok_or("AudioStorage::try_new failed")?;
                dp.init_in_place(storage, profile, 0, TxClockMode::Recovered)
                    .map_err(|e| format!("dp init failed: {e:?}"))?;

                let mut path = Processing::Passthrough;
                let mut replies: Vec<Vec<u8>> = Vec::with_capacity(4);
                let t0 = Instant::now();
                let cpu0 = cpu_time_us(RUSAGE_THREAD);
                ready_dut.store(true, Ordering::Release);

                while !done_dut.load(Ordering::Acquire) && !STOP_FLAG.load(Ordering::Relaxed) {
                    let has_backlog = dp.has_backlog();
                    let frame_res = if has_backlog {
                        Ok(None)
                    } else {
                        link.recv_borrowed()
                    };
                    let now = t0.elapsed().as_micros() as u64;
                    if let Some(rx) = frame_res.map_err(|e| format!("DUT recv failed: {e}"))? {
                        let r = dp.ingest(rx.data, now, |w| {
                            replies.push(w.to_vec());
                            Ok::<_, TransportError>(())
                        });
                        for rep in replies.drain(..) {
                            link.send_raw(&rep)
                                .map_err(|e| format!("DUT reply send failed: {e}"))?;
                        }
                        match r {
                            Ok(Ingest::Audio { .. }) | Ok(_) => {}
                            Err(e) => return Err(format!("DUT ingest error: {e:?}")),
                        }
                    }
                    dp.drive(now, &mut path, |wire| link.send_raw(wire))
                        .map_err(|e| format!("DUT drive TX failed: {e}"))?;
                }
                let _ = link.flush_tx();
                let cpu1 = cpu_time_us(RUSAGE_THREAD);
                Ok(DutOutcome {
                    dp_stats: *dp.stats(),
                    wsgnf_stats: link.wsgnf_stats(),
                    pres_replies: dp.core().presence_replies(),
                    active_backend,
                    promisc,
                    dut_cpu_us: (
                        cpu1.0.saturating_sub(cpu0.0),
                        cpu1.1.saturating_sub(cpu0.1),
                    ),
                })
            })
            .map_err(|e| e.to_string())?;

        while !ready.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(5));
        }

        // Peer simulator runs on `peer_iface` via FastPath when openwsgnf.ko is loaded, or
        // automatically falls back to raw AF_PACKET against stock Waves wsgnf.ko.
        let _ = set_current_thread_affinity(1 << 2);
        unsafe {
            prctl(PR_SET_TIMERSLACK, 1, 0, 0, 0);
        }
        let mut peer = PeerLink::open(peer_iface, peer_mac, vlan)
            .map_err(|e| format!("Peer open failed: {e}"))?;

        let wait_reply = |peer: &mut PeerLink, expect_op: u8, cookie: u32| -> Result<(), String> {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if let Some(raw) = peer.recv_borrowed().map_err(|e| e.0)? {
                    if let Some(eth) = parse_eth_frame(raw) {
                        if eth.src == dut_mac {
                            if let Some(hdr) = CommonHeader::decode(eth.payload) {
                                if hdr.opcode == expect_op && hdr.cookie_a == cookie {
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
            }
            Err(format!("timed out waiting for reply op=0x{expect_op:02x}"))
        };

        // Control handshake
        peer.send_raw(&build_ctrl_frame(
            peer_mac,
            Mac::BROADCAST,
            vlan,
            SVC_DEV,
            SVC_VER_DEV,
            OP_DEV_PRESENCE,
            0x2001,
            &[0u8; 4],
        ))
        .map_err(|e| e.0)?;
        wait_reply(&mut peer, OP_DEV_PRESENCE, 0x2001)?;

        peer.send_raw(&build_ctrl_frame(
            peer_mac,
            dut_mac,
            vlan,
            SVC_DEV,
            SVC_VER_DEV,
            OP_DEV_CLAIM,
            0x2002,
            &[0x11u8; 20],
        ))
        .map_err(|e| e.0)?;
        wait_reply(&mut peer, OP_DEV_CLAIM, 0x2002)?;

        peer.send_raw(&build_ctrl_frame(
            peer_mac,
            dut_mac,
            vlan,
            SVC_DEV,
            SVC_VER_DEV,
            OP_DEV_LIST_SERVICES,
            0x2003,
            &[],
        ))
        .map_err(|e| e.0)?;
        wait_reply(&mut peer, OP_DEV_LIST_SERVICES, 0x2003)?;

        peer.send_raw(&build_ctrl_frame(
            peer_mac,
            dut_mac,
            vlan,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_GET_CAPS,
            0x2004,
            &[],
        ))
        .map_err(|e| e.0)?;
        wait_reply(&mut peer, OP_STREAM_GET_CAPS, 0x2004)?;

        let set_cfg_body = build_set_config_body(
            token,
            sample_rate,
            peer_mac,
            peer_mac,
            fpp,
            channels,
            rx_stream_id,
            tx_dst_stream_id,
        );
        peer.send_raw(&build_ctrl_frame(
            peer_mac,
            dut_mac,
            vlan,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_SET_CONFIG,
            0x2005,
            &set_cfg_body,
        ))
        .map_err(|e| e.0)?;
        wait_reply(&mut peer, OP_STREAM_SET_CONFIG, 0x2005)?;

        // Prime clock recovery right before streaming.
        peer.set_timeout_ms(0);
        let base_st: u32 = 0x0010_0000;
        let stream_start = Instant::now();
        peer.send_raw(&build_beacon_frame(
            peer_mac,
            base_st.wrapping_add(fpp as u32),
            sample_rate,
            token,
            vlan,
        ))
        .map_err(|e| e.0)?;

        let pkt_interval_ns = (fpp as u64) * 1_000_000_000 / (sample_rate as u64);
        let total_pkts = ((duration_sec * (sample_rate as f64)) / (fpp as f64)).round() as u64;
        let beacon_every_pkts = ((sample_rate as u64) / 10 / (fpp as u64)).max(1);

        let mut sent_times: Vec<Instant> = Vec::with_capacity(total_pkts as usize);
        let mut rtt_hist = Histogram::new();
        let mut jitter_hist = Histogram::new();
        let mut last_rx_inst: Option<Instant> = None;
        let mut peer_rx_audio = 0u64;
        let mut last_tx_st: Option<u32> = None;
        let mut tx_st_disc = 0u64;
        let mut sample_errors = 0u64;

        let drain_peer_rx = |peer_link: &mut PeerLink,
                             sent_times: &[Instant],
                             peer_rx_audio: &mut u64,
                             last_tx_st: &mut Option<u32>,
                             tx_st_disc: &mut u64,
                             sample_errors: &mut u64,
                             rtt_hist: &mut Histogram,
                             jitter_hist: &mut Histogram,
                             last_rx_inst: &mut Option<Instant>|
         -> Result<(), String> {
            while let Some(raw) = peer_link.recv_borrowed().map_err(|e| e.0)? {
                let now = Instant::now();
                if let Some(eth) = parse_eth_frame(raw) {
                    if eth.src == dut_mac {
                        if let Some(pkt) = parse_audio_packet(eth.payload) {
                            if pkt.header.config_token == token
                                && pkt.header.stream_id == tx_dst_stream_id
                            {
                                let seq = *peer_rx_audio as usize;
                                if let Some(t_sent) = sent_times.get(seq) {
                                    rtt_hist.add(
                                        now.saturating_duration_since(*t_sent).as_micros() as u64,
                                    );
                                }
                                if let Some(prev_t) = last_rx_inst.replace(now) {
                                    jitter_hist.add(
                                        now.saturating_duration_since(prev_t).as_micros() as u64,
                                    );
                                }
                                if let Some(prev_st) = *last_tx_st {
                                    if pkt.header.sample_time != prev_st.wrapping_add(fpp as u32) {
                                        *tx_st_disc += 1;
                                    }
                                }
                                *last_tx_st = Some(pkt.header.sample_time);

                                let expected_st =
                                    base_st.wrapping_add((seq as u32).wrapping_mul(fpp as u32));
                                if verify_audio_samples(
                                    raw,
                                    expected_st,
                                    fpp,
                                    channels as usize,
                                )
                                .is_err()
                                {
                                    *sample_errors += 1;
                                }
                                *peer_rx_audio += 1;
                            }
                        }
                    }
                }
            }
            Ok(())
        };

        for seq in 0..total_pkts {
            if STOP_FLAG.load(Ordering::Relaxed) {
                break;
            }
            let target_ns = seq * pkt_interval_ns;
            loop {
                drain_peer_rx(
                    &mut peer,
                    &sent_times,
                    &mut peer_rx_audio,
                    &mut last_tx_st,
                    &mut tx_st_disc,
                    &mut sample_errors,
                    &mut rtt_hist,
                    &mut jitter_hist,
                    &mut last_rx_inst,
                )?;
                let elapsed_ns = stream_start.elapsed().as_nanos() as u64;
                if elapsed_ns >= target_ns {
                    break;
                }
                let rem_us = (target_ns - elapsed_ns) / 1_000;
                if rem_us > 150 {
                    std::thread::sleep(Duration::from_micros(rem_us - 100));
                } else {
                    std::hint::spin_loop();
                }
            }

            let st = base_st.wrapping_add((seq as u32).wrapping_mul(fpp as u32));
            if seq > 0 && seq % beacon_every_pkts == 0 {
                peer.send_raw(&build_beacon_frame(
                    peer_mac,
                    st.wrapping_add(fpp as u32),
                    sample_rate,
                    token,
                    vlan,
                ))
                .map_err(|e| e.0)?;
            }

            let wire = build_audio_frame(
                peer_mac,
                dut_mac,
                vlan,
                token,
                st,
                fpp,
                rx_stream_id,
                channels as usize,
            );
            sent_times.push(Instant::now());
            peer.send_raw(&wire).map_err(|e| e.0)?;
        }
        let wall_s = stream_start.elapsed().as_secs_f64();

        let drain_deadline = Instant::now() + Duration::from_millis(100);
        while peer_rx_audio < sent_times.len() as u64 && Instant::now() < drain_deadline {
            drain_peer_rx(
                &mut peer,
                &sent_times,
                &mut peer_rx_audio,
                &mut last_tx_st,
                &mut tx_st_disc,
                &mut sample_errors,
                &mut rtt_hist,
                &mut jitter_hist,
                &mut last_rx_inst,
            )?;
            std::thread::sleep(Duration::from_micros(200));
        }
        drop(peer);

        done.store(true, Ordering::Release);
        let DutOutcome {
            dp_stats,
            wsgnf_stats,
            pres_replies,
            active_backend,
            promisc,
            dut_cpu_us,
        } = dut_handle.join().map_err(|_| "DUT thread panicked")??;

        let total_sent = sent_times.len() as u64;
        let user_pct = (dut_cpu_us.0 as f64) / (wall_s * 1_000_000.0) * 100.0;
        let sys_pct = (dut_cpu_us.1 as f64) / (wall_s * 1_000_000.0) * 100.0;
        let pps = (total_sent as f64) / wall_s;
        let wire_bytes = (if vlan.is_some() { 18 } else { 14 }) + 34 + (channels as usize) * (fpp as usize) * 4;
        let mbps_bidir = ((total_sent + peer_rx_audio) as f64) * (wire_bytes as f64) * 8.0
            / (wall_s * 1_000_000.0);

        println!(
            "  DUT backend={active_backend:?} | promisc={promisc} | presence_replies={pres_replies}"
        );
        println!(
            "  Audio: sent={total_sent} dut_rx={} dut_tx={} peer_rx={peer_rx_audio} | gaps={} miss={} tx_skips={} sample_err={sample_errors}",
            dp_stats.rx_audio_pkts, dp_stats.tx_audio_pkts, dp_stats.rx_gaps, dp_stats.rx_miss, dp_stats.tx_skips
        );
        println!(
            "  Clock: recovered={} active_rate={} active_fpp={} tx_offset={}",
            dp_stats.clock_recovered, dp_stats.active_rate, dp_stats.active_fpp, dp_stats.active_tx_offset
        );
        println!("  RTT:     {}", rtt_hist.summary());
        println!("  InterRX: {}", jitter_hist.summary());
        println!(
            "  Perf:    {pps:.0} pps/dir ({mbps_bidir:.2} Mbps bidir) | DUT thread CPU: user={user_pct:.2}% sys={sys_pct:.2}% total={:.2}%",
            user_pct + sys_pct
        );
        if let Some(f) = wsgnf_stats.fast {
            println!(
                "  FastPath kernel: rx_enq={} rx_full={} tx_sent={} tx_kicks={} poll_wakeups={}",
                f.rx_enqueued, f.rx_ring_full_drops, f.tx_sent, f.tx_kicks, f.poll_wakeups
            );
        }
        if let Some(l) = wsgnf_stats.legacy {
            println!(
                "  Legacy kernel:   audio_rx={} audio_tx={} all_arrived={} rx_q_full={} resync={} rx_drop={} tx_zero={} tx_sr_err={} ctrl_rx={}",
                l.audio_rx_frames,
                l.audio_tx_frames,
                l.all_frame_arrived,
                l.rx_queue_full,
                l.resync,
                l.rx_filter_drop,
                l.tx_zero,
                l.tx_sr_err,
                wsgnf_stats.userspace.ctrl_rx_frames
            );
        }

        if promisc {
            return Err("DUT interface had IFF_PROMISC set!".into());
        }
        if pres_replies < 1 || !dp_stats.clock_recovered {
            return Err("presence or clock recovery failed".into());
        }
        if dp_stats.rx_audio_pkts != total_sent || peer_rx_audio != total_sent {
            return Err(format!(
                "packet loss: sent={total_sent} dut_rx={} peer_rx={peer_rx_audio}",
                dp_stats.rx_audio_pkts
            ));
        }
        if dp_stats.rx_gaps != 0 || dp_stats.rx_miss != 0 || sample_errors != 0 {
            return Err("audio gap/miss/sample mismatch".into());
        }
        // Allow at most 1 extra startup re-anchor discontinuity when the first audio frame arrives
        // before the initial SyncBeacon transitions `tx_wire_from_clock` from false to true.
        if tx_st_disc > dp_stats.tx_skips + 1 {
            return Err(format!(
                "unexplained tx_st discontinuity ({tx_st_disc} > tx_skips {} + 1)",
                dp_stats.tx_skips
            ));
        }
        if let Some(l) = wsgnf_stats.legacy {
            if l.audio_rx_frames < total_sent || l.audio_tx_frames < total_sent {
                return Err(format!(
                    "Legacy /dev/wsgnf audio path did not carry all audio frames: rx={} tx={} expected>={total_sent}",
                    l.audio_rx_frames, l.audio_tx_frames
                ));
            }
        }

        println!("  Result: PASS (0 drops, 0 gaps, bit-exact audio, clock recovered)");
        Ok(())
    }

    /// Test 4: FastPath mixed-network noise drop, unicast IP/ARP pass to kernel stack (`ptype_base`),
    /// and non-promiscuous SoundGrid unicast/broadcast/802.1Q/multicast reception.
    fn test_fast_mixed_net(dut_iface: &str, peer_iface: &str) -> Result<(), String> {
        println!("\n=== [4/6] FastPath Mixed-Network Filtering & Non-Promiscuous Verification ===");

        let dut_mac = iface_mac(dut_iface).map_err(|e| e.0)?;
        let peer_mac = iface_mac(peer_iface).map_err(|e| e.0)?;
        let sg_mcast = DEFAULT_SOUNDGRID_MULTICAST_MACS[0];

        let mut dut = WsgnfLink::open(
            &WsgnfConfig::new(dut_iface)
                .with_backend(BackendMode::FastPath)
                .with_mixed_net(MixedNetFilter {
                    drop_unrelated_noise: true,
                    pass_broadcast_arp: false,
                })
                .with_soundgrid_filter(SoundGridFilter::All)
                .with_multicast_macs(vec![sg_mcast])
                .with_timeout_ms(2),
        )
        .map_err(|e| e.0)?;

        let flags = dut.iface_flags().map_err(|e| e.0)?;
        if (flags & (IFF_PROMISC | IFF_ALLMULTI)) != 0 {
            return Err(format!("PROMISC/ALLMULTI set! flags=0x{flags:x}"));
        }
        println!(
            "  DUT `{dut_iface}` flags=0x{flags:x} (IFF_PROMISC=false, IFF_ALLMULTI=false), joined SG mcast={sg_mcast}"
        );

        // Attach ptype_base observers (ETH_P_IP, ETH_P_ARP, 0x8908) which run AFTER netdev_rx_handler!
        let (obs_ip, _) = open_raw_packet_socket(dut_iface, Some(ETH_TYPE_IPV4))?;
        let (obs_arp, _) = open_raw_packet_socket(dut_iface, Some(ETH_TYPE_ARP))?;
        let (obs_sg, _) = open_raw_packet_socket(dut_iface, Some(ETH_TYPE_SOUNDGRID))?;

        let stop_obs = Arc::new(AtomicBool::new(false));
        let stop_obs_t = Arc::clone(&stop_obs);
        let obs_thread = std::thread::spawn(move || -> (usize, usize, usize, usize) {
            let mut got_ip4 = 0usize;
            let mut got_arp = 0usize;
            let mut noise_leaked = 0usize;
            let mut sg_leaked = 0usize;
            let mut buf = [0u8; 2048];
            let mut idle = 0usize;
            loop {
                let mut pfds = [
                    PollFd { fd: obs_ip.as_raw_fd(), events: POLLIN, revents: 0 },
                    PollFd { fd: obs_arp.as_raw_fd(), events: POLLIN, revents: 0 },
                    PollFd { fd: obs_sg.as_raw_fd(), events: POLLIN, revents: 0 },
                ];
                let rc = unsafe { poll(pfds.as_mut_ptr(), 3, 10) };
                if rc > 0 {
                    idle = 0;
                    for (idx, pfd) in pfds.iter().enumerate() {
                        if (pfd.revents & POLLIN) != 0 {
                            let n = unsafe { recv(pfd.fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
                            if n > 0 {
                                let pkt = &buf[..n as usize];
                                if idx == 0 {
                                    if pkt.windows(12).any(|w| w == b"UNI_IP4_PASS") {
                                        got_ip4 += 1;
                                    } else if pkt.windows(5).any(|w| w == b"NOISE") {
                                        noise_leaked += 1;
                                    }
                                } else if idx == 1 {
                                    if pkt.windows(12).any(|w| w == b"UNI_ARP_PASS") {
                                        got_arp += 1;
                                    }
                                } else if pkt.windows(3).any(|w| w == b"SG_") {
                                    sg_leaked += 1;
                                }
                            }
                        }
                    }
                } else if stop_obs_t.load(Ordering::Acquire) {
                    idle += 1;
                    if idle >= 3 {
                        break;
                    }
                }
            }
            (got_ip4, got_arp, noise_leaked, sg_leaked)
        });

        let (inj_fd, peer_ifindex) = open_raw_packet_socket(peer_iface, None)?;
        let artnet_bcast = make_udp_ipv4_eth(
            Mac::BROADCAST,
            peer_mac,
            [10, 99, 99, 20],
            [255, 255, 255, 255],
            6454,
            6454,
            b"Art-Net\0NOISE",
        );
        let ndi_v4 = make_udp_ipv4_eth(
            Mac([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]),
            peer_mac,
            [10, 99, 99, 20],
            [224, 0, 0, 1],
            5353,
            5353,
            b"NDI_MC4_NOISE",
        );
        let ndi_v6 = make_udp_ipv6_eth(
            Mac([0x33, 0x33, 0x00, 0x00, 0x00, 0x01]),
            peer_mac,
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20],
            [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01],
            5353,
            5353,
            b"NDI_MC6_NOISE",
        );
        let unicast_ip = make_udp_ipv4_eth(
            dut_mac,
            peer_mac,
            [10, 99, 99, 20],
            [10, 99, 99, 19],
            50000,
            50001,
            b"UNI_IP4_PASS",
        );
        let unicast_arp = make_unicast_arp_eth(dut_mac, peer_mac, [10, 99, 99, 20], [10, 99, 99, 19]);
        let sg_uni = make_raw_eth(dut_mac, peer_mac, None, ETH_TYPE_SOUNDGRID, b"SG_UNI_OK");
        let sg_brc = make_raw_eth(Mac::BROADCAST, peer_mac, None, ETH_TYPE_SOUNDGRID, b"SG_BRC_OK");
        let sg_vln = make_raw_eth(dut_mac, peer_mac, Some(SYNC_VLAN_TCI), ETH_TYPE_SOUNDGRID, b"SG_VLN_OK");
        let sg_mct = make_raw_eth(sg_mcast, peer_mac, None, ETH_TYPE_SOUNDGRID, b"SG_MCT_OK");

        const NOISE_ROUNDS: usize = 500;
        const IP_ARP_COUNT: usize = 50;
        const SG_EACH: usize = 50;

        for i in 0..NOISE_ROUNDS {
            send_raw_packet(&inj_fd, peer_ifindex, &artnet_bcast)?;
            send_raw_packet(&inj_fd, peer_ifindex, &ndi_v4)?;
            send_raw_packet(&inj_fd, peer_ifindex, &ndi_v6)?;
            if i < IP_ARP_COUNT {
                send_raw_packet(&inj_fd, peer_ifindex, &unicast_ip)?;
                send_raw_packet(&inj_fd, peer_ifindex, &unicast_arp)?;
            }
            if i < SG_EACH {
                send_raw_packet(&inj_fd, peer_ifindex, &sg_uni)?;
                send_raw_packet(&inj_fd, peer_ifindex, &sg_brc)?;
                send_raw_packet(&inj_fd, peer_ifindex, &sg_vln)?;
                send_raw_packet(&inj_fd, peer_ifindex, &sg_mct)?;
            }
            if i % 25 == 24 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        let (mut got_uni, mut got_brc, mut got_vln, mut got_mct, mut non_sg) = (0, 0, 0, 0, 0);
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            if let Some(rx) = dut.recv_borrowed().map_err(|e| e.0)? {
                if rx.data.len() >= 23 && &rx.data[14..23] == b"SG_UNI_OK" {
                    got_uni += 1;
                } else if rx.data.len() >= 23 && &rx.data[14..23] == b"SG_BRC_OK" {
                    got_brc += 1;
                } else if rx.data.len() >= 27 && &rx.data[18..27] == b"SG_VLN_OK" {
                    got_vln += 1;
                } else if rx.data.len() >= 23 && &rx.data[14..23] == b"SG_MCT_OK" {
                    got_mct += 1;
                } else if parse_eth_frame(rx.data).is_none() {
                    non_sg += 1;
                }
                if got_uni == SG_EACH && got_brc == SG_EACH && got_vln == SG_EACH && got_mct == SG_EACH {
                    break;
                }
            }
        }

        stop_obs.store(true, Ordering::Release);
        let (obs_ip4, obs_arp_got, noise_leaked, sg_leaked) = obs_thread
            .join()
            .map_err(|_| "observer thread panicked")?;

        let fst = dut.wsgnf_stats().fast.ok_or("missing fast stats")?;
        println!(
            "  SoundGrid RX (FastRing): unicast={got_uni}/{SG_EACH} bcast={got_brc}/{SG_EACH} vlan={got_vln}/{SG_EACH} sg_mcast={got_mct}/{SG_EACH} non_sg={non_sg}"
        );
        println!(
            "  Kernel Stack (ptype_base): unicast_ip4={obs_ip4}/{IP_ARP_COUNT} unicast_arp={obs_arp_got}/{IP_ARP_COUNT} noise_leaked={noise_leaked} sg_leaked={sg_leaked}"
        );
        println!(
            "  openwsgnf rx_handler counters: rx_enq={} ip_arp_pass={} noise_drop={} other_pass={}",
            fst.rx_enqueued, fst.rx_unicast_ip_arp_pass, fst.rx_noise_dropped, fst.rx_other_passed
        );

        if got_uni != SG_EACH || got_brc != SG_EACH || got_vln != SG_EACH || got_mct != SG_EACH || non_sg != 0 {
            return Err("FastPath SoundGrid RX mismatch".into());
        }
        if obs_ip4 != IP_ARP_COUNT || obs_arp_got != IP_ARP_COUNT {
            return Err("unicast IP/ARP did not pass through rx_handler to kernel stack".into());
        }
        if noise_leaked != 0 || sg_leaked != 0 {
            return Err(format!("traffic leaked past rx_handler: noise={noise_leaked} sg={sg_leaked}"));
        }
        if fst.rx_noise_dropped < (NOISE_ROUNDS * 3) as u64 {
            return Err("rx_noise_dropped below expected flood count".into());
        }
        println!("  Result: PASS (100% noise dropped, 100% unicast IP/ARP passed, 100% SG unicast/bcast/VLAN/mcast captured, PROMISC=0)");
        Ok(())
    }

    /// Test 6: Saturation throughput & CPU benchmark (FastPath per-frame & batched TX).
    fn test_fast_throughput_bench(
        dut_iface: &str,
        peer_iface: &str,
        batch_size: usize,
        duration_sec: f64,
    ) -> Result<(), String> {
        println!(
            "\n=== [6/6] FastPath Throughput & CPU Benchmark (batch={batch_size}, {duration_sec:.1}s, 1024B frames) ==="
        );
        let dut_mac = iface_mac(dut_iface).map_err(|e| e.0)?;
        let peer_mac = iface_mac(peer_iface).map_err(|e| e.0)?;

        let stop_rx = Arc::new(AtomicBool::new(false));
        let stop_rx_t = Arc::clone(&stop_rx);
        let ready = Arc::new(AtomicBool::new(false));
        let ready_t = Arc::clone(&ready);
        let dut_name = dut_iface.to_string();

        let rx_thread = std::thread::spawn(move || -> Result<(u64, u64, WsgnfStats), String> {
            let _ = set_current_thread_affinity(1 << 1);
            let mut dut = WsgnfLink::open(
                &WsgnfConfig::new(&dut_name)
                    .with_backend(BackendMode::FastPath)
                    .with_timeout_ms(1),
            )
            .map_err(|e| e.0)?;
            ready_t.store(true, Ordering::Release);
            let mut rx_pkts = 0u64;
            let mut rx_bytes = 0u64;
            while !stop_rx_t.load(Ordering::Acquire) {
                while let Some(f) = dut.recv_borrowed().map_err(|e| e.0)? {
                    rx_pkts += 1;
                    rx_bytes += f.data.len() as u64;
                }
            }
            let drain_end = Instant::now() + Duration::from_millis(50);
            while Instant::now() < drain_end {
                if let Some(f) = dut.recv_borrowed().map_err(|e| e.0)? {
                    rx_pkts += 1;
                    rx_bytes += f.data.len() as u64;
                }
            }
            Ok((rx_pkts, rx_bytes, dut.wsgnf_stats()))
        });

        while !ready.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(2));
        }

        let _ = set_current_thread_affinity(1 << 2);
        let mut peer = WsgnfLink::open(
            &WsgnfConfig::new(peer_iface)
                .with_backend(BackendMode::FastPath)
                .with_timeout_ms(0),
        )
        .map_err(|e| e.0)?;

        let mut payload = vec![0x5au8; 1024];
        payload[0..6].copy_from_slice(&dut_mac.0);
        payload[6..12].copy_from_slice(&peer_mac.0);
        payload[12..14].copy_from_slice(&ETH_TYPE_SOUNDGRID.to_be_bytes());

        let cpu0 = cpu_time_us(RUSAGE_SELF);
        let t0 = Instant::now();
        let limit = Duration::from_secs_f64(duration_sec);
        let mut tx_pkts = 0u64;
        while t0.elapsed() < limit && !STOP_FLAG.load(Ordering::Relaxed) {
            if batch_size <= 1 {
                peer.send_raw(&payload).map_err(|e| e.0)?;
                tx_pkts += 1;
            } else {
                for _ in 0..batch_size {
                    peer.queue_tx(&payload).map_err(|e| e.0)?;
                    tx_pkts += 1;
                }
                peer.flush_tx().map_err(|e| e.0)?;
            }
        }
        peer.flush_tx().map_err(|e| e.0)?;
        let elapsed = t0.elapsed().as_secs_f64();
        let peer_st = peer.wsgnf_stats().fast.unwrap_or_default();
        stop_rx.store(true, Ordering::Release);
        let (rx_pkts, rx_bytes, dut_st) = rx_thread.join().map_err(|_| "rx thread panicked")??;
        let cpu1 = cpu_time_us(RUSAGE_SELF);

        let rx_pps = (rx_pkts as f64) / elapsed;
        let rx_mbps = (rx_bytes as f64) * 8.0 / (elapsed * 1_000_000.0);
        let cpu_pct = (((cpu1.0 - cpu0.0) + (cpu1.1 - cpu0.1)) as f64) / (elapsed * 1_000_000.0) * 100.0;
        let dut_f = dut_st.fast.unwrap_or_default();

        println!(
            "  TX={tx_pkts} (kicks={}, busy_drops={}) | RX={rx_pkts} ({rx_pps:.0} pps, {rx_mbps:.1} Mbps, ring_drops={}) | total proc CPU (2 threads)={cpu_pct:.1}%",
            peer_st.tx_kicks, peer_st.tx_busy_drops, dut_f.rx_ring_full_drops
        );
        Ok(())
    }

    pub fn run() -> Result<(), String> {
        unsafe {
            signal(SIGINT, handle_signal);
            signal(SIGTERM, handle_signal);
        }

        let mut args = std::env::args().skip(1);
        let mut dut_iface = String::new();
        let mut peer_iface = String::new();
        let mut duration = 3.0f64;
        let mut run_all = false;
        let mut hold_until_signal = false;
        let mut backend = BackendMode::Auto;

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--dut" => dut_iface = args.next().ok_or("--dut requires value")?,
                "--peer" => peer_iface = args.next().ok_or("--peer requires value")?,
                "--duration" => {
                    duration = args
                        .next()
                        .ok_or("--duration requires value")?
                        .parse()
                        .map_err(|_| "invalid --duration")?;
                }
                "--backend" => {
                    backend = match args.next().ok_or("--backend requires value")?.as_str() {
                        "auto" => BackendMode::Auto,
                        "fast" => BackendMode::FastPath,
                        "legacy" => BackendMode::LegacyCompat,
                        other => return Err(format!("unknown --backend `{other}`")),
                    };
                }
                "--all" => run_all = true,
                "--hold-until-signal" => hold_until_signal = true,
                "--list" => {
                    for iface in list_interfaces().map_err(|e| e.0)? {
                        println!(
                            "  idx={:<2} name={:<10} mac={} flags=0x{:x}",
                            iface.index, iface.name, iface.mac, iface.flags
                        );
                    }
                    return Ok(());
                }
                other => return Err(format!("unknown argument `{other}`")),
            }
        }

        if dut_iface.is_empty() {
            return Err("missing --dut <iface>".into());
        }
        if dut_iface == "eth0" || peer_iface == "eth0" {
            return Err("refusing to bind management interface eth0".into());
        }

        if hold_until_signal {
            let link = WsgnfLink::open(&WsgnfConfig::new(&dut_iface).with_backend(backend))
                .map_err(|e| e.0)?;
            println!(
                "HOLD_READY iface={dut_iface} backend={:?}",
                link.active_backend()
            );
            while !STOP_FLAG.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(20));
            }
            println!("HOLD_EXITING cleanly");
            return Ok(());
        }

        if peer_iface.is_empty() {
            return Err("missing --peer <iface>".into());
        }

        if run_all {
            test_legacy_v17_abi(&dut_iface, &peer_iface)?;
            test_fast_modes_and_idle(&dut_iface, &peer_iface)?;
            test_protocol_audio_closed_loop(
                "3a. FastPath Bare 0x8908",
                &dut_iface,
                &peer_iface,
                BackendMode::Auto,
                None,
                duration,
                48_000,
                16,
                8,
            )?;
            test_protocol_audio_closed_loop(
                "3b. FastPath 802.1Q 0x8100+0x8908",
                &dut_iface,
                &peer_iface,
                BackendMode::Auto,
                Some(SYNC_VLAN_TCI),
                duration,
                48_000,
                16,
                8,
            )?;
            test_fast_mixed_net(&dut_iface, &peer_iface)?;
            test_protocol_audio_closed_loop(
                "5. LegacyCompat (AF_PACKET cBPF + /dev/wsgnf VRB)",
                &dut_iface,
                &peer_iface,
                BackendMode::LegacyCompat,
                None,
                duration,
                48_000,
                16,
                8,
            )?;
            test_fast_throughput_bench(&dut_iface, &peer_iface, 1, 2.0)?;
            test_fast_throughput_bench(&dut_iface, &peer_iface, 32, 2.0)?;
            println!("\n=== ALL OPENWSGNF VERIFICATION SUITES PASSED ===");
        } else {
            test_protocol_audio_closed_loop(
                "Single Run",
                &dut_iface,
                &peer_iface,
                backend,
                None,
                duration,
                48_000,
                16,
                8,
            )?;
        }

        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(err) = linux_main::run() {
        eprintln!("[ERROR] {err}");
        std::process::exit(1);
    }
}
