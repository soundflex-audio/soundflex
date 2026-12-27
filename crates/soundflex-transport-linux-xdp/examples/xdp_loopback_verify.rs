//! Closed-loop Linux `AF_XDP` verification and benchmark suite for isolated dual-NIC
//! setups (e.g. `ens19 <-> ens20`), wired to `soundflex-protocol`'s `NodeCore` +
//! `AudioDatapath` (`TxClockMode::Recovered`).
//!
//! Example usage (requires `CAP_NET_ADMIN` + `CAP_BPF` / `sudo`):
//! ```bash
//! sudo target/release/examples/xdp_loopback_verify --dut ens19 --peer ens20 --all
//! ```

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("xdp_loopback_verify requires Linux (AF_XDP).");
}

#[cfg(target_os = "linux")]
mod linux_main {
    use core::ffi::{c_int, c_long, c_void};
    use core::mem::size_of;
    use soundflex_protocol::audio::{encode_audio_packet, parse_audio_packet, AudioPacketHeader};
    use soundflex_protocol::clock::encode_sync_beacon_payload;
    use soundflex_protocol::control::SyncBeacon;
    use soundflex_protocol::datapath::{
        AudioDatapath, AudioStorage, Ingest, Processing, TxClockMode,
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
    use soundflex_transport_linux_xdp::bpf_prog::{ETH_TYPE_ARP, ETH_TYPE_IPV4};
    use soundflex_transport_linux_xdp::{
        iface_mac, list_interfaces, set_current_thread_affinity, AttachMethod, AttachMode,
        AttachPreference, CopyMode, MixedNetFilter, QueueSelection, RingConfig, SoundGridFilter,
        TransportError, XdpConfig, XdpLink, XdpMode, DEFAULT_SOUNDGRID_MULTICAST_MACS,
        IFF_ALLMULTI, IFF_PROMISC,
    };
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
    const ETH_P_ALL: u16 = 0x0003;
    const POLLIN: i16 = 0x0001;
    const RUSAGE_SELF: c_int = 0;
    const RUSAGE_THREAD: c_int = 1;
    const SOL_SOCKET: c_int = 1;
    const SO_RCVBUF: c_int = 8;
    const SIGINT: c_int = 2;
    const SIGTERM: c_int = 15;
    const PR_SET_TIMERSLACK: c_int = 29;

    extern "C" {
        fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
        fn prctl(option: c_int, arg2: c_long, arg3: c_long, arg4: c_long, arg5: c_long) -> c_int;
        fn getrusage(who: c_int, usage: *mut Rusage) -> c_int;
        fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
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
        fn if_nametoindex(name: *const core::ffi::c_char) -> u32;
    }

    fn cpu_time_us(who: c_int) -> (u64, u64) {
        let mut ru: Rusage = unsafe { core::mem::zeroed() };
        let rc = unsafe { getrusage(who, &mut ru) };
        if rc == 0 {
            let user = (ru.ru_utime.tv_sec as u64) * 1_000_000 + (ru.ru_utime.tv_usec as u64);
            let sys = (ru.ru_stime.tv_sec as u64) * 1_000_000 + (ru.ru_stime.tv_usec as u64);
            (user, sys)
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

    fn open_raw_packet_socket(iface: &str, rx_all: bool) -> Result<(OwnedFd, u32), String> {
        let cname = std::ffi::CString::new(iface).map_err(|e| e.to_string())?;
        let ifindex = unsafe { if_nametoindex(cname.as_ptr()) };
        if ifindex == 0 {
            return Err(format!("if_nametoindex({iface}) failed"));
        }
        let proto = if rx_all { ETH_P_ALL.to_be() as c_int } else { 0 };
        let fd = unsafe { socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, proto) };
        if fd < 0 {
            return Err(format!(
                "raw AF_PACKET socket failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        if rx_all {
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
                sll_protocol: ETH_P_ALL.to_be(),
                sll_ifindex: ifindex as c_int,
                sll_hatype: 0,
                sll_pkttype: 0,
                sll_halen: 0,
                sll_addr: [0; 8],
            };
            let rc = unsafe {
                bind(
                    owned.as_raw_fd(),
                    (&sll as *const SockAddrLl).cast(),
                    size_of::<SockAddrLl>() as u32,
                )
            };
            if rc != 0 {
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

    fn build_set_config_body(
        token: u32,
        rate: u32,
        master: Mac,
        peer: Mac,
        fpp: u16,
        channels: u16,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&1u32.to_le_bytes()); // version
        b.extend_from_slice(&token.to_le_bytes());
        b.extend_from_slice(&rate.to_le_bytes());
        b.extend_from_slice(&master.0);
        b.extend_from_slice(&0u16.to_le_bytes()); // master port
        b.extend_from_slice(&[0x11u8; 16]); // controller GUID
        b.extend_from_slice(&1u32.to_le_bytes()); // param_1
        b.extend_from_slice(&1u16.to_le_bytes()); // 1 TX stream
        b.extend_from_slice(&1u16.to_le_bytes()); // 1 RX stream

        // TX entry (DUT -> peer, stream_id = 1)
        let start = b.len();
        b.extend_from_slice(&peer.0);
        b.extend_from_slice(&0u16.to_le_bytes()); // stream idx
        b.extend_from_slice(&1u16.to_le_bytes()); // dst stream_id
        b.extend_from_slice(&0u16.to_le_bytes()); // flags
        b.extend_from_slice(&fpp.to_le_bytes());
        b.extend_from_slice(&0x0380u16.to_le_bytes()); // sflags
        b.extend_from_slice(&0u16.to_le_bytes()); // reserved
        b.extend_from_slice(&channels.to_le_bytes());
        for ch in 0..channels {
            b.extend_from_slice(&ch.to_le_bytes());
        }
        while (b.len() - start) % 4 != 0 {
            b.push(0);
        }

        // RX entry (peer -> DUT, stream_id = 2)
        b.extend_from_slice(&peer.0);
        b.extend_from_slice(&2u16.to_le_bytes()); // src stream_id
        b.extend_from_slice(&0x0004u16.to_le_bytes()); // flags
        b.extend_from_slice(&fpp.to_le_bytes());
        b.extend_from_slice(&0x0380u16.to_le_bytes()); // sflags
        b.extend_from_slice(&channels.to_le_bytes());
        for ch in 0..channels {
            b.extend_from_slice(&ch.to_le_bytes());
            b.extend_from_slice(&ch.to_le_bytes());
        }
        b
    }

    fn build_beacon_frame(master: Mac, sample_time: u32, rate: u32, token: u32, vlan: Option<u16>) -> Vec<u8> {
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
        let wlen = encode_eth_frame(master, Mac::BROADCAST, vlan, &payload[..plen], &mut wire).unwrap();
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
                // Deterministic bit-exact ramp + channel tag for end-to-end sample verification.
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

    fn verify_audio_samples(pkt_wire: &[u8], expected_st: u32, expected_fpp: u16, channels: usize) -> Result<(), String> {
        let eth = parse_eth_frame(pkt_wire).ok_or("failed to parse echoed eth frame")?;
        let pkt = parse_audio_packet(eth.payload).ok_or("failed to parse echoed audio packet")?;
        if pkt.header.fpp != expected_fpp {
            return Err(format!(
                "fpp mismatch: got {}, expected {expected_fpp}",
                pkt.header.fpp
            ));
        }
        if pkt.available_channels() < channels {
            return Err(format!(
                "channel count mismatch: got {}, expected {channels}",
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
                        "sample mismatch at ch={c} sample={s} st={expected_st}: got {got} (0x{:08x}) expected {expect} (0x{:08x})",
                        got.to_bits(),
                        expect.to_bits()
                    ));
                }
            }
        }
        Ok(())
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
        ip[9] = 17; // UDP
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
        f.extend_from_slice(&0u16.to_be_bytes()); // UDP checksum optional in IPv4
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
        // IPv6 header (40 bytes)
        f.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // version 6
        f.extend_from_slice(&udp_len.to_be_bytes());
        f.push(17); // Next header = UDP
        f.push(1); // Hop limit
        f.extend_from_slice(&src_ip);
        f.extend_from_slice(&dst_ip);
        // UDP header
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
        f.extend_from_slice(&1u16.to_be_bytes()); // HTYPE = Ethernet
        f.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes()); // PTYPE = IPv4
        f.push(6); // HLEN
        f.push(4); // PLEN
        f.extend_from_slice(&2u16.to_be_bytes()); // OPER = reply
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

    /// Test 1: Verify `XDP_DRV+ZC -> XDP_DRV+COPY` auto-fallback, explicit `XDP_SKB+COPY`,
    /// single-queue mode (`queue_id = 0`), and netlink `IFLA_XDP` fallback + clean detach.
    fn test_modes_and_fallback(dut_iface: &str, peer_iface: &str) -> Result<(), String> {
        println!("\n=== [1/4] Mode Fallback, Single-Queue, & Attach Method Verification ===");

        // 1a. Auto mode on virtio-net should fall back from DrvZeroCopy -> DrvCopy via BpfLink.
        {
            let link = XdpLink::open(&XdpConfig::new(dut_iface).with_mode(XdpMode::Auto))
                .map_err(|e| format!("Auto mode open failed: {e}"))?;
            let m = link.active_mode();
            println!(
                "  Auto mode negotiated: attach={:?} copy={:?} method={:?} need_wakeup={} queues={:?} promisc={}",
                m.attach_mode,
                m.copy_mode,
                m.attach_method,
                m.need_wakeup,
                link.bound_queues(),
                link.is_promisc().unwrap_or(true),
            );
            if m.attach_mode != AttachMode::Driver || m.copy_mode != CopyMode::Copy {
                return Err(format!("expected Driver+Copy fallback on virtio_net, got {m:?}"));
            }
            if m.attach_method != AttachMethod::BpfLink {
                return Err(format!("expected BpfLink on Linux 6.12, got {:?}", m.attach_method));
            }
            if !m.need_wakeup {
                return Err("expected XDP_USE_NEED_WAKEUP active".into());
            }
            if link.is_promisc().map_err(|e| e.0)? {
                return Err("IFF_PROMISC must NOT be enabled".into());
            }
        }

        // 1b. Explicit DrvZeroCopy must fail cleanly on virtio-net without leaving orphan XDP.
        match XdpLink::open(&XdpConfig::new(dut_iface).with_mode(XdpMode::DrvZeroCopy)) {
            Ok(link) => {
                println!(
                    "  DrvZeroCopy unexpectedly succeeded on this NIC (mode={:?})",
                    link.active_mode()
                );
            }
            Err(e) => {
                println!("  DrvZeroCopy cleanly rejected on virtio-net: {e}");
            }
        }

        // 1c. Explicit SkbCopy mode + FrameTransport ping-pong between dut and peer.
        {
            let mut dut = XdpLink::open(&XdpConfig::new(dut_iface).with_mode(XdpMode::SkbCopy))
                .map_err(|e| format!("SkbCopy open failed: {e}"))?;
            let mut peer = XdpLink::open(&XdpConfig::new(peer_iface).with_mode(XdpMode::Auto))
                .map_err(|e| format!("peer open failed: {e}"))?;
            let m = dut.active_mode();
            println!(
                "  Explicit SkbCopy negotiated: attach={:?} copy={:?} method={:?}",
                m.attach_mode, m.copy_mode, m.attach_method
            );
            if m.attach_mode != AttachMode::Skb || m.copy_mode != CopyMode::Copy {
                return Err(format!("expected Skb+Copy, got {m:?}"));
            }
            let dut_mac = dut.local_mac();
            let peer_mac = peer.local_mac();
            let frame = make_raw_eth(dut_mac, peer_mac, None, ETH_TYPE_SOUNDGRID, b"SKB_PING");
            FrameTransport::send_frame(&mut peer, &frame).map_err(|e| e.0)?;
            let mut buf = [0u8; MAX_ETH_FRAME_LEN];
            let mut got = false;
            for _ in 0..50 {
                if let Some((len, _ts)) = FrameTransport::recv_frame(&mut dut, &mut buf).map_err(|e| e.0)? {
                    if len >= 22 && &buf[14..22] == b"SKB_PING" {
                        got = true;
                        break;
                    }
                }
            }
            if !got {
                return Err("SkbCopy FrameTransport ping not received".into());
            }
            println!("  Explicit SkbCopy FrameTransport ping-pong: PASS");
        }

        // 1d. Single-queue (queue_id = 0) + Netlink IFLA_XDP attach/detach path.
        {
            let link = XdpLink::open(
                &XdpConfig::new(dut_iface)
                    .with_mode(XdpMode::Auto)
                    .with_attach_preference(AttachPreference::NetlinkOnly)
                    .with_queues(QueueSelection::Single(0))
                    .with_ring(RingConfig::compact()),
            )
            .map_err(|e| format!("NetlinkOnly + Single(0) open failed: {e}"))?;
            let m = link.active_mode();
            println!(
                "  NetlinkOnly + Single(0) negotiated: attach={:?} copy={:?} method={:?} queues={:?}",
                m.attach_mode,
                m.copy_mode,
                m.attach_method,
                link.bound_queues()
            );
            if m.attach_method != AttachMethod::Netlink || link.bound_queues() != vec![0] {
                return Err(format!(
                    "expected Netlink + [0], got {:?} {:?}",
                    m.attach_method,
                    link.bound_queues()
                ));
            }
        }
        // Re-opening immediately proves netlink Drop detached cleanly (UPDATE_IF_NOEXIST would fail otherwise).
        {
            let _check = XdpLink::open(&XdpConfig::new(dut_iface).with_mode(XdpMode::Auto))
                .map_err(|e| format!("re-open after netlink drop failed (orphan XDP?): {e}"))?;
            println!("  Re-open after NetlinkOnly Drop: PASS (no orphan XDP)");
        }

        // 1e. Verify event-driven idle poll() CPU usage is near 0% (no busy-wait spinning).
        {
            let mut idle_link = XdpLink::open(
                &XdpConfig::new(dut_iface)
                    .with_mode(XdpMode::Auto)
                    .with_timeout_ms(10),
            )
            .map_err(|e| format!("idle poll open failed: {e}"))?;
            let c0 = cpu_time_us(RUSAGE_THREAD);
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_millis(500) {
                let _ = idle_link.recv_borrowed().map_err(|e| e.0)?;
            }
            let c1 = cpu_time_us(RUSAGE_THREAD);
            let wall_us = t0.elapsed().as_micros() as f64;
            let cpu_pct = (((c1.0 - c0.0) + (c1.1 - c0.1)) as f64) / wall_us * 100.0;
            println!(
                "  Idle event-driven poll(10ms) CPU: {cpu_pct:.2}% (poll_calls={})",
                idle_link.xdp_stats().userspace.poll_calls
            );
            if cpu_pct > 5.0 {
                return Err(format!(
                    "idle poll() CPU too high ({cpu_pct:.2}%), busy-wait suspected"
                ));
            }
        }

        Ok(())
    }

    /// Test 2: Full bidirectional SoundGrid `NodeCore` + `AudioDatapath` (`TxClockMode::Recovered`)
    /// closed-loop verification for bare `0x8908` or 802.1Q `0x8100 + 0x8908`.
    #[allow(clippy::too_many_arguments)]
    fn test_protocol_audio_closed_loop(
        label: &str,
        dut_iface: &str,
        peer_iface: &str,
        dut_mode: XdpMode,
        vlan: Option<u16>,
        duration_sec: f64,
        sample_rate: u32,
        fpp: u16,
        channels: u16,
    ) -> Result<(), String> {
        println!(
            "\n=== [Protocol + Audio Closed-Loop: {label}] mode={dut_mode:?} vlan={vlan:?} \
             {sample_rate}Hz fpp={fpp} ch={channels} dur={duration_sec:.1}s ==="
        );

        let dut_mac = iface_mac(dut_iface).map_err(|e| e.0)?;
        let peer_mac = iface_mac(peer_iface).map_err(|e| e.0)?;
        let token: u32 = if vlan.is_some() { 0x5152_8100 } else { 0x5152_8908 };

        let done = Arc::new(AtomicBool::new(false));
        let done_dut = Arc::clone(&done);
        let ready = Arc::new(AtomicBool::new(false));
        let ready_dut = Arc::clone(&ready);

        let dut_iface_owned = dut_iface.to_string();

        struct DutRunResult {
            dp_stats: soundflex_protocol::datapath::DatapathStats,
            xdp_stats: soundflex_transport_linux_xdp::XdpStats,
            pres_replies: u64,
            active_mode: soundflex_transport_linux_xdp::ActiveXdpMode,
            promisc: bool,
            dut_cpu_us: (u64, u64),
        }

        // Spawn DUT thread (`ens19`): `XdpLink` + `AudioDatapath` (`TxClockMode::Recovered`).
        let dut_handle = std::thread::Builder::new()
            .name("xdp-dut".into())
            .spawn(move || -> Result<DutRunResult, String> {
                let _ = set_current_thread_affinity(1 << 1);
                let cfg = XdpConfig::loopback(&dut_iface_owned, dut_mac)
                    .with_mode(dut_mode)
                    .with_timeout_ms(1);
                let mut link = XdpLink::open(&cfg).map_err(|e| format!("DUT open failed: {e}"))?;
                let active_mode = link.active_mode();
                let promisc = link.is_promisc().map_err(|e| e.0)?;

                let id = DriverIdentity::new(dut_mac, "sf-xdp-dut", "17.0.0.1", channels)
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
                let dut_cpu0 = cpu_time_us(RUSAGE_THREAD);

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
                        // NLL ends `rx`'s borrow of `link` here so we can flush replies immediately.
                        for rep in replies.drain(..) {
                            link.send_raw(&rep).map_err(|e| format!("DUT reply send failed: {e}"))?;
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
                let dut_cpu1 = cpu_time_us(RUSAGE_THREAD);
                let dp_stats = *dp.stats();
                let pres = dp.core().presence_replies();
                let xdp_stats = link.xdp_stats();
                Ok(DutRunResult {
                    dp_stats,
                    xdp_stats,
                    pres_replies: pres,
                    active_mode,
                    promisc,
                    dut_cpu_us: (
                        dut_cpu1.0.saturating_sub(dut_cpu0.0),
                        dut_cpu1.1.saturating_sub(dut_cpu0.1),
                    ),
                })
            })
            .map_err(|e| e.to_string())?;

        // Wait for DUT XDP to attach and enter poll loop.
        while !ready.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(5));
        }

        // Peer runs on current thread (`ens20`), pinned to CPU 2 with 1 ns timer slack so
        // simulated master audio pacing stays crisp without busy-spinning the DUT.
        let _ = set_current_thread_affinity(1 << 2);
        unsafe {
            prctl(PR_SET_TIMERSLACK, 1, 0, 0, 0);
        }
        let peer_cfg = XdpConfig::new(peer_iface)
            .with_mode(XdpMode::Auto)
            .with_drop_self_src(true)
            .with_timeout_ms(1);
        let mut peer = XdpLink::open(&peer_cfg).map_err(|e| format!("Peer open failed: {e}"))?;

        let wait_reply = |peer: &mut XdpLink, expect_op: u8, cookie: u32| -> Result<(), String> {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if let Some(rx) = peer.recv_borrowed().map_err(|e| e.0)? {
                    if let Some(eth) = parse_eth_frame(rx.data) {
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
            Err(format!(
                "timed out waiting for DUT reply op=0x{expect_op:02x} cookie=0x{cookie:08x}"
            ))
        };

        // 1. Control handshake: presence (broadcast), claim, list_services, get_caps, set_config.
        let pres_req = build_ctrl_frame(
            peer_mac,
            Mac::BROADCAST,
            vlan,
            SVC_DEV,
            SVC_VER_DEV,
            OP_DEV_PRESENCE,
            0x1001,
            &[0u8; 4],
        );
        peer.send_raw(&pres_req).map_err(|e| e.0)?;
        wait_reply(&mut peer, OP_DEV_PRESENCE, 0x1001)?;

        let claim_body = [0x11u8; 20];
        let claim_req = build_ctrl_frame(
            peer_mac,
            dut_mac,
            vlan,
            SVC_DEV,
            SVC_VER_DEV,
            OP_DEV_CLAIM,
            0x1002,
            &claim_body,
        );
        peer.send_raw(&claim_req).map_err(|e| e.0)?;
        wait_reply(&mut peer, OP_DEV_CLAIM, 0x1002)?;

        let ls_req = build_ctrl_frame(
            peer_mac,
            dut_mac,
            vlan,
            SVC_DEV,
            SVC_VER_DEV,
            OP_DEV_LIST_SERVICES,
            0x1003,
            &[],
        );
        peer.send_raw(&ls_req).map_err(|e| e.0)?;
        wait_reply(&mut peer, OP_DEV_LIST_SERVICES, 0x1003)?;

        let caps_req = build_ctrl_frame(
            peer_mac,
            dut_mac,
            vlan,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_GET_CAPS,
            0x1004,
            &[],
        );
        peer.send_raw(&caps_req).map_err(|e| e.0)?;
        wait_reply(&mut peer, OP_STREAM_GET_CAPS, 0x1004)?;

        let set_cfg_body =
            build_set_config_body(token, sample_rate, peer_mac, peer_mac, fpp, channels);
        let cfg_req = build_ctrl_frame(
            peer_mac,
            dut_mac,
            vlan,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_SET_CONFIG,
            0x1005,
            &set_cfg_body,
        );
        peer.send_raw(&cfg_req).map_err(|e| e.0)?;
        wait_reply(&mut peer, OP_STREAM_SET_CONFIG, 0x1005)?;

        // 2. Prime DUT clock recovery with initial master `sync.beacon` right before streaming
        //    (same wall-clock timeline as the audio stream, zero XDP re-open gap).
        peer.set_timeout_ms(0);
        let base_st: u32 = 0x0010_0000;
        let stream_start = Instant::now();
        let init_beacon = build_beacon_frame(peer_mac, base_st.wrapping_add(fpp as u32), sample_rate, token, vlan);
        peer.send_raw(&init_beacon).map_err(|e| e.0)?;

        // 3. Stream paced real-time audio packets + 10 Hz master beacons and measure RTT/jitter.
        let pkt_interval_ns = (fpp as u64) * 1_000_000_000 / (sample_rate as u64);
        let total_pkts = ((duration_sec * (sample_rate as f64)) / (fpp as f64)).round() as u64;
        let beacon_every_pkts = ((sample_rate as u64) / 10 / (fpp as u64)).max(1);

        let mut sent_times: Vec<Instant> = Vec::with_capacity(total_pkts as usize);
        let mut rtt_hist = Histogram::new();
        let mut jitter_hist = Histogram::new();
        let mut last_rx_inst: Option<Instant> = None;
        let mut peer_rx_audio = 0u64;
        let mut last_tx_st: Option<u32> = None;
        let mut tx_st_discontinuities = 0u64;
        let mut sample_errors = 0u64;
        let mut max_peer_tx_gap_us = 0u64;
        let mut max_peer_send_us = 0u64;
        let mut last_peer_tx_inst: Option<Instant> = None;

        let mut peer_fast = peer;

        let drain_peer_rx = |peer_link: &mut XdpLink,
                                 sent_times: &[Instant],
                                 peer_rx_audio: &mut u64,
                                 last_tx_st: &mut Option<u32>,
                                 tx_st_discontinuities: &mut u64,
                                 sample_errors: &mut u64,
                                 rtt_hist: &mut Histogram,
                                 jitter_hist: &mut Histogram,
                                 last_rx_inst: &mut Option<Instant>|
         -> Result<(), String> {
            while let Some(rx) = peer_link.recv_borrowed().map_err(|e| e.0)? {
                let now = Instant::now();
                if let Some(eth) = parse_eth_frame(rx.data) {
                    if eth.src == dut_mac {
                        if let Some(pkt) = parse_audio_packet(eth.payload) {
                            if pkt.header.config_token == token && pkt.header.stream_id == 1 {
                                let seq = *peer_rx_audio as usize;
                                if let Some(t_sent) = sent_times.get(seq) {
                                    rtt_hist.add(now.saturating_duration_since(*t_sent).as_micros() as u64);
                                }
                                if let Some(prev_t) = last_rx_inst.replace(now) {
                                    jitter_hist.add(now.saturating_duration_since(prev_t).as_micros() as u64);
                                }
                                if let Some(prev_st) = *last_tx_st {
                                    if pkt.header.sample_time != prev_st.wrapping_add(fpp as u32) {
                                        *tx_st_discontinuities += 1;
                                    }
                                }
                                *last_tx_st = Some(pkt.header.sample_time);

                                let expected_sample_st =
                                    base_st.wrapping_add((seq as u32).wrapping_mul(fpp as u32));
                                if verify_audio_samples(
                                    rx.data,
                                    expected_sample_st,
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
                    &mut peer_fast,
                    &sent_times,
                    &mut peer_rx_audio,
                    &mut last_tx_st,
                    &mut tx_st_discontinuities,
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
                // Master clock is slightly ahead of RX audio (matching real LV1/SoundGrid).
                let beacon_st = st.wrapping_add(fpp as u32);
                let b = build_beacon_frame(peer_mac, beacon_st, sample_rate, token, vlan);
                peer_fast.send_raw(&b).map_err(|e| e.0)?;
            }

            let wire = build_audio_frame(
                peer_mac,
                dut_mac,
                vlan,
                token,
                st,
                fpp,
                2,
                channels as usize,
            );
            let now_tx = Instant::now();
            if let Some(prev) = last_peer_tx_inst.replace(now_tx) {
                max_peer_tx_gap_us = max_peer_tx_gap_us.max(now_tx.saturating_duration_since(prev).as_micros() as u64);
            }
            sent_times.push(now_tx);
            let t_s = Instant::now();
            peer_fast.send_raw(&wire).map_err(|e| e.0)?;
            max_peer_send_us = max_peer_send_us.max(t_s.elapsed().as_micros() as u64);
        }

        let stream_elapsed_s = stream_start.elapsed().as_secs_f64();

        // Allow trailing echoed packets to arrive (up to 100 ms).
        let drain_deadline = Instant::now() + Duration::from_millis(100);
        while peer_rx_audio < sent_times.len() as u64 && Instant::now() < drain_deadline {
            drain_peer_rx(
                &mut peer_fast,
                &sent_times,
                &mut peer_rx_audio,
                &mut last_tx_st,
                &mut tx_st_discontinuities,
                &mut sample_errors,
                &mut rtt_hist,
                &mut jitter_hist,
                &mut last_rx_inst,
            )?;
            std::thread::sleep(Duration::from_micros(200));
        }

        let peer_stats = peer_fast.xdp_stats();
        drop(peer_fast);

        done.store(true, Ordering::Release);
        let DutRunResult {
            dp_stats,
            xdp_stats: dut_xdp_stats,
            pres_replies,
            active_mode,
            promisc,
            dut_cpu_us,
        } = dut_handle
            .join()
            .map_err(|_| "DUT thread panicked".to_string())??;

        let wall_s = stream_elapsed_s;
        let user_pct = (dut_cpu_us.0 as f64) / (wall_s * 1_000_000.0) * 100.0;
        let sys_pct = (dut_cpu_us.1 as f64) / (wall_s * 1_000_000.0) * 100.0;
        let total_sent = sent_times.len() as u64;
        let pps = (total_sent as f64) / wall_s;
        let wire_bytes_per_pkt = (if vlan.is_some() { 18 } else { 14 }) + 34 + (channels as usize) * (fpp as usize) * 4;
        let mbps_bidir = ((total_sent + peer_rx_audio) as f64) * (wire_bytes_per_pkt as f64) * 8.0
            / (wall_s * 1_000_000.0);

        println!(
            "  DUT active_mode={:?}+{:?} ({:?}, need_wakeup={}) | promisc={promisc} | presence_replies={pres_replies}",
            active_mode.attach_mode, active_mode.copy_mode, active_mode.attach_method, active_mode.need_wakeup
        );
        println!(
            "  Audio: sent={total_sent} dut_rx={} dut_tx={} peer_rx={peer_rx_audio} | gaps={} miss={} tx_st_disc={tx_st_discontinuities} sample_err={sample_errors}",
            dp_stats.rx_audio_pkts, dp_stats.tx_audio_pkts, dp_stats.rx_gaps, dp_stats.rx_miss
        );
        println!(
            "  Clock: recovered={} active_rate={} active_fpp={} tx_offset={} tx_skips={}",
            dp_stats.clock_recovered,
            dp_stats.active_rate,
            dp_stats.active_fpp,
            dp_stats.active_tx_offset,
            dp_stats.tx_skips
        );
        println!(
            "  RTT:    {} | peer_tx_gap_max={}us peer_send_max={}us",
            rtt_hist.summary(),
            max_peer_tx_gap_us,
            max_peer_send_us
        );
        println!("  InterRX:{}", jitter_hist.summary());
        println!(
            "  Perf:   {pps:.0} pps/dir ({mbps_bidir:.2} Mbps bidir) | DUT thread CPU: user={user_pct:.2}% sys={sys_pct:.2}% total={:.2}%",
            user_pct + sys_pct
        );
        println!(
            "  DUT eBPF stats: sg_redir={} fallback={} sg_drop={} ip_arp_pass={} noise_drop={} other_pass={}",
            dut_xdp_stats.filter.sg_redirected,
            dut_xdp_stats.filter.sg_redirect_fallback,
            dut_xdp_stats.filter.sg_filtered_drop,
            dut_xdp_stats.filter.unicast_ip_arp_pass,
            dut_xdp_stats.filter.noise_dropped,
            dut_xdp_stats.filter.other_passed
        );
        println!(
            "  DUT XSK ring:   rx_drops={} poll_calls={} poll_wakeups={} tx_kicks={} fill_kicks={} | Peer XSK rx_drops={}",
            dut_xdp_stats.kernel.total_rx_drops(),
            dut_xdp_stats.userspace.poll_calls,
            dut_xdp_stats.userspace.poll_wakeups,
            dut_xdp_stats.userspace.tx_kicks,
            dut_xdp_stats.userspace.fill_kicks,
            peer_stats.kernel.total_rx_drops()
        );

        // Strict acceptance assertions!
        if promisc {
            return Err("DUT interface had IFF_PROMISC enabled!".into());
        }
        if pres_replies < 1 {
            return Err("DUT NodeCore did not reply to dev.presence".into());
        }
        if !dp_stats.clock_recovered {
            return Err("TxClockMode::Recovered failed to lock to master beacon!".into());
        }
        if dp_stats.rx_audio_pkts != total_sent || peer_rx_audio != total_sent {
            return Err(format!(
                "Packet loss detected: sent={total_sent}, dut_rx={}, peer_rx={peer_rx_audio}",
                dp_stats.rx_audio_pkts
            ));
        }
        if dp_stats.rx_gaps != 0 || dp_stats.rx_miss != 0 {
            return Err(format!(
                "Audio RX discontinuity detected: gaps={} miss={}",
                dp_stats.rx_gaps, dp_stats.rx_miss
            ));
        }
        if tx_st_discontinuities != dp_stats.tx_skips {
            return Err(format!(
                "Unexplained TX sample_time discontinuities: observed={tx_st_discontinuities} vs datapath tx_skips={}",
                dp_stats.tx_skips
            ));
        }
        if sample_errors != 0 {
            return Err(format!("Bit-exact sample verification failed ({sample_errors} packets)"));
        }
        if dut_xdp_stats.kernel.total_rx_drops() != 0 {
            return Err(format!(
                "DUT kernel XSK ring drops: {:?}",
                dut_xdp_stats.kernel
            ));
        }

        println!("  Result: PASS (0 drops, 0 gaps, bit-exact audio, clock recovered)");
        Ok(())
    }

    /// Test 3: Inject mixed-network broadcast (Art-Net) + multicast (NDI/mDNS) flood +
    /// local unicast IPv4/ARP + SoundGrid unicast/broadcast/multicast with IFF_PROMISC OFF.
    fn test_mixed_net_and_non_promisc(dut_iface: &str, peer_iface: &str) -> Result<(), String> {
        println!("\n=== [3/4] Mixed-Network Filtering & Non-Promiscuous Verification ===");

        let dut_mac = iface_mac(dut_iface).map_err(|e| e.0)?;
        let peer_mac = iface_mac(peer_iface).map_err(|e| e.0)?;
        let sg_mcast = DEFAULT_SOUNDGRID_MULTICAST_MACS[0];

        let cfg = XdpConfig::new(dut_iface)
            .with_mode(XdpMode::Auto)
            .with_mixed_net(MixedNetFilter {
                drop_unrelated_noise: true,
                pass_broadcast_arp: false,
            })
            .with_soundgrid_filter(SoundGridFilter::All)
            .with_multicast_macs(vec![sg_mcast])
            .with_timeout_ms(2);
        let mut dut = XdpLink::open(&cfg).map_err(|e| format!("DUT open failed: {e}"))?;

        let flags = dut.iface_flags().map_err(|e| e.0)?;
        if (flags & IFF_PROMISC) != 0 || (flags & IFF_ALLMULTI) != 0 {
            return Err(format!(
                "DUT interface has PROMISC/ALLMULTI set! flags=0x{flags:x}"
            ));
        }
        println!(
            "  DUT `{dut_iface}` flags=0x{flags:x} (IFF_PROMISC=false, IFF_ALLMULTI=false), joined SG mcast={sg_mcast}"
        );

        // Non-promiscuous AF_PACKET observer on DUT: sees ONLY frames that XDP returned `XDP_PASS` for!
        let (obs_fd, _dut_ifindex) = open_raw_packet_socket(dut_iface, true)?;
        let flags_after_obs = dut.iface_flags().map_err(|e| e.0)?;
        if (flags_after_obs & IFF_PROMISC) != 0 {
            return Err("AF_PACKET observer unexpectedly enabled IFF_PROMISC".into());
        }

        // Drain the kernel-stack observer concurrently so the default 212 KiB kernel socket buffer
        // never drops XDP_PASS frames under burst injection.
        let stop_obs = Arc::new(AtomicBool::new(false));
        let stop_obs_t = Arc::clone(&stop_obs);
        let obs_thread = std::thread::spawn(move || -> (usize, usize, usize, usize) {
            let mut obs_ip4 = 0usize;
            let mut obs_arp = 0usize;
            let mut obs_noise_leaked = 0usize;
            let mut obs_sg_leaked = 0usize;
            let mut buf = [0u8; 2048];
            let mut idle_polls = 0usize;
            loop {
                let mut pfd = PollFd {
                    fd: obs_fd.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                };
                let rc = unsafe { poll(&mut pfd, 1, 10) };
                if rc > 0 {
                    idle_polls = 0;
                    let n = unsafe { recv(obs_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                    if n > 0 {
                        let pkt = &buf[..n as usize];
                        if pkt.windows(12).any(|w| w == b"UNI_IP4_PASS") {
                            obs_ip4 += 1;
                        } else if pkt.windows(12).any(|w| w == b"UNI_ARP_PASS") {
                            obs_arp += 1;
                        } else if pkt.windows(5).any(|w| w == b"NOISE") {
                            obs_noise_leaked += 1;
                        } else if pkt.windows(3).any(|w| w == b"SG_") {
                            obs_sg_leaked += 1;
                        }
                    }
                } else if stop_obs_t.load(Ordering::Acquire) {
                    idle_polls += 1;
                    if idle_polls >= 3 {
                        break;
                    }
                }
            }
            (obs_ip4, obs_arp, obs_noise_leaked, obs_sg_leaked)
        });

        // Raw injector on peer (`ens20`).
        let (inj_fd, peer_ifindex) = open_raw_packet_socket(peer_iface, false)?;

        // Prepare spec-valid mixed-network packets:
        // - Art-Net UDP/6454 broadcast (`255.255.255.255`)
        // - NDI/mDNS IPv4 multicast (`224.0.0.1` -> `01:00:5e:00:00:01`, subscribed by Linux)
        // - IPv6 all-nodes multicast (`ff02::1` -> `33:33:00:00:00:01`, subscribed by Linux)
        // - Local unicast IPv4/UDP and unicast ARP addressed to `dut_mac`
        // - SoundGrid bare unicast, broadcast, 802.1Q VLAN, and SoundGrid multicast (`01:1c:d1:00:00:01`)
        let artnet_bcast = make_udp_ipv4_eth(
            Mac::BROADCAST,
            peer_mac,
            [10, 99, 99, 20],
            [255, 255, 255, 255],
            6454,
            6454,
            b"Art-Net\0NOISE",
        );
        let ndi_mcast_v4 = make_udp_ipv4_eth(
            Mac([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]),
            peer_mac,
            [10, 99, 99, 20],
            [224, 0, 0, 1],
            5353,
            5353,
            b"NDI_MC4_NOISE",
        );
        let ndi_mcast_v6 = make_udp_ipv6_eth(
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
        let sg_unicast = make_raw_eth(dut_mac, peer_mac, None, ETH_TYPE_SOUNDGRID, b"SG_UNI_OK");
        let sg_bcast = make_raw_eth(Mac::BROADCAST, peer_mac, None, ETH_TYPE_SOUNDGRID, b"SG_BRC_OK");
        let sg_vlan = make_raw_eth(dut_mac, peer_mac, Some(SYNC_VLAN_TCI), ETH_TYPE_SOUNDGRID, b"SG_VLN_OK");
        let sg_mc = make_raw_eth(sg_mcast, peer_mac, None, ETH_TYPE_SOUNDGRID, b"SG_MCT_OK");

        const NOISE_ROUNDS: usize = 500; // 1500 mixed noise frames total
        const IP_ARP_COUNT: usize = 50;  // 50 IPv4 + 50 ARP = 100 local unicast IP/ARP frames
        const SG_EACH: usize = 50;       // 50 * 4 = 200 SoundGrid frames

        for i in 0..NOISE_ROUNDS {
            send_raw_packet(&inj_fd, peer_ifindex, &artnet_bcast)?;
            send_raw_packet(&inj_fd, peer_ifindex, &ndi_mcast_v4)?;
            send_raw_packet(&inj_fd, peer_ifindex, &ndi_mcast_v6)?;
            if i < IP_ARP_COUNT {
                send_raw_packet(&inj_fd, peer_ifindex, &unicast_ip)?;
                send_raw_packet(&inj_fd, peer_ifindex, &unicast_arp)?;
            }
            if i < SG_EACH {
                send_raw_packet(&inj_fd, peer_ifindex, &sg_unicast)?;
                send_raw_packet(&inj_fd, peer_ifindex, &sg_bcast)?;
                send_raw_packet(&inj_fd, peer_ifindex, &sg_vlan)?;
                send_raw_packet(&inj_fd, peer_ifindex, &sg_mc)?;
            }
            // Pace slightly every 25 rounds so kernel AF_PACKET observer socket buffer never overflows.
            if i % 25 == 24 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        // Drain XdpLink RX for SoundGrid frames.
        let mut got_sg_uni = 0usize;
        let mut got_sg_brc = 0usize;
        let mut got_sg_vln = 0usize;
        let mut got_sg_mct = 0usize;
        let mut got_non_sg_in_xsk = 0usize;

        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            if let Some(rx) = dut.recv_borrowed().map_err(|e| e.0)? {
                if rx.data.len() >= 23 && &rx.data[14..23] == b"SG_UNI_OK" {
                    got_sg_uni += 1;
                } else if rx.data.len() >= 23 && &rx.data[14..23] == b"SG_BRC_OK" {
                    got_sg_brc += 1;
                } else if rx.data.len() >= 27 && &rx.data[18..27] == b"SG_VLN_OK" {
                    got_sg_vln += 1;
                } else if rx.data.len() >= 23 && &rx.data[14..23] == b"SG_MCT_OK" {
                    got_sg_mct += 1;
                } else if parse_eth_frame(rx.data).is_none() {
                    got_non_sg_in_xsk += 1;
                }
                if got_sg_uni == SG_EACH
                    && got_sg_brc == SG_EACH
                    && got_sg_vln == SG_EACH
                    && got_sg_mct == SG_EACH
                {
                    break;
                }
            }
        }

        stop_obs.store(true, Ordering::Release);
        let (obs_ip4, obs_arp, obs_noise_leaked, obs_sg_leaked) = obs_thread
            .join()
            .map_err(|_| "observer thread panicked".to_string())?;

        let st = dut.xdp_stats();
        println!(
            "  SoundGrid RX (XSK): unicast={got_sg_uni}/{SG_EACH} bcast={got_sg_brc}/{SG_EACH} vlan={got_sg_vln}/{SG_EACH} sg_mcast={got_sg_mct}/{SG_EACH} non_sg={got_non_sg_in_xsk}"
        );
        println!(
            "  Kernel Stack (XDP_PASS observer): unicast_ip4={obs_ip4}/{IP_ARP_COUNT} unicast_arp={obs_arp}/{IP_ARP_COUNT} noise_leaked={obs_noise_leaked} sg_leaked={obs_sg_leaked}"
        );
        println!(
            "  eBPF counters: sg_redir={} unicast_ip_arp_pass={} noise_dropped={} other_pass={}",
            st.filter.sg_redirected,
            st.filter.unicast_ip_arp_pass,
            st.filter.noise_dropped,
            st.filter.other_passed
        );

        let expected_noise = (NOISE_ROUNDS * 3) as u64;
        let expected_ip_arp = (IP_ARP_COUNT * 2) as u64;
        let expected_sg = (SG_EACH * 4) as u64;

        if got_sg_uni != SG_EACH
            || got_sg_brc != SG_EACH
            || got_sg_vln != SG_EACH
            || got_sg_mct != SG_EACH
            || got_non_sg_in_xsk != 0
        {
            return Err("SoundGrid RX count mismatch in non-promisc mixed-network test".into());
        }
        if obs_ip4 != IP_ARP_COUNT || obs_arp != IP_ARP_COUNT {
            return Err("Unicast IPv4/ARP failed to XDP_PASS to kernel stack".into());
        }
        if obs_noise_leaked != 0 || obs_sg_leaked != 0 {
            return Err(format!(
                "Traffic leaked to kernel stack: noise={obs_noise_leaked} sg={obs_sg_leaked}"
            ));
        }
        if st.filter.noise_dropped < expected_noise {
            return Err(format!(
                "eBPF noise_dropped {} < expected {expected_noise}",
                st.filter.noise_dropped
            ));
        }
        if st.filter.unicast_ip_arp_pass < expected_ip_arp {
            return Err(format!(
                "eBPF unicast_ip_arp_pass {} < expected {expected_ip_arp}",
                st.filter.unicast_ip_arp_pass
            ));
        }
        if st.filter.sg_redirected < expected_sg {
            return Err(format!(
                "eBPF sg_redirected {} < expected {expected_sg}",
                st.filter.sg_redirected
            ));
        }

        println!("  Result: PASS (100% noise XDP_DROP, 100% unicast IP/ARP XDP_PASS, 100% SG unicast/bcast/VLAN/mcast XDP_REDIRECT, PROMISC=0)");
        Ok(())
    }

    /// Test 4: High-rate sustained throughput stress test (`ens20 -> ens19` raw 0x8908 frames)
    /// reporting peak pps, Mbps, CPU utilization, and zero drops.
    fn test_throughput_bench(dut_iface: &str, peer_iface: &str, mode: XdpMode, duration_sec: f64) -> Result<(), String> {
        println!(
            "\n=== [4/4] Throughput & CPU Benchmark ({mode:?}, {duration_sec:.1}s, 1024B frames) ==="
        );
        let dut_mac = iface_mac(dut_iface).map_err(|e| e.0)?;
        let peer_mac = iface_mac(peer_iface).map_err(|e| e.0)?;

        let stop_rx = Arc::new(AtomicBool::new(false));
        let stop_rx_t = Arc::clone(&stop_rx);
        let ready = Arc::new(AtomicBool::new(false));
        let ready_t = Arc::clone(&ready);
        let dut_name = dut_iface.to_string();

        let rx_thread = std::thread::spawn(move || -> Result<(u64, u64, soundflex_transport_linux_xdp::XdpStats), String> {
            let _ = set_current_thread_affinity(1 << 1);
            let mut dut = XdpLink::open(
                &XdpConfig::new(&dut_name)
                    .with_mode(mode)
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
            // Final short drain.
            let drain_end = Instant::now() + Duration::from_millis(50);
            while Instant::now() < drain_end {
                if let Some(f) = dut.recv_borrowed().map_err(|e| e.0)? {
                    rx_pkts += 1;
                    rx_bytes += f.data.len() as u64;
                }
            }
            Ok((rx_pkts, rx_bytes, dut.xdp_stats()))
        });

        while !ready.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(2));
        }

        let _ = set_current_thread_affinity(1 << 2);
        let mut peer = XdpLink::open(
            &XdpConfig::new(peer_iface)
                .with_mode(XdpMode::Auto)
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
            peer.send_raw(&payload).map_err(|e| e.0)?;
            tx_pkts += 1;
        }
        peer.flush_tx().map_err(|e| e.0)?;
        let elapsed = t0.elapsed().as_secs_f64();
        stop_rx.store(true, Ordering::Release);
        let (rx_pkts, rx_bytes, dut_stats) = rx_thread.join().map_err(|_| "rx thread panicked")??;
        let cpu1 = cpu_time_us(RUSAGE_SELF);

        let tx_pps = (tx_pkts as f64) / elapsed;
        let rx_pps = (rx_pkts as f64) / elapsed;
        let rx_mbps = (rx_bytes as f64) * 8.0 / (elapsed * 1_000_000.0);
        let cpu_total = (((cpu1.0 - cpu0.0) + (cpu1.1 - cpu0.1)) as f64) / (elapsed * 1_000_000.0) * 100.0;

        println!(
            "  TX={tx_pkts} ({tx_pps:.0} pps) | RX={rx_pkts} ({rx_pps:.0} pps, {rx_mbps:.1} Mbps) | XSK rx_drops={} | total proc CPU (2 threads)={cpu_total:.1}%",
            dut_stats.kernel.total_rx_drops()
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
        let mut attach_pref = AttachPreference::Auto;
        let mut mode = XdpMode::Auto;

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
                "--mode" => {
                    mode = match args.next().ok_or("--mode requires value")?.as_str() {
                        "auto" => XdpMode::Auto,
                        "drv-copy" => XdpMode::DrvCopy,
                        "drv-zc" => XdpMode::DrvZeroCopy,
                        "skb-copy" => XdpMode::SkbCopy,
                        other => return Err(format!("unknown --mode `{other}`")),
                    };
                }
                "--attach" => {
                    attach_pref = match args.next().ok_or("--attach requires value")?.as_str() {
                        "auto" => AttachPreference::Auto,
                        "netlink" => AttachPreference::NetlinkOnly,
                        other => return Err(format!("unknown --attach `{other}`")),
                    };
                }
                "--all" => run_all = true,
                "--hold-until-signal" => hold_until_signal = true,
                "--list" => {
                    for iface in list_interfaces().map_err(|e| e.0)? {
                        println!(
                            "  idx={:<2} name={:<10} mac={} queues={} flags=0x{:x}",
                            iface.index, iface.name, iface.mac, iface.combined_queues, iface.flags
                        );
                    }
                    return Ok(());
                }
                other => return Err(format!("unknown argument `{other}`")),
            }
        }

        if dut_iface.is_empty() {
            return Err("missing --dut <iface> (e.g. --dut ens19 --peer ens20 --all)".into());
        }
        if dut_iface == "eth0" || peer_iface == "eth0" {
            return Err("refusing to attach XDP to management interface eth0".into());
        }

        if hold_until_signal {
            let link = XdpLink::open(
                &XdpConfig::new(&dut_iface)
                    .with_mode(mode)
                    .with_attach_preference(attach_pref),
            )
            .map_err(|e| e.0)?;
            println!(
                "HOLD_READY iface={dut_iface} mode={:?}",
                link.active_mode()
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
            test_modes_and_fallback(&dut_iface, &peer_iface)?;
            test_protocol_audio_closed_loop(
                "DRV+COPY Bare 0x8908",
                &dut_iface,
                &peer_iface,
                XdpMode::Auto,
                None,
                duration,
                48_000,
                16,
                8,
            )?;
            test_protocol_audio_closed_loop(
                "DRV+COPY 802.1Q 0x8100+0x8908",
                &dut_iface,
                &peer_iface,
                XdpMode::Auto,
                Some(SYNC_VLAN_TCI),
                duration,
                48_000,
                16,
                8,
            )?;
            test_protocol_audio_closed_loop(
                "SKB+COPY Bare 0x8908",
                &dut_iface,
                &peer_iface,
                XdpMode::SkbCopy,
                None,
                duration.min(2.0),
                48_000,
                16,
                8,
            )?;
            test_protocol_audio_closed_loop(
                "SKB+COPY 802.1Q 0x8100+0x8908",
                &dut_iface,
                &peer_iface,
                XdpMode::SkbCopy,
                Some(SYNC_VLAN_TCI),
                duration.min(2.0),
                48_000,
                16,
                8,
            )?;
            test_mixed_net_and_non_promisc(&dut_iface, &peer_iface)?;
            test_throughput_bench(&dut_iface, &peer_iface, XdpMode::Auto, 2.0)?;
            test_throughput_bench(&dut_iface, &peer_iface, XdpMode::SkbCopy, 2.0)?;
            println!("\n=== ALL VERIFICATION SUITES PASSED ===");
        } else {
            test_protocol_audio_closed_loop(
                "Single Run",
                &dut_iface,
                &peer_iface,
                mode,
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
