//! Minimal zero-dependency OS socket option helpers for Linux and Windows:
//! - `SO_RCVBUF` / `SO_SNDBUF` sizing (avoids Windows' 64 KiB default UDP drop cliff)
//! - `DF` bit (`IP_PMTUDISC_DO` / `IPV6_PMTUDISC_DO` on Linux; `IP_DONTFRAGMENT` / `IPV6_DONTFRAG` on Windows)
//! - DSCP QoS tagging (`IP_TOS` / `IPV6_TCLASS` on Linux)
//! - Windows `SIO_UDP_CONNRESET = FALSE` (prevents ICMP Port Unreachable -> `WSAECONNRESET 10054`)

#[cfg(all(feature = "std", target_os = "linux"))]
mod os {
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;

    const SOL_SOCKET: i32 = 1;
    const SO_SNDBUF: i32 = 7;
    const SO_RCVBUF: i32 = 8;
    const IPPROTO_IP: i32 = 0;
    const IP_TOS: i32 = 1;
    const IP_MTU_DISCOVER: i32 = 10;
    const IP_PMTUDISC_DO: i32 = 2;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_MTU_DISCOVER: i32 = 23;
    const IPV6_TCLASS: i32 = 67;
    const IPV6_PMTUDISC_DO: i32 = 2;

    extern "C" {
        fn setsockopt(
            sockfd: i32,
            level: i32,
            optname: i32,
            optval: *const core::ffi::c_void,
            optlen: u32,
        ) -> i32;
    }

    fn set_int(fd: i32, level: i32, opt: i32, val: i32) {
        unsafe {
            let _ = setsockopt(
                fd,
                level,
                opt,
                (&val as *const i32).cast::<core::ffi::c_void>(),
                core::mem::size_of::<i32>() as u32,
            );
        }
    }

    pub fn tune_udp_socket(
        sock: &UdpSocket,
        is_ipv6: bool,
        rcvbuf: usize,
        sndbuf: usize,
        dscp: u8,
        enable_df: bool,
    ) {
        let fd = sock.as_raw_fd();
        if rcvbuf > 0 {
            set_int(fd, SOL_SOCKET, SO_RCVBUF, rcvbuf.min(i32::MAX as usize) as i32);
        }
        if sndbuf > 0 {
            set_int(fd, SOL_SOCKET, SO_SNDBUF, sndbuf.min(i32::MAX as usize) as i32);
        }
        let tos = i32::from(dscp & 0x3F) << 2;
        if is_ipv6 {
            set_int(fd, IPPROTO_IPV6, IPV6_TCLASS, tos);
            if enable_df {
                set_int(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_DO);
            }
        } else {
            set_int(fd, IPPROTO_IP, IP_TOS, tos);
            if enable_df {
                set_int(fd, IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO);
            }
        }
    }

    pub fn is_emsgsize(err: &std::io::Error) -> bool {
        err.raw_os_error() == Some(90) // Linux EMSGSIZE
    }
}

#[cfg(all(feature = "std", windows))]
mod os {
    use std::net::UdpSocket;
    use std::os::windows::io::AsRawSocket;

    type Socket = usize;

    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;
    const IPPROTO_IP: i32 = 0;
    const IP_DONTFRAGMENT: i32 = 14;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_DONTFRAG: i32 = 14;
    /// `IOC_IN | IOC_VENDOR | 12`: disable ICMP Port Unreachable -> `WSAECONNRESET (10054)` on UDP.
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;

    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(
            s: Socket,
            level: i32,
            optname: i32,
            optval: *const u8,
            optlen: i32,
        ) -> i32;
        fn WSAIoctl(
            s: Socket,
            dw_io_control_code: u32,
            lpv_in_buffer: *const core::ffi::c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut core::ffi::c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
            lp_completion_routine: *mut core::ffi::c_void,
        ) -> i32;
    }

    fn set_dword(s: Socket, level: i32, opt: i32, val: u32) {
        unsafe {
            let _ = setsockopt(
                s,
                level,
                opt,
                (&val as *const u32).cast::<u8>(),
                core::mem::size_of::<u32>() as i32,
            );
        }
    }

    pub fn tune_udp_socket(
        sock: &UdpSocket,
        is_ipv6: bool,
        rcvbuf: usize,
        sndbuf: usize,
        _dscp: u8,
        enable_df: bool,
    ) {
        let s = sock.as_raw_socket() as Socket;
        if rcvbuf > 0 {
            set_dword(s, SOL_SOCKET, SO_RCVBUF, rcvbuf.min(i32::MAX as usize) as u32);
        }
        if sndbuf > 0 {
            set_dword(s, SOL_SOCKET, SO_SNDBUF, sndbuf.min(i32::MAX as usize) as u32);
        }
        if enable_df {
            if is_ipv6 {
                set_dword(s, IPPROTO_IPV6, IPV6_DONTFRAG, 1);
            } else {
                set_dword(s, IPPROTO_IP, IP_DONTFRAGMENT, 1);
            }
        }
        // Prevent ICMP Port Unreachable from causing WSAECONNRESET (10054) on unconnected UDP.
        let mut disable: u32 = 0;
        let mut returned: u32 = 0;
        unsafe {
            let _ = WSAIoctl(
                s,
                SIO_UDP_CONNRESET,
                (&mut disable as *mut u32).cast::<core::ffi::c_void>(),
                core::mem::size_of::<u32>() as u32,
                core::ptr::null_mut(),
                0,
                &mut returned,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            );
        }
    }

    pub fn is_emsgsize(err: &std::io::Error) -> bool {
        err.raw_os_error() == Some(10040) // WSAEMSGSIZE
    }
}

#[cfg(all(feature = "std", not(any(target_os = "linux", windows))))]
mod os {
    use std::net::UdpSocket;

    pub fn tune_udp_socket(
        _sock: &UdpSocket,
        _is_ipv6: bool,
        _rcvbuf: usize,
        _sndbuf: usize,
        _dscp: u8,
        _enable_df: bool,
    ) {
    }

    pub fn is_emsgsize(err: &std::io::Error) -> bool {
        matches!(err.raw_os_error(), Some(40) | Some(90))
    }
}

#[cfg(feature = "std")]
pub use os::{is_emsgsize, tune_udp_socket};
