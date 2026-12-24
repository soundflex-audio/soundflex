//! Minimal zero-dependency OS socket option helpers (SO_RCVBUF/SO_SNDBUF, DF bit, DSCP).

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

#[cfg(all(feature = "std", not(target_os = "linux")))]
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
        // Non-Linux hosts use OS defaults safely with zero unsafe code.
    }

    pub fn is_emsgsize(err: &std::io::Error) -> bool {
        matches!(err.raw_os_error(), Some(10040) | Some(40) | Some(90))
    }
}

#[cfg(feature = "std")]
pub use os::{is_emsgsize, tune_udp_socket};
