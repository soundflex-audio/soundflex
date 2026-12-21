//! Minimal Linux syscall and POSIX FFI wrappers for `/dev/wsgnf` and `AF_PACKET`
//! (zero third-party crate dependencies).

use crate::abi::SockFilter;
use crate::config::InterfaceInfo;
use crate::error::TransportError;
use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use core::mem::size_of;
use core::ptr;
use soundflex_protocol::eth::Mac;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub const AF_INET: c_int = 2;
pub const AF_PACKET: c_int = 17;

pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_RAW: c_int = 3;
pub const SOCK_CLOEXEC: c_int = 0x80000;

pub const SOL_SOCKET: c_int = 1;
pub const SO_SNDBUF: c_int = 7;
pub const SO_RCVBUF: c_int = 8;
pub const SO_PRIORITY: c_int = 12;
pub const SO_ATTACH_FILTER: c_int = 26;

pub const SOL_PACKET: c_int = 263;
pub const PACKET_ADD_MEMBERSHIP: c_int = 1;
pub const PACKET_MR_MULTICAST: u16 = 0;

pub const O_RDWR: c_int = 2;
pub const O_CLOEXEC: c_int = 0x80000;

pub const PROT_NONE: c_int = 0;
pub const PROT_READ: c_int = 1;
pub const PROT_WRITE: c_int = 2;
pub const MAP_SHARED: c_int = 0x01;
pub const MAP_PRIVATE: c_int = 0x02;
pub const MAP_FIXED: c_int = 0x10;
pub const MAP_ANONYMOUS: c_int = 0x20;
pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

pub const MSG_DONTWAIT: c_int = 0x40;

pub const POLLIN: i16 = 0x0001;
pub const POLLERR: i16 = 0x0008;
pub const POLLNVAL: i16 = 0x0020;

pub const CLOCK_MONOTONIC: c_int = 1;

pub const IFF_UP: u32 = 0x0001;
pub const IFF_RUNNING: u32 = 0x0040;
pub const IFF_PROMISC: u32 = 0x0100;
pub const IFF_ALLMULTI: u32 = 0x0200;

const SIOCGIFFLAGS: c_ulong = 0x8913;
const SIOCGIFHWADDR: c_ulong = 0x8927;

pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const EINVAL: i32 = 22;
pub const ENOTTY: i32 = 25;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFprog {
    len: u16,
    _pad: [u8; 6],
    filter: *const SockFilter,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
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
#[derive(Clone, Copy)]
struct PacketMreq {
    mr_ifindex: c_int,
    mr_type: u16,
    mr_alen: u16,
    mr_address: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddr {
    sa_family: u16,
    sa_data: [u8; 14],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfReq {
    ifr_name: [u8; 16],
    ifr_data: [u8; 24],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CpuSet {
    bits: [u64; 16],
}

extern "C" {
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    fn ppoll(
        fds: *mut PollFd,
        nfds: c_ulong,
        tmo_p: *const Timespec,
        sigmask: *const c_void,
    ) -> c_int;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        dest_addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    fn if_nametoindex(ifname: *const c_char) -> c_uint;
    fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
    fn sched_getaffinity(pid: c_int, cpusetsize: usize, mask: *mut CpuSet) -> c_int;
    fn sched_setaffinity(pid: c_int, cpusetsize: usize, mask: *const CpuSet) -> c_int;
}

#[inline]
pub fn last_os_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

#[inline]
pub fn last_errno() -> i32 {
    last_os_error().raw_os_error().unwrap_or(0)
}

#[inline]
pub fn monotonic_us() -> u64 {
    let mut ts = Timespec::default();
    let rc = unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) };
    if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add((ts.tv_nsec as u64) / 1_000)
    } else {
        0
    }
}

/// Pin the current thread to the given logical-CPU affinity bitmask, returning the previous mask.
pub fn set_current_thread_affinity(mask: usize) -> Result<usize, TransportError> {
    if mask == 0 {
        return Err(TransportError("CPU affinity mask must be non-zero".into()));
    }
    let mut prev_set = CpuSet { bits: [0; 16] };
    let rc_get = unsafe { sched_getaffinity(0, size_of::<CpuSet>(), &mut prev_set) };
    let prev_mask = if rc_get == 0 {
        prev_set.bits[0] as usize
    } else {
        0
    };

    let mut new_set = CpuSet { bits: [0; 16] };
    new_set.bits[0] = mask as u64;
    let rc_set = unsafe { sched_setaffinity(0, size_of::<CpuSet>(), &new_set) };
    if rc_set != 0 {
        return Err(TransportError(format!(
            "sched_setaffinity(0x{mask:x}) failed: {}",
            last_os_error()
        )));
    }
    Ok(prev_mask)
}

pub fn open_device(path: &str) -> Result<OwnedFd, TransportError> {
    let cpath = CString::new(path)
        .map_err(|_| TransportError(format!("device path `{path}` contains NUL byte")))?;
    let fd = unsafe { open(cpath.as_ptr(), O_RDWR | O_CLOEXEC) };
    if fd < 0 {
        return Err(TransportError(format!(
            "open(`{path}`) failed: {}",
            last_os_error()
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn ioctl_scalar(fd: RawFd, cmd: u64, arg: u64) -> Result<i32, (i32, TransportError)> {
    let rc = unsafe { ioctl(fd, cmd as c_ulong, arg as c_ulong) };
    if rc < 0 {
        let err = last_os_error();
        let code = err.raw_os_error().unwrap_or(0);
        return Err((
            code,
            TransportError(format!("ioctl(0x{cmd:x}, arg=0x{arg:x}) failed: {err}")),
        ));
    }
    Ok(rc)
}

pub fn ioctl_ptr<T>(fd: RawFd, cmd: u64, ptr_arg: *mut T) -> Result<i32, (i32, TransportError)> {
    let rc = unsafe { ioctl(fd, cmd as c_ulong, ptr_arg) };
    if rc < 0 {
        let err = last_os_error();
        let code = err.raw_os_error().unwrap_or(0);
        return Err((
            code,
            TransportError(format!("ioctl(0x{cmd:x}) failed: {err}")),
        ));
    }
    Ok(rc)
}

pub fn mmap_file(
    addr: *mut c_void,
    len: usize,
    prot: c_int,
    flags: c_int,
    fd: RawFd,
    offset: i64,
) -> Result<*mut u8, TransportError> {
    let p = unsafe { mmap(addr, len, prot, flags, fd, offset) };
    if p == MAP_FAILED {
        return Err(TransportError(format!(
            "mmap(len=0x{len:x}, off=0x{offset:x}) failed: {}",
            last_os_error()
        )));
    }
    Ok(p.cast())
}

pub unsafe fn munmap_region(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let _ = munmap(ptr.cast(), len);
    }
}

pub fn poll_fd(fd: RawFd, events: i16, timeout_ms: i32) -> Result<i16, TransportError> {
    let mut pfd = PollFd {
        fd,
        events,
        revents: 0,
    };
    let rc = unsafe { poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        let code = last_errno();
        if code == EINTR {
            return Ok(0);
        }
        return Err(TransportError(format!("poll() failed: {}", last_os_error())));
    }
    Ok(pfd.revents)
}

pub fn ppoll_fd_us(fd: RawFd, events: i16, timeout_us: u64) -> Result<i16, TransportError> {
    let mut pfd = PollFd {
        fd,
        events,
        revents: 0,
    };
    let ts = Timespec {
        tv_sec: (timeout_us / 1_000_000) as i64,
        tv_nsec: ((timeout_us % 1_000_000) * 1_000) as i64,
    };
    let rc = unsafe { ppoll(&mut pfd, 1, &ts, ptr::null()) };
    if rc < 0 {
        let code = last_errno();
        if code == EINTR {
            return Ok(0);
        }
        return Err(TransportError(format!("ppoll() failed: {}", last_os_error())));
    }
    Ok(pfd.revents)
}

pub fn create_socket(domain: c_int, ty: c_int, protocol: c_int) -> Result<OwnedFd, TransportError> {
    let fd = unsafe { socket(domain, ty | SOCK_CLOEXEC, protocol) };
    if fd < 0 {
        return Err(TransportError(format!(
            "socket(domain={domain}, ty={ty}) failed: {}",
            last_os_error()
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn iface_index(name: &str) -> Result<u32, TransportError> {
    let cname = CString::new(name)
        .map_err(|_| TransportError(format!("interface name `{name}` contains NUL byte")))?;
    let idx = unsafe { if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(TransportError(format!(
            "if_nametoindex(`{name}`) failed: {}",
            last_os_error()
        )));
    }
    Ok(idx)
}

fn make_ifreq(name: &str) -> Result<IfReq, TransportError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= 16 {
        return Err(TransportError(format!("invalid interface name `{name}`")));
    }
    let mut ifr = IfReq {
        ifr_name: [0; 16],
        ifr_data: [0; 24],
    };
    ifr.ifr_name[..bytes.len()].copy_from_slice(bytes);
    Ok(ifr)
}

pub fn iface_mac(name: &str) -> Result<Mac, TransportError> {
    let fd = create_socket(AF_INET, SOCK_DGRAM, 0)?;
    let mut ifr = make_ifreq(name)?;
    let rc = unsafe { ioctl(fd.as_raw_fd(), SIOCGIFHWADDR, &mut ifr) };
    if rc != 0 {
        return Err(TransportError(format!(
            "SIOCGIFHWADDR(`{name}`) failed: {}",
            last_os_error()
        )));
    }
    let sa: SockAddr = unsafe { ptr::read_unaligned(ifr.ifr_data.as_ptr().cast()) };
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&sa.sa_data[..6]);
    Ok(Mac(mac))
}

pub fn iface_flags(name: &str) -> Result<u32, TransportError> {
    let fd = create_socket(AF_INET, SOCK_DGRAM, 0)?;
    let mut ifr = make_ifreq(name)?;
    let rc = unsafe { ioctl(fd.as_raw_fd(), SIOCGIFFLAGS, &mut ifr) };
    if rc != 0 {
        return Err(TransportError(format!(
            "SIOCGIFFLAGS(`{name}`) failed: {}",
            last_os_error()
        )));
    }
    Ok(u16::from_ne_bytes([ifr.ifr_data[0], ifr.ifr_data[1]]) as u32)
}

pub fn list_interfaces() -> Result<Vec<InterfaceInfo>, TransportError> {
    let entries = std::fs::read_dir("/sys/class/net")
        .map_err(|e| TransportError(format!("failed to read /sys/class/net: {e}")))?;
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let (Ok(index), Ok(mac), Ok(flags)) =
            (iface_index(&name), iface_mac(&name), iface_flags(&name))
        {
            out.push(InterfaceInfo {
                name,
                index,
                mac,
                flags,
            });
        }
    }
    out.sort_by_key(|i| i.index);
    Ok(out)
}

/// Open the lightweight `AF_PACKET` (`ETH_P = 0x8908`) control/clock socket with the exact
/// 7-instruction `AG_NSServer` cBPF filter dropping `stream.audio` and `shellinfo`.
pub fn open_legacy_control_socket(
    ifindex: u32,
    cbpf: &[SockFilter],
    mcast_macs: &[Mac],
) -> Result<OwnedFd, TransportError> {
    let eth_p_sg = 0x8908u16.to_be() as c_int;
    let fd = create_socket(AF_PACKET, SOCK_RAW, eth_p_sg)?;

    let buf_sz: c_int = 4 * 1024 * 1024;
    let prio: c_int = 14;
    unsafe {
        let _ = setsockopt(
            fd.as_raw_fd(),
            SOL_SOCKET,
            SO_RCVBUF,
            (&buf_sz as *const c_int).cast(),
            size_of::<c_int>() as u32,
        );
        let _ = setsockopt(
            fd.as_raw_fd(),
            SOL_SOCKET,
            SO_SNDBUF,
            (&buf_sz as *const c_int).cast(),
            size_of::<c_int>() as u32,
        );
        let _ = setsockopt(
            fd.as_raw_fd(),
            SOL_SOCKET,
            SO_PRIORITY,
            (&prio as *const c_int).cast(),
            size_of::<c_int>() as u32,
        );
    }

    let sll = SockAddrLl {
        sll_family: AF_PACKET as u16,
        sll_protocol: 0x8908u16.to_be(),
        sll_ifindex: ifindex as c_int,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    };
    let rc_bind = unsafe {
        bind(
            fd.as_raw_fd(),
            (&sll as *const SockAddrLl).cast(),
            size_of::<SockAddrLl>() as u32,
        )
    };
    if rc_bind != 0 {
        return Err(TransportError(format!(
            "AF_PACKET bind(ifindex={ifindex}) failed: {}",
            last_os_error()
        )));
    }

    let prog = SockFprog {
        len: cbpf.len() as u16,
        _pad: [0; 6],
        filter: cbpf.as_ptr(),
    };
    let rc_flt = unsafe {
        setsockopt(
            fd.as_raw_fd(),
            SOL_SOCKET,
            SO_ATTACH_FILTER,
            (&prog as *const SockFprog).cast(),
            size_of::<SockFprog>() as u32,
        )
    };
    if rc_flt != 0 {
        return Err(TransportError(format!(
            "SO_ATTACH_FILTER(7-insn cBPF) failed: {}",
            last_os_error()
        )));
    }

    // Subscribe SoundGrid L2 multicast MACs via PACKET_MR_MULTICAST without IFF_PROMISC.
    for &mac in mcast_macs {
        if mac.is_broadcast() || (mac.0[0] & 0x01) == 0 {
            continue;
        }
        let mut mreq = PacketMreq {
            mr_ifindex: ifindex as c_int,
            mr_type: PACKET_MR_MULTICAST,
            mr_alen: 6,
            mr_address: [0; 8],
        };
        mreq.mr_address[..6].copy_from_slice(&mac.0);
        let rc_mc = unsafe {
            setsockopt(
                fd.as_raw_fd(),
                SOL_PACKET,
                PACKET_ADD_MEMBERSHIP,
                (&mreq as *const PacketMreq).cast(),
                size_of::<PacketMreq>() as u32,
            )
        };
        if rc_mc != 0 {
            return Err(TransportError(format!(
                "PACKET_ADD_MEMBERSHIP({mac}) failed: {}",
                last_os_error()
            )));
        }
    }

    Ok(fd)
}

pub fn recv_packet_nonblock(fd: RawFd, buf: &mut [u8]) -> Result<Option<usize>, TransportError> {
    let n = unsafe { recv(fd, buf.as_mut_ptr().cast(), buf.len(), MSG_DONTWAIT) };
    if n < 0 {
        let code = last_errno();
        if code == EAGAIN || code == EINTR {
            return Ok(None);
        }
        return Err(TransportError(format!(
            "AF_PACKET recv failed: {}",
            last_os_error()
        )));
    }
    Ok(Some(n as usize))
}

pub fn send_packet_raw(fd: RawFd, ifindex: u32, frame: &[u8]) -> Result<(), TransportError> {
    if frame.len() < 14 {
        return Err(TransportError(format!(
            "Ethernet frame too short ({} bytes)",
            frame.len()
        )));
    }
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
    loop {
        let n = unsafe {
            sendto(
                fd,
                frame.as_ptr().cast(),
                frame.len(),
                0,
                (&sll as *const SockAddrLl).cast(),
                size_of::<SockAddrLl>() as u32,
            )
        };
        if n < 0 {
            let code = last_errno();
            if code == EINTR {
                continue;
            }
            return Err(TransportError(format!(
                "AF_PACKET sendto failed: {}",
                last_os_error()
            )));
        }
        if (n as usize) != frame.len() {
            return Err(TransportError(format!(
                "AF_PACKET short send ({n}/{})",
                frame.len()
            )));
        }
        return Ok(());
    }
}
