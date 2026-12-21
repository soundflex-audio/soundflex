//! Minimal Linux kernel UAPI bindings and syscall wrappers (zero third-party dependencies).
//!
//! All raw `unsafe` FFI interactions with Linux `bpf()`, `AF_XDP`, `AF_PACKET`,
//! `AF_NETLINK` (`RTM_SETLINK`/`IFLA_XDP`), `ethtool`, and `sched_setaffinity`
//! are isolated in this module.

use crate::bpf_prog::BpfInsn;
use crate::config::InterfaceInfo;
use crate::error::TransportError;
use core::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
use core::mem::{size_of, zeroed};
use core::ptr;
use soundflex_protocol::eth::Mac;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

// --- Syscall numbers (`SYS_bpf`) ---
#[cfg(target_arch = "x86_64")]
const SYS_BPF: c_long = 321;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "loongarch64"
))]
const SYS_BPF: c_long = 280;
#[cfg(target_arch = "x86")]
const SYS_BPF: c_long = 357;
#[cfg(target_arch = "arm")]
const SYS_BPF: c_long = 386;

// --- Socket / POSIX / Netlink / Ethtool constants ---
pub const AF_INET: c_int = 2;
pub const AF_NETLINK: c_int = 16;
pub const AF_PACKET: c_int = 17;
pub const AF_XDP: c_int = 44;

pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_RAW: c_int = 3;
pub const SOCK_CLOEXEC: c_int = 0x80000;

pub const NETLINK_ROUTE: c_int = 0;

pub const SOL_PACKET: c_int = 263;
pub const SOL_XDP: c_int = 283;

pub const PACKET_ADD_MEMBERSHIP: c_int = 1;
pub const PACKET_MR_MULTICAST: u16 = 0;

pub const MSG_DONTWAIT: c_int = 0x40;

pub const PROT_READ: c_int = 1;
pub const PROT_WRITE: c_int = 2;
pub const MAP_SHARED: c_int = 0x01;
pub const MAP_PRIVATE: c_int = 0x02;
pub const MAP_ANONYMOUS: c_int = 0x20;
pub const MAP_POPULATE: c_int = 0x8000;
pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

pub const POLLIN: i16 = 0x0001;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLNVAL: i16 = 0x0020;

pub const CLOCK_MONOTONIC: c_int = 1;

pub const IFF_UP: u32 = 0x0001;
pub const IFF_RUNNING: u32 = 0x0040;
pub const IFF_PROMISC: u32 = 0x0100;
pub const IFF_ALLMULTI: u32 = 0x0200;

const SIOCGIFFLAGS: c_ulong = 0x8913;
const SIOCGIFHWADDR: c_ulong = 0x8927;
const SIOCETHTOOL: c_ulong = 0x8946;
const ETHTOOL_GCHANNELS: u32 = 0x0000_003c;

// --- Errno constants ---
pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const EBUSY: i32 = 16;
pub const EINVAL: i32 = 22;
pub const ENOSYS: i32 = 38;
pub const EOPNOTSUPP: i32 = 95;
pub const ENOBUFS: i32 = 105;

// --- AF_XDP constants (`<linux/if_xdp.h>`) ---
pub const XDP_COPY: u16 = 1 << 1;
pub const XDP_ZEROCOPY: u16 = 1 << 2;
pub const XDP_USE_NEED_WAKEUP: u16 = 1 << 3;

pub const XDP_RING_NEED_WAKEUP: u32 = 1 << 0;

pub const XDP_MMAP_OFFSETS: c_int = 1;
pub const XDP_RX_RING: c_int = 2;
pub const XDP_TX_RING: c_int = 3;
pub const XDP_UMEM_REG: c_int = 4;
pub const XDP_UMEM_FILL_RING: c_int = 5;
pub const XDP_UMEM_COMPLETION_RING: c_int = 6;
pub const XDP_STATISTICS: c_int = 7;
pub const XDP_OPTIONS: c_int = 8;

pub const XDP_OPTIONS_ZEROCOPY: u32 = 1 << 0;

pub const XDP_PGOFF_RX_RING: i64 = 0;
pub const XDP_PGOFF_TX_RING: i64 = 0x8000_0000;
pub const XDP_UMEM_PGOFF_FILL_RING: i64 = 0x1_0000_0000;
pub const XDP_UMEM_PGOFF_COMPLETION_RING: i64 = 0x1_8000_0000;

// --- BPF syscall constants (`<linux/bpf.h>`) ---
pub const BPF_MAP_CREATE: c_int = 0;
pub const BPF_MAP_LOOKUP_ELEM: c_int = 1;
pub const BPF_MAP_UPDATE_ELEM: c_int = 2;
pub const BPF_MAP_DELETE_ELEM: c_int = 3;
pub const BPF_PROG_LOAD: c_int = 5;
pub const BPF_LINK_CREATE: c_int = 28;

pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
pub const BPF_MAP_TYPE_XSKMAP: u32 = 17;

pub const BPF_PROG_TYPE_XDP: u32 = 6;
pub const BPF_XDP: u32 = 37;
pub const BPF_ANY: u64 = 0;

// --- XDP attach flags (`<linux/if_link.h>`) ---
pub const XDP_FLAGS_UPDATE_IF_NOEXIST: u32 = 1 << 0;
pub const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
pub const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;
pub const XDP_FLAGS_REPLACE: u32 = 1 << 4;

// --- Netlink constants (`<linux/netlink.h>`, `<linux/rtnetlink.h>`, `<linux/if_link.h>`) ---
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const RTM_SETLINK: u16 = 19;
const NLA_F_NESTED: u16 = 0x8000;
const IFLA_XDP: u16 = 43;
const IFLA_XDP_FD: u16 = 1;
const IFLA_XDP_FLAGS: u16 = 3;
const IFLA_XDP_EXPECTED_FD: u16 = 8;

// --- Kernel UAPI structs ---

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SockAddrXdp {
    pub sxdp_family: u16,
    pub sxdp_flags: u16,
    pub sxdp_ifindex: u32,
    pub sxdp_queue_id: u32,
    pub sxdp_shared_umem_fd: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct XdpRingOffset {
    pub producer: u64,
    pub consumer: u64,
    pub desc: u64,
    pub flags: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct XdpMmapOffsets {
    pub rx: XdpRingOffset,
    pub tx: XdpRingOffset,
    pub fr: XdpRingOffset,
    pub cr: XdpRingOffset,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct XdpUmemReg {
    pub addr: u64,
    pub len: u64,
    pub chunk_size: u32,
    pub headroom: u32,
    pub flags: u32,
    pub tx_metadata_len: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct XdpStatistics {
    pub rx_dropped: u64,
    pub rx_invalid_descs: u64,
    pub tx_invalid_descs: u64,
    pub rx_ring_full: u64,
    pub rx_fill_ring_empty_descs: u64,
    pub tx_ring_empty_descs: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct XdpOptions {
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct XdpDesc {
    pub addr: u64,
    pub len: u32,
    pub options: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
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
#[derive(Clone, Copy, Default)]
struct EthtoolChannels {
    cmd: u32,
    max_rx: u32,
    max_tx: u32,
    max_other: u32,
    max_combined: u32,
    rx_count: u32,
    tx_count: u32,
    other_count: u32,
    combined_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NlMsgHdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IfInfoMsg {
    ifi_family: u8,
    _pad: u8,
    ifi_type: u16,
    ifi_index: i32,
    ifi_flags: u32,
    ifi_change: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NlAttr {
    nla_len: u16,
    nla_type: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NlMsgErr {
    error: i32,
    msg: NlMsgHdr,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CpuSet {
    bits: [u64; 16], // 128 bytes = 1024 CPUs (standard Linux glibc cpu_set_t)
}

// --- `union bpf_attr` sub-structs (padded to 152 bytes for modern kernels) ---

#[repr(C)]
#[derive(Clone, Copy)]
struct BpfMapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
    _pad: [u8; 108],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BpfMapElemAttr {
    map_fd: u32,
    _pad0: u32,
    key: u64,
    value: u64,
    flags: u64,
    _pad1: [u8; 120],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BpfProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    _pad: [u8; 88],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BpfLinkCreateAttr {
    prog_fd: u32,
    target_ifindex: u32,
    attach_type: u32,
    flags: u32,
    _pad: [u8; 136],
}

const _: () = assert!(size_of::<BpfMapCreateAttr>() == 152);
const _: () = assert!(size_of::<BpfMapElemAttr>() == 152);
const _: () = assert!(size_of::<BpfProgLoadAttr>() == 152);
const _: () = assert!(size_of::<BpfLinkCreateAttr>() == 152);
const _: () = assert!(size_of::<XdpUmemReg>() == 32);
const _: () = assert!(size_of::<XdpStatistics>() == 48);
const _: () = assert!(size_of::<XdpMmapOffsets>() == 128);
const _: () = assert!(size_of::<XdpDesc>() == 16);
const _: () = assert!(size_of::<SockAddrXdp>() == 16);
const _: () = assert!(size_of::<IfReq>() == 40);
const _: () = assert!(size_of::<PacketMreq>() == 16);
const _: () = assert!(size_of::<IfInfoMsg>() == 16);

extern "C" {
    fn syscall(num: c_long, ...) -> c_long;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        dest_addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    fn recvfrom(
        fd: c_int,
        buf: *mut c_void,
        len: usize,
        flags: c_int,
        src_addr: *mut c_void,
        addrlen: *mut u32,
    ) -> isize;
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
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

/// Pin the current thread to the given logical-CPU affinity bitmask, returning the
/// previous mask (matching `soundflex_transport_npcap::set_current_thread_affinity`).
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

pub fn create_socket(domain: c_int, ty: c_int, protocol: c_int) -> Result<OwnedFd, TransportError> {
    let fd = unsafe { socket(domain, ty | SOCK_CLOEXEC, protocol) };
    if fd < 0 {
        return Err(TransportError(format!(
            "socket(domain={domain}, type={ty}) failed: {}",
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
        return Err(TransportError(format!(
            "invalid interface name `{name}` (len must be 1..16)"
        )));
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
    let flags = u16::from_ne_bytes([ifr.ifr_data[0], ifr.ifr_data[1]]) as u32;
    Ok(flags)
}

/// Query interface RX queue count via `ETHTOOL_GCHANNELS`.
/// Returns `1` when the driver does not expose multi-queue channels (e.g. single-queue `e1000e`).
pub fn iface_rx_queues(name: &str) -> u32 {
    let Ok(fd) = create_socket(AF_INET, SOCK_DGRAM, 0) else {
        return 1;
    };
    let Ok(mut ifr) = make_ifreq(name) else {
        return 1;
    };
    let mut ch = EthtoolChannels {
        cmd: ETHTOOL_GCHANNELS,
        ..Default::default()
    };
    let ptr_val = (&mut ch as *mut EthtoolChannels) as usize;
    let ptr_bytes = ptr_val.to_ne_bytes();
    ifr.ifr_data[..ptr_bytes.len()].copy_from_slice(&ptr_bytes);
    let rc = unsafe { ioctl(fd.as_raw_fd(), SIOCETHTOOL, &mut ifr) };
    if rc != 0 {
        return 1;
    }
    let count = ch.combined_count.max(ch.rx_count);
    count.max(1)
}

/// Enumerate Linux network interfaces from `/sys/class/net`.
pub fn list_interfaces() -> Result<Vec<InterfaceInfo>, TransportError> {
    let entries = std::fs::read_dir("/sys/class/net")
        .map_err(|e| TransportError(format!("failed to read /sys/class/net: {e}")))?;
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let (Ok(index), Ok(mac), Ok(flags)) =
            (iface_index(&name), iface_mac(&name), iface_flags(&name))
        {
            let combined_queues = iface_rx_queues(&name);
            out.push(InterfaceInfo {
                name,
                index,
                mac,
                flags,
                combined_queues,
            });
        }
    }
    out.sort_by_key(|i| i.index);
    Ok(out)
}

/// Register one or more L2 multicast MACs on `ifindex` using a zero-protocol `AF_PACKET` socket
/// (`PACKET_MR_MULTICAST`). Never enables `IFF_PROMISC` or `IFF_ALLMULTI`; kernel automatically
/// removes all memberships when the returned [`OwnedFd`] is dropped.
pub fn join_multicast_macs(ifindex: u32, macs: &[Mac]) -> Result<Option<OwnedFd>, TransportError> {
    if macs.is_empty() {
        return Ok(None);
    }
    // protocol = 0 => socket receives ZERO packets (zero runtime CPU cost) while holding
    // kernel-refcounted dev_mc_add() entries for the lifetime of this fd.
    let fd = create_socket(AF_PACKET, SOCK_RAW, 0)?;
    for &mac in macs {
        if mac.is_broadcast() || (mac.0[0] & 0x01) == 0 {
            return Err(TransportError(format!(
                "invalid L2 multicast MAC {mac}: must have multicast bit set and not be broadcast"
            )));
        }
        let mut mreq = PacketMreq {
            mr_ifindex: ifindex as c_int,
            mr_type: PACKET_MR_MULTICAST,
            mr_alen: 6,
            mr_address: [0; 8],
        };
        mreq.mr_address[..6].copy_from_slice(&mac.0);
        let rc = unsafe {
            setsockopt(
                fd.as_raw_fd(),
                SOL_PACKET,
                PACKET_ADD_MEMBERSHIP,
                (&mreq as *const PacketMreq).cast(),
                size_of::<PacketMreq>() as u32,
            )
        };
        if rc != 0 {
            return Err(TransportError(format!(
                "PACKET_ADD_MEMBERSHIP({mac}) on ifindex {ifindex} failed: {}",
                last_os_error()
            )));
        }
    }
    Ok(Some(fd))
}

/// Number of possible CPUs on this host (matching `libbpf_num_possible_cpus()`), used to size
/// buffers for `BPF_MAP_TYPE_PERCPU_ARRAY` lookups.
pub fn num_possible_cpus() -> usize {
    if let Ok(s) = std::fs::read_to_string("/sys/devices/system/cpu/possible") {
        let mut max_cpu = 0usize;
        let mut found = false;
        for part in s.trim().split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((_, hi)) = part.split_once('-') {
                if let Ok(v) = hi.parse::<usize>() {
                    max_cpu = max_cpu.max(v);
                    found = true;
                }
            } else if let Ok(v) = part.parse::<usize>() {
                max_cpu = max_cpu.max(v);
                found = true;
            }
        }
        if found {
            return max_cpu + 1;
        }
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

// --- BPF syscall helpers ---

fn copy_name_16(name: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let bytes = name.as_bytes();
    let n = bytes.len().min(15);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

pub fn bpf_map_create(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    name: &str,
) -> Result<OwnedFd, TransportError> {
    let attr = BpfMapCreateAttr {
        map_type,
        key_size,
        value_size,
        max_entries,
        map_flags: 0,
        inner_map_fd: 0,
        numa_node: 0,
        map_name: copy_name_16(name),
        _pad: [0; 108],
    };
    let rc = unsafe {
        syscall(
            SYS_BPF,
            BPF_MAP_CREATE as c_long,
            &attr as *const BpfMapCreateAttr,
            size_of::<BpfMapCreateAttr>() as c_long,
        )
    };
    if rc < 0 {
        return Err(TransportError(format!(
            "bpf(BPF_MAP_CREATE, `{name}`, type={map_type}) failed: {}",
            last_os_error()
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(rc as RawFd) })
}

pub fn bpf_map_update_elem(
    map_fd: RawFd,
    key: *const c_void,
    value: *const c_void,
    flags: u64,
) -> Result<(), TransportError> {
    let attr = BpfMapElemAttr {
        map_fd: map_fd as u32,
        _pad0: 0,
        key: key as u64,
        value: value as u64,
        flags,
        _pad1: [0; 120],
    };
    let rc = unsafe {
        syscall(
            SYS_BPF,
            BPF_MAP_UPDATE_ELEM as c_long,
            &attr as *const BpfMapElemAttr,
            size_of::<BpfMapElemAttr>() as c_long,
        )
    };
    if rc < 0 {
        return Err(TransportError(format!(
            "bpf(BPF_MAP_UPDATE_ELEM, fd={map_fd}) failed: {}",
            last_os_error()
        )));
    }
    Ok(())
}

pub fn bpf_map_delete_elem(map_fd: RawFd, key: *const c_void) -> Result<(), TransportError> {
    let attr = BpfMapElemAttr {
        map_fd: map_fd as u32,
        _pad0: 0,
        key: key as u64,
        value: 0,
        flags: 0,
        _pad1: [0; 120],
    };
    let rc = unsafe {
        syscall(
            SYS_BPF,
            BPF_MAP_DELETE_ELEM as c_long,
            &attr as *const BpfMapElemAttr,
            size_of::<BpfMapElemAttr>() as c_long,
        )
    };
    if rc < 0 {
        return Err(TransportError(format!(
            "bpf(BPF_MAP_DELETE_ELEM, fd={map_fd}) failed: {}",
            last_os_error()
        )));
    }
    Ok(())
}

pub fn bpf_map_lookup_elem(
    map_fd: RawFd,
    key: *const c_void,
    value_out: *mut c_void,
) -> Result<(), TransportError> {
    let attr = BpfMapElemAttr {
        map_fd: map_fd as u32,
        _pad0: 0,
        key: key as u64,
        value: value_out as u64,
        flags: 0,
        _pad1: [0; 120],
    };
    let rc = unsafe {
        syscall(
            SYS_BPF,
            BPF_MAP_LOOKUP_ELEM as c_long,
            &attr as *const BpfMapElemAttr,
            size_of::<BpfMapElemAttr>() as c_long,
        )
    };
    if rc < 0 {
        return Err(TransportError(format!(
            "bpf(BPF_MAP_LOOKUP_ELEM, fd={map_fd}) failed: {}",
            last_os_error()
        )));
    }
    Ok(())
}

pub fn bpf_prog_load_xdp(
    insns: &[BpfInsn],
    license: &[u8],
    name: &str,
) -> Result<OwnedFd, TransportError> {
    // First attempt without verifier log (fast path); retry with a 64 KiB log buffer on error.
    let mut attr = BpfProgLoadAttr {
        prog_type: BPF_PROG_TYPE_XDP,
        insn_cnt: insns.len() as u32,
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        log_level: 0,
        log_size: 0,
        log_buf: 0,
        kern_version: 0,
        prog_flags: 0,
        prog_name: copy_name_16(name),
        _pad: [0; 88],
    };
    let rc = unsafe {
        syscall(
            SYS_BPF,
            BPF_PROG_LOAD as c_long,
            &attr as *const BpfProgLoadAttr,
            size_of::<BpfProgLoadAttr>() as c_long,
        )
    };
    if rc >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(rc as RawFd) });
    }

    let first_err = last_os_error();
    let mut log = vec![0u8; 64 * 1024];
    attr.log_level = 1;
    attr.log_size = log.len() as u32;
    attr.log_buf = log.as_mut_ptr() as u64;
    let rc2 = unsafe {
        syscall(
            SYS_BPF,
            BPF_PROG_LOAD as c_long,
            &attr as *const BpfProgLoadAttr,
            size_of::<BpfProgLoadAttr>() as c_long,
        )
    };
    if rc2 >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(rc2 as RawFd) });
    }
    let nul = log.iter().position(|&b| b == 0).unwrap_or(log.len());
    let verifier_log = String::from_utf8_lossy(&log[..nul]);
    Err(TransportError(format!(
        "bpf(BPF_PROG_LOAD, XDP) failed: {first_err}\nverifier log:\n{verifier_log}"
    )))
}

/// Attach XDP program via `BPF_LINK_CREATE` (`BPF_XDP`).
/// Returns `Err((errno, TransportError))` so the caller can distinguish unsupported syscalls
/// (`ENOSYS` / `EINVAL`) from mode-rejection (`EOPNOTSUPP`) or busy (`EBUSY` / `EEXIST`).
pub fn bpf_link_create_xdp(
    prog_fd: RawFd,
    ifindex: u32,
    xdp_mode_flag: u32,
) -> Result<OwnedFd, (i32, TransportError)> {
    let attr = BpfLinkCreateAttr {
        prog_fd: prog_fd as u32,
        target_ifindex: ifindex,
        attach_type: BPF_XDP,
        flags: xdp_mode_flag,
        _pad: [0; 136],
    };
    let rc = unsafe {
        syscall(
            SYS_BPF,
            BPF_LINK_CREATE as c_long,
            &attr as *const BpfLinkCreateAttr,
            size_of::<BpfLinkCreateAttr>() as c_long,
        )
    };
    if rc < 0 {
        let err = last_os_error();
        let code = err.raw_os_error().unwrap_or(0);
        return Err((
            code,
            TransportError(format!(
                "bpf(BPF_LINK_CREATE, ifindex={ifindex}, flags=0x{xdp_mode_flag:x}) failed: {err}"
            )),
        ));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(rc as RawFd) })
}

/// Attach or detach an XDP program via netlink `RTM_SETLINK` (`IFLA_XDP`).
///
/// - Attach: `prog_fd >= 0`, `expected_fd = None`, `flags = mode_flag | XDP_FLAGS_UPDATE_IF_NOEXIST`.
/// - Detach: `prog_fd = -1`, `expected_fd = Some(old_fd)` (if `XDP_FLAGS_REPLACE` is desired) or `None`.
pub fn netlink_set_xdp(
    ifindex: u32,
    prog_fd: i32,
    flags: u32,
    expected_fd: Option<i32>,
) -> Result<(), (i32, TransportError)> {
    let fd = create_socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE).map_err(|e| (0, e))?;
    let mut local = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    let rc_bind = unsafe {
        bind(
            fd.as_raw_fd(),
            (&mut local as *mut SockAddrNl).cast(),
            size_of::<SockAddrNl>() as u32,
        )
    };
    if rc_bind != 0 {
        let err = last_os_error();
        return Err((
            err.raw_os_error().unwrap_or(0),
            TransportError(format!("netlink bind failed: {err}")),
        ));
    }

    let mut req = [0u8; 256];
    let mut off = 0usize;

    let hdr_off = off;
    off += size_of::<NlMsgHdr>();
    let ifi_off = off;
    off += size_of::<IfInfoMsg>();
    let xdp_attr_off = off;
    off += size_of::<NlAttr>();

    let write_nla_i32 = |buf: &mut [u8], pos: &mut usize, ty: u16, val: i32| {
        let attr = NlAttr {
            nla_len: (size_of::<NlAttr>() + 4) as u16,
            nla_type: ty,
        };
        unsafe {
            ptr::write_unaligned(buf.as_mut_ptr().add(*pos).cast::<NlAttr>(), attr);
            ptr::write_unaligned(buf.as_mut_ptr().add(*pos + size_of::<NlAttr>()).cast::<i32>(), val);
        }
        *pos += size_of::<NlAttr>() + 4;
    };

    write_nla_i32(&mut req, &mut off, IFLA_XDP_FD, prog_fd);
    if flags != 0 {
        write_nla_i32(&mut req, &mut off, IFLA_XDP_FLAGS, flags as i32);
    }
    if let Some(exp) = expected_fd {
        write_nla_i32(&mut req, &mut off, IFLA_XDP_EXPECTED_FD, exp);
    }

    let xdp_nla = NlAttr {
        nla_len: (off - xdp_attr_off) as u16,
        nla_type: IFLA_XDP | NLA_F_NESTED,
    };
    let ifi = IfInfoMsg {
        ifi_family: 0,
        _pad: 0,
        ifi_type: 0,
        ifi_index: ifindex as i32,
        ifi_flags: 0,
        ifi_change: 0,
    };
    let hdr = NlMsgHdr {
        nlmsg_len: off as u32,
        nlmsg_type: RTM_SETLINK,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    };
    unsafe {
        ptr::write_unaligned(req.as_mut_ptr().add(hdr_off).cast::<NlMsgHdr>(), hdr);
        ptr::write_unaligned(req.as_mut_ptr().add(ifi_off).cast::<IfInfoMsg>(), ifi);
        ptr::write_unaligned(req.as_mut_ptr().add(xdp_attr_off).cast::<NlAttr>(), xdp_nla);
    }

    loop {
        let sent = unsafe { send(fd.as_raw_fd(), req.as_ptr().cast(), off, 0) };
        if sent < 0 {
            let err = last_os_error();
            let code = err.raw_os_error().unwrap_or(0);
            if code == EINTR {
                continue;
            }
            return Err((
                code,
                TransportError(format!("netlink RTM_SETLINK send failed: {err}")),
            ));
        }
        if (sent as usize) != off {
            return Err((
                0,
                TransportError(format!(
                    "netlink RTM_SETLINK short send ({sent}/{off} bytes)"
                )),
            ));
        }
        break;
    }

    let mut resp = [0u8; 4096];
    let n = loop {
        let n = unsafe { recv(fd.as_raw_fd(), resp.as_mut_ptr().cast(), resp.len(), 0) };
        if n < 0 {
            let err = last_os_error();
            let code = err.raw_os_error().unwrap_or(0);
            if code == EINTR {
                continue;
            }
            return Err((
                code,
                TransportError(format!("netlink RTM_SETLINK ack recv failed: {err}")),
            ));
        }
        break n;
    };
    if n < (size_of::<NlMsgHdr>() as isize) {
        return Err((
            0,
            TransportError(format!("netlink RTM_SETLINK short ack ({n} bytes)")),
        ));
    }
    let resp_hdr: NlMsgHdr = unsafe { ptr::read_unaligned(resp.as_ptr().cast()) };
    if resp_hdr.nlmsg_type == NLMSG_ERROR && (n as usize) >= size_of::<NlMsgHdr>() + size_of::<NlMsgErr>() {
        let nlerr: NlMsgErr = unsafe {
            ptr::read_unaligned(resp.as_ptr().add(size_of::<NlMsgHdr>()).cast())
        };
        if nlerr.error != 0 {
            let code = -nlerr.error;
            let io_err = std::io::Error::from_raw_os_error(code);
            return Err((
                code,
                TransportError(format!(
                    "netlink IFLA_XDP(ifindex={ifindex}, fd={prog_fd}, flags=0x{flags:x}) failed: {io_err}"
                )),
            ));
        }
    }
    Ok(())
}

// --- AF_XDP socket / mmap / poll wrappers ---

pub fn setsockopt_val<T>(
    fd: RawFd,
    level: c_int,
    optname: c_int,
    val: &T,
) -> Result<(), TransportError> {
    let rc = unsafe {
        setsockopt(
            fd,
            level,
            optname,
            (val as *const T).cast(),
            size_of::<T>() as u32,
        )
    };
    if rc != 0 {
        return Err(TransportError(format!(
            "setsockopt(level={level}, opt={optname}) failed: {}",
            last_os_error()
        )));
    }
    Ok(())
}

pub fn getsockopt_val<T>(fd: RawFd, level: c_int, optname: c_int) -> Result<T, TransportError> {
    let mut val: T = unsafe { zeroed() };
    let mut len = size_of::<T>() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            level,
            optname,
            (&mut val as *mut T).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(TransportError(format!(
            "getsockopt(level={level}, opt={optname}) failed: {}",
            last_os_error()
        )));
    }
    Ok(val)
}

pub fn bind_xdp(fd: RawFd, addr: &SockAddrXdp) -> Result<(), (i32, TransportError)> {
    let rc = unsafe {
        bind(
            fd,
            (addr as *const SockAddrXdp).cast(),
            size_of::<SockAddrXdp>() as u32,
        )
    };
    if rc != 0 {
        let err = last_os_error();
        let code = err.raw_os_error().unwrap_or(0);
        return Err((
            code,
            TransportError(format!(
                "bind(AF_XDP, ifindex={}, queue={}, flags=0x{:x}) failed: {err}",
                addr.sxdp_ifindex, addr.sxdp_queue_id, addr.sxdp_flags
            )),
        ));
    }
    Ok(())
}

pub fn mmap_anon_pages(len: usize) -> Result<*mut u8, TransportError> {
    let p = unsafe {
        mmap(
            ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE,
            -1,
            0,
        )
    };
    if p == MAP_FAILED {
        // Fallback without MAP_POPULATE on memory-constrained systems.
        let p2 = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p2 == MAP_FAILED {
            return Err(TransportError(format!(
                "mmap(UMEM {len} bytes) failed: {}",
                last_os_error()
            )));
        }
        return Ok(p2.cast());
    }
    Ok(p.cast())
}

pub fn mmap_xdp_ring(fd: RawFd, len: usize, pgoff: i64) -> Result<*mut u8, TransportError> {
    let p = unsafe {
        mmap(
            ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_POPULATE,
            fd,
            pgoff,
        )
    };
    if p == MAP_FAILED {
        return Err(TransportError(format!(
            "mmap(XDP ring pgoff=0x{pgoff:x}, len={len}) failed: {}",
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

pub fn poll_fds(fds: &mut [PollFd], timeout_ms: i32) -> Result<i32, TransportError> {
    let rc = unsafe { poll(fds.as_mut_ptr(), fds.len() as c_ulong, timeout_ms) };
    if rc < 0 {
        let code = last_errno();
        if code == EINTR {
            return Ok(0);
        }
        return Err(TransportError(format!("poll() failed: {}", last_os_error())));
    }
    Ok(rc)
}

pub fn kick_tx(fd: RawFd) -> Result<(), TransportError> {
    let rc = unsafe { sendto(fd, ptr::null(), 0, MSG_DONTWAIT, ptr::null(), 0) };
    if rc < 0 {
        let code = last_errno();
        if code == EAGAIN || code == EBUSY || code == ENOBUFS || code == EINTR {
            return Ok(());
        }
        return Err(TransportError(format!(
            "sendto(AF_XDP TX kick) failed: {}",
            last_os_error()
        )));
    }
    Ok(())
}

pub fn kick_fill(fd: RawFd) -> Result<(), TransportError> {
    let rc = unsafe { recvfrom(fd, ptr::null_mut(), 0, MSG_DONTWAIT, ptr::null_mut(), ptr::null_mut()) };
    if rc < 0 {
        let code = last_errno();
        if code == EAGAIN || code == EBUSY || code == EINTR {
            return Ok(());
        }
        return Err(TransportError(format!(
            "recvfrom(AF_XDP fill kick) failed: {}",
            last_os_error()
        )));
    }
    Ok(())
}
