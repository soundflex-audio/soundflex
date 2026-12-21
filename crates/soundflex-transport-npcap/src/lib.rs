//! Windows Npcap (`wpcap.dll`) Layer-2 transport.
//!
//! Dynamically loads `C:\Windows\System32\Npcap\wpcap.dll` at runtime (zero compile-time
//! Npcap SDK dependency), configures immediate mode + 4 MB kernel ring + `pcap_setmintocopy(0)`,
//! exposes kernel capture drop stats, and optionally elevates the caller thread via Windows MMCSS
//! (`Pro Audio`).

use soundflex_protocol::eth::Mac;
use std::fmt;

#[cfg(windows)]
mod win_ffi {
    use super::TransportError;
    use core::ffi::{c_char, c_void};

    pub const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;

    extern "system" {
        pub fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> *mut c_void;
        pub fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        pub fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
        pub fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        pub fn GetCurrentThread() -> *mut c_void;
        pub fn SetThreadAffinityMask(h_thread: *mut c_void, mask: usize) -> usize;
    }

    pub fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    /// Pin the current thread to the given logical-CPU affinity bitmask.
    pub fn set_current_thread_affinity(mask: usize) -> Result<usize, TransportError> {
        if mask == 0 {
            return Err(TransportError("CPU affinity mask must be non-zero".into()));
        }
        let prev = unsafe { SetThreadAffinityMask(GetCurrentThread(), mask) };
        if prev == 0 {
            return Err(TransportError(format!(
                "SetThreadAffinityMask(0x{mask:x}) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(prev)
    }
}

#[cfg(windows)]
pub use win_ffi::set_current_thread_affinity;

#[cfg(windows)]
mod pcap_raw {
    use core::ffi::{c_char, c_uint, c_void};

    #[repr(C)]
    pub struct PcapIf {
        pub next: *mut PcapIf,
        pub name: *const c_char,
        pub description: *const c_char,
        pub addresses: *mut c_void,
        pub flags: c_uint,
    }

    /// Windows LLP64 `struct timeval` uses 32-bit `long`.
    #[repr(C)]
    pub struct PcapTimeval {
        pub tv_sec: i32,
        pub tv_usec: i32,
    }

    #[repr(C)]
    pub struct PcapPkthdr {
        pub ts: PcapTimeval,
        pub caplen: u32,
        pub len: u32,
    }

    #[repr(C)]
    pub struct BpfProgram {
        pub bf_len: c_uint,
        pub bf_insns: *mut c_void,
    }

    #[repr(C)]
    pub struct PcapStatRaw {
        pub ps_recv: c_uint,
        pub ps_drop: c_uint,
        pub ps_ifdrop: c_uint,
        // Windows extensions to pcap_stat (captured, sent and network drops).
        pub extensions: [c_uint; 3],
    }
}

#[derive(Clone, Debug)]
pub struct AdapterInfo {
    pub name: String,
    pub description: String,
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct KernelStats {
    pub recv: u32,
    pub drop_kernel: u32,
    pub drop_iface: u32,
}

#[derive(Clone, Debug)]
pub struct NpcapConfig {
    pub iface: String,
    pub promisc: bool,
    pub timeout_ms: i32,
    pub buffer_bytes: i32,
    pub immediate_mode: bool,
    pub bpf_filter: String,
    pub mintocopy: Option<i32>,
}

pub struct RxFrame<'a> {
    pub data: &'a [u8],
    pub timestamp_us: u64,
}

impl NpcapConfig {
    pub fn control_only(iface: impl Into<String>, promisc: bool) -> Self {
        Self {
            iface: iface.into(),
            promisc,
            timeout_ms: 10,
            buffer_bytes: 4 * 1024 * 1024,
            immediate_mode: true,
            bpf_filter: bpf_control_only(),
            mintocopy: Some(0),
        }
    }

    pub fn control_and_rx_audio(iface: impl Into<String>, dst_mac: Mac, promisc: bool) -> Self {
        Self {
            iface: iface.into(),
            promisc,
            timeout_ms: 5,
            buffer_bytes: 8 * 1024 * 1024,
            immediate_mode: true,
            bpf_filter: bpf_control_and_rx_audio(dst_mac),
            mintocopy: Some(0),
        }
    }

    pub fn loopback(iface: impl Into<String>, our_mac: Mac) -> Self {
        Self {
            iface: iface.into(),
            promisc: true,
            timeout_ms: 1,
            buffer_bytes: 8 * 1024 * 1024,
            immediate_mode: true,
            bpf_filter: bpf_loopback(our_mac),
            mintocopy: Some(0),
        }
    }
}

/// BPF used by the loopback host. It accepts SoundGrid control and audio for
/// this endpoint while excluding frames transmitted by the endpoint itself.
pub fn bpf_loopback(our_mac: Mac) -> String {
    format!(
        "not ether src {our_mac} and (\
         (ether[12:2] == 0x8908 and (ether[24] != 0 or ether dst {our_mac})) or \
         (ether[12:2] == 0x8100 and ether[16:2] == 0x8908 and (ether[28] != 0 or ether dst {our_mac}))\
        )"
    )
}

/// Kernel BPF filter accepting SoundGrid (plain or 802.1Q) while dropping all `stream.audio` (opcode 0).
pub fn bpf_control_only() -> String {
    "(ether[12:2] == 0x8908 and ether[24] != 0) or \
     (ether[12:2] == 0x8100 and ether[16:2] == 0x8908 and ether[28] != 0)"
        .to_string()
}

/// Kernel BPF filter accepting all SoundGrid control frames plus `stream.audio` addressed to `dst_mac`.
pub fn bpf_control_and_rx_audio(dst_mac: Mac) -> String {
    format!(
        "(ether[12:2] == 0x8908 and (ether[24] != 0 or ether dst {dst_mac})) or \
         (ether[12:2] == 0x8100 and ether[16:2] == 0x8908 and (ether[28] != 0 or ether dst {dst_mac}))"
    )
}

#[derive(Debug)]
pub struct TransportError(pub String);

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TransportError {}

#[cfg(windows)]
mod windows_impl {
    use super::pcap_raw::*;
    use super::win_ffi::*;
    use super::{AdapterInfo, KernelStats, NpcapConfig, RxFrame, TransportError};
    use core::ffi::{c_char, c_int, c_void};
    use std::ffi::{CStr, CString};
    use std::ptr;

type FnFindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type FnFreeAllDevs = unsafe extern "C" fn(*mut PcapIf);
type FnCreate = unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut c_void;
type FnSetInt = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnActivate = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnGetErr = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type FnClose = unsafe extern "C" fn(*mut c_void);
type FnCompile =
    unsafe extern "C" fn(*mut c_void, *mut BpfProgram, *const c_char, c_int, u32) -> c_int;
type FnSetFilter = unsafe extern "C" fn(*mut c_void, *mut BpfProgram) -> c_int;
type FnFreeCode = unsafe extern "C" fn(*mut BpfProgram);
type FnNextEx = unsafe extern "C" fn(*mut c_void, *mut *mut PcapPkthdr, *mut *const u8) -> c_int;
type FnSendPacket = unsafe extern "C" fn(*mut c_void, *const u8, c_int) -> c_int;
type FnStats = unsafe extern "C" fn(*mut c_void, *mut PcapStatRaw) -> c_int;

struct WpcapLib {
    module: *mut c_void,
    findalldevs: FnFindAllDevs,
    freealldevs: FnFreeAllDevs,
    create: FnCreate,
    set_snaplen: FnSetInt,
    set_promisc: FnSetInt,
    set_timeout: FnSetInt,
    set_buffer_size: FnSetInt,
    set_immediate_mode: FnSetInt,
    setmintocopy: Option<FnSetInt>,
    activate: FnActivate,
    geterr: FnGetErr,
    close: FnClose,
    compile: FnCompile,
    setfilter: FnSetFilter,
    freecode: FnFreeCode,
    next_ex: FnNextEx,
    sendpacket: FnSendPacket,
    stats: FnStats,
}

impl WpcapLib {
    fn load() -> Result<Self, TransportError> {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let npcap_path = format!(r"{sys_root}\System32\Npcap\wpcap.dll");

        let module = unsafe {
            let wpath = to_wide_nul(&npcap_path);
            let h = LoadLibraryExW(
                wpath.as_ptr(),
                ptr::null_mut(),
                LOAD_WITH_ALTERED_SEARCH_PATH,
            );
            if !h.is_null() {
                h
            } else {
                let fallback = to_wide_nul("wpcap.dll");
                LoadLibraryW(fallback.as_ptr())
            }
        };
        if module.is_null() {
            return Err(TransportError(format!(
                "Failed to load wpcap.dll (tried {npcap_path} and system PATH); is Npcap installed?"
            )));
        }

        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let cname = concat!($name, "\0");
                let p = unsafe { GetProcAddress(module, cname.as_ptr() as *const c_char) };
                if p.is_null() {
                    unsafe { FreeLibrary(module) };
                    return Err(TransportError(format!(
                        "Missing symbol {} in wpcap.dll",
                        $name
                    )));
                }
                unsafe { core::mem::transmute::<*mut c_void, $ty>(p) }
            }};
        }

        let setmintocopy = {
            let p =
                unsafe { GetProcAddress(module, b"pcap_setmintocopy\0".as_ptr() as *const c_char) };
            if p.is_null() {
                None
            } else {
                Some(unsafe { core::mem::transmute::<*mut c_void, FnSetInt>(p) })
            }
        };
        Ok(Self {
            module,
            findalldevs: sym!("pcap_findalldevs", FnFindAllDevs),
            freealldevs: sym!("pcap_freealldevs", FnFreeAllDevs),
            create: sym!("pcap_create", FnCreate),
            set_snaplen: sym!("pcap_set_snaplen", FnSetInt),
            set_promisc: sym!("pcap_set_promisc", FnSetInt),
            set_timeout: sym!("pcap_set_timeout", FnSetInt),
            set_buffer_size: sym!("pcap_set_buffer_size", FnSetInt),
            set_immediate_mode: sym!("pcap_set_immediate_mode", FnSetInt),
            setmintocopy,
            activate: sym!("pcap_activate", FnActivate),
            geterr: sym!("pcap_geterr", FnGetErr),
            close: sym!("pcap_close", FnClose),
            compile: sym!("pcap_compile", FnCompile),
            setfilter: sym!("pcap_setfilter", FnSetFilter),
            freecode: sym!("pcap_freecode", FnFreeCode),
            next_ex: sym!("pcap_next_ex", FnNextEx),
            sendpacket: sym!("pcap_sendpacket", FnSendPacket),
            stats: sym!("pcap_stats", FnStats),
        })
    }
}

impl Drop for WpcapLib {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe { FreeLibrary(self.module) };
        }
    }
}

pub fn list_adapters() -> Result<Vec<AdapterInfo>, TransportError> {
    let lib = WpcapLib::load()?;
    let mut alldevs: *mut PcapIf = ptr::null_mut();
    let mut errbuf = [0i8; 256];
    let rc = unsafe { (lib.findalldevs)(&mut alldevs, errbuf.as_mut_ptr()) };
    if rc != 0 {
        let msg = unsafe { CStr::from_ptr(errbuf.as_ptr()) }.to_string_lossy();
        return Err(TransportError(format!("pcap_findalldevs failed: {msg}")));
    }

    let mut out = Vec::new();
    let mut cur = alldevs;
    while !cur.is_null() {
        let dev = unsafe { &*cur };
        let name = if dev.name.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(dev.name) }
                .to_string_lossy()
                .into_owned()
        };
        let description = if dev.description.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(dev.description) }
                .to_string_lossy()
                .into_owned()
        };
        out.push(AdapterInfo {
            name,
            description,
            flags: dev.flags,
        });
        cur = dev.next;
    }
    unsafe { (lib.freealldevs)(alldevs) };
    Ok(out)
}

pub struct NpcapLink {
    lib: WpcapLib,
    handle: *mut c_void,
}

impl NpcapLink {
    pub fn open(cfg: &NpcapConfig) -> Result<Self, TransportError> {
        let lib = WpcapLib::load()?;
        let ciface = CString::new(cfg.iface.as_str())
            .map_err(|_| TransportError("Adapter name contains NUL byte".to_string()))?;
        let mut errbuf = [0i8; 256];

        let handle = unsafe { (lib.create)(ciface.as_ptr(), errbuf.as_mut_ptr()) };
        if handle.is_null() {
            let msg = unsafe { CStr::from_ptr(errbuf.as_ptr()) }.to_string_lossy();
            return Err(TransportError(format!("pcap_create failed: {msg}")));
        }

        let setup = (|| -> Result<(), TransportError> {
            unsafe {
                let configure = |name: &str, f: FnSetInt, value: i32| {
                    let rc = f(handle, value);
                    if rc == 0 {
                        Ok(())
                    } else {
                        Err(TransportError(format!("{name}({value}) failed ({rc})")))
                    }
                };
                configure("pcap_set_snaplen", lib.set_snaplen, 65536)?;
                configure("pcap_set_promisc", lib.set_promisc, cfg.promisc as i32)?;
                configure("pcap_set_timeout", lib.set_timeout, cfg.timeout_ms)?;
                if cfg.buffer_bytes > 0 {
                    configure(
                        "pcap_set_buffer_size",
                        lib.set_buffer_size,
                        cfg.buffer_bytes,
                    )?;
                }
                if cfg.immediate_mode {
                    configure("pcap_set_immediate_mode", lib.set_immediate_mode, 1)?;
                }
                let rc = (lib.activate)(handle);
                if rc < 0 {
                    let msg = CStr::from_ptr((lib.geterr)(handle)).to_string_lossy();
                    return Err(TransportError(format!(
                        "pcap_activate failed ({rc}): {msg}"
                    )));
                } else if rc > 0 {
                    let msg = CStr::from_ptr((lib.geterr)(handle)).to_string_lossy();
                    eprintln!("[WARN] pcap_activate warning ({rc}): {msg}");
                }
                if let Some(n) = cfg.mintocopy {
                    if n < 0 {
                        return Err(TransportError("negative mintocopy".into()));
                    }
                    match lib.setmintocopy {
                        Some(f) if f(handle, n) != 0 => {
                            let msg = CStr::from_ptr((lib.geterr)(handle)).to_string_lossy();
                            return Err(TransportError(format!(
                                "pcap_setmintocopy({n}) failed: {msg}"
                            )));
                        }
                        None if n == 0 => {
                            eprintln!("Npcap lacks pcap_setmintocopy, using the library default")
                        }
                        None => {
                            return Err(TransportError(
                                "pcap_setmintocopy unavailable for requested threshold".into(),
                            ))
                        }
                        Some(_) => {}
                    }
                }
                if !cfg.bpf_filter.is_empty() {
                    let cbpf = CString::new(cfg.bpf_filter.as_str())
                        .map_err(|_| TransportError("BPF filter contains NUL byte".to_string()))?;
                    let mut prog = BpfProgram {
                        bf_len: 0,
                        bf_insns: ptr::null_mut(),
                    };
                    if (lib.compile)(handle, &mut prog, cbpf.as_ptr(), 1, 0xffff_ffff) != 0 {
                        let msg = CStr::from_ptr((lib.geterr)(handle)).to_string_lossy();
                        return Err(TransportError(format!(
                            "pcap_compile failed for `{}`: {msg}",
                            cfg.bpf_filter
                        )));
                    }
                    let sf = (lib.setfilter)(handle, &mut prog);
                    (lib.freecode)(&mut prog);
                    if sf != 0 {
                        let msg = CStr::from_ptr((lib.geterr)(handle)).to_string_lossy();
                        return Err(TransportError(format!("pcap_setfilter failed: {msg}")));
                    }
                }
            }
            Ok(())
        })();

        if let Err(e) = setup {
            unsafe { (lib.close)(handle) };
            return Err(e);
        }

        Ok(Self { lib, handle })
    }

    /// Receive the next packet without heap allocation, copying into `dst` or returning `Ok(None)` on timeout.
    pub fn recv_into(&mut self, dst: &mut [u8]) -> Result<Option<(usize, u64)>, TransportError> {
        Ok(self.recv_borrowed()?.map(|frame| {
            let len = frame.data.len().min(dst.len());
            dst[..len].copy_from_slice(&frame.data[..len]);
            (len, frame.timestamp_us)
        }))
    }

    /// Borrow the packet memory owned by the active pcap handle until the next
    /// operation on this handle.
    pub fn recv_borrowed(&mut self) -> Result<Option<RxFrame<'_>>, TransportError> {
        let mut hdr: *mut PcapPkthdr = ptr::null_mut();
        let mut data: *const u8 = ptr::null();
        let rc = unsafe { (self.lib.next_ex)(self.handle, &mut hdr, &mut data) };
        match rc {
            1 => {
                if hdr.is_null() || data.is_null() {
                    return Err(TransportError("pcap_next_ex returned null packet".into()));
                }
                // next_ex guarantees caplen readable bytes until the next pcap read/close.
                // The exclusive link borrow prevents either operation during this lifetime.
                let h = unsafe { &*hdr };
                let timestamp_us = (h.ts.tv_sec as u64)
                    .saturating_mul(1_000_000)
                    .saturating_add(h.ts.tv_usec as u64);
                let data = unsafe { core::slice::from_raw_parts(data, h.caplen as usize) };
                Ok(Some(RxFrame { data, timestamp_us }))
            }
            0 => Ok(None),
            -2 => Err(TransportError("Npcap EOF".to_string())),
            _ => {
                let msg =
                    unsafe { CStr::from_ptr((self.lib.geterr)(self.handle)) }.to_string_lossy();
                Err(TransportError(format!("pcap_next_ex failed ({rc}): {msg}")))
            }
        }
    }

    pub fn send_raw(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        let rc =
            unsafe { (self.lib.sendpacket)(self.handle, frame.as_ptr(), frame.len() as c_int) };
        if rc != 0 {
            let msg = unsafe { CStr::from_ptr((self.lib.geterr)(self.handle)) }.to_string_lossy();
            return Err(TransportError(format!(
                "pcap_sendpacket failed ({rc}): {msg}"
            )));
        }
        Ok(())
    }

    pub fn kernel_stats(&self) -> Option<KernelStats> {
        let mut st = PcapStatRaw {
            ps_recv: 0,
            ps_drop: 0,
            ps_ifdrop: 0,
            extensions: [0; 3],
        };
        let rc = unsafe { (self.lib.stats)(self.handle, &mut st) };
        if rc == 0 {
            Some(KernelStats {
                recv: st.ps_recv,
                drop_kernel: st.ps_drop,
                drop_iface: st.ps_ifdrop,
            })
        } else {
            None
        }
    }
}

impl Drop for NpcapLink {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { (self.lib.close)(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}

impl soundflex_protocol::transport::FrameTransport for NpcapLink {
    type Error = TransportError;

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), Self::Error> {
        self.send_raw(frame)
    }

    fn recv_frame(&mut self, buf: &mut [u8]) -> Result<Option<(usize, u64)>, Self::Error> {
        self.recv_into(buf)
    }
}

/// RAII guard for Windows MMCSS (`AvSetMmThreadCharacteristicsW("Pro Audio")`).
pub struct MmcssGuard {
    module: *mut c_void,
    avrt_handle: *mut c_void,
    revert: Option<unsafe extern "system" fn(*mut c_void) -> i32>,
}

impl MmcssGuard {
    /// Best-effort elevation of the current thread to Windows MMCSS `"Pro Audio"`.
    pub fn enter_pro_audio() -> Option<Self> {
        unsafe {
            let wdll = to_wide_nul("avrt.dll");
            let module = LoadLibraryW(wdll.as_ptr());
            if module.is_null() {
                return None;
            }
            let p_set = GetProcAddress(
                module,
                b"AvSetMmThreadCharacteristicsW\0".as_ptr() as *const c_char,
            );
            let p_rev = GetProcAddress(
                module,
                b"AvRevertMmThreadCharacteristics\0".as_ptr() as *const c_char,
            );
            if p_set.is_null() {
                FreeLibrary(module);
                return None;
            }
            type FnSetMm = unsafe extern "system" fn(*const u16, *mut u32) -> *mut c_void;
            type FnRevMm = unsafe extern "system" fn(*mut c_void) -> i32;
            let f_set: FnSetMm = core::mem::transmute(p_set);
            let f_rev: Option<FnRevMm> = if p_rev.is_null() {
                None
            } else {
                Some(core::mem::transmute(p_rev))
            };
            let wtask = to_wide_nul("Pro Audio");
            let mut task_idx: u32 = 0;
            let h = f_set(wtask.as_ptr(), &mut task_idx);
            if h.is_null() {
                FreeLibrary(module);
                return None;
            }
            Some(Self {
                module,
                avrt_handle: h,
                revert: f_rev,
            })
        }
    }
}

impl Drop for MmcssGuard {
    fn drop(&mut self) {
        unsafe {
            if let Some(f) = self.revert {
                if !self.avrt_handle.is_null() {
                    let _ = f(self.avrt_handle);
                }
            }
            if !self.module.is_null() {
                FreeLibrary(self.module);
            }
        }
    }
}
}

#[cfg(windows)]
pub use windows_impl::{list_adapters, MmcssGuard, NpcapLink};

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use soundflex_protocol::transport::FrameTransport;

    fn assert_frame_transport<T: FrameTransport<Error = TransportError>>() {}

    #[test]
    fn npcap_link_implements_frame_transport() {
        assert_frame_transport::<NpcapLink>();
    }
}

#[test]
fn loopback_filter_and_defaults() {
    let mac = Mac([2, 0, 0, 0, 0, 0x99]);
    let cfg = NpcapConfig::loopback("offline", mac);
    assert!(cfg
        .bpf_filter
        .starts_with("not ether src 02:00:00:00:00:99 and ("));
    for off in [24, 28] {
        assert!(cfg
            .bpf_filter
            .contains(&format!("ether[{off}] != 0 or ether dst {mac}")));
    }
    assert_eq!(cfg.mintocopy, Some(0));
    assert_eq!(cfg.timeout_ms, 1);
}
