//! Extended Raw L2 Fast Path backend for `openwsgnf.ko`.
//!
//! Uses a single `/dev/wsgnf` fd with mmap'd metadata page + lock-free RX/TX frame rings,
//! `poll()` + `OPENWSGNF_RING_NEED_WAKEUP` event-driven wakeup, and batch `OPENWSGNF_IOC_TX_KICK`.

use crate::abi::*;
use crate::config::{
    ActiveBackend, ActiveHook, HookPreference, SoundGridFilter, WsgnfConfig,
};
use crate::error::TransportError;
use crate::link::RxFrame;
use crate::stats::UserspaceStats;
use crate::sys;
use core::ptr;
use core::slice;
use core::sync::atomic::{fence, AtomicU32, Ordering};
use soundflex_protocol::eth::Mac;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

const TX_BACKPRESSURE_TIMEOUT: Duration = Duration::from_millis(20);

pub struct FastPathBackend {
    dev_fd: OwnedFd,
    meta_ptr: *mut OpenWsgnfFastMeta,
    rx_ring_ptr: *mut u8,
    tx_ring_ptr: *mut u8,
    rx_bytes: usize,
    tx_bytes: usize,
    rx_entries: u32,
    rx_mask: u32,
    tx_entries: u32,
    tx_mask: u32,
    slot_size: u32,
    active_hook: ActiveHook,
    timeout_ms: i32,
    pending_rx_advance: bool,
    stats: UserspaceStats,
}

unsafe impl Send for FastPathBackend {}

impl FastPathBackend {
    /// Open `FastPath` on an already-opened `/dev/wsgnf` `dev_fd` after `OPENWSGNF_IOC_GET_CAPS`
    /// succeeded.
    pub fn init(
        dev_fd: OwnedFd,
        ifindex: u32,
        local_mac: Mac,
        cfg: &WsgnfConfig,
    ) -> Result<Self, TransportError> {
        cfg.fast_ring.validate().map_err(TransportError)?;

        let fd = dev_fd.as_raw_fd();
        sys::ioctl_scalar(fd, WSGNF_IOCTL_SET_ETH_INDEX, ifindex as u64).map_err(|(_, e)| e)?;

        let mut filter_flags = 0u32;
        if cfg.mixed_net.drop_unrelated_noise {
            filter_flags |= OPENWSGNF_FLT_DROP_MIXED_NOISE;
        }
        if cfg.mixed_net.pass_broadcast_arp {
            filter_flags |= OPENWSGNF_FLT_PASS_BCAST_ARP;
        }
        if cfg.drop_self_src {
            filter_flags |= OPENWSGNF_FLT_DROP_SELF_SRC;
        }
        match cfg.soundgrid_filter {
            SoundGridFilter::All => {}
            SoundGridFilter::ControlOnly => filter_flags |= OPENWSGNF_FLT_SG_CONTROL_ONLY,
            SoundGridFilter::ControlAndUnicastAudio => {
                filter_flags |= OPENWSGNF_FLT_SG_UNICAST_AUDIO
            }
        }

        let hook_preference = match cfg.hook_preference {
            HookPreference::Auto => OPENWSGNF_HOOK_AUTO,
            HookPreference::RxHandler => OPENWSGNF_HOOK_RX_HANDLER,
            HookPreference::PacketType => OPENWSGNF_HOOK_PACKET_TYPE,
        };

        let mut fast_cfg = OpenWsgnfFastConfig {
            rx_entries: cfg.fast_ring.rx_entries,
            tx_entries: cfg.fast_ring.tx_entries,
            slot_size: cfg.fast_ring.slot_size,
            filter_flags,
            hook_preference,
            local_mac: local_mac.0,
            pad: [0; 2],
            reserved: [0; 4],
        };
        sys::ioctl_ptr(fd, OPENWSGNF_IOC_SET_FAST_CONFIG, &mut fast_cfg).map_err(|(_, e)| e)?;

        let rx_bytes = (cfg.fast_ring.rx_entries as usize) * (cfg.fast_ring.slot_size as usize);
        let tx_bytes = (cfg.fast_ring.tx_entries as usize) * (cfg.fast_ring.slot_size as usize);

        let meta_raw = sys::mmap_file(
            ptr::null_mut(),
            OPENWSGNF_FAST_META_SIZE,
            sys::PROT_READ | sys::PROT_WRITE,
            sys::MAP_SHARED,
            fd,
            OPENWSGNF_MMAP_OFF_META,
        )?;
        let rx_ring_ptr = match sys::mmap_file(
            ptr::null_mut(),
            rx_bytes,
            sys::PROT_READ | sys::PROT_WRITE,
            sys::MAP_SHARED,
            fd,
            OPENWSGNF_MMAP_OFF_RX,
        ) {
            Ok(p) => p,
            Err(e) => {
                unsafe { sys::munmap_region(meta_raw, OPENWSGNF_FAST_META_SIZE) };
                return Err(e);
            }
        };
        let tx_ring_ptr = match sys::mmap_file(
            ptr::null_mut(),
            tx_bytes,
            sys::PROT_READ | sys::PROT_WRITE,
            sys::MAP_SHARED,
            fd,
            OPENWSGNF_MMAP_OFF_TX,
        ) {
            Ok(p) => p,
            Err(e) => {
                unsafe {
                    sys::munmap_region(rx_ring_ptr, rx_bytes);
                    sys::munmap_region(meta_raw, OPENWSGNF_FAST_META_SIZE);
                }
                return Err(e);
            }
        };

        // Subscribe SoundGrid fixed multicast MACs via kernel dev_mc_add (non-promiscuous).
        for &mac in &cfg.multicast_macs {
            if mac.is_broadcast() || (mac.0[0] & 0x01) == 0 {
                unsafe {
                    sys::munmap_region(tx_ring_ptr, tx_bytes);
                    sys::munmap_region(rx_ring_ptr, rx_bytes);
                    sys::munmap_region(meta_raw, OPENWSGNF_FAST_META_SIZE);
                }
                return Err(TransportError(format!("invalid multicast MAC {mac}")));
            }
            let mut arg = OpenWsgnfMacArg {
                mac: mac.0,
                pad: [0; 2],
            };
            if let Err((_, e)) = sys::ioctl_ptr(fd, OPENWSGNF_IOC_ADD_MCAST, &mut arg) {
                unsafe {
                    sys::munmap_region(tx_ring_ptr, tx_bytes);
                    sys::munmap_region(rx_ring_ptr, rx_bytes);
                    sys::munmap_region(meta_raw, OPENWSGNF_FAST_META_SIZE);
                }
                return Err(e);
            }
        }

        if let Err((_, e)) = sys::ioctl_scalar(fd, OPENWSGNF_IOC_FAST_ENABLE, 0) {
            unsafe {
                sys::munmap_region(tx_ring_ptr, tx_bytes);
                sys::munmap_region(rx_ring_ptr, rx_bytes);
                sys::munmap_region(meta_raw, OPENWSGNF_FAST_META_SIZE);
            }
            return Err(e);
        }

        let meta_ptr = meta_raw.cast::<OpenWsgnfFastMeta>();
        let raw_hook = unsafe { ptr::read_volatile(&(*meta_ptr).active_hook) };
        let active_hook = match raw_hook {
            OPENWSGNF_ACTIVE_HOOK_RX_HANDLER => ActiveHook::RxHandler,
            OPENWSGNF_ACTIVE_HOOK_PACKET_TYPE => ActiveHook::PacketType,
            _ => ActiveHook::None,
        };

        Ok(Self {
            dev_fd,
            meta_ptr,
            rx_ring_ptr,
            tx_ring_ptr,
            rx_bytes,
            tx_bytes,
            rx_entries: cfg.fast_ring.rx_entries,
            rx_mask: cfg.fast_ring.rx_entries - 1,
            tx_entries: cfg.fast_ring.tx_entries,
            tx_mask: cfg.fast_ring.tx_entries - 1,
            slot_size: cfg.fast_ring.slot_size,
            active_hook,
            timeout_ms: cfg.timeout_ms,
            pending_rx_advance: false,
            stats: UserspaceStats::default(),
        })
    }

    #[inline]
    fn rx_head_atomic(&self) -> &AtomicU32 {
        unsafe { &*(&(*self.meta_ptr).rx_head as *const u32 as *const AtomicU32) }
    }

    #[inline]
    fn rx_tail_atomic(&self) -> &AtomicU32 {
        unsafe { &*(&(*self.meta_ptr).rx_tail as *const u32 as *const AtomicU32) }
    }

    #[inline]
    fn tx_head_atomic(&self) -> &AtomicU32 {
        unsafe { &*(&(*self.meta_ptr).tx_head as *const u32 as *const AtomicU32) }
    }

    #[inline]
    fn tx_tail_atomic(&self) -> &AtomicU32 {
        unsafe { &*(&(*self.meta_ptr).tx_tail as *const u32 as *const AtomicU32) }
    }

    pub fn active_backend(&self) -> ActiveBackend {
        ActiveBackend::FastPath {
            hook: self.active_hook,
            slot_size: self.slot_size,
            rx_entries: self.rx_entries,
            tx_entries: self.tx_entries,
        }
    }

    pub fn timeout_ms(&self) -> i32 {
        self.timeout_ms
    }

    pub fn set_timeout_ms(&mut self, timeout_ms: i32) {
        self.timeout_ms = timeout_ms;
    }

    #[inline]
    pub fn release_rx(&mut self) {
        if self.pending_rx_advance {
            let tail = self.rx_tail_atomic().load(Ordering::Relaxed);
            self.rx_tail_atomic()
                .store(tail.wrapping_add(1), Ordering::Release);
            self.pending_rx_advance = false;
        }
    }

    /// Zero-copy borrowed receive directly from the mmap'd Fast Path RX ring slot.
    pub fn recv_borrowed(&mut self) -> Result<Option<RxFrame<'_>>, TransportError> {
        self.release_rx();

        let tail = self.rx_tail_atomic().load(Ordering::Relaxed);
        let mut head = self.rx_head_atomic().load(Ordering::Acquire);

        if head == tail {
            if self.timeout_ms == 0 {
                return Ok(None);
            }
            self.stats.poll_calls += 1;
            let revents = sys::poll_fd(self.dev_fd.as_raw_fd(), sys::POLLIN, self.timeout_ms)?;
            if (revents & (sys::POLLERR | sys::POLLNVAL)) != 0 {
                return Err(TransportError(format!(
                    "/dev/wsgnf poll error (revents=0x{revents:x})"
                )));
            }
            if (revents & sys::POLLIN) != 0 {
                self.stats.poll_wakeups += 1;
            }
            head = self.rx_head_atomic().load(Ordering::Acquire);
            if head == tail {
                return Ok(None);
            }
        }

        let slot_idx = (tail & self.rx_mask) as usize;
        let slot_off = slot_idx * (self.slot_size as usize);
        let max_data = (self.slot_size as usize) - OPENWSGNF_FAST_SLOT_HDR_LEN;

        // SAFETY: `head != tail` with `Acquire` guarantees the kernel finished writing this slot
        // and will not reuse it until `rx_tail` advances after the returned borrow ends.
        let (len, timestamp_us, data_ptr) = unsafe {
            let slot_base = self.rx_ring_ptr.add(slot_off);
            let hdr = ptr::read_volatile(slot_base.cast::<OpenWsgnfFrameSlotHdr>());
            let len = (hdr.len as usize).min(max_data);
            (len, hdr.timestamp_ns / 1_000, slot_base.add(OPENWSGNF_FAST_SLOT_HDR_LEN))
        };

        self.pending_rx_advance = true;
        self.stats.rx_frames += 1;
        self.stats.rx_bytes += len as u64;

        let data = unsafe { slice::from_raw_parts(data_ptr, len) };
        Ok(Some(RxFrame { data, timestamp_us }))
    }

    /// Queue a single Ethernet II frame into the Fast Path TX ring without kicking yet.
    pub fn queue_tx(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        let max_data = (self.slot_size as usize) - OPENWSGNF_FAST_SLOT_HDR_LEN;
        if frame.len() < 14 || frame.len() > max_data {
            return Err(TransportError(format!(
                "invalid TX Ethernet frame length {} (valid 14..={max_data})",
                frame.len()
            )));
        }
        self.release_rx();

        let head = self.tx_head_atomic().load(Ordering::Relaxed);
        let mut tail = self.tx_tail_atomic().load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= self.tx_entries {
            let deadline = Instant::now() + TX_BACKPRESSURE_TIMEOUT;
            while head.wrapping_sub(tail) >= self.tx_entries && Instant::now() < deadline {
                self.flush_tx()?;
                tail = self.tx_tail_atomic().load(Ordering::Acquire);
                if head.wrapping_sub(tail) < self.tx_entries {
                    break;
                }
                std::thread::sleep(Duration::from_micros(50));
                tail = self.tx_tail_atomic().load(Ordering::Acquire);
            }
            if head.wrapping_sub(tail) >= self.tx_entries {
                return Err(TransportError("openwsgnf FastPath TX ring full".into()));
            }
        }

        let slot_idx = (head & self.tx_mask) as usize;
        let slot_off = slot_idx * (self.slot_size as usize);
        unsafe {
            let slot_base = self.tx_ring_ptr.add(slot_off);
            let dst = slot_base.add(OPENWSGNF_FAST_SLOT_HDR_LEN);
            ptr::copy_nonoverlapping(frame.as_ptr(), dst, frame.len());
            let hdr = OpenWsgnfFrameSlotHdr {
                len: frame.len() as u32,
                flags: 0,
                timestamp_ns: 0,
                reserved: [0; 2],
            };
            ptr::write_volatile(slot_base.cast::<OpenWsgnfFrameSlotHdr>(), hdr);
        }

        self.tx_head_atomic()
            .store(head.wrapping_add(1), Ordering::Release);
        self.stats.tx_frames += 1;
        self.stats.tx_bytes += frame.len() as u64;
        Ok(())
    }

    /// Flush all queued TX ring frames into the kernel in a single batch `OPENWSGNF_IOC_TX_KICK`.
    pub fn flush_tx(&mut self) -> Result<(), TransportError> {
        self.release_rx();
        let head = self.tx_head_atomic().load(Ordering::Relaxed);
        let tail = self.tx_tail_atomic().load(Ordering::Acquire);
        if head == tail {
            return Ok(());
        }
        fence(Ordering::Release);
        let fd = self.dev_fd.as_raw_fd();
        let mut remaining = head.wrapping_sub(tail);
        while remaining > 0 {
            let sent = sys::ioctl_scalar(fd, OPENWSGNF_IOC_TX_KICK, 0).map_err(|(_, e)| e)? as u32;
            self.stats.tx_kicks += 1;
            let cur_tail = self.tx_tail_atomic().load(Ordering::Acquire);
            remaining = head.wrapping_sub(cur_tail);
            if sent == 0 {
                // Transiently busy skb pool: yield briefly rather than burning CPU.
                std::thread::sleep(Duration::from_micros(20));
                break;
            }
        }
        Ok(())
    }

    pub fn send_raw(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        self.queue_tx(frame)?;
        self.flush_tx()
    }

    pub fn fast_stats(&self) -> OpenWsgnfFastStatsRaw {
        let mut st = OpenWsgnfFastStatsRaw::default();
        if sys::ioctl_ptr(self.dev_fd.as_raw_fd(), OPENWSGNF_IOC_GET_FAST_STATS, &mut st).is_ok() {
            st
        } else {
            unsafe { ptr::read_volatile(&(*self.meta_ptr).stats) }
        }
    }

    pub fn userspace_stats(&self) -> UserspaceStats {
        self.stats
    }
}

impl Drop for FastPathBackend {
    fn drop(&mut self) {
        self.release_rx();
        let _ = sys::ioctl_scalar(self.dev_fd.as_raw_fd(), OPENWSGNF_IOC_FAST_DISABLE, 0);
        unsafe {
            sys::munmap_region(self.tx_ring_ptr, self.tx_bytes);
            sys::munmap_region(self.rx_ring_ptr, self.rx_bytes);
            sys::munmap_region(self.meta_ptr.cast(), OPENWSGNF_FAST_META_SIZE);
        }
        self.tx_ring_ptr = ptr::null_mut();
        self.rx_ring_ptr = ptr::null_mut();
        self.meta_ptr = ptr::null_mut();
    }
}
