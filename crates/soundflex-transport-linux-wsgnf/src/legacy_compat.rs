//! Waves V17.3.52.137 `wsgnf.ko` Legacy compatibility backend.
//!
//! Combines:
//! 1. Lightweight `AF_PACKET` (`ETH_P = 0x8908` + exact 7-instruction `AG_NSServer` cBPF filter
//!    dropping `stream.audio` and `shellinfo`) for control and clock frames;
//! 2. `/dev/wsgnf` `0x1EC00` shared state page + 128 MiB VRB double-mapped sample buffer
//!    (`4096 channels * 2 * 16 KiB` at `offset = ch * 4096`) for high-rate `stream.audio` RX/TX;
//! 3. Automatic synchronization of `stream.set_config` / `stream.activate_config` into the
//!    dual-slot `wsgnf_shared` configuration page so upper layers (`NodeCore` + `AudioDatapath`)
//!    operate transparently over stock `wsgnf.ko` or `openwsgnf.ko` Legacy mode.

use crate::abi::*;
use crate::config::WsgnfConfig;
use crate::error::TransportError;
use crate::link::RxFrame;
use crate::stats::UserspaceStats;
use crate::sys;
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use soundflex_protocol::audio::{parse_audio_packet, AUDIO_HEADER_LEN};
use soundflex_protocol::control::{parse_set_config, StreamConfig};
use soundflex_protocol::eth::{parse_eth_frame, Mac, ETH_TYPE_SOUNDGRID, MAX_ETH_FRAME_LEN};
use soundflex_protocol::header::{
    CommonHeader, HEADER_LEN, OP_STREAM_ACTIVATE_CONFIG, OP_STREAM_SET_CONFIG, SVC_STREAM,
};
use std::collections::VecDeque;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

const VRB_RX_CH_BASE: usize = 0;
const VRB_TX_CH_BASE: usize = 2048;

#[derive(Clone, Debug)]
struct RxBundleRoute {
    src_mac: Mac,
    stream_id: u16,
    fpp: u16,
    num_channels: u16,
    vrb_ch_start: usize,
}

#[derive(Clone, Debug)]
struct TxBundleRoute {
    dst_mac: Mac,
    dst_stream_id: u16,
    fpp: u16,
    num_channels: u16,
    vrb_ch_start: usize,
}

#[derive(Clone, Debug, Default)]
struct ActiveRouteTable {
    conf_id: u32,
    sample_rate: u32,
    syncable_min_block_size: u16,
    ts_shift: u16,
    rx_bundles: Vec<RxBundleRoute>,
    tx_bundles: Vec<TxBundleRoute>,
}

pub struct LegacyCompatBackend {
    dev_fd: OwnedFd,
    ctrl_fd: OwnedFd,
    ifindex: u32,
    local_mac: Mac,
    drop_self_src: bool,
    is_openwsgnf: bool,
    vrb_base: *mut u8,
    shared_ptr: *mut WsgnfShared,
    timeout_ms: i32,
    routes: ActiveRouteTable,
    tx_slot_cursor: u32,
    rx_staging: [u8; MAX_ETH_FRAME_LEN],
    pending_frames: VecDeque<(Vec<u8>, u64)>,
    stats: UserspaceStats,
}

/// Whether `LegacyCompatBackend` should issue an explicit `WSGNF_IOCTL_DISABLE` (`0x7702`) right
/// before closing `/dev/wsgnf`.
///
/// Stock Waves V17.3 `wsgnf.ko`'s `wsgnf_release()` unconditionally decrements `priv->enable_refcnt`
/// on `close(fd)` (calling `dev_remove_pack` only on `1 -> 0`). Issuing `0x7702` immediately before
/// `close(fd)` therefore double-decrements `enable_refcnt` (`1 -> 0 -> -1`), preventing any
/// subsequent `open("/dev/wsgnf")` + `0x7701` (`-1 -> 0`) from re-registering `dev_add_pack` until
/// module reload. Leaving the single `1 -> 0` transition to `wsgnf_release()` keeps repeated
/// open/close cycles on stock `wsgnf.ko` 100% functional, whereas `openwsgnf.ko` guards
/// `enable_refcnt` against underflow so explicit `0x7702` is idempotent.
#[inline]
pub(crate) const fn should_call_explicit_disable(is_openwsgnf: bool) -> bool {
    is_openwsgnf
}

unsafe impl Send for LegacyCompatBackend {}

impl LegacyCompatBackend {
    pub fn init(
        dev_fd: OwnedFd,
        ifindex: u32,
        local_mac: Mac,
        cfg: &WsgnfConfig,
        is_openwsgnf: bool,
    ) -> Result<Self, TransportError> {
        let fd = dev_fd.as_raw_fd();

        // 1. Reserve 128 MiB virtual address space and double-map all 4096 channels (2 * 16 KiB each),
        //    matching AG_NSServer sub_463EF0 exact VRB geometry.
        let vrb_base = sys::mmap_file(
            ptr::null_mut(),
            WSGNF_VRB_TOTAL_SIZE,
            sys::PROT_NONE,
            sys::MAP_PRIVATE | sys::MAP_ANONYMOUS,
            -1,
            0,
        )?;

        for ch in 0..WSGNF_MAX_CHANNELS {
            let offset = (ch as i64) * 4096;
            let base_off = ch * WSGNF_VRB_CHANNEL_STRIDE_BYTES;
            for copy in 0..2 {
                let target = unsafe { vrb_base.add(base_off + copy * WSGNF_CHANNEL_STRIDE_BYTES) };
                if let Err(err) = sys::mmap_file(
                    target.cast(),
                    WSGNF_CHANNEL_STRIDE_BYTES,
                    sys::PROT_READ | sys::PROT_WRITE,
                    sys::MAP_SHARED | sys::MAP_FIXED,
                    fd,
                    offset,
                ) {
                    unsafe { sys::munmap_region(vrb_base, WSGNF_VRB_TOTAL_SIZE) };
                    return Err(TransportError(format!(
                        "VRB double-map failed at channel {ch} copy {copy}: {err}"
                    )));
                }
            }
        }

        // 2. Map 0x1EC00 physically contiguous shared state page at offset 0x1001000.
        let shared_raw = match sys::mmap_file(
            ptr::null_mut(),
            WSGNF_SHARED_SIZE,
            sys::PROT_READ | sys::PROT_WRITE,
            sys::MAP_SHARED,
            fd,
            WSGNF_MMAP_OFF_SHARED,
        ) {
            Ok(p) => p,
            Err(err) => {
                unsafe { sys::munmap_region(vrb_base, WSGNF_VRB_TOTAL_SIZE) };
                return Err(err);
            }
        };

        // 3. Bind interface by scalar ifindex (0x40047707) and enable Legacy RX (0x7701).
        if let Err((_, err)) = sys::ioctl_scalar(fd, WSGNF_IOCTL_SET_ETH_INDEX, ifindex as u64) {
            unsafe {
                sys::munmap_region(shared_raw, WSGNF_SHARED_SIZE);
                sys::munmap_region(vrb_base, WSGNF_VRB_TOTAL_SIZE);
            }
            return Err(err);
        }
        if let Err((_, err)) = sys::ioctl_scalar(fd, WSGNF_IOCTL_ENABLE, 0) {
            unsafe {
                sys::munmap_region(shared_raw, WSGNF_SHARED_SIZE);
                sys::munmap_region(vrb_base, WSGNF_VRB_TOTAL_SIZE);
            }
            return Err(err);
        }

        // 4. Open lightweight AF_PACKET control socket with exact 7-instruction AG_NSServer cBPF.
        let ctrl_fd = match sys::open_legacy_control_socket(
            ifindex,
            &LEGACY_CTRL_CBPF,
            &cfg.multicast_macs,
        ) {
            Ok(s) => s,
            Err(err) => {
                if should_call_explicit_disable(is_openwsgnf) {
                    let _ = sys::ioctl_scalar(fd, WSGNF_IOCTL_DISABLE, 0);
                }
                unsafe {
                    sys::munmap_region(shared_raw, WSGNF_SHARED_SIZE);
                    sys::munmap_region(vrb_base, WSGNF_VRB_TOTAL_SIZE);
                }
                return Err(err);
            }
        };

        let shared_ptr = shared_raw.cast::<WsgnfShared>();
        unsafe {
            ptr::write_volatile(&mut (*shared_ptr).local_mac, local_mac.0);
        }

        Ok(Self {
            dev_fd,
            ctrl_fd,
            ifindex,
            local_mac,
            drop_self_src: cfg.drop_self_src,
            is_openwsgnf,
            vrb_base,
            shared_ptr,
            timeout_ms: cfg.timeout_ms,
            routes: ActiveRouteTable::default(),
            tx_slot_cursor: 0,
            rx_staging: [0u8; MAX_ETH_FRAME_LEN],
            pending_frames: VecDeque::with_capacity(8),
            stats: UserspaceStats::default(),
        })
    }

    pub fn timeout_ms(&self) -> i32 {
        self.timeout_ms
    }

    pub fn set_timeout_ms(&mut self, timeout_ms: i32) {
        self.timeout_ms = timeout_ms;
    }

    #[inline]
    fn cfg_lock_atomic(&self) -> &AtomicU32 {
        unsafe { &*(&(*self.shared_ptr).cfg_lock as *const u32 as *const AtomicU32) }
    }

    #[inline]
    fn rx_head_atomic(&self) -> &AtomicU8 {
        unsafe { &*(&(*self.shared_ptr).rx_queue_head as *const u8 as *const AtomicU8) }
    }

    #[inline]
    fn rx_tail_atomic(&self) -> &AtomicU8 {
        unsafe { &*(&(*self.shared_ptr).rx_queue_tail as *const u8 as *const AtomicU8) }
    }

    fn acquire_cfg_lock(&self) -> bool {
        let lock = self.cfg_lock_atomic();
        for _ in 0..1000 {
            if lock
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    fn release_cfg_lock(&self) {
        self.cfg_lock_atomic().store(0, Ordering::Release);
    }

    /// Build exact 48-byte Waves V17.3 TX frame header template (`14B Eth + 34B SG Audio`).
    fn build_tx_header(
        local_mac: Mac,
        dst_mac: Mac,
        conf_id: u32,
        fpp: u16,
        dst_bundle_handle: u16,
    ) -> [u8; WSGNF_TX_HEADER_SIZE] {
        let mut h = [0u8; WSGNF_TX_HEADER_SIZE];
        h[0..6].copy_from_slice(&dst_mac.0);
        h[6..12].copy_from_slice(&local_mac.0);
        h[12..14].copy_from_slice(&ETH_TYPE_SOUNDGRID.to_be_bytes());
        h[14..22].copy_from_slice(&WSGNF_AUDIO_MAGIC.to_le_bytes());
        h[22..26].copy_from_slice(&WSGNF_AUDIO_OPCODE.to_le_bytes());
        // +26..+27 reserved 0
        h[28..32].copy_from_slice(&conf_id.to_le_bytes());
        // +32..+39 reserved 0; +40..+43 timestamp stamped by kernel tx_driver
        h[44..46].copy_from_slice(&fpp.to_le_bytes());
        h[46..48].copy_from_slice(&dst_bundle_handle.to_le_bytes());
        h
    }

    /// Synchronize a parsed `stream.set_config` into `/dev/wsgnf`'s staging config slot.
    fn apply_stream_config(&mut self, cfg: &StreamConfig) {
        if !self.acquire_cfg_lock() {
            return;
        }

        let mut new_routes = ActiveRouteTable {
            conf_id: cfg.token,
            sample_rate: cfg.sample_rate,
            syncable_min_block_size: 16,
            ts_shift: 4,
            rx_bundles: Vec::new(),
            tx_bundles: Vec::new(),
        };

        unsafe {
            let shared = &mut *self.shared_ptr;
            let active_idx = (ptr::read_volatile(&shared.active_cfg_idx) & 1) as usize;
            let alt_idx = active_idx ^ 1;
            let slot = &mut shared.configs[alt_idx];

            // Clear staging config slot and initialize expected timestamps to sentinel 1.
            ptr::write_bytes(slot as *mut WsgnfConfigSlot, 0, 1);
            for i in 0..WSGNF_MAX_BUNDLES {
                slot.bundle_expected_ts[i] = WSGNF_TS_UNINIT;
                slot.bundle_oos_expected_ts[i] = WSGNF_TS_UNINIT;
                slot.rx_bundles[i].bundle_handle = 0xFFFF;
                slot.tx_bundles[i].bundle_handle = 0xFFFF;
                slot.rx_bundles[i].channel_map.fill(-1);
                slot.tx_bundles[i].channel_map.fill(-1);
            }

            slot.soe_master_mac = cfg.clock_master.0;
            slot.conf_id = cfg.token;
            slot.sample_rate = cfg.sample_rate;
            slot.actual_sample_rate = 0;

            let mut min_bs: u16 = u16::MAX;
            let mut max_rx_handle: usize = 0;
            let mut has_rx = false;
            let mut next_rx_vrb_ch = VRB_RX_CH_BASE;

            for rx in cfg.rx_streams() {
                let handle = usize::from(rx.stream_id);
                if handle >= WSGNF_MAX_BUNDLES || rx.fpp == 0 {
                    continue;
                }
                let nch = usize::from(rx.channel_count).min(WSGNF_MAX_BUNDLE_CHANNELS);
                if next_rx_vrb_ch + nch > VRB_TX_CH_BASE {
                    continue;
                }

                let b = &mut slot.rx_bundles[handle];
                let is_primary = !has_rx;
                b.flags = WSGNF_BUNDLE_FLAG_ACTIVE
                    | if is_primary {
                        WSGNF_BUNDLE_FLAG_SOE_SYNC
                    } else {
                        0
                    };
                b.bundle_handle = handle as u16;
                b.block_size = rx.fpp;
                b.latency = 0;
                b.num_channels = nch as u16;
                b.peer_mac = rx.src_mac.0;
                for (c, slot_ch) in b.channel_map.iter_mut().enumerate().take(nch) {
                    *slot_ch = (next_rx_vrb_ch + c) as i16;
                }

                new_routes.rx_bundles.push(RxBundleRoute {
                    src_mac: rx.src_mac,
                    stream_id: rx.stream_id,
                    fpp: rx.fpp,
                    num_channels: nch as u16,
                    vrb_ch_start: next_rx_vrb_ch,
                });

                next_rx_vrb_ch += nch;
                min_bs = min_bs.min(rx.fpp);
                max_rx_handle = max_rx_handle.max(handle);
                has_rx = true;
            }

            if !has_rx || min_bs == u16::MAX || !min_bs.is_power_of_two() {
                min_bs = 16;
            }
            slot.num_rx_bundles = if has_rx { (max_rx_handle + 1) as u32 } else { 0 };
            slot.min_block_size = min_bs;
            slot.syncable_min_block_size = min_bs;
            slot.ts_shift = min_bs.trailing_zeros() as u16;
            slot.min_latency = 5;

            let mut next_tx_vrb_ch = VRB_TX_CH_BASE;
            let mut tx_idx = 0usize;
            for tx in cfg.tx_streams() {
                if tx_idx >= WSGNF_MAX_BUNDLES || tx.fpp == 0 {
                    continue;
                }
                let nch = usize::from(tx.channel_count).min(WSGNF_MAX_BUNDLE_CHANNELS);
                if next_tx_vrb_ch + nch > WSGNF_MAX_CHANNELS {
                    continue;
                }

                let b = &mut slot.tx_bundles[tx_idx];
                b.flags = WSGNF_BUNDLE_FLAG_ACTIVE;
                b.dst_bundle_handle = tx.dst_stream_id as u8;
                b.bundle_handle = tx_idx as u16;
                b.block_size = tx.fpp;
                b.latency = 0;
                b.num_channels = nch as u16;
                b.peer_mac = tx.dst_mac.0;
                for (c, slot_ch) in b.channel_map.iter_mut().enumerate().take(nch) {
                    *slot_ch = (next_tx_vrb_ch + c) as i16;
                }

                slot.tx_headers[tx_idx] = Self::build_tx_header(
                    self.local_mac,
                    tx.dst_mac,
                    cfg.token,
                    tx.fpp,
                    tx.dst_stream_id,
                );

                new_routes.tx_bundles.push(TxBundleRoute {
                    dst_mac: tx.dst_mac,
                    dst_stream_id: tx.dst_stream_id,
                    fpp: tx.fpp,
                    num_channels: nch as u16,
                    vrb_ch_start: next_tx_vrb_ch,
                });

                next_tx_vrb_ch += nch;
                tx_idx += 1;
            }
            slot.num_tx_bundles = tx_idx as u32;

            new_routes.syncable_min_block_size = min_bs;
            new_routes.ts_shift = slot.ts_shift;

            ptr::write_volatile(&mut shared.local_mac, self.local_mac.0);
            ptr::write_volatile(&mut shared.tx_expected_sr, cfg.sample_rate);
            ptr::write_volatile(&mut shared.switch_ts, WSGNF_SWITCH_NOW);
        }

        self.release_cfg_lock();
        self.routes = new_routes;
    }

    /// Inspect inbound control frames for `stream.set_config` / `stream.activate_config`
    /// and mirror routing into `/dev/wsgnf`'s shared configuration page.
    fn snoop_control_frame(&mut self, wire: &[u8]) {
        let Some(eth) = parse_eth_frame(wire) else {
            return;
        };
        if eth.src == self.local_mac {
            return;
        }
        let Some(hdr) = CommonHeader::decode(eth.payload) else {
            return;
        };
        // Only snoop requests (`msg_class == 0`) targeted at stream service.
        if hdr.msg_class != 0 || hdr.src_port != SVC_STREAM {
            return;
        }
        if hdr.opcode == OP_STREAM_SET_CONFIG {
            let mut scfg = StreamConfig::empty();
            if parse_set_config(&eth.payload[HEADER_LEN..], &mut scfg).is_ok() {
                self.apply_stream_config(&scfg);
            }
        } else if hdr.opcode == OP_STREAM_ACTIVATE_CONFIG
            && eth.payload.len() >= HEADER_LEN + 8
            && self.acquire_cfg_lock()
        {
            unsafe {
                let shared = &mut *self.shared_ptr;
                if ptr::read_volatile(&shared.switch_ts) == WSGNF_SWITCH_WAIT_SYNC {
                    ptr::write_volatile(&mut shared.switch_ts, WSGNF_SWITCH_NOW);
                }
            }
            self.release_cfg_lock();
        }
    }

    /// Dequeue one ready audio slot from `/dev/wsgnf` `rx_queue`.
    ///
    /// Fast path (1 active RX bundle): writes directly into `self.rx_staging` with ZERO heap
    /// allocation and returns `Some((frame_len, ts_us))`. Multi-bundle slots queue extra bundles
    /// into `self.pending_frames`.
    fn drain_wsgnf_audio_slot(&mut self) -> Option<(usize, u64)> {
        let head = self.rx_head_atomic().load(Ordering::Acquire);
        let tail = self.rx_tail_atomic().load(Ordering::Relaxed);
        if head == tail {
            return None;
        }

        let slot = unsafe {
            let shared = &*self.shared_ptr;
            ptr::read_volatile(&shared.rx_queue[(tail as usize) & (WSGNF_RX_QUEUE_SIZE - 1)])
                as usize
        };
        self.rx_tail_atomic()
            .store(tail.wrapping_add(1), Ordering::Release);

        if slot >= WSGNF_NUM_ARRIVAL_SLOTS || self.routes.rx_bundles.is_empty() {
            return None;
        }

        let fi = unsafe {
            let shared = &*self.shared_ptr;
            ptr::read_volatile(&shared.rx_frame_info[slot])
        };
        let ts_us = sys::monotonic_us();
        let conf_id = self.routes.conf_id;
        let sample_ts = fi.timestamp;
        let sample_off = (sample_ts as usize) & WSGNF_SAMPLE_INDEX_MASK;

        let mut first_len: Option<usize> = None;

        for (idx, b) in self.routes.rx_bundles.iter().enumerate() {
            let fpp = usize::from(b.fpp);
            let nch = usize::from(b.num_channels);
            let ch_bytes = fpp * WSGNF_SAMPLE_BYTES;
            let payload_len = AUDIO_HEADER_LEN + ch_bytes * nch;
            let raw_len = 14 + payload_len;
            let total_len = raw_len.max(60);
            if total_len > MAX_ETH_FRAME_LEN {
                continue;
            }

            let dst_buf: &mut [u8] = if idx == 0 {
                &mut self.rx_staging[..total_len]
            } else {
                // Multi-bundle slot: rare path, materialize into Vec for pending queue.
                let mut wire = vec![0u8; total_len];
                Self::encode_vrb_bundle_frame(
                    self.vrb_base,
                    self.local_mac,
                    b,
                    conf_id,
                    sample_ts,
                    sample_off,
                    &mut wire,
                );
                self.pending_frames.push_back((wire, ts_us));
                continue;
            };

            Self::encode_vrb_bundle_frame(
                self.vrb_base,
                self.local_mac,
                b,
                conf_id,
                sample_ts,
                sample_off,
                dst_buf,
            );
            first_len = Some(total_len);
        }

        first_len.map(|len| (len, ts_us))
    }

    #[inline]
    fn encode_vrb_bundle_frame(
        vrb_base: *mut u8,
        local_mac: Mac,
        b: &RxBundleRoute,
        conf_id: u32,
        sample_ts: u32,
        sample_off: usize,
        out: &mut [u8],
    ) {
        let fpp = usize::from(b.fpp);
        let nch = usize::from(b.num_channels);
        let ch_bytes = fpp * WSGNF_SAMPLE_BYTES;
        let raw_len = 14 + AUDIO_HEADER_LEN + ch_bytes * nch;

        out[0..6].copy_from_slice(&local_mac.0);
        out[6..12].copy_from_slice(&b.src_mac.0);
        out[12..14].copy_from_slice(&ETH_TYPE_SOUNDGRID.to_be_bytes());
        out[14..22].copy_from_slice(&WSGNF_AUDIO_MAGIC.to_le_bytes());
        out[22..26].copy_from_slice(&WSGNF_AUDIO_OPCODE.to_le_bytes());
        out[26..28].fill(0);
        out[28..32].copy_from_slice(&conf_id.to_le_bytes());
        out[32..40].fill(0);
        out[40..44].copy_from_slice(&sample_ts.to_le_bytes());
        out[44..46].copy_from_slice(&b.fpp.to_le_bytes());
        out[46..48].copy_from_slice(&b.stream_id.to_le_bytes());

        // Read directly from the 128 MiB VRB double-mapped window (zero wrap branch!).
        for c in 0..nch {
            let vrb_ch = b.vrb_ch_start + c;
            let src_off =
                vrb_ch * WSGNF_VRB_CHANNEL_STRIDE_BYTES + sample_off * WSGNF_SAMPLE_BYTES;
            let dst_off = 48 + c * ch_bytes;
            unsafe {
                ptr::copy_nonoverlapping(
                    vrb_base.add(src_off),
                    out.as_mut_ptr().add(dst_off),
                    ch_bytes,
                );
            }
        }
        if out.len() > raw_len {
            out[raw_len..].fill(0);
        }
    }

    pub fn recv_borrowed(&mut self) -> Result<Option<RxFrame<'_>>, TransportError> {
        let deadline = if self.timeout_ms > 0 {
            Some(Instant::now() + Duration::from_millis(self.timeout_ms as u64))
        } else {
            None
        };

        loop {
            // 1. Return any queued multi-bundle audio frame.
            if let Some((frame, ts_us)) = self.pending_frames.pop_front() {
                let len = frame.len().min(self.rx_staging.len());
                self.rx_staging[..len].copy_from_slice(&frame[..len]);
                self.stats.rx_frames += 1;
                self.stats.rx_bytes += len as u64;
                return Ok(Some(RxFrame {
                    data: &self.rx_staging[..len],
                    timestamp_us: ts_us,
                }));
            }

            // 2. Check `/dev/wsgnf` SPSC `rx_queue` (zero syscall, zero heap allocation!).
            if let Some((len, ts_us)) = self.drain_wsgnf_audio_slot() {
                self.stats.rx_frames += 1;
                self.stats.rx_bytes += len as u64;
                return Ok(Some(RxFrame {
                    data: &self.rx_staging[..len],
                    timestamp_us: ts_us,
                }));
            }

            // 3. Check lightweight `AF_PACKET` control socket (non-blocking).
            if let Some(len) = sys::recv_packet_nonblock(self.ctrl_fd.as_raw_fd(), &mut self.rx_staging)? {
                if self.drop_self_src && len >= 12 && self.rx_staging[6..12] == self.local_mac.0 {
                    continue;
                }
                let ts_us = sys::monotonic_us();
                let mut copy = [0u8; MAX_ETH_FRAME_LEN];
                copy[..len].copy_from_slice(&self.rx_staging[..len]);
                self.snoop_control_frame(&copy[..len]);
                self.stats.rx_frames += 1;
                self.stats.rx_bytes += len as u64;
                self.stats.ctrl_rx_frames += 1;
                return Ok(Some(RxFrame {
                    data: &self.rx_staging[..len],
                    timestamp_us: ts_us,
                }));
            }

            if self.timeout_ms == 0 {
                return Ok(None);
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return Ok(None);
                }
            }

            // Legacy wsgnf.ko has no f_op->poll on /dev/wsgnf: sleep in 150 us ppoll slices on
            // the control socket so control frames wake instantly while polling rx_queue cleanly.
            self.stats.poll_calls += 1;
            let revents = sys::ppoll_fd_us(self.ctrl_fd.as_raw_fd(), sys::POLLIN, 150)?;
            if (revents & sys::POLLIN) != 0 {
                self.stats.poll_wakeups += 1;
            }
        }
    }

    pub fn send_raw(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        // Route matching stream.audio frames through `/dev/wsgnf` VRB + ioctl(0x40047704).
        if !self.routes.tx_bundles.is_empty() {
            if let Some(eth) = parse_eth_frame(frame) {
                if eth.vlan_tci.is_none() {
                    if let Some(pkt) = parse_audio_packet(eth.payload) {
                        if pkt.header.config_token == self.routes.conf_id {
                            if let Some(tb) = self.routes.tx_bundles.iter().find(|b| {
                                b.dst_mac == eth.dst
                                    && b.dst_stream_id == pkt.header.stream_id
                                    && b.fpp == pkt.header.fpp
                            }) {
                                let fpp = usize::from(tb.fpp);
                                let nch = usize::from(tb.num_channels);
                                let ch_bytes = fpp * WSGNF_SAMPLE_BYTES;
                                let pkt_ts = pkt.header.sample_time;
                                let sample_off = (pkt_ts as usize) & WSGNF_SAMPLE_INDEX_MASK;

                                // Write planar samples into 128 MiB VRB double-mapped TX region.
                                for c in 0..nch {
                                    let src_off = c * ch_bytes;
                                    if src_off + ch_bytes > pkt.samples_raw.len() {
                                        break;
                                    }
                                    let vrb_ch = tb.vrb_ch_start + c;
                                    let dst_off = vrb_ch * WSGNF_VRB_CHANNEL_STRIDE_BYTES
                                        + sample_off * WSGNF_SAMPLE_BYTES;
                                    unsafe {
                                        ptr::copy_nonoverlapping(
                                            pkt.samples_raw.as_ptr().add(src_off),
                                            self.vrb_base.add(dst_off),
                                            ch_bytes,
                                        );
                                    }
                                }

                                // Stamp tx_frame_info[slot] so kernel `base_ts - tx_bs == pkt_ts`.
                                let slot = (self.tx_slot_cursor as usize) & WSGNF_ARRIVAL_SLOT_MASK;
                                self.tx_slot_cursor = self.tx_slot_cursor.wrapping_add(1);
                                let sync_bs = u32::from(self.routes.syncable_min_block_size.max(1));
                                let fi_ts = pkt_ts
                                    .wrapping_add(u32::from(tb.fpp))
                                    .wrapping_sub(sync_bs);

                                let fi = WsgnfFrameInfo {
                                    buff_idx: slot as u32,
                                    sample_rate: self.routes.sample_rate,
                                    block_size: u32::from(tb.fpp),
                                    min_latency: 5,
                                    timestamp: fi_ts,
                                    zero_tx: 0,
                                    rdtsc_ts: 0,
                                };
                                unsafe {
                                    ptr::write_volatile(
                                        &mut (*self.shared_ptr).tx_frame_info[slot],
                                        fi,
                                    );
                                }

                                sys::ioctl_scalar(
                                    self.dev_fd.as_raw_fd(),
                                    WSGNF_IOCTL_TX_TRIGGER,
                                    slot as u64,
                                )
                                .map_err(|(_, e)| e)?;
                                self.stats.tx_frames += 1;
                                self.stats.tx_bytes += frame.len() as u64;
                                self.stats.tx_kicks += 1;
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }

        // Control, clock, beacon, or unconfigured frames go via AF_PACKET control socket.
        sys::send_packet_raw(self.ctrl_fd.as_raw_fd(), self.ifindex, frame)?;
        self.stats.tx_frames += 1;
        self.stats.tx_bytes += frame.len() as u64;
        self.stats.ctrl_tx_frames += 1;
        Ok(())
    }

    pub fn legacy_stats(&self) -> WsgnfStatsRaw {
        unsafe { ptr::read_volatile(&(*self.shared_ptr).stats) }
    }

    pub fn userspace_stats(&self) -> UserspaceStats {
        self.stats
    }

    /// Read the latest 36-byte `shellinfo` entry and current write index from the shared ring.
    pub fn latest_shellinfo(&self) -> (u8, [u8; WSGNF_SHELLINFO_ENTRY_SIZE]) {
        unsafe {
            let shared = &*self.shared_ptr;
            let idx = ptr::read_volatile(&shared.shellinfo_write_idx);
            let entry =
                ptr::read_volatile(&shared.shellinfo_ring[(idx as usize) & (WSGNF_SHELLINFO_RING_SIZE - 1)]);
            (idx, entry.data)
        }
    }
}

impl Drop for LegacyCompatBackend {
    fn drop(&mut self) {
        if should_call_explicit_disable(self.is_openwsgnf) {
            let _ = sys::ioctl_scalar(self.dev_fd.as_raw_fd(), WSGNF_IOCTL_DISABLE, 0);
        }
        unsafe {
            sys::munmap_region(self.shared_ptr.cast(), WSGNF_SHARED_SIZE);
            sys::munmap_region(self.vrb_base, WSGNF_VRB_TOTAL_SIZE);
        }
        self.shared_ptr = ptr::null_mut();
        self.vrb_base = ptr::null_mut();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stock_wsgnf_skips_double_decrement_disable_on_close() {
        assert!(!should_call_explicit_disable(false));
        assert!(should_call_explicit_disable(true));
    }
}
