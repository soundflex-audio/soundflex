//! High-level Linux `AF_XDP` Layer-2 transport (`XdpLink`), implementing
//! `soundflex_protocol::transport::FrameTransport` with zero-copy `recv_borrowed`.

use crate::bpf_loader::LoadedXdpProgram;
use crate::bpf_prog::BpfFilterConfig;
use crate::config::{
    ActiveXdpMode, AttachMode, CopyMode, MixedNetFilter, QueueSelection, RingConfig,
    SoundGridFilter, XdpConfig, UMEM_CHUNK_SIZE,
};
use crate::error::TransportError;
use crate::ring::{CompletionRing, FillRing, RxRing, TxRing};
use crate::stats::{KernelStats, UserspaceRingStats, XdpKernelRingStats, XdpStats};
use crate::sys::{self, PollFd, SockAddrXdp, XdpDesc, XdpMmapOffsets, XdpOptions, XdpStatistics, XdpUmemReg};
use crate::umem::UmemRegion;
use soundflex_protocol::eth::Mac;
use soundflex_protocol::transport::FrameTransport;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

/// Upper bound on TX backpressure waiting when the NIC DMA ring is transiently saturated.
const TX_BACKPRESSURE_TIMEOUT: Duration = Duration::from_millis(20);

/// Zero-copy received Ethernet frame borrowing directly from an `AF_XDP` UMEM chunk.
///
/// The underlying UMEM chunk stays pinned (not returned to the kernel Fill Ring) until the
/// borrow ends and the next operation on [`XdpLink`] runs (or [`XdpLink::release_rx`] is called).
pub struct RxFrame<'a> {
    pub data: &'a [u8],
    pub timestamp_us: u64,
    pub queue_id: u32,
}

/// Self-contained per-queue `AF_XDP` socket + 4096-byte page-aligned UMEM + four shared rings.
///
/// Field drop order is critical for memory safety:
/// 1. `fill_ring`, `comp_ring`, `rx_ring`, `tx_ring` unmap their shared kernel ring pages;
/// 2. `socket` closes, detaching the UMEM from the NIC driver DMA pool;
/// 3. `umem` unmaps the anonymous UMEM backing pages last.
struct XskQueue {
    queue_id: u32,
    fill_ring: FillRing,
    comp_ring: CompletionRing,
    rx_ring: RxRing,
    tx_ring: TxRing,
    socket: OwnedFd,
    umem: UmemRegion,
    tx_free: Vec<u64>,
    need_wakeup: bool,
}

impl XskQueue {
    fn open(
        ifindex: u32,
        queue_id: u32,
        ring_cfg: &RingConfig,
        copy_mode: CopyMode,
    ) -> Result<Self, (i32, TransportError)> {
        let socket = sys::create_socket(sys::AF_XDP, sys::SOCK_RAW, 0).map_err(|e| (0, e))?;
        let fd = socket.as_raw_fd();
        let umem = UmemRegion::allocate(ring_cfg).map_err(|e| (0, e))?;

        let reg = XdpUmemReg {
            addr: umem.as_u64(),
            len: umem.len() as u64,
            chunk_size: UMEM_CHUNK_SIZE,
            headroom: ring_cfg.headroom,
            flags: 0, // fixed 4096 B page-aligned chunks (no unaligned flag)
            tx_metadata_len: 0,
        };
        sys::setsockopt_val(fd, sys::SOL_XDP, sys::XDP_UMEM_REG, &reg).map_err(|e| (0, e))?;
        sys::setsockopt_val(
            fd,
            sys::SOL_XDP,
            sys::XDP_UMEM_FILL_RING,
            &ring_cfg.fill_ring_size,
        )
        .map_err(|e| (0, e))?;
        sys::setsockopt_val(
            fd,
            sys::SOL_XDP,
            sys::XDP_UMEM_COMPLETION_RING,
            &ring_cfg.comp_ring_size,
        )
        .map_err(|e| (0, e))?;
        sys::setsockopt_val(fd, sys::SOL_XDP, sys::XDP_RX_RING, &ring_cfg.rx_ring_size)
            .map_err(|e| (0, e))?;
        sys::setsockopt_val(fd, sys::SOL_XDP, sys::XDP_TX_RING, &ring_cfg.tx_ring_size)
            .map_err(|e| (0, e))?;

        let offsets: XdpMmapOffsets =
            sys::getsockopt_val(fd, sys::SOL_XDP, sys::XDP_MMAP_OFFSETS).map_err(|e| (0, e))?;

        let mut fill_ring =
            FillRing::map(fd, &offsets.fr, ring_cfg.fill_ring_size).map_err(|e| (0, e))?;
        let comp_ring =
            CompletionRing::map(fd, &offsets.cr, ring_cfg.comp_ring_size).map_err(|e| (0, e))?;
        let rx_ring = RxRing::map(fd, &offsets.rx, ring_cfg.rx_ring_size).map_err(|e| (0, e))?;
        let tx_ring = TxRing::map(fd, &offsets.tx, ring_cfg.tx_ring_size).map_err(|e| (0, e))?;

        // Pre-populate Fill Ring with all RX UMEM chunks before bind so the NIC never sees
        // an empty fill ring immediately after redirect activation.
        let rx_addrs: Vec<u64> = (0..ring_cfg.rx_frames)
            .map(|i| umem.rx_chunk_addr(i))
            .collect();
        let pushed = fill_ring.push_batch(&rx_addrs);
        if pushed != rx_addrs.len() {
            return Err((
                0,
                TransportError(format!(
                    "fill ring pre-population short ({pushed}/{})",
                    rx_addrs.len()
                )),
            ));
        }

        let mode_flag = match copy_mode {
            CopyMode::ZeroCopy => sys::XDP_ZEROCOPY,
            CopyMode::Copy => sys::XDP_COPY,
        };

        // Bind with XDP_USE_NEED_WAKEUP; only fall back without NEED_WAKEUP if an older
        // kernel rejects that specific flag while still supporting the copy mode.
        let mut sxdp = SockAddrXdp {
            sxdp_family: sys::AF_XDP as u16,
            sxdp_flags: mode_flag | sys::XDP_USE_NEED_WAKEUP,
            sxdp_ifindex: ifindex,
            sxdp_queue_id: queue_id,
            sxdp_shared_umem_fd: 0,
        };
        let need_wakeup = match sys::bind_xdp(fd, &sxdp) {
            Ok(()) => true,
            Err((errno, err)) => {
                // If copy_mode is ZeroCopy, EOPNOTSUPP/EINVAL/ENOTSUPP means no ZC support:
                // report directly so the outer fallback chain moves to Copy mode.
                if copy_mode == CopyMode::ZeroCopy || errno != sys::EINVAL {
                    return Err((errno, err));
                }
                sxdp.sxdp_flags = mode_flag;
                sys::bind_xdp(fd, &sxdp)?;
                false
            }
        };

        if copy_mode == CopyMode::ZeroCopy {
            if let Ok(opts) = sys::getsockopt_val::<XdpOptions>(fd, sys::SOL_XDP, sys::XDP_OPTIONS) {
                if (opts.flags & sys::XDP_OPTIONS_ZEROCOPY) == 0 {
                    return Err((
                        sys::EOPNOTSUPP,
                        TransportError(
                            "AF_XDP socket bound without XDP_OPTIONS_ZEROCOPY active".into(),
                        ),
                    ));
                }
            }
        }

        let mut tx_free = Vec::with_capacity(ring_cfg.tx_frames as usize);
        for i in (0..ring_cfg.tx_frames).rev() {
            tx_free.push(umem.tx_chunk_addr(i));
        }

        Ok(Self {
            queue_id,
            fill_ring,
            comp_ring,
            rx_ring,
            tx_ring,
            socket,
            umem,
            tx_free,
            need_wakeup,
        })
    }

    #[inline]
    fn raw_fd(&self) -> i32 {
        self.socket.as_raw_fd()
    }

    #[inline]
    fn reclaim_tx_completions(&mut self) -> u64 {
        let mut reclaimed = 0u64;
        while let Some(addr) = self.comp_ring.pop() {
            let chunk = self.umem.align_chunk_addr(addr);
            self.tx_free.push(chunk);
            reclaimed += 1;
        }
        reclaimed
    }

    #[inline]
    fn return_rx_chunk(&mut self, chunk_addr: u64, stats: &mut UserspaceRingStats) -> Result<(), TransportError> {
        let ok = self.fill_ring.push(chunk_addr);
        debug_assert!(ok, "fill ring overflow: rx_frames <= fill_ring_size violated");
        if self.need_wakeup && self.fill_ring.needs_wakeup() {
            sys::kick_fill(self.raw_fd())?;
            stats.fill_kicks += 1;
        }
        Ok(())
    }

    fn kernel_ring_stats(&self) -> Option<XdpStatistics> {
        sys::getsockopt_val::<XdpStatistics>(self.raw_fd(), sys::SOL_XDP, sys::XDP_STATISTICS).ok()
    }
}

/// Linux production Layer-2 `AF_XDP` transport.
///
/// Field drop order guarantees clean shutdown with zero orphan XDP programs or stale multicast filters:
/// 1. `queues` drop first (unmap rings, close `AF_XDP` sockets, unmap UMEM);
/// 2. `bpf` drops second (closes `BPF_LINK` fd or executes netlink `IFLA_XDP` detach, then closes prog/maps);
/// 3. `mcast_guard` drops last (kernel releases `PACKET_MR_MULTICAST` entries).
pub struct XdpLink {
    iface: String,
    local_mac: Mac,
    timeout_ms: i32,
    active_mode: ActiveXdpMode,
    rx_cursor: usize,
    pending_rx_release: Option<(usize, u64)>,
    pollfds: Vec<PollFd>,
    userspace_stats: UserspaceRingStats,
    queues: Vec<XskQueue>,
    bpf: LoadedXdpProgram,
    _mcast_guard: Option<OwnedFd>,
}

impl XdpLink {
    /// Open and bind an `AF_XDP` Layer-2 transport according to `cfg`.
    ///
    /// Automatically probes modes according to `cfg.mode` (default:
    /// `XDP_DRV + XDP_ZEROCOPY` -> `XDP_DRV + XDP_COPY` -> `XDP_SKB + XDP_COPY`),
    /// attaches the zero-BTF SoundGrid eBPF classifier via `BPF_LINK_CREATE` (with netlink
    /// `IFLA_XDP` fallback), and joins configured SoundGrid multicast MACs without `IFF_PROMISC`.
    pub fn open(cfg: &XdpConfig) -> Result<Self, TransportError> {
        cfg.ring.validate().map_err(TransportError)?;

        let ifindex = sys::iface_index(&cfg.iface)?;
        let hw_mac = sys::iface_mac(&cfg.iface)?;
        let local_mac = cfg.local_mac.unwrap_or(hw_mac);
        let iface_queues = sys::iface_rx_queues(&cfg.iface);

        let queue_ids: Vec<u32> = match &cfg.queues {
            QueueSelection::All => (0..iface_queues).collect(),
            QueueSelection::Single(q) => vec![*q],
            QueueSelection::Explicit(list) => {
                if list.is_empty() {
                    return Err(TransportError("QueueSelection::Explicit cannot be empty".into()));
                }
                list.clone()
            }
        };
        let max_queue_id = queue_ids.iter().copied().max().unwrap_or(0);
        let xsk_map_entries = max_queue_id
            .checked_add(1)
            .ok_or_else(|| TransportError("queue_id overflow".into()))?
            .max(iface_queues);

        // Register SoundGrid multicast MACs on the NIC hardware filter without IFF_PROMISC.
        let mcast_guard = sys::join_multicast_macs(ifindex, &cfg.multicast_macs)?;

        // Load zero-BTF eBPF program + maps.
        let bpf_cfg = BpfFilterConfig::from_policy(
            local_mac,
            cfg.soundgrid_filter,
            cfg.drop_self_src,
            cfg.mixed_net,
        );
        let mut bpf = LoadedXdpProgram::load(xsk_map_entries, &bpf_cfg)?;

        // Probe candidates in order (`DRV+ZC -> DRV+COPY -> SKB+COPY` for `XdpMode::Auto`).
        let mut attached_mode: Option<(AttachMode, crate::config::AttachMethod)> = None;
        let mut failed_drv_attach = false;
        let mut errors: Vec<String> = Vec::new();
        let mut opened: Option<(Vec<XskQueue>, ActiveXdpMode)> = None;

        for &(attach_mode, copy_mode) in cfg.mode.candidates() {
            if attach_mode == AttachMode::Driver && failed_drv_attach {
                continue;
            }

            let attach_method = match attached_mode {
                Some((cur, method)) if cur == attach_mode => method,
                _ => match bpf.attach(ifindex, attach_mode, cfg.attach_preference) {
                    Ok(method) => {
                        attached_mode = Some((attach_mode, method));
                        method
                    }
                    Err((_, err)) => {
                        errors.push(format!("{attach_mode:?}+{copy_mode:?} attach: {err}"));
                        if attach_mode == AttachMode::Driver {
                            failed_drv_attach = true;
                        }
                        continue;
                    }
                },
            };

            let mut bound_queues = Vec::with_capacity(queue_ids.len());
            let mut bind_err: Option<TransportError> = None;
            for &qid in &queue_ids {
                match XskQueue::open(ifindex, qid, &cfg.ring, copy_mode) {
                    Ok(q) => bound_queues.push(q),
                    Err((_, err)) => {
                        bind_err = Some(err);
                        break;
                    }
                }
            }

            if let Some(err) = bind_err {
                drop(bound_queues);
                errors.push(format!("{attach_mode:?}+{copy_mode:?} bind: {err}"));
                continue;
            }

            // Register every bound queue socket into `xsks_map[queue_id]`.
            let mut reg_err: Option<TransportError> = None;
            for q in &bound_queues {
                if let Err(err) = bpf.register_xsk(q.queue_id, q.raw_fd()) {
                    reg_err = Some(err);
                    break;
                }
            }
            if let Some(err) = reg_err {
                for q in &bound_queues {
                    bpf.unregister_xsk(q.queue_id);
                }
                drop(bound_queues);
                errors.push(format!("{attach_mode:?}+{copy_mode:?} xskmap: {err}"));
                continue;
            }

            let need_wakeup = bound_queues.iter().all(|q| q.need_wakeup);
            opened = Some((
                bound_queues,
                ActiveXdpMode {
                    attach_mode,
                    copy_mode,
                    attach_method,
                    need_wakeup,
                },
            ));
            break;
        }

        let (queues, active_mode) = match opened {
            Some(v) => v,
            None => {
                bpf.detach();
                return Err(TransportError(format!(
                    "failed to open AF_XDP on `{}` (mode={:?}): {}",
                    cfg.iface,
                    cfg.mode,
                    errors.join("; ")
                )));
            }
        };

        let pollfds = queues
            .iter()
            .map(|q| PollFd {
                fd: q.raw_fd(),
                events: sys::POLLIN,
                revents: 0,
            })
            .collect();

        Ok(Self {
            iface: cfg.iface.clone(),
            local_mac,
            timeout_ms: cfg.timeout_ms,
            active_mode,
            rx_cursor: 0,
            pending_rx_release: None,
            pollfds,
            userspace_stats: UserspaceRingStats::default(),
            queues,
            bpf,
            _mcast_guard: mcast_guard,
        })
    }

    /// Negotiated XDP attach mode, copy mode, attachment method, and `NEED_WAKEUP` status.
    pub fn active_mode(&self) -> ActiveXdpMode {
        self.active_mode
    }

    /// Local MAC configured for eBPF filtering (hardware MAC unless overridden in [`XdpConfig`]).
    pub fn local_mac(&self) -> Mac {
        self.local_mac
    }

    /// Name of the bound network interface.
    pub fn iface(&self) -> &str {
        &self.iface
    }

    /// List of NIC queue IDs bound to `AF_XDP` sockets.
    pub fn bound_queues(&self) -> Vec<u32> {
        self.queues.iter().map(|q| q.queue_id).collect()
    }

    /// Current `poll()` timeout in milliseconds (`0` = non-blocking, `-1` = block indefinitely).
    pub fn timeout_ms(&self) -> i32 {
        self.timeout_ms
    }

    /// Update the `poll()` timeout in milliseconds without reopening the socket or detaching XDP.
    pub fn set_timeout_ms(&mut self, timeout_ms: i32) {
        self.timeout_ms = timeout_ms;
    }

    /// Current `IFF_*` interface flags queried from the kernel.
    pub fn iface_flags(&self) -> Result<u32, TransportError> {
        sys::iface_flags(&self.iface)
    }

    /// Verify whether `IFF_PROMISC` is set on the interface (should always be `false`).
    pub fn is_promisc(&self) -> Result<bool, TransportError> {
        Ok((self.iface_flags()? & sys::IFF_PROMISC) != 0)
    }

    /// Update the live eBPF filter policy without detaching or interrupting audio rings.
    pub fn update_filter(
        &mut self,
        soundgrid_filter: SoundGridFilter,
        drop_self_src: bool,
        mixed_net: MixedNetFilter,
    ) -> Result<(), TransportError> {
        let cfg =
            BpfFilterConfig::from_policy(self.local_mac, soundgrid_filter, drop_self_src, mixed_net);
        self.bpf.update_config(&cfg)
    }

    /// Explicitly recycle the UMEM chunk from the previous `recv_borrowed()` back into its Fill Ring.
    #[inline]
    pub fn release_rx(&mut self) -> Result<(), TransportError> {
        if let Some((q_idx, chunk_addr)) = self.pending_rx_release.take() {
            self.queues[q_idx].return_rx_chunk(chunk_addr, &mut self.userspace_stats)?;
        }
        Ok(())
    }

    /// Poll bound `AF_XDP` sockets for RX readiness (and TX wakeup if pending) via `poll()`.
    ///
    /// Returns `Ok(true)` if at least one socket reported activity or an RX descriptor is ready.
    pub fn poll_rx(&mut self, timeout_ms: i32) -> Result<bool, TransportError> {
        self.release_rx()?;
        for (pfd, q) in self.pollfds.iter_mut().zip(self.queues.iter()) {
            let mut events = sys::POLLIN;
            if q.tx_ring.has_pending() && (!q.need_wakeup || q.tx_ring.needs_wakeup()) {
                events |= sys::POLLOUT;
            }
            pfd.events = events;
            pfd.revents = 0;
        }
        self.userspace_stats.poll_calls += 1;
        let ready = sys::poll_fds(&mut self.pollfds, timeout_ms)?;
        if ready > 0 {
            self.userspace_stats.poll_wakeups += 1;
            for (pfd, q) in self.pollfds.iter().zip(self.queues.iter_mut()) {
                if (pfd.revents & (sys::POLLERR | sys::POLLNVAL)) != 0 {
                    return Err(TransportError(format!(
                        "AF_XDP poll error on queue {} (revents=0x{:x})",
                        q.queue_id, pfd.revents
                    )));
                }
                if (pfd.revents & sys::POLLOUT) != 0 {
                    self.userspace_stats.tx_completions += q.reclaim_tx_completions();
                }
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Pop the next ready RX descriptor across bound queues without syscalls.
    #[inline]
    fn try_pop_rx(&mut self) -> Option<(usize, XdpDesc)> {
        let n = self.queues.len();
        for step in 0..n {
            let idx = (self.rx_cursor + step) % n;
            if let Some(desc) = self.queues[idx].rx_ring.pop() {
                self.rx_cursor = (idx + 1) % n;
                return Some((idx, desc));
            }
        }
        None
    }

    /// Zero-copy borrowed receive directly from the `AF_XDP` UMEM frame.
    ///
    /// - Fast path: if any bound queue already has an RX descriptor, returns immediately with
    ///   zero syscalls.
    /// - Event-driven wait: otherwise sleeps in `poll()` up to `cfg.timeout_ms` using
    ///   `XDP_USE_NEED_WAKEUP` (zero busy-wait spinning).
    pub fn recv_borrowed(&mut self) -> Result<Option<RxFrame<'_>>, TransportError> {
        self.release_rx()?;

        let popped = match self.try_pop_rx() {
            Some(v) => Some(v),
            None => {
                if self.timeout_ms == 0 {
                    // Non-blocking wakeup check if any fill/tx ring explicitly asked for a kick.
                    let any_wakeup = self.queues.iter().any(|q| {
                        (q.need_wakeup && q.fill_ring.needs_wakeup())
                            || (q.tx_ring.has_pending() && (!q.need_wakeup || q.tx_ring.needs_wakeup()))
                    });
                    if any_wakeup {
                        let _ = self.poll_rx(0)?;
                        self.try_pop_rx()
                    } else {
                        None
                    }
                } else {
                    let ready = self.poll_rx(self.timeout_ms)?;
                    if ready {
                        self.try_pop_rx()
                    } else {
                        None
                    }
                }
            }
        };

        let Some((q_idx, desc)) = popped else {
            return Ok(None);
        };

        let chunk_base = self.queues[q_idx].umem.align_chunk_addr(desc.addr);
        self.pending_rx_release = Some((q_idx, chunk_base));
        let timestamp_us = sys::monotonic_us();
        let queue_id = self.queues[q_idx].queue_id;

        // SAFETY: `desc` was just dequeued from `rx_ring` and `chunk_base` will not be returned
        // to `fill_ring` until `&mut self` is re-acquired after the returned `RxFrame<'_>` ends.
        let data = unsafe { self.queues[q_idx].umem.rx_slice(desc.addr, desc.len as usize)? };
        self.userspace_stats.rx_frames += 1;
        self.userspace_stats.rx_bytes += desc.len as u64;
        Ok(Some(RxFrame {
            data,
            timestamp_us,
            queue_id,
        }))
    }

    /// Receive the next frame into caller-provided `dst`, immediately returning the UMEM chunk
    /// to the Fill Ring.
    pub fn recv_into(&mut self, dst: &mut [u8]) -> Result<Option<(usize, u64)>, TransportError> {
        let out = self.recv_borrowed()?.map(|frame| {
            let len = frame.data.len().min(dst.len());
            dst[..len].copy_from_slice(&frame.data[..len]);
            (len, frame.timestamp_us)
        });
        self.release_rx()?;
        Ok(out)
    }

    /// Wait until queue 0 has both a free TX UMEM chunk and a free TX ring descriptor.
    ///
    /// Handles both TX ring saturation (waiting on `POLLOUT`) and UMEM DMA completion
    /// saturation (when `tx_ring` has space so `POLLOUT` returns immediately while chunks are
    /// still in-flight in the NIC driver awaiting the Completion Ring).
    fn wait_tx_ready(&mut self) -> Result<(), TransportError> {
        let q = &mut self.queues[0];
        self.userspace_stats.tx_completions += q.reclaim_tx_completions();
        if !q.tx_free.is_empty() && q.tx_ring.has_free() {
            return Ok(());
        }

        let deadline = Instant::now() + TX_BACKPRESSURE_TIMEOUT;
        while Instant::now() < deadline {
            self.userspace_stats.tx_ring_full_retries += 1;
            if !q.need_wakeup || q.tx_ring.needs_wakeup() {
                sys::kick_tx(q.raw_fd())?;
                self.userspace_stats.tx_kicks += 1;
            }
            self.userspace_stats.tx_completions += q.reclaim_tx_completions();
            if !q.tx_free.is_empty() && q.tx_ring.has_free() {
                return Ok(());
            }
            let ring_full = !q.tx_ring.has_free();
            if ring_full {
                let mut pfd = [PollFd {
                    fd: q.raw_fd(),
                    events: sys::POLLOUT,
                    revents: 0,
                }];
                let _ = sys::poll_fds(&mut pfd, 1)?;
            } else {
                // `tx_ring` has space so `poll(POLLOUT)` would return immediately; yield briefly
                // for NIC TX DMA completion interrupts to return UMEM chunks to `comp_ring`.
                std::thread::sleep(Duration::from_micros(50));
            }
            self.userspace_stats.tx_completions += q.reclaim_tx_completions();
            if !q.tx_free.is_empty() && q.tx_ring.has_free() {
                return Ok(());
            }
        }
        Err(TransportError(
            "AF_XDP TX ring/UMEM remained full past backpressure timeout".into(),
        ))
    }

    /// Transmit one complete Ethernet II frame via the `AF_XDP` TX ring.
    pub fn send_raw(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        if frame.len() < 14 {
            return Err(TransportError(format!(
                "Ethernet frame too short ({} bytes, minimum 14)",
                frame.len()
            )));
        }
        self.release_rx()?;
        self.wait_tx_ready()?;

        let q = &mut self.queues[0];
        let chunk_addr = q
            .tx_free
            .pop()
            .ok_or_else(|| TransportError("AF_XDP TX UMEM pool exhausted".into()))?;

        // SAFETY: `chunk_addr` was popped from `tx_free` and is exclusively owned by userspace.
        if let Err(err) = unsafe { q.umem.write_tx_frame(chunk_addr, frame) } {
            q.tx_free.push(chunk_addr);
            return Err(err);
        }

        let desc = XdpDesc {
            addr: chunk_addr,
            len: frame.len() as u32,
            options: 0,
        };
        if !q.tx_ring.push(desc) {
            q.tx_free.push(chunk_addr);
            return Err(TransportError("AF_XDP TX ring full".into()));
        }

        self.userspace_stats.tx_frames += 1;
        self.userspace_stats.tx_bytes += frame.len() as u64;

        if !q.need_wakeup || q.tx_ring.needs_wakeup() {
            sys::kick_tx(q.raw_fd())?;
            self.userspace_stats.tx_kicks += 1;
        }
        Ok(())
    }

    /// Flush any pending TX descriptors and reclaim completed TX chunks.
    pub fn flush_tx(&mut self) -> Result<(), TransportError> {
        self.release_rx()?;
        for q in &mut self.queues {
            if q.tx_ring.has_pending() && (!q.need_wakeup || q.tx_ring.needs_wakeup()) {
                sys::kick_tx(q.raw_fd())?;
                self.userspace_stats.tx_kicks += 1;
            }
            self.userspace_stats.tx_completions += q.reclaim_tx_completions();
        }
        Ok(())
    }

    /// Collect full eBPF filter counters, kernel `XDP_STATISTICS`, and userspace ring counters.
    pub fn xdp_stats(&self) -> XdpStats {
        let filter = self.bpf.read_filter_stats().unwrap_or_default();
        let mut kernel = XdpKernelRingStats::default();
        for q in &self.queues {
            if let Some(st) = q.kernel_ring_stats() {
                kernel.rx_dropped += st.rx_dropped;
                kernel.rx_invalid_descs += st.rx_invalid_descs;
                kernel.tx_invalid_descs += st.tx_invalid_descs;
                kernel.rx_ring_full += st.rx_ring_full;
                kernel.rx_fill_ring_empty_descs += st.rx_fill_ring_empty_descs;
                kernel.tx_ring_empty_descs += st.tx_ring_empty_descs;
            }
        }
        XdpStats {
            filter,
            kernel,
            userspace: self.userspace_stats,
        }
    }

    /// Compact kernel stats view matching `soundflex_transport_npcap::NpcapLink::kernel_stats`.
    pub fn kernel_stats(&self) -> Option<KernelStats> {
        Some(self.xdp_stats().to_kernel_stats())
    }
}

impl Drop for XdpLink {
    fn drop(&mut self) {
        let _ = self.release_rx();
        for q in &self.queues {
            self.bpf.unregister_xsk(q.queue_id);
        }
        // Remaining fields drop in declaration order: `queues` -> `bpf` -> `_mcast_guard`.
    }
}

impl FrameTransport for XdpLink {
    type Error = TransportError;

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), Self::Error> {
        self.send_raw(frame)
    }

    fn recv_frame(&mut self, buf: &mut [u8]) -> Result<Option<(usize, u64)>, Self::Error> {
        self.recv_into(buf)
    }
}
