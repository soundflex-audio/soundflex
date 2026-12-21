//! Kernel, eBPF filter, and userspace ring statistics for Linux `AF_XDP`.

/// Compact drop/receive summary mirroring `soundflex_transport_npcap::KernelStats`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelStats {
    pub recv: u64,
    pub drop_kernel: u64,
    pub drop_iface: u64,
}

/// Per-action packet counters recorded inside the XDP eBPF program (aggregated across all CPUs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XdpFilterStats {
    /// SoundGrid (`0x8908` / `0x8100 + 0x8908`) frames redirected to `XSKMAP` (`XDP_REDIRECT`).
    pub sg_redirected: u64,
    /// SoundGrid frames that hit an unbound RX queue and fell back to `XDP_PASS`.
    pub sg_redirect_fallback: u64,
    /// SoundGrid frames dropped by configured SoundGrid sub-filter (self-src / control-only / non-unicast audio).
    pub sg_filtered_drop: u64,
    /// Local unicast IPv4 / ARP / IPv6 frames passed to the Linux network stack (`XDP_PASS`).
    pub unicast_ip_arp_pass: u64,
    /// Unrelated broadcast, mixed-network multicast (Art-Net, NDI, etc.), or stray frames dropped (`XDP_DROP`).
    pub noise_dropped: u64,
    /// Non-SoundGrid frames passed because noise dropping was disabled or broadcast ARP passthrough matched.
    pub other_passed: u64,
}

/// Kernel `SOL_XDP` `XDP_STATISTICS` counters aggregated across all bound queues.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XdpKernelRingStats {
    pub rx_dropped: u64,
    pub rx_invalid_descs: u64,
    pub tx_invalid_descs: u64,
    pub rx_ring_full: u64,
    pub rx_fill_ring_empty_descs: u64,
    pub tx_ring_empty_descs: u64,
}

impl XdpKernelRingStats {
    pub const fn total_rx_drops(&self) -> u64 {
        self.rx_dropped
            + self.rx_invalid_descs
            + self.rx_ring_full
            + self.rx_fill_ring_empty_descs
    }
}

/// Userspace ring & wakeup telemetry tracked by `XdpLink`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserspaceRingStats {
    pub rx_frames: u64,
    pub rx_bytes: u64,
    pub tx_frames: u64,
    pub tx_bytes: u64,
    pub tx_completions: u64,
    pub tx_ring_full_retries: u64,
    pub poll_calls: u64,
    pub poll_wakeups: u64,
    pub tx_kicks: u64,
    pub fill_kicks: u64,
}

/// Combined eBPF, kernel XSK, and userspace ring statistics snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XdpStats {
    pub filter: XdpFilterStats,
    pub kernel: XdpKernelRingStats,
    pub userspace: UserspaceRingStats,
}

impl XdpStats {
    /// Project into the compact [`KernelStats`] view shared with `soundflex-transport-npcap`.
    pub const fn to_kernel_stats(&self) -> KernelStats {
        KernelStats {
            recv: self.userspace.rx_frames,
            drop_kernel: self.kernel.rx_ring_full
                + self.kernel.rx_fill_ring_empty_descs
                + self.kernel.rx_invalid_descs,
            drop_iface: self.kernel.rx_dropped,
        }
    }
}
