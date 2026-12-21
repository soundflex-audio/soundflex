//! eBPF map creation, zero-BTF XDP program loading, and RAII `BPF_LINK_CREATE` / netlink attachment.

use crate::bpf_prog::{
    build_xdp_program, BpfFilterConfig, BpfFilterStatsRaw, XdpMapFds, EBPF_LICENSE,
};
use crate::config::{AttachMethod, AttachMode, AttachPreference};
use crate::error::TransportError;
use crate::stats::XdpFilterStats;
use crate::sys;
use core::mem::size_of;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

/// Active XDP attachment handle guaranteeing clean detachment on `Drop`.
enum XdpAttachment {
    /// Kernel-managed `bpf_link` fd: automatically detached when dropped OR if process dies.
    BpfLink { _fd: OwnedFd },
    /// Legacy netlink `IFLA_XDP` attachment: explicitly detached in `Drop`.
    Netlink {
        ifindex: u32,
        mode_flag: u32,
        prog_fd: RawFd,
    },
}

impl Drop for XdpAttachment {
    fn drop(&mut self) {
        if let Self::Netlink {
            ifindex,
            mode_flag,
            prog_fd,
        } = *self
        {
            // First try atomic expected-fd replace so we never detach another owner's program;
            // fall back to mode-scoped detach if the kernel predates `IFLA_XDP_EXPECTED_FD`.
            let res = sys::netlink_set_xdp(
                ifindex,
                -1,
                mode_flag | sys::XDP_FLAGS_REPLACE,
                Some(prog_fd),
            );
            if res.is_err() {
                let _ = sys::netlink_set_xdp(ifindex, -1, mode_flag, None);
            }
        }
    }
}

/// Loaded zero-BTF SoundGrid XDP eBPF program + its maps (`xsks_map`, `cfg_map`, `stats_map`).
///
/// Field drop order matters: `attachment` drops FIRST (detaching the XDP program from the NIC
/// while `prog_fd` is still open for netlink `IFLA_XDP_EXPECTED_FD` verification), then
/// `prog_fd`, then the three maps.
pub struct LoadedXdpProgram {
    attachment: Option<XdpAttachment>,
    prog_fd: OwnedFd,
    xsks_map: OwnedFd,
    cfg_map: OwnedFd,
    stats_map: OwnedFd,
    num_cpus: usize,
}

impl LoadedXdpProgram {
    pub fn load(max_queues: u32, cfg: &BpfFilterConfig) -> Result<Self, TransportError> {
        let max_entries = max_queues.max(1);
        let xsks_map = sys::bpf_map_create(
            sys::BPF_MAP_TYPE_XSKMAP,
            4,
            4,
            max_entries,
            "sf_xsks",
        )?;
        let cfg_map = sys::bpf_map_create(
            sys::BPF_MAP_TYPE_ARRAY,
            4,
            size_of::<BpfFilterConfig>() as u32,
            1,
            "sf_xdp_cfg",
        )?;
        let stats_map = sys::bpf_map_create(
            sys::BPF_MAP_TYPE_PERCPU_ARRAY,
            4,
            size_of::<BpfFilterStatsRaw>() as u32,
            1,
            "sf_xdp_stats",
        )?;

        // Write initial filter configuration at key 0 before attaching.
        let key0 = 0u32;
        sys::bpf_map_update_elem(
            cfg_map.as_raw_fd(),
            (&key0 as *const u32).cast(),
            (cfg as *const BpfFilterConfig).cast(),
            sys::BPF_ANY,
        )?;

        let insns = build_xdp_program(XdpMapFds {
            xsks_map_fd: xsks_map.as_raw_fd(),
            cfg_map_fd: cfg_map.as_raw_fd(),
            stats_map_fd: stats_map.as_raw_fd(),
        });
        let prog_fd = sys::bpf_prog_load_xdp(&insns, EBPF_LICENSE, "sf_xdp_rx")?;

        Ok(Self {
            attachment: None,
            prog_fd,
            xsks_map,
            cfg_map,
            stats_map,
            num_cpus: sys::num_possible_cpus(),
        })
    }

    /// Attach (or re-attach) the XDP program to `ifindex` in `mode`, preferring `BPF_LINK_CREATE`
    /// and falling back to netlink `IFLA_XDP` if unsupported.
    pub fn attach(
        &mut self,
        ifindex: u32,
        mode: AttachMode,
        preference: AttachPreference,
    ) -> Result<AttachMethod, (i32, TransportError)> {
        // Detach any prior attachment first before switching modes (e.g. Driver -> Skb).
        self.detach();

        let mode_flag = match mode {
            AttachMode::Driver => sys::XDP_FLAGS_DRV_MODE,
            AttachMode::Skb => sys::XDP_FLAGS_SKB_MODE,
        };

        if preference == AttachPreference::Auto {
            match sys::bpf_link_create_xdp(self.prog_fd.as_raw_fd(), ifindex, mode_flag) {
                Ok(link_fd) => {
                    self.attachment = Some(XdpAttachment::BpfLink { _fd: link_fd });
                    return Ok(AttachMethod::BpfLink);
                }
                Err((errno, err)) => {
                    // Only fall back to netlink when BPF_LINK_CREATE itself is unsupported by the
                    // kernel (ENOSYS / EINVAL). Mode rejection (EOPNOTSUPP) or busy (EBUSY/EEXIST)
                    // should be reported directly so the outer fallback chain can switch DRV -> SKB.
                    if errno != sys::ENOSYS && errno != sys::EINVAL {
                        return Err((errno, err));
                    }
                }
            }
        }

        // Netlink `IFLA_XDP` attachment (fallback or explicitly requested).
        sys::netlink_set_xdp(
            ifindex,
            self.prog_fd.as_raw_fd(),
            mode_flag | sys::XDP_FLAGS_UPDATE_IF_NOEXIST,
            None,
        )?;
        self.attachment = Some(XdpAttachment::Netlink {
            ifindex,
            mode_flag,
            prog_fd: self.prog_fd.as_raw_fd(),
        });
        Ok(AttachMethod::Netlink)
    }

    pub fn detach(&mut self) {
        self.attachment = None;
    }

    /// Register `xsk_fd` into `xsks_map[queue_id]`.
    pub fn register_xsk(&self, queue_id: u32, xsk_fd: RawFd) -> Result<(), TransportError> {
        let fd_val = xsk_fd as u32;
        sys::bpf_map_update_elem(
            self.xsks_map.as_raw_fd(),
            (&queue_id as *const u32).cast(),
            (&fd_val as *const u32).cast(),
            sys::BPF_ANY,
        )
    }

    /// Remove `queue_id` from `xsks_map` (best-effort during cleanup/fallback).
    pub fn unregister_xsk(&self, queue_id: u32) {
        let _ = sys::bpf_map_delete_elem(self.xsks_map.as_raw_fd(), (&queue_id as *const u32).cast());
    }

    /// Update the live filter configuration in `cfg_map[0]`.
    pub fn update_config(&self, cfg: &BpfFilterConfig) -> Result<(), TransportError> {
        let key0 = 0u32;
        sys::bpf_map_update_elem(
            self.cfg_map.as_raw_fd(),
            (&key0 as *const u32).cast(),
            (cfg as *const BpfFilterConfig).cast(),
            sys::BPF_ANY,
        )
    }

    /// Read and aggregate per-CPU eBPF filter counters from `stats_map[0]`.
    pub fn read_filter_stats(&self) -> Result<XdpFilterStats, TransportError> {
        let key0 = 0u32;
        let mut per_cpu = vec![BpfFilterStatsRaw::default(); self.num_cpus.max(1)];
        sys::bpf_map_lookup_elem(
            self.stats_map.as_raw_fd(),
            (&key0 as *const u32).cast(),
            per_cpu.as_mut_ptr().cast(),
        )?;
        let mut total = XdpFilterStats::default();
        for entry in &per_cpu {
            entry.accumulate_into(&mut total);
        }
        Ok(total)
    }
}
