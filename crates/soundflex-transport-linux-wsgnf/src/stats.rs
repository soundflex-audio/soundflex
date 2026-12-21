//! Kernel, Fast Path, Legacy, and userspace statistics for Linux `/dev/wsgnf`.

use crate::abi::{OpenWsgnfFastStatsRaw, WsgnfStatsRaw};

/// Compact drop/receive summary matching `soundflex-transport-npcap` & `soundflex-transport-linux-xdp`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelStats {
    pub recv: u64,
    pub drop_kernel: u64,
    pub drop_iface: u64,
}

/// Userspace ring & wakeup telemetry tracked by `WsgnfLink`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserspaceStats {
    pub rx_frames: u64,
    pub rx_bytes: u64,
    pub tx_frames: u64,
    pub tx_bytes: u64,
    pub poll_calls: u64,
    pub poll_wakeups: u64,
    pub tx_kicks: u64,
    pub ctrl_rx_frames: u64,
    pub ctrl_tx_frames: u64,
}

/// Combined statistics snapshot for either `FastPath` or `LegacyCompat` backend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WsgnfStats {
    pub fast: Option<OpenWsgnfFastStatsRaw>,
    pub legacy: Option<WsgnfStatsRaw>,
    pub userspace: UserspaceStats,
}

impl WsgnfStats {
    pub const fn to_kernel_stats(&self) -> KernelStats {
        if let Some(f) = self.fast {
            KernelStats {
                recv: f.rx_enqueued,
                drop_kernel: f.rx_ring_full_drops,
                drop_iface: 0,
            }
        } else if let Some(l) = self.legacy {
            KernelStats {
                recv: l.audio_rx_frames + self.userspace.ctrl_rx_frames,
                drop_kernel: l.rx_queue_full + l.rx_lag_recover,
                drop_iface: 0,
            }
        } else {
            KernelStats {
                recv: self.userspace.rx_frames,
                drop_kernel: 0,
                drop_iface: 0,
            }
        }
    }
}
