//! Unified Linux `/dev/wsgnf` Layer-2 transport (`WsgnfLink`) with automatic backend
//! probing (`openwsgnf.ko` Raw L2 Fast Path -> stock `wsgnf.ko` LegacyCompat fallback).

use crate::abi::{OpenWsgnfCaps, OPENWSGNF_ABI_MAGIC, OPENWSGNF_IOC_GET_CAPS, WSGNF_SHELLINFO_ENTRY_SIZE};
use crate::config::{ActiveBackend, BackendMode, WsgnfConfig};
use crate::error::TransportError;
use crate::fast_path::FastPathBackend;
use crate::legacy_compat::LegacyCompatBackend;
use crate::stats::{KernelStats, WsgnfStats};
use crate::sys;
use soundflex_protocol::eth::Mac;
use soundflex_protocol::transport::FrameTransport;
use std::os::fd::AsRawFd;

/// Zero-copy borrowed Ethernet frame returned by [`WsgnfLink::recv_borrowed`].
pub struct RxFrame<'a> {
    pub data: &'a [u8],
    pub timestamp_us: u64,
}

enum Backend {
    Fast(FastPathBackend),
    Legacy(Box<LegacyCompatBackend>),
}

/// Linux `/dev/wsgnf` Layer-2 transport implementing [`FrameTransport`].
pub struct WsgnfLink {
    iface: String,
    local_mac: Mac,
    backend: Backend,
}

impl WsgnfLink {
    /// Open `/dev/wsgnf` and bind it to `cfg.iface`.
    ///
    /// When `cfg.backend == BackendMode::Auto` (default):
    /// 1. Issues `OPENWSGNF_IOC_GET_CAPS`;
    /// 2. If supported (`magic == OPENWSGNF_ABI_MAGIC`), activates `FastPath` (`openwsgnf.ko`);
    /// 3. If the kernel returns `-EINVAL` or `-ENOTTY` (stock Waves `wsgnf.ko`), smoothly
    ///    falls back to `LegacyCompat`.
    pub fn open(cfg: &WsgnfConfig) -> Result<Self, TransportError> {
        let ifindex = sys::iface_index(&cfg.iface)?;
        let hw_mac = sys::iface_mac(&cfg.iface)?;
        let local_mac = cfg.local_mac.unwrap_or(hw_mac);
        let dev_fd = sys::open_device(&cfg.device_path)?;

        let probe_openwsgnf = || -> Result<bool, TransportError> {
            let mut caps = OpenWsgnfCaps::default();
            match sys::ioctl_ptr(dev_fd.as_raw_fd(), OPENWSGNF_IOC_GET_CAPS, &mut caps) {
                Ok(_) => Ok(caps.magic == OPENWSGNF_ABI_MAGIC),
                Err((errno, _)) if errno == sys::EINVAL || errno == sys::ENOTTY => Ok(false),
                Err((_, e)) => Err(e),
            }
        };

        let (use_fast, is_openwsgnf) = match cfg.backend {
            BackendMode::LegacyCompat => (false, probe_openwsgnf()?),
            BackendMode::FastPath => {
                let mut caps = OpenWsgnfCaps::default();
                sys::ioctl_ptr(dev_fd.as_raw_fd(), OPENWSGNF_IOC_GET_CAPS, &mut caps)
                    .map_err(|(_, e)| {
                        TransportError(format!(
                            "FastPath required, but OPENWSGNF_IOC_GET_CAPS failed: {e}"
                        ))
                    })?;
                if caps.magic != OPENWSGNF_ABI_MAGIC {
                    return Err(TransportError(format!(
                        "unexpected openwsgnf caps magic 0x{:08x}",
                        caps.magic
                    )));
                }
                (true, true)
            }
            BackendMode::Auto => {
                let open = probe_openwsgnf()?;
                (open, open)
            }
        };

        let backend = if use_fast {
            Backend::Fast(FastPathBackend::init(dev_fd, ifindex, local_mac, cfg)?)
        } else {
            Backend::Legacy(Box::new(LegacyCompatBackend::init(
                dev_fd,
                ifindex,
                local_mac,
                cfg,
                is_openwsgnf,
            )?))
        };

        Ok(Self {
            iface: cfg.iface.clone(),
            local_mac,
            backend,
        })
    }

    pub fn active_backend(&self) -> ActiveBackend {
        match &self.backend {
            Backend::Fast(b) => b.active_backend(),
            Backend::Legacy(_) => ActiveBackend::LegacyCompat,
        }
    }

    pub fn iface(&self) -> &str {
        &self.iface
    }

    pub fn local_mac(&self) -> Mac {
        self.local_mac
    }

    pub fn iface_flags(&self) -> Result<u32, TransportError> {
        sys::iface_flags(&self.iface)
    }

    pub fn is_promisc(&self) -> Result<bool, TransportError> {
        Ok((self.iface_flags()? & sys::IFF_PROMISC) != 0)
    }

    pub fn timeout_ms(&self) -> i32 {
        match &self.backend {
            Backend::Fast(b) => b.timeout_ms(),
            Backend::Legacy(b) => b.timeout_ms(),
        }
    }

    pub fn set_timeout_ms(&mut self, timeout_ms: i32) {
        match &mut self.backend {
            Backend::Fast(b) => b.set_timeout_ms(timeout_ms),
            Backend::Legacy(b) => b.set_timeout_ms(timeout_ms),
        }
    }

    /// Zero-copy borrowed receive (`FastPath` borrows directly from the mmap'd RX ring slot;
    /// `LegacyCompat` borrows from its internal control/audio staging buffer).
    pub fn recv_borrowed(&mut self) -> Result<Option<RxFrame<'_>>, TransportError> {
        match &mut self.backend {
            Backend::Fast(b) => b.recv_borrowed(),
            Backend::Legacy(b) => b.recv_borrowed(),
        }
    }

    pub fn recv_into(&mut self, dst: &mut [u8]) -> Result<Option<(usize, u64)>, TransportError> {
        let out = self.recv_borrowed()?.map(|frame| {
            let len = frame.data.len().min(dst.len());
            dst[..len].copy_from_slice(&frame.data[..len]);
            (len, frame.timestamp_us)
        });
        if let Backend::Fast(b) = &mut self.backend {
            b.release_rx();
        }
        Ok(out)
    }

    /// Queue a frame in `FastPath` TX ring without kicking yet (for explicit batch flush),
    /// or send immediately in `LegacyCompat`.
    pub fn queue_tx(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        match &mut self.backend {
            Backend::Fast(b) => b.queue_tx(frame),
            Backend::Legacy(b) => b.send_raw(frame),
        }
    }

    /// Flush queued TX frames in a single batch `OPENWSGNF_IOC_TX_KICK` (no-op in `LegacyCompat`).
    pub fn flush_tx(&mut self) -> Result<(), TransportError> {
        match &mut self.backend {
            Backend::Fast(b) => b.flush_tx(),
            Backend::Legacy(_) => Ok(()),
        }
    }

    pub fn send_raw(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        match &mut self.backend {
            Backend::Fast(b) => b.send_raw(frame),
            Backend::Legacy(b) => b.send_raw(frame),
        }
    }

    pub fn wsgnf_stats(&self) -> WsgnfStats {
        match &self.backend {
            Backend::Fast(b) => WsgnfStats {
                fast: Some(b.fast_stats()),
                legacy: None,
                userspace: b.userspace_stats(),
            },
            Backend::Legacy(b) => WsgnfStats {
                fast: None,
                legacy: Some(b.legacy_stats()),
                userspace: b.userspace_stats(),
            },
        }
    }

    pub fn kernel_stats(&self) -> Option<KernelStats> {
        Some(self.wsgnf_stats().to_kernel_stats())
    }

    /// In `LegacyCompat` mode, returns `(shellinfo_write_idx, latest_36_bytes)` from the
    /// 4-slot kernel `shellinfo_ring`.
    pub fn latest_shellinfo(&self) -> Option<(u8, [u8; WSGNF_SHELLINFO_ENTRY_SIZE])> {
        match &self.backend {
            Backend::Fast(_) => None,
            Backend::Legacy(b) => Some(b.latest_shellinfo()),
        }
    }
}

impl FrameTransport for WsgnfLink {
    type Error = TransportError;

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), Self::Error> {
        self.send_raw(frame)
    }

    fn recv_frame(&mut self, buf: &mut [u8]) -> Result<Option<(usize, u64)>, Self::Error> {
        self.recv_into(buf)
    }
}
