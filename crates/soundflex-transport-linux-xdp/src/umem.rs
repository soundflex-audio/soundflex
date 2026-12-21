//! Page-aligned (4096 B) UMEM allocation and disjoint RX/TX frame pools.

use crate::config::{RingConfig, UMEM_CHUNK_SIZE};
use crate::error::TransportError;
use crate::sys;
use core::slice;

/// Page-aligned anonymous UMEM backing memory for one `AF_XDP` queue.
///
/// Chunks `[0 .. rx_frames)` are dedicated to the RX / Fill rings, and chunks
/// `[rx_frames .. rx_frames + tx_frames)` are dedicated to the TX / Completion rings,
/// preventing RX bursts from ever starving TX or vice versa.
pub struct UmemRegion {
    base: *mut u8,
    len: usize,
    chunk_size: u32,
    rx_frames: u32,
    tx_frames: u32,
}

// UMEM memory is owned exclusively by its `XskQueue` / `XdpLink` (no shared `&` mutation).
unsafe impl Send for UmemRegion {}

impl UmemRegion {
    pub fn allocate(ring: &RingConfig) -> Result<Self, TransportError> {
        let len = ring.umem_bytes();
        let base = sys::mmap_anon_pages(len)?;
        debug_assert_eq!((base as usize) % (UMEM_CHUNK_SIZE as usize), 0);
        Ok(Self {
            base,
            len,
            chunk_size: UMEM_CHUNK_SIZE,
            rx_frames: ring.rx_frames,
            tx_frames: ring.tx_frames,
        })
    }

    #[inline]
    pub fn as_u64(&self) -> u64 {
        self.base as usize as u64
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Chunk-aligned UMEM offset for RX chunk `idx` (`0 <= idx < rx_frames`).
    #[inline]
    pub fn rx_chunk_addr(&self, idx: u32) -> u64 {
        debug_assert!(idx < self.rx_frames);
        (idx as u64) * (self.chunk_size as u64)
    }

    /// Chunk-aligned UMEM offset for TX chunk `idx` (`0 <= idx < tx_frames`).
    #[inline]
    pub fn tx_chunk_addr(&self, idx: u32) -> u64 {
        debug_assert!(idx < self.tx_frames);
        ((self.rx_frames + idx) as u64) * (self.chunk_size as u64)
    }

    /// Mask an RX descriptor address (which includes kernel headroom) back to its chunk base.
    #[inline]
    pub fn align_chunk_addr(&self, addr: u64) -> u64 {
        addr & !((self.chunk_size as u64) - 1)
    }

    /// Borrow an RX packet slice inside UMEM after bounds-checking `addr + len <= self.len`.
    ///
    /// # Safety
    /// Caller must ensure the kernel is not concurrently DMA-writing to `[addr .. addr + len)`
    /// (i.e. the chunk was popped from the RX ring and has not yet been returned to the Fill ring).
    #[inline]
    pub unsafe fn rx_slice(&self, addr: u64, len: usize) -> Result<&[u8], TransportError> {
        let start = usize::try_from(addr)
            .map_err(|_| TransportError("RX descriptor address overflow".into()))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| TransportError("RX descriptor length overflow".into()))?;
        if end > self.len {
            return Err(TransportError(format!(
                "RX descriptor out of UMEM bounds (addr={addr}, len={len}, umem={})",
                self.len
            )));
        }
        Ok(slice::from_raw_parts(self.base.add(start), len))
    }

    /// Copy an outbound Ethernet frame into a free TX chunk at `chunk_addr`.
    ///
    /// # Safety
    /// Caller must ensure `chunk_addr` is currently owned by userspace (not in-flight in the TX ring).
    #[inline]
    pub unsafe fn write_tx_frame(&self, chunk_addr: u64, frame: &[u8]) -> Result<(), TransportError> {
        let start = usize::try_from(chunk_addr)
            .map_err(|_| TransportError("TX chunk address overflow".into()))?;
        let end = start
            .checked_add(frame.len())
            .ok_or_else(|| TransportError("TX frame length overflow".into()))?;
        if frame.len() > (self.chunk_size as usize) || end > self.len {
            return Err(TransportError(format!(
                "TX frame length {} exceeds chunk capacity {}",
                frame.len(),
                self.chunk_size
            )));
        }
        core::ptr::copy_nonoverlapping(frame.as_ptr(), self.base.add(start), frame.len());
        Ok(())
    }
}

impl Drop for UmemRegion {
    fn drop(&mut self) {
        unsafe {
            sys::munmap_region(self.base, self.len);
        }
        self.base = core::ptr::null_mut();
        self.len = 0;
    }
}
