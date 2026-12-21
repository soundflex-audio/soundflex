//! Lock-free `AF_XDP` shared-memory rings (`FillRing`, `CompletionRing`, `RxRing`, `TxRing`).
//!
//! Follows the exact memory-ordering contract of Linux `<linux/if_xdp.h>` / `libxdp`:
//! - Producer ring (`FillRing`, `TxRing`):
//!   - Read kernel consumer index with `Acquire`;
//!   - Write descriptors, then publish producer index with `Release`;
//!   - Check `XDP_RING_NEED_WAKEUP` after a `SeqCst` fence to prevent store-load reordering.
//! - Consumer ring (`RxRing`, `CompletionRing`):
//!   - Read kernel producer index with `Acquire`;
//!   - Read descriptors, then publish consumer index with `Release`.

use crate::error::TransportError;
use crate::sys::{self, XdpDesc, XdpRingOffset, XDP_RING_NEED_WAKEUP};
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{fence, AtomicU32, Ordering};
use std::os::fd::RawFd;

/// Common mmap header + pointers shared by all four AF_XDP rings.
struct RawRing<T> {
    map_ptr: *mut u8,
    map_len: usize,
    producer: *const AtomicU32,
    consumer: *const AtomicU32,
    flags: *const AtomicU32,
    ring: *mut T,
    size: u32,
    mask: u32,
    cached_prod: u32,
    cached_cons: u32,
}

unsafe impl<T> Send for RawRing<T> {}

impl<T: Copy> RawRing<T> {
    fn map(
        fd: RawFd,
        pgoff: i64,
        offsets: &XdpRingOffset,
        size: u32,
        is_producer: bool,
    ) -> Result<Self, TransportError> {
        debug_assert!(size.is_power_of_two());
        let map_len = (offsets.desc as usize)
            .checked_add((size as usize) * size_of::<T>())
            .ok_or_else(|| TransportError("XDP ring mmap length overflow".into()))?;
        let map_ptr = sys::mmap_xdp_ring(fd, map_len, pgoff)?;
        unsafe {
            let producer = map_ptr.add(offsets.producer as usize).cast::<AtomicU32>();
            let consumer = map_ptr.add(offsets.consumer as usize).cast::<AtomicU32>();
            let flags = map_ptr.add(offsets.flags as usize).cast::<AtomicU32>();
            let ring = map_ptr.add(offsets.desc as usize).cast::<T>();
            let cached_prod = (*producer).load(Ordering::Acquire);
            // Match libxdp initialization: producer rings cache `consumer + size` as the free horizon.
            let cached_cons = if is_producer {
                (*consumer).load(Ordering::Acquire).wrapping_add(size)
            } else {
                (*consumer).load(Ordering::Acquire)
            };
            Ok(Self {
                map_ptr,
                map_len,
                producer,
                consumer,
                flags,
                ring,
                size,
                mask: size - 1,
                cached_prod,
                cached_cons,
            })
        }
    }

    #[inline]
    fn prod_free(&mut self, nb: u32) -> u32 {
        let free = self.cached_cons.wrapping_sub(self.cached_prod);
        if free >= nb {
            return free;
        }
        let cons = unsafe { (*self.consumer).load(Ordering::Acquire) };
        self.cached_cons = cons.wrapping_add(self.size);
        self.cached_cons.wrapping_sub(self.cached_prod)
    }

    #[inline]
    fn prod_push(&mut self, item: T) -> bool {
        if self.prod_free(1) == 0 {
            return false;
        }
        let idx = self.cached_prod & self.mask;
        unsafe {
            ptr::write(self.ring.add(idx as usize), item);
            self.cached_prod = self.cached_prod.wrapping_add(1);
            (*self.producer).store(self.cached_prod, Ordering::Release);
        }
        true
    }

    #[inline]
    fn prod_push_batch(&mut self, items: &[T]) -> usize {
        if items.is_empty() {
            return 0;
        }
        let want = items.len().min(u32::MAX as usize) as u32;
        let avail = self.prod_free(want).min(want);
        if avail == 0 {
            return 0;
        }
        unsafe {
            for item in &items[..avail as usize] {
                let idx = self.cached_prod & self.mask;
                ptr::write(self.ring.add(idx as usize), *item);
                self.cached_prod = self.cached_prod.wrapping_add(1);
            }
            (*self.producer).store(self.cached_prod, Ordering::Release);
        }
        avail as usize
    }

    #[inline]
    fn needs_wakeup(&self) -> bool {
        // Full memory barrier prevents CPU store-load reordering between publishing `producer`
        // and observing `XDP_RING_NEED_WAKEUP` set by the kernel NAPI thread.
        fence(Ordering::SeqCst);
        let flags = unsafe { (*self.flags).load(Ordering::Relaxed) };
        (flags & XDP_RING_NEED_WAKEUP) != 0
    }

    #[inline]
    fn cons_available(&mut self, nb: u32) -> u32 {
        let mut avail = self.cached_prod.wrapping_sub(self.cached_cons);
        if avail < nb {
            self.cached_prod = unsafe { (*self.producer).load(Ordering::Acquire) };
            avail = self.cached_prod.wrapping_sub(self.cached_cons);
        }
        avail
    }

    #[inline]
    fn cons_pop(&mut self) -> Option<T> {
        if self.cons_available(1) == 0 {
            return None;
        }
        let idx = self.cached_cons & self.mask;
        unsafe {
            let item = ptr::read(self.ring.add(idx as usize));
            self.cached_cons = self.cached_cons.wrapping_add(1);
            (*self.consumer).store(self.cached_cons, Ordering::Release);
            Some(item)
        }
    }

    #[inline]
    fn has_pending_tx(&self) -> bool {
        let cons = unsafe { (*self.consumer).load(Ordering::Acquire) };
        self.cached_prod != cons
    }
}

impl<T> Drop for RawRing<T> {
    fn drop(&mut self) {
        unsafe {
            sys::munmap_region(self.map_ptr, self.map_len);
        }
        self.map_ptr = ptr::null_mut();
        self.map_len = 0;
    }
}

/// Userspace-producer Fill Ring: supplies chunk-aligned UMEM addresses for kernel RX DMA.
pub struct FillRing(RawRing<u64>);

impl FillRing {
    pub fn map(fd: RawFd, offsets: &XdpRingOffset, size: u32) -> Result<Self, TransportError> {
        Ok(Self(RawRing::map(
            fd,
            sys::XDP_UMEM_PGOFF_FILL_RING,
            offsets,
            size,
            true,
        )?))
    }

    #[inline]
    pub fn push(&mut self, addr: u64) -> bool {
        self.0.prod_push(addr)
    }

    #[inline]
    pub fn push_batch(&mut self, addrs: &[u64]) -> usize {
        self.0.prod_push_batch(addrs)
    }

    #[inline]
    pub fn needs_wakeup(&self) -> bool {
        self.0.needs_wakeup()
    }
}

/// Userspace-consumer Completion Ring: reclaims transmitted TX UMEM chunk addresses from kernel.
pub struct CompletionRing(RawRing<u64>);

impl CompletionRing {
    pub fn map(fd: RawFd, offsets: &XdpRingOffset, size: u32) -> Result<Self, TransportError> {
        Ok(Self(RawRing::map(
            fd,
            sys::XDP_UMEM_PGOFF_COMPLETION_RING,
            offsets,
            size,
            false,
        )?))
    }

    #[inline]
    pub fn pop(&mut self) -> Option<u64> {
        self.0.cons_pop()
    }
}

/// Userspace-consumer RX Ring: delivers received packet descriptors `(addr, len, options)`.
pub struct RxRing(RawRing<XdpDesc>);

impl RxRing {
    pub fn map(fd: RawFd, offsets: &XdpRingOffset, size: u32) -> Result<Self, TransportError> {
        Ok(Self(RawRing::map(
            fd,
            sys::XDP_PGOFF_RX_RING,
            offsets,
            size,
            false,
        )?))
    }

    #[inline]
    pub fn pop(&mut self) -> Option<XdpDesc> {
        self.0.cons_pop()
    }
}

/// Userspace-producer TX Ring: submits outbound packet descriptors `(addr, len, options)`.
pub struct TxRing(RawRing<XdpDesc>);

impl TxRing {
    pub fn map(fd: RawFd, offsets: &XdpRingOffset, size: u32) -> Result<Self, TransportError> {
        Ok(Self(RawRing::map(
            fd,
            sys::XDP_PGOFF_TX_RING,
            offsets,
            size,
            true,
        )?))
    }

    #[inline]
    pub fn push(&mut self, desc: XdpDesc) -> bool {
        self.0.prod_push(desc)
    }

    #[inline]
    pub fn has_free(&mut self) -> bool {
        self.0.prod_free(1) > 0
    }

    #[inline]
    pub fn needs_wakeup(&self) -> bool {
        self.0.needs_wakeup()
    }

    #[inline]
    pub fn has_pending(&self) -> bool {
        self.0.has_pending_tx()
    }
}
