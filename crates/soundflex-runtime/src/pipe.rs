//! Lock-free duplex SPSC audio pipe implementing `AudioStage`.
//!
//! Decouples the real-time SoundGrid NIC/datapath thread from arbitrary upper-layer audio
//! processing (large-block audio plugins, heavy DSP, AI pipelines, capture, or GUI threads)
//! without modifying the single-thread [`crate::run_datapath_loop`] hot loop:
//!
//! - The NIC thread never blocks on upper-layer compute or locks, keeping packet pacing well
//!   within SoundGrid Mode 0 (`fpp = 8`, `0.83 ms` jitter buffer) tolerances.
//! - Provides an exact constant pipeline latency of `2 * block_size` samples (1 block accumulating
//!   RX + 1 full block compute budget for the upper layer) for any `fpp >= 1`, including
//!   non-dividing or dynamic packet sizes.
//! - Propagates timeline resets and sample-rate changes via a monotonic `epoch` counter; stale TX
//!   blocks from previous epochs are dropped automatically, and TX underruns cleanly emit silence
//!   while keeping the SoundGrid clock and stream alive.
//! - Finite `f32` samples remain bit-transparent; only non-finite (`NaN`/`Inf`) samples are zeroed.

use soundflex_protocol::datapath::{AudioStage, StageResult, MAX_CHANNELS, MAX_FPP};
use std::cell::UnsafeCell;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Configuration for creating a lock-free duplex (or RX-only) [`AudioPipe`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioPipeConfig {
    /// Number of planar channels exchanged through the pipe (`1..=MAX_CHANNELS`).
    pub channels: usize,
    /// Fixed block size delivered to and accepted from the upper-layer endpoint (`>= 1`).
    pub block_size: usize,
    /// Queue depth in blocks for each active direction (`>= 2`, rounded up to a power of two).
    pub queue_blocks: usize,
    /// When `true`, disables the TX ring and TX priming/popping (zero TX memory, zero TX
    /// underruns) for unidirectional RX consumers such as recorders or analyzers.
    pub rx_only: bool,
}

impl AudioPipeConfig {
    pub const fn new(channels: usize, block_size: usize) -> Self {
        Self {
            channels,
            block_size,
            queue_blocks: 4,
            rx_only: false,
        }
    }

    pub const fn with_queue_blocks(mut self, queue_blocks: usize) -> Self {
        self.queue_blocks = queue_blocks;
        self
    }

    pub const fn with_rx_only(mut self, rx_only: bool) -> Self {
        self.rx_only = rx_only;
        self
    }
}

/// Error returned when creating or misusing an [`AudioPipe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioPipeError {
    InvalidArgument(&'static str),
}

impl fmt::Display for AudioPipeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for AudioPipeError {}

/// Pre-allocated planar `f32` audio block exchanged across [`AudioPipeEndpoint`].
#[derive(Clone, Debug)]
pub struct AudioBlock {
    pub epoch: u64,
    pub sample_rate: u32,
    pub start_st: i64,
    channels: usize,
    frames: usize,
    data: Vec<f32>,
}

impl AudioBlock {
    pub fn new(channels: usize, frames: usize) -> Self {
        Self {
            epoch: 0,
            sample_rate: 0,
            start_st: 0,
            channels,
            frames,
            data: vec![0.0f32; channels * frames],
        }
    }

    pub const fn channels(&self) -> usize {
        self.channels
    }

    pub const fn frames(&self) -> usize {
        self.frames
    }

    pub fn channel(&self, ch: usize) -> &[f32] {
        let base = ch * self.frames;
        &self.data[base..base + self.frames]
    }

    pub fn channel_mut(&mut self, ch: usize) -> &mut [f32] {
        let base = ch * self.frames;
        &mut self.data[base..base + self.frames]
    }

    pub fn fill_zero(&mut self) {
        self.data.fill(0.0);
    }

    /// Copy metadata and sample data from another block with identical geometry.
    pub fn copy_from(&mut self, other: &Self) {
        assert_eq!(self.channels, other.channels);
        assert_eq!(self.frames, other.frames);
        self.epoch = other.epoch;
        self.sample_rate = other.sample_rate;
        self.start_st = other.start_st;
        self.data.copy_from_slice(&other.data);
    }

    /// Pass planar immutable channel slices (`&[&[f32]]`) to `f` with zero heap allocation
    /// for `channels <= MAX_CHANNELS`.
    pub fn with_planar_ref<R>(&self, f: impl FnOnce(&[&[f32]]) -> R) -> R {
        if self.channels <= MAX_CHANNELS {
            let mut refs: [&[f32]; MAX_CHANNELS] = [&[]; MAX_CHANNELS];
            for (ch, slot) in refs.iter_mut().take(self.channels).enumerate() {
                let base = ch * self.frames;
                *slot = &self.data[base..base + self.frames];
            }
            f(&refs[..self.channels])
        } else {
            let refs: Vec<&[f32]> = (0..self.channels).map(|ch| self.channel(ch)).collect();
            f(&refs)
        }
    }

    /// Pass planar mutable channel slices (`&mut [&mut [f32]]`) to `f` with zero heap allocation
    /// for `channels <= MAX_CHANNELS`.
    pub fn with_planar_mut<R>(&mut self, f: impl FnOnce(&mut [&mut [f32]]) -> R) -> R {
        if self.channels <= MAX_CHANNELS {
            let mut refs: [&mut [f32]; MAX_CHANNELS] = core::array::from_fn(|_| &mut [][..]);
            for (slot, chunk) in refs
                .iter_mut()
                .take(self.channels)
                .zip(self.data.chunks_exact_mut(self.frames))
            {
                *slot = chunk;
            }
            f(&mut refs[..self.channels])
        } else {
            let mut refs: Vec<&mut [f32]> = self.data.chunks_exact_mut(self.frames).collect();
            f(&mut refs)
        }
    }
}

/// Snapshot of lock-free [`AudioPipe`] counters and current stream state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioPipeStats {
    pub rx_pushed: u64,
    pub rx_overruns: u64,
    pub tx_popped: u64,
    pub tx_underruns: u64,
    pub tx_stale_dropped: u64,
    pub epoch: u64,
    pub sample_rate: u32,
    pub stage_closed: bool,
}

#[repr(align(64))]
struct CachePadded<T>(T);

struct PipeSlot {
    epoch: u64,
    sample_rate: u32,
    start_st: i64,
    data: Vec<f32>,
}

impl PipeSlot {
    fn new(samples: usize) -> Self {
        Self {
            epoch: 0,
            sample_rate: 0,
            start_st: 0,
            data: vec![0.0f32; samples],
        }
    }
}

/// Minimal pre-allocated single-producer single-consumer ring buffer.
///
/// Safety invariant: each `SpscRing` instance inside [`SharedPipe`] is written by exactly one
/// endpoint (`push_with`) and read by exactly one endpoint (`pop_with`), enforced statically by
/// splitting ownership into a unique `(AudioPipeStage, AudioPipeEndpoint)` pair.
struct SpscRing {
    slots: Box<[UnsafeCell<PipeSlot>]>,
    mask: usize,
    cap: u64,
    write_idx: CachePadded<AtomicU64>,
    read_idx: CachePadded<AtomicU64>,
}

// Safety: SPSC access guarantees at most one thread touches a given slot at a time, synchronized
// via Acquire/Release operations on `write_idx` and `read_idx`.
unsafe impl Sync for SpscRing {}

impl SpscRing {
    fn new(queue_blocks: usize, samples_per_block: usize) -> Self {
        let cap = queue_blocks.next_power_of_two().max(2);
        let slots: Vec<UnsafeCell<PipeSlot>> = (0..cap)
            .map(|_| UnsafeCell::new(PipeSlot::new(samples_per_block)))
            .collect();
        Self {
            slots: slots.into_boxed_slice(),
            mask: cap - 1,
            cap: cap as u64,
            write_idx: CachePadded(AtomicU64::new(0)),
            read_idx: CachePadded(AtomicU64::new(0)),
        }
    }

    #[inline]
    fn push_with(&self, fill: impl FnOnce(&mut PipeSlot)) -> bool {
        let w = self.write_idx.0.load(Ordering::Relaxed);
        let r = self.read_idx.0.load(Ordering::Acquire);
        if w.wrapping_sub(r) >= self.cap {
            return false;
        }
        let idx = (w as usize) & self.mask;
        // Safety: `w - r < cap` ensures the sole consumer cannot access `slots[idx]` until we
        // publish `w + 1` with `Ordering::Release`.
        let slot = unsafe { &mut *self.slots[idx].get() };
        fill(slot);
        self.write_idx.0.store(w.wrapping_add(1), Ordering::Release);
        true
    }

    #[inline]
    fn pop_with<R>(&self, read: impl FnOnce(&PipeSlot) -> R) -> Option<R> {
        let r = self.read_idx.0.load(Ordering::Relaxed);
        let w = self.write_idx.0.load(Ordering::Acquire);
        if r == w {
            return None;
        }
        let idx = (r as usize) & self.mask;
        // Safety: `r < w` (loaded with Acquire) ensures the sole producer finished writing
        // `slots[idx]` and will not overwrite it until we publish `r + 1` with `Ordering::Release`.
        let slot = unsafe { &*self.slots[idx].get() };
        let out = read(slot);
        self.read_idx.0.store(r.wrapping_add(1), Ordering::Release);
        Some(out)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        let r = self.read_idx.0.load(Ordering::Acquire);
        let w = self.write_idx.0.load(Ordering::Acquire);
        r == w
    }
}

struct SharedPipe {
    channels: usize,
    block_size: usize,
    rx_only: bool,
    rx: SpscRing,
    tx: Option<SpscRing>,
    epoch: AtomicU64,
    sample_rate: AtomicU32,
    stage_closed: AtomicBool,
    rx_pushed: AtomicU64,
    rx_overruns: AtomicU64,
    tx_popped: AtomicU64,
    tx_underruns: AtomicU64,
    tx_stale_dropped: AtomicU64,
    waiter_waiting: AtomicBool,
    wake_mu: Mutex<()>,
    wake_cv: Condvar,
}

impl SharedPipe {
    #[inline]
    fn notify_rx_nonblocking(&self) {
        if self.waiter_waiting.load(Ordering::SeqCst) {
            if let Ok(_guard) = self.wake_mu.try_lock() {
                self.wake_cv.notify_one();
            }
        }
    }

    fn stats(&self) -> AudioPipeStats {
        AudioPipeStats {
            rx_pushed: self.rx_pushed.load(Ordering::Relaxed),
            rx_overruns: self.rx_overruns.load(Ordering::Relaxed),
            tx_popped: self.tx_popped.load(Ordering::Relaxed),
            tx_underruns: self.tx_underruns.load(Ordering::Relaxed),
            tx_stale_dropped: self.tx_stale_dropped.load(Ordering::Relaxed),
            epoch: self.epoch.load(Ordering::Acquire),
            sample_rate: self.sample_rate.load(Ordering::Acquire),
            stage_closed: self.stage_closed.load(Ordering::Acquire),
        }
    }
}

/// Factory for creating a linked `(AudioPipeStage, AudioPipeEndpoint)` pair.
pub struct AudioPipe;

impl AudioPipe {
    pub fn new(config: AudioPipeConfig) -> Result<(AudioPipeStage, AudioPipeEndpoint), AudioPipeError> {
        if config.channels == 0 || config.channels > MAX_CHANNELS {
            return Err(AudioPipeError::InvalidArgument(
                "AudioPipe channels must be in 1..=MAX_CHANNELS",
            ));
        }
        if config.block_size == 0 {
            return Err(AudioPipeError::InvalidArgument(
                "AudioPipe block_size must be >= 1",
            ));
        }
        if config.queue_blocks < 2 {
            return Err(AudioPipeError::InvalidArgument(
                "AudioPipe queue_blocks must be >= 2",
            ));
        }
        let samples_per_block = config
            .channels
            .checked_mul(config.block_size)
            .ok_or(AudioPipeError::InvalidArgument(
                "AudioPipe channel * block_size overflow",
            ))?;
        let prime_samples = if config.rx_only {
            0
        } else {
            config
                .block_size
                .checked_mul(2)
                .ok_or(AudioPipeError::InvalidArgument(
                    "AudioPipe block_size * 2 overflow",
                ))?
        };

        let shared = Arc::new(SharedPipe {
            channels: config.channels,
            block_size: config.block_size,
            rx_only: config.rx_only,
            rx: SpscRing::new(config.queue_blocks, samples_per_block),
            tx: (!config.rx_only).then(|| SpscRing::new(config.queue_blocks, samples_per_block)),
            epoch: AtomicU64::new(1),
            sample_rate: AtomicU32::new(0),
            stage_closed: AtomicBool::new(false),
            rx_pushed: AtomicU64::new(0),
            rx_overruns: AtomicU64::new(0),
            tx_popped: AtomicU64::new(0),
            tx_underruns: AtomicU64::new(0),
            tx_stale_dropped: AtomicU64::new(0),
            waiter_waiting: AtomicBool::new(false),
            wake_mu: Mutex::new(()),
            wake_cv: Condvar::new(),
        });

        let stage = AudioPipeStage {
            shared: Arc::clone(&shared),
            channels: config.channels,
            block_size: config.block_size,
            rx_only: config.rx_only,
            epoch: 1,
            sample_rate: 0,
            rx_accum: vec![0.0f32; samples_per_block],
            rx_accum_len: 0,
            rx_block_start_st: 0,
            tx_cur: if config.rx_only {
                Vec::new()
            } else {
                vec![0.0f32; samples_per_block]
            },
            tx_cur_pos: 0,
            tx_cur_len: 0,
            prime_remaining: prime_samples,
        };

        let endpoint = AudioPipeEndpoint { shared };
        Ok((stage, endpoint))
    }
}

/// Real-time NIC-thread side of [`AudioPipe`]. Implements `AudioStage` with zero heap allocation
/// and zero blocking locks.
pub struct AudioPipeStage {
    shared: Arc<SharedPipe>,
    channels: usize,
    block_size: usize,
    rx_only: bool,
    epoch: u64,
    sample_rate: u32,
    rx_accum: Vec<f32>,
    rx_accum_len: usize,
    rx_block_start_st: i64,
    tx_cur: Vec<f32>,
    tx_cur_pos: usize,
    tx_cur_len: usize,
    prime_remaining: usize,
}

impl AudioPipeStage {
    pub const fn channels(&self) -> usize {
        self.channels
    }

    pub const fn block_size(&self) -> usize {
        self.block_size
    }

    pub const fn is_rx_only(&self) -> bool {
        self.rx_only
    }

    /// Current monotonic epoch attached to outgoing RX [`AudioBlock`]s.
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Exact steady-state pipeline latency introduced by the pipe (`block_size` in RX-only mode,
    /// `2 * block_size` in full-duplex mode).
    pub const fn latency_samples(&self) -> usize {
        if self.rx_only {
            self.block_size
        } else {
            self.block_size * 2
        }
    }

    pub fn stats(&self) -> AudioPipeStats {
        self.shared.stats()
    }

    fn reset_local_pipeline(&mut self, bump_epoch: bool) {
        if bump_epoch {
            self.epoch = self.epoch.wrapping_add(1).max(1);
            self.shared.epoch.store(self.epoch, Ordering::Release);
        }
        self.rx_accum.fill(0.0);
        self.rx_accum_len = 0;
        self.rx_block_start_st = 0;
        if !self.rx_only {
            self.tx_cur.fill(0.0);
            self.tx_cur_pos = 0;
            self.tx_cur_len = 0;
            self.prime_remaining = self.block_size * 2;
        }
    }

    fn pop_next_tx_block(&mut self) {
        let Some(ref tx_ring) = self.shared.tx else {
            return;
        };
        loop {
            let popped = tx_ring.pop_with(|slot| {
                if slot.epoch != self.epoch {
                    return false;
                }
                // Copy samples with bit-transparent finite passthrough and non-finite -> 0.0.
                for (dst, &s) in self.tx_cur.iter_mut().zip(slot.data.iter()) {
                    *dst = if s.is_finite() { s } else { 0.0 };
                }
                true
            });
            match popped {
                Some(true) => {
                    self.shared.tx_popped.fetch_add(1, Ordering::Relaxed);
                    self.tx_cur_pos = 0;
                    self.tx_cur_len = self.block_size;
                    return;
                }
                Some(false) => {
                    self.shared.tx_stale_dropped.fetch_add(1, Ordering::Relaxed);
                }
                None => {
                    self.tx_cur.fill(0.0);
                    self.shared.tx_underruns.fetch_add(1, Ordering::Relaxed);
                    self.tx_cur_pos = 0;
                    self.tx_cur_len = self.block_size;
                    return;
                }
            }
        }
    }
}

impl Drop for AudioPipeStage {
    fn drop(&mut self) {
        self.shared.stage_closed.store(true, Ordering::SeqCst);
        if let Ok(_guard) = self.shared.wake_mu.lock() {
            self.shared.wake_cv.notify_one();
        }
    }
}

impl AudioStage for AudioPipeStage {
    fn on_reset(&mut self) {
        self.reset_local_pipeline(true);
    }

    fn on_sample_rate(&mut self, rate: u32) -> bool {
        if rate == 0 {
            return false;
        }
        let changed = self.sample_rate != 0 && self.sample_rate != rate;
        self.sample_rate = rate;
        self.shared.sample_rate.store(rate, Ordering::Release);
        if changed {
            self.reset_local_pipeline(true);
        }
        true
    }

    fn process(
        &mut self,
        start_st: i64,
        frames: usize,
        input: &[[f32; MAX_FPP]],
        output: &mut [[f32; MAX_FPP]],
    ) -> StageResult {
        if input.len() < self.channels || output.len() < self.channels {
            return StageResult { processed: false };
        }
        if frames == 0 {
            return StageResult { processed: true };
        }

        let mut offset = 0usize;
        while offset < frames {
            let chunk = (frames - offset).min(self.block_size - self.rx_accum_len);
            if self.rx_accum_len == 0 {
                self.rx_block_start_st = start_st + offset as i64;
            }
            for (ch, in_row) in input.iter().take(self.channels).enumerate() {
                let dst_base = ch * self.block_size + self.rx_accum_len;
                self.rx_accum[dst_base..dst_base + chunk]
                    .copy_from_slice(&in_row[offset..offset + chunk]);
            }
            self.rx_accum_len += chunk;

            if self.rx_accum_len == self.block_size {
                self.rx_accum_len = 0;
                let epoch = self.epoch;
                let sr = self.sample_rate;
                let blk_st = self.rx_block_start_st;
                let pushed = self.shared.rx.push_with(|slot| {
                    slot.epoch = epoch;
                    slot.sample_rate = sr;
                    slot.start_st = blk_st;
                    slot.data.copy_from_slice(&self.rx_accum);
                });
                if pushed {
                    self.shared.rx_pushed.fetch_add(1, Ordering::Relaxed);
                    self.shared.notify_rx_nonblocking();
                } else {
                    self.shared.rx_overruns.fetch_add(1, Ordering::Relaxed);
                }
            }

            if self.rx_only {
                for out_row in output.iter_mut().take(self.channels) {
                    out_row[offset..offset + chunk].fill(0.0);
                }
            } else {
                let mut out_off = 0usize;
                while out_off < chunk {
                    if self.prime_remaining > 0 {
                        let n = (chunk - out_off).min(self.prime_remaining);
                        for out_row in output.iter_mut().take(self.channels) {
                            out_row[offset + out_off..offset + out_off + n].fill(0.0);
                        }
                        self.prime_remaining -= n;
                        out_off += n;
                    } else {
                        if self.tx_cur_pos == self.tx_cur_len {
                            self.pop_next_tx_block();
                        }
                        let n = (chunk - out_off).min(self.tx_cur_len - self.tx_cur_pos);
                        for (ch, out_row) in output.iter_mut().take(self.channels).enumerate() {
                            let src_base = ch * self.block_size + self.tx_cur_pos;
                            out_row[offset + out_off..offset + out_off + n]
                                .copy_from_slice(&self.tx_cur[src_base..src_base + n]);
                        }
                        self.tx_cur_pos += n;
                        out_off += n;
                    }
                }
            }

            offset += chunk;
        }

        StageResult { processed: true }
    }
}

/// Upper-layer endpoint of [`AudioPipe`]. Safe to move to any processing, plugin, AI, or UI
/// thread to receive RX blocks and submit processed TX blocks.
pub struct AudioPipeEndpoint {
    shared: Arc<SharedPipe>,
}

impl AudioPipeEndpoint {
    pub fn channels(&self) -> usize {
        self.shared.channels
    }

    pub fn block_size(&self) -> usize {
        self.shared.block_size
    }

    pub fn is_rx_only(&self) -> bool {
        self.shared.rx_only
    }

    /// Exact steady-state pipeline latency introduced by the pipe (`block_size` in RX-only mode,
    /// `2 * block_size` in full-duplex mode).
    pub fn latency_samples(&self) -> usize {
        if self.shared.rx_only {
            self.shared.block_size
        } else {
            self.shared.block_size * 2
        }
    }

    /// Allocate a matching [`AudioBlock`] buffer for reuse in zero-allocation upper-layer loops.
    pub fn alloc_block(&self) -> AudioBlock {
        AudioBlock::new(self.shared.channels, self.shared.block_size)
    }

    pub fn stats(&self) -> AudioPipeStats {
        self.shared.stats()
    }

    pub fn is_closed(&self) -> bool {
        self.shared.stage_closed.load(Ordering::Acquire)
    }

    /// Non-blocking receive of the next accumulated RX block into `dst`.
    ///
    /// Panics if `dst` geometry does not match `(channels, block_size)`.
    pub fn try_recv_block(&mut self, dst: &mut AudioBlock) -> bool {
        assert_eq!(dst.channels, self.shared.channels);
        assert_eq!(dst.frames, self.shared.block_size);
        self.shared
            .rx
            .pop_with(|slot| {
                dst.epoch = slot.epoch;
                dst.sample_rate = slot.sample_rate;
                dst.start_st = slot.start_st;
                dst.data.copy_from_slice(&slot.data);
            })
            .is_some()
    }

    /// Wait up to `timeout` for the next RX block, returning `false` on timeout or when the
    /// [`AudioPipeStage`] has been dropped and all pending RX blocks have been drained.
    pub fn recv_block_timeout(&mut self, dst: &mut AudioBlock, timeout: Duration) -> bool {
        if self.try_recv_block(dst) {
            return true;
        }
        if self.is_closed() {
            return self.try_recv_block(dst);
        }
        if timeout.is_zero() {
            return false;
        }

        let deadline = Instant::now() + timeout;
        loop {
            let guard = self
                .shared
                .wake_mu
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.shared.waiter_waiting.store(true, Ordering::SeqCst);

            if !self.shared.rx.is_empty() {
                self.shared.waiter_waiting.store(false, Ordering::Release);
                drop(guard);
                if self.try_recv_block(dst) {
                    return true;
                }
                continue;
            }
            if self.is_closed() {
                self.shared.waiter_waiting.store(false, Ordering::Release);
                drop(guard);
                return self.try_recv_block(dst);
            }

            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                self.shared.waiter_waiting.store(false, Ordering::Release);
                return false;
            }
            // Cap individual wait steps to 1 ms as a safety net for the rare case where the RT
            // thread's `try_lock()` collided with our entry into `wait_timeout`.
            let step = rem.min(Duration::from_millis(1));
            let (guard, _) = self
                .shared
                .wake_cv
                .wait_timeout(guard, step)
                .unwrap_or_else(|e| e.into_inner());
            self.shared.waiter_waiting.store(false, Ordering::Release);
            drop(guard);

            if self.try_recv_block(dst) {
                return true;
            }
        }
    }

    /// Non-blocking submission of a processed TX block. Returns `false` if the TX ring is full
    /// or if the pipe was configured with `rx_only = true`.
    ///
    /// Panics if `src` geometry does not match `(channels, block_size)`.
    pub fn try_send_block(&mut self, src: &AudioBlock) -> bool {
        assert_eq!(src.channels, self.shared.channels);
        assert_eq!(src.frames, self.shared.block_size);
        let Some(ref tx_ring) = self.shared.tx else {
            return false;
        };
        tx_ring.push_with(|slot| {
            slot.epoch = src.epoch;
            slot.sample_rate = src.sample_rate;
            slot.start_st = src.start_st;
            slot.data.copy_from_slice(&src.data);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_inline_roundtrip(fpp: usize, block_size: usize, total_frames: usize) {
        let (mut stage, mut ep) = AudioPipe::new(AudioPipeConfig::new(2, block_size)).unwrap();
        assert_eq!(stage.latency_samples(), block_size * 2);
        assert_eq!(ep.latency_samples(), block_size * 2);
        assert!(stage.on_sample_rate(48_000));

        let in_l: Vec<f32> = (0..total_frames)
            .map(|i| (i as f32) * 0.002 + 1.75) // > 1.0 verifies bit transparency
            .collect();
        let in_r: Vec<f32> = (0..total_frames)
            .map(|i| -((i as f32) * 0.003 + 2.5))
            .collect();
        let mut out_l = vec![0.0f32; total_frames];
        let mut out_r = vec![0.0f32; total_frames];

        let mut in_buf = [[0.0f32; MAX_FPP]; 2];
        let mut out_buf = [[0.0f32; MAX_FPP]; 2];
        let mut rx_blk = ep.alloc_block();
        let mut tx_blk = ep.alloc_block();

        let mut pos = 0usize;
        while pos < total_frames {
            let n = (total_frames - pos).min(fpp);
            in_buf[0][..n].copy_from_slice(&in_l[pos..pos + n]);
            in_buf[1][..n].copy_from_slice(&in_r[pos..pos + n]);
            let r = stage.process(pos as i64, n, &in_buf, &mut out_buf);
            assert!(r.processed);
            out_l[pos..pos + n].copy_from_slice(&out_buf[0][..n]);
            out_r[pos..pos + n].copy_from_slice(&out_buf[1][..n]);

            while ep.try_recv_block(&mut rx_blk) {
                assert_eq!(rx_blk.sample_rate, 48_000);
                tx_blk.copy_from(&rx_blk);
                assert!(ep.try_send_block(&tx_blk));
            }
            pos += n;
        }

        let lat = block_size * 2;
        for i in 0..lat {
            assert_eq!(out_l[i].to_bits(), 0.0f32.to_bits(), "prime silence L at {i}");
            assert_eq!(out_r[i].to_bits(), 0.0f32.to_bits(), "prime silence R at {i}");
        }
        for i in lat..total_frames {
            assert_eq!(
                out_l[i].to_bits(),
                in_l[i - lat].to_bits(),
                "bit-exact L mismatch at {i} (fpp={fpp}, bs={block_size})"
            );
            assert_eq!(
                out_r[i].to_bits(),
                in_r[i - lat].to_bits(),
                "bit-exact R mismatch at {i} (fpp={fpp}, bs={block_size})"
            );
        }
        let st = ep.stats();
        assert_eq!(st.rx_overruns, 0);
        assert_eq!(st.tx_underruns, 0);
        assert_eq!(st.tx_stale_dropped, 0);
    }

    #[test]
    fn exact_two_block_latency_for_dividing_and_non_dividing_fpp() {
        run_inline_roundtrip(8, 64, 1024);
        run_inline_roundtrip(8, 128, 2048);
        run_inline_roundtrip(32, 128, 2048);
        run_inline_roundtrip(13, 64, 1024);
        run_inline_roundtrip(17, 48, 960);
    }

    #[test]
    fn epoch_reset_and_sample_rate_change_drop_stale_tx_blocks() {
        let (mut stage, mut ep) = AudioPipe::new(AudioPipeConfig::new(1, 16)).unwrap();
        assert!(stage.on_sample_rate(48_000));
        let mut in_buf = [[0.0f32; MAX_FPP]; 1];
        let mut out_buf = [[0.0f32; MAX_FPP]; 1];
        let mut rx = ep.alloc_block();
        let mut tx = ep.alloc_block();

        // Feed 1 block (16 samples) at 48 kHz -> epoch 1 block arrives.
        in_buf[0][..8].fill(1.0);
        stage.process(0, 8, &in_buf, &mut out_buf);
        stage.process(8, 8, &in_buf, &mut out_buf);
        assert!(ep.try_recv_block(&mut rx));
        assert_eq!(rx.epoch, 1);
        assert_eq!(rx.sample_rate, 48_000);

        // Switch sample rate to 96 kHz BEFORE upper layer submits epoch 1 TX block.
        assert!(stage.on_sample_rate(96_000));
        tx.copy_from(&rx); // still carries stale epoch 1
        assert!(ep.try_send_block(&tx));

        // Feed 2 priming blocks + 1 output block at 96 kHz with value 3.0.
        in_buf[0][..16].fill(3.0);
        stage.process(0, 16, &in_buf, &mut out_buf);
        assert!(ep.try_recv_block(&mut rx));
        assert_eq!(rx.epoch, 2);
        assert_eq!(rx.sample_rate, 96_000);
        tx.copy_from(&rx);
        assert!(ep.try_send_block(&tx));

        stage.process(16, 16, &in_buf, &mut out_buf);
        assert_eq!(&out_buf[0][..16], &[0.0; 16]); // still priming

        // Now block 0 of epoch 2 must play (value 3.0), while stale epoch 1 block (1.0) was dropped.
        stage.process(32, 16, &in_buf, &mut out_buf);
        assert_eq!(&out_buf[0][..16], &[3.0; 16]);
        assert_eq!(ep.stats().tx_stale_dropped, 1);
        assert_eq!(ep.stats().tx_underruns, 0);
    }

    #[test]
    fn underrun_emits_silence_and_sanitizes_non_finite() {
        let (mut stage, mut ep) = AudioPipe::new(AudioPipeConfig::new(1, 8)).unwrap();
        assert!(stage.on_sample_rate(48_000));
        let in_buf = [[0.0f32; MAX_FPP]; 1];
        let mut out_buf = [[1.0f32; MAX_FPP]; 1];
        let mut rx = ep.alloc_block();
        let mut tx = ep.alloc_block();

        // Prime 2 blocks without responding on TX.
        stage.process(0, 8, &in_buf, &mut out_buf);
        stage.process(8, 8, &in_buf, &mut out_buf);
        // Block 2 triggers TX pop -> empty -> underrun silence!
        stage.process(16, 8, &in_buf, &mut out_buf);
        assert_eq!(&out_buf[0][..8], &[0.0; 8]);
        assert_eq!(ep.stats().tx_underruns, 1);

        // Drain RX and respond with NaN/Inf + finite values > 1.0.
        assert!(ep.try_recv_block(&mut rx));
        tx.epoch = rx.epoch;
        tx.sample_rate = rx.sample_rate;
        tx.channel_mut(0)
            .copy_from_slice(&[2.25, f32::NAN, f32::INFINITY, -3.5, 0.0, 1.0, -1.0, f32::NEG_INFINITY]);
        assert!(ep.try_send_block(&tx));

        stage.process(24, 8, &in_buf, &mut out_buf);
        assert_eq!(out_buf[0][0].to_bits(), 2.25f32.to_bits());
        assert_eq!(out_buf[0][1], 0.0);
        assert_eq!(out_buf[0][2], 0.0);
        assert_eq!(out_buf[0][3].to_bits(), (-3.5f32).to_bits());
        assert_eq!(out_buf[0][7], 0.0);
    }

    #[test]
    fn cross_thread_worker_roundtrip_and_clean_shutdown() {
        let block_size = 64usize;
        let (mut stage, mut ep) =
            AudioPipe::new(AudioPipeConfig::new(2, block_size).with_queue_blocks(8)).unwrap();
        assert!(stage.on_sample_rate(48_000));

        let worker = std::thread::spawn(move || {
            let mut rx = ep.alloc_block();
            let mut tx = ep.alloc_block();
            let mut processed_blocks = 0usize;
            while ep.recv_block_timeout(&mut rx, Duration::from_millis(50)) {
                tx.epoch = rx.epoch;
                tx.sample_rate = rx.sample_rate;
                tx.start_st = rx.start_st;
                rx.with_planar_ref(|ins| {
                    tx.with_planar_mut(|outs| {
                        for ch in 0..2 {
                            for i in 0..block_size {
                                outs[ch][i] = ins[ch][i] * 2.0;
                            }
                        }
                    });
                });
                assert!(ep.try_send_block(&tx));
                processed_blocks += 1;
            }
            (processed_blocks, ep.stats())
        });

        let total_frames = 64 * 16;
        let mut in_buf = [[0.0f32; MAX_FPP]; 2];
        let mut out_buf = [[0.0f32; MAX_FPP]; 2];
        let mut collected = Vec::with_capacity(total_frames);
        let mut pos = 0usize;
        while pos < total_frames {
            for i in 0..8 {
                in_buf[0][i] = (pos + i) as f32 * 0.25;
                in_buf[1][i] = -((pos + i) as f32 * 0.5);
            }
            assert!(stage.process(pos as i64, 8, &in_buf, &mut out_buf).processed);
            collected.extend_from_slice(&out_buf[0][..8]);
            // Give the worker plenty of room in unit-test scheduling (mirrors real-time pacing).
            if (pos + 8) % block_size == 0 {
                std::thread::sleep(Duration::from_millis(2));
            }
            pos += 8;
        }
        drop(stage);

        let (blocks, st) = worker.join().unwrap();
        assert_eq!(blocks, total_frames / block_size);
        assert!(st.stage_closed);
        assert_eq!(st.rx_overruns, 0);
        assert_eq!(st.tx_underruns, 0);

        let lat = block_size * 2;
        for (i, &val) in collected.iter().enumerate().skip(lat) {
            let expected = (i - lat) as f32 * 0.25 * 2.0;
            assert_eq!(val.to_bits(), expected.to_bits(), "mismatch at sample {i}");
        }
    }

    #[test]
    fn rx_only_mode_skips_tx_ring_and_tracks_epoch() {
        let (mut stage, mut ep) =
            AudioPipe::new(AudioPipeConfig::new(2, 16).with_rx_only(true)).unwrap();
        assert!(stage.is_rx_only());
        assert!(ep.is_rx_only());
        assert_eq!(stage.latency_samples(), 16);
        assert_eq!(ep.latency_samples(), 16);
        assert_eq!(stage.epoch(), 1);
        assert!(stage.on_sample_rate(48_000));
        assert_eq!(stage.epoch(), 1);

        let mut in_buf = [[0.0f32; MAX_FPP]; 2];
        let mut out_buf = [[9.0f32; MAX_FPP]; 2];
        for i in 0..8 {
            in_buf[0][i] = i as f32 + 1.0;
            in_buf[1][i] = -(i as f32 + 1.0);
        }
        assert!(stage.process(100, 8, &in_buf, &mut out_buf).processed);
        assert_eq!(&out_buf[0][..8], &[0.0; 8]);
        assert!(stage.process(108, 8, &in_buf, &mut out_buf).processed);

        let mut blk = ep.alloc_block();
        assert!(ep.try_recv_block(&mut blk));
        assert_eq!(blk.epoch, 1);
        assert_eq!(blk.sample_rate, 48_000);
        assert_eq!(blk.start_st, 100);
        assert_eq!(blk.channel(0)[0], 1.0);
        assert_eq!(blk.channel(1)[7], -8.0);

        // Sending TX on an rx_only pipe cleanly returns false and never records underruns.
        assert!(!ep.try_send_block(&blk));
        let st = ep.stats();
        assert_eq!(st.rx_pushed, 1);
        assert_eq!(st.tx_underruns, 0);
        assert_eq!(st.tx_popped, 0);

        stage.on_reset();
        assert_eq!(stage.epoch(), 2);
        assert!(stage.on_sample_rate(96_000));
        assert_eq!(stage.epoch(), 3);
    }
}
