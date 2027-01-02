//! Caller-owned planar audio rings and processing workspace.
//!
//! This module deliberately keeps storage external so a pure pass-through caller
//! needs no sample workspace and embedded callers can bind their own memory pool.

use crate::{
    audio::{self, AudioPacketHeader, AudioPacketView, AUDIO_HEADER_LEN},
    control::{StreamConfig, MAX_RX_STREAMS, MAX_STREAM_CHANNELS, MAX_TX_STREAMS},
    device::SoundGridDevice,
    eth::{self, Mac, ETH_HEADER_LEN, MAX_ETH_FRAME_LEN},
    node::{NodeCore, NodeEvent, NodeProfile, TxFrame},
    tunnel::{IoControlBackend, NoopIoControl},
};

/// Maximum device-wide channel count across aggregated streams (up to 128ch nodes).
///
/// Decoupled from per-stream packet capacity `MAX_STREAM_CHANNELS` (64) so
/// `Stream::map` (`[u8; MAX_STREAM_CHANNELS]`) and `StreamConfig` stay compact.
pub const MAX_CHANNELS: usize = 128;
pub const MAX_FPP: usize = 64;
pub const MIN_RING_LEN: usize = 256;
pub const MAX_RING_LEN: usize = 4096;
pub const RECOMMENDED_RING_LEN: usize = MAX_RING_LEN;
pub const MIN_GRACE_SAMPLES: usize = 128;
pub const MAX_GRACE_SAMPLES: usize = 1984;
pub const GRACE_HEADROOM_SAMPLES: usize = 64;

/// Transmit audio packet timestamping mode.
///
/// Clock-only TX streams always track the master clock directly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TxClockMode {
    /// Recover the live network master clock (`sync.beacon` / `sync.03` / `clock-only` RX)
    /// and stamp outgoing audio packets from the current recovered master time before sending:
    /// aligned up to `fpp` on anchor, monotonic `+fpp` in steady state, and auto re-anchored if
    /// stall/drift exceeds threshold. Falls back to the RX timeline if no external clock source
    /// has been observed yet.
    #[default]
    Recovered,
    /// Stamp TX audio packets with zero offset relative to the processed RX timeline.
    ZeroOffset,
    /// Diagnostic fixed sample offset relative to the processed RX timeline (`tx_st = rx_st + n`).
    FixedOffset(u32),
}

impl TxClockMode {
    #[inline]
    const fn fixed_lead(self) -> i64 {
        match self {
            Self::FixedOffset(n) => n as i64,
            Self::Recovered | Self::ZeroOffset => 0,
        }
    }
}

pub type DecodeSegmentFn = fn(&[u8], &mut [f32], &mut f32, &mut u64);
pub type EncodeSegmentFn = fn(&[f32], &mut [u8], &mut f32);

pub struct AudioStorage<'a> {
    rx: &'a mut [f32],
    tx: &'a mut [f32],
    channels: usize,
    ring_len: usize,
    ring_mask: usize,
    stride: usize,
    decode_fn: DecodeSegmentFn,
    encode_fn: EncodeSegmentFn,
}

impl<'a> AudioStorage<'a> {
    pub const MIN_RING_LEN: usize = MIN_RING_LEN;
    pub const MAX_RING_LEN: usize = MAX_RING_LEN;
    pub const RECOMMENDED_RING_LEN: usize = RECOMMENDED_RING_LEN;
    pub const MIN_GRACE_SAMPLES: usize = MIN_GRACE_SAMPLES;
    pub const MAX_GRACE_SAMPLES: usize = MAX_GRACE_SAMPLES;
    pub const GRACE_HEADROOM_SAMPLES: usize = GRACE_HEADROOM_SAMPLES;

    pub const fn is_valid_ring_len(ring_len: usize) -> bool {
        ring_len >= Self::MIN_RING_LEN
            && ring_len <= Self::MAX_RING_LEN
            && ring_len.is_power_of_two()
    }

    pub const fn max_grace_for_ring(ring_len: usize) -> usize {
        let half = ring_len / 2;
        if half <= Self::GRACE_HEADROOM_SAMPLES {
            return 0;
        }
        let cap = half - Self::GRACE_HEADROOM_SAMPLES;
        if cap < Self::MAX_GRACE_SAMPLES {
            cap
        } else {
            Self::MAX_GRACE_SAMPLES
        }
    }

    pub const fn min_ring_len_for_grace(grace: usize) -> Option<usize> {
        let mut len = Self::MIN_RING_LEN;
        while len <= Self::MAX_RING_LEN {
            if Self::max_grace_for_ring(len) >= grace {
                return Some(len);
            }
            len *= 2;
        }
        None
    }

    pub fn try_new(
        rx: &'a mut [f32],
        tx: &'a mut [f32],
        channels: usize,
        ring_len: usize,
    ) -> Option<Self> {
        Self::try_new_with_stride(rx, tx, channels, ring_len, ring_len)
    }

    /// Bind caller-owned planar rings with an explicit per-channel physical `stride`
    /// (`stride >= ring_len`, e.g. 528 for 512-sample PSRAM rings to avoid cache-set conflicts).
    pub fn try_new_with_stride(
        rx: &'a mut [f32],
        tx: &'a mut [f32],
        channels: usize,
        ring_len: usize,
        stride: usize,
    ) -> Option<Self> {
        if !(1..=MAX_CHANNELS).contains(&channels)
            || !Self::is_valid_ring_len(ring_len)
            || stride < ring_len
        {
            return None;
        }
        let samples = channels.checked_mul(stride)?;
        if rx.len() != samples || tx.len() != samples {
            return None;
        }
        Some(Self {
            rx,
            tx,
            channels,
            ring_len,
            ring_mask: ring_len - 1,
            stride,
            decode_fn: audio::decode_segment,
            encode_fn: audio::encode_segment,
        })
    }

    /// Override the per-segment wire codec (e.g. target-specific IRAM/SIMD kernels) while keeping
    /// the protocol crate pure safe Rust.
    pub const fn with_wire_codec(
        mut self,
        decode_fn: DecodeSegmentFn,
        encode_fn: EncodeSegmentFn,
    ) -> Self {
        self.decode_fn = decode_fn;
        self.encode_fn = encode_fn;
        self
    }

    pub const fn channels(&self) -> usize {
        self.channels
    }

    pub const fn ring_len(&self) -> usize {
        self.ring_len
    }

    pub const fn stride(&self) -> usize {
        self.stride
    }
}

/// Consume playback samples from input and supply capture samples in output.
/// Only the first `frames` values of each row are live. Unbound rows bypass DSP.
pub trait AudioStage {
    fn on_reset(&mut self) {}
    /// Notify the stage of a sample-rate change. Returning `false` dry-bypasses
    /// processing and increments `stage_errors` until a later call returns `true`.
    fn on_sample_rate(&mut self, _rate: u32) -> bool {
        true
    }
    fn process(
        &mut self,
        start_st: i64,
        frames: usize,
        input: &[[f32; MAX_FPP]],
        output: &mut [[f32; MAX_FPP]],
    ) -> StageResult;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StageResult {
    /// False requests dry bypass for this block and increments stage_errors.
    pub processed: bool,
}

pub struct PlanarWork<'a> {
    stage: &'a mut dyn AudioStage,
    input: &'a mut [[f32; MAX_FPP]],
    output: &'a mut [[f32; MAX_FPP]],
    rows: usize,
    rate: u32,
}

impl<'a> PlanarWork<'a> {
    pub fn try_new(
        stage: &'a mut dyn AudioStage,
        input: &'a mut [[f32; MAX_FPP]],
        output: &'a mut [[f32; MAX_FPP]],
        rows: usize,
    ) -> Option<Self> {
        if rows > MAX_CHANNELS || rows == 0 || input.len() < rows || output.len() < rows {
            return None;
        }
        Some(Self {
            stage,
            input,
            output,
            rate: 0,
            rows,
        })
    }

    fn process(&mut self, start_st: i64, frames: usize) -> StageResult {
        self.stage.process(
            start_st,
            frames,
            &self.input[..self.rows],
            &mut self.output[..self.rows],
        )
    }
}

pub enum Processing<'a> {
    Passthrough,
    Planar(PlanarWork<'a>),
}

const BURST: usize = 64;
const STALL: i64 = 2000;
const CLOCK_JUMP: i64 = 4096;
const ACTIVE_US: u64 = 200_000;
const PREFIX: usize = ETH_HEADER_LEN + AUDIO_HEADER_LEN;

fn expand(reference: i64, stamp: u32) -> i64 {
    reference + i64::from(stamp.wrapping_sub(reference as u32) as i32)
}
#[inline]
fn align(st: i64, step: i64) -> i64 {
    if step > 0 && (step & (step - 1)) == 0 {
        st & !(step - 1)
    } else {
        st - st.rem_euclid(step)
    }
}
#[inline]
fn align_up(st: i64, step: i64) -> i64 {
    if step > 0 && (step & (step - 1)) == 0 {
        let mask = step - 1;
        (st + mask) & !mask
    } else {
        let rem = st.rem_euclid(step);
        if rem == 0 {
            st
        } else {
            st + (step - rem)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    Channels,
    PacketSize,
    Grace,
    Lead,
}
#[derive(Debug, PartialEq, Eq)]
pub enum IngestError<E> {
    Config(ConfigError),
    Emit(E),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ingest {
    Observed,
    Control(Option<NodeEvent>),
    Clock,
    Audio { dt_us: Option<u64> },
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DatapathStats {
    pub rx_audio_pkts: u64,
    pub rx_clock_pkts: u64,
    pub rx_valid: u64,
    pub rx_duplicate_or_late: u64,
    pub tx_audio_pkts: u64,
    pub tx_clock_pkts: u64,
    pub rx_gaps: u64,
    pub rx_miss: u64,
    pub non_finite_rx: u64,
    pub self_echo_dropped: u64,
    pub ring_overrun: u64,
    pub tx_skips: u64,
    pub stage_errors: u64,
    pub rx_peak: f32,
    pub tx_peak: f32,
    pub active_token: u32,
    pub active_fpp: u16,
    pub active_rate: u32,
    pub active_tx_offset: i32,
    pub clock_recovered: bool,
}
impl DatapathStats {
    const EMPTY: Self = Self {
        rx_audio_pkts: 0,
        rx_clock_pkts: 0,
        rx_valid: 0,
        rx_duplicate_or_late: 0,
        tx_audio_pkts: 0,
        tx_clock_pkts: 0,
        rx_gaps: 0,
        rx_miss: 0,
        non_finite_rx: 0,
        self_echo_dropped: 0,
        ring_overrun: 0,
        tx_skips: 0,
        stage_errors: 0,
        rx_peak: 0.,
        tx_peak: 0.,
        active_token: 0,
        active_fpp: 0,
        active_rate: 0,
        active_tx_offset: 0,
        clock_recovered: false,
    };
}

// The wire order is the planar order. stream_ch is an opaque remote identifier.
#[derive(Clone, Copy)]
struct Stream {
    mac: Mac,
    sid: u16,
    fpp: u16,
    count: u8,
    map: [u8; MAX_STREAM_CHANNELS],
}
impl Stream {
    const EMPTY: Self = Self {
        mac: Mac::ZERO,
        sid: 0,
        fpp: 0,
        count: 0,
        map: [0; MAX_STREAM_CHANNELS],
    };
    fn project(
        &mut self,
        mac: Mac,
        sid: u16,
        fpp: u16,
        channels: impl ExactSizeIterator<Item = u16>,
        limit: usize,
    ) -> Result<usize, ConfigError> {
        if !(1..=MAX_FPP).contains(&(fpp as usize))
            || channels.len() > MAX_STREAM_CHANNELS
            || PREFIX + channels.len() * 4 * fpp as usize > MAX_ETH_FRAME_LEN
        {
            return Err(ConfigError::PacketSize);
        }
        self.mac = mac;
        self.sid = sid;
        self.fpp = fpp;
        self.count = channels.len() as u8;
        let mut width = 0;
        let cap = limit.min(MAX_CHANNELS);
        for (dst, ch) in self.map.iter_mut().zip(channels) {
            if usize::from(ch) >= cap {
                return Err(ConfigError::Channels);
            }
            *dst = ch as u8;
            width = width.max(usize::from(ch) + 1);
        }
        Ok(width)
    }
    fn channels(&self) -> &[u8] {
        &self.map[..self.count as usize]
    }
}
#[derive(Clone, Copy)]
struct ChMask([u32; 4]);
impl ChMask {
    const EMPTY: Self = Self([0; 4]);
    const ALL: Self = Self([u32::MAX; 4]);
    #[inline(always)]
    fn set(&mut self, ch: usize) {
        self.0[ch >> 5] |= 1u32 << (ch & 31);
    }
    #[inline(always)]
    fn clear(&mut self, ch: usize) {
        self.0[ch >> 5] &= !(1u32 << (ch & 31));
    }
    #[inline(always)]
    fn or_assign(&mut self, other: Self) {
        for i in 0..4 {
            self.0[i] |= other.0[i];
        }
    }
    #[inline(always)]
    fn get(&self, ch: usize) -> bool {
        (self.0[ch >> 5] & (1u32 << (ch & 31))) != 0
    }
}

struct Route {
    generation: u64,
    token: u32,
    rx: [Stream; MAX_RX_STREAMS],
    tx: [Stream; MAX_TX_STREAMS],
    nr: usize,
    nt: usize,
    audio_rx_count: u8,
    width: usize,
    rx_mask: ChMask,
    tx_mask: ChMask,
    step: i64,
    grace: i64,
}
impl Route {
    const EMPTY: Self = Self {
        generation: 0,
        token: 0,
        rx: [Stream::EMPTY; MAX_RX_STREAMS],
        tx: [Stream::EMPTY; MAX_TX_STREAMS],
        nr: 0,
        nt: 0,
        audio_rx_count: 0,
        width: 0,
        rx_mask: ChMask::EMPTY,
        tx_mask: ChMask::EMPTY,
        step: 0,
        grace: 0,
    };
    fn project(
        &mut self,
        cfg: &StreamConfig,
        storage: &AudioStorage<'_>,
    ) -> Result<(), ConfigError> {
        self.token = cfg.token;
        self.nr = cfg.rx_count as usize;
        self.nt = cfg.tx_count as usize;
        self.width = 0;
        self.rx_mask = ChMask::EMPTY;
        self.tx_mask = ChMask::EMPTY;
        let mut step = i64::MAX;
        for (dst, t) in self.tx.iter_mut().zip(cfg.tx_streams()) {
            self.width = self.width.max(dst.project(
                t.dst_mac,
                t.dst_stream_id,
                t.fpp,
                t.channels().iter().copied(),
                storage.channels,
            )?);
            for &ch in dst.channels() {
                self.tx_mask.set(usize::from(ch));
            }
            if dst.count > 0 {
                step = step.min(i64::from(t.fpp));
            }
        }
        let mut latency = 0;
        let mut largest = 0;
        let mut smallest = i64::MAX;
        self.audio_rx_count = 0;
        for (dst, r) in self.rx.iter_mut().zip(cfg.rx_streams()) {
            self.width = self.width.max(dst.project(
                r.src_mac,
                r.stream_id,
                r.fpp,
                r.map().iter().map(|p| p.local_ch),
                storage.channels,
            )?);
            for &ch in dst.channels() {
                self.rx_mask.set(usize::from(ch));
            }
            if dst.count > 0 {
                self.audio_rx_count += 1;
                latency = latency.max(i64::from(r.latency_samples));
                largest = largest.max(i64::from(r.fpp));
                smallest = smallest.min(i64::from(r.fpp));
            }
        }
        // A playback-only endpoint still consumes RX blocks via AudioStage.
        self.step = if step != i64::MAX {
            step
        } else if largest > 0 {
            smallest
        } else {
            0
        };
        self.grace = if largest == 0 {
            0
        } else {
            (latency + 2 * largest).clamp(MIN_GRACE_SAMPLES as i64, MAX_GRACE_SAMPLES as i64)
        };
        if self.grace > AudioStorage::max_grace_for_ring(storage.ring_len) as i64 {
            return Err(ConfigError::Grace);
        }
        Ok(())
    }
    const fn stall_limit(&self) -> i64 {
        let wait_bound = self.grace + self.step + MAX_FPP as i64;
        if wait_bound > STALL {
            wait_bound
        } else {
            STALL
        }
    }
}

#[derive(Clone, Copy)]
struct Arrival {
    src: Mac,
    sid: u16,
    generation: u64,
    end: i64,
    seen: u64,
    audio: bool,
}
impl Arrival {
    const EMPTY: Self = Self {
        src: Mac::ZERO,
        sid: 0,
        generation: 0,
        end: 0,
        seen: 0,
        audio: false,
    };
}

// Split only at the physical wrap. All logical range checks precede masking.
#[derive(Clone, Copy)]
struct Span {
    offset: usize,
    first: usize,
    tail: usize,
}
impl Span {
    fn new(s: &AudioStorage<'_>, st: i64, len: usize) -> Self {
        let offset = st as usize & s.ring_mask;
        let first = len.min(s.ring_len - offset);
        Self {
            offset,
            first,
            tail: len - first,
        }
    }
    fn parts(self, row: usize, stride: usize) -> impl Iterator<Item = core::ops::Range<usize>> {
        let base = row * stride;
        let pos = base + self.offset;
        core::iter::once(pos..pos + self.first)
            .chain((self.tail != 0).then_some(base..base + self.tail))
    }
}
#[repr(align(4))]
struct AlignedWire([u8; MAX_ETH_FRAME_LEN]);

impl AudioStorage<'_> {
    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    fn block(
        &mut self,
        st: i64,
        frames: usize,
        width: usize,
        rx_mask: ChMask,
        tx_mask: ChMask,
        path: &mut Processing<'_>,
        stats: &mut DatapathStats,
        reset: &mut bool,
    ) {
        let span = Span::new(self, st, frames);
        let mut bypass = 0;
        if let Processing::Planar(work) = path {
            if *reset {
                work.stage.on_reset();
                *reset = false;
            }
            let rate = stats.active_rate;
            if rate != 0 && work.rate != rate {
                if work.stage.on_sample_rate(rate) {
                    work.rate = rate;
                } else {
                    work.rate = 0;
                }
            }
            if rate != 0 && work.rate != rate {
                stats.stage_errors += 1;
            } else {
                bypass = width.min(work.rows);
                for (c, row) in work.input[..bypass].iter_mut().enumerate() {
                    if rx_mask.get(c) {
                        let mut off = 0;
                        for r in span.parts(c, self.stride) {
                            let n = r.len();
                            row[off..off + n].copy_from_slice(&self.rx[r.clone()]);
                            self.rx[r].fill(0.);
                            off += n;
                        }
                    } else {
                        row[..frames].fill(0.);
                    }
                }
                for row in &mut work.input[bypass..work.rows] {
                    row[..frames].fill(0.);
                }
                let result = work.process(st, frames);
                let output = if result.processed {
                    &work.output
                } else {
                    stats.stage_errors += 1;
                    &work.input
                };
                for (c, row) in output[..bypass].iter().enumerate() {
                    if tx_mask.get(c) {
                        let mut off = 0;
                        for r in span.parts(c, self.stride) {
                            let n = r.len();
                            self.tx[r].copy_from_slice(&row[off..off + n]);
                            off += n;
                        }
                    }
                }
            }
        }
        for c in bypass..width {
            let has_rx = rx_mask.get(c);
            let has_tx = tx_mask.get(c);
            if has_rx && has_tx {
                for r in span.parts(c, self.stride) {
                    self.tx[r.clone()].copy_from_slice(&self.rx[r.clone()]);
                    self.rx[r].fill(0.);
                }
            } else if has_rx {
                for r in span.parts(c, self.stride) {
                    self.rx[r].fill(0.);
                }
            } else if has_tx {
                for r in span.parts(c, self.stride) {
                    self.tx[r].fill(0.);
                }
            }
        }
    }
}

/// One control core, four compact routing tables and independent TX cursors.
/// Bind storage before ingesting frames. Call drive after ingest, including
/// observed duplicates, or when next_deadline_us expires without input.
pub struct AudioDatapath<'a> {
    core: NodeCore,
    storage: AudioStorage<'a>,
    wire: AlignedWire,
    stats: DatapathStats,
    routes: [Route; 4],
    latest: usize,
    generation: u64,
    active: Option<usize>,
    pending: Option<(usize, Option<u32>)>,
    activation_seq: u64,
    act_unresolved: bool,
    locked: bool,
    tx_clock: TxClockMode,
    slots: [Arrival; MAX_RX_STREAMS],
    used: usize,
    tx_read: [i64; MAX_TX_STREAMS],
    tx_wire_st: [i64; MAX_TX_STREAMS],
    tx_wire_anchored: [bool; MAX_TX_STREAMS],
    tx_wire_from_clock: [bool; MAX_TX_STREAMS],
    master: Option<i64>,
    proc_next: Option<i64>,
    rx_floor: Option<i64>,
    tx_floor: i64,
    rx_dirty: ChMask,
    tx_dirty: ChMask,
    reset: bool,
    dirty: bool,
    audio_due: Option<u64>,
    control_due: Option<u64>,
}
impl<'a> AudioDatapath<'a> {
    pub const fn new_unconfigured() -> Self {
        Self {
            core: NodeCore::new_unconfigured(),
            storage: AudioStorage {
                rx: &mut [],
                tx: &mut [],
                channels: 0,
                ring_len: 0,
                ring_mask: 0,
                stride: 0,
                decode_fn: audio::decode_segment,
                encode_fn: audio::encode_segment,
            },
            wire: AlignedWire([0; MAX_ETH_FRAME_LEN]),
            stats: DatapathStats::EMPTY,
            routes: [const { Route::EMPTY }; 4],
            latest: 0,
            generation: 0,
            active: None,
            pending: None,
            activation_seq: 0,
            act_unresolved: false,
            locked: false,
            tx_clock: TxClockMode::Recovered,
            slots: [Arrival::EMPTY; MAX_RX_STREAMS],
            used: 0,
            tx_read: [0; MAX_TX_STREAMS],
            tx_wire_st: [0; MAX_TX_STREAMS],
            tx_wire_anchored: [false; MAX_TX_STREAMS],
            tx_wire_from_clock: [false; MAX_TX_STREAMS],
            master: None,
            proc_next: None,
            rx_floor: None,
            tx_floor: 0,
            rx_dirty: ChMask::ALL,
            tx_dirty: ChMask::ALL,
            reset: true,
            dirty: false,
            audio_due: None,
            control_due: None,
        }
    }
    /// Rebind a stopped endpoint. Fixed offsets must fit half the physical ring.
    pub fn init_in_place(
        &mut self,
        storage: AudioStorage<'a>,
        profile: NodeProfile,
        now: u64,
        tx_clock: TxClockMode,
    ) -> Result<(), ConfigError> {
        if profile.channel_width() > storage.channels {
            return Err(ConfigError::Channels);
        }
        if let TxClockMode::FixedOffset(lead) = tx_clock {
            if lead as usize > storage.ring_len / 2 {
                return Err(ConfigError::Lead);
            }
        }
        self.core.init_in_place(profile, now);
        self.storage = storage;
        self.tx_clock = tx_clock;
        self.stats = DatapathStats::EMPTY;
        self.stats.active_rate = self.core.sample_rate();
        self.rx_dirty = ChMask::ALL;
        self.tx_dirty = ChMask::ALL;
        self.stop();
        self.generation = 0;
        self.latest = 0;
        self.activation_seq = self.core.activation_seq();
        self.act_unresolved = false;
        self.locked = false;
        self.control_due = None;
        Ok(())
    }
    /// Reset continuity after an externally confirmed counter restart. A late
    /// packet alone never triggers this transition.
    pub fn reset_timeline(&mut self, sample_time: u32) {
        self.resync(i64::from(sample_time));
        self.dirty = true;
    }
    pub fn core(&self) -> &NodeCore {
        &self.core
    }
    pub fn stats(&self) -> &DatapathStats {
        &self.stats
    }
    pub fn take_peaks(&mut self) -> (f32, f32) {
        (
            core::mem::take(&mut self.stats.rx_peak),
            core::mem::take(&mut self.stats.tx_peak),
        )
    }
    #[cfg_attr(feature = "inline-hotpath", cold, inline(never))]
    fn clear(&mut self) {
        let stride = self.storage.stride;
        for ch in 0..self.storage.channels {
            let base = ch * stride;
            if self.rx_dirty.get(ch) {
                self.storage.rx[base..base + stride].fill(0.);
            }
            if self.tx_dirty.get(ch) {
                self.storage.tx[base..base + stride].fill(0.);
            }
        }
        self.rx_dirty = ChMask::EMPTY;
        self.tx_dirty = ChMask::EMPTY;
        self.reset = true;
        self.rx_floor = None;
        self.used = 0;
    }
    fn stop(&mut self) {
        for route in &mut self.routes {
            route.generation = 0;
        }
        self.active = None;
        self.pending = None;
        self.master = None;
        self.proc_next = None;
        self.audio_due = None;
        self.dirty = false;
        self.stats.active_token = 0;
        self.stats.active_fpp = 0;
        self.stats.active_tx_offset = 0;
        self.tx_wire_anchored.fill(false);
        self.tx_wire_from_clock.fill(false);
        self.clear();
    }
    fn lookup(&self, token: u32) -> Option<usize> {
        let r = &self.routes[self.latest];
        if r.token == token && r.generation != 0 {
            return Some(self.latest);
        }
        self.routes
            .iter()
            .enumerate()
            .filter(|(_, r)| r.generation != 0 && r.token == token)
            .max_by_key(|(_, r)| r.generation)
            .map(|(i, _)| i)
    }
    fn lookup_rx(&self, token: u32) -> Option<usize> {
        // Hardware I/O pins its running table, then its bound pending reservation,
        // before falling back to the latest table for pre-activation traffic.
        if self.core.profile().is_hardware_io() {
            if let Some(a) = self.active {
                if self.routes[a].token == token {
                    return Some(a);
                }
            }
            if let Some((p, _)) = self.pending {
                if self.routes[p].token == token {
                    return Some(p);
                }
            }
        }
        self.lookup(token)
    }
    #[cfg_attr(feature = "inline-hotpath", cold, inline(never))]
    fn sync(&mut self, now: u64, event: Option<NodeEvent>) -> Result<(), ConfigError> {
        self.control_due = self.core.next_deadline_us(now);
        let hw = self.core.profile().is_hardware_io();
        let locked = self.core.is_clock_locked();
        let act = self.core.activation();
        let mut rate = self.core.sample_rate();
        if !hw {
            if let Some(c) = self.core.active_config() {
                if c.sample_rate != 0 {
                    rate = c.sample_rate;
                }
            }
        }
        if locked != self.locked || rate != self.stats.active_rate {
            self.stats.active_rate = rate;
            self.locked = locked;
            self.reset = true;
            if hw && !locked {
                self.clear();
                self.master = None;
                self.proc_next = None;
                self.active = None;
                self.pending = None;
                self.act_unresolved = false;
            }
            self.dirty = true;
        }
        if matches!(
            event,
            Some(NodeEvent::ChannelsChanged { .. } | NodeEvent::ConfigUpdated { .. })
        ) {
            let (a, b) = self.core.channels();
            if usize::from(a.max(b)) > self.storage.channels {
                self.stop();
                return Err(ConfigError::Channels);
            }
        }
        let updated = matches!(event, Some(NodeEvent::ConfigUpdated { .. }));
        if updated {
            let cfg = self.core.active_config().unwrap();
            // Pin the running and scheduled tables; never overwrite an active/pending slot in place.
            let is_free = |i: usize| Some(i) != self.active && self.pending.map(|p| p.0) != Some(i);
            let idx = (0..4)
                .find(|&i| is_free(i) && self.routes[i].generation != 0 && self.routes[i].token == cfg.token)
                .unwrap_or_else(|| {
                    (0..4)
                        .filter(|&i| is_free(i))
                        .min_by_key(|&i| self.routes[i].generation)
                        .unwrap()
                });
            if let Err(e) = self.routes[idx].project(cfg, &self.storage) {
                self.stop();
                return Err(e);
            }
            self.generation += 1;
            self.latest = idx;
            self.routes[idx].generation = self.generation;
            if !hw {
                self.pending = Some((idx, None));
            }
            self.dirty = true;
        }
        let act_seq = self.core.activation_seq();
        if hw && (act_seq != self.activation_seq || (updated && self.act_unresolved)) {
            self.activation_seq = act_seq;
            self.pending = None;
            self.act_unresolved = false;
            if let Some((token, st)) = act {
                if let Some(i) = self.lookup(token) {
                    if self.active != Some(i) {
                        self.pending = Some((i, Some(st)));
                    }
                } else {
                    self.act_unresolved = true;
                }
            }
            self.dirty = true;
        }
        Ok(())
    }
    /// Dispatch a received Ethernet frame, emitting synchronous control replies only.
    /// A configuration error stops the local audio path after the original control
    /// reply. No new wire status is invented for a local storage constraint.
    pub fn ingest<E>(
        &mut self,
        raw: &[u8],
        now: u64,
        emit: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<Ingest, IngestError<E>> {
        let mut noop_io = NoopIoControl;
        self.ingest_inner(raw, now, None, &mut noop_io, emit)
    }

    /// Dispatch a received Ethernet frame through a concrete [`SoundGridDevice`] and [`IoControlBackend`].
    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    pub fn ingest_for<D, B, E>(
        &mut self,
        raw: &[u8],
        now: u64,
        device: &mut D,
        backend: &mut B,
        emit: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<Ingest, IngestError<E>>
    where
        D: SoundGridDevice,
        B: IoControlBackend,
    {
        self.ingest_inner(raw, now, Some(device), backend, emit)
    }

    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    fn ingest_inner<E>(
        &mut self,
        raw: &[u8],
        now: u64,
        device: Option<&mut dyn SoundGridDevice>,
        backend: &mut dyn IoControlBackend,
        mut emit: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<Ingest, IngestError<E>> {
        let Some(frame) = eth::parse_eth_frame(raw) else {
            return Ok(Ingest::Observed);
        };
        let mac = self.core.mac();
        if frame.src == mac {
            self.stats.self_echo_dropped += 1;
            return Ok(Ingest::Observed);
        }
        if frame.dst == mac {
            if let Some(pkt) = audio::parse_audio_packet(frame.payload) {
                return Ok(self.receive(frame.src, pkt, now));
            }
        }
        let mut result = Ok(());
        let buf = &mut self.wire.0;
        let event = self
            .core
            .handle_frame_dyn(&frame, now, device, backend, |tx: TxFrame<'_>| {
                if result.is_ok() {
                    let n = tx.encode_eth(mac, buf).unwrap();
                    result = emit(&buf[..n]);
                }
            });
        let applied = self.sync(now, event);
        result.map_err(IngestError::Emit)?;
        applied.map_err(IngestError::Config)?;
        self.dirty = true;
        Ok(Ingest::Control(event))
    }

    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    fn receive(&mut self, src: Mac, pkt: AudioPacketView<'_>, now: u64) -> Ingest {
        let h = pkt.header;
        let Some(i) = self.lookup_rx(h.config_token) else {
            return Ingest::Observed;
        };
        let route = &self.routes[i];
        let Some((stream_idx, stream)) = route.rx[..route.nr]
            .iter()
            .enumerate()
            .find(|(_, r)| r.mac == src && r.sid == h.stream_id)
        else {
            return Ingest::Observed;
        };
        let frames = h.fpp as usize;
        let bytes = frames * 4;
        // This check is for untrusted packet data. Route bounds were checked at projection.
        if h.fpp != stream.fpp || pkt.samples_raw.len() < bytes * stream.count as usize {
            return Ingest::Observed;
        }
        let audio = stream.count != 0;
        if audio {
            self.stats.rx_audio_pkts += 1;
        } else {
            self.stats.rx_clock_pkts += 1;
            self.core.observe_clock_stream(
                now,
                h.sample_time.wrapping_add(u32::from(h.fpp)),
                self.stats.active_rate,
            );
        }
        let generation = route.generation;
        if self.locked {
            self.refresh_locked_master(now);
        }
        let hw = self.core.profile().is_hardware_io();
        // An older table cannot resurrect a retired stream after activation; for software
        // drivers, superseded unactivated tables (neither active nor pending) are also ignored.
        if self
            .active
            .is_some_and(|a| generation < self.routes[a].generation)
            || (!hw && self.active != Some(i) && self.pending.map(|(p, _)| p) != Some(i))
        {
            self.stats.rx_duplicate_or_late += 1;
            return Ingest::Observed;
        }
        // For software drivers, only the first packet of the pending generation may
        // carry a restarted counter epoch (e.g. upstream reboot starting at 0).
        let is_pending_sw = !hw && self.pending.is_some_and(|(p, at)| at.is_none() && p == i);
        let new_sw_gen = is_pending_sw
            && self
                .active
                .is_none_or(|a| generation > self.routes[a].generation);
        let mut start = self
            .master
            .map_or(i64::from(h.sample_time), |m| expand(m, h.sample_time));
        if new_sw_gen {
            if let Some(m) = self.master {
                let floor = self.proc_next.or(self.rx_floor).unwrap_or(m);
                if start < floor || (start - m).abs() > CLOCK_JUMP {
                    self.clear();
                    self.master = None;
                    self.proc_next = None;
                    start = i64::from(h.sample_time);
                }
            }
        }
        let end = start + frames as i64;
        let mut idx = self.slots[..self.used]
            .iter()
            .position(|s| s.src == src && s.sid == h.stream_id);
        let old = idx.map(|k| self.slots[k]);
        if old.is_some_and(|s| generation < s.generation || start < s.end)
            || (audio && self.proc_next.or(self.rx_floor).is_some_and(|p| start < p))
        {
            self.stats.rx_duplicate_or_late += 1;
            return Ingest::Observed;
        }
        let mut dt_us = None;
        if let Some(prev) = old.filter(|p| p.generation == generation) {
            if start > prev.end {
                self.stats.rx_gaps += 1;
                self.stats.rx_miss += (start - prev.end) as u64;
            }
            if audio {
                dt_us = Some(now.saturating_sub(prev.seen));
            }
        }
        if audio {
            let floor = self.proc_next.or(self.rx_floor).unwrap_or(start);
            let overrun = end - floor > self.storage.ring_len as i64;
            let m_next = if self.locked {
                self.master.unwrap_or(end)
            } else {
                self.master.map_or(end, |m| m.max(end))
            };
            let stalled = !overrun
                && self.active.is_some_and(|a| {
                    let r = &self.routes[a];
                    let limit = r.stall_limit();
                    if r.step <= 0 || a != i || m_next - floor <= limit {
                        return false;
                    }
                    let (target, _) =
                        self.target_for_route(r, m_next, now, Some((src, h.stream_id, end)));
                    target - floor > limit
                });
            if overrun || stalled {
                // Rebuild timeline BEFORE decoding so this valid recovery packet is preserved.
                if overrun {
                    self.stats.ring_overrun += 1;
                }
                let anchor = self
                    .active
                    .map(|a| self.routes[a].step)
                    .filter(|&s| s > 0)
                    .map_or(start, |step| align(start, step));
                if !overrun && anchor > floor && anchor - floor < self.storage.ring_len as i64 {
                    self.resync_advance(floor, anchor, generation);
                } else {
                    self.resync_inner(anchor, !self.locked);
                }
                idx = self.slots[..self.used]
                    .iter()
                    .position(|s| s.src == src && s.sid == h.stream_id);
            }
            self.rx_floor.get_or_insert(self.proc_next.unwrap_or(start));
            let span = Span::new(&self.storage, start, frames);
            let stream = &self.routes[i].rx[stream_idx];
            for (&ch, raw) in stream
                .channels()
                .iter()
                .zip(pkt.samples_raw.chunks_exact(bytes))
            {
                self.rx_dirty.set(ch as usize);
                let mut off = 0;
                for range in span.parts(ch as usize, self.storage.stride) {
                    let n = range.len() * 4;
                    (self.storage.decode_fn)(
                        &raw[off..off + n],
                        &mut self.storage.rx[range],
                        &mut self.stats.rx_peak,
                        &mut self.stats.non_finite_rx,
                    );
                    off += n;
                }
            }
            self.stats.rx_valid += 1;
            self.stats.active_fpp = h.fpp;
        }
        let k = if self.used == 0 {
            self.used = 1;
            0
        } else if let Some(k) = idx {
            k
        } else if self.used < MAX_RX_STREAMS {
            self.used += 1;
            self.used - 1
        } else {
            self.slots
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.seen)
                .unwrap()
                .0
        };
        self.slots[k] = Arrival {
            src,
            sid: h.stream_id,
            generation,
            end,
            seen: now,
            audio,
        };
        if !self.locked {
            self.master = Some(self.master.map_or(end, |m| m.max(end)));
        }
        if let Some((p, at)) = self.pending {
            if at.is_some() {
                self.activate(None);
            } else if p == i {
                self.activate(Some(start));
            } else if self.routes[p].nr == 0 {
                self.activate(None);
            }
        }
        self.dirty = true;
        if audio {
            Ingest::Audio { dt_us }
        } else {
            Ingest::Clock
        }
    }
    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    #[cfg_attr(not(feature = "inline-hotpath"), inline)]
    fn target_for_route(
        &self,
        route: &Route,
        m: i64,
        now: u64,
        incoming: Option<(Mac, u16, i64)>,
    ) -> (i64, Option<u64>) {
        let mut rx_end = i64::MAX;
        let mut rx_active = 0usize;
        let mut due: Option<u64> = None;
        for slot in &self.slots[..self.used] {
            if incoming.is_some_and(|(src, sid, _)| slot.src == src && slot.sid == sid) {
                continue;
            }
            if slot.audio
                && slot.generation == route.generation
                && now.saturating_sub(slot.seen) <= ACTIVE_US
                && (m - slot.end).abs() <= CLOCK_JUMP / 2
            {
                rx_active += 1;
                if slot.end < rx_end {
                    rx_end = slot.end;
                    due = Some(slot.seen.saturating_add(ACTIVE_US + 1));
                }
            }
        }
        if let Some((_, _, end)) = incoming {
            if (m - end).abs() <= CLOCK_JUMP / 2 {
                rx_active += 1;
                if end < rx_end {
                    rx_end = end;
                    due = Some(now.saturating_add(ACTIVE_US + 1));
                }
            }
        }
        let fallback = m - route.grace;
        let target = if rx_end == i64::MAX || rx_active < usize::from(route.audio_rx_count) {
            fallback
        } else if self.locked {
            // A locked clock master must never advance its processing frontier past its own
            // monotonic clock `m` due to echoed RX timestamps.
            fallback.max(rx_end.min(m))
        } else {
            fallback.max(rx_end)
        };
        (target, due)
    }
    #[cfg_attr(feature = "inline-hotpath", cold, inline(never))]
    fn resync_advance(&mut self, floor: i64, st: i64, generation: u64) {
        let span = Span::new(&self.storage, floor, (st - floor) as usize);
        let stride = self.storage.stride;
        for ch in 0..self.storage.channels {
            if self.rx_dirty.get(ch) {
                for r in span.parts(ch, stride) {
                    self.storage.rx[r].fill(0.);
                }
            }
            if self.tx_dirty.get(ch) {
                let base = ch * stride;
                self.storage.tx[base..base + stride].fill(0.);
            }
        }
        self.tx_dirty = ChMask::EMPTY;
        self.reset = true;
        let mut kept = 0usize;
        let mut max_end = st;
        for j in 0..self.used {
            let s = self.slots[j];
            if s.generation == generation && s.end > st {
                self.slots[kept] = s;
                kept += 1;
                max_end = max_end.max(s.end);
            }
        }
        self.used = kept;
        if !self.locked {
            self.master = Some(max_end);
        }
        self.proc_next = None;
        self.rx_floor = None;
        if let Some(i) = self.active {
            let route = &self.routes[i];
            if route.nt != 0 {
                self.stats.tx_skips += 1;
            }
            if route.step != 0 {
                self.proc_next = Some(st);
                self.rx_floor = Some(st);
                self.tx_floor = st;
            }
            let fixed_lead = self.tx_clock.fixed_lead();
            for index in 0..route.nt {
                let stream = &route.tx[index];
                if self.locked && stream.count == 0 {
                    continue;
                }
                let step = i64::from(stream.fpp);
                self.tx_read[index] += align(st - self.tx_read[index], step);
                if stream.count == 0 {
                    self.tx_wire_st[index] = self.tx_read[index];
                } else if self.tx_clock == TxClockMode::Recovered {
                    self.tx_wire_st[index] = self.tx_read[index];
                    self.tx_wire_anchored[index] = false;
                    self.tx_wire_from_clock[index] = false;
                } else {
                    self.tx_wire_st[index] = self.tx_read[index] + fixed_lead;
                }
            }
        }
    }
    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    fn refresh_locked_master(&mut self, now: u64) {
        let stamp = self.core.sample_time_now(now);
        let hw = self.master.map_or(i64::from(stamp), |m| expand(m, stamp));
        if self.master.is_some_and(|m| (hw - m).abs() > CLOCK_JUMP) {
            self.resync(hw);
        }
        self.master = Some(self.master.map_or(hw, |m| m.max(hw)));
    }
    #[cfg_attr(feature = "inline-hotpath", cold, inline(never))]
    fn resync(&mut self, st: i64) {
        self.resync_inner(st, true);
    }
    #[cfg_attr(feature = "inline-hotpath", cold, inline(never))]
    fn resync_inner(&mut self, st: i64, reset_master: bool) {
        self.clear();
        if reset_master {
            self.master = Some(st);
        }
        self.proc_next = None;
        if let Some(i) = self.active {
            let route = &self.routes[i];
            if route.nt != 0 {
                self.stats.tx_skips += 1;
            }
            if route.step != 0 {
                self.proc_next = Some(st);
                self.tx_floor = st;
            }
            let fixed_lead = self.tx_clock.fixed_lead();
            for index in 0..route.nt {
                let stream = &route.tx[index];
                if !reset_master && stream.count == 0 {
                    continue;
                }
                let step = i64::from(stream.fpp);
                self.tx_read[index] += align(st - self.tx_read[index], step);
                if stream.count == 0 {
                    self.tx_wire_st[index] = self.tx_read[index];
                } else if self.tx_clock == TxClockMode::Recovered {
                    self.tx_wire_st[index] = self.tx_read[index];
                    self.tx_wire_anchored[index] = false;
                    self.tx_wire_from_clock[index] = false;
                } else {
                    self.tx_wire_st[index] = self.tx_read[index] + fixed_lead;
                }
            }
        }
    }
    #[cfg_attr(feature = "inline-hotpath", cold, inline(never))]
    fn activate(&mut self, first: Option<i64>) {
        let Some((i, at)) = self.pending else { return };
        let Some(m) = self.master else { return };
        let fixed_lead = self.tx_clock.fixed_lead();
        let st = match at {
            Some(t) => {
                let target = expand(m, t);
                if m + fixed_lead < target {
                    return;
                }
                target
            }
            None => first.unwrap_or(m),
        };
        let desired = if at.is_some() { st - fixed_lead } else { st };
        // A pre-activation ring may contain an earlier epoch. Keep only its
        // intersection with the new live window, zeroing the discarded prefix.
        if let Some(floor) = self.rx_floor {
            if (desired - floor).abs() >= self.storage.ring_len as i64
                || desired < floor && m - desired > self.storage.ring_len as i64
            {
                self.clear();
            } else if desired > floor {
                let span = Span::new(&self.storage, floor, (desired - floor) as usize);
                for ch in 0..self.storage.channels {
                    if self.rx_dirty.get(ch) {
                        for r in span.parts(ch, self.storage.stride) {
                            self.storage.rx[r].fill(0.);
                        }
                    }
                }
            }
        }
        let route = &self.routes[i];
        if let Some(old) = self.active {
            let before = self.routes[old].width;
            let stride = self.storage.stride;
            let old_mask = self.routes[old].rx_mask;
            let new_mask = route.rx_mask;
            for ch in 0..before.max(route.width) {
                if old_mask.get(ch) && !new_mask.get(ch) && self.rx_dirty.get(ch) {
                    self.storage.rx[ch * stride..(ch + 1) * stride].fill(0.);
                    self.rx_dirty.clear(ch);
                }
            }
            if route.width != before || self.proc_next != Some(desired) {
                self.reset = true;
            }
        }
        self.active = Some(i);
        self.pending = None;
        self.stats.active_token = route.token;
        self.stats.active_fpp = 0;
        self.stats.active_tx_offset = 0;
        self.proc_next = (route.step != 0).then_some(desired);
        self.tx_floor = desired;
        self.rx_floor = self.proc_next;
        let pure_hw_tx = at.is_some() && route.audio_rx_count == 0;
        for index in 0..route.nt {
            let stream = &route.tx[index];
            let step = i64::from(stream.fpp);
            if stream.count == 0 {
                let aligned = align(st, step);
                self.tx_read[index] = aligned;
                self.tx_wire_st[index] = aligned;
                self.tx_wire_anchored[index] = true;
                self.tx_wire_from_clock[index] = true;
            } else {
                let read_aligned = align(desired, step);
                self.tx_read[index] = read_aligned;
                if self.tx_clock == TxClockMode::Recovered {
                    if pure_hw_tx {
                        self.tx_wire_st[index] = align(st, step);
                        self.tx_wire_anchored[index] = true;
                        self.tx_wire_from_clock[index] = true;
                    } else {
                        self.tx_wire_st[index] = read_aligned;
                        self.tx_wire_anchored[index] = false;
                        self.tx_wire_from_clock[index] = false;
                    }
                } else {
                    self.tx_wire_st[index] = read_aligned + fixed_lead;
                    self.tx_wire_anchored[index] = true;
                    self.tx_wire_from_clock[index] = false;
                }
                if self.stats.active_fpp == 0 {
                    self.stats.active_fpp = stream.fpp;
                }
            }
        }
    }
    /// After a drive, another bounded turn is ready without waiting for input.
    pub const fn has_backlog(&self) -> bool {
        self.dirty
    }

    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    pub fn next_deadline_us(&self, now: u64) -> Option<u64> {
        if self.dirty {
            return Some(now);
        }
        match (self.control_due, self.audio_due) {
            (Some(a), Some(b)) => Some(a.min(b).max(now)),
            (a, b) => a.or(b).map(|v| v.max(now)),
        }
    }
    /// Default safety net. Tick the control plane every turn, including timeouts.
    pub fn drive<E>(
        &mut self,
        now: u64,
        path: &mut Processing<'_>,
        mut emit: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        self.drive_with_stream(now, path, true, move |_, wire| emit(wire))
    }
    /// Use cached deadlines to skip idle service without starving independent work.
    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    pub fn drive_due<E>(
        &mut self,
        now: u64,
        path: &mut Processing<'_>,
        mut emit: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        self.drive_with_stream(now, path, false, move |_, wire| emit(wire))
    }
    /// The optional (slot, token) identifies each audio submission.
    /// Control and clock-only frames have no audio index.
    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    pub fn drive_with_stream<E>(
        &mut self,
        now: u64,
        path: &mut Processing<'_>,
        always: bool,
        mut emit: impl FnMut(Option<(usize, u32)>, &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        let mac = self.core.mac();
        let tick = self.control_due.is_some_and(|d| d <= now);
        if always || tick {
            let buf = &mut self.wire.0;
            let mut result = Ok(());
            let event = self.core.tick(now, |tx| {
                if result.is_ok() {
                    let n = tx.encode_eth(mac, buf).unwrap();
                    result = emit(None, &buf[..n]);
                }
            });
            // Tick cannot install a channel map or change the endpoint width.
            self.sync(now, event).unwrap();
            result?;
        }
        if !self.dirty && !tick && !self.audio_due.is_some_and(|d| d <= now) {
            return Ok(());
        }
        self.dirty = false;
        self.audio_due = None;
        if self.locked {
            self.refresh_locked_master(now);
        }
        let Some(m) = self.master else { return Ok(()) };
        // Software-driver routes with RX streams activate on the first packet of the new
        // generation (receive()), not eagerly on an older token's master clock.
        if self.pending.is_some_and(|(idx, at)| at.is_some() || self.routes[idx].nr == 0) {
            self.activate(None);
        }
        let fixed_lead = self.tx_clock.fixed_lead();
        let mut deadline = i64::MAX;
        if let Some((_, Some(st))) = self.pending {
            deadline = expand(m, st) - fixed_lead;
        }
        if let Some(i) = self.active {
            let r = &self.routes[i];
            if let Some(mut p) = self.proc_next {
                let (target, due) = self.target_for_route(r, m, now, None);
                if let Some(d) = due {
                    self.audio_due = Some(d);
                }
                let step = r.step;
                if target - p > r.stall_limit() {
                    let pos = p + align(target - p, step);
                    self.resync(pos);
                    self.master = Some(m);
                    p = pos;
                }
                let r = &self.routes[i];
                let oldest = r.tx[..r.nt]
                    .iter()
                    .zip(&self.tx_read)
                    .filter(|(s, _)| s.count != 0)
                    .map(|(_, t)| *t)
                    .min();
                // Stop production at the oldest reader. Drain ready blocks below
                // before resuming the bounded catch-up on the next turn.
                let limit = oldest.map_or(target, |t| target.min(t + self.storage.ring_len as i64));
                let mut blocks = 0;
                while p + step <= limit && blocks < BURST {
                    self.storage.block(
                        p,
                        step as usize,
                        r.width,
                        r.rx_mask,
                        r.tx_mask,
                        path,
                        &mut self.stats,
                        &mut self.reset,
                    );
                    self.tx_dirty.or_assign(r.tx_mask);
                    p += step;
                    blocks += 1;
                }
                self.proc_next = Some(p);
                self.rx_floor = Some(p);
                self.tx_floor = self.tx_floor.max(p - self.storage.ring_len as i64);
                if p + step <= target {
                    self.dirty = true;
                }
                // On a locked clock master, wake at the next sample boundary `p + step`
                // (or `p + step + r.grace` when trailing behind by grace) so steady-state
                // bidirectional audio paces cleanly at `fpp / sample_rate` without stalling
                // for `r.grace` whenever RX arrives slightly ahead of `m`.
                let next_st = if self.locked {
                    (p + step).max(m + 1)
                } else {
                    p + step + r.grace
                };
                deadline = deadline.min(next_st.min(p + step + r.grace));
            }
            // A software transmitter paced exclusively by the configured master's
            // clock-only packets already has an exact sample frontier. Extrapolating
            // a beacon to host dispatch time can permanently advance wire ST when
            // the OS delivers a burst of queued clock packets after a pause.
            let r = &self.routes[i];
            let clock_paced = !self.core.profile().is_hardware_io()
                && r.nr == 1
                && r.audio_rx_count == 0
                && self.core.active_config().is_some_and(|cfg| {
                    cfg.token == r.token && cfg.clock_master == r.rx[0].mac
                });
            let recovered_m = if clock_paced {
                Some(m)
            } else {
                self.core.recovered_sample_time(now).map(|st| expand(m, st))
            };
            self.stats.clock_recovered = recovered_m.is_some();
            for index in 0..r.nt {
                let stream = &r.tx[index];
                let clock = stream.count == 0;
                let step = i64::from(stream.fpp);
                let last = if clock {
                    m
                } else {
                    self.proc_next.unwrap() - step
                };
                if clock
                    && (last - self.tx_read[index] > STALL
                        || self.tx_read[index] - last > STALL + 2 * step)
                {
                    self.tx_read[index] += align(last - self.tx_read[index], step);
                    self.stats.tx_skips += 1;
                }
                if !clock && self.tx_read[index] <= last && self.tx_clock == TxClockMode::Recovered
                {
                    let diff = last - self.tx_read[index];
                    let ready_blocks = if diff == 0 {
                        1
                    } else {
                        (diff / step + 1).min(BURST as i64)
                    };
                    if let Some(m_now) = recovered_m {
                        let target_newest = align_up(m_now, step);
                        let target_first = target_newest - (ready_blocks - 1) * step;
                        if !self.tx_wire_anchored[index] || !self.tx_wire_from_clock[index] {
                            self.tx_wire_st[index] = target_first;
                            self.tx_wire_anchored[index] = true;
                            self.tx_wire_from_clock[index] = true;
                        } else {
                            let newest = self.tx_wire_st[index] + (ready_blocks - 1) * step;
                            let max_late = 2 * step;
                            let max_early = if self.locked {
                                4 * step
                            } else {
                                (4 * step).max(r.grace)
                            };
                            if m_now - newest > max_late {
                                if target_first > self.tx_wire_st[index] {
                                    self.tx_wire_st[index] = target_first;
                                    self.stats.tx_skips += 1;
                                }
                            } else if newest - m_now > max_early {
                                // Drop stale queued blocks in tx_read instead of rewinding wire_st
                                // backwards (which causes duplicate/out-of-order timestamps on wire).
                                let keep = ((target_newest - self.tx_wire_st[index]) / step + 1)
                                    .clamp(1, ready_blocks);
                                let desired_read = last - (keep - 1) * step;
                                if desired_read > self.tx_read[index] {
                                    self.tx_read[index] = desired_read;
                                    self.stats.tx_skips += 1;
                                } else if self.tx_wire_st[index] - m_now > CLOCK_JUMP / 2 {
                                    self.tx_wire_st[index] = target_first;
                                    self.stats.tx_skips += 1;
                                } else {
                                    // Waiting on the clock is not runnable work. Busy retrying
                                    // here prevents the host runner from reading clock packets.
                                    let wait = (newest - m_now - max_early) as u64;
                                    let rate = u64::from(self.stats.active_rate.max(1));
                                    let us = (wait * 1_000_000).div_ceil(rate);
                                    let due = now.saturating_add(us);
                                    self.audio_due =
                                        Some(self.audio_due.map_or(due, |d| d.min(due)));
                                    continue;
                                }
                            }
                        }
                    } else if !self.tx_wire_anchored[index] {
                        self.tx_wire_st[index] = self.tx_read[index];
                        self.tx_wire_anchored[index] = true;
                    }
                }
                let mut sent = 0;
                while self.tx_read[index] <= last && sent < BURST {
                    let read_pos = self.tx_read[index];
                    let wire_st = if clock {
                        read_pos
                    } else if self.tx_clock == TxClockMode::Recovered {
                        self.tx_wire_st[index]
                    } else {
                        read_pos + fixed_lead
                    };
                    let (len, peak) = self.storage.encode(
                        &mut self.wire.0,
                        mac,
                        r.token,
                        stream,
                        wire_st,
                        read_pos,
                        self.tx_floor,
                    );
                    if let Err(e) = emit((!clock).then_some((index, r.token)), &self.wire.0[..len]) {
                        self.dirty = true;
                        return Err(e);
                    }
                    if clock {
                        self.stats.tx_clock_pkts += 1;
                    } else {
                        self.stats.tx_audio_pkts += 1;
                        self.stats.tx_peak = self.stats.tx_peak.max(peak);
                        self.stats.active_tx_offset = (wire_st - read_pos) as i32;
                        self.tx_wire_st[index] = wire_st + step;
                    }
                    self.tx_read[index] = read_pos + step;
                    sent += 1;
                }
                if self.tx_read[index] <= last {
                    self.dirty = true;
                }
                if clock {
                    deadline = deadline.min(self.tx_read[index]);
                }
            }
        }
        if self.locked && deadline != i64::MAX {
            let due = self.core.clock().deadline_for_st(now, deadline as u32);
            self.audio_due = Some(self.audio_due.map_or(due, |t| t.min(due)));
        }
        Ok(())
    }
}
impl AudioStorage<'_> {
    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    fn encode(
        &self,
        wire: &mut [u8],
        mac: Mac,
        token: u32,
        s: &Stream,
        wire_st: i64,
        read_pos: i64,
        floor: i64,
    ) -> (usize, f32) {
        eth::write_header(mac, s.mac, None, wire);
        audio::write_header(
            &AudioPacketHeader {
                config_token: token,
                sample_time: wire_st as u32,
                fpp: s.fpp,
                stream_id: s.sid,
            },
            &mut wire[ETH_HEADER_LEN..],
        );
        let mut peak = 0.;
        let mut off = PREFIX;
        if s.count != 0 {
            let frames = s.fpp as usize;
            let start = read_pos;
            let skip = if start < floor {
                (floor - start).min(frames as i64) as usize
            } else {
                0
            };
            let span = Span::new(self, start + skip as i64, frames - skip);
            for &ch in s.channels() {
                if skip != 0 {
                    wire[off..off + skip * 4].fill(0);
                    off += skip * 4;
                }
                for r in span.parts(ch as usize, self.stride) {
                    let n = r.len() * 4;
                    (self.encode_fn)(&self.tx[r], &mut wire[off..off + n], &mut peak);
                    off += n;
                }
            }
        }
        (eth::pad_frame(wire, off), peak)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use crate::audio::{encode_audio_packet, AudioPacketHeader};
    use crate::driver::DriverIdentity;
    use crate::eth::encode_eth_frame;
    use crate::header::{
        CommonHeader, HEADER_LEN, OP_STREAM_SET_CONFIG, PROTO_VERSION, SVC_STREAM, SVC_VER_STREAM,
    };
    use std::vec;
    use std::vec::Vec;

    fn set_cfg_eth(
        our: Mac,
        ctrl: Mac,
        peer: Mac,
        tok: u32,
        tx_chs: &[u16],
        rx_map: &[(u16, u16)],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&tok.to_le_bytes());
        body.extend_from_slice(&48_000u32.to_le_bytes());
        body.extend_from_slice(&peer.0);
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&[0x11u8; 16]);
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        let start = body.len();
        body.extend_from_slice(&peer.0);
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&7u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&32u16.to_le_bytes());
        body.extend_from_slice(&0x0380u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&(tx_chs.len() as u16).to_le_bytes());
        for &c in tx_chs {
            body.extend_from_slice(&c.to_le_bytes());
        }
        while (body.len() - start) % 4 != 0 {
            body.push(0);
        }
        body.extend_from_slice(&peer.0);
        body.extend_from_slice(&3u16.to_le_bytes());
        body.extend_from_slice(&0x0004u16.to_le_bytes());
        body.extend_from_slice(&32u16.to_le_bytes());
        body.extend_from_slice(&0x0380u16.to_le_bytes());
        body.extend_from_slice(&(rx_map.len() as u16).to_le_bytes());
        for &(sc, lc) in rx_map {
            body.extend_from_slice(&sc.to_le_bytes());
            body.extend_from_slice(&lc.to_le_bytes());
        }
        let hdr = CommonHeader {
            proto_version: PROTO_VERSION,
            context_id: 1,
            service_version: SVC_VER_STREAM,
            src_port: SVC_STREAM,
            dst_port: 0x64 + SVC_STREAM,
            opcode: OP_STREAM_SET_CONFIG,
            msg_class: 0,
            reserved: 0,
            cookie_a: 1,
            cookie_b: 2,
        };
        let mut payload = vec![0u8; HEADER_LEN + body.len()];
        hdr.encode(&mut payload[..HEADER_LEN]).unwrap();
        payload[HEADER_LEN..].copy_from_slice(&body);
        let mut wire = vec![0u8; 1518];
        let n = encode_eth_frame(ctrl, our, None, &payload, &mut wire).unwrap();
        wire.truncate(n);
        wire
    }

    fn audio_eth(peer: Mac, our: Mac, tok: u32, st: u32, ch_count: usize, val: f32) -> Vec<u8> {
        let ch = [val; 32];
        let refs: Vec<&[f32]> = (0..ch_count).map(|_| &ch[..]).collect();
        let hdr = AudioPacketHeader {
            config_token: tok,
            sample_time: st,
            fpp: 32,
            stream_id: 3,
        };
        let mut payload = vec![0u8; 1518];
        let plen = encode_audio_packet(&hdr, &refs, &mut payload).unwrap();
        let mut wire = vec![0u8; 1518];
        let n = encode_eth_frame(peer, our, None, &payload[..plen], &mut wire).unwrap();
        wire.truncate(n);
        wire
    }

    #[test]
    fn dirty_channel_clear_only_touches_dirty_rows() {
        let our = Mac([0x02, 0, 0, 0, 0, 0x99]);
        let ctrl = Mac([0x02, 0, 0, 0, 0, 0x02]);
        let peer = Mac([0x02, 0, 0, 0, 0, 0x04]);
        let ring = 4096usize;
        let mut rx = vec![99.0f32; 8 * ring];
        let mut tx = vec![88.0f32; 8 * ring];
        let mut dp = AudioDatapath::new_unconfigured();
        let prof = NodeProfile::software_driver(
            DriverIdentity::new(our, "test-dirty", "17.3.37.122", 8).unwrap(),
        );
        dp.init_in_place(
            AudioStorage::try_new(&mut rx, &mut tx, 8, ring).unwrap(),
            prof,
            0,
            TxClockMode::Recovered,
        )
        .unwrap();
        // Initial init_in_place sanitizes every channel once.
        assert!(dp.storage.rx.iter().all(|&v| v == 0.0));
        assert!(dp.storage.tx.iter().all(|&v| v == 0.0));
        assert!(!dp.rx_dirty.get(0) && !dp.rx_dirty.get(7));
        assert!(!dp.tx_dirty.get(0) && !dp.tx_dirty.get(7));

        // Plant sentinels across entire untouched rows 3..8.
        dp.storage.rx[3 * ring..8 * ring].fill(456.0);
        dp.storage.tx[3 * ring..8 * ring].fill(789.0);

        // Configure ch 0..3 via real ingest + drive so production paths set dirty masks.
        let cfg1 = set_cfg_eth(our, ctrl, peer, 1, &[0, 1, 2], &[(0x0f00, 0), (0x0f01, 1), (0x0f02, 2)]);
        dp.ingest(&cfg1, 1_000, |_| Ok::<_, ()>(())).unwrap();
        dp.drive(1_000, &mut Processing::Passthrough, |_| Ok::<_, ()>(())).unwrap();

        let p1 = audio_eth(peer, our, 1, 0x10_0000, 3, 0.5);
        dp.ingest(&p1, 2_000, |_| Ok::<_, ()>(())).unwrap();
        dp.drive(2_000, &mut Processing::Passthrough, |_| Ok::<_, ()>(())).unwrap();
        for ch in 0..3 {
            assert!(dp.rx_dirty.get(ch) && dp.tx_dirty.get(ch));
        }
        for ch in 3..8 {
            assert!(!dp.rx_dirty.get(ch) && !dp.tx_dirty.get(ch));
        }

        // resync_advance clears only dirty rx prefix and dirty tx rows while keeping rx_dirty set.
        let p2 = audio_eth(peer, our, 1, 0x10_0020, 3, 0.25);
        dp.ingest(&p2, 2_500, |_| Ok::<_, ()>(())).unwrap();
        let active_gen = dp.routes[dp.active.unwrap()].generation;
        dp.resync_advance(0x10_0020, 0x10_0040, active_gen);
        for ch in 0..3 {
            assert!(dp.rx_dirty.get(ch));
            assert!(!dp.tx_dirty.get(ch));
            assert!(dp.storage.tx[ch * ring..(ch + 1) * ring].iter().all(|&v| v == 0.0));
        }
        assert!(dp.storage.rx[3 * ring..8 * ring].iter().all(|&v| v == 456.0));
        assert!(dp.storage.tx[3 * ring..8 * ring].iter().all(|&v| v == 789.0));

        // Shrinking active route via activate() zeroes dropped rx channels 1..3 and clears their rx_dirty bits.
        let cfg2 = set_cfg_eth(our, ctrl, peer, 2, &[0], &[(0x0f00, 0)]);
        dp.ingest(&cfg2, 3_000, |_| Ok::<_, ()>(())).unwrap();
        let p3 = audio_eth(peer, our, 2, 0x10_0060, 1, 0.75);
        dp.ingest(&p3, 3_500, |_| Ok::<_, ()>(())).unwrap();
        dp.drive(3_500, &mut Processing::Passthrough, |_| Ok::<_, ()>(())).unwrap();
        assert!(dp.rx_dirty.get(0));
        for ch in 1..3 {
            assert!(!dp.rx_dirty.get(ch));
            assert!(dp.storage.rx[ch * ring..(ch + 1) * ring].iter().all(|&v| v == 0.0));
        }
        assert!(dp.storage.rx[3 * ring..8 * ring].iter().all(|&v| v == 456.0));
        assert!(dp.storage.tx[3 * ring..8 * ring].iter().all(|&v| v == 789.0));

        // clear() zeroes remaining dirty rows and leaves full untouched rows intact.
        dp.clear();
        assert!(dp.storage.rx[0..ring].iter().all(|&v| v == 0.0));
        assert!(dp.storage.tx[0..ring].iter().all(|&v| v == 0.0));
        assert!(dp.storage.rx[3 * ring..8 * ring].iter().all(|&v| v == 456.0));
        assert!(dp.storage.tx[3 * ring..8 * ring].iter().all(|&v| v == 789.0));
        assert!(!dp.rx_dirty.get(0) && !dp.tx_dirty.get(0));
    }
}
