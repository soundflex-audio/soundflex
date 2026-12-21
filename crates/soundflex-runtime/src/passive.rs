//! Passive read-only SoundGrid capture engine and runner (`ZERO L2 TX`).
//!
//! Pairs [`soundflex_protocol::observer::PassiveTopologyObserver`] with a multi-stream
//! `sample_time`-aligned planar `f32` ring buffer and drives any `AudioStage` (such as an
//! `rx_only` [`crate::AudioPipeStage`]) symmetrically to [`crate::run_datapath_loop`].
//!
//! By construction, [`run_passive_capture_loop`] never invokes `Link::send_raw`.

use crate::runner::{DatapathMetrics, Histogram, Options};
use crate::transport::{
    set_current_thread_affinity, Link, RtGuard, TransportChoice, TransportConfig, TransportError,
    TransportPurpose, TransportStats,
};
use soundflex_protocol::{
    audio::{self, AudioPacketView},
    control::{StreamConfig, MAX_RX_STREAMS, MAX_STREAM_CHANNELS},
    datapath::{
        AudioStage, AudioStorage, GRACE_HEADROOM_SAMPLES, MAX_CHANNELS, MAX_FPP,
        MAX_GRACE_SAMPLES, MIN_GRACE_SAMPLES,
    },
    eth::{self, Mac},
    observer::{ObserverEvent, PassiveTopologyObserver},
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

const BURST: usize = 64;
const STALL: i64 = 2000;
const CLOCK_JUMP: i64 = 4096;
const ACTIVE_US: u64 = 200_000;
/// Cold-start blind discovery window when joining a live steady-state SoundGrid stream
/// without having observed `set_config` or `get_rx_table.reply` yet.
const BLIND_DISCOVERY_US: u64 = 60_000;

#[inline]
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

#[derive(Clone, Copy)]
struct ChMask([u32; 4]);

impl ChMask {
    const EMPTY: Self = Self([0; 4]);

    #[inline(always)]
    fn set(&mut self, ch: usize) {
        self.0[ch >> 5] |= 1u32 << (ch & 31);
    }

    #[inline(always)]
    fn get(&self, ch: usize) -> bool {
        (self.0[ch >> 5] & (1u32 << (ch & 31))) != 0
    }
}

#[derive(Clone, Copy)]
struct PassiveRxStream {
    mac: Mac,
    sid: u16,
    fpp: u16,
    count: u8,
    map: [u8; MAX_STREAM_CHANNELS],
}

impl PassiveRxStream {
    const EMPTY: Self = Self {
        mac: Mac::ZERO,
        sid: 0,
        fpp: 0,
        count: 0,
        map: [0; MAX_STREAM_CHANNELS],
    };

    fn channels(&self) -> &[u8] {
        &self.map[..self.count as usize]
    }
}

#[derive(Clone, Copy)]
struct BlindStream {
    src_mac: Mac,
    sid: u16,
    fpp: u16,
    ch_count: u8,
}

impl BlindStream {
    const EMPTY: Self = Self {
        src_mac: Mac::ZERO,
        sid: 0,
        fpp: 0,
        ch_count: 0,
    };
}

struct BlindDiscovery {
    token: u32,
    started_us: u64,
    streams: [BlindStream; MAX_RX_STREAMS],
    count: usize,
}

impl BlindDiscovery {
    fn new(token: u32, started_us: u64) -> Self {
        Self {
            token,
            started_us,
            streams: [BlindStream::EMPTY; MAX_RX_STREAMS],
            count: 0,
        }
    }

    fn record(&mut self, src_mac: Mac, sid: u16, fpp: u16, ch_count: u8) {
        if let Some(slot) = self.streams[..self.count]
            .iter_mut()
            .find(|s| s.src_mac == src_mac && s.sid == sid)
        {
            slot.fpp = fpp;
            slot.ch_count = slot.ch_count.max(ch_count);
            return;
        }
        if self.count < MAX_RX_STREAMS {
            self.streams[self.count] = BlindStream {
                src_mac,
                sid,
                fpp,
                ch_count,
            };
            self.count += 1;
        }
    }
}

struct PassiveRoute {
    token: u32,
    is_blind: bool,
    rx: [PassiveRxStream; MAX_RX_STREAMS],
    nr: usize,
    audio_rx_count: u8,
    width: usize,
    rx_mask: ChMask,
    step: i64,
    grace: i64,
}

impl PassiveRoute {
    fn from_config(
        cfg: &StreamConfig,
        channel_limit: usize,
        ring_len: usize,
    ) -> Option<Self> {
        let nr = usize::from(cfg.rx_count).min(MAX_RX_STREAMS);
        let mut rx = [PassiveRxStream::EMPTY; MAX_RX_STREAMS];
        let mut width = 0usize;
        let mut rx_mask = ChMask::EMPTY;
        let mut audio_rx_count = 0u8;
        let mut latency = 0i64;
        let mut largest = 0i64;
        let mut smallest = i64::MAX;

        for (dst, r) in rx.iter_mut().zip(cfg.rx_streams().iter().take(nr)) {
            let fpp = usize::from(r.fpp);
            if !(1..=MAX_FPP).contains(&fpp) {
                continue;
            }
            dst.mac = r.src_mac;
            dst.sid = r.stream_id;
            dst.fpp = r.fpp;
            let mut valid_ch = 0u8;
            for pair in r.map() {
                let local = usize::from(pair.local_ch);
                if local >= channel_limit || local >= MAX_CHANNELS {
                    return None;
                }
                dst.map[valid_ch as usize] = local as u8;
                rx_mask.set(local);
                width = width.max(local + 1);
                valid_ch += 1;
            }
            dst.count = valid_ch;
            if valid_ch > 0 {
                audio_rx_count += 1;
                latency = latency.max(i64::from(r.latency_samples));
                largest = largest.max(i64::from(r.fpp));
                smallest = smallest.min(i64::from(r.fpp));
            }
        }

        let step = if largest > 0 { smallest } else { 0 };
        let max_grace = AudioStorage::max_grace_for_ring(ring_len) as i64;
        let grace = if largest == 0 {
            0
        } else {
            let raw = (latency + 2 * largest).clamp(
                MIN_GRACE_SAMPLES as i64,
                MAX_GRACE_SAMPLES as i64,
            );
            raw.min(max_grace.max(GRACE_HEADROOM_SAMPLES as i64))
        };

        Some(Self {
            token: cfg.token,
            is_blind: false,
            rx,
            nr,
            audio_rx_count,
            width,
            rx_mask,
            step,
            grace,
        })
    }

    /// Synthesize a deterministic fallback route from streams observed during the cold-start
    /// blind discovery window, ordered by `(src_mac, stream_id)` and mapped sequentially to
    /// `local_ch = 0..total_ch` (clamped to `channel_limit`).
    fn from_blind(
        disc: &mut BlindDiscovery,
        channel_limit: usize,
        ring_len: usize,
    ) -> Option<Self> {
        if disc.count == 0 || channel_limit == 0 {
            return None;
        }
        let active = &mut disc.streams[..disc.count];
        active.sort_by_key(|s| (s.src_mac.0, s.sid));

        let cap = channel_limit.min(MAX_CHANNELS);
        let mut rx = [PassiveRxStream::EMPTY; MAX_RX_STREAMS];
        let mut nr = 0usize;
        let mut audio_rx_count = 0u8;
        let mut next_ch = 0usize;
        let mut rx_mask = ChMask::EMPTY;
        let mut largest = 0i64;
        let mut smallest = i64::MAX;

        for s in active.iter() {
            let fpp = usize::from(s.fpp);
            if !(1..=MAX_FPP).contains(&fpp) || s.ch_count == 0 {
                continue;
            }
            let take = usize::from(s.ch_count)
                .min(cap.saturating_sub(next_ch))
                .min(MAX_STREAM_CHANNELS);
            if take == 0 {
                break;
            }
            let dst = &mut rx[nr];
            dst.mac = s.src_mac;
            dst.sid = s.sid;
            dst.fpp = s.fpp;
            dst.count = take as u8;
            for i in 0..take {
                let local = next_ch + i;
                dst.map[i] = local as u8;
                rx_mask.set(local);
            }
            next_ch += take;
            nr += 1;
            audio_rx_count += 1;
            largest = largest.max(i64::from(s.fpp));
            smallest = smallest.min(i64::from(s.fpp));
        }

        if audio_rx_count == 0 {
            return None;
        }

        let max_grace = AudioStorage::max_grace_for_ring(ring_len) as i64;
        let grace = (2 * largest)
            .clamp(MIN_GRACE_SAMPLES as i64, MAX_GRACE_SAMPLES as i64)
            .min(max_grace.max(GRACE_HEADROOM_SAMPLES as i64));

        Some(Self {
            token: disc.token,
            is_blind: true,
            rx,
            nr,
            audio_rx_count,
            width: next_ch,
            rx_mask,
            step: smallest,
            grace,
        })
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
    end: i64,
    seen: u64,
    audio: bool,
}

impl Arrival {
    const EMPTY: Self = Self {
        src: Mac::ZERO,
        sid: 0,
        end: 0,
        seen: 0,
        audio: false,
    };
}

/// Read-only capture statistics mirrored into [`DatapathMetrics`] by [`run_passive_capture_loop`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PassiveStats {
    pub rx_audio_pkts: u64,
    pub rx_clock_pkts: u64,
    pub rx_valid: u64,
    pub rx_duplicate_or_late: u64,
    pub rx_gaps: u64,
    pub rx_miss: u64,
    pub non_finite_rx: u64,
    pub ring_overrun: u64,
    pub stage_errors: u64,
    pub rx_peak: f32,
    pub active_token: u32,
    pub active_fpp: u16,
    pub active_rate: u32,
}

/// Pure in-memory passive SoundGrid capture engine (no I/O, zero TX).
///
/// Tracks topology via [`PassiveTopologyObserver`], aligns multi-stream RX audio onto a single
/// planar `f32` ring buffer, sanitizes non-finite (`NaN`/`Inf`) samples to `0.0` (preserving all
/// finite samples bit-transparently), and feeds aligned blocks to any `AudioStage`.
pub struct PassiveAudioEngine {
    observer: PassiveTopologyObserver,
    channels: usize,
    ring_len: usize,
    ring_mask: usize,
    rx_ring: Vec<f32>,
    work_in: Vec<[f32; MAX_FPP]>,
    work_out: Vec<[f32; MAX_FPP]>,
    route: Option<PassiveRoute>,
    blind: Option<BlindDiscovery>,
    slots: [Arrival; MAX_RX_STREAMS],
    used: usize,
    master: Option<i64>,
    proc_next: Option<i64>,
    rx_floor: Option<i64>,
    stage_rate: u32,
    dirty: bool,
    stats: PassiveStats,
}

impl PassiveAudioEngine {
    pub fn new(target_mac: Mac, channels: usize, ring_len: usize) -> Result<Self, TransportError> {
        if !(1..=MAX_CHANNELS).contains(&channels) {
            return Err(TransportError(format!(
                "invalid passive capture channels {channels} (expected 1..={MAX_CHANNELS})"
            )));
        }
        if !AudioStorage::is_valid_ring_len(ring_len) {
            return Err(TransportError(format!(
                "invalid passive capture ring_len {ring_len}"
            )));
        }
        let observer = PassiveTopologyObserver::new(target_mac);
        let initial_rate = observer.sample_rate();
        Ok(Self {
            observer,
            channels,
            ring_len,
            ring_mask: ring_len - 1,
            rx_ring: vec![0.0f32; channels * ring_len],
            work_in: vec![[0.0f32; MAX_FPP]; channels],
            work_out: vec![[0.0f32; MAX_FPP]; channels],
            route: None,
            blind: None,
            slots: [Arrival::EMPTY; MAX_RX_STREAMS],
            used: 0,
            master: None,
            proc_next: None,
            rx_floor: None,
            stage_rate: 0,
            dirty: false,
            stats: PassiveStats {
                active_rate: initial_rate,
                ..PassiveStats::default()
            },
        })
    }

    pub fn observer(&self) -> &PassiveTopologyObserver {
        &self.observer
    }

    pub fn stats(&self) -> &PassiveStats {
        &self.stats
    }

    pub fn has_backlog(&self) -> bool {
        self.dirty
    }

    /// True if the currently active capture route was synthesized via cold-start blind discovery
    /// (waiting for an authoritative `set_config` or `get_rx_table.reply` to supersede it).
    pub fn is_blind_route(&self) -> bool {
        self.route.as_ref().is_some_and(|r| r.is_blind)
    }

    pub fn publish_metrics(&mut self, metrics: &DatapathMetrics, max_dt_us: u64) {
        let rx_peak = core::mem::take(&mut self.stats.rx_peak);
        metrics
            .rx_peak_bits
            .fetch_max(rx_peak.to_bits(), Ordering::Relaxed);
        metrics.max_dt_us.store(max_dt_us, Ordering::Relaxed);
        metrics
            .active_token
            .store(self.stats.active_token, Ordering::Relaxed);
        metrics
            .active_fpp
            .store(self.stats.active_fpp.into(), Ordering::Relaxed);
        metrics
            .active_rate
            .store(self.stats.active_rate, Ordering::Relaxed);
        metrics.valid.store(self.stats.rx_valid, Ordering::Relaxed);
        metrics
            .duplicate
            .store(self.stats.rx_duplicate_or_late, Ordering::Relaxed);
        metrics
            .overrun
            .store(self.stats.ring_overrun, Ordering::Relaxed);
        metrics
            .stage_errors
            .store(self.stats.stage_errors, Ordering::Relaxed);
        metrics
            .rx_audio_pkts
            .store(self.stats.rx_audio_pkts, Ordering::Relaxed);
        metrics
            .rx_clock_pkts
            .store(self.stats.rx_clock_pkts, Ordering::Relaxed);
        metrics.rx_gaps.store(self.stats.rx_gaps, Ordering::Relaxed);
        metrics.rx_miss.store(self.stats.rx_miss, Ordering::Relaxed);
        metrics
            .non_finite_rx
            .store(self.stats.non_finite_rx, Ordering::Relaxed);
    }

    fn clear_ring(&mut self) {
        self.rx_ring.fill(0.0);
        self.used = 0;
        self.master = None;
        self.proc_next = None;
        self.rx_floor = None;
        self.dirty = false;
    }

    fn apply_active_config<S: AudioStage>(&mut self, stage: &mut S) {
        self.blind = None;
        self.clear_ring();
        self.route = self
            .observer
            .active_config()
            .and_then(|cfg| PassiveRoute::from_config(cfg, self.channels, self.ring_len));
        self.activate_current_route(stage);
    }

    fn activate_current_route<S: AudioStage>(&mut self, stage: &mut S) {
        let rate = self.observer.sample_rate();
        self.stats.active_rate = rate;
        if let Some(ref r) = self.route {
            self.stats.active_token = r.token;
            self.stats.active_fpp = r.step as u16;
        } else {
            self.stats.active_token = 0;
            self.stats.active_fpp = 0;
        }
        stage.on_reset();
        if rate != 0 {
            if stage.on_sample_rate(rate) {
                self.stage_rate = rate;
            } else {
                self.stage_rate = 0;
            }
        }
    }

    fn maybe_commit_blind_discovery<S: AudioStage>(&mut self, now_us: u64, stage: &mut S) -> bool {
        let ready = self
            .blind
            .as_ref()
            .is_some_and(|d| d.count > 0 && now_us.saturating_sub(d.started_us) >= BLIND_DISCOVERY_US);
        if !ready {
            return false;
        }
        let mut disc = self.blind.take().unwrap();
        let Some(route) = PassiveRoute::from_blind(&mut disc, self.channels, self.ring_len) else {
            return false;
        };
        self.clear_ring();
        self.route = Some(route);
        self.activate_current_route(stage);
        true
    }

    /// Ingest one raw Layer-2 Ethernet frame (zero TX).
    ///
    /// Whenever `PassiveTopologyObserver` produces an [`ObserverEvent`], `on_event` is invoked on
    /// the cold path AFTER any route reset / sample-rate update has been applied to `stage`, so
    /// `stage` already reflects the exact new epoch (e.g. `AudioPipeStage::epoch()`).
    ///
    /// Returns `Some(dt_us)` when an in-order audio packet produced an inter-arrival measurement.
    pub fn ingest<S, E>(
        &mut self,
        raw: &[u8],
        now_us: u64,
        stage: &mut S,
        mut on_event: E,
    ) -> Option<u64>
    where
        S: AudioStage,
        E: FnMut(&PassiveTopologyObserver, ObserverEvent, &S),
    {
        let frame = eth::parse_eth_frame(raw)?;
        if frame.dst == self.observer.target_mac() {
            if let Some(pkt) = audio::parse_audio_packet(frame.payload) {
                if let Some(ev) = self.observer.observe_audio_token(pkt.header.config_token) {
                    if matches!(ev, ObserverEvent::ActiveConfigChanged { .. }) {
                        self.apply_active_config(stage);
                    }
                    on_event(&self.observer, ev, stage);
                }
                return self.receive_audio(frame.src, pkt, now_us, stage);
            }
        }

        if let Some(ev) = self.observer.observe_control_frame(&frame) {
            match ev {
                ObserverEvent::ActiveConfigChanged { .. } => {
                    self.apply_active_config(stage);
                }
                ObserverEvent::ClockUpdated { sample_rate, .. } => {
                    self.stats.active_rate = sample_rate;
                    if sample_rate != 0 && self.stage_rate != sample_rate {
                        if stage.on_sample_rate(sample_rate) {
                            self.stage_rate = sample_rate;
                        } else {
                            self.stage_rate = 0;
                        }
                    }
                }
                _ => {}
            }
            on_event(&self.observer, ev, stage);
        }
        None
    }

    fn receive_audio<S: AudioStage>(
        &mut self,
        src: Mac,
        pkt: AudioPacketView<'_>,
        now_us: u64,
        stage: &mut S,
    ) -> Option<u64> {
        let h = pkt.header;
        let avail_ch = pkt.available_channels();
        let fpp = usize::from(h.fpp);

        // Cold-start blind discovery fallback: if no authoritative config has been seen yet
        // (or a blind route encounters a new config_token), collect active audio streams for
        // `BLIND_DISCOVERY_US` and synthesize a deterministic initial route.
        let need_blind = match self.route {
            None => true,
            Some(ref r) if r.is_blind && r.token != h.config_token => {
                if avail_ch > 0 && (1..=MAX_FPP).contains(&fpp) {
                    self.clear_ring();
                    self.route = None;
                    true
                } else {
                    false
                }
            }
            Some(_) => false,
        };
        if need_blind {
            if avail_ch > 0 && (1..=MAX_FPP).contains(&fpp) {
                let ch_u8 = avail_ch.min(MAX_STREAM_CHANNELS) as u8;
                let reset_window = self
                    .blind
                    .as_ref()
                    .is_none_or(|d| d.token != h.config_token);
                if reset_window {
                    self.blind = Some(BlindDiscovery::new(h.config_token, now_us));
                }
                if let Some(ref mut disc) = self.blind {
                    disc.record(src, h.stream_id, h.fpp, ch_u8);
                }
                if !self.maybe_commit_blind_discovery(now_us, stage) {
                    return None;
                }
            } else {
                return None;
            }
        }

        let route = self.route.as_ref()?;
        if route.token != h.config_token {
            return None;
        }
        let (stream_idx, stream_fpp, stream_count) = {
            let (idx, s) = route.rx[..route.nr]
                .iter()
                .enumerate()
                .find(|(_, r)| r.mac == src && r.sid == h.stream_id)?;
            (idx, s.fpp, s.count)
        };
        let frames = usize::from(h.fpp);
        let bytes = frames * 4;
        if h.fpp != stream_fpp || pkt.samples_raw.len() < bytes * usize::from(stream_count) {
            return None;
        }

        let is_audio = stream_count != 0;
        if is_audio {
            self.stats.rx_audio_pkts += 1;
        } else {
            self.stats.rx_clock_pkts += 1;
        }

        let start = self
            .master
            .map_or(i64::from(h.sample_time), |m| expand(m, h.sample_time));
        let end = start + frames as i64;

        let mut idx = self.slots[..self.used]
            .iter()
            .position(|s| s.src == src && s.sid == h.stream_id);
        let old = idx.map(|k| self.slots[k]);

        if old.is_some_and(|s| start < s.end)
            || (is_audio && self.proc_next.or(self.rx_floor).is_some_and(|p| start < p))
        {
            self.stats.rx_duplicate_or_late += 1;
            return None;
        }

        let mut dt_us = None;
        if let Some(prev) = old {
            if start > prev.end {
                self.stats.rx_gaps += 1;
                self.stats.rx_miss += (start - prev.end) as u64;
            }
            if is_audio {
                dt_us = Some(now_us.saturating_sub(prev.seen));
            }
        }

        if is_audio {
            let floor = self.proc_next.or(self.rx_floor).unwrap_or(start);
            let overrun = end - floor > self.ring_len as i64;
            let m_next = self.master.map_or(end, |m| m.max(end));
            let stalled = !overrun && {
                let r = self.route.as_ref().unwrap();
                let limit = r.stall_limit();
                if r.step <= 0 || m_next - floor <= limit {
                    false
                } else {
                    let target =
                        self.target_for_route(r, m_next, now_us, Some((src, h.stream_id, end)));
                    target - floor > limit
                }
            };
            if overrun || stalled {
                if overrun {
                    self.stats.ring_overrun += 1;
                }
                let step = self.route.as_ref().unwrap().step;
                let anchor = if step > 0 { align(start, step) } else { start };
                self.rx_ring.fill(0.0);
                self.used = 0;
                self.master = Some(anchor);
                self.proc_next = Some(anchor);
                self.rx_floor = Some(anchor);
                stage.on_reset();
                idx = None;
            }

            let step = self.route.as_ref().unwrap().step;
            if self.proc_next.is_none() && step > 0 {
                self.proc_next = Some(start);
                self.rx_floor = Some(start);
            } else {
                self.rx_floor.get_or_insert(self.proc_next.unwrap_or(start));
            }

            let offset = (start as usize) & self.ring_mask;
            let first = frames.min(self.ring_len - offset);
            let tail = frames - first;
            let route = self.route.as_ref().unwrap();
            let stream = &route.rx[stream_idx];

            for (&ch, raw_ch) in stream
                .channels()
                .iter()
                .zip(pkt.samples_raw.chunks_exact(bytes))
            {
                let base = usize::from(ch) * self.ring_len;
                let pos = base + offset;
                let first_bytes = first * 4;
                decode_segment_sanitized(
                    &raw_ch[..first_bytes],
                    &mut self.rx_ring[pos..pos + first],
                    &mut self.stats.rx_peak,
                    &mut self.stats.non_finite_rx,
                );
                if tail != 0 {
                    decode_segment_sanitized(
                        &raw_ch[first_bytes..first_bytes + tail * 4],
                        &mut self.rx_ring[base..base + tail],
                        &mut self.stats.rx_peak,
                        &mut self.stats.non_finite_rx,
                    );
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
            end,
            seen: now_us,
            audio: is_audio,
        };
        self.master = Some(self.master.map_or(end, |m| m.max(end)));
        self.dirty = true;
        dt_us
    }

    fn target_for_route(
        &self,
        route: &PassiveRoute,
        m: i64,
        now_us: u64,
        incoming: Option<(Mac, u16, i64)>,
    ) -> i64 {
        let mut rx_end = i64::MAX;
        let mut rx_active = 0usize;
        for slot in &self.slots[..self.used] {
            if incoming.is_some_and(|(src, sid, _)| slot.src == src && slot.sid == sid) {
                continue;
            }
            if slot.audio
                && now_us.saturating_sub(slot.seen) <= ACTIVE_US
                && (m - slot.end).abs() <= CLOCK_JUMP / 2
            {
                rx_active += 1;
                if slot.end < rx_end {
                    rx_end = slot.end;
                }
            }
        }
        if let Some((_, _, end)) = incoming {
            if (m - end).abs() <= CLOCK_JUMP / 2 {
                rx_active += 1;
                if end < rx_end {
                    rx_end = end;
                }
            }
        }
        let fallback = m - route.grace;
        if rx_end == i64::MAX || rx_active < usize::from(route.audio_rx_count) {
            fallback
        } else {
            fallback.max(rx_end)
        }
    }

    /// Drain aligned blocks from the RX ring into `stage` (`stage_rows <= self.channels`).
    pub fn drive<S: AudioStage>(&mut self, now_us: u64, stage: &mut S, stage_rows: usize) {
        self.dirty = false;
        if self.route.is_none() {
            self.maybe_commit_blind_discovery(now_us, stage);
        }
        let Some(m) = self.master else {
            return;
        };
        let Some(mut p) = self.proc_next else {
            return;
        };
        let (step, stall_limit, rx_mask, width, target) = {
            let Some(ref r) = self.route else {
                return;
            };
            if r.step <= 0 {
                return;
            }
            let target = self.target_for_route(r, m, now_us, None);
            (r.step, r.stall_limit(), r.rx_mask, r.width, target)
        };

        if target - p > stall_limit {
            let pos = p + align(target - p, step);
            self.rx_ring.fill(0.0);
            self.used = 0;
            self.proc_next = Some(pos);
            self.rx_floor = Some(pos);
            stage.on_reset();
            p = pos;
        }

        let rows = stage_rows.min(self.channels);
        if rows == 0 {
            return;
        }
        let rate = self.stats.active_rate;
        if rate != 0 && self.stage_rate != rate {
            if stage.on_sample_rate(rate) {
                self.stage_rate = rate;
            } else {
                self.stage_rate = 0;
            }
        }

        let frames = step as usize;
        let mut blocks = 0usize;
        while p + step <= target && blocks < BURST {
            if rate != 0 && self.stage_rate != rate {
                self.stats.stage_errors += 1;
            } else {
                let offset = (p as usize) & self.ring_mask;
                let first = frames.min(self.ring_len - offset);
                let tail = frames - first;
                let live = width.min(rows);
                for (c, row) in self.work_in[..live].iter_mut().enumerate() {
                    if rx_mask.get(c) {
                        let base = c * self.ring_len;
                        let pos = base + offset;
                        row[..first].copy_from_slice(&self.rx_ring[pos..pos + first]);
                        self.rx_ring[pos..pos + first].fill(0.0);
                        if tail != 0 {
                            row[first..frames].copy_from_slice(&self.rx_ring[base..base + tail]);
                            self.rx_ring[base..base + tail].fill(0.0);
                        }
                    } else {
                        row[..frames].fill(0.0);
                    }
                }
                for row in &mut self.work_in[live..rows] {
                    row[..frames].fill(0.0);
                }
                let res = stage.process(
                    p,
                    frames,
                    &self.work_in[..rows],
                    &mut self.work_out[..rows],
                );
                if !res.processed {
                    self.stats.stage_errors += 1;
                }
            }
            p += step;
            blocks += 1;
        }

        self.proc_next = Some(p);
        self.rx_floor = Some(p);
        if p + step <= target {
            self.dirty = true;
        }
    }
}

/// Bit-transparent finite `f32` LE wire decoder; replaces only non-finite (`NaN`/`Inf`) with `0.0`.
#[inline]
fn decode_segment_sanitized(raw: &[u8], dst: &mut [f32], peak: &mut f32, invalid: &mut u64) {
    let n = dst.len().min(raw.len() / 4);
    let mut max_abs_bits = if peak.is_finite() && *peak >= 0.0 {
        peak.to_bits() & 0x7fff_ffff
    } else {
        0
    };
    let mut bad = 0u64;
    for (v, bytes) in dst[..n].iter_mut().zip(raw.chunks_exact(4)) {
        let bits = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let abs_bits = bits & 0x7fff_ffff;
        if abs_bits < 0x7f80_0000 {
            *v = f32::from_bits(bits);
            if abs_bits > max_abs_bits {
                max_abs_bits = abs_bits;
            }
        } else {
            *v = 0.0;
            bad += 1;
        }
    }
    *invalid += bad;
    *peak = f32::from_bits(max_abs_bits);
}

/// Parameters for [`run_passive_capture_loop`].
pub struct PassiveCaptureParams<'a> {
    pub iface: &'a str,
    pub transport: TransportChoice,
    pub target_mac: Mac,
    /// Maximum local channel width to allocate and deliver to `stage` (`1..=MAX_CHANNELS`).
    pub channels: usize,
    pub options: Options,
    pub metrics: &'a DatapathMetrics,
    pub stop_flag: &'a AtomicBool,
    pub on_transport_ready: Option<fn(&str)>,
}

/// Exit summary from [`run_passive_capture_loop`].
pub struct PassiveCaptureExit {
    pub rx: Histogram,
    pub kernel_stats: Option<TransportStats>,
    pub transport_summary: Option<String>,
    pub error: Option<String>,
}

/// Execute the strictly ZERO-TX passive SoundGrid capture loop on the current thread.
///
/// Opens [`Link`] with [`TransportPurpose::PassiveCapture`], feeds control/sync frames to
/// `PassiveTopologyObserver`, aligns multi-stream RX audio onto a planar `f32` ring, and drives
/// `stage` identically to [`crate::run_datapath_loop`].
pub fn run_passive_capture_loop<S, E>(
    params: PassiveCaptureParams<'_>,
    stage: &mut S,
    mut on_event: E,
) -> PassiveCaptureExit
where
    S: AudioStage,
    E: FnMut(&PassiveTopologyObserver, ObserverEvent, &S),
{
    let _rt_guard = RtGuard::enter_pro_audio();
    let mut rx = Histogram::new();
    let mut kernel_stats = None;
    let mut transport_summary = None;

    let mut engine = match PassiveAudioEngine::new(
        params.target_mac,
        params.channels,
        params.options.ring_len,
    ) {
        Ok(e) => e,
        Err(e) => {
            params
                .metrics
                .audio_thread_done
                .store(true, Ordering::Release);
            return PassiveCaptureExit {
                rx,
                kernel_stats,
                transport_summary,
                error: Some(e.0),
            };
        }
    };

    let result = (|| -> Result<(), TransportError> {
        if let Some(mask) = params.options.cpu_mask {
            set_current_thread_affinity(mask)?;
        }
        let cfg = TransportConfig::new(
            params.iface,
            params.transport,
            TransportPurpose::PassiveCapture {
                target_mac: params.target_mac,
            },
        );
        let mut link = Link::open(&cfg)?;
        let summary = link.summary().to_string();
        if let Some(hook) = params.on_transport_ready {
            hook(&summary);
        }
        transport_summary = Some(summary);

        let t0 = Instant::now();
        let time = || t0.elapsed().as_micros() as u64;
        let mut publish_at = 50_000u64;

        while !params.stop_flag.load(Ordering::Relaxed) {
            let data = if engine.has_backlog() {
                None
            } else {
                link.recv_borrowed()?.map(|f| f.data)
            };
            let now = time();
            if let Some(raw) = data {
                if let Some(dt) = engine.ingest(raw, now, stage, &mut on_event) {
                    rx.add(dt);
                }
            }
            engine.drive(now, stage, params.channels);
            if now >= publish_at {
                engine.publish_metrics(params.metrics, rx.max);
                publish_at = now + 50_000;
            }
        }
        kernel_stats = link.kernel_stats();
        Ok(())
    })();

    engine.publish_metrics(params.metrics, rx.max);
    params
        .metrics
        .audio_thread_done
        .store(true, Ordering::Release);

    PassiveCaptureExit {
        rx,
        kernel_stats,
        transport_summary,
        error: result.err().map(|e| e.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipe::{AudioPipe, AudioPipeConfig};
    use soundflex_protocol::{
        audio::{encode_audio_packet, AudioPacketHeader},
        control::{encode_rx_table_reply, RxMapPair, RxStreamCfg},
        eth::{encode_eth_frame, MAX_ETH_FRAME_LEN},
        header::{
            CommonHeader, HEADER_LEN, OP_DEV_PRESENCE, OP_STREAM_GET_RX_TABLE,
            OP_STREAM_SET_CONFIG, PROTO_VERSION, STATUS_OK, SVC_DEV, SVC_STREAM, SVC_VER_DEV,
            SVC_VER_STREAM,
        },
    };

    fn make_ctrl_eth(
        src: Mac,
        dst: Mac,
        svc: u16,
        svc_ver: u16,
        op: u8,
        reply: bool,
        body: &[u8],
    ) -> Vec<u8> {
        let hdr = CommonHeader {
            proto_version: PROTO_VERSION,
            context_id: 1,
            service_version: svc_ver,
            src_port: if reply { 0x64 + svc } else { svc },
            dst_port: if reply { svc } else { 0x64 + svc },
            opcode: op,
            msg_class: (svc as u8) | if reply { 0x80 } else { 0 },
            reserved: 0,
            cookie_a: 1,
            cookie_b: 0,
        };
        let mut payload = vec![0u8; HEADER_LEN + body.len()];
        hdr.encode(&mut payload[..HEADER_LEN]).unwrap();
        payload[HEADER_LEN..].copy_from_slice(body);
        let mut wire = vec![0u8; MAX_ETH_FRAME_LEN];
        let n = encode_eth_frame(src, dst, None, &payload, &mut wire).unwrap();
        wire.truncate(n);
        wire
    }

    fn make_audio_eth(
        src: Mac,
        dst: Mac,
        token: u32,
        sample_time: u32,
        stream_id: u16,
        channels: &[&[f32]],
    ) -> Vec<u8> {
        let fpp = channels.first().map_or(8, |c| c.len()) as u16;
        let hdr = AudioPacketHeader {
            config_token: token,
            sample_time,
            fpp,
            stream_id,
        };
        let mut payload = vec![0u8; MAX_ETH_FRAME_LEN];
        let plen = encode_audio_packet(&hdr, channels, &mut payload).unwrap();
        let mut wire = vec![0u8; MAX_ETH_FRAME_LEN];
        let n = encode_eth_frame(src, dst, None, &payload[..plen], &mut wire).unwrap();
        wire.truncate(n);
        wire
    }

    fn make_set_config_body(
        tok: u32,
        rate: u32,
        master: Mac,
        rx_defs: &[(Mac, u16, u16, &[u16])],
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&1u32.to_le_bytes()); // version
        b.extend_from_slice(&tok.to_le_bytes());
        b.extend_from_slice(&rate.to_le_bytes());
        b.extend_from_slice(&master.0);
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&[0x22u8; 16]); // controller_guid
        b.extend_from_slice(&1u32.to_le_bytes()); // flags
        b.extend_from_slice(&0u16.to_le_bytes()); // tx_count = 0
        b.extend_from_slice(&(rx_defs.len() as u16).to_le_bytes());
        for &(src, sid, fpp, local_chs) in rx_defs {
            b.extend_from_slice(&src.0);
            b.extend_from_slice(&sid.to_le_bytes());
            b.extend_from_slice(&0x0004u16.to_le_bytes()); // flags
            b.extend_from_slice(&fpp.to_le_bytes());
            b.extend_from_slice(&64u16.to_le_bytes()); // latency_samples
            b.extend_from_slice(&(local_chs.len() as u16).to_le_bytes());
            for (stream_ch, &local_ch) in local_chs.iter().enumerate() {
                b.extend_from_slice(&(stream_ch as u16).to_le_bytes());
                b.extend_from_slice(&local_ch.to_le_bytes());
            }
        }
        b
    }

    #[test]
    fn passive_engine_aligns_two_streams_into_rx_only_pipe_and_tracks_epoch() {
        let target = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]);
        let src_a = Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x01]);
        let src_b = Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x02]);
        let lv1 = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x04]);

        let mut engine = PassiveAudioEngine::new(target, 4, 4096).unwrap();
        let (mut stage, mut ep) =
            AudioPipe::new(AudioPipeConfig::new(4, 16).with_rx_only(true)).unwrap();

        let mut seen_events: Vec<(ObserverEvent, u64)> = Vec::new();

        // 1. Device discovery name
        let mut pbody = [0u8; 24];
        pbody[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
        pbody[4..8].copy_from_slice(&1u32.to_le_bytes());
        pbody[8..12].copy_from_slice(&7u32.to_le_bytes());
        pbody[12..19].copy_from_slice(b"Stage-A");
        let pf = make_ctrl_eth(src_a, target, SVC_DEV, SVC_VER_DEV, OP_DEV_PRESENCE, true, &pbody[..19]);
        engine.ingest(&pf, 1, &mut stage, |obs, ev, st| {
            assert_eq!(obs.device_name(src_a), Some("Stage-A"));
            seen_events.push((ev, st.epoch()));
        });

        // 2. Cold-start fallback via get_rx_table.reply from target_mac (4ch across 2 sources)
        let mut cfg = StreamConfig::empty();
        cfg.token = 0x1111_2222;
        cfg.rx_count = 2;
        cfg.rx[0] = RxStreamCfg {
            src_mac: src_a,
            stream_id: 0,
            flags: 0,
            fpp: 8,
            latency_samples: 32,
            channel_count: 2,
            map: {
                let mut m = [RxMapPair { stream_ch: 0, local_ch: 0 }; MAX_STREAM_CHANNELS];
                m[0] = RxMapPair { stream_ch: 0, local_ch: 0 };
                m[1] = RxMapPair { stream_ch: 1, local_ch: 1 };
                m
            },
        };
        cfg.rx[1] = RxStreamCfg {
            src_mac: src_b,
            stream_id: 1,
            flags: 0,
            fpp: 8,
            latency_samples: 32,
            channel_count: 2,
            map: {
                let mut m = [RxMapPair { stream_ch: 0, local_ch: 0 }; MAX_STREAM_CHANNELS];
                m[0] = RxMapPair { stream_ch: 0, local_ch: 2 };
                m[1] = RxMapPair { stream_ch: 1, local_ch: 3 };
                m
            },
        };
        let mut rbuf = [0u8; 512];
        let rn = encode_rx_table_reply(&cfg, 0, 16, &mut rbuf).unwrap();
        let rf = make_ctrl_eth(
            target,
            lv1,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_GET_RX_TABLE,
            true,
            &rbuf[..rn],
        );
        engine.ingest(&rf, 10, &mut stage, |_obs, ev, st| {
            seen_events.push((ev, st.epoch()));
        });
        assert!(matches!(
            seen_events.last(),
            Some((ObserverEvent::ActiveConfigChanged { token: 0x1111_2222, .. }, 2))
        ));

        // 3. Interleaved audio from src_a and src_b (16 samples total -> 1 AudioBlock)
        let a0 = [1.5f32; 8];
        let a1 = [-2.25f32; 8];
        let b0 = [0.25f32; 8];
        let b1 = [0.75f32; 8];
        for blk in 0..2u32 {
            let st = blk * 8;
            let fa = make_audio_eth(src_a, target, 0x1111_2222, st, 0, &[&a0, &a1]);
            let fb = make_audio_eth(src_b, target, 0x1111_2222, st, 1, &[&b0, &b1]);
            engine.ingest(&fa, 100 + u64::from(blk) * 200, &mut stage, |_, _, _| {});
            engine.ingest(&fb, 110 + u64::from(blk) * 200, &mut stage, |_, _, _| {});
            engine.drive(120 + u64::from(blk) * 200, &mut stage, 4);
        }

        let mut out = ep.alloc_block();
        assert!(ep.try_recv_block(&mut out));
        assert_eq!(out.epoch, 2);
        assert_eq!(out.sample_rate, 48_000);
        assert_eq!(out.start_st, 0);
        assert_eq!(out.channel(0), &[1.5f32; 16]);
        assert_eq!(out.channel(1), &[-2.25f32; 16]);
        assert_eq!(out.channel(2), &[0.25f32; 16]);
        assert_eq!(out.channel(3), &[0.75f32; 16]);

        // 4. Mid-run pending set_config promoted by first audio packet carrying the new token
        let sc_body = make_set_config_body(0x3333_4444, 96_000, lv1, &[(src_a, 0, 8, &[0, 1])]);
        let sc_frame = make_ctrl_eth(
            lv1,
            target,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_SET_CONFIG,
            false,
            &sc_body,
        );
        engine.ingest(&sc_frame, 1000, &mut stage, |_, ev, st| {
            seen_events.push((ev, st.epoch()));
        });
        // First audio packet of new token triggers promotion and epoch increment before callback!
        let mut promoted_epoch = 0u64;
        for blk in 0..2u32 {
            let fa = make_audio_eth(src_a, target, 0x3333_4444, 64 + blk * 8, 0, &[&[4.0; 8], &[5.0; 8]]);
            engine.ingest(&fa, 1100 + u64::from(blk) * 100, &mut stage, |_, ev, st| {
                if matches!(ev, ObserverEvent::ActiveConfigChanged { token: 0x3333_4444, .. }) {
                    promoted_epoch = st.epoch();
                }
            });
            engine.drive(1110 + u64::from(blk) * 100, &mut stage, 4);
        }
        assert!(ep.try_recv_block(&mut out));
        assert_eq!(out.epoch, promoted_epoch);
        assert_eq!(out.sample_rate, 96_000);
        assert_eq!(out.start_st, 64);
        assert_eq!(out.channel(0), &[4.0f32; 16]);
        assert_eq!(out.channel(1), &[5.0f32; 16]);
        assert_eq!(out.channel(2), &[0.0f32; 16]); // unbound channels zeroed cleanly
    }

    #[test]
    fn passive_engine_zero_fills_gap_and_scrubs_non_finite() {
        let target = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]);
        let src = Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x01]);
        let lv1 = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x04]);

        let mut engine = PassiveAudioEngine::new(target, 1, 4096).unwrap();
        let (mut stage, mut ep) =
            AudioPipe::new(AudioPipeConfig::new(1, 24).with_rx_only(true)).unwrap();

        let sc_body = make_set_config_body(0xaaaa_bbbb, 48_000, lv1, &[(src, 0, 8, &[0])]);
        let sc_frame = make_ctrl_eth(
            lv1,
            target,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_SET_CONFIG,
            false,
            &sc_body,
        );
        engine.ingest(&sc_frame, 1, &mut stage, |_, _, _| {});

        // Packet 0 (st=0..8) with finite > 1.0 + raw NaN injected directly into wire payload
        let mut f0 = make_audio_eth(src, target, 0xaaaa_bbbb, 0, 0, &[&[2.5f32; 8]]);
        // Overwrite sample index 2 (ETH 14 + AUDIO_HDR 34 + 2*4 = 56) with IEEE NaN bits
        f0[14 + 34 + 8..14 + 34 + 12].copy_from_slice(&f32::NAN.to_bits().to_le_bytes());
        engine.ingest(&f0, 100, &mut stage, |_, _, _| {});
        engine.drive(100, &mut stage, 1);

        // Drop packet 1 (st=8..16); send packet 2 (st=16..24)
        let f2 = make_audio_eth(src, target, 0xaaaa_bbbb, 16, 0, &[&[-3.25f32; 8]]);
        engine.ingest(&f2, 400, &mut stage, |_, _, _| {});
        engine.drive(400, &mut stage, 1);

        let mut out = ep.alloc_block();
        assert!(ep.try_recv_block(&mut out));
        assert_eq!(out.start_st, 0);
        // Samples 0..8: finite 2.5 except index 2 scrubbed to 0.0
        assert_eq!(out.channel(0)[0].to_bits(), 2.5f32.to_bits());
        assert_eq!(out.channel(0)[2], 0.0);
        // Samples 8..16: missing packet zero-filled seamlessly
        assert_eq!(&out.channel(0)[8..16], &[0.0f32; 8]);
        // Samples 16..24: packet 2 bit-exact
        assert_eq!(out.channel(0)[16].to_bits(), (-3.25f32).to_bits());

        assert_eq!(engine.stats().rx_gaps, 1);
        assert_eq!(engine.stats().rx_miss, 8);
        assert_eq!(engine.stats().non_finite_rx, 1);
    }

    #[test]
    fn passive_engine_blind_cold_start_discovers_multi_stream_and_upgrades_on_set_config() {
        let target = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]);
        let src_hi = Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x20]);
        let src_lo = Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x10]);
        let lv1 = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x04]);

        let mut engine = PassiveAudioEngine::new(target, 4, 4096).unwrap();
        let (mut stage, mut ep) =
            AudioPipe::new(AudioPipeConfig::new(4, 16).with_rx_only(true)).unwrap();

        let tok = 0x5293_b809u32;
        // Cold-start steady-state audio arrives with NO prior set_config or get_rx_table.
        // Feed src_hi before src_lo to verify deterministic `(src_mac, sid)` ordering.
        let hi_ch0 = [3.0f32; 8];
        let hi_ch1 = [4.0f32; 8];
        let lo_ch0 = [1.0f32; 8];
        let lo_ch1 = [2.0f32; 8];

        // During the 60 ms discovery window, no AudioBlock is emitted yet.
        let f_hi0 = make_audio_eth(src_hi, target, tok, 0, 0, &[&hi_ch0, &hi_ch1]);
        let f_lo0 = make_audio_eth(src_lo, target, tok, 0, 0, &[&lo_ch0, &lo_ch1]);
        engine.ingest(&f_hi0, 1_000, &mut stage, |_, _, _| {});
        engine.ingest(&f_lo0, 2_000, &mut stage, |_, _, _| {});
        engine.drive(3_000, &mut stage, 4);
        assert!(!engine.is_blind_route());
        let mut out = ep.alloc_block();
        assert!(!ep.try_recv_block(&mut out));

        // After 60 ms window elapses, blind route activates and begins streaming immediately.
        let mut next_st = 16u32;
        for blk in 0..2u32 {
            let t = 65_000 + u64::from(blk) * 200;
            let f_hi = make_audio_eth(src_hi, target, tok, next_st, 0, &[&hi_ch0, &hi_ch1]);
            let f_lo = make_audio_eth(src_lo, target, tok, next_st, 0, &[&lo_ch0, &lo_ch1]);
            engine.ingest(&f_hi, t, &mut stage, |_, _, _| {});
            engine.ingest(&f_lo, t + 10, &mut stage, |_, _, _| {});
            engine.drive(t + 20, &mut stage, 4);
            next_st += 8;
        }
        assert!(engine.is_blind_route());
        assert!(ep.try_recv_block(&mut out));
        assert_eq!(out.epoch, 2);
        assert_eq!(out.sample_rate, 48_000);
        assert_eq!(out.start_st, 16);
        // Sorted by (src_mac, sid): src_lo -> ch 0,1; src_hi -> ch 2,3.
        assert_eq!(out.channel(0), &[1.0f32; 16]);
        assert_eq!(out.channel(1), &[2.0f32; 16]);
        assert_eq!(out.channel(2), &[3.0f32; 16]);
        assert_eq!(out.channel(3), &[4.0f32; 16]);

        // Later an authoritative set_config arrives swapping src_hi -> ch 0,1: must supersede
        // blind route and bump epoch cleanly.
        let sc_body = make_set_config_body(0x9999_0001, 48_000, lv1, &[(src_hi, 0, 8, &[0, 1])]);
        let sc_frame = make_ctrl_eth(
            lv1,
            target,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_SET_CONFIG,
            false,
            &sc_body,
        );
        engine.ingest(&sc_frame, 100_000, &mut stage, |_, _, _| {});
        let mut upgraded_epoch = 0u64;
        for blk in 0..2u32 {
            let t = 101_000 + u64::from(blk) * 200;
            let f_hi = make_audio_eth(
                src_hi,
                target,
                0x9999_0001,
                128 + blk * 8,
                0,
                &[&[7.0; 8], &[8.0; 8]],
            );
            engine.ingest(&f_hi, t, &mut stage, |_, ev, st| {
                if matches!(ev, ObserverEvent::ActiveConfigChanged { token: 0x9999_0001, .. }) {
                    upgraded_epoch = st.epoch();
                }
            });
            engine.drive(t + 10, &mut stage, 4);
        }
        assert!(!engine.is_blind_route());
        assert!(upgraded_epoch > 2);
        assert!(ep.try_recv_block(&mut out));
        assert_eq!(out.epoch, upgraded_epoch);
        assert_eq!(out.channel(0), &[7.0f32; 16]);
        assert_eq!(out.channel(1), &[8.0f32; 16]);
        assert_eq!(out.channel(2), &[0.0f32; 16]);
    }

    #[test]
    fn passive_engine_blind_cold_start_clamps_channels_and_rediscovers_on_token_switch() {
        let target = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]);
        let src = Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x05]);

        // Engine capacity is 2 channels, while incoming stream carries 4 channels.
        let mut engine = PassiveAudioEngine::new(target, 2, 4096).unwrap();
        let (mut stage, mut ep) =
            AudioPipe::new(AudioPipeConfig::new(2, 16).with_rx_only(true)).unwrap();
        let mut out = ep.alloc_block();

        let chs: [&[f32]; 4] = [&[1.0; 8], &[2.0; 8], &[3.0; 8], &[4.0; 8]];
        let f0 = make_audio_eth(src, target, 0x1001, 0, 0, &chs);
        engine.ingest(&f0, 0, &mut stage, |_, _, _| {});
        for blk in 0..2u32 {
            let f = make_audio_eth(src, target, 0x1001, 8 + blk * 8, 0, &chs);
            engine.ingest(&f, 70_000 + u64::from(blk) * 200, &mut stage, |_, _, _| {});
            engine.drive(70_050 + u64::from(blk) * 200, &mut stage, 2);
        }
        assert!(engine.is_blind_route());
        assert!(ep.try_recv_block(&mut out));
        assert_eq!(out.epoch, 2);
        assert_eq!(out.channel(0), &[1.0f32; 16]);
        assert_eq!(out.channel(1), &[2.0f32; 16]);

        // Token switches while still in blind mode -> re-discovers and bumps epoch.
        let chs2: [&[f32]; 2] = [&[9.0; 8], &[-9.0; 8]];
        let f_new0 = make_audio_eth(src, target, 0x2002, 100, 0, &chs2);
        engine.ingest(&f_new0, 200_000, &mut stage, |_, _, _| {});
        assert!(!engine.is_blind_route());
        for blk in 0..2u32 {
            let f = make_audio_eth(src, target, 0x2002, 108 + blk * 8, 0, &chs2);
            engine.ingest(&f, 270_000 + u64::from(blk) * 200, &mut stage, |_, _, _| {});
            engine.drive(270_050 + u64::from(blk) * 200, &mut stage, 2);
        }
        assert!(engine.is_blind_route());
        assert!(ep.try_recv_block(&mut out));
        assert_eq!(out.epoch, 3);
        assert_eq!(out.channel(0), &[9.0f32; 16]);
        assert_eq!(out.channel(1), &[-9.0f32; 16]);
    }
}
