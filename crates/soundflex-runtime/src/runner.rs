//! Shared real-time [`Link`] + `AudioDatapath` packet loop, lock-free telemetry, and
//! zero-allocation planar slice adapter over `AudioStage`.

use crate::transport::{
    set_current_thread_affinity, Link, RtGuard, TransportConfig, TransportError, TransportStats,
};
use soundflex_protocol::{
    control::MAX_TX_STREAMS,
    datapath::{
        AudioDatapath, AudioStage, AudioStorage, Ingest, IngestError, PlanarWork, Processing,
        StageResult, TxClockMode, MAX_CHANNELS, MAX_FPP,
    },
    device::SoundGridDevice,
    eth::MAX_ETH_FRAME_LEN,
    node::{NodeCore, NodeEvent, NodeProfile},
    tunnel::IoControlBackend,
};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

pub fn lin_to_dbfs(v: f32) -> f32 {
    if v <= 1e-10 {
        -200.0
    } else {
        20.0 * v.log10()
    }
}

/// Parse a logical-CPU list like `0`, `0-7`, or `0,2,4-5` into a thread affinity bitmask.
pub fn parse_cpu_mask(spec: &str) -> Result<usize, String> {
    let bits = usize::BITS as usize;
    let mut mask = 0usize;
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(format!("invalid --cpu spec: {spec}"));
        }
        if let Some((a, b)) = part.split_once('-') {
            let start: usize = a
                .parse()
                .map_err(|_| format!("invalid --cpu spec: {spec}"))?;
            let end: usize = b
                .parse()
                .map_err(|_| format!("invalid --cpu spec: {spec}"))?;
            if start > end || end >= bits {
                return Err(format!(
                    "--cpu range out of bounds (0..{}): {spec}",
                    bits - 1
                ));
            }
            for cpu in start..=end {
                mask |= 1usize << cpu;
            }
        } else {
            let cpu: usize = part
                .parse()
                .map_err(|_| format!("invalid --cpu spec: {spec}"))?;
            if cpu >= bits {
                return Err(format!(
                    "--cpu index out of bounds (0..{}): {spec}",
                    bits - 1
                ));
            }
            mask |= 1usize << cpu;
        }
    }
    if mask == 0 {
        return Err(format!("empty --cpu spec: {spec}"));
    }
    Ok(mask)
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub ring_len: usize,
    pub cpu_mask: Option<usize>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            ring_len: AudioStorage::RECOMMENDED_RING_LEN,
            cpu_mask: None,
        }
    }
}

impl Options {
    pub fn set(&mut self, flag: &str, value: &str) -> Result<(), String> {
        let invalid = || format!("invalid {flag} value {value}");
        match flag {
            "--ring-len" => {
                self.ring_len = value
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| AudioStorage::is_valid_ring_len(n))
                    .ok_or_else(invalid)?
            }
            "--cpu" => self.cpu_mask = Some(parse_cpu_mask(value)?),
            _ => return Err(invalid()),
        }
        Ok(())
    }
}

pub struct Histogram {
    bins: Box<[u64; 8192]>,
    pub max: u64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self::new()
    }
}

impl Histogram {
    pub fn new() -> Self {
        Self {
            bins: vec![0; 8192].into_boxed_slice().try_into().unwrap(),
            max: 0,
        }
    }

    pub fn add(&mut self, dt: u64) {
        self.bins[dt.min(8191) as usize] += 1;
        self.max = self.max.max(dt);
    }

    pub fn count(&self) -> u64 {
        self.bins.iter().sum()
    }

    pub fn overflow_bin(&self) -> u64 {
        self.bins[8191]
    }

    pub fn percentile(&self, per_mille: u64) -> usize {
        let mut left = (self.bins.iter().sum::<u64>() * per_mille).div_ceil(1000);
        for (us, n) in self.bins.iter().enumerate() {
            if *n >= left {
                return us;
            }
            left -= n;
        }
        0
    }

    pub fn report(&self, label: &str) {
        println!(
            "  {label} dt_us n={} p50={} p99={} p99.9={} max={} overflow_bin={}",
            self.count(),
            self.percentile(500),
            self.percentile(990),
            self.percentile(999),
            self.max,
            self.overflow_bin()
        );
    }
}

/// Lock-free telemetry updated exclusively by the real-time audio/packet thread and read
/// concurrently by status/UI/monitoring threads.
#[derive(Default)]
pub struct DatapathMetrics {
    pub rx_audio_pkts: AtomicU64,
    pub rx_clock_pkts: AtomicU64,
    pub tx_audio_pkts: AtomicU64,
    pub tx_clock_pkts: AtomicU64,
    pub rx_gaps: AtomicU64,
    pub rx_miss: AtomicU64,
    pub rx_peak_bits: AtomicU32,
    pub tx_peak_bits: AtomicU32,
    pub max_dt_us: AtomicU64,
    pub non_finite_rx: AtomicU64,
    pub active_token: AtomicU32,
    pub active_fpp: AtomicU32,
    pub active_rate: AtomicU32,
    pub active_tx_offset: AtomicI32,
    pub clock_recovered: AtomicBool,
    pub valid: AtomicU64,
    pub duplicate: AtomicU64,
    pub overrun: AtomicU64,
    pub self_echo_dropped: AtomicU64,
    pub tx_skips: AtomicU64,
    pub stage_errors: AtomicU64,
    pub audio_thread_done: AtomicBool,
}

impl DatapathMetrics {
    pub fn publish(&self, dp: &mut AudioDatapath<'_>, max_dt_us: u64) {
        let (rx, tx) = dp.take_peaks();
        let s = dp.stats();
        self.rx_peak_bits.fetch_max(rx.to_bits(), Ordering::Relaxed);
        self.tx_peak_bits.fetch_max(tx.to_bits(), Ordering::Relaxed);
        self.max_dt_us.store(max_dt_us, Ordering::Relaxed);
        self.active_token.store(s.active_token, Ordering::Relaxed);
        self.active_fpp
            .store(s.active_fpp.into(), Ordering::Relaxed);
        self.active_rate.store(s.active_rate, Ordering::Relaxed);
        self.active_tx_offset
            .store(s.active_tx_offset, Ordering::Relaxed);
        self.clock_recovered
            .store(s.clock_recovered, Ordering::Relaxed);
        self.valid.store(s.rx_valid, Ordering::Relaxed);
        self.duplicate
            .store(s.rx_duplicate_or_late, Ordering::Relaxed);
        self.overrun.store(s.ring_overrun, Ordering::Relaxed);
        self.stage_errors.store(s.stage_errors, Ordering::Relaxed);
        self.rx_audio_pkts.store(s.rx_audio_pkts, Ordering::Relaxed);
        self.rx_clock_pkts.store(s.rx_clock_pkts, Ordering::Relaxed);
        self.tx_audio_pkts.store(s.tx_audio_pkts, Ordering::Relaxed);
        self.tx_clock_pkts.store(s.tx_clock_pkts, Ordering::Relaxed);
        self.rx_gaps.store(s.rx_gaps, Ordering::Relaxed);
        self.rx_miss.store(s.rx_miss, Ordering::Relaxed);
        self.non_finite_rx.store(s.non_finite_rx, Ordering::Relaxed);
        self.self_echo_dropped
            .store(s.self_echo_dropped, Ordering::Relaxed);
        self.tx_skips.store(s.tx_skips, Ordering::Relaxed);
    }
}

/// Thin planar-slice processor trait bridged to `AudioStage` by [`PlanarStage`].
///
/// Avoids hand-writing fixed-array `[[f32; MAX_FPP]]` slicing boilerplate while preserving
/// zero heap allocation for up to `MAX_CHANNELS` (128) planar channels.
pub trait PlanarProcessor {
    fn on_reset(&mut self) {}

    fn on_sample_rate(&mut self, _rate: u32) -> bool {
        true
    }

    /// Process `frames` planar `f32` samples across `inputs.len() == outputs.len()` channels.
    /// Returning `false` requests dry bypass for this block and increments `stage_errors`.
    fn process(
        &mut self,
        start_st: i64,
        inputs: &[&[f32]],
        outputs: &mut [&mut [f32]],
        frames: usize,
    ) -> bool;
}

/// Zero-allocation adapter bridging any [`PlanarProcessor`] to `AudioStage`.
pub struct PlanarStage<P> {
    inner: P,
}

impl<P> PlanarStage<P> {
    pub fn new(inner: P) -> Self {
        Self { inner }
    }

    pub fn inner(&self) -> &P {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut P {
        &mut self.inner
    }

    pub fn into_inner(self) -> P {
        self.inner
    }
}

impl<P: PlanarProcessor> AudioStage for PlanarStage<P> {
    fn on_reset(&mut self) {
        self.inner.on_reset();
    }

    fn on_sample_rate(&mut self, rate: u32) -> bool {
        self.inner.on_sample_rate(rate)
    }

    fn process(
        &mut self,
        start_st: i64,
        frames: usize,
        input: &[[f32; MAX_FPP]],
        output: &mut [[f32; MAX_FPP]],
    ) -> StageResult {
        let channels = input.len().min(output.len()).min(MAX_CHANNELS);
        let mut in_refs: [&[f32]; MAX_CHANNELS] = [&[]; MAX_CHANNELS];
        for (dst, src) in in_refs.iter_mut().zip(input.iter()).take(channels) {
            *dst = &src[..frames];
        }
        let mut out_refs: [&mut [f32]; MAX_CHANNELS] = core::array::from_fn(|_| &mut [][..]);
        for (dst, src) in out_refs.iter_mut().zip(output.iter_mut()).take(channels) {
            *dst = &mut src[..frames];
        }
        let processed = self.inner.process(
            start_st,
            &in_refs[..channels],
            &mut out_refs[..channels],
            frames,
        );
        StageResult { processed }
    }
}

// Only synchronous NodeCore control replies can occur during the receive borrow.
#[derive(Default)]
struct Replies {
    slots: [Reply; 2],
    count: usize,
}

struct Reply {
    wire: [u8; MAX_ETH_FRAME_LEN],
    len: usize,
}

impl Default for Reply {
    fn default() -> Self {
        Self {
            wire: [0; MAX_ETH_FRAME_LEN],
            len: 0,
        }
    }
}

impl Replies {
    fn push(&mut self, data: &[u8]) -> Result<(), TransportError> {
        let dst = self
            .slots
            .get_mut(self.count)
            .ok_or_else(|| TransportError("control reply buffer full".into()))?;
        dst.wire[..data.len()].copy_from_slice(data);
        dst.len = data.len();
        self.count += 1;
        Ok(())
    }

    fn flush<E>(&mut self, mut send: impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E> {
        for r in &self.slots[..self.count] {
            send(&r.wire[..r.len])?;
        }
        self.count = 0;
        Ok(())
    }
}

pub struct DatapathExit {
    pub rx: Histogram,
    pub tx: Histogram,
    pub kernel_stats: Option<TransportStats>,
    pub transport_summary: Option<String>,
    pub presence_replies: u64,
    pub error: Option<String>,
}

pub struct DatapathLoopParams<'a, D, B> {
    pub transport_cfg: &'a TransportConfig,
    pub profile: NodeProfile,
    pub device: &'a mut D,
    pub io_backend: &'a mut B,
    pub tx_clock: TxClockMode,
    pub options: Options,
    pub metrics: &'a DatapathMetrics,
    pub stop_flag: &'a AtomicBool,
    /// When `true`, blocks all outgoing `stream.audio` frames while preserving control and sync
    /// replies (enforces strictly ZERO audio TX for RX-only nodes).
    pub suppress_audio_tx: bool,
    /// Optional cold-path hook invoked whenever `AudioDatapath::ingest_for` emits a `NodeEvent`.
    pub on_control_event: Option<&'a mut dyn FnMut(&NodeCore, NodeEvent)>,
    /// Optional hook invoked immediately after the Layer-2 transport opens successfully.
    pub on_transport_ready: Option<fn(&str)>,
}

/// Execute the isolated real-time [`Link`] + `AudioDatapath` loop on the current thread.
pub fn run_datapath_loop<D, B, S, F>(
    mut params: DatapathLoopParams<'_, D, B>,
    mut stage: Option<(&mut S, usize)>,
    mut check_rate: F,
) -> DatapathExit
where
    D: SoundGridDevice,
    B: IoControlBackend,
    S: AudioStage,
    F: FnMut(u32) -> Result<(), TransportError>,
{
    let _rt_guard = RtGuard::enter_pro_audio();
    let profile_width = params.profile.channel_width();
    let mut dp = Box::new(AudioDatapath::new_unconfigured());
    let mut rx = Histogram::new();
    let mut tx = Histogram::new();
    let mut rx_ring = vec![0.0f32; profile_width * params.options.ring_len];
    let mut tx_ring = vec![0.0f32; rx_ring.len()];
    let mut kernel_stats = None;
    let mut transport_summary = None;

    let result = (|| -> Result<(), TransportError> {
        if let Some(mask) = params.options.cpu_mask {
            set_current_thread_affinity(mask)?;
        }
        let storage = AudioStorage::try_new(
            &mut rx_ring,
            &mut tx_ring,
            profile_width,
            params.options.ring_len,
        )
        .ok_or_else(|| {
            TransportError(format!(
                "invalid audio storage geometry (channels={profile_width}, ring_len={})",
                params.options.ring_len
            ))
        })?;
        dp.init_in_place(storage, params.profile, 0, params.tx_clock)
            .map_err(|e| TransportError(format!("audio storage setup failed: {e:?}")))?;
        let mut link = Link::open(params.transport_cfg)?;
        let summary = link.summary().to_string();
        if let Some(hook) = params.on_transport_ready {
            hook(&summary);
        }
        transport_summary = Some(summary);

        let rows = stage.as_ref().map_or(0, |(_, r)| *r);
        let mut input = vec![[0.0f32; MAX_FPP]; rows];
        let mut output = vec![[0.0f32; MAX_FPP]; rows];
        let mut path = match stage.as_mut() {
            None => Processing::Passthrough,
            Some((st, r)) => Processing::Planar(
                PlanarWork::try_new(*st, &mut input, &mut output, *r).ok_or_else(|| {
                    TransportError(format!(
                        "invalid audio stage channel count {r} (expected 1..={MAX_CHANNELS})"
                    ))
                })?,
            ),
        };

        let mut replies = Replies::default();
        let t0 = Instant::now();
        let time = || t0.elapsed().as_micros() as u64;
        let mut publish_at = 50_000u64;
        let mut last_tx = [None; MAX_TX_STREAMS];
        let mut token = None;

        while !params.stop_flag.load(Ordering::Relaxed) {
            let data = if dp.has_backlog() {
                None
            } else {
                link.recv_borrowed()?.map(|f| f.data)
            };
            let now = time();
            if let Some(raw) = data {
                let r = dp.ingest_for(raw, now, params.device, params.io_backend, |w| {
                    replies.push(w)
                });
                if replies.count != 0 {
                    replies.flush(|w| link.send_raw(w))?;
                }
                match r {
                    Ok(Ingest::Audio { dt_us: Some(dt) }) => rx.add(dt),
                    Ok(Ingest::Control(Some(ev))) => {
                        if let Some(cb) = params.on_control_event.as_deref_mut() {
                            cb(dp.core(), ev);
                        }
                    }
                    Ok(_) => {}
                    Err(IngestError::Config(e)) => {
                        return Err(TransportError(format!(
                            "audio config rejected: {e:?} (ring_len={})",
                            params.options.ring_len
                        )));
                    }
                    Err(IngestError::Emit(e)) => return Err(e),
                }
                check_rate(dp.stats().active_rate)?;
            }
            dp.drive_with_stream(now, &mut path, false, |index, wire| {
                if params.suppress_audio_tx && index.is_some() {
                    return Ok::<_, TransportError>(());
                }
                link.send_raw(wire)?;
                if let Some((i, tok)) = index {
                    let sent = time();
                    if token != Some(tok) {
                        last_tx.fill(None);
                        token = Some(tok);
                    }
                    if let Some(prev) = last_tx[i].replace(sent) {
                        tx.add(sent - prev);
                    }
                }
                Ok::<_, TransportError>(())
            })?;
            check_rate(dp.stats().active_rate)?;
            if now >= publish_at {
                params.metrics.publish(&mut dp, rx.max);
                publish_at = now + 50_000;
            }
        }
        kernel_stats = link.kernel_stats();
        Ok(())
    })();

    params.metrics.publish(&mut dp, rx.max);
    params
        .metrics
        .audio_thread_done
        .store(true, Ordering::Release);

    DatapathExit {
        rx,
        tx,
        kernel_stats,
        transport_summary,
        presence_replies: dp.core().presence_replies(),
        error: result.err().map(|e| e.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_and_cpu_mask() {
        let mut pk = Options::default();
        assert_eq!(
            (pk.ring_len, pk.cpu_mask),
            (AudioStorage::RECOMMENDED_RING_LEN, None)
        );
        pk.set("--ring-len", "2048").unwrap();
        pk.set("--cpu", "0,2-3").unwrap();
        assert_eq!((pk.ring_len, pk.cpu_mask), (2048, Some(0b1101)));
        assert!(pk.set("--ring-len", "513").is_err());
        assert!(pk.set("--cpu", "5-2").is_err());
    }

    #[test]
    fn replies_stop_on_error_and_histogram_saturates() {
        let mut r = Replies::default();
        r.push(&[1]).unwrap();
        r.push(&[2]).unwrap();
        let mut out = vec![];
        assert_eq!(
            r.flush(|w| {
                out.push(w[0]);
                Err(1)
            }),
            Err(1)
        );
        assert_eq!(out, [1]);
        out.clear();
        r.flush(|w| {
            out.push(w[0]);
            Ok::<_, ()>(())
        })
        .unwrap();
        assert_eq!(out, [1, 2]);
        let mut h = Histogram::new();
        for t in [0, 10, 10, 9000] {
            h.add(t);
        }
        assert_eq!(h.percentile(500), 10);
        assert_eq!(h.percentile(990), 8191);
        assert_eq!(h.max, 9000);
    }

    #[test]
    fn planar_stage_bridges_arbitrary_channel_count() {
        struct GainProc(f32);
        impl PlanarProcessor for GainProc {
            fn process(
                &mut self,
                _start_st: i64,
                inputs: &[&[f32]],
                outputs: &mut [&mut [f32]],
                frames: usize,
            ) -> bool {
                for (in_ch, out_ch) in inputs.iter().zip(outputs.iter_mut()) {
                    for i in 0..frames {
                        out_ch[i] = in_ch[i] * self.0;
                    }
                }
                true
            }
        }

        let mut stage = PlanarStage::new(GainProc(2.5));
        let mut input = [[0.0f32; MAX_FPP]; 6];
        let mut output = [[0.0f32; MAX_FPP]; 6];
        for ch in 0..6 {
            for i in 0..16 {
                input[ch][i] = (ch as f32 + 1.0) * 0.1 + i as f32 * 0.01;
            }
        }
        let res = stage.process(0, 16, &input, &mut output);
        assert!(res.processed);
        for ch in 0..6 {
            for i in 0..16 {
                assert_eq!(output[ch][i], input[ch][i] * 2.5);
            }
        }
    }
}
