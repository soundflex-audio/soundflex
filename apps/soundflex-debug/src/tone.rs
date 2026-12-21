//! Pure 32-bit float sine/silence test generator over SoundGrid (`soundflex-debug tone`).
//!
//! Runs the shared real-time `Link` + `AudioDatapath` loop with an in-memory `f64`-phase
//! sine `AudioStage`, bypassing OS audio mixers and host driver buffering.

use soundflex_devices::AnyDevice;
use soundflex_protocol::{
    datapath::{AudioStage, StageResult, TxClockMode, MAX_CHANNELS, MAX_FPP},
    device::SoundGridDevice,
    tunnel::NoopIoControl,
};
use soundflex_runtime::{
    lin_to_dbfs, run_datapath_loop, DatapathLoopParams, DatapathMetrics, Options, TransportChoice,
    TransportConfig, TransportPurpose,
};
use std::f64::consts::TAU;
use std::io::BufRead;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const DEFAULT_TONE_FREQ_HZ: f64 = 997.0;
pub const DEFAULT_TONE_LEVEL_DB: f64 = -6.0;
pub const DEFAULT_TONE_CHANNEL: usize = 1;

pub struct ToneConfig {
    pub iface: String,
    pub transport: TransportChoice,
    pub device: AnyDevice,
    pub duration_sec: Option<f64>,
    pub tx_clock: TxClockMode,
    pub freq_hz: f64,
    pub level_db: f64,
    /// 1-based TX channel index carrying the tone, or `0` for all channels.
    pub tone_ch: usize,
    pub pk: Options,
}

struct ToneParams {
    freq1_bits: AtomicU64,
    freq2_bits: AtomicU64,
    amp_bits: AtomicU64,
}

impl ToneParams {
    fn new(freq_hz: f64, level_db: f64) -> Self {
        let p = Self {
            freq1_bits: AtomicU64::new(0),
            freq2_bits: AtomicU64::new(0),
            amp_bits: AtomicU64::new(0),
        };
        p.set(freq_hz, level_db, 0.0);
        p
    }

    fn set(&self, freq1_hz: f64, level_db: f64, freq2_hz: f64) {
        let amp = if (freq1_hz <= 0.0 && freq2_hz <= 0.0) || level_db <= -199.0 {
            0.0
        } else {
            10.0_f64.powf(level_db / 20.0)
        };
        self.freq1_bits
            .store(freq1_hz.max(0.0).to_bits(), Ordering::Relaxed);
        self.freq2_bits
            .store(freq2_hz.max(0.0).to_bits(), Ordering::Relaxed);
        self.amp_bits.store(amp.to_bits(), Ordering::Relaxed);
    }

    fn load(&self) -> (f64, f64, f64) {
        (
            f64::from_bits(self.freq1_bits.load(Ordering::Relaxed)),
            f64::from_bits(self.freq2_bits.load(Ordering::Relaxed)),
            f64::from_bits(self.amp_bits.load(Ordering::Relaxed)),
        )
    }
}

struct ToneStage {
    params: Arc<ToneParams>,
    /// `None` = all channels, `Some(idx)` = 0-based single channel.
    target_ch: Option<usize>,
    sample_rate: f64,
    phase1: f64,
    phase2: f64,
}

impl ToneStage {
    fn new(params: Arc<ToneParams>, tone_ch: usize) -> Self {
        let target_ch = if tone_ch == 0 { None } else { Some(tone_ch - 1) };
        Self {
            params,
            target_ch,
            sample_rate: 48_000.0,
            phase1: 0.0,
            phase2: 0.0,
        }
    }
}

impl AudioStage for ToneStage {
    fn on_reset(&mut self) {
        self.phase1 = 0.0;
        self.phase2 = 0.0;
    }

    fn on_sample_rate(&mut self, rate: u32) -> bool {
        if rate == 0 {
            return false;
        }
        self.sample_rate = f64::from(rate);
        true
    }

    fn process(
        &mut self,
        _start_st: i64,
        frames: usize,
        _input: &[[f32; MAX_FPP]],
        output: &mut [[f32; MAX_FPP]],
    ) -> StageResult {
        for row in output.iter_mut() {
            row[..frames].fill(0.0);
        }
        let (f1, f2, amp) = self.params.load();
        if amp == 0.0 || (f1 <= 0.0 && f2 <= 0.0) {
            return StageResult { processed: true };
        }
        let dual = f1 > 0.0 && f2 > 0.0;
        let step1 = TAU * f1 / self.sample_rate;
        let step2 = TAU * f2 / self.sample_rate;
        let mut p1 = self.phase1;
        let mut p2 = self.phase2;
        for i in 0..frames {
            let s = if dual {
                (0.5 * (p1.sin() + p2.sin()) * amp) as f32
            } else if f1 > 0.0 {
                (p1.sin() * amp) as f32
            } else {
                (p2.sin() * amp) as f32
            };
            match self.target_ch {
                Some(ch) => {
                    if let Some(row) = output.get_mut(ch) {
                        row[i] = s;
                    }
                }
                None => {
                    for row in output.iter_mut() {
                        row[i] = s;
                    }
                }
            }
            if f1 > 0.0 {
                p1 += step1;
                if p1 >= TAU {
                    p1 -= TAU;
                }
            }
            if f2 > 0.0 {
                p2 += step2;
                if p2 >= TAU {
                    p2 -= TAU;
                }
            }
        }
        self.phase1 = p1;
        self.phase2 = p2;
        StageResult { processed: true }
    }
}

pub fn run_tone(cfg: ToneConfig, stop_flag: &'static AtomicBool) -> Result<(), String> {
    let profile = cfg.device.profile();
    let our_mac = profile.mac();
    let profile_width = profile.channel_width();
    if profile_width == 0 || profile_width > MAX_CHANNELS {
        return Err(format!(
            "device declares {profile_width} ch, exceeding datapath MAX_CHANNELS ({MAX_CHANNELS})"
        ));
    }
    if cfg.tone_ch > profile_width {
        return Err(format!(
            "--tone-ch {} exceeds device channel width ({profile_width})",
            cfg.tone_ch
        ));
    }

    let ch_label = if cfg.tone_ch == 0 {
        "all".to_string()
    } else {
        format!("ch{}", cfg.tone_ch)
    };
    println!(
        "SoundFlex TONE mode | device={} | MAC={our_mac} | freq={:.2} Hz | level={:.2} dBFS | target={ch_label} | tx_clock={:?} | transport={} | iface={}",
        profile.display_label(),
        cfg.freq_hz,
        cfg.level_db,
        cfg.tx_clock,
        cfg.transport.as_str(),
        cfg.iface
    );

    let transport_cfg = TransportConfig::new(
        cfg.iface.clone(),
        cfg.transport,
        TransportPurpose::Loopback { our_mac },
    );
    let metrics = Arc::new(DatapathMetrics::default());
    let metrics_audio = Arc::clone(&metrics);
    let params = Arc::new(ToneParams::new(cfg.freq_hz, cfg.level_db));
    let params_audio = Arc::clone(&params);
    let params_stdin = Arc::clone(&params);
    let mut device = cfg.device;
    let tx_clock = cfg.tx_clock;
    let tone_ch = cfg.tone_ch;
    let pk = cfg.pk;

    // Optional live retuning over stdin: `<freq1_hz> [level_db] [freq2_hz]` or `q`.
    let _stdin_handle = std::thread::Builder::new()
        .name("sg-tone-stdin".to_string())
        .spawn(move || {
            let stdin = std::io::stdin();
            let mut cur_db = cfg.level_db;
            for line in stdin.lock().lines().map_while(Result::ok) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.is_empty() {
                    continue;
                }
                if parts[0].eq_ignore_ascii_case("q") || parts[0].eq_ignore_ascii_case("quit") {
                    stop_flag.store(true, Ordering::SeqCst);
                    break;
                }
                if let Ok(f1) = parts[0].parse::<f64>() {
                    if !f1.is_finite() || f1 < 0.0 {
                        continue;
                    }
                    if let Some(s_db) = parts.get(1) {
                        if let Ok(db) = s_db.parse::<f64>() {
                            if db.is_finite() {
                                cur_db = db.min(0.0);
                            }
                        }
                    }
                    let f2 = parts
                        .get(2)
                        .and_then(|s| s.parse::<f64>().ok())
                        .filter(|v| v.is_finite() && *v >= 0.0)
                        .unwrap_or(0.0);
                    params_stdin.set(f1, cur_db, f2);
                    println!("[TONE-SET] f1={f1:.2} Hz f2={f2:.2} Hz level={cur_db:.2} dBFS");
                }
            }
        });

    let audio_handle = std::thread::Builder::new()
        .name("sg-tone-loop".to_string())
        .spawn(move || {
            let mut stage = ToneStage::new(params_audio, tone_ch);
            let mut io_backend = NoopIoControl;
            run_datapath_loop(
                DatapathLoopParams {
                    transport_cfg: &transport_cfg,
                    profile,
                    device: &mut device,
                    io_backend: &mut io_backend,
                    tx_clock,
                    options: pk,
                    metrics: &metrics_audio,
                    stop_flag,
                    suppress_audio_tx: false,
                    on_control_event: None,
                    on_transport_ready: Some(|s| println!("{s}")),
                },
                Some((&mut stage, profile_width)),
                |_| Ok(()),
            )
        })
        .map_err(|e| format!("failed to spawn tone thread: {e}"))?;

    let t0 = Instant::now();
    let mut last_report = Instant::now();
    let mut prev_rx = 0u64;
    let mut prev_tx = 0u64;

    while !stop_flag.load(Ordering::Relaxed)
        && !metrics.audio_thread_done.load(Ordering::Acquire)
    {
        if let Some(limit) = cfg.duration_sec {
            if t0.elapsed().as_secs_f64() >= limit {
                stop_flag.store(true, Ordering::SeqCst);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
        let dt = last_report.elapsed().as_secs_f64();
        if dt >= 1.0 {
            let rx = metrics.rx_audio_pkts.load(Ordering::Relaxed);
            let tx = metrics.tx_audio_pkts.load(Ordering::Relaxed);
            let rxc = metrics.rx_clock_pkts.load(Ordering::Relaxed);
            let txc = metrics.tx_clock_pkts.load(Ordering::Relaxed);
            let gaps = metrics.rx_gaps.load(Ordering::Relaxed);
            let miss = metrics.rx_miss.load(Ordering::Relaxed);
            let tok = metrics.active_token.load(Ordering::Relaxed);
            let fpp = metrics.active_fpp.load(Ordering::Relaxed);
            let rate = metrics.active_rate.load(Ordering::Relaxed);
            let tx_off = metrics.active_tx_offset.load(Ordering::Relaxed);
            let clk_rec = u8::from(metrics.clock_recovered.load(Ordering::Relaxed));
            let rx_pk = f32::from_bits(metrics.rx_peak_bits.swap(0, Ordering::Relaxed));
            let tx_pk = f32::from_bits(metrics.tx_peak_bits.swap(0, Ordering::Relaxed));
            println!(
                "[TONE] tok=0x{tok:08x} rate={rate} fpp={fpp} clk_rec={clk_rec} tx_off={tx_off} rx_audio={rx} ({:.0}/s) tx_audio={tx} ({:.0}/s) clk={rxc}/{txc} gaps={gaps} miss={miss} rx_pk={:.2}dBFS tx_pk={:.2}dBFS",
                (rx - prev_rx) as f64 / dt,
                (tx - prev_tx) as f64 / dt,
                lin_to_dbfs(rx_pk),
                lin_to_dbfs(tx_pk),
            );
            prev_rx = rx;
            prev_tx = tx;
            last_report = Instant::now();
        }
    }

    let exit = audio_handle
        .join()
        .map_err(|_| "tone audio thread panicked".to_string())?;
    println!(
        "\n=== Tone Summary ({:.1}s | presence_replies={} | tok=0x{:08x} | fpp={}) ===\n  rx_audio={} tx_audio={} gaps={} miss={}",
        t0.elapsed().as_secs_f64(),
        exit.presence_replies,
        metrics.active_token.load(Ordering::Relaxed),
        metrics.active_fpp.load(Ordering::Relaxed),
        metrics.rx_audio_pkts.load(Ordering::Relaxed),
        metrics.tx_audio_pkts.load(Ordering::Relaxed),
        metrics.rx_gaps.load(Ordering::Relaxed),
        metrics.rx_miss.load(Ordering::Relaxed),
    );
    if let Some(err) = exit.error {
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tone_stage_level_channel_and_silence() {
        let params = Arc::new(ToneParams::new(1000.0, -6.0));
        let mut stage = ToneStage::new(Arc::clone(&params), 2);
        assert!(stage.on_sample_rate(48_000));
        let input = [[0.0f32; MAX_FPP]; 4];
        let mut output = [[1.0f32; MAX_FPP]; 4];

        let mut peak = 0.0f32;
        for blk in 0..10 {
            let r = stage.process(blk * 32, 32, &input, &mut output);
            assert!(r.processed);
            for i in 0..32 {
                assert_eq!(output[0][i], 0.0);
                assert_eq!(output[2][i], 0.0);
                assert_eq!(output[3][i], 0.0);
                peak = peak.max(output[1][i].abs());
            }
        }
        let expected = 10.0_f32.powf(-6.0 / 20.0);
        assert!(
            (peak - expected).abs() < 1e-3,
            "peak={peak} expected={expected}"
        );

        params.set(0.0, -6.0, 0.0);
        let r = stage.process(0, 16, &input, &mut output);
        assert!(r.processed);
        assert!(output
            .iter()
            .all(|row| row[..16].iter().all(|&s| s == 0.0)));
    }
}
