//! Bidirectional SoundGrid audio loopback engine.
//!
//! Runs the shared two-thread real-time `Link` + `AudioDatapath` loop in pure
//! passthrough mode: incoming `stream.audio` frames are decoded into the RX ring
//! and re-transmitted on the outbound SoundGrid schedule paced by recovered
//! master clock timing (or an explicit fixed TX sample lead).

use soundflex_devices::AnyDevice;
use soundflex_protocol::{datapath::*, device::SoundGridDevice, tunnel::NoopIoControl};
use soundflex_runtime::{
    lin_to_dbfs, run_datapath_loop, DatapathLoopParams, DatapathMetrics, Options, TransportChoice,
    TransportConfig, TransportPurpose,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Runtime parameters for `soundflex-debug loopback`.
pub struct LoopbackConfig {
    pub iface: String,
    pub transport: TransportChoice,
    pub device: AnyDevice,
    pub duration_sec: Option<f64>,
    pub tx_clock: TxClockMode,
    pub pk: Options,
}

struct NoopStage;

impl AudioStage for NoopStage {
    fn process(
        &mut self,
        _st: i64,
        _frames: usize,
        _input: &[[f32; MAX_FPP]],
        _output: &mut [[f32; MAX_FPP]],
    ) -> StageResult {
        StageResult { processed: true }
    }
}

/// Run the live two-thread isolated `soundflex-debug loopback` engine.
pub fn run_loopback(cfg: LoopbackConfig, stop_flag: &'static AtomicBool) -> Result<(), String> {
    let profile = cfg.device.profile();
    let our_mac = profile.mac();
    let profile_width = profile.channel_width();
    if profile_width == 0 || profile_width > MAX_CHANNELS {
        return Err(format!(
            "device declares {profile_width} ch, exceeding datapath MAX_CHANNELS ({MAX_CHANNELS})"
        ));
    }

    let worker_done = Arc::new(AtomicBool::new(false));
    let pk = cfg.pk;
    let transport_cfg = TransportConfig::new(
        cfg.iface.clone(),
        cfg.transport,
        TransportPurpose::Loopback { our_mac },
    );

    println!(
        "SoundFlex LOOPBACK mode | device={} | MAC={our_mac} | tx_clock={:?} | transport={} | iface={}",
        profile.display_label(),
        cfg.tx_clock,
        cfg.transport.as_str(),
        cfg.iface
    );

    let metrics = Arc::new(DatapathMetrics::default());
    let metrics_audio = Arc::clone(&metrics);
    let mut device = cfg.device;
    let tx_clock = cfg.tx_clock;

    let done_w = Arc::clone(&worker_done);
    let audio_handle = std::thread::Builder::new()
        .name("sg-audio-loop".to_string())
        .spawn(move || {
            let mut io_backend = NoopIoControl;
            let exit = run_datapath_loop::<_, _, NoopStage, _>(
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
                None,
                |_| Ok(()),
            );
            done_w.store(true, Ordering::Release);
            exit
        })
        .map_err(|e| format!("failed to spawn audio thread: {e}"))?;

    // Main thread: 1 Hz telemetry loop.
    let t0 = Instant::now();
    let mut last_report = Instant::now();
    let mut prev_rx_audio = 0u64;
    let mut prev_rx_clock = 0u64;
    let mut prev_tx_audio = 0u64;
    let mut all_time_rx_peak = 0.0f32;
    let mut all_time_tx_peak = 0.0f32;

    while !stop_flag.load(Ordering::Relaxed)
        && !metrics.audio_thread_done.load(Ordering::Acquire)
        && !worker_done.load(Ordering::Acquire)
    {
        if let Some(limit) = cfg.duration_sec {
            if t0.elapsed().as_secs_f64() >= limit {
                stop_flag.store(true, Ordering::SeqCst);
                break;
            }
        }

        std::thread::sleep(Duration::from_millis(10));

        if last_report.elapsed() >= Duration::from_secs(1) {
            let dt = last_report.elapsed().as_secs_f64();
            last_report = Instant::now();

            let rx_a = metrics.rx_audio_pkts.load(Ordering::Relaxed);
            let rx_c = metrics.rx_clock_pkts.load(Ordering::Relaxed);
            let tx_a = metrics.tx_audio_pkts.load(Ordering::Relaxed);
            let gaps = metrics.rx_gaps.load(Ordering::Relaxed);
            let miss = metrics.rx_miss.load(Ordering::Relaxed);
            let rx_pk = f32::from_bits(metrics.rx_peak_bits.swap(0, Ordering::Relaxed));
            let tx_pk = f32::from_bits(metrics.tx_peak_bits.swap(0, Ordering::Relaxed));
            all_time_rx_peak = all_time_rx_peak.max(rx_pk);
            all_time_tx_peak = all_time_tx_peak.max(tx_pk);
            let max_dt = metrics.max_dt_us.load(Ordering::Relaxed);
            let nan = metrics.non_finite_rx.load(Ordering::Relaxed);
            let tok = metrics.active_token.load(Ordering::Relaxed);
            let fpp = metrics.active_fpp.load(Ordering::Relaxed);
            let tx_off = metrics.active_tx_offset.load(Ordering::Relaxed);
            let clk_rec = u8::from(metrics.clock_recovered.load(Ordering::Relaxed));

            println!(
                "[LOOPBACK] tok=0x{tok:08x} fpp={fpp} clk_rec={clk_rec} tx_off={tx_off} rx_audio={rx_a} ({:.0}/s) rx_clk={rx_c} ({:.0}/s) \
                 tx_audio={tx_a} ({:.0}/s) gaps={gaps} miss={miss} dt_max={max_dt}us \
                 rx_pk={:.1}dBFS tx_pk={:.1}dBFS nan={nan}",
                (rx_a - prev_rx_audio) as f64 / dt,
                (rx_c - prev_rx_clock) as f64 / dt,
                (tx_a - prev_tx_audio) as f64 / dt,
                lin_to_dbfs(rx_pk),
                lin_to_dbfs(tx_pk),
            );

            prev_rx_audio = rx_a;
            prev_rx_clock = rx_c;
            prev_tx_audio = tx_a;
        }
    }

    stop_flag.store(true, Ordering::SeqCst);
    let exit = audio_handle
        .join()
        .map_err(|_| "audio thread panicked".to_string())?;

    let rx_pk_rem = f32::from_bits(metrics.rx_peak_bits.load(Ordering::Relaxed));
    let tx_pk_rem = f32::from_bits(metrics.tx_peak_bits.load(Ordering::Relaxed));
    all_time_rx_peak = all_time_rx_peak.max(rx_pk_rem);
    all_time_tx_peak = all_time_tx_peak.max(tx_pk_rem);

    println!(
        "\n=== Loopback Summary ({:.1}s | presence_replies={} | tok=0x{:08x} | fpp={}) ===",
        t0.elapsed().as_secs_f64(),
        exit.presence_replies,
        metrics.active_token.load(Ordering::Relaxed),
        metrics.active_fpp.load(Ordering::Relaxed),
    );
    println!(
        "  rx_audio={} rx_clock={} tx_audio={} tx_clock={} gaps={} miss={} dt_max={}us",
        metrics.rx_audio_pkts.load(Ordering::Relaxed),
        metrics.rx_clock_pkts.load(Ordering::Relaxed),
        metrics.tx_audio_pkts.load(Ordering::Relaxed),
        metrics.tx_clock_pkts.load(Ordering::Relaxed),
        metrics.rx_gaps.load(Ordering::Relaxed),
        metrics.rx_miss.load(Ordering::Relaxed),
        metrics.max_dt_us.load(Ordering::Relaxed),
    );
    println!(
        "  rx_peak={:.2} dBFS | tx_peak={:.2} dBFS | non_finite_rx={} | self_echo_dropped={} | tx_skips={} | stage_errors={}",
        lin_to_dbfs(all_time_rx_peak),
        lin_to_dbfs(all_time_tx_peak),
        metrics.non_finite_rx.load(Ordering::Relaxed),
        metrics.self_echo_dropped.load(Ordering::Relaxed),
        metrics.tx_skips.load(Ordering::Relaxed),
        metrics.stage_errors.load(Ordering::Relaxed),
    );
    println!(
        "  rx_valid={} duplicate_or_late={} overrun={}",
        metrics.valid.load(Ordering::Relaxed),
        metrics.duplicate.load(Ordering::Relaxed),
        metrics.overrun.load(Ordering::Relaxed)
    );
    exit.rx.report("rx_valid");
    exit.tx.report("tx_audio");
    if let Some(st) = exit.kernel_stats {
        println!(
            "  kernel_stats: recv={} drop_kernel={} drop_iface={}",
            st.recv, st.drop_kernel, st.drop_iface
        );
    }

    if let Some(err) = exit.error {
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use soundflex_runtime::BlockAdapter;

    #[test]
    fn block_adapter_stage_preserves_delay_and_scrubs_non_finite() {
        struct GainBlockStage {
            adapter: BlockAdapter,
            gain: f32,
            scratch: [[f32; MAX_FPP]; 2],
        }
        impl AudioStage for GainBlockStage {
            fn on_reset(&mut self) {
                self.adapter.reset();
            }
            fn process(
                &mut self,
                _st: i64,
                frames: usize,
                input: &[[f32; MAX_FPP]],
                output: &mut [[f32; MAX_FPP]],
            ) -> StageResult {
                let active_channels = input.len();
                let ins: [&[f32]; 2] = [&input[0][..frames], &input[1][..frames]];
                let (s0, s1) = self.scratch.split_at_mut(1);
                let mut outs: [&mut [f32]; 2] = [&mut s0[0][..frames], &mut s1[0][..frames]];
                let gain = self.gain;
                let ok = self
                    .adapter
                    .process_with(&ins, &mut outs, frames, |bi, bo, bs| -> Result<(), &str> {
                        for c in 0..2 {
                            for i in 0..bs {
                                bo[c][i] = bi[c][i] * gain;
                            }
                        }
                        Ok(())
                    })
                    .is_ok();
                for c in 0..2.min(active_channels) {
                    output[c][..frames].copy_from_slice(&self.scratch[c][..frames]);
                }
                for c in 2..active_channels {
                    output[c][..frames].copy_from_slice(&input[c][..frames]);
                }
                StageResult { processed: ok }
            }
        }

        let mut stage = GainBlockStage {
            adapter: BlockAdapter::new(2, 64).unwrap(),
            gain: 2.0,
            scratch: [[0.0; MAX_FPP]; 2],
        };
        let mut input = [[0.; MAX_FPP]; 2];
        let mut output = input;
        for k in 0..4 {
            input[0][..32].fill(1.);
            input[1][..32].fill(-0.5);
            if k == 0 {
                input[0][5] = f32::NAN;
            }
            assert!(stage.process(k * 32, 32, &input, &mut output).processed);
            if k < 2 {
                assert_eq!(&output[0][..32], &[0.; 32]);
            } else {
                assert_eq!(output[0][0], 2.);
                assert_eq!(output[1][0], -1.);
            }
            if k == 2 {
                assert_eq!(output[0][5], 0.);
            }
        }
    }
}
