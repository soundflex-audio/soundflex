//! `soundflex-debug edge-bridge`: Field L2 <-> L3 `vsgudp` bridge with Master-Clock-paced
//! fixed-delay downlink playout ring (`FixedDelayPlayoutRing`).

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use soundflex_protocol::audio::parse_audio_packet;
use soundflex_protocol::control::SyncBeacon;
use soundflex_protocol::eth::{parse_eth_frame, Mac, MAX_ETH_FRAME_LEN};
use soundflex_protocol::header::{CommonHeader, HEADER_LEN, OP_SYNC_BEACON, SVC_SYNC};
use soundflex_protocol::transport::FrameTransport;
use soundflex_runtime::{
    set_current_thread_affinity, stop_flag, Link, RtGuard, TransportChoice, TransportConfig,
    TransportPurpose,
};
use soundflex_transport_vsgudp::{
    EnqueueResult, FixedDelayPlayoutRing, VsgUdpConfig, VsgUdpTransport,
};

pub struct EdgeBridgeConfig {
    pub l2_iface: String,
    pub l2_transport: TransportChoice,
    pub udp_spec: String,
    pub delay_ms: u32,
    pub sample_rate: u32,
    pub master_mac: Option<Mac>,
    pub cpu_mask: Option<usize>,
    pub duration_sec: Option<f64>,
}

pub fn run_edge_bridge(cfg: &EdgeBridgeConfig) -> Result<(), String> {
    if let Some(mask) = cfg.cpu_mask {
        let applied = set_current_thread_affinity(mask).map_err(|e| e.to_string())?;
        println!("[EDGE-BRIDGE] pinned thread affinity mask=0x{applied:x}");
    }
    let _rt = RtGuard::enter_pro_audio();

    let mut udp_cfg = VsgUdpConfig::parse_spec(&cfg.udp_spec).map_err(|e| e.to_string())?;
    udp_cfg.poll_timeout_ms = 0;
    let mut udp = VsgUdpTransport::open(udp_cfg).map_err(|e| e.to_string())?;

    let l2_cfg = TransportConfig::new(&cfg.l2_iface, cfg.l2_transport, TransportPurpose::Bridge);
    let mut l2 = Link::open(&l2_cfg).map_err(|e| e.to_string())?;

    println!("{}", l2.summary());
    println!(
        "[EDGE-BRIDGE] vsgudp audio={} ctrl={} delay_ms={} rate={} master_mac={}",
        udp.local_audio_addr(),
        udp.local_ctrl_addr(),
        cfg.delay_ms,
        cfg.sample_rate,
        cfg.master_mac
            .map(|m| m.to_string())
            .unwrap_or_else(|| "auto".to_string())
    );

    let mut playout: Box<FixedDelayPlayoutRing<8, 256>> =
        FixedDelayPlayoutRing::new_boxed(cfg.delay_ms, cfg.sample_rate, true);
    let mut master_mac = cfg.master_mac;
    let mut dc_macs: HashSet<Mac> = HashSet::new();
    let mut field_macs: HashSet<Mac> = HashSet::new();
    let mut rx_udp_eth = [0u8; MAX_ETH_FRAME_LEN];
    let mut hk_eth = [0u8; MAX_ETH_FRAME_LEN];

    let start = Instant::now();
    let deadline = cfg.duration_sec.map(|s| start + Duration::from_secs_f64(s));
    let mut last_hk = start;
    let mut last_report = start;

    let mut up_aud = 0u64;
    let mut up_ctrl = 0u64;
    let mut dn_aud = 0u64;
    let mut dn_ctrl = 0u64;
    let mut prev_up_aud = 0u64;
    let mut prev_dn_aud = 0u64;
    let mut prev_ctrl = 0u64;
    let mut prev_emitted = 0u64;
    let mut prev_underrun = 0u64;

    let stop = stop_flag();
    while !stop.load(Ordering::Relaxed) {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            break;
        }

        // 1. Drain all ready L3 -> Field downlink frames first (non-blocking, audio-prioritized).
        for _ in 0..64 {
            match udp.try_recv_frame_with_peer(&mut rx_udp_eth) {
                Ok(Some((len, _udp_ts_us, _peer_idx))) => {
                    let frame = &rx_udp_eth[..len];
                    if let Some(eth) = parse_eth_frame(frame) {
                        dc_macs.insert(eth.src);
                        field_macs.remove(&eth.src);
                        if eth.vlan_tci.is_none() && parse_audio_packet(eth.payload).is_some() {
                            dn_aud += 1;
                            if cfg.delay_ms == 0 {
                                let _ = l2.send_raw(frame);
                            } else {
                                let now_us = start.elapsed().as_micros() as u64;
                                let _ = match playout.enqueue_downlink(frame, now_us) {
                                    EnqueueResult::Queued { .. }
                                    | EnqueueResult::LateDropped { .. }
                                    | EnqueueResult::Ignored => (),
                                };
                            }
                        } else {
                            dn_ctrl += 1;
                            let _ = l2.send_raw(frame);
                        }
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    eprintln!("[EDGE-BRIDGE] udp recv error: {e}");
                    break;
                }
            }
        }

        // 2. Receive Field L2 frames (1 ms poll timeout on Link::Bridge).
        match l2.recv_borrowed() {
            Ok(Some(f)) => {
                let raw = f.data;
                if let Some(eth) = parse_eth_frame(raw) {
                    // Split-horizon anti-loop: ignore frames sourced from datacenter MACs.
                    if dc_macs.contains(&eth.src) {
                        continue;
                    }
                    field_macs.insert(eth.src);

                    // Skip purely field-local unicast traffic between two field boxes.
                    let is_bcast_or_mcast = eth.dst.is_broadcast() || (eth.dst.0[0] & 0x01) != 0;
                    if !is_bcast_or_mcast && field_macs.contains(&eth.dst) {
                        continue;
                    }

                    if eth.vlan_tci.is_none() {
                        if let Some(aud) = parse_audio_packet(eth.payload) {
                            up_aud += 1;
                            // Uplink zero static delay: forward immediately over L3 vsgudp.
                            if let Err(e) = udp.send_frame(raw) {
                                eprintln!("[EDGE-BRIDGE] udp tx audio error: {e}");
                            }

                            if master_mac.is_none() {
                                master_mac = Some(eth.src);
                                println!(
                                    "[EDGE-BRIDGE] auto-locked master clock MAC from audio: {}",
                                    eth.src
                                );
                            }
                            if cfg.delay_ms > 0 && master_mac == Some(eth.src) {
                                let now_us = start.elapsed().as_micros() as u64;
                                let ts = aud.header.sample_time;
                                playout.on_master_tick(ts, now_us, |out_frame| {
                                    let _ = l2.send_raw(out_frame);
                                });
                            }
                            continue;
                        }
                    }

                    // Control / sync.beacon frame.
                    let beacon_opt = CommonHeader::decode(eth.payload)
                        .filter(|h| h.src_port == SVC_SYNC && h.opcode == OP_SYNC_BEACON)
                        .and_then(|_| SyncBeacon::decode_body(&eth.payload[HEADER_LEN..]));
                    if let Some(beacon) = beacon_opt {
                        if cfg.master_mac.is_none() && master_mac != Some(eth.src) {
                            master_mac = Some(eth.src);
                            println!(
                                "[EDGE-BRIDGE] locked master clock MAC from sync.beacon: {} ({} Hz)",
                                eth.src, beacon.sample_rate
                            );
                        }
                        if beacon.sample_rate > 0 {
                            playout.set_sample_rate(beacon.sample_rate);
                        }
                    }
                    up_ctrl += 1;
                    if let Err(e) = udp.send_frame(raw) {
                        eprintln!("[EDGE-BRIDGE] udp tx ctrl error: {e}");
                    }
                }
            }
            Ok(None) => {}
            Err(e) => return Err(format!("L2 recv error: {e}")),
        }

        // 3. Periodic housekeeping (1 ms) for keepalive, PLPMTUD, and partial slice flush.
        let now = Instant::now();
        if now.duration_since(last_hk) >= Duration::from_millis(1) {
            last_hk = now;
            if let Ok(Some((len, _udp_ts_us))) = udp.drive_housekeeping(&mut hk_eth) {
                let frame = &hk_eth[..len];
                if cfg.delay_ms == 0 {
                    let _ = l2.send_raw(frame);
                } else {
                    let now_us = start.elapsed().as_micros() as u64;
                    let _ = playout.enqueue_downlink(frame, now_us);
                }
            }
        }

        // 4. 1-second telemetry report.
        if now.duration_since(last_report) >= Duration::from_secs(1) {
            let dt = now.duration_since(last_report).as_secs_f64();
            last_report = now;
            let pstats = udp.peer_stats();
            let (pmtu, rtt, slices, tx_fdef) = pstats
                .first()
                .map(|(_, _, s)| {
                    (
                        s.effective_udp_mtu,
                        s.rtt_us,
                        s.tx_audio_sliced_frames,
                        s.tx_flow_defs,
                    )
                })
                .unwrap_or((0, 0, 0, 0));
            let up_rate = ((up_aud - prev_up_aud) as f64 / dt).round() as u64;
            let dn_rate = ((dn_aud - prev_dn_aud) as f64 / dt).round() as u64;
            let ctrl_total = up_ctrl + dn_ctrl;
            let ctrl_rate = ((ctrl_total - prev_ctrl) as f64 / dt).round() as u64;
            let em_d = playout.stats.emitted_on_time - prev_emitted;
            let ur_d = playout.stats.late_underruns - prev_underrun;
            let min_slack = if playout.stats.slack_samples > 0 {
                format!("{:+}us", playout.stats.min_slack_us)
            } else {
                "n/a".to_string()
            };
            println!(
                "[EDGE-BRIDGE] delay={}ms pmtu={} rtt={}us | up={}/s dn={}/s ctrl={}/s slices={} fdef={} | playout: ok={} underrun={} late_drop={} min_slack={}",
                cfg.delay_ms,
                pmtu,
                rtt,
                up_rate,
                dn_rate,
                ctrl_rate,
                slices,
                tx_fdef,
                em_d,
                ur_d,
                playout.stats.late_drops,
                min_slack
            );
            prev_up_aud = up_aud;
            prev_dn_aud = dn_aud;
            prev_ctrl = ctrl_total;
            prev_emitted = playout.stats.emitted_on_time;
            prev_underrun = playout.stats.late_underruns;
            playout.stats.reset_window();
        }
    }

    Ok(())
}
