//! `soundflex-debug edge-bridge`: Field L2 <-> L3 `vsgudp` bridge with Master-Clock-paced
//! fixed-delay downlink playout ring (`FixedDelayPlayoutRing`), automatic protocol-level
//! suppression of Field-local DSP servers (`SVC_DSP = 3`), and multi-box SOE uplink ordering.

use std::collections::HashSet;
use std::io::Write;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use soundflex_protocol::audio::parse_audio_packet;
use soundflex_protocol::control::SyncBeacon;
use soundflex_protocol::eth::{parse_eth_frame, Mac, MAX_ETH_FRAME_LEN};
use soundflex_protocol::header::{
    CommonHeader, HEADER_LEN, OP_DEV_LIST_SERVICES, OP_SYNC_BEACON, SVC_DEV, SVC_DSP, SVC_SYNC,
};
use soundflex_protocol::transport::FrameTransport;
use soundflex_runtime::{
    set_current_thread_affinity, stop_flag, Link, RtGuard, TransportChoice, TransportConfig,
    TransportPurpose,
};
use soundflex_transport_vsgudp::{
    EnqueueResult, FixedDelayPlayoutRing, VsgUdpConfig, VsgUdpTransport,
};

/// Maximum time (us) to defer a Master Clock (SOE) uplink frame while waiting for co-located
/// non-SOE field audio streams of the same `sample_time` to arrive on Field L2.
const SOE_ALIGN_MAX_HOLD_US: u64 = 120;
/// Idle timeout (us) after which a non-SOE uplink stream stops participating in SOE ordering.
const NON_SOE_IDLE_US: u64 = 50_000;
const MAX_NON_SOE_STREAMS: usize = 16;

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

/// Returns `true` if the SoundGrid control payload identifies a DSP server (`SVC_DSP = 3`):
/// - a `device.list_services` reply (`svc 0, op 0x02`) advertising service ID `3` (`SVC_DSP`), or
/// - any reply originating from `SVC_DSP` (`svc 3`).
pub(crate) fn is_dsp_server_reply(sg_payload: &[u8]) -> bool {
    let Some(hdr) = CommonHeader::decode(sg_payload) else {
        return false;
    };
    if !hdr.is_reply() {
        return false;
    }
    let svc = hdr.service();
    if svc == SVC_DSP {
        return true;
    }
    if svc == SVC_DEV && hdr.opcode == OP_DEV_LIST_SERVICES {
        let body = &sg_payload[HEADER_LEN..];
        if body.len() < 8 {
            return false;
        }
        let count = u32::from_le_bytes([body[4], body[5], body[6], body[7]]) as usize;
        if count == 0 || count > 64 {
            return false;
        }
        let needed = 8usize.saturating_add(count.saturating_mul(2));
        if needed > body.len() {
            return false;
        }
        for i in 0..count {
            let off = 8 + i * 2;
            let sid = u16::from_le_bytes([body[off], body[off + 1]]);
            if sid == SVC_DSP {
                return true;
            }
        }
    }
    false
}

#[derive(Clone, Copy)]
struct NonSoeStream {
    active: bool,
    src_mac: Mac,
    stream_id: u16,
    last_ts: u32,
    last_seen_us: u64,
}

impl NonSoeStream {
    const EMPTY: Self = Self {
        active: false,
        src_mac: Mac::ZERO,
        stream_id: 0,
        last_ts: 0,
        last_seen_us: 0,
    };
}

/// Ensures co-located non-SOE field audio streams (e.g. ESP32 / local SG Driver) are transmitted
/// over `vsgudp` ahead of the Field Master Clock (SOE) frame for the same `sample_time`, while
/// adding 0 us delay when only a single uplink source is active.
struct SoeUplinkAligner {
    non_soe: [NonSoeStream; MAX_NON_SOE_STREAMS],
    pending_valid: bool,
    pending_ts: u32,
    pending_since_us: u64,
    pending_len: usize,
    pending_frame: [u8; MAX_ETH_FRAME_LEN],
}

impl SoeUplinkAligner {
    fn new() -> Self {
        Self {
            non_soe: [NonSoeStream::EMPTY; MAX_NON_SOE_STREAMS],
            pending_valid: false,
            pending_ts: 0,
            pending_since_us: 0,
            pending_len: 0,
            pending_frame: [0u8; MAX_ETH_FRAME_LEN],
        }
    }

    fn prune_idle(&mut self, now_us: u64) {
        for s in &mut self.non_soe {
            if s.active && now_us.saturating_sub(s.last_seen_us) > NON_SOE_IDLE_US {
                s.active = false;
            }
        }
    }

    fn all_active_non_soe_at_or_past(&self, ts: u32) -> bool {
        for s in &self.non_soe {
            if s.active && (s.last_ts.wrapping_sub(ts) as i32) < 0 {
                return false;
            }
        }
        true
    }

    fn flush_pending<F: FnMut(&[u8])>(&mut self, mut send_fn: F) {
        if self.pending_valid {
            self.pending_valid = false;
            send_fn(&self.pending_frame[..self.pending_len]);
        }
    }

    fn flush_if_expired<F: FnMut(&[u8])>(&mut self, now_us: u64, send_fn: F) {
        if self.pending_valid
            && now_us.saturating_sub(self.pending_since_us) >= SOE_ALIGN_MAX_HOLD_US
        {
            self.flush_pending(send_fn);
        }
    }

    fn on_non_soe_audio<F: FnMut(&[u8])>(
        &mut self,
        src_mac: Mac,
        stream_id: u16,
        ts: u32,
        frame: &[u8],
        now_us: u64,
        mut send_fn: F,
    ) {
        self.prune_idle(now_us);
        let mut slot_idx = None;
        let mut empty_idx = None;
        for (i, s) in self.non_soe.iter().enumerate() {
            if s.active && s.src_mac == src_mac && s.stream_id == stream_id {
                slot_idx = Some(i);
                break;
            }
            if !s.active && empty_idx.is_none() {
                empty_idx = Some(i);
            }
        }
        if let Some(i) = slot_idx.or(empty_idx) {
            self.non_soe[i] = NonSoeStream {
                active: true,
                src_mac,
                stream_id,
                last_ts: ts,
                last_seen_us: now_us,
            };
        }

        // Always forward non-SOE frame immediately.
        send_fn(frame);

        // If a held Master SOE frame now has all non-SOE peers caught up, release it immediately.
        if self.pending_valid && self.all_active_non_soe_at_or_past(self.pending_ts) {
            self.flush_pending(send_fn);
        }
    }

    fn on_soe_audio<F: FnMut(&[u8])>(
        &mut self,
        ts: u32,
        frame: &[u8],
        now_us: u64,
        mut send_fn: F,
    ) {
        self.prune_idle(now_us);
        // Never hold more than one SOE frame: always flush any earlier SOE frame first.
        self.flush_pending(&mut send_fn);

        if self.all_active_non_soe_at_or_past(ts) || frame.len() > MAX_ETH_FRAME_LEN {
            send_fn(frame);
            return;
        }

        self.pending_valid = true;
        self.pending_ts = ts;
        self.pending_since_us = now_us;
        self.pending_len = frame.len();
        self.pending_frame[..frame.len()].copy_from_slice(frame);
    }
}

fn drain_udp_downlink(
    udp: &mut VsgUdpTransport,
    l2: &mut Link,
    playout: &mut FixedDelayPlayoutRing<8, 256>,
    delay_ms: u32,
    start: Instant,
    dc_macs: &mut HashSet<Mac>,
    field_macs: &mut HashSet<Mac>,
    local_dsp_macs: &HashSet<Mac>,
    rx_udp_eth: &mut [u8; MAX_ETH_FRAME_LEN],
    dn_aud: &mut u64,
    dn_ctrl: &mut u64,
) {
    for _ in 0..64 {
        match udp.try_recv_frame_with_peer(rx_udp_eth) {
            Ok(Some((len, _udp_ts_us, _peer_idx))) => {
                let frame = &rx_udp_eth[..len];
                if let Some(eth) = parse_eth_frame(frame) {
                    dc_macs.insert(eth.src);
                    field_macs.remove(&eth.src);
                    let is_bcast_or_mcast = eth.dst.is_broadcast() || (eth.dst.0[0] & 0x01) != 0;
                    if !is_bcast_or_mcast && local_dsp_macs.contains(&eth.dst) {
                        continue;
                    }
                    if eth.vlan_tci.is_none() && parse_audio_packet(eth.payload).is_some() {
                        *dn_aud += 1;
                        if delay_ms == 0 {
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
                        *dn_ctrl += 1;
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
    let mut soe_align = SoeUplinkAligner::new();
    let mut master_mac = cfg.master_mac;
    let mut dc_macs: HashSet<Mac> = HashSet::new();
    let mut field_macs: HashSet<Mac> = HashSet::new();
    let mut local_dsp_macs: HashSet<Mac> = HashSet::new();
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
        drain_udp_downlink(
            &mut udp,
            &mut l2,
            &mut playout,
            cfg.delay_ms,
            start,
            &mut dc_macs,
            &mut field_macs,
            &local_dsp_macs,
            &mut rx_udp_eth,
            &mut dn_aud,
            &mut dn_ctrl,
        );

        // 2. Drain ready Field L2 frames in a bounded batch (supports multi-box bursts).
        let mut master_tick_ts: Option<u32> = None;
        for _ in 0..16 {
            let now_us = start.elapsed().as_micros() as u64;
            soe_align.flush_if_expired(now_us, |f| {
                if let Err(e) = udp.send_frame(f) {
                    eprintln!("[EDGE-BRIDGE] udp tx audio error: {e}");
                }
            });

            match l2.recv_borrowed() {
                Ok(Some(f)) => {
                    let raw = f.data;
                    let Some(eth) = parse_eth_frame(raw) else {
                        continue;
                    };

                    // Split-horizon anti-loop: ignore frames sourced from datacenter MACs.
                    if dc_macs.contains(&eth.src) {
                        continue;
                    }
                    // Suppress Field-local DSP servers (auto-detected via SVC_DSP=3).
                    if local_dsp_macs.contains(&eth.src) {
                        continue;
                    }
                    let is_bcast_or_mcast = eth.dst.is_broadcast() || (eth.dst.0[0] & 0x01) != 0;
                    if !is_bcast_or_mcast && local_dsp_macs.contains(&eth.dst) {
                        continue;
                    }

                    if eth.vlan_tci.is_none() {
                        if let Some(aud) = parse_audio_packet(eth.payload) {
                            field_macs.insert(eth.src);
                            if !is_bcast_or_mcast && field_macs.contains(&eth.dst) {
                                continue;
                            }

                            up_aud += 1;
                            if master_mac.is_none() {
                                master_mac = Some(eth.src);
                                println!(
                                    "[EDGE-BRIDGE] auto-locked master clock MAC from audio: {}",
                                    eth.src
                                );
                            }

                            let ts = aud.header.sample_time;
                            if master_mac == Some(eth.src) {
                                soe_align.on_soe_audio(ts, raw, now_us, |out| {
                                    if let Err(e) = udp.send_frame(out) {
                                        eprintln!("[EDGE-BRIDGE] udp tx audio error: {e}");
                                    }
                                });
                                master_tick_ts = Some(ts);
                                // Break after Master Clock packet so UDP downlink drains and
                                // playout.on_master_tick fires with minimum jitter.
                                break;
                            } else {
                                soe_align.on_non_soe_audio(
                                    eth.src,
                                    aud.header.stream_id,
                                    ts,
                                    raw,
                                    now_us,
                                    |out| {
                                        if let Err(e) = udp.send_frame(out) {
                                            eprintln!("[EDGE-BRIDGE] udp tx audio error: {e}");
                                        }
                                    },
                                );
                            }
                            continue;
                        }
                    }

                    // Auto-detect and suppress Field-local DSP server discovery/service replies.
                    if is_dsp_server_reply(eth.payload) {
                        if local_dsp_macs.insert(eth.src) {
                            field_macs.remove(&eth.src);
                            println!(
                                "[EDGE-BRIDGE] suppressed local DSP server (SVC_DSP=3): {}",
                                eth.src
                            );
                        }
                        continue;
                    }

                    field_macs.insert(eth.src);
                    if !is_bcast_or_mcast && field_macs.contains(&eth.dst) {
                        continue;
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
                Ok(None) => break,
                Err(e) => return Err(format!("L2 recv error: {e}")),
            }
        }

        // If a Field Master Clock tick arrived, pull any fresh downlink frames first and emit.
        if let Some(ts) = master_tick_ts {
            if cfg.delay_ms > 0 {
                drain_udp_downlink(
                    &mut udp,
                    &mut l2,
                    &mut playout,
                    cfg.delay_ms,
                    start,
                    &mut dc_macs,
                    &mut field_macs,
                    &local_dsp_macs,
                    &mut rx_udp_eth,
                    &mut dn_aud,
                    &mut dn_ctrl,
                );
                let now_us = start.elapsed().as_micros() as u64;
                playout.on_master_tick(ts, now_us, |out_frame| {
                    let _ = l2.send_raw(out_frame);
                });
            }
        }

        let now_us = start.elapsed().as_micros() as u64;
        soe_align.flush_if_expired(now_us, |f| {
            if let Err(e) = udp.send_frame(f) {
                eprintln!("[EDGE-BRIDGE] udp tx audio error: {e}");
            }
        });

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
            let _ = std::io::stdout().flush();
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

#[cfg(test)]
mod tests {
    use super::*;
    use soundflex_protocol::control::encode_list_services;
    use soundflex_protocol::header::{DEV_PORT_BASE, SVC_VER_DEV};

    fn make_list_services_reply(services: &[u16]) -> Vec<u8> {
        let mut buf = vec![0u8; 128];
        let hdr = CommonHeader {
            proto_version: 0x0501,
            context_id: 1,
            service_version: SVC_VER_DEV,
            src_port: DEV_PORT_BASE + SVC_DEV,
            dst_port: SVC_DEV,
            opcode: OP_DEV_LIST_SERVICES,
            msg_class: 0x81,
            reserved: 0,
            cookie_a: 0,
            cookie_b: 0,
        };
        hdr.encode(&mut buf[..HEADER_LEN]).unwrap();
        let blen = encode_list_services(services, &mut buf[HEADER_LEN..]).unwrap();
        buf.truncate(HEADER_LEN + blen);
        buf
    }

    #[test]
    fn suppresses_only_dsp_server_service_replies() {
        // Hardware I/O (DN32-WSG) and SoftwareDriver must pass through.
        assert!(!is_dsp_server_reply(&make_list_services_reply(&[
            0, 1, 2, 4, 6, 9, 10, 16
        ])));
        assert!(!is_dsp_server_reply(&make_list_services_reply(&[
            0, 1, 7, 9, 10
        ])));
        // DSP server advertises SVC_DSP (3) -> suppressed.
        assert!(is_dsp_server_reply(&make_list_services_reply(&[
            0, 1, 2, 3, 9, 10
        ])));

        // Direct SVC_DSP (3) reply -> suppressed.
        let mut svc3 = [0u8; HEADER_LEN];
        CommonHeader {
            proto_version: 0x0501,
            context_id: 1,
            service_version: 0x2b01,
            src_port: DEV_PORT_BASE + SVC_DSP,
            dst_port: SVC_DSP,
            opcode: 0x11,
            msg_class: 0x83,
            reserved: 0,
            cookie_a: 0,
            cookie_b: 0,
        }
        .encode(&mut svc3)
        .unwrap();
        assert!(is_dsp_server_reply(&svc3));
    }

    #[test]
    fn multi_box_soe_aligner_emits_non_soe_before_master() {
        let mut a = SoeUplinkAligner::new();
        let esp = Mac([0x1e, 0x29, 0x04, 0xd0, 0x64, 0xf1]);
        let mut sent: Vec<u8> = Vec::new();

        // Single-box fast path: no active non-SOE stream -> SOE emitted immediately.
        a.on_soe_audio(1000, &[0xAA], 100, |f| sent.push(f[0]));
        assert_eq!(sent, vec![0xAA]);
        sent.clear();

        // Register active non-SOE stream at ts=1000.
        a.on_non_soe_audio(esp, 1, 1000, &[0x11], 110, |f| sent.push(f[0]));
        assert_eq!(sent, vec![0x11]);
        sent.clear();

        // Next block ts=1008: Master SOE arrives first -> held until ESP32 arrives.
        a.on_soe_audio(1008, &[0xBB], 260, |f| sent.push(f[0]));
        assert!(sent.is_empty());

        // ESP32 arrives 40 us later -> ESP32 emitted first, then held Master SOE immediately.
        a.on_non_soe_audio(esp, 1, 1008, &[0x22], 300, |f| sent.push(f[0]));
        assert_eq!(sent, vec![0x22, 0xBB]);
        sent.clear();

        // If ESP32 misses a block, SOE flushes cleanly after SOE_ALIGN_MAX_HOLD_US.
        a.on_soe_audio(1016, &[0xCC], 430, |f| sent.push(f[0]));
        assert!(sent.is_empty());
        a.flush_if_expired(430 + SOE_ALIGN_MAX_HOLD_US, |f| sent.push(f[0]));
        assert_eq!(sent, vec![0xCC]);
    }
}
