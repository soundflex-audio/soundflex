use soundflex_protocol::clock::{encode_sync_beacon_payload, DEFAULT_ACTIVATE_LEAD_48K};
use soundflex_protocol::control::{align_up_512, SyncBeacon};
use soundflex_protocol::driver::DriverIdentity;
use soundflex_protocol::header::{
    CommonHeader, HEADER_LEN, OP_CLOCK_ANNOUNCE_MASTER, OP_DEV_CLAIM, OP_STREAM_ACTIVATE_CONFIG,
    OP_STREAM_SET_CONFIG, PROTO_VERSION, SVC_CLOCK, SVC_DEV, SVC_STREAM, SVC_VER_CLOCK,
    SVC_VER_DEV, SVC_VER_STREAM,
};
use soundflex_protocol::{
    audio::{encode_audio_packet, parse_audio_packet, AudioPacketHeader},
    control::{FirmwareProfile, StreamCapsProfile},
    datapath::*,
    eth::{encode_eth_frame, parse_eth_frame, Mac, MAX_ETH_FRAME_LEN, SYNC_VLAN_TCI},
    header::HW_V2_SERVICES,
    node::{HardwareProfile, NodeCore, NodeProfile},
    tunnel::FpgaTunnelSpec,
};

fn test_compact_hw(mac: Mac) -> NodeProfile {
    let fw = FirmwareProfile::new(
        [1, 13, 8, 1],
        [17, 15, 16, 0],
        [0, 1, 2, 13, 0xabcd, 2, 2, 13, 0],
        b"Oct 30 2021, 22:04:56",
        false,
    );
    NodeProfile::HardwareIo(
        HardwareProfile::new(
            mac,
            b"DigiGridD",
            &HW_V2_SERVICES,
            fw,
            StreamCapsProfile::hardware_compact(),
            4,
            4,
        )
        .with_sync_vlan(Some(SYNC_VLAN_TCI))
        .with_fpga_tunnel(FpgaTunnelSpec::v1(0x20, false))
        .with_clock_switch_lead_48k(soundflex_protocol::clock::DEFAULT_CLOCK_SWITCH_LEAD_48K),
    )
}

const OUR_MAC: Mac = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x99]);
const CTRL_MAC: Mac = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
const PEER_MAC: Mac = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x04]);
const MASTER_MAC: Mac = Mac([0x00, 0x1c, 0xd1, 0x00, 0x00, 0x01]);

fn build_ctrl_eth(
    src: Mac,
    dst: Mac,
    svc: u16,
    svc_ver: u16,
    op: u8,
    msg_class: u8,
    body: &[u8],
) -> Vec<u8> {
    let hdr = CommonHeader {
        proto_version: PROTO_VERSION,
        context_id: 0x8a36,
        service_version: svc_ver,
        src_port: svc,
        dst_port: 0x64 + svc,
        opcode: op,
        msg_class,
        reserved: 0,
        cookie_a: 0x1122_3344,
        cookie_b: 0x5566_7788,
    };
    let mut payload = vec![0u8; HEADER_LEN + body.len()];
    hdr.encode(&mut payload[..HEADER_LEN]).unwrap();
    payload[HEADER_LEN..].copy_from_slice(body);
    let mut wire = vec![0u8; MAX_ETH_FRAME_LEN];
    let n = encode_eth_frame(src, dst, None, &payload, &mut wire).unwrap();
    wire.truncate(n);
    wire
}

fn build_set_config_body(
    token: u32,
    rate: u32,
    master: Mac,
    tx_entries: &[(Mac, u16, u16, u16, &[u16])], // (dst, idx, dst_sid, fpp, local_chs)
    rx_entries: &[(Mac, u16, u16, &[(u16, u16)])], // (src, sid, fpp, (stream_ch, local_ch))
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&1u32.to_le_bytes()); // version
    b.extend_from_slice(&token.to_le_bytes());
    b.extend_from_slice(&rate.to_le_bytes());
    b.extend_from_slice(&master.0);
    b.extend_from_slice(&0u16.to_le_bytes()); // master port
    b.extend_from_slice(&[0x11u8; 16]); // controller GUID
    b.extend_from_slice(&1u32.to_le_bytes()); // param_1
    b.extend_from_slice(&(tx_entries.len() as u16).to_le_bytes());
    b.extend_from_slice(&(rx_entries.len() as u16).to_le_bytes());

    for (dst, idx, sid, fpp, chs) in tx_entries {
        let start = b.len();
        b.extend_from_slice(&dst.0);
        b.extend_from_slice(&idx.to_le_bytes());
        b.extend_from_slice(&sid.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes()); // flags
        b.extend_from_slice(&fpp.to_le_bytes());
        let sflags: u16 = if chs.is_empty() { 0 } else { 0x0380 };
        b.extend_from_slice(&sflags.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes()); // reserved
        b.extend_from_slice(&(chs.len() as u16).to_le_bytes());
        for &c in *chs {
            b.extend_from_slice(&c.to_le_bytes());
        }
        while (b.len() - start) % 4 != 0 {
            b.push(0);
        }
    }

    for (src, sid, fpp, map) in rx_entries {
        b.extend_from_slice(&src.0);
        b.extend_from_slice(&sid.to_le_bytes());
        b.extend_from_slice(&0x0004u16.to_le_bytes()); // flags
        b.extend_from_slice(&fpp.to_le_bytes());
        let sflags: u16 = if map.is_empty() { 0 } else { 0x0380 };
        b.extend_from_slice(&sflags.to_le_bytes());
        b.extend_from_slice(&(map.len() as u16).to_le_bytes());
        for &(sc, lc) in *map {
            b.extend_from_slice(&sc.to_le_bytes());
            b.extend_from_slice(&lc.to_le_bytes());
        }
    }
    b
}

fn build_audio_eth(
    src: Mac,
    dst: Mac,
    token: u32,
    sample_time: u32,
    fpp: u16,
    stream_id: u16,
    planar: &[&[f32]],
) -> Vec<u8> {
    let mut payload = vec![0u8; MAX_ETH_FRAME_LEN];
    let hdr = AudioPacketHeader {
        config_token: token,
        sample_time,
        fpp,
        stream_id,
    };
    let plen = encode_audio_packet(&hdr, planar, &mut payload).unwrap();
    let mut wire = vec![0u8; MAX_ETH_FRAME_LEN];
    let wlen = encode_eth_frame(src, dst, None, &payload[..plen], &mut wire).unwrap();
    wire.truncate(wlen);
    wire
}

fn driver() -> NodeProfile {
    NodeProfile::software_driver(
        DriverIdentity::new(OUR_MAC, "test-probe", "17.3.37.122", 8).unwrap(),
    )
}
macro_rules! engine {
    ($name:ident, $profile:expr, $mode:expr, $len:expr) => {
        let mut rx = vec![0.; 8 * $len];
        let mut tx = vec![0.; 8 * $len];
        let mut $name = AudioDatapath::new_unconfigured();
        $name
            .init_in_place(
                AudioStorage::try_new(&mut rx, &mut tx, 8, $len).unwrap(),
                $profile,
                0,
                $mode,
            )
            .unwrap();
    };
}
fn frame(dp: &mut AudioDatapath<'_>, raw: &[u8], now: u64, mut send: impl FnMut(&[u8])) {
    dp.ingest(raw, now, |w| {
        send(w);
        Ok::<_, ()>(())
    })
    .unwrap();
    tick(dp, now, send)
}
fn tick(dp: &mut AudioDatapath<'_>, now: u64, mut send: impl FnMut(&[u8])) {
    dp.drive(now, &mut Processing::Passthrough, |w| {
        send(w);
        Ok::<_, ()>(())
    })
    .unwrap();
}
#[test]
fn channel_mapping_and_bit_transparent_passthrough() {
    let profile = driver();
    engine!(engine, profile, TxClockMode::Recovered, 4096);

    // RX maps packet ch0 -> local 2, packet ch1 -> local 0.
    // TX sends local 0 as TX ch0, local 2 as TX ch1, local 5 (unwritten -> silence) as TX ch2.
    let tok = 0x1234_abcd;
    let body = build_set_config_body(
        tok,
        48_000,
        MASTER_MAC,
        &[(PEER_MAC, 0, 7, 32, &[0, 2, 5])],
        &[(PEER_MAC, 3, 32, &[(0x0f00, 2), (0x0f01, 0)])],
    );
    let cfg_eth = build_ctrl_eth(
        CTRL_MAC,
        OUR_MAC,
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_SET_CONFIG,
        0x00,
        &body,
    );
    let mut sent = Vec::new();
    frame(&mut engine, &cfg_eth, 1_000, |w| {
        sent.push(w.to_vec());
    });
    // Only the set_config control reply should have been sent (no audio yet).
    assert_eq!(sent.len(), 1);
    assert_eq!(engine.stats().tx_audio_pkts, 0);

    // Send RX audio packet with finite values > 1.0 and < -1.0 (verifies NO hard-clipping!).
    let mut ch0_in = [0.0f32; 32]; // maps to local 2 -> TX ch1
    let mut ch1_in = [0.0f32; 32]; // maps to local 0 -> TX ch0
    for i in 0..32 {
        ch0_in[i] = 2.5 + (i as f32) * 0.01;
        ch1_in[i] = -3.25 - (i as f32) * 0.02;
    }
    let rx_eth = build_audio_eth(
        PEER_MAC,
        OUR_MAC,
        tok,
        0x0010_0000,
        32,
        3,
        &[&ch0_in, &ch1_in],
    );

    sent.clear();
    frame(&mut engine, &rx_eth, 2_000, |w| {
        sent.push(w.to_vec());
    });

    assert_eq!(sent.len(), 1);
    let eth = parse_eth_frame(&sent[0]).unwrap();
    assert_eq!(eth.src, OUR_MAC);
    assert_eq!(eth.dst, PEER_MAC);
    let tx_pkt = parse_audio_packet(eth.payload).unwrap();
    assert_eq!(tx_pkt.header.config_token, tok);
    assert_eq!(tx_pkt.header.sample_time, 0x0010_0000);
    assert_eq!(tx_pkt.header.fpp, 32);
    assert_eq!(tx_pkt.header.stream_id, 7);
    assert_eq!(tx_pkt.available_channels(), 3);

    let mut out0 = [0.0f32; 32];
    let mut out1 = [0.0f32; 32];
    let mut out2 = [0.0f32; 32];
    tx_pkt.read_channel_f32(0, &mut out0).unwrap();
    tx_pkt.read_channel_f32(1, &mut out1).unwrap();
    tx_pkt.read_channel_f32(2, &mut out2).unwrap();

    for i in 0..32 {
        assert_eq!(
            out0[i].to_bits(),
            ch1_in[i].to_bits(),
            "TX ch0 (local 0) at {i}"
        );
        assert_eq!(
            out1[i].to_bits(),
            ch0_in[i].to_bits(),
            "TX ch1 (local 2) at {i}"
        );
        assert_eq!(
            out2[i].to_bits(),
            0.0f32.to_bits(),
            "TX ch2 (unrouted local 5) at {i}"
        );
    }
}

#[test]
fn clock_only_drives_silence_tx_and_sample_time_progression_with_lead() {
    let profile = driver();
    let lead = 64u32;
    engine!(engine, profile, TxClockMode::FixedOffset(lead), 4096);

    // Configure TX audio (fpp 32) and clock-only RX (fpp 16, 0 channels), NO RX audio stream.
    let tok = 0xaabb_ccdd;
    let body = build_set_config_body(
        tok,
        48_000,
        MASTER_MAC,
        &[(PEER_MAC, 0, 1, 32, &[0, 1])],
        &[(MASTER_MAC, 0, 16, &[])],
    );
    let cfg_eth = build_ctrl_eth(
        CTRL_MAC,
        OUR_MAC,
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_SET_CONFIG,
        0x00,
        &body,
    );
    frame(&mut engine, &cfg_eth, 1_000, |_| {});

    // Feed 6 clock-only packets across the 32-bit wraparound boundary!
    let start_st = 0xffff_ffe0u32;
    let mut tx_timestamps = Vec::new();
    for k in 0..6u32 {
        let clk_st = start_st.wrapping_add(k * 16);
        let clk_eth = build_audio_eth(MASTER_MAC, OUR_MAC, tok, clk_st, 16, 0, &[]);
        frame(&mut engine, &clk_eth, 2_000 + u64::from(k) * 333, |w| {
            let eth = parse_eth_frame(w).unwrap();
            let pkt = parse_audio_packet(eth.payload).unwrap();
            assert_eq!(pkt.header.config_token, tok);
            assert_eq!(pkt.header.fpp, 32);
            assert_eq!(pkt.available_channels(), 2);
            // Verify silence payload
            let mut buf = [1.0f32; 32];
            pkt.read_channel_f32(0, &mut buf).unwrap();
            assert!(buf.iter().all(|&s| s == 0.0));
            tx_timestamps.push(pkt.header.sample_time);
        });
    }

    // 6 * 16 = 96 samples -> 3 TX audio packets (fpp 32) stepping strictly by +32 across wrap,
    // stamped `+lead` ahead of the clock-only timeline!
    assert_eq!(tx_timestamps.len(), 3);
    assert_eq!(tx_timestamps[0], start_st.wrapping_add(lead));
    assert_eq!(tx_timestamps[1], start_st.wrapping_add(lead + 32));
    assert_eq!(tx_timestamps[2], start_st.wrapping_add(lead + 64));
    assert_eq!(engine.stats().rx_clock_pkts, 6);
    assert_eq!(engine.stats().tx_audio_pkts, 3);
}

#[test]
fn digigrid_d_activate_config_start_st_gating() {
    let profile = test_compact_hw(OUR_MAC);
    engine!(engine, profile, TxClockMode::Recovered, 4096);

    // 1. Claim device.
    let claim = build_ctrl_eth(
        CTRL_MAC,
        OUR_MAC,
        SVC_DEV,
        SVC_VER_DEV,
        OP_DEV_CLAIM,
        0x01,
        &[],
    );
    frame(&mut engine, &claim, 1_000, |_| {});

    // 2. Promote DiGiGrid D to Clock Master via announce_master(OUR_MAC, 48kHz).
    let mut am_body = Vec::new();
    am_body.extend_from_slice(&OUR_MAC.0);
    am_body.push(1); // class
    am_body.push(2); // prio
    am_body.extend_from_slice(&48_000u32.to_le_bytes());
    am_body.extend_from_slice(&0u32.to_le_bytes());
    let am = build_ctrl_eth(
        CTRL_MAC,
        OUR_MAC,
        SVC_CLOCK,
        SVC_VER_CLOCK,
        OP_CLOCK_ANNOUNCE_MASTER,
        0x02,
        &am_body,
    );
    frame(&mut engine, &am, 2_000, |_| {});
    assert!(engine.core().is_clock_master());

    // 3. Send set_config with 1 audio TX stream (fpp 32) + 1 clock-only TX stream (fpp 16).
    let tok = 0x55aa_1122;
    let sc_body = build_set_config_body(
        tok,
        48_000,
        OUR_MAC,
        &[(PEER_MAC, 0, 1, 32, &[0, 1]), (CTRL_MAC, 1, 0, 16, &[])],
        &[],
    );
    let sc = build_ctrl_eth(
        CTRL_MAC,
        OUR_MAC,
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_SET_CONFIG,
        0x00,
        &sc_body,
    );
    frame(&mut engine, &sc, 3_000, |_| {});

    // Before activate_config, ticking must NOT emit any stream.audio TX packets!
    let mut audio_tx = Vec::new();
    tick(&mut engine, 50_000, |w| {
        let eth = parse_eth_frame(w).unwrap();
        if parse_audio_packet(eth.payload).is_some() {
            audio_tx.push(w.to_vec());
        }
    });
    assert!(
        audio_tx.is_empty(),
        "must not transmit before activate_config"
    );

    // 4. Send activate_config at t = 100_000 us.
    let mut act_body = Vec::new();
    act_body.extend_from_slice(&tok.to_le_bytes());
    act_body.extend_from_slice(&0u16.to_le_bytes());
    let act = build_ctrl_eth(
        CTRL_MAC,
        OUR_MAC,
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_ACTIVATE_CONFIG,
        0x00,
        &act_body,
    );
    let expected_cur = engine.core().sample_time_now(100_000);
    let expected_start = align_up_512(expected_cur.wrapping_add(DEFAULT_ACTIVATE_LEAD_48K));
    frame(&mut engine, &act, 100_000, |_| {});
    assert_eq!(engine.core().activation(), Some((tok, expected_start)));

    // Still before start_st (~235 ms lead): tick at +100 ms -> ZERO stream.audio TX!
    tick(&mut engine, 200_000, |w| {
        let eth = parse_eth_frame(w).unwrap();
        if parse_audio_packet(eth.payload).is_some() {
            audio_tx.push(w.to_vec());
        }
    });
    assert!(
        audio_tx.is_empty(),
        "must not transmit before start_st is reached"
    );

    // Advance time just past start_st (+250 ms from activate -> > 11264 samples at 48 kHz).
    let mut first_audio_st = None;
    let mut first_clk_st = None;
    tick(&mut engine, 350_000, |w| {
        let eth = parse_eth_frame(w).unwrap();
        if let Some(pkt) = parse_audio_packet(eth.payload) {
            assert_eq!(pkt.header.config_token, tok);
            if pkt.available_channels() > 0 && first_audio_st.is_none() {
                first_audio_st = Some(pkt.header.sample_time);
            }
            if pkt.available_channels() == 0 && first_clk_st.is_none() {
                first_clk_st = Some(pkt.header.sample_time);
            }
        }
    });
    assert_eq!(
        first_audio_st,
        Some(expected_start),
        "first TX audio packet must carry exact activation_sample_time"
    );
    assert_eq!(
        first_clk_st,
        Some(expected_start),
        "first TX clock-only packet must carry exact activation_sample_time"
    );
}

#[test]
fn self_mac_frames_are_strictly_dropped() {
    let profile = driver();
    engine!(engine, profile, TxClockMode::Recovered, 4096);

    // Configure loopback so normal RX would trigger TX.
    let tok = 0x7788_99aa;
    let body = build_set_config_body(
        tok,
        48_000,
        MASTER_MAC,
        &[(PEER_MAC, 0, 1, 32, &[0])],
        &[(OUR_MAC, 1, 32, &[(0, 0)])],
    );
    let cfg_eth = build_ctrl_eth(
        CTRL_MAC,
        OUR_MAC,
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_SET_CONFIG,
        0x00,
        &body,
    );
    frame(&mut engine, &cfg_eth, 1_000, |_| {});

    // Inject a frame with eth.src == OUR_MAC (simulating Npcap local TX loopback).
    let samples = [0.5f32; 32];
    let self_audio = build_audio_eth(OUR_MAC, OUR_MAC, tok, 0x0001_0000, 32, 1, &[&samples]);
    let mut emitted = 0usize;
    frame(&mut engine, &self_audio, 2_000, |_| {
        emitted += 1;
    });

    assert_eq!(emitted, 0);
    assert_eq!(engine.stats().self_echo_dropped, 1);
    assert_eq!(engine.stats().rx_audio_pkts, 0);
    assert_eq!(engine.stats().tx_audio_pkts, 0);

    // Also test a self-originated control claim frame.
    let self_claim = build_ctrl_eth(
        OUR_MAC,
        OUR_MAC,
        SVC_DEV,
        SVC_VER_DEV,
        OP_DEV_CLAIM,
        0x01,
        &[],
    );
    frame(&mut engine, &self_claim, 3_000, |_| {
        emitted += 1;
    });
    assert_eq!(emitted, 0);
    assert!(engine.core().owner().is_none());
    assert_eq!(engine.stats().self_echo_dropped, 2);
}

#[test]
fn clock_jitter_ahead_of_rx_audio_does_not_zero_fpp8_stream() {
    let profile = driver();
    engine!(engine, profile, TxClockMode::ZeroOffset, 4096);

    // Simulate 104 mode (fpp=8): clock-only stream from master + audio RX/TX from peer.
    let tok = 0x3cf4_2187;
    let body = build_set_config_body(
        tok,
        48_000,
        MASTER_MAC,
        &[(PEER_MAC, 0, 1, 8, &[0, 1])],
        &[(MASTER_MAC, 0, 8, &[]), (PEER_MAC, 1, 8, &[(0, 0), (1, 1)])],
    );
    let cfg_eth = build_ctrl_eth(
        CTRL_MAC,
        OUR_MAC,
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_SET_CONFIG,
        0x00,
        &body,
    );
    frame(&mut engine, &cfg_eth, 1_000, |_| {});

    // Master clock-only stream arrives 4 packets (32 samples = 0.67 ms) ahead of peer audio.
    let mut emitted = Vec::new();
    for k in 0..4u32 {
        let clk = build_audio_eth(MASTER_MAC, OUR_MAC, tok, 1000 + k * 8, 8, 0, &[]);
        frame(&mut engine, &clk, 2_000 + u64::from(k) * 167, |w| {
            emitted.push(w.to_vec())
        });
    }
    // Grace window must NOT prematurely consume silent slots while peer audio is only 0.67 ms behind.
    assert!(
        emitted.is_empty(),
        "clock fallback must not eat fpp=8 audio slots during sub-ms jitter"
    );

    // Now peer audio for [1000..1008) arrives and must be emitted immediately & bit-transparently.
    let ch0 = [0.25, -0.5, 1.75, -2.0, 0.125, -0.25, 0.5, -0.75];
    let ch1 = [-0.1, 0.2, -0.3, 0.4, -0.5, 0.6, -0.7, 0.8];
    let rx_aud = build_audio_eth(PEER_MAC, OUR_MAC, tok, 1000, 8, 1, &[&ch0, &ch1]);
    frame(&mut engine, &rx_aud, 2_700, |w| {
        emitted.push(w.to_vec());
    });

    assert_eq!(emitted.len(), 1);
    let eth = parse_eth_frame(&emitted[0]).unwrap();
    let pkt = parse_audio_packet(eth.payload).unwrap();
    assert_eq!(pkt.header.sample_time, 1000);
    let mut out0 = [0.0f32; 8];
    let mut out1 = [0.0f32; 8];
    pkt.read_channel_f32(0, &mut out0).unwrap();
    pkt.read_channel_f32(1, &mut out1).unwrap();
    for i in 0..8 {
        assert_eq!(out0[i].to_bits(), ch0[i].to_bits());
        assert_eq!(out1[i].to_bits(), ch1[i].to_bits());
    }
}
#[test]
fn sizes_and_shapes() {
    println!(
        "AudioDatapath={} NodeCore={}",
        core::mem::size_of::<AudioDatapath>(),
        core::mem::size_of::<NodeCore>()
    );
    for c in [1, 4, 8, 64] {
        for n in [256, 512, 1024, 2048, 4096] {
            let mut a = vec![0.; n * c];
            let mut b = a.clone();
            assert!(AudioStorage::try_new(&mut a, &mut b, c, n).is_some());
            assert!(AudioStorage::try_new(&mut a[1..], &mut b, c, n).is_none());
        }
    }
    for n in [0, 128, 768, 8192] {
        assert!(AudioStorage::try_new(&mut [], &mut [], 1, n).is_none());
    }
}
fn config(token: u32, fpp: u16, latency: u16, channel: u16) -> Vec<u8> {
    let mut b = build_set_config_body(
        token,
        48000,
        MASTER_MAC,
        &[(PEER_MAC, 0, 1, fpp, &[0])],
        &[(PEER_MAC, 3, fpp, &[(0, channel)])],
    );
    let n = b.len();
    b[n - 8..n - 6].copy_from_slice(&latency.to_le_bytes());
    build_ctrl_eth(
        CTRL_MAC,
        OUR_MAC,
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_SET_CONFIG,
        0,
        &b,
    )
}
fn packet(token: u32, st: u32, samples: &[f32]) -> Vec<u8> {
    build_audio_eth(
        PEER_MAC,
        OUR_MAC,
        token,
        st,
        samples.len() as u16,
        3,
        &[samples],
    )
}
fn accept(dp: &mut AudioDatapath<'_>, raw: &[u8], now: u64) -> Ingest {
    dp.ingest(raw, now, |_| Ok::<_, ()>(())).unwrap()
}
#[test]
fn short_ring_admission_and_alias() {
    engine!(dp, driver(), TxClockMode::Recovered, 512);
    for (token, step, latency, ch, err) in [
        (1, 8, 896, 0, ConfigError::Grace),
        (2, 8, 0, 63, ConfigError::Channels),
        (3, 65, 0, 0, ConfigError::PacketSize),
    ] {
        assert_eq!(
            dp.ingest(&config(token, step, latency, ch), 0, |_| Ok::<_, ()>(())),
            Err(IngestError::Config(err))
        );
    }
    accept(&mut dp, &config(4, 8, 0, 0), 1);
    accept(&mut dp, &packet(4, 0, &[1.; 8]), 2);
    accept(&mut dp, &packet(4, 512, &[2.; 8]), 3);
    assert_eq!(dp.stats().ring_overrun, 1);
    let mut sent = vec![];
    tick(&mut dp, 3, |w| sent.push(w.to_vec()));
    assert_eq!(
        sent,
        [build_audio_eth(
            OUR_MAC,
            PEER_MAC,
            4,
            512,
            8,
            1,
            &[&[2.; 8]]
        )]
    );
}
#[test]
fn split_tail_wire_bits_and_nonfinite() {
    engine!(dp, driver(), TxClockMode::Recovered, 512);
    accept(&mut dp, &config(1, 12, 0, 0), 0);
    let samples = [
        -0.,
        f32::from_bits(1),
        f32::MAX,
        f32::MIN,
        2.5,
        -10.,
        f32::MIN_POSITIVE,
        -f32::from_bits(1),
        0.,
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
    ];
    let mut raw = packet(1, 504, &samples);
    for (bytes, s) in raw[48..].chunks_exact_mut(4).zip(samples) {
        bytes.copy_from_slice(&s.to_le_bytes());
    }
    let mut out = vec![];
    frame(&mut dp, &raw, 1, |w| out.push(w.to_vec()));
    assert_eq!(
        out,
        [build_audio_eth(
            OUR_MAC,
            PEER_MAC,
            1,
            504,
            12,
            1,
            &[&samples]
        )]
    );
    assert_eq!(dp.stats().non_finite_rx, 3);
}
#[test]
fn valid_dt_token_and_rollover() {
    engine!(dp, driver(), TxClockMode::Recovered, 4096);
    let mut out = vec![];
    for (tok, st, t) in [(1, u32::MAX - 7, 1), (2, 0, 168)] {
        accept(&mut dp, &config(tok, 8, 0, 0), t);
        let p = packet(tok, st, &[1.; 8]);
        frame(&mut dp, &p, t, |w| out.push(w.to_vec()));
        assert_eq!(accept(&mut dp, &p, t + 2), Ingest::Observed);
    }
    assert_eq!(
        accept(&mut dp, &packet(1, 8, &[4.; 8]), 180),
        Ingest::Observed
    );
    assert_eq!(
        accept(&mut dp, &packet(2, 8, &[2.; 8]), 335),
        Ingest::Audio { dt_us: Some(167) }
    );
    tick(&mut dp, 335, |w| out.push(w.to_vec()));
    assert_eq!(out.len(), 3);
    assert_eq!(dp.stats().rx_valid, 3);
    assert_eq!(dp.stats().rx_duplicate_or_late, 3);
}
#[test]
fn failed_emit_stops_and_preserves_cursor() {
    engine!(dp, driver(), TxClockMode::Recovered, 4096);
    accept(&mut dp, &config(1, 8, 0, 0), 0);
    for st in [0, 8, 16] {
        accept(&mut dp, &packet(1, st, &[1.; 8]), st as u64);
    }
    let mut calls = 0;
    assert_eq!(
        dp.drive(20, &mut Processing::Passthrough, |_| {
            calls += 1;
            if calls == 2 {
                Err(7)
            } else {
                Ok(())
            }
        }),
        Err(7)
    );
    assert_eq!(calls, 2);
    assert_eq!(dp.stats().tx_audio_pkts, 1);
    let mut times = vec![];
    tick(&mut dp, 21, |w| {
        times.push(
            parse_audio_packet(parse_eth_frame(w).unwrap().payload)
                .unwrap()
                .header
                .sample_time,
        )
    });
    assert_eq!(times, [8, 16]);
}
#[test]
fn duplicates_do_not_starve_beacons_or_independent_clock_tx() {
    fn run(always: bool) -> Vec<(u64, Vec<u8>)> {
        engine!(dp, test_compact_hw(OUR_MAC), TxClockMode::Recovered, 4096);
        let mut am = OUR_MAC.0.to_vec();
        am.extend([1, 2]);
        am.extend(48000u32.to_le_bytes());
        am.extend([0; 4]);
        let cfg = build_set_config_body(
            1,
            48000,
            OUR_MAC,
            &[(PEER_MAC, 0, 1, 8, &[]), (PEER_MAC, 1, 2, 8, &[0])],
            &[(PEER_MAC, 3, 8, &[(0, 0)])],
        );
        let mut sent = vec![];
        let mut drive = |dp: &mut AudioDatapath<'_>, t: u64| {
            dp.drive_with_stream(t, &mut Processing::Passthrough, always, |_, w| {
                sent.push((t, w.to_vec()));
                Ok::<_, ()>(())
            })
            .unwrap()
        };
        for (t, svc, ver, op, b) in [
            (1000, SVC_DEV, SVC_VER_DEV, OP_DEV_CLAIM, &[][..]),
            (
                2000,
                SVC_CLOCK,
                SVC_VER_CLOCK,
                OP_CLOCK_ANNOUNCE_MASTER,
                &am,
            ),
            (3000, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, &cfg),
            (
                4000,
                SVC_STREAM,
                SVC_VER_STREAM,
                OP_STREAM_ACTIVATE_CONFIG,
                &[1, 0, 0, 0, 0, 0],
            ),
        ] {
            accept(
                &mut dp,
                &build_ctrl_eth(CTRL_MAC, OUR_MAC, svc, ver, op, 0, b),
                t,
            );
            drive(&mut dp, t);
        }
        let (_, at) = dp.core().activation().unwrap();
        let mut now = 4000;
        while dp.stats().tx_clock_pkts == 0 {
            let due = dp.next_deadline_us(now).unwrap();
            assert!(due > now && due < 300_000);
            now = due;
            drive(&mut dp, now);
        }
        let p = packet(1, at, &[1.; 8]);
        assert!(matches!(accept(&mut dp, &p, now), Ingest::Audio { .. }));
        drive(&mut dp, now);
        let until = now + 110_000;
        while now < until {
            now += 125;
            assert_eq!(accept(&mut dp, &p, now), Ingest::Observed);
            drive(&mut dp, now);
        }
        assert_eq!(dp.stats().rx_valid, 1);
        assert!(dp.stats().tx_clock_pkts > 650);
        assert!(dp.stats().tx_audio_pkts > 500);
        assert!(sent.iter().any(
            |(t, w)| *t > until - 110_000 && parse_eth_frame(w).unwrap().dst == Mac::BROADCAST
        ));
        sent
    }
    assert_eq!(run(false), run(true));
}

#[test]
fn multiple_tx_readers_preserve_samples_across_short_ring_and_burst_limit() {
    engine!(dp, driver(), TxClockMode::ZeroOffset, 256);
    let body = build_set_config_body(
        1,
        48000,
        MASTER_MAC,
        &[(PEER_MAC, 0, 1, 8, &[0]), (PEER_MAC, 1, 2, 64, &[0])],
        &[(MASTER_MAC, 0, 8, &[])],
    );
    accept(
        &mut dp,
        &build_ctrl_eth(
            CTRL_MAC,
            OUR_MAC,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_SET_CONFIG,
            0,
            &body,
        ),
        0,
    );
    struct Source;
    impl AudioStage for Source {
        fn process(
            &mut self,
            st: i64,
            n: usize,
            _: &[[f32; 64]],
            out: &mut [[f32; 64]],
        ) -> StageResult {
            for j in 0..n {
                out[0][j] = (st + j as i64) as f32;
            }
            StageResult { processed: true }
        }
    }
    let mut stage = Source;
    let mut a = [[0.; 64]; 1];
    let mut b = a;
    assert!(PlanarWork::try_new(&mut stage, &mut a, &mut b, 2).is_none());
    let mut path = Processing::Planar(PlanarWork::try_new(&mut stage, &mut a, &mut b, 1).unwrap());
    for st in [0, 1016] {
        accept(
            &mut dp,
            &build_audio_eth(MASTER_MAC, OUR_MAC, 1, st, 8, 0, &[]),
            st as u64,
        );
    }
    let mut samples = [0; 2];
    for _ in 0..5 {
        dp.drive_due(1024, &mut path, |w| {
            let pkt = parse_audio_packet(parse_eth_frame(w).unwrap().payload).unwrap();
            let i = pkt.header.stream_id as usize - 1;
            assert_eq!(pkt.header.sample_time, samples[i]);
            let mut out = [0.; 64];
            let n = pkt.read_channel_f32(0, &mut out).unwrap();
            for &v in &out[..n] {
                assert_eq!(v, samples[i] as f32);
                samples[i] += 1;
            }
            Ok::<_, ()>(())
        })
        .unwrap();
    }
    assert_eq!(samples, [1024, 1024]);
    assert_eq!(dp.stats().ring_overrun, 0);
}
#[test]
fn planar_bypass_and_shrinking_routes_clear_unused_rows() {
    struct Stage;
    impl AudioStage for Stage {
        fn process(
            &mut self,
            st: i64,
            n: usize,
            input: &[[f32; 64]],
            out: &mut [[f32; 64]],
        ) -> StageResult {
            assert_eq!(n, 8);
            if st != 0 {
                assert_eq!(input[1][0], 0.);
            }
            out[0][..n].fill(f32::INFINITY);
            out[1][..n].fill(-1.);
            StageResult { processed: st == 0 }
        }
    }
    engine!(dp, driver(), TxClockMode::Recovered, 4096);
    let mut stage = Stage;
    let mut a = [[0.; 64]; 2];
    let mut b = a;
    let mut path = Processing::Planar(PlanarWork::try_new(&mut stage, &mut a, &mut b, 2).unwrap());
    for tok in 1..=3 {
        let tx = if tok == 2 { &[0][..] } else { &[0, 1, 2][..] };
        let map = if tok == 1 {
            &[(0, 0), (1, 1), (2, 2)][..]
        } else {
            &[(0, 0)][..]
        };
        let body = build_set_config_body(
            tok,
            48000,
            MASTER_MAC,
            &[(PEER_MAC, 0, 1, 8, tx)],
            &[(PEER_MAC, 3, 8, map)],
        );
        accept(
            &mut dp,
            &build_ctrl_eth(
                CTRL_MAC,
                OUR_MAC,
                SVC_STREAM,
                SVC_VER_STREAM,
                OP_STREAM_SET_CONFIG,
                0,
                &body,
            ),
            tok as u64,
        );
        let st = (tok - 1) * 8;
        let raw = build_audio_eth(
            PEER_MAC,
            OUR_MAC,
            tok,
            st,
            8,
            3,
            &[&[2.; 8][..], &[1.; 8][..], &[-3.; 8][..]][..map.len()],
        );
        accept(&mut dp, &raw, tok as u64);
        dp.drive(tok as u64, &mut path, |w| {
            let expected: &[&[f32]] = match tok {
                1 => &[&[0.; 8], &[-1.; 8], &[-3.; 8]],
                2 => &[&[2.; 8]],
                _ => &[&[2.; 8], &[0.; 8], &[0.; 8]],
            };
            assert_eq!(
                w,
                build_audio_eth(OUR_MAC, PEER_MAC, tok, st, 8, 1, expected)
            );
            Ok::<_, ()>(())
        })
        .unwrap();
    }
    assert_eq!(dp.stats().tx_audio_pkts, 3);
    assert_eq!(dp.stats().stage_errors, 2);
}

#[test]
fn malformed_unknown_and_late_frames_do_not_change_rx_progress() {
    engine!(dp, driver(), TxClockMode::Recovered, 2048);
    accept(&mut dp, &config(1, 8, 0, 0), 0);
    let wire = packet(1, 10000, &[0.5; 8]);
    let mut tagged = vec![0; wire.len() + 4];
    encode_eth_frame(PEER_MAC, OUR_MAC, Some(0xe000), &wire[14..], &mut tagged).unwrap();
    assert_eq!(
        accept(&mut dp, &tagged[..tagged.len() - 1], 0),
        Ingest::Observed
    );
    assert_eq!(
        accept(&mut dp, &packet(9, 10000, &[0.5; 8]), 1),
        Ingest::Observed
    );
    assert_eq!(
        accept(&mut dp, &packet(1, 10000, &[0.5; 16]), 2),
        Ingest::Observed
    );
    frame(&mut dp, &tagged, 3, |w| {
        assert_eq!(
            w,
            build_audio_eth(OUR_MAC, PEER_MAC, 1, 10000, 8, 1, &[&[0.5; 8]])
        )
    });
    for st in [10000, 9996, 0] {
        assert_eq!(
            accept(&mut dp, &packet(1, st, &[3.; 8]), 4),
            Ingest::Observed
        );
        assert!(!dp.has_backlog());
    }
    assert_eq!(
        accept(&mut dp, &packet(1, 10008, &[2.; 8]), 170),
        Ingest::Audio { dt_us: Some(167) }
    );
    assert_eq!(dp.stats().rx_gaps, 0);
    dp.reset_timeline(0);
    frame(&mut dp, &packet(1, 0, &[3.; 8]), 171, |w| {
        assert_eq!(
            w,
            build_audio_eth(OUR_MAC, PEER_MAC, 1, 0, 8, 1, &[&[3.; 8]])
        )
    });
    assert_eq!(dp.stats().tx_audio_pkts, 2);
}

#[test]
fn playback_only_and_mtu_admission() {
    engine!(dp, driver(), TxClockMode::Recovered, 4096);
    let body = build_set_config_body(1, 48000, MASTER_MAC, &[(PEER_MAC, 0, 1, 64, &[0; 6])], &[]);
    let cfg = build_ctrl_eth(
        CTRL_MAC,
        OUR_MAC,
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_SET_CONFIG,
        0,
        &body,
    );
    assert_eq!(
        dp.ingest(&cfg, 0, |_| Ok::<_, ()>(())),
        Err(IngestError::Config(ConfigError::PacketSize))
    );
    let body = build_set_config_body(2, 48000, MASTER_MAC, &[], &[(PEER_MAC, 3, 8, &[(0, 0)])]);
    accept(
        &mut dp,
        &build_ctrl_eth(
            CTRL_MAC,
            OUR_MAC,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_SET_CONFIG,
            0,
            &body,
        ),
        1,
    );
    struct Sink(usize);
    impl AudioStage for Sink {
        fn process(
            &mut self,
            st: i64,
            n: usize,
            input: &[[f32; 64]],
            _: &mut [[f32; 64]],
        ) -> StageResult {
            assert_eq!(st, 0);
            assert_eq!(&input[0][..n], &[1.; 8]);
            self.0 += n;
            StageResult { processed: true }
        }
    }
    let mut stage = Sink(0);
    let mut a = [[0.; 64]; 1];
    let mut b = a;
    let mut path = Processing::Planar(PlanarWork::try_new(&mut stage, &mut a, &mut b, 1).unwrap());
    accept(&mut dp, &packet(2, 0, &[1.; 8]), 2);
    dp.drive(2, &mut path, |_| -> Result<(), ()> {
        panic!("unexpected TX")
    })
    .unwrap();
    assert_eq!(stage.0, 8);
}

#[test]
fn reused_active_token_does_not_overwrite_live_route_or_panic() {
    let profile = test_compact_hw(OUR_MAC);
    engine!(dp, profile, TxClockMode::Recovered, 4096);

    // Claim and promote to clock master.
    let claim = build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_DEV, SVC_VER_DEV, OP_DEV_CLAIM, 0x01, &[]);
    frame(&mut dp, &claim, 1_000, |_| {});
    let mut am = OUR_MAC.0.to_vec();
    am.extend([1, 2]);
    am.extend(48_000u32.to_le_bytes());
    am.extend([0; 4]);
    let am_eth = build_ctrl_eth(
        CTRL_MAC,
        OUR_MAC,
        SVC_CLOCK,
        SVC_VER_CLOCK,
        OP_CLOCK_ANNOUNCE_MASTER,
        0x02,
        &am,
    );
    frame(&mut dp, &am_eth, 2_000, |_| {});

    let tok_a = 0x1111_2222u32;
    let tok_b = 0x3333_4444u32;

    // 1. Install & activate clock-only A (step = 0, proc_next = None).
    let cfg_a_clk = build_set_config_body(tok_a, 48_000, OUR_MAC, &[(CTRL_MAC, 0, 0, 8, &[])], &[]);
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &cfg_a_clk),
        3_000,
        |_| {},
    );
    let mut act_a = tok_a.to_le_bytes().to_vec();
    act_a.extend([0, 0]);
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_ACTIVATE_CONFIG, 0, &act_a),
        10_000,
        |_| {},
    );
    tick(&mut dp, 260_000, |_| {});
    assert_eq!(dp.stats().active_token, tok_a);
    assert!(dp.stats().tx_clock_pkts > 0);
    assert_eq!(dp.stats().tx_audio_pkts, 0);

    // 2. Send unactivated B, then reuse token A with an audio TX stream (must NOT mutate active A!).
    let cfg_b = build_set_config_body(tok_b, 48_000, OUR_MAC, &[(PEER_MAC, 0, 1, 8, &[0])], &[]);
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &cfg_b),
        310_000,
        |_| {},
    );
    let cfg_a_aud = build_set_config_body(tok_a, 48_000, OUR_MAC, &[(PEER_MAC, 0, 1, 8, &[0, 1])], &[]);
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &cfg_a_aud),
        320_000,
        |_| {},
    );
    // Tick before activate_config(A): must NOT panic and must NOT emit audio TX!
    tick(&mut dp, 350_000, |w| {
        let eth = parse_eth_frame(w).unwrap();
        if let Some(pkt) = parse_audio_packet(eth.payload) {
            assert_eq!(pkt.available_channels(), 0, "unauthorized audio before activate_config");
        }
    });
    assert_eq!(dp.stats().tx_audio_pkts, 0);

    // 3. Activate new A: still ZERO audio before start_st (~635 ms), exact start_st right after.
    let expected_cur = dp.core().sample_time_now(400_000);
    let expected_start = align_up_512(expected_cur.wrapping_add(DEFAULT_ACTIVATE_LEAD_48K));
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_ACTIVATE_CONFIG, 0, &act_a),
        400_000,
        |_| {},
    );
    tick(&mut dp, 500_000, |w| {
        let eth = parse_eth_frame(w).unwrap();
        if let Some(pkt) = parse_audio_packet(eth.payload) {
            assert_eq!(pkt.available_channels(), 0, "must not emit audio before start_st");
        }
    });
    let mut first_audio_st = None;
    tick(&mut dp, 650_000, |w| {
        let eth = parse_eth_frame(w).unwrap();
        if let Some(pkt) = parse_audio_packet(eth.payload) {
            if pkt.available_channels() > 0 && first_audio_st.is_none() {
                first_audio_st = Some(pkt.header.sample_time);
            }
        }
    });
    assert_eq!(first_audio_st, Some(expected_start));
}

#[test]
fn multi_rx_fixed_order_and_recovery_after_timeout() {
    engine!(dp, driver(), TxClockMode::Recovered, 4096);
    let tok = 0x4242_0001u32;
    let body = build_set_config_body(
        tok,
        48_000,
        MASTER_MAC,
        &[(PEER_MAC, 0, 1, 8, &[0, 1])],
        &[
            (PEER_MAC, 1, 8, &[(0, 0)]),
            (PEER_MAC, 2, 8, &[(0, 1)]),
        ],
    );
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &body),
        1_000,
        |_| {},
    );

    let check_pair = |dp: &mut AudioDatapath<'_>, st: u32, t: u64, a_first: bool, va: f32, vb: f32| {
        let pa = build_audio_eth(PEER_MAC, OUR_MAC, tok, st, 8, 1, &[&[va; 8]]);
        let pb = build_audio_eth(PEER_MAC, OUR_MAC, tok, st, 8, 2, &[&[vb; 8]]);
        let mut out = Vec::new();
        let (p1, p2) = if a_first { (&pa, &pb) } else { (&pb, &pa) };
        frame(dp, p1, t, |w| out.push(w.to_vec()));
        assert!(out.is_empty(), "must wait for second RX stream before consuming st={st}");
        frame(dp, p2, t + 5, |w| out.push(w.to_vec()));
        assert_eq!(out.len(), 1);
        let pkt = parse_audio_packet(parse_eth_frame(&out[0]).unwrap().payload).unwrap();
        assert_eq!(pkt.header.sample_time, st);
        let mut c0 = [0.0f32; 8];
        let mut c1 = [0.0f32; 8];
        pkt.read_channel_f32(0, &mut c0).unwrap();
        pkt.read_channel_f32(1, &mut c1).unwrap();
        assert!(c0.iter().all(|&x| x.to_bits() == va.to_bits()));
        assert!(c1.iter().all(|&x| x.to_bits() == vb.to_bits()));
    };

    // Fixed A->B, fixed B->A, and alternating order must all preserve both channels bit-exactly.
    for k in 0..4u32 {
        check_pair(&mut dp, k * 8, 2_000 + u64::from(k) * 167, true, 0.25 + k as f32, -0.5 - k as f32);
    }
    for k in 4..8u32 {
        check_pair(&mut dp, k * 8, 2_000 + u64::from(k) * 167, false, 0.25 + k as f32, -0.5 - k as f32);
    }
    for k in 8..12u32 {
        check_pair(&mut dp, k * 8, 2_000 + u64::from(k) * 167, k % 2 == 0, 1.5 + k as f32, -2.5 - k as f32);
    }
    assert_eq!(dp.stats().rx_duplicate_or_late, 0);

    // Drop stream B past grace (grace=912 for sflags=0x0380) and ACTIVE_US (200ms); A must keep flowing with B=0.
    let mut emitted_during_drop = 0usize;
    let mut last_st = 12 * 8u32;
    for step in 0..160u32 {
        let st = (12 + step) * 8;
        let t = 5_000 + u64::from(step) * 2_000;
        let pa = build_audio_eth(PEER_MAC, OUR_MAC, tok, st, 8, 1, &[&[0.75; 8]]);
        frame(&mut dp, &pa, t, |w| {
            let pkt = parse_audio_packet(parse_eth_frame(w).unwrap().payload).unwrap();
            let mut c0 = [0.0f32; 8];
            let mut c1 = [0.0f32; 8];
            pkt.read_channel_f32(0, &mut c0).unwrap();
            pkt.read_channel_f32(1, &mut c1).unwrap();
            assert!(c0.iter().all(|&x| x.to_bits() == 0.75f32.to_bits()));
            assert!(c1.iter().all(|&x| x.to_bits() == 0.0f32.to_bits()));
            emitted_during_drop += 1;
        });
        last_st = st + 8;
    }
    assert!(emitted_during_drop > 20);

    // Restore stream B at current timeline; drain bounded catch-up bursts (like the real host loop).
    let pa = build_audio_eth(PEER_MAC, OUR_MAC, tok, last_st, 8, 1, &[&[0.5; 8]]);
    let pb = build_audio_eth(PEER_MAC, OUR_MAC, tok, last_st, 8, 2, &[&[-0.25; 8]]);
    let mut recovered = false;
    frame(&mut dp, &pa, 400_000, |_| {});
    accept(&mut dp, &pb, 400_005);
    for _ in 0..4 {
        tick(&mut dp, 400_005, |w| {
            let pkt = parse_audio_packet(parse_eth_frame(w).unwrap().payload).unwrap();
            if pkt.header.sample_time == last_st {
                let mut c0 = [0.0f32; 8];
                let mut c1 = [0.0f32; 8];
                pkt.read_channel_f32(0, &mut c0).unwrap();
                pkt.read_channel_f32(1, &mut c1).unwrap();
                assert!(c0.iter().all(|&x| x.to_bits() == 0.5f32.to_bits()));
                assert!(c1.iter().all(|&x| x.to_bits() == (-0.25f32).to_bits()));
                recovered = true;
            }
        });
        if !dp.has_backlog() {
            break;
        }
    }
    assert!(recovered, "stream B must rejoin after timeout and emit live samples");
}

#[test]
fn stall_recovery_preserves_first_valid_packet() {
    // Test 3 spans: exactly 2000 (no resync), 2048 (> STALL, <= ring_len), and 5000 (> ring_len).
    for &(jump_end_delta, expect_overrun, expect_skip) in &[
        (2000u32, 0u64, 0u64),
        (2048u32, 0u64, 1u64),
        (5000u32, 1u64, 1u64),
    ] {
        engine!(dp, driver(), TxClockMode::Recovered, 4096);
        frame(&mut dp, &config(1, 8, 0, 0), 1, |_| {});
        let mut init_out = Vec::new();
        frame(&mut dp, &packet(1, 0, &[1.25; 8]), 10, |w| init_out.push(w.to_vec()));
        assert_eq!(init_out.len(), 1);

        let rec_st = jump_end_delta; // after [0,8), p=8 -> end - p = rec_st + 8 - 8 = jump_end_delta
        let tag_rec = 3.5f32;
        let tag_next = -4.25f32;
        let mut emitted = Vec::new();
        accept(&mut dp, &packet(1, rec_st, &[tag_rec; 8]), 50_000);
        for _ in 0..8 {
            tick(&mut dp, 50_000, |w| {
                let pkt = parse_audio_packet(parse_eth_frame(w).unwrap().payload).unwrap();
                let mut buf = [0.0f32; 8];
                pkt.read_channel_f32(0, &mut buf).unwrap();
                emitted.push((pkt.header.sample_time, buf));
            });
            if !dp.has_backlog() {
                break;
            }
        }
        let rec_hits: Vec<_> = emitted.iter().filter(|(st, _)| *st == rec_st).collect();
        assert_eq!(rec_hits.len(), 1, "recovery packet st={rec_st} must be emitted exactly once");
        assert!(
            rec_hits[0].1.iter().all(|&x| x.to_bits() == tag_rec.to_bits()),
            "recovery packet st={rec_st} must preserve real audio"
        );
        // Verify NO old 1.25 sample was replayed in any intermediate slot.
        assert!(emitted
            .iter()
            .filter(|(st, _)| *st != rec_st)
            .all(|(_, buf)| buf.iter().all(|&x| x == 0.0)));
        assert_eq!(dp.stats().ring_overrun, expect_overrun);
        assert_eq!(dp.stats().tx_skips, expect_skip);

        // Next contiguous packet must follow seamlessly at rec_st + 8.
        let mut follow = Vec::new();
        frame(&mut dp, &packet(1, rec_st + 8, &[tag_next; 8]), 50_167, |w| {
            let pkt = parse_audio_packet(parse_eth_frame(w).unwrap().payload).unwrap();
            let mut buf = [0.0f32; 8];
            pkt.read_channel_f32(0, &mut buf).unwrap();
            follow.push((pkt.header.sample_time, buf));
        });
        assert_eq!(follow.len(), 1);
        assert_eq!(follow[0].0, rec_st + 8);
        assert!(follow[0].1.iter().all(|&x| x.to_bits() == tag_next.to_bits()));
    }
}

#[test]
fn software_driver_recovers_after_upstream_counter_restart() {
    engine!(dp, driver(), TxClockMode::Recovered, 4096);

    // 1. Run tok 1 up to st = 48_000_000 (1000s at 48 kHz) via normal ingest -> drive flow.
    frame(&mut dp, &config(1, 8, 0, 0), 100, |_| {});
    let mut out = Vec::new();
    frame(&mut dp, &packet(1, 48_000_000, &[0.5; 8]), 200, |w| out.push(w.to_vec()));
    assert_eq!(out.len(), 1);

    // 2. Upstream reboots: sends set_config(tok 2) + immediately drives (real host order),
    //    then starts tok 2 audio from st = 0. Must recover WITHOUT manual reset_timeline!
    out.clear();
    frame(&mut dp, &config(2, 8, 0, 0), 10_000, |w| {
        if parse_audio_packet(parse_eth_frame(w).unwrap().payload).is_some() {
            out.push(w.to_vec());
        }
    });
    assert!(out.is_empty(), "must not pre-activate RX route before first tok 2 packet");

    frame(&mut dp, &packet(2, 0, &[1.75; 8]), 10_200, |w| out.push(w.to_vec()));
    assert_eq!(out.len(), 1, "must immediately emit restarted tok 2 packet at st=0");
    let pkt = parse_audio_packet(parse_eth_frame(&out[0]).unwrap().payload).unwrap();
    assert_eq!((pkt.header.config_token, pkt.header.sample_time), (2, 0));
    let mut buf = [0.0f32; 8];
    pkt.read_channel_f32(0, &mut buf).unwrap();
    assert!(buf.iter().all(|&x| x.to_bits() == 1.75f32.to_bits()));

    // 3. Old tok 1 reflow and late tok 2 packets must still be rejected without resetting timeline.
    assert_eq!(accept(&mut dp, &packet(1, 48_000_008, &[9.0; 8]), 10_300), Ingest::Observed);
    assert_eq!(accept(&mut dp, &packet(2, 0, &[9.0; 8]), 10_310), Ingest::Observed);

    // 4. Seamless re-patch across natural u32 wraparound must stay continuous.
    frame(&mut dp, &config(3, 8, 0, 0), 20_000, |_| {});
    frame(&mut dp, &packet(3, u32::MAX - 7, &[2.0; 8]), 20_100, |_| {});
    frame(&mut dp, &config(4, 8, 0, 0), 20_200, |_| {});
    out.clear();
    frame(&mut dp, &packet(4, 0, &[-2.0; 8]), 20_267, |w| out.push(w.to_vec()));
    assert_eq!(out.len(), 1);
    let wrap_pkt = parse_audio_packet(parse_eth_frame(&out[0]).unwrap().payload).unwrap();
    assert_eq!((wrap_pkt.header.config_token, wrap_pkt.header.sample_time), (4, 0));
}

#[test]
fn stage_sample_rate_refusal_bypasses_until_accepted() {
    use std::cell::Cell;
    use std::rc::Rc;

    struct RateStage {
        allow_96k: Rc<Cell<bool>>,
        rate_calls: Vec<u32>,
        process_rates: Vec<u32>,
        current_rate: u32,
    }
    impl AudioStage for RateStage {
        fn on_sample_rate(&mut self, rate: u32) -> bool {
            self.rate_calls.push(rate);
            if rate == 96_000 && !self.allow_96k.get() {
                return false;
            }
            self.current_rate = rate;
            true
        }
        fn process(
            &mut self,
            _st: i64,
            frames: usize,
            input: &[[f32; MAX_FPP]],
            output: &mut [[f32; MAX_FPP]],
        ) -> StageResult {
            self.process_rates.push(self.current_rate);
            for i in 0..frames {
                output[0][i] = input[0][i] * 2.0;
            }
            StageResult { processed: true }
        }
    }

    engine!(dp, driver(), TxClockMode::Recovered, 4096);
    let allow_96k = Rc::new(Cell::new(false));
    let mut stage = RateStage {
        allow_96k: Rc::clone(&allow_96k),
        rate_calls: Vec::new(),
        process_rates: Vec::new(),
        current_rate: 48_000,
    };
    let mut in_buf = [[0.; MAX_FPP]; 1];
    let mut out_buf = [[0.; MAX_FPP]; 1];
    let mut path =
        Processing::Planar(PlanarWork::try_new(&mut stage, &mut in_buf, &mut out_buf, 1).unwrap());

    let send_cfg = |dp: &mut AudioDatapath<'_>, tok: u32, rate: u32, now: u64| {
        let b = build_set_config_body(
            tok,
            rate,
            MASTER_MAC,
            &[(PEER_MAC, 0, 1, 8, &[0])],
            &[(PEER_MAC, 3, 8, &[(0, 0)])],
        );
        accept(
            dp,
            &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &b),
            now,
        );
    };

    // 1. 48 kHz processes normally (gain x2) and caches rate after first call.
    send_cfg(&mut dp, 1, 48_000, 1);
    for st in [0u32, 8] {
        accept(&mut dp, &packet(1, st, &[0.5; 8]), 10 + u64::from(st));
        dp.drive(10 + u64::from(st), &mut path, |w| {
            let pkt = parse_audio_packet(parse_eth_frame(w).unwrap().payload).unwrap();
            let mut b = [0.0f32; 8];
            pkt.read_channel_f32(0, &mut b).unwrap();
            assert!(b.iter().all(|&x| x == 1.0));
            Ok::<_, ()>(())
        })
        .unwrap();
    }

    // 2. Switch to 96 kHz while refused (e.g. GUI attached or prepare failure): on the SAME
    //    PlanarWork instance, must NOT call process() at 48 kHz, must dry-bypass and count errors!
    send_cfg(&mut dp, 2, 96_000, 100);
    accept(&mut dp, &packet(2, 16, &[0.5; 8]), 110);
    dp.drive(110, &mut path, |w| {
        let pkt = parse_audio_packet(parse_eth_frame(w).unwrap().payload).unwrap();
        let mut b = [0.0f32; 8];
        pkt.read_channel_f32(0, &mut b).unwrap();
        assert!(b.iter().all(|&x| x == 0.5), "refused rate change must dry-bypass");
        Ok::<_, ()>(())
    })
    .unwrap();
    assert_eq!(dp.stats().stage_errors, 1);

    // 3. Once 96 kHz succeeds on the SAME PlanarWork instance, steady-state blocks process at
    //    96 kHz without re-invoking on_sample_rate!
    allow_96k.set(true);
    for st in [24u32, 32] {
        accept(&mut dp, &packet(2, st, &[0.5; 8]), 200 + u64::from(st));
        dp.drive(200 + u64::from(st), &mut path, |w| {
            let pkt = parse_audio_packet(parse_eth_frame(w).unwrap().payload).unwrap();
            let mut b = [0.0f32; 8];
            pkt.read_channel_f32(0, &mut b).unwrap();
            assert!(b.iter().all(|&x| x == 1.0));
            Ok::<_, ()>(())
        })
        .unwrap();
    }
    drop(path);
    assert_eq!(stage.rate_calls, [48_000, 96_000, 96_000]);
    assert_eq!(stage.process_rates, [48_000, 48_000, 96_000, 96_000]);
}

#[test]
fn software_driver_trailing_old_packet_does_not_preactivate_pending_rx_route() {
    engine!(dp, driver(), TxClockMode::Recovered, 4096);

    // 1. Run token 1 at st = 48_000_000.
    frame(&mut dp, &config(1, 8, 0, 0), 100, |_| {});
    let mut out = Vec::new();
    frame(&mut dp, &packet(1, 48_000_000, &[0.5; 8]), 200, |w| out.push(w.to_vec()));
    assert_eq!(out.len(), 1);
    assert_eq!(dp.stats().active_token, 1);

    // 2. Install new token 2 (with RX), then receive a valid trailing packet from token 1.
    //    Token 1 must stay active and emit normally without activating token 2.
    out.clear();
    frame(&mut dp, &config(2, 8, 0, 0), 10_000, |w| {
        if parse_audio_packet(parse_eth_frame(w).unwrap().payload).is_some() {
            out.push(w.to_vec());
        }
    });
    assert!(out.is_empty());

    frame(&mut dp, &packet(1, 48_000_008, &[0.25; 8]), 10_100, |w| out.push(w.to_vec()));
    assert_eq!(dp.stats().active_token, 1, "trailing old packet must not switch active token");
    assert_eq!(out.len(), 1);
    let tail_pkt = parse_audio_packet(parse_eth_frame(&out[0]).unwrap().payload).unwrap();
    assert_eq!((tail_pkt.header.config_token, tail_pkt.header.sample_time), (1, 48_000_008));

    // 3. Now token 2's restarted first packet at st=0 arrives and must emit immediately.
    out.clear();
    frame(&mut dp, &packet(2, 0, &[1.75; 8]), 10_200, |w| out.push(w.to_vec()));
    assert_eq!(dp.stats().active_token, 2);
    assert_eq!(out.len(), 1);
    let new_pkt = parse_audio_packet(parse_eth_frame(&out[0]).unwrap().payload).unwrap();
    assert_eq!((new_pkt.header.config_token, new_pkt.header.sample_time), (2, 0));
    let mut buf = [0.0f32; 8];
    new_pkt.read_channel_f32(0, &mut buf).unwrap();
    assert!(buf.iter().all(|&x| x.to_bits() == 1.75f32.to_bits()));
}

#[test]
fn pending_hardware_activation_stays_bound_to_original_generation_on_token_reuse() {
    let profile = test_compact_hw(OUR_MAC);
    engine!(dp, profile, TxClockMode::ZeroOffset, 4096);

    let claim = build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_DEV, SVC_VER_DEV, OP_DEV_CLAIM, 0x01, &[]);
    frame(&mut dp, &claim, 1_000, |_| {});
    let mut am = OUR_MAC.0.to_vec();
    am.extend([1, 2]);
    am.extend(48_000u32.to_le_bytes());
    am.extend([0; 4]);
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_CLOCK, SVC_VER_CLOCK, OP_CLOCK_ANNOUNCE_MASTER, 0x02, &am),
        2_000,
        |_| {},
    );

    let tok_a = 0x1111_2222u32;
    let tok_b = 0x3333_4444u32;

    // 1. Install & schedule activation of clock-only A at t=10ms (start_st ~245ms).
    let cfg_a_clk = build_set_config_body(tok_a, 48_000, OUR_MAC, &[(CTRL_MAC, 0, 0, 8, &[])], &[]);
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &cfg_a_clk),
        3_000,
        |_| {},
    );
    let mut act_a = tok_a.to_le_bytes().to_vec();
    act_a.extend([0, 0]);
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_ACTIVATE_CONFIG, 0, &act_a),
        10_000,
        |_| {},
    );

    // 2. BEFORE the first activation fires (20ms & 30ms), push B then a NEW audio table reusing token A.
    let cfg_b = build_set_config_body(tok_b, 48_000, OUR_MAC, &[(PEER_MAC, 0, 1, 8, &[0])], &[]);
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &cfg_b),
        20_000,
        |_| {},
    );
    let cfg_a_audio = build_set_config_body(
        tok_a,
        48_000,
        OUR_MAC,
        &[(PEER_MAC, 0, 1, 8, &[0])],
        &[(PEER_MAC, 1, 8, &[(0, 0)])],
    );
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &cfg_a_audio),
        30_000,
        |_| {},
    );

    // 3. Advance smoothly past the original clock-only reservation (~245ms): ONLY clock-only A may transmit.
    for t in [80_000u64, 130_000, 180_000, 230_000, 270_000] {
        tick(&mut dp, t, |_| {});
    }
    assert_eq!(dp.stats().active_token, tok_a);
    assert!(dp.stats().tx_clock_pkts > 0);
    assert_eq!(
        dp.stats().tx_audio_pkts,
        0,
        "unactivated new audio table A must not hijack original clock-only reservation"
    );

    // 4. Only after an explicit new activate_config(A) may audio A begin transmitting.
    let mut act_reply = Vec::new();
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_ACTIVATE_CONFIG, 0, &act_a),
        300_000,
        |w| act_reply.push(w.to_vec()),
    );
    let rep_body = &parse_eth_frame(&act_reply[0]).unwrap().payload[HEADER_LEN..];
    assert_eq!(u32::from_le_bytes(rep_body[0..4].try_into().unwrap()), 0);
    let expected_start = u32::from_le_bytes(rep_body[4..8].try_into().unwrap());

    for t in [350_000u64, 400_000, 450_000, 500_000] {
        tick(&mut dp, t, |_| {});
    }
    assert_eq!(dp.stats().tx_audio_pkts, 0);

    // Step past expected_start (~535ms) + RX grace (912 samples = 19ms) -> ~570ms.
    let mut first_audio_st = None;
    for t in [545_000u64, 570_000] {
        tick(&mut dp, t, |w| {
            let eth = parse_eth_frame(w).unwrap();
            if let Some(pkt) = parse_audio_packet(eth.payload) {
                if pkt.available_channels() > 0 && first_audio_st.is_none() {
                    first_audio_st = Some(pkt.header.sample_time);
                }
            }
        });
    }
    assert_eq!(first_audio_st, Some(expected_start));
}

#[test]
fn multi_rx_max_grace_continuous_single_stream_never_false_stalls() {
    engine!(dp, driver(), TxClockMode::Recovered, 4096);
    let tok = 0x5151_0001u32;

    // Build dual-RX (fpp=64, latency=1856 -> grace=1984) + single-TX (fpp=64) set_config body.
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_le_bytes()); // version
    body.extend_from_slice(&tok.to_le_bytes());
    body.extend_from_slice(&48_000u32.to_le_bytes());
    body.extend_from_slice(&MASTER_MAC.0);
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&[0x11u8; 16]);
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes()); // 1 TX
    body.extend_from_slice(&2u16.to_le_bytes()); // 2 RX
    // TX stream: dst=PEER_MAC, idx=0, sid=1, fpp=64, ch=[0, 1]
    body.extend_from_slice(&PEER_MAC.0);
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&64u16.to_le_bytes());
    body.extend_from_slice(&1856u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&2u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    // RX stream A (sid=1, fpp=64, latency=1856 -> grace=1984, local_ch=0)
    // RX stream B (sid=2, fpp=64, latency=1856 -> grace=1984, local_ch=1)
    for (sid, local_ch) in [(1u16, 0u16), (2u16, 1u16)] {
        body.extend_from_slice(&PEER_MAC.0);
        body.extend_from_slice(&sid.to_le_bytes());
        body.extend_from_slice(&0x0004u16.to_le_bytes());
        body.extend_from_slice(&64u16.to_le_bytes());
        body.extend_from_slice(&1856u16.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&local_ch.to_le_bytes());
    }

    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &body),
        1_000,
        |_| {},
    );

    // Feed only stream A continuously for 80 packets (0..5120); stream B never arrives.
    // After 31 packets (1984 samples = grace), packet #32 (end=2048 > STALL) must NOT clear the ring!
    let mut emitted = Vec::new();
    for k in 0..80u32 {
        let st = k * 64;
        let val = (k + 1) as f32 * 0.125;
        let pa = build_audio_eth(PEER_MAC, OUR_MAC, tok, st, 64, 1, &[&[val; 64]]);
        frame(&mut dp, &pa, 2_000 + u64::from(k) * 1_333, |w| {
            let pkt = parse_audio_packet(parse_eth_frame(w).unwrap().payload).unwrap();
            let mut c0 = [0.0f32; 64];
            let mut c1 = [0.0f32; 64];
            pkt.read_channel_f32(0, &mut c0).unwrap();
            pkt.read_channel_f32(1, &mut c1).unwrap();
            emitted.push((pkt.header.sample_time, c0, c1));
        });
    }

    // Packets 0..48 (49 blocks: 80 - 31) must be emitted continuously in order with B zero-filled.
    assert_eq!(emitted.len(), 49);
    for (idx, (st, c0, c1)) in emitted.iter().enumerate() {
        let expected_st = (idx as u32) * 64;
        let expected_val = (idx as u32 + 1) as f32 * 0.125;
        assert_eq!(*st, expected_st);
        assert!(c0.iter().all(|&x| x.to_bits() == expected_val.to_bits()));
        assert!(c1.iter().all(|&x| x.to_bits() == 0.0f32.to_bits()));
    }
    assert_eq!(dp.stats().tx_skips, 0);
    assert_eq!(dp.stats().ring_overrun, 0);
}

#[test]
fn pending_hardware_rx_uses_bound_reservation_before_unactivated_token_reuse() {
    let profile = test_compact_hw(OUR_MAC);
    engine!(dp, profile, TxClockMode::ZeroOffset, 4096);

    // Claim and promote to master so activate_config schedules start_st = T.
    let claim = build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_DEV, SVC_VER_DEV, OP_DEV_CLAIM, 0x01, &[]);
    frame(&mut dp, &claim, 1_000, |_| {});
    let mut am = OUR_MAC.0.to_vec();
    am.extend([1, 2]);
    am.extend(48_000u32.to_le_bytes());
    am.extend([0; 4]);
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_CLOCK, SVC_VER_CLOCK, OP_CLOCK_ANNOUNCE_MASTER, 0x02, &am),
        2_000,
        |_| {},
    );

    let tok_a = 0x1111_2222u32;
    let tok_b = 0x3333_4444u32;

    // 1. Original A: 2ch TX [0, 1], RX sid 1 mapped to local ch 0. Activate it -> start_st = T.
    let cfg_a_orig = build_set_config_body(
        tok_a,
        48_000,
        OUR_MAC,
        &[(PEER_MAC, 0, 1, 8, &[0, 1])],
        &[(PEER_MAC, 1, 8, &[(0, 0)])],
    );
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &cfg_a_orig),
        3_000,
        |_| {},
    );
    let mut act_a = tok_a.to_le_bytes().to_vec();
    act_a.extend([0, 0]);
    let mut act_reply = Vec::new();
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_ACTIVATE_CONFIG, 0, &act_a),
        10_000,
        |w| act_reply.push(w.to_vec()),
    );
    let rep_body = &parse_eth_frame(&act_reply[0]).unwrap().payload[HEADER_LEN..];
    let start_t = u32::from_le_bytes(rep_body[4..8].try_into().unwrap());

    // 2. Before T (no active route yet), push B then an unactivated new A mapping sid 1 -> local ch 1.
    let cfg_b = build_set_config_body(tok_b, 48_000, OUR_MAC, &[(PEER_MAC, 0, 1, 8, &[0, 1])], &[]);
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &cfg_b),
        20_000,
        |_| {},
    );
    let cfg_a_new = build_set_config_body(
        tok_a,
        48_000,
        OUR_MAC,
        &[(PEER_MAC, 0, 1, 8, &[0, 1])],
        &[(PEER_MAC, 1, 8, &[(0, 1)])],
    );
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &cfg_a_new),
        30_000,
        |_| {},
    );

    // 3. First event crossing T is an audio packet for token A at st = T (still no active yet!).
    //    It MUST decode via the bound pending original A (ch 0), NOT unactivated new A (ch 1).
    let pkt_t = build_audio_eth(PEER_MAC, OUR_MAC, tok_a, start_t, 8, 1, &[&[0.75; 8]]);
    let mut emitted = Vec::new();
    frame(&mut dp, &pkt_t, 250_000, |w| {
        if let Some(pkt) = parse_audio_packet(parse_eth_frame(w).unwrap().payload) {
            let mut c0 = [0.0f32; 8];
            let mut c1 = [0.0f32; 8];
            pkt.read_channel_f32(0, &mut c0).unwrap();
            pkt.read_channel_f32(1, &mut c1).unwrap();
            emitted.push((pkt.header.sample_time, c0, c1));
        }
    });
    let first = emitted
        .iter()
        .find(|(st, _, _)| *st == start_t)
        .expect("first block at start_t must be emitted");
    assert!(
        first.1.iter().all(|&x| x.to_bits() == 0.75f32.to_bits()),
        "original pending A must place sid 1 on ch 0"
    );
    assert!(
        first.2.iter().all(|&x| x.to_bits() == 0.0f32.to_bits()),
        "ch 1 must remain silent (not overwritten by unactivated new A)"
    );
}

#[test]
fn multi_rx_absent_stream_rejoin_preserves_waiting_backlog_past_stall_threshold() {
    engine!(dp, driver(), TxClockMode::Recovered, 4096);
    let tok = 0x5151_0002u32;

    // Dual 32-frame RX (latency=1920 -> grace=1984) + single 64-frame TX (step=64), ring=4096.
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&tok.to_le_bytes());
    body.extend_from_slice(&48_000u32.to_le_bytes());
    body.extend_from_slice(&MASTER_MAC.0);
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&[0x11u8; 16]);
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes()); // 1 TX
    body.extend_from_slice(&2u16.to_le_bytes()); // 2 RX
    // TX: fpp=64, ch=[0, 1]
    body.extend_from_slice(&PEER_MAC.0);
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&64u16.to_le_bytes());
    body.extend_from_slice(&1920u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&2u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    // RX A (sid=1, fpp=32, latency=1920 -> ch 0) & RX B (sid=2, fpp=32, latency=1920 -> ch 1)
    for (sid, local_ch) in [(1u16, 0u16), (2u16, 1u16)] {
        body.extend_from_slice(&PEER_MAC.0);
        body.extend_from_slice(&sid.to_le_bytes());
        body.extend_from_slice(&0x0004u16.to_le_bytes());
        body.extend_from_slice(&32u16.to_le_bytes());
        body.extend_from_slice(&1920u16.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&local_ch.to_le_bytes());
    }

    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &body),
        1_000,
        |_| {},
    );

    // 1. Send 63 continuous 32-frame packets of A (0..2016). fallback=32 < step=64, so proc_next stays 0.
    let mut emitted = Vec::new();
    for k in 0..63u32 {
        let st = k * 32;
        let val = (k + 1) as f32 * 0.25;
        let pa = build_audio_eth(PEER_MAC, OUR_MAC, tok, st, 32, 1, &[&[val; 32]]);
        frame(&mut dp, &pa, 2_000 + u64::from(k) * 667, |w| {
            let pkt = parse_audio_packet(parse_eth_frame(w).unwrap().payload).unwrap();
            let mut c0 = [0.0f32; 64];
            let mut c1 = [0.0f32; 64];
            pkt.read_channel_f32(0, &mut c0).unwrap();
            pkt.read_channel_f32(1, &mut c1).unwrap();
            emitted.push((pkt.header.sample_time, c0, c1));
        });
    }
    assert!(emitted.is_empty(), "fallback=32 must wait for first full 64-sample TX block");

    // 2. Now B joins with [1984, 2016). target jumps to 2016 (> STALL=2000), which is valid
    //    waiting backlog, NOT a stall: all 31 complete TX blocks [0..1984) must be emitted intact!
    let pb = build_audio_eth(PEER_MAC, OUR_MAC, tok, 1984, 32, 2, &[&[-0.5; 32]]);
    accept(&mut dp, &pb, 2_000 + 63 * 667);
    for _ in 0..4 {
        tick(&mut dp, 2_000 + 63 * 667, |w| {
            let pkt = parse_audio_packet(parse_eth_frame(w).unwrap().payload).unwrap();
            let mut c0 = [0.0f32; 64];
            let mut c1 = [0.0f32; 64];
            pkt.read_channel_f32(0, &mut c0).unwrap();
            pkt.read_channel_f32(1, &mut c1).unwrap();
            emitted.push((pkt.header.sample_time, c0, c1));
        });
        if !dp.has_backlog() {
            break;
        }
    }

    assert_eq!(emitted.len(), 31, "all 31 queued 64-sample TX blocks must be preserved");
    for (blk, (st, c0, c1)) in emitted.iter().enumerate() {
        assert_eq!(*st, (blk as u32) * 64);
        let lo = (blk as u32 * 2 + 1) as f32 * 0.25;
        let hi = (blk as u32 * 2 + 2) as f32 * 0.25;
        assert!(c0[..32].iter().all(|&x| x.to_bits() == lo.to_bits()));
        assert!(c0[32..].iter().all(|&x| x.to_bits() == hi.to_bits()));
        assert!(c1.iter().all(|&x| x.to_bits() == 0.0f32.to_bits()));
    }
    assert_eq!(dp.stats().tx_skips, 0);
    assert_eq!(dp.stats().ring_overrun, 0);

    // 3. Next pair [2016, 2048) completes block [1984, 2048) with both A and B live.
    let mut joined_block = Vec::new();
    let pa_next = build_audio_eth(PEER_MAC, OUR_MAC, tok, 2016, 32, 1, &[&[16.0; 32]]);
    let pb_next = build_audio_eth(PEER_MAC, OUR_MAC, tok, 2016, 32, 2, &[&[-1.5; 32]]);
    accept(&mut dp, &pa_next, 2_000 + 64 * 667);
    frame(&mut dp, &pb_next, 2_000 + 64 * 667 + 5, |w| {
        let pkt = parse_audio_packet(parse_eth_frame(w).unwrap().payload).unwrap();
        let mut c0 = [0.0f32; 64];
        let mut c1 = [0.0f32; 64];
        pkt.read_channel_f32(0, &mut c0).unwrap();
        pkt.read_channel_f32(1, &mut c1).unwrap();
        joined_block.push((pkt.header.sample_time, c0, c1));
    });
    assert_eq!(joined_block.len(), 1);
    assert_eq!(joined_block[0].0, 1984);
    assert!(joined_block[0].1[..32].iter().all(|&x| x.to_bits() == (63.0f32 * 0.25).to_bits()));
    assert!(joined_block[0].1[32..].iter().all(|&x| x.to_bits() == 16.0f32.to_bits()));
    assert!(joined_block[0].2[..32].iter().all(|&x| x.to_bits() == (-0.5f32).to_bits()));
    assert!(joined_block[0].2[32..].iter().all(|&x| x.to_bits() == (-1.5f32).to_bits()));
}

#[test]
fn unlocked_128ch_multistream_with_padded_stride() {
    const CH: usize = 128;
    const RING: usize = 512;
    const STRIDE: usize = 528;
    assert_eq!(MAX_CHANNELS, CH);

    // Invalid stride < ring_len and mismatched slice lengths are rejected.
    let mut bad = vec![0.0f32; CH * RING];
    let mut bad2 = vec![0.0f32; CH * RING];
    assert!(AudioStorage::try_new_with_stride(&mut bad, &mut bad2, CH, RING, RING - 1).is_none());

    let mut rx = vec![0.0f32; CH * STRIDE];
    let mut tx = vec![0.0f32; CH * STRIDE];
    let storage = AudioStorage::try_new_with_stride(&mut rx, &mut tx, CH, RING, STRIDE).unwrap();
    assert_eq!(storage.stride(), STRIDE);

    let profile = NodeProfile::software_driver(
        DriverIdentity::new(OUR_MAC, "test-128", "17.3.37.122", CH as u16).unwrap(),
    );
    let mut dp = AudioDatapath::new_unconfigured();
    dp.init_in_place(storage, profile, 0, TxClockMode::Recovered).unwrap();

    // 4 RX/TX streams x 32 ch = 128 ch @ fpp = 8, latency = 0 (fits ring_len = 512 with stride = 528).
    let tok: u32 = 0x1280_0001;
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&tok.to_le_bytes());
    body.extend_from_slice(&48_000u32.to_le_bytes());
    body.extend_from_slice(&MASTER_MAC.0);
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&[0x11u8; 16]);
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&4u16.to_le_bytes());
    body.extend_from_slice(&4u16.to_le_bytes());
    for s in 0..4u16 {
        let start = body.len();
        body.extend_from_slice(&PEER_MAC.0);
        body.extend_from_slice(&s.to_le_bytes());
        body.extend_from_slice(&(10 + s).to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&8u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&32u16.to_le_bytes());
        for c in 0..32u16 {
            body.extend_from_slice(&(s * 32 + c).to_le_bytes());
        }
        while (body.len() - start) % 4 != 0 {
            body.push(0);
        }
    }
    for s in 0..4u16 {
        body.extend_from_slice(&PEER_MAC.0);
        body.extend_from_slice(&(20 + s).to_le_bytes());
        body.extend_from_slice(&0x0004u16.to_le_bytes());
        body.extend_from_slice(&8u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&32u16.to_le_bytes());
        for c in 0..32u16 {
            body.extend_from_slice(&c.to_le_bytes());
            body.extend_from_slice(&(s * 32 + c).to_le_bytes());
        }
    }
    accept(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &body),
        0,
    );

    // Send 504..512 (tail of 512-ring) then 512..520 (wrap to 0..8) with 528-sample row stride.
    let mut emitted = Vec::new();
    for (blk_idx, st) in [504u32, 512u32].into_iter().enumerate() {
        for s in 0..4usize {
            let mut planes = [[0.0f32; 8]; 32];
            for (c, row) in planes.iter_mut().enumerate() {
                let val = ((s * 32 + c + 1) + blk_idx * 1000) as f32 * 0.125;
                row.fill(val);
            }
            let plane_refs: [&[f32]; 32] = core::array::from_fn(|c| &planes[c][..]);
            let eth = build_audio_eth(PEER_MAC, OUR_MAC, tok, st, 8, 20 + s as u16, &plane_refs);
            frame(&mut dp, &eth, 100 + (blk_idx * 10 + s) as u64, |w| emitted.push(w.to_vec()));
        }
    }
    assert_eq!(emitted.len(), 8);
    for (idx, raw) in emitted.iter().enumerate() {
        let blk_idx = idx / 4;
        let s = idx % 4;
        let pkt = parse_audio_packet(parse_eth_frame(raw).unwrap().payload).unwrap();
        assert_eq!(pkt.header.stream_id, 10 + s as u16);
        assert_eq!(pkt.header.sample_time, if blk_idx == 0 { 504 } else { 512 });
        assert_eq!(pkt.available_channels(), 32);
        let mut out = [0.0f32; 8];
        pkt.read_channel_f32(31, &mut out).unwrap();
        let expected = ((s * 32 + 32) + blk_idx * 1000) as f32 * 0.125;
        assert!(out.iter().all(|&x| x.to_bits() == expected.to_bits()));
    }
}

fn build_beacon_eth(src: Mac, sample_time: u32, sample_rate: u32, token: u32) -> Vec<u8> {
    let beacon = SyncBeacon {
        sample_time,
        sample_rate,
        config_token: token,
        transition_state: 0,
        transition_value: 1,
        ..SyncBeacon::default()
    };
    let mut payload = [0u8; 128];
    let plen = encode_sync_beacon_payload(&beacon, &mut payload).unwrap();
    let mut wire = vec![0u8; MAX_ETH_FRAME_LEN];
    let wlen = encode_eth_frame(
        src,
        Mac([0xff; 6]),
        None,
        &payload[..plen],
        &mut wire,
    )
    .unwrap();
    wire.truncate(wlen);
    wire
}

#[test]
fn software_driver_recovers_master_clock_from_beacon_and_stamps_tx_at_now() {
    let profile = driver();
    assert_eq!(profile.channel_width(), 8);
    assert_eq!(profile.display_label().to_string(), "driver (test-probe 8x8)");
    assert!(AudioStorage::is_valid_ring_len(AudioStorage::RECOMMENDED_RING_LEN));
    assert_eq!(AudioStorage::max_grace_for_ring(4096), 1984);
    assert_eq!(AudioStorage::max_grace_for_ring(512), 192);
    assert_eq!(AudioStorage::min_ring_len_for_grace(1984), Some(4096));

    engine!(dp, profile, TxClockMode::Recovered, 4096);

    let tok = 0x5152_0001;
    let body = build_set_config_body(
        tok,
        48_000,
        MASTER_MAC,
        &[(PEER_MAC, 0, 1, 8, &[0])],
        &[(PEER_MAC, 2, 8, &[(0, 0)])],
    );
    let cfg_eth = build_ctrl_eth(
        CTRL_MAC,
        OUR_MAC,
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_SET_CONFIG,
        0x00,
        &body,
    );
    frame(&mut dp, &cfg_eth, 1_000, |_| {});

    // Broadcast 10 Hz master beacon at t = 10_000 us with master_st = 100_000 @ 48 kHz.
    let beacon = build_beacon_eth(MASTER_MAC, 100_000, 48_000, tok);
    frame(&mut dp, &beacon, 10_000, |_| {});
    assert_eq!(dp.core().recovered_sample_time(10_500), Some(100_024));

    // Upstream RX packet arrives at t = 10_438 us (master_now = 100_021),
    // carrying fpp-aligned rx_st = 100_008 (13 samples behind master clock, matching live LV1).
    let s0 = [0.25f32; 8];
    let rx0 = build_audio_eth(PEER_MAC, OUR_MAC, tok, 100_008, 8, 2, &[&s0]);
    let mut tx_pkts = Vec::new();
    frame(&mut dp, &rx0, 10_438, |w| tx_pkts.push(w.to_vec()));
    assert_eq!(tx_pkts.len(), 1);
    let p0 = parse_audio_packet(parse_eth_frame(&tx_pkts[0]).unwrap().payload).unwrap();
    // Stamped directly from recovered current master clock: align_up(100_021, 8) = 100_024!
    assert_eq!(p0.header.sample_time, 100_024);
    assert!(dp.stats().clock_recovered);
    assert_eq!(dp.stats().active_tx_offset, 16);
    let mut out0 = [0.0f32; 8];
    p0.read_channel_f32(0, &mut out0).unwrap();
    assert!(out0.iter().all(|&v| v.to_bits() == 0.25f32.to_bits()));

    // Next packet arrives slightly jittered (150 us later instead of 166.7 us):
    // steady-state TX stays strictly monotonic (+8 -> 100_032) without duplicate/skip.
    let s1 = [-0.5f32; 8];
    let rx1 = build_audio_eth(PEER_MAC, OUR_MAC, tok, 100_016, 8, 2, &[&s1]);
    tx_pkts.clear();
    frame(&mut dp, &rx1, 10_588, |w| tx_pkts.push(w.to_vec()));
    assert_eq!(tx_pkts.len(), 1);
    let p1 = parse_audio_packet(parse_eth_frame(&tx_pkts[0]).unwrap().payload).unwrap();
    assert_eq!(p1.header.sample_time, 100_032);
    let mut out1 = [0.0f32; 8];
    p1.read_channel_f32(0, &mut out1).unwrap();
    assert!(out1.iter().all(|&v| v.to_bits() == (-0.5f32).to_bits()));

    // Simulate OS pause > STALL (60 ms -> +2880 samples): TX auto re-anchors to live recovered clock!
    let beacon2 = build_beacon_eth(MASTER_MAC, 102_904, 48_000, tok);
    frame(&mut dp, &beacon2, 70_500, |_| {});
    let s2 = [0.75f32; 8];
    let rx2 = build_audio_eth(PEER_MAC, OUR_MAC, tok, 100_024, 8, 2, &[&s2]);
    tx_pkts.clear();
    frame(&mut dp, &rx2, 70_500, |w| tx_pkts.push(w.to_vec()));
    assert_eq!(tx_pkts.len(), 1);
    let p2 = parse_audio_packet(parse_eth_frame(&tx_pkts[0]).unwrap().payload).unwrap();
    assert_eq!(p2.header.sample_time, 102_904);
    assert!(dp.stats().tx_skips >= 1);
}

#[test]
fn driver_master_clock_only_burst_keeps_wire_offset_across_host_pause() {
    let profile = driver();
    engine!(dp, profile, TxClockMode::Recovered, 4096);
    let tok = 0x5152_0041;
    let body = build_set_config_body(
        tok, 96_000, MASTER_MAC,
        &[(PEER_MAC, 0, 1, 32, &[0])],
        &[(MASTER_MAC, 1, 32, &[])],
    );
    let ctrl = build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM,
        OP_STREAM_SET_CONFIG, 0, &body);
    frame(&mut dp, &ctrl, 1000, |_| {});
    let base = u32::MAX - 63;
    frame(&mut dp, &build_beacon_eth(MASTER_MAC, base, 96_000, tok), 2000, |_| {});
    let mut sent = Vec::new();
    for i in 0..8u32 {
        let st = base.wrapping_add(32 * i);
        let now = if i == 0 { 2000 } else { 4000 + u64::from(i) };
        frame(&mut dp, &build_audio_eth(MASTER_MAC, OUR_MAC, tok, st, 32, 1, &[]), now, |raw| {
            let packet = parse_audio_packet(parse_eth_frame(raw).unwrap().payload).unwrap();
            sent.push(packet.header.sample_time);
        });
    }
    assert_eq!(sent, (1..=8).map(|i| base.wrapping_add(i * 32)).collect::<Vec<_>>());
    assert_eq!(dp.stats().tx_skips, 0);
}

#[test]
fn recovered_driver_waits_for_clock_without_starving_receive() {
    let profile = driver();
    engine!(dp, profile, TxClockMode::Recovered, 4096);
    let tok = 0x5152_0040;
    let body = build_set_config_body(
        tok, 96_000, MASTER_MAC,
        &[(PEER_MAC, 0, 1, 16, &[0])],
        &[(PEER_MAC, 1, 16, &[])],
    );
    let ctrl = build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM,
        OP_STREAM_SET_CONFIG, 0, &body);
    frame(&mut dp, &ctrl, 1000, |_| {});
    let clock = |st| build_audio_eth(PEER_MAC, OUR_MAC, tok, st, 16, 1, &[]);
    let mut sent = Vec::new();
    let mut record = |raw: &[u8]| {
        let packet = parse_audio_packet(parse_eth_frame(raw).unwrap().payload).unwrap();
        sent.push(packet.header.sample_time);
    };
    frame(&mut dp, &clock(10000), 2000, &mut record);
    // A delayed beacon makes the next wire timestamp temporarily too early.
    frame(&mut dp, &build_beacon_eth(MASTER_MAC, 9904, 96_000, tok), 2100, |_| {});
    frame(&mut dp, &clock(10016), 2167, |_| panic!("premature TX"));
    assert!(!dp.has_backlog(), "runner must be able to read the next clock");
    assert!(dp.next_deadline_us(2167).unwrap() > 2167);
    frame(&mut dp, &build_beacon_eth(MASTER_MAC, 10032, 96_000, tok), 2300, &mut record);
    frame(&mut dp, &clock(10032), 2334, &mut record);
    assert_eq!(sent, [10016, 10032, 10048]);
}

#[test]
fn software_driver_recovers_master_clock_from_clock_only_rx_when_no_beacon() {
    let profile = driver();
    engine!(dp, profile, TxClockMode::Recovered, 4096);

    let tok = 0x5152_0003;
    let body = build_set_config_body(
        tok,
        48_000,
        MASTER_MAC,
        &[(PEER_MAC, 0, 1, 8, &[0, 1])],
        &[(MASTER_MAC, 0, 8, &[]), (PEER_MAC, 1, 8, &[(0, 0), (1, 1)])],
    );
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &body),
        1_000,
        |_| {},
    );

    // Master clock-only stream advances to 1032 (4 packets ahead of peer audio).
    for k in 0..4u32 {
        let clk = build_audio_eth(MASTER_MAC, OUR_MAC, tok, 1000 + k * 8, 8, 0, &[]);
        frame(&mut dp, &clk, 2_000 + u64::from(k) * 167, |_| {});
    }

    // Peer audio arrives for [1000..1008) while recovered master clock is at 1032:
    // outgoing TX is stamped directly at current recovered clock (1032), not stale 1000!
    let ch0 = [0.25f32; 8];
    let ch1 = [-0.5f32; 8];
    let mut emitted = Vec::new();
    frame(
        &mut dp,
        &build_audio_eth(PEER_MAC, OUR_MAC, tok, 1000, 8, 1, &[&ch0, &ch1]),
        2_501,
        |w| emitted.push(w.to_vec()),
    );
    assert_eq!(emitted.len(), 1);
    let pkt = parse_audio_packet(parse_eth_frame(&emitted[0]).unwrap().payload).unwrap();
    assert_eq!(pkt.header.sample_time, 1032);
    assert!(dp.stats().clock_recovered);
    let mut out0 = [0.0f32; 8];
    pkt.read_channel_f32(0, &mut out0).unwrap();
    assert!(out0.iter().all(|&v| v.to_bits() == 0.25f32.to_bits()));
}

#[test]
fn software_driver_upgrades_to_recovered_clock_when_first_beacon_arrives_late() {
    let profile = driver();
    engine!(dp, profile, TxClockMode::Recovered, 4096);

    let tok = 0x5152_0002;
    let body = build_set_config_body(
        tok,
        96_000,
        MASTER_MAC,
        &[(PEER_MAC, 0, 1, 16, &[0])],
        &[(PEER_MAC, 2, 16, &[(0, 0)])],
    );
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &body),
        1_000,
        |_| {},
    );

    // First RX arrives BEFORE any beacon: falls back cleanly to rx_st = 50_000.
    let s0 = [0.1f32; 16];
    let mut tx_pkts = Vec::new();
    frame(&mut dp, &build_audio_eth(PEER_MAC, OUR_MAC, tok, 50_000, 16, 2, &[&s0]), 2_000, |w| {
        tx_pkts.push(w.to_vec())
    });
    assert_eq!(tx_pkts.len(), 1);
    let p0 = parse_audio_packet(parse_eth_frame(&tx_pkts[0]).unwrap().payload).unwrap();
    assert_eq!(p0.header.sample_time, 50_000);
    assert!(!dp.stats().clock_recovered);

    // Beacon arrives at 96 kHz showing master is actually at 50_045 (29 samples ahead of next rx_st=50_016).
    frame(&mut dp, &build_beacon_eth(MASTER_MAC, 50_045, 96_000, tok), 2_167, |_| {});
    tx_pkts.clear();
    frame(&mut dp, &build_audio_eth(PEER_MAC, OUR_MAC, tok, 50_016, 16, 2, &[&s0]), 2_167, |w| {
        tx_pkts.push(w.to_vec())
    });
    assert_eq!(tx_pkts.len(), 1);
    let p1 = parse_audio_packet(parse_eth_frame(&tx_pkts[0]).unwrap().payload).unwrap();
    // Upgraded cleanly to recovered clock: align_up(50_045, 16) = 50_048!
    assert_eq!(p1.header.sample_time, 50_048);
    assert!(dp.stats().clock_recovered);
}

#[test]
fn multi_lv1_foreign_master_beacons_never_pollute_clock_recovery() {
    const OTHER_MASTER_MAC: Mac = Mac([0x00, 0x1c, 0xd1, 0x00, 0x00, 0x99]);

    // 1. SoftwareDriver bound to MASTER_MAC ignores OTHER_MASTER_MAC beacons with a wildly different epoch.
    let profile = driver();
    engine!(dp, profile, TxClockMode::Recovered, 4096);

    let tok = 0x5152_0004;
    let body = build_set_config_body(
        tok,
        48_000,
        MASTER_MAC,
        &[(PEER_MAC, 0, 1, 8, &[0])],
        &[(PEER_MAC, 2, 8, &[(0, 0)])],
    );
    frame(
        &mut dp,
        &build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, &body),
        1_000,
        |_| {},
    );

    // Master A broadcasts st = 100_000 at t = 10_000 us.
    frame(&mut dp, &build_beacon_eth(MASTER_MAC, 100_000, 48_000, tok), 10_000, |_| {});
    // Foreign Master B on the same LAN broadcasts st = 0x9000_0000 at t = 10_200 us.
    frame(&mut dp, &build_beacon_eth(OTHER_MASTER_MAC, 0x9000_0000, 96_000, 0xdead_beef), 10_200, |_| {});

    // Recovered clock must stay strictly on Master A (100_021 at t = 10_438 us), untouched by Master B.
    assert_eq!(dp.core().recovered_sample_time(10_438), Some(100_021));

    let s0 = [0.5f32; 8];
    let mut tx_pkts = Vec::new();
    frame(&mut dp, &build_audio_eth(PEER_MAC, OUR_MAC, tok, 100_008, 8, 2, &[&s0]), 10_438, |w| {
        tx_pkts.push(w.to_vec())
    });
    assert_eq!(tx_pkts.len(), 1);
    let p0 = parse_audio_packet(parse_eth_frame(&tx_pkts[0]).unwrap().payload).unwrap();
    assert_eq!(p0.header.sample_time, 100_024);

    // 2. Unassigned HardwareIo (no clock.announce_master) must NOT follow arbitrary LAN beacons.
    let hw_profile = test_compact_hw(OUR_MAC);
    engine!(hw_dp, hw_profile, TxClockMode::Recovered, 4096);
    frame(&mut hw_dp, &build_beacon_eth(MASTER_MAC, 100_000, 48_000, tok), 10_000, |_| {});
    frame(&mut hw_dp, &build_beacon_eth(OTHER_MASTER_MAC, 0x9000_0000, 48_000, 0xdead_beef), 10_200, |_| {});
    assert_eq!(hw_dp.core().recovered_sample_time(10_438), None);
}

#[test]
fn locked_master_rx_echo_does_not_accelerate_clock_or_runaway() {
    let profile = test_compact_hw(OUR_MAC);
    engine!(dp, profile, TxClockMode::Recovered, 4096);

    let claim = build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_DEV, SVC_VER_DEV, OP_DEV_CLAIM, 0x01, &[]);
    frame(&mut dp, &claim, 1_000, |_| {});
    let mut am = OUR_MAC.0.to_vec();
    am.extend([1, 2]);
    am.extend(48_000u32.to_le_bytes());
    am.extend([0; 4]);
    frame(
        &mut dp,
        &build_ctrl_eth(
            CTRL_MAC,
            OUR_MAC,
            SVC_CLOCK,
            SVC_VER_CLOCK,
            OP_CLOCK_ANNOUNCE_MASTER,
            0x02,
            &am,
        ),
        2_000,
        |_| {},
    );

    let tok = 0x7ec8_8bc7u32;
    let cfg = build_set_config_body(
        tok,
        48_000,
        OUR_MAC,
        &[(PEER_MAC, 0, 0, 32, &[0, 1]), (CTRL_MAC, 1, 1, 32, &[])],
        &[(CTRL_MAC, 0, 32, &[(0, 0), (1, 1)])],
    );
    frame(
        &mut dp,
        &build_ctrl_eth(
            CTRL_MAC,
            OUR_MAC,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_SET_CONFIG,
            0,
            &cfg,
        ),
        3_000,
        |_| {},
    );
    let mut act = tok.to_le_bytes().to_vec();
    act.extend([0, 0]);
    frame(
        &mut dp,
        &build_ctrl_eth(
            CTRL_MAC,
            OUR_MAC,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_ACTIVATE_CONFIG,
            0,
            &act,
        ),
        4_000,
        |_| {},
    );

    // Advance until activation emits the first clock-only packet.
    let mut now = 4_000u64;
    let mut clk_stamps = Vec::new();
    let mut aud_stamps = Vec::new();
    let mut pending_replies: Vec<(u64, u32)> = Vec::new();
    let collect = |w: &[u8],
                   now: u64,
                   clk_stamps: &mut Vec<(u64, u32)>,
                   aud_stamps: &mut Vec<(u64, u32)>,
                   pending_replies: &mut Vec<(u64, u32)>| {
        if let Some(eth) = parse_eth_frame(w) {
            if let Some(pkt) = parse_audio_packet(eth.payload) {
                if pkt.available_channels() == 0 {
                    clk_stamps.push((now, pkt.header.sample_time));
                    pending_replies.push((now + 90, pkt.header.sample_time));
                } else {
                    aud_stamps.push((now, pkt.header.sample_time));
                }
            }
        }
    };

    while clk_stamps.is_empty() {
        let due = dp.next_deadline_us(now).unwrap();
        assert!(due > now && due < 300_000);
        now = due;
        dp.drive_due(now, &mut Processing::Passthrough, |w| {
            collect(w, now, &mut clk_stamps, &mut aud_stamps, &mut pending_replies);
            Ok::<_, ()>(())
        })
        .unwrap();
    }

    // Run 20 ms of closed-loop echo where peer replies 90 us after every clock-only packet
    // carrying the exact same sample_time (end = start + 32 > hw).
    let start_us = now;
    let end_us = start_us + 20_000;
    let tone = [0.125f32; 32];
    while now < end_us {
        let next_reply = pending_replies.first().map(|&(t, _)| t).unwrap_or(u64::MAX);
        let next_due = dp.next_deadline_us(now).unwrap_or(u64::MAX);
        let step = next_reply.min(next_due).min(end_us);
        assert!(step >= now);
        now = step;
        while pending_replies.first().is_some_and(|&(t, _)| t <= now) {
            let (_, st) = pending_replies.remove(0);
            let rx = build_audio_eth(CTRL_MAC, OUR_MAC, tok, st, 32, 0, &[&tone, &tone]);
            assert!(matches!(accept(&mut dp, &rx, now), Ingest::Audio { .. }));
        }
        dp.drive_due(now, &mut Processing::Passthrough, |w| {
            collect(w, now, &mut clk_stamps, &mut aud_stamps, &mut pending_replies);
            Ok::<_, ()>(())
        })
        .unwrap();
    }

    // 20 ms at 48 kHz / fpp=32 is 30 intervals (31 packets inclusive of t=0).
    assert!(
        (30..=31).contains(&clk_stamps.len()),
        "expected ~30 clock-only packets in 20 ms, got {} (runaway clock bug)",
        clk_stamps.len()
    );
    assert!(
        (29..=31).contains(&aud_stamps.len()),
        "expected ~30 audio TX packets in 20 ms, got {}",
        aud_stamps.len()
    );
    assert_eq!(dp.stats().tx_skips, 0, "must not hit CLOCK_JUMP resync");
    assert_eq!(dp.stats().ring_overrun, 0);
    for pair in clk_stamps.windows(2) {
        assert_eq!(pair[1].1.wrapping_sub(pair[0].1), 32);
        assert!(
            pair[1].0.saturating_sub(pair[0].0) >= 600,
            "clock-only interval collapsed to {} us",
            pair[1].0.saturating_sub(pair[0].0)
        );
    }

    // A far-ahead RX packet triggering ring overrun must NOT corrupt the locked master clock
    // or advance clock-only TX timestamps past sample_time_now(now).
    let before_hw = dp.core().sample_time_now(now);
    let rogue = build_audio_eth(
        CTRL_MAC,
        OUR_MAC,
        tok,
        before_hw.wrapping_add(8192),
        32,
        0,
        &[&tone, &tone],
    );
    assert!(matches!(accept(&mut dp, &rogue, now), Ingest::Audio { .. }));
    let mut after_clk = Vec::new();
    dp.drive_due(now + 700, &mut Processing::Passthrough, |w| {
        if let Some(eth) = parse_eth_frame(w) {
            if let Some(pkt) = parse_audio_packet(eth.payload) {
                if pkt.available_channels() == 0 {
                    after_clk.push(pkt.header.sample_time);
                }
            }
        }
        Ok::<_, ()>(())
    })
    .unwrap();
    assert_eq!(dp.stats().ring_overrun, 1);
    let expected_next = clk_stamps.last().unwrap().1.wrapping_add(32);
    assert_eq!(after_clk, vec![expected_next]);
}

#[test]
fn locked_master_fpp8_bidir_recovered_mode_never_rewinds_wire_timestamps() {
    let profile = test_compact_hw(OUR_MAC);
    engine!(dp, profile, TxClockMode::Recovered, 4096);

    let claim = build_ctrl_eth(CTRL_MAC, OUR_MAC, SVC_DEV, SVC_VER_DEV, OP_DEV_CLAIM, 0x01, &[]);
    frame(&mut dp, &claim, 1_000, |_| {});
    let mut am = OUR_MAC.0.to_vec();
    am.extend([1, 2]);
    am.extend(48_000u32.to_le_bytes());
    am.extend([0; 4]);
    frame(
        &mut dp,
        &build_ctrl_eth(
            CTRL_MAC,
            OUR_MAC,
            SVC_CLOCK,
            SVC_VER_CLOCK,
            OP_CLOCK_ANNOUNCE_MASTER,
            0x02,
            &am,
        ),
        2_000,
        |_| {},
    );

    let tok = 0x240d_9784u32;
    let cfg = build_set_config_body(
        tok,
        48_000,
        OUR_MAC,
        &[(PEER_MAC, 0, 0, 8, &[0, 1])],
        &[(PEER_MAC, 0, 8, &[(0, 0), (1, 1)])],
    );
    frame(
        &mut dp,
        &build_ctrl_eth(
            CTRL_MAC,
            OUR_MAC,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_SET_CONFIG,
            0,
            &cfg,
        ),
        3_000,
        |_| {},
    );
    let mut act = tok.to_le_bytes().to_vec();
    act.extend([0, 0]);
    frame(
        &mut dp,
        &build_ctrl_eth(
            CTRL_MAC,
            OUR_MAC,
            SVC_STREAM,
            SVC_VER_STREAM,
            OP_STREAM_ACTIVATE_CONFIG,
            0,
            &act,
        ),
        4_000,
        |_| {},
    );

    // Run 60 ms (~360 packets at 48 kHz / fpp=8) where DSP echoes every TX packet back
    // 120 us later carrying the exact emitted sample_time.
    let mut now = 4_000u64;
    let mut aud_stamps: Vec<u32> = Vec::new();
    let mut pending_echo: Vec<(u64, u32)> = Vec::new();
    let tone = [0.125f32; 8];

    while aud_stamps.is_empty() {
        let due = dp.next_deadline_us(now).unwrap();
        assert!(due > now && due < 300_000);
        now = due;
        dp.drive_due(now, &mut Processing::Passthrough, |w| {
            if let Some(eth) = parse_eth_frame(w) {
                if let Some(pkt) = parse_audio_packet(eth.payload) {
                    if pkt.available_channels() > 0 {
                        aud_stamps.push(pkt.header.sample_time);
                        pending_echo.push((now + 120, pkt.header.sample_time));
                    }
                }
            }
            Ok::<_, ()>(())
        })
        .unwrap();
    }

    let end_us = now + 60_000;
    while now < end_us {
        let next_echo = pending_echo.first().map(|&(t, _)| t).unwrap_or(u64::MAX);
        let next_due = dp.next_deadline_us(now).unwrap_or(u64::MAX);
        let step = next_echo.min(next_due).min(end_us);
        assert!(step >= now);
        now = step;

        while pending_echo.first().is_some_and(|&(t, _)| t <= now) {
            let (_, st) = pending_echo.remove(0);
            let rx = build_audio_eth(PEER_MAC, OUR_MAC, tok, st, 8, 0, &[&tone, &tone]);
            let _ = accept(&mut dp, &rx, now);
        }

        dp.drive_due(now, &mut Processing::Passthrough, |w| {
            if let Some(eth) = parse_eth_frame(w) {
                if let Some(pkt) = parse_audio_packet(eth.payload) {
                    if pkt.available_channels() > 0 {
                        aud_stamps.push(pkt.header.sample_time);
                        pending_echo.push((now + 120, pkt.header.sample_time));
                    }
                }
            }
            Ok::<_, ()>(())
        })
        .unwrap();
    }

    assert!(
        (350..=370).contains(&aud_stamps.len()),
        "expected ~360 fpp=8 TX packets in 60 ms, got {}",
        aud_stamps.len()
    );
    for pair in aud_stamps.windows(2) {
        let diff = pair[1].wrapping_sub(pair[0]) as i32;
        assert!(
            diff > 0 && diff <= 16,
            "wire sample_time must never rewind or jump wildly: {} -> {} (diff={})",
            pair[0],
            pair[1],
            diff
        );
    }
}
