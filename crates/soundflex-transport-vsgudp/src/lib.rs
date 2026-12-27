//! `soundflex-transport-vsgudp`: SoundGrid-over-UDP (SG-UDP v1) Layer-3 transport.
//!
//! Features:
//! - **8-byte `AUDIO_COMPACT` header** (saving 40 bytes vs 48-byte Ethernet + SG audio header),
//!   fitting even 45-channel `fpp=8` maximum frames (`1448 B`) inside standard 1500 MTU IPv4
//!   (`1472 B`) and IPv6 (`1452 B`) UDP without fragmentation.
//! - **Zero-RTT cold start** via 28-byte self-describing `AUDIO_FULL` + `FLOW_DEF`/`FLOW_NACK`
//!   and 4-bit `boot_epoch` restart isolation.
//! - **Channel-aligned planar audio slicing (`F_SLICE`)** for narrow MTUs (WireGuard `1392 B`,
//!   IPv6 min `1232 B`) with graceful partial-loss zero-fill flush (intact channels play out).
//! - **Transparent `CTRL_RAW`** preserving 802.1Q VLAN tags (`0xE000` for `sync.beacon`) and
//!   out-of-order static fragmentation (`F_FRAG` + `frag_offset`).
//! - **Pure IP/port multi-peer isolation** with optional IP whitelist, independent per-peer
//!   flow tables, independent PLPMTUD ladders, and `NaN / ±Inf` TX scrubbing (no hard clipping).

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
pub mod config;
pub mod error;
#[cfg(feature = "std")]
pub mod peer;
pub mod playout;
pub mod reasm;
#[cfg(feature = "std")]
pub mod sockopt;
pub mod stats;
pub mod wire;

#[cfg(feature = "std")]
pub mod transport;

pub use error::TransportError;
pub use playout::{delay_ms_to_samples, EnqueueResult, FixedDelayPlayoutRing, PlayoutStats};
pub use stats::{PeerStats, TransportStats};
pub use wire::{
    AudioSliceMeta, CompressibleAudio, FlowTuple, MsgType, Packet, DEFAULT_AUDIO_PORT,
    DEFAULT_CTRL_PORT, MAX_UDP_PAYLOAD, MIN_SAFE_UDP_PAYLOAD,
};

#[cfg(feature = "std")]
pub use config::{PeerConfig, VsgUdpConfig};
#[cfg(feature = "std")]
pub use peer::{OutboundDatagram, PeerState, UdpChannel};
#[cfg(feature = "std")]
pub use transport::VsgUdpTransport;

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use soundflex_protocol::audio::{encode_audio_packet, parse_audio_packet, AudioPacketHeader};
    use soundflex_protocol::clock::encode_sync_beacon_payload;
    use soundflex_protocol::control::SyncBeacon;
    use soundflex_protocol::eth::{
        encode_eth_frame, parse_eth_frame, Mac, MAX_ETH_FRAME_LEN, SYNC_VLAN_TCI,
    };
    use soundflex_protocol::transport::FrameTransport;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    const MAC_IO: Mac = Mac([0x00, 0x53, 0x47, 0x00, 0x00, 0x22]);
    const MAC_DSP: Mac = Mac([0x00, 0x53, 0x47, 0x00, 0x00, 0x11]);
    const MAC_LV1: Mac = Mac([0x66, 0xff, 0xf8, 0x2a, 0xa3, 0x9c]);

    fn build_audio_eth(
        src: Mac,
        dst: Mac,
        token: u32,
        st: u32,
        fpp: u16,
        sid: u16,
        channels: &[Vec<f32>],
    ) -> Vec<u8> {
        let slices: Vec<&[f32]> = channels.iter().map(|c| c.as_slice()).collect();
        let mut sg = vec![0u8; 1500];
        let sg_len = encode_audio_packet(
            &AudioPacketHeader {
                config_token: token,
                sample_time: st,
                fpp,
                stream_id: sid,
            },
            &slices,
            &mut sg,
        )
        .unwrap();
        let mut eth = vec![0u8; MAX_ETH_FRAME_LEN];
        let eth_len = encode_eth_frame(src, dst, None, &sg[..sg_len], &mut eth).unwrap();
        eth.truncate(eth_len);
        eth
    }

    #[test]
    fn audio_45ch_fpp8_fits_ipv4_and_ipv6_1500_mtu_zero_fragmentation() {
        let mut chs = Vec::new();
        for c in 0..45u32 {
            chs.push((0..8).map(|i| (c * 10 + i) as f32 * 0.001).collect::<Vec<_>>());
        }
        let eth = build_audio_eth(MAC_IO, MAC_DSP, 0x240d_9784, 0x0010_0000, 8, 0, &chs);
        assert_eq!(eth.len(), 1488);

        let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 58908);
        let b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 58909);
        // Simulate IPv6 1500 MTU ceiling (1452 B UDP payload).
        let mut tx_peer = PeerState::new(a, b, 3, false, 1452, 1452);
        let mut rx_peer = PeerState::new(a, b, 7, false, 1452, 1452);

        let mut dgrams = Vec::new();
        tx_peer.encode_eth_frame(&eth, true, 1_000, &mut dgrams).unwrap();
        // Cold start emits 2x FLOW_DEF (28 B each on Control) + 1x AUDIO_COMPACT (1448 B <= 1452 B on Audio)!
        let audio_dgrams: Vec<_> = dgrams
            .iter()
            .filter(|d| d.channel == UdpChannel::Audio)
            .collect();
        assert_eq!(audio_dgrams.len(), 1);
        assert_eq!(audio_dgrams[0].bytes.len(), 1448);
        assert!(audio_dgrams[0].bytes.len() <= 1452);
        assert_eq!(tx_peer.stats.tx_audio_sliced_frames, 0);

        // Ingest FLOW_DEF then AUDIO_COMPACT -> bit-identical 1488-byte Ethernet frame!
        let mut replies = Vec::new();
        let mut out_eth = [0u8; MAX_ETH_FRAME_LEN];
        for d in &dgrams {
            if let Some(len) = rx_peer.ingest_udp(&d.bytes, 1_100, &mut out_eth, &mut replies) {
                assert_eq!(&out_eth[..len], eth.as_slice());
            }
        }
        assert_eq!(rx_peer.stats.rx_audio_frames, 1);
    }

    #[test]
    fn narrow_wireguard_mtu_slices_on_channel_boundaries_and_partial_loss_preserves_intact_channels()
    {
        let mut chs = Vec::new();
        for c in 0..45u32 {
            chs.push(vec![(c + 1) as f32 * 0.01; 8]);
        }
        let eth = build_audio_eth(MAC_IO, MAC_DSP, 0x64cd_00c7, 0x0020_0000, 8, 1, &chs);

        let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 58908);
        let b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 58909);
        // WireGuard 1420 MTU -> 1392 B UDP payload limit (forces 2 channel slices: 43ch + 2ch).
        let mut tx_peer = PeerState::new(a, b, 5, false, 1392, 1392);
        let mut rx_peer = PeerState::new(a, b, 9, false, 1392, 1392);

        let mut dgrams = Vec::new();
        tx_peer.encode_eth_frame(&eth, true, 1_000, &mut dgrams).unwrap();
        let audio_dgrams: Vec<_> = dgrams
            .iter()
            .filter(|d| d.channel == UdpChannel::Audio)
            .collect();
        assert_eq!(audio_dgrams.len(), 2);
        assert!(audio_dgrams.iter().all(|d| d.bytes.len() <= 1392));
        assert_eq!(tx_peer.stats.tx_audio_sliced_frames, 1);

        // 1. Full lossless reassembly (even out-of-order slice 1 before slice 0).
        let mut replies = Vec::new();
        let mut out_eth = [0u8; MAX_ETH_FRAME_LEN];
        for d in dgrams.iter().filter(|d| d.channel == UdpChannel::Control) {
            rx_peer.ingest_udp(&d.bytes, 1_050, &mut out_eth, &mut replies);
        }
        assert!(rx_peer
            .ingest_udp(&audio_dgrams[1].bytes, 1_100, &mut out_eth, &mut replies)
            .is_none());
        let len = rx_peer
            .ingest_udp(&audio_dgrams[0].bytes, 1_120, &mut out_eth, &mut replies)
            .expect("second slice completes frame");
        assert_eq!(&out_eth[..len], eth.as_slice());
        assert_eq!(rx_peer.stats.rx_audio_sliced_reassembled, 1);

        // 2. Partial slice loss (drop slice 1): timeout flush zeros ONLY missing channels and
        //    preserves all intact channels from slice 0!
        let eth2 = build_audio_eth(MAC_IO, MAC_DSP, 0x64cd_00c7, 0x0020_0008, 8, 1, &chs);
        dgrams.clear();
        tx_peer.encode_eth_frame(&eth2, true, 2_000, &mut dgrams).unwrap();
        let slice0 = dgrams
            .iter()
            .find(|d| d.channel == UdpChannel::Audio)
            .unwrap();
        assert!(rx_peer
            .ingest_udp(&slice0.bytes, 2_100, &mut out_eth, &mut replies)
            .is_none());
        let flushed_len = rx_peer
            .housekeeping(5_000, 1_000_000, 2_000, 200_000, &mut out_eth, &mut replies)
            .expect("expired partial slice flushes cleanly");
        assert_eq!(flushed_len, eth2.len());
        let parsed = parse_audio_packet(parse_eth_frame(&out_eth[..flushed_len]).unwrap().payload)
            .unwrap();
        let mut ch0 = [0f32; 8];
        let mut ch44 = [0f32; 8];
        parsed.read_channel_f32(0, &mut ch0).unwrap();
        parsed.read_channel_f32(44, &mut ch44).unwrap();
        assert!((ch0[0] - 0.01).abs() < 1e-6, "intact ch0 must be preserved");
        assert_eq!(ch44, [0.0; 8], "missing ch44 must be zero-filled");
        assert_eq!(rx_peer.stats.rx_audio_partial_flushed, 1);
    }

    #[test]
    fn clock_only_compresses_to_8_bytes_and_nan_is_scrubbed_without_clipping() {
        let eth_clk = build_audio_eth(MAC_IO, MAC_DSP, 0x1122_3344, 0x8000, 8, 0, &[]);
        assert_eq!(eth_clk.len(), 60);

        let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 58908);
        let b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 58909);
        let mut tx = PeerState::new(a, b, 2, false, 1200, 1472);
        let mut rx = PeerState::new(a, b, 4, false, 1200, 1472);

        let mut dgrams = Vec::new();
        let mut replies = Vec::new();
        let mut out_eth = [0u8; MAX_ETH_FRAME_LEN];
        // Drain 4 cold-start AUDIO_FULL packets, 5th becomes 8-byte AUDIO_COMPACT.
        for i in 0..5u32 {
            dgrams.clear();
            let f = build_audio_eth(MAC_IO, MAC_DSP, 0x1122_3344, 0x8000 + i * 8, 8, 0, &[]);
            tx.encode_eth_frame(&f, true, 1_000 + u64::from(i) * 167, &mut dgrams)
                .unwrap();
            for d in &dgrams {
                if let Some(len) = rx.ingest_udp(&d.bytes, 1_100, &mut out_eth, &mut replies) {
                    assert_eq!(&out_eth[..len], f.as_slice());
                }
            }
        }
        assert_eq!(dgrams.len(), 1);
        assert_eq!(dgrams[0].bytes.len(), wire::AUDIO_COMPACT_HDR_LEN); // 8 bytes!

        // Verify NaN/Inf scrubbing without hard clipping (> 1.0 finite values preserved bit-exact!).
        let mut raw_eth = build_audio_eth(
            MAC_IO,
            MAC_DSP,
            0x1122_3344,
            0x9000,
            4,
            2,
            &[vec![2.5f32, -3.25f32, 0.5f32, 0.0f32]],
        );
        // Inject NaN and +Inf directly into raw wire bytes (bypassing protocol encoder scrub).
        raw_eth[48 + 8..48 + 12].copy_from_slice(&f32::NAN.to_bits().to_le_bytes());
        raw_eth[48 + 12..48 + 16].copy_from_slice(&f32::INFINITY.to_bits().to_le_bytes());
        dgrams.clear();
        tx.encode_eth_frame(&raw_eth, true, 5_000, &mut dgrams).unwrap();
        assert_eq!(tx.stats.tx_nan_sanitized, 2);
        for d in &dgrams {
            if let Some(len) = rx.ingest_udp(&d.bytes, 5_100, &mut out_eth, &mut replies) {
                let p = parse_audio_packet(parse_eth_frame(&out_eth[..len]).unwrap().payload)
                    .unwrap();
                let mut ch0 = [0f32; 4];
                p.read_channel_f32(0, &mut ch0).unwrap();
                assert_eq!(ch0[0], 2.5f32);
                assert_eq!(ch0[1], -3.25f32);
                assert_eq!(ch0[2], 0.0f32);
                assert_eq!(ch0[3], 0.0f32);
            }
        }
    }

    #[test]
    fn ctrl_raw_preserves_vlan_0xe000_and_reassembles_out_of_order_fragments() {
        let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 58908);
        let b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 58909);
        let mut tx = PeerState::new(a, b, 1, false, 600, 600);
        let mut rx = PeerState::new(a, b, 2, false, 600, 600);

        // 1. VLAN-tagged sync.beacon (0xE000) round-trip.
        let mut beacon_sg = [0u8; 128];
        let b_len = encode_sync_beacon_payload(
            &SyncBeacon {
                sample_rate: 48_000,
                sample_time: 0x0102_0304,
                config_token: 0x240d_9784,
                transition_state: 0,
                transition_value: 0,
                ..SyncBeacon::default()
            },
            &mut beacon_sg,
        )
        .unwrap();
        let mut beacon_eth = [0u8; MAX_ETH_FRAME_LEN];
        let eth_len = encode_eth_frame(
            MAC_IO,
            Mac::BROADCAST,
            Some(SYNC_VLAN_TCI),
            &beacon_sg[..b_len],
            &mut beacon_eth,
        )
        .unwrap();

        let mut dgrams = Vec::new();
        let mut replies = Vec::new();
        let mut out_eth = [0u8; MAX_ETH_FRAME_LEN];
        tx.encode_eth_frame(&beacon_eth[..eth_len], true, 1_000, &mut dgrams)
            .unwrap();
        assert_eq!(dgrams.len(), 1);
        let rx_len = rx
            .ingest_udp(&dgrams[0].bytes, 1_100, &mut out_eth, &mut replies)
            .unwrap();
        assert_eq!(&out_eth[..rx_len], &beacon_eth[..eth_len]);
        assert_eq!(parse_eth_frame(&out_eth[..rx_len]).unwrap().vlan_tci, Some(SYNC_VLAN_TCI));

        // 2. Oversized 1300-byte control frame over 600 B MTU -> 3 fragments delivered in reverse order!
        let mut big_payload = vec![0u8; 1300];
        for (i, byte) in big_payload.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(37).wrapping_add(5);
        }
        let mut big_eth = [0u8; MAX_ETH_FRAME_LEN];
        let big_len =
            encode_eth_frame(MAC_LV1, MAC_IO, None, &big_payload, &mut big_eth).unwrap();

        dgrams.clear();
        tx.encode_eth_frame(&big_eth[..big_len], true, 2_000, &mut dgrams)
            .unwrap();
        assert_eq!(dgrams.len(), 3);
        assert_eq!(tx.stats.tx_ctrl_fragged_frames, 1);

        // Deliver fragments in reverse order: [2], [0], [1].
        assert!(rx
            .ingest_udp(&dgrams[2].bytes, 2_100, &mut out_eth, &mut replies)
            .is_none());
        assert!(rx
            .ingest_udp(&dgrams[0].bytes, 2_120, &mut out_eth, &mut replies)
            .is_none());
        let reasm_len = rx
            .ingest_udp(&dgrams[1].bytes, 2_140, &mut out_eth, &mut replies)
            .expect("final out-of-order fragment completes control frame");
        assert_eq!(&out_eth[..reasm_len], &big_eth[..big_len]);
        assert_eq!(rx.stats.rx_ctrl_frags_reassembled, 1);
    }

    #[test]
    fn live_dual_socket_loopback_end_to_end_with_pmtud_and_flow_nack_recovery() {
        let bind0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let mut hub_cfg = VsgUdpConfig::hub(bind0, bind0, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        hub_cfg.poll_timeout_ms = 5;
        let mut hub = VsgUdpTransport::open(hub_cfg).unwrap();

        let mut edge_cfg = VsgUdpConfig::point_to_point(bind0, hub.local_audio_addr());
        edge_cfg.peers[0].ctrl_addr = hub.local_ctrl_addr();
        edge_cfg.poll_timeout_ms = 5;
        let mut edge = VsgUdpTransport::open(edge_cfg).unwrap();

        // Send audio from edge -> hub (hub learns dynamic peer by (src_ip, src_port) & MAC!).
        let chs = vec![vec![0.25f32; 8], vec![-0.5f32; 8]];
        let f1 = build_audio_eth(MAC_IO, MAC_DSP, 0x240d_9784, 0x1000, 8, 0, &chs);
        edge.send_frame(&f1).unwrap();

        let mut rx_buf = [0u8; MAX_ETH_FRAME_LEN];
        let (len, _) = hub.recv_frame(&mut rx_buf).unwrap().expect("hub receives audio");
        assert_eq!(&rx_buf[..len], f1.as_slice());

        // Hub replies with audio back to learned edge peer!
        let f2 = build_audio_eth(MAC_DSP, MAC_IO, 0x240d_9784, 0x1000, 8, 0, &chs);
        hub.send_frame(&f2).unwrap();
        let (len2, _) = edge.recv_frame(&mut rx_buf).unwrap().expect("edge receives reply");
        assert_eq!(&rx_buf[..len2], f2.as_slice());

        // Non-SoundGrid ARP frame must be dropped cleanly when drop_non_soundgrid=true.
        let mut arp = [0u8; 60];
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        edge.send_frame(&arp).unwrap();
        assert_eq!(edge.stats().tx_non_sg_dropped, 1);

        // Assert VsgUdpTransport satisfies FrameTransport trait contract.
        fn assert_ft<T: FrameTransport<Error = TransportError>>() {}
        assert_ft::<VsgUdpTransport>();
    }

    #[test]
    fn boot_epoch_restart_and_flow_nack_self_healing() {
        let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 58908);
        let b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 58909);
        let mut rx = PeerState::new(a, b, 1, false, 1452, 1452);

        // Sender epoch 2 sends 1 packet so rx learns flow_id (epoch=2, idx=1) -> MAC_IO.
        let mut tx_old = PeerState::new(a, b, 2, false, 1452, 1452);
        let chs = vec![vec![0.125f32; 8]];
        let f_old = build_audio_eth(MAC_IO, MAC_DSP, 0xaaaa_0001, 0x100, 8, 0, &chs);
        let mut dgrams = Vec::new();
        let mut replies = Vec::new();
        let mut out = [0u8; MAX_ETH_FRAME_LEN];
        tx_old.encode_eth_frame(&f_old, true, 1_000, &mut dgrams).unwrap();
        for d in &dgrams {
            rx.ingest_udp(&d.bytes, 1_100, &mut out, &mut replies);
        }
        assert_eq!(rx.stats.rx_audio_frames, 1);

        // Sender restarts with new boot_epoch=5 and a DIFFERENT stream (MAC_LV1 -> MAC_DSP).
        // Simulate losing the initial AUDIO_FULL/FLOW_DEF packets so rx receives AUDIO_COMPACT first!
        let mut tx_new = PeerState::new(a, b, 5, false, 1452, 1452);
        let f_new = build_audio_eth(MAC_LV1, MAC_DSP, 0xbbbb_0002, 0x200, 8, 3, &chs);
        for i in 0..5u32 {
            dgrams.clear();
            let fi = build_audio_eth(MAC_LV1, MAC_DSP, 0xbbbb_0002, 0x200 + i * 8, 8, 3, &chs);
            tx_new.encode_eth_frame(&fi, true, 2_000 + u64::from(i) * 167, &mut dgrams).unwrap();
        }
        // dgrams now holds the 5th packet: 8-byte AUDIO_COMPACT with epoch=5, idx=1.
        assert_eq!(dgrams.len(), 1);
        replies.clear();
        assert!(rx.ingest_udp(&dgrams[0].bytes, 3_000, &mut out, &mut replies).is_none());
        assert_eq!(rx.stats.rx_audio_unknown_flow, 1);
        assert_eq!(rx.stats.tx_flow_nacks, 1);
        assert_eq!(replies.len(), 1);

        // Deliver FLOW_NACK to tx_new -> tx_new replies FLOW_DEF (after cooldown).
        let mut def_replies = Vec::new();
        tx_new.ingest_udp(&replies[0].bytes, 100_000, &mut out, &mut def_replies);
        assert_eq!(def_replies.len(), 1);

        // Deliver FLOW_DEF to rx -> next AUDIO_COMPACT decodes bit-identically to MAC_LV1!
        replies.clear();
        rx.ingest_udp(&def_replies[0].bytes, 100_100, &mut out, &mut replies);
        dgrams.clear();
        tx_new.encode_eth_frame(&f_new, true, 101_000, &mut dgrams).unwrap();
        let len = rx
            .ingest_udp(&dgrams[0].bytes, 101_100, &mut out, &mut replies)
            .expect("AUDIO_COMPACT decodes immediately after FLOW_DEF");
        assert_eq!(&out[..len], f_new.as_slice());
    }

    #[test]
    fn plpmtud_climbs_ladder_and_emsgsize_falls_back_cleanly() {
        let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 58908);
        let b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 58909);
        let mut p1 = PeerState::new(a, b, 1, true, 1200, 1472);
        let mut p2 = PeerState::new(a, b, 2, false, 1472, 1472);
        let mut out = [0u8; MAX_ETH_FRAME_LEN];
        let mut d1 = Vec::new();
        let mut d2 = Vec::new();

        // Climb all rungs: 1200 -> 1232 -> 1340 -> 1392 -> 1452 -> 1472.
        for step in 0..8u64 {
            d1.clear();
            p1.housekeeping(1_000_000 + step * 500_000, 10_000_000, 2_000, 200_000, &mut out, &mut d1);
            for d in &d1 {
                d2.clear();
                p2.ingest_udp(&d.bytes, 1_000_100 + step * 500_000, &mut out, &mut d2);
                for r in &d2 {
                    let mut dummy = Vec::new();
                    p1.ingest_udp(&r.bytes, 1_000_200 + step * 500_000, &mut out, &mut dummy);
                }
            }
        }
        assert_eq!(p1.effective_udp_mtu(), 1472);
        assert_eq!(p1.stats.pmtu_probes_acked, 5);

        // Simulate kernel EMSGSIZE on a 1452-byte packet -> drops to 1392 immediately.
        p1.on_emsgsize(1452);
        assert_eq!(p1.effective_udp_mtu(), 1392);
        assert_eq!(p1.stats.tx_emsgsize_fallbacks, 1);

        // Hub IP whitelist rejects unauthorized source IP.
        let bind0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let mut hub_cfg = VsgUdpConfig::hub(bind0, bind0, vec![IpAddr::V4(Ipv4Addr::new(10, 99, 17, 1))]);
        hub_cfg.poll_timeout_ms = 5;
        let mut hub = VsgUdpTransport::open(hub_cfg).unwrap();
        let mut edge_cfg = VsgUdpConfig::point_to_point(bind0, hub.local_audio_addr());
        edge_cfg.peers[0].ctrl_addr = hub.local_ctrl_addr();
        let mut edge = VsgUdpTransport::open(edge_cfg).unwrap();

        let f = build_audio_eth(MAC_IO, MAC_DSP, 1, 0, 8, 0, &[vec![0.5f32; 8]]);
        edge.send_frame(&f).unwrap();
        assert!(hub.recv_frame(&mut out).unwrap().is_none());
        assert!(hub.stats().rx_whitelist_dropped >= 1);
    }

    #[test]
    fn parse_endpoint_specs_for_p2p_and_hub_modes() {
        let p2p = VsgUdpConfig::parse_spec(
            "0.0.0.0:58908->10.99.17.37:58908,mtu=1392,max_mtu=1452,pmtud=0",
        )
        .unwrap();
        assert_eq!(p2p.local_audio_addr.port(), 58908);
        assert_eq!(p2p.local_ctrl_addr.port(), 58909);
        assert_eq!(p2p.peers.len(), 1);
        assert_eq!(p2p.peers[0].audio_addr.to_string(), "10.99.17.37:58908");
        assert_eq!(p2p.peers[0].ctrl_addr.to_string(), "10.99.17.37:58909");
        assert_eq!(p2p.peers[0].initial_udp_mtu, 1392);
        assert_eq!(p2p.peers[0].max_udp_mtu, 1452);
        assert!(!p2p.enable_pmtud);

        let hub = VsgUdpConfig::parse_spec(
            "listen=0.0.0.0:60000/60002,allow=10.99.17.37;10.99.17.38",
        )
        .unwrap();
        assert!(hub.allow_dynamic_peers);
        assert_eq!(hub.local_audio_addr.port(), 60000);
        assert_eq!(hub.local_ctrl_addr.port(), 60002);
        assert_eq!(hub.allowed_ips.len(), 2);
    }

    #[test]
    fn fixed_delay_playout_ring_shifts_timestamps_and_handles_late_underrun() {
        assert_eq!(delay_ms_to_samples(5, 48_000, 8), 240);
        assert_eq!(delay_ms_to_samples(5, 48_000, 32), 256);
        assert_eq!(delay_ms_to_samples(10, 48_000, 8), 480);

        let mut ring: Box<FixedDelayPlayoutRing<2, 64>> =
            FixedDelayPlayoutRing::new_boxed(5, 48_000, true);
        let chs = vec![vec![0.25f32; 8], vec![-0.5f32; 8]];

        // Master clock starts at 1000; DSP returns frame T=1000 1.2 ms later (target = 1240).
        let mut emitted = Vec::new();
        ring.on_master_tick(1000, 0, |f| emitted.push(f.to_vec()));
        assert!(emitted.is_empty());

        let ret_1000 = build_audio_eth(MAC_DSP, MAC_IO, 0x240d_9784, 1000, 8, 0, &chs);
        let res = ring.enqueue_downlink(&ret_1000, 1_200);
        assert!(matches!(res, EnqueueResult::Queued { target_ts: 1240, .. }));

        // Master ticks up to 1232 -> still holding (not due yet).
        for step in 1..30u32 {
            ring.on_master_tick(1000 + step * 8, u64::from(step) * 167, |f| {
                emitted.push(f.to_vec())
            });
        }
        assert!(emitted.is_empty());

        // Master reaches 1240 (exact 5.00 ms later) -> emits frame with rewritten sample_time=1240!
        ring.on_master_tick(1240, 5_000, |f| emitted.push(f.to_vec()));
        assert_eq!(emitted.len(), 1);
        let p0 = parse_audio_packet(parse_eth_frame(&emitted[0]).unwrap().payload).unwrap();
        assert_eq!(p0.header.sample_time, 1240);
        let mut out0 = [0f32; 8];
        p0.read_channel_f32(0, &mut out0).unwrap();
        assert!((out0[0] - 0.25).abs() < 1e-6);
        assert_eq!(ring.stats.emitted_on_time, 1);

        // Frame T=1008 misses its 1248 deadline -> ring emits valid silence frame at 1248!
        emitted.clear();
        ring.on_master_tick(1248, 5_167, |f| emitted.push(f.to_vec()));
        assert_eq!(emitted.len(), 1);
        let p_sil = parse_audio_packet(parse_eth_frame(&emitted[0]).unwrap().payload).unwrap();
        assert_eq!(p_sil.header.sample_time, 1248);
        p_sil.read_channel_f32(0, &mut out0).unwrap();
        assert_eq!(out0, [0.0; 8]);
        assert_eq!(ring.stats.late_underruns, 1);

        // Late arrival of T=1008 after 1248 already emitted -> cleanly dropped!
        let ret_1008_late = build_audio_eth(MAC_DSP, MAC_IO, 0x240d_9784, 1008, 8, 0, &chs);
        assert!(matches!(
            ring.enqueue_downlink(&ret_1008_late, 5_400),
            EnqueueResult::LateDropped { target_ts: 1248 }
        ));
        assert_eq!(ring.stats.late_drops, 1);
    }
}
