use soundflex_protocol::audio::{
    f32_slice_to_i16, f32_slice_to_i24_le, f32_slice_to_i32, f32_to_i16, f32_to_i24,
    f32_to_i24_be_bytes, f32_to_i24_in_i32_msb, f32_to_i24_le_bytes, f32_to_i32,
    i16_slice_to_f32, i16_to_f32, i24_be_bytes_to_f32, i24_in_i32_msb_to_f32, i24_le_bytes_to_f32,
    i24_le_to_f32_slice, i24_to_f32, i32_slice_to_f32, i32_to_f32, I24_MAX, I24_MIN,
};
use soundflex_protocol::clock::{
    encode_sync_03_payload, encode_sync_beacon_payload, encode_sync_unicast_payload, ClockEvent,
    ClockId,
};
use soundflex_protocol::device::SoundGridDevice;
use soundflex_protocol::control::{
    align_up_512, encode_firmware_version, encode_list_services, encode_stream_caps,
    encode_svc16_op30_reply, FirmwareProfile, ProtoError, StreamCapsProfile, SyncBeacon,
    HW_RX_ROUTED_RESULT, ROUTED_RX_FLAGS,
};
use soundflex_protocol::driver::{DriverCore, DriverIdentity};
use soundflex_protocol::eth::{encode_eth_frame, parse_eth_frame, EthFrame, Mac, SYNC_VLAN_TCI};
use soundflex_protocol::header::{
    CommonHeader, DEV_PORT_BASE, HEADER_LEN, HW_V1_MIDI_SERVICES, HW_V2_SERVICES,
    OP_CLOCK_ANNOUNCE_MASTER, OP_CLOCK_GET_STATUS, OP_CLOCK_OP10, OP_CLOCK_PROPERTY,
    OP_CLOCK_SET_MASTER, OP_DEV_CLAIM, OP_DEV_LIST_SERVICES, OP_DEV_PRESENCE, OP_DEV_RELEASE,
    OP_DEV_LED_SET, OP_DISC_OP01, OP_DISC_OP03, OP_DISC_PING, OP_FW_GET_VERSION,
    OP_LOGGER_GET_DESC, OP_MIDI_GET_DESC, OP_MIDI_REGISTER, OP_MIDI_UNREGISTER,
    OP_STREAM_ACTIVATE_CONFIG, OP_STREAM_GET_CAPS, OP_STREAM_GET_RX_STATUS,
    OP_STREAM_GET_RX_TABLE, OP_STREAM_GET_TX_TABLE, OP_STREAM_SET_CONFIG, OP_SYNC_03, OP_SYNC_OP04,
    OP_SYNC_UNICAST, PROTO_VERSION, STATUS_BUSY, STATUS_CLAIMED, STATUS_NOT_OWNER, STATUS_OK,
    STATUS_REFUSED, STATUS_SAME_CONFIG, STATUS_TUNNEL_UNKNOWN_CLIENT, STATUS_TUNNEL_UNSUPPORTED,
    SVC_CLOCK, SVC_DEV, SVC_DISC, SVC_FW, SVC_LOGGER, SVC_MIDI,
    SVC_STREAM, SVC_SYNC, SVC_VER_CLOCK, SVC_VER_DEV, SVC_VER_DISC, SVC_VER_FW, SVC_VER_LOGGER,
    SVC_VER_MIDI, SVC_VER_STREAM, SVC_VER_SYNC,
};
use soundflex_protocol::node::{HardwareProfile, NodeCore, NodeEvent, NodeProfile};
use soundflex_protocol::transport::FrameTransport;
use soundflex_protocol::tunnel::{
    waves_spi, FpgaTunnelSpec, IoControlBackend, NoopIoControl, TunnelRequest, TunnelResult,
    TUNNEL_FLAG_FALLBACK_TABLE, TUNNEL_FLAG_READ, TUNNEL_FLAG_WRITE,
};

fn hex_to_vec(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0);
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

fn make_ctrl_req(
    svc: u16,
    svc_ver: u16,
    op: u8,
    msg_class: u8,
    cookie_a: u32,
    cookie_b: u32,
    body: &[u8],
) -> Vec<u8> {
    let mut buf = vec![0u8; HEADER_LEN + body.len()];
    let hdr = CommonHeader {
        proto_version: PROTO_VERSION,
        context_id: 0x8a36,
        service_version: svc_ver,
        src_port: svc,
        dst_port: DEV_PORT_BASE + svc,
        opcode: op,
        msg_class,
        reserved: 0,
        cookie_a,
        cookie_b,
    };
    hdr.encode(&mut buf[..HEADER_LEN]).unwrap();
    buf[HEADER_LEN..].copy_from_slice(body);
    buf
}

fn clock_master_body(mac: Mac, class: u8, prio: u8, rate: u32, param: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..6].copy_from_slice(&mac.0);
    b[6] = class;
    b[7] = prio;
    b[8..12].copy_from_slice(&rate.to_le_bytes());
    b[12..16].copy_from_slice(&param.to_le_bytes());
    b
}

fn build_hw_set_config(
    token: u32,
    rate: u32,
    cm_mac: Mac,
    sgs_mac: Mac,
    host_mac: Mac,
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&1u32.to_le_bytes()); // version
    b.extend_from_slice(&token.to_le_bytes());
    b.extend_from_slice(&rate.to_le_bytes());
    b.extend_from_slice(&cm_mac.0);
    b.extend_from_slice(&0u16.to_le_bytes()); // cm port
    b.extend_from_slice(&[0x22u8; 16]); // controller GUID
    b.extend_from_slice(&1u32.to_le_bytes()); // param_1
    b.extend_from_slice(&1u16.to_le_bytes()); // tx_count = 1
    b.extend_from_slice(&2u16.to_le_bytes()); // rx_count = 2

    // TX[0]: 2 ch to SG Server-1 (ch 0, 1)
    b.extend_from_slice(&sgs_mac.0);
    b.extend_from_slice(&0u16.to_le_bytes()); // index
    b.extend_from_slice(&1u16.to_le_bytes()); // dst_stream_id
    b.extend_from_slice(&4u16.to_le_bytes()); // flags
    b.extend_from_slice(&8u16.to_le_bytes()); // fpp
    b.extend_from_slice(&0x0020u16.to_le_bytes()); // latency_samples
    b.extend_from_slice(&0u16.to_le_bytes()); // reserved
    b.extend_from_slice(&2u16.to_le_bytes()); // n = 2
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());

    // RX[0]: DSP Server stream (flags=0x0020, listed in get_rx_table as stream_ch 0x0f00/0x0f01)
    b.extend_from_slice(&sgs_mac.0);
    b.extend_from_slice(&0u16.to_le_bytes()); // stream_id
    b.extend_from_slice(&4u16.to_le_bytes()); // flags
    b.extend_from_slice(&8u16.to_le_bytes()); // fpp
    b.extend_from_slice(&0x0020u16.to_le_bytes()); // latency_samples (NOT 0x0380)
    b.extend_from_slice(&2u16.to_le_bytes()); // n = 2
    b.extend_from_slice(&0x0f00u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0x0f01u16.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());

    // RX[1]: Host driver routed stream (flags=0x0380 -> result 0x000b, omitted from get_rx_table/status)
    b.extend_from_slice(&host_mac.0);
    b.extend_from_slice(&2u16.to_le_bytes()); // stream_id
    b.extend_from_slice(&4u16.to_le_bytes()); // flags
    b.extend_from_slice(&32u16.to_le_bytes()); // fpp
    b.extend_from_slice(&ROUTED_RX_FLAGS.to_le_bytes()); // 0x0380
    b.extend_from_slice(&2u16.to_le_bytes()); // n = 2
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&2u16.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&3u16.to_le_bytes());

    b
}

fn test_hw_compact(mac: Mac) -> HardwareProfile {
    let fw = FirmwareProfile::new(
        [1, 13, 8, 1],
        [17, 15, 16, 0],
        [0, 1, 2, 13, 0xabcd, 2, 2, 13, 0],
        b"Oct 30 2021, 22:04:56",
        false,
    );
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
    .with_clock_switch_lead_48k(soundflex_protocol::clock::DEFAULT_CLOCK_SWITCH_LEAD_48K)
}

fn test_hw_rack(mac: Mac) -> HardwareProfile {
    let fw = FirmwareProfile::new(
        [1, 13, 6, 1],
        [17, 28, 26, 0],
        [0, 26, 2, 9, 0xabcd, 2, 2, 9, 1],
        b"Oct 28 2021, 01:18:07 (bs-linux15)",
        true,
    );
    HardwareProfile::new(
        mac,
        b"IOC ",
        &HW_V1_MIDI_SERVICES,
        fw,
        StreamCapsProfile::hardware_default(),
        64,
        64,
    )
    .with_clock_priority(1, 3)
    .with_fpga_tunnel(FpgaTunnelSpec::v2(0x0c, true))
}

#[test]
fn digigrid_d_wire_fixtures_match_expected_bytes() {
    let mut buf = [0u8; 256];
    let n = encode_list_services(&HW_V2_SERVICES, &mut buf).unwrap();
    let expected_services = hex_to_vec("0000000007000000000001000200040009000a0010000000");
    assert_eq!(&buf[..n], expected_services.as_slice());

    let fw = test_hw_compact(Mac::ZERO).firmware;
    assert!(fw.is_valid());
    assert_eq!(fw.model_id(), 13);
    let n = encode_firmware_version(&fw, &mut buf).unwrap();
    let expected_fw = hex_to_vec(
        "00000000010d0801110f10000000010002000d00cdab020002000d0000000016\
         4f637420333020323032312c2032323a30343a353600",
    );
    assert_eq!(n, 54);
    assert_eq!(&buf[..n], expected_fw.as_slice());

    assert!(fw.with_version_b([17, 31, 0, 0]).is_none());
    let mut broken_fw = fw;
    broken_fw.version_b = [17, 31, 0, 0];
    assert!(!broken_fw.is_valid());
    let n = encode_firmware_version(&broken_fw, &mut buf).unwrap();
    assert_eq!(n, 54);
    assert_ne!(buf[10], 0); // byte 2 guarded non-zero on wire

    let n = encode_stream_caps(&StreamCapsProfile::hardware_compact(), 4, 4, &mut buf).unwrap();
    let expected_caps = hex_to_vec(
        "00000000000000000400040008002000080020001000f001020000004000b0040000040001000000\
         44ac000000000400000004000100000080bb00000000040000000400010000008858010000000400\
         0000040001000000007701000000040000000400",
    );
    assert_eq!(&buf[..n], expected_caps.as_slice());

    let n = encode_svc16_op30_reply(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0]);
}

#[test]
fn full_digigrid_d_attach_slave_sync_and_routing_sequence() {
    let dev_mac = Mac::parse_str("00:1c:d1:fd:00:01").unwrap();
    let ctrl_mac = Mac::parse_str("02:00:00:00:00:02").unwrap();
    let other_ctrl = Mac::parse_str("02:00:00:00:00:99").unwrap();
    let ioc_mac = Mac::parse_str("00:1c:d1:00:00:01").unwrap();
    let rogue_mac = Mac::parse_str("00:1c:d1:de:ad:01").unwrap();
    let sgs_mac = Mac::parse_str("02:00:00:00:00:04").unwrap();
    let host_mac = Mac::parse_str("02:00:00:00:00:01").unwrap();

    let mut hw = test_hw_compact(dev_mac);
    hw.initial_local_st = 0x0010_0000;
    let mut node = NodeCore::new_unconfigured();
    node.init_in_place(NodeProfile::HardwareIo(hw), 0);

    // 1. Presence broadcast before claim: assigned=0, DigiGridD, cookie_b echoed (0x65787430)
    let p_req = make_ctrl_req(
        SVC_DEV,
        SVC_VER_DEV,
        OP_DEV_PRESENCE,
        0x01,
        100,
        0x6578_7430,
        &[],
    );
    let mut out = Vec::new();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: Mac::BROADCAST,
            vlan_tci: None,
            payload: &p_req,
        },
        10_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, ctrl_mac);
    assert_eq!(out[0].1, None);
    assert_eq!(
        u32::from_le_bytes(out[0].2[18..22].try_into().unwrap()),
        0x6578_7430
    );
    assert_eq!(
        u32::from_le_bytes(out[0].2[26..30].try_into().unwrap()),
        0
    ); // assigned=0
    assert_eq!(&out[0].2[34..43], b"DigiGridD");

    // 2. Claim -> OK, second claim (even from same controller) -> 0x17
    let claim_req = make_ctrl_req(
        SVC_DEV,
        SVC_VER_DEV,
        OP_DEV_CLAIM,
        0x01,
        0x11223344,
        0x55667788,
        &[],
    );
    out.clear();
    let ev = node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &claim_req,
        },
        20_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(ev, Some(NodeEvent::Claimed { controller: ctrl_mac }));
    assert_eq!(
        u32::from_le_bytes(out[0].2[22..26].try_into().unwrap()),
        STATUS_OK
    );

    out.clear();
    let ev2 = node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &claim_req,
        },
        30_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(
        ev2,
        Some(NodeEvent::ClaimRejected {
            requester: ctrl_mac,
            owner: ctrl_mac,
        })
    );
    assert_eq!(
        u32::from_le_bytes(out[0].2[22..26].try_into().unwrap()),
        STATUS_CLAIMED
    );

    // Presence now reports assigned = 1
    let p_req2 = make_ctrl_req(
        SVC_DEV,
        SVC_VER_DEV,
        OP_DEV_PRESENCE,
        0x01,
        101,
        0x6578_7430,
        &[],
    );
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: Mac::BROADCAST,
            vlan_tci: None,
            payload: &p_req2,
        },
        40_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(
        u32::from_le_bytes(out[0].2[26..30].try_into().unwrap()),
        1
    );

    // Non-owner attempt at owner-only op -> 0x16 NOT_OWNER
    let set_state = make_ctrl_req(
        SVC_DEV,
        SVC_VER_DEV,
        OP_DEV_LED_SET,
        0x01,
        0x11223344,
        0x55667788,
        &2u32.to_le_bytes(),
    );
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: other_ctrl,
            dst: dev_mac,
            vlan_tci: None,
            payload: &set_state,
        },
        45_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(
        u32::from_le_bytes(out[0].2[22..26].try_into().unwrap()),
        STATUS_NOT_OWNER
    );

    // 3. Attach queries: list_services, firmware.get_version, clock.op10, clock.property(0x20),
    //    svc16.op30, sync.op04, discovery.op03, discovery.op01, stream.get_caps
    let ls_req = make_ctrl_req(SVC_DEV, SVC_VER_DEV, OP_DEV_LIST_SERVICES, 0x01, 1, 2, &[]);
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &ls_req,
        },
        50_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(
        &out[0].2[HEADER_LEN..],
        hex_to_vec("0000000007000000000001000200040009000a0010000000").as_slice()
    );

    let fw_req = make_ctrl_req(SVC_FW, SVC_VER_FW, OP_FW_GET_VERSION, 0x01, 1, 2, &[]);
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &fw_req,
        },
        60_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(out[0].2[HEADER_LEN..].len(), 54);
    assert_eq!(
        u16::from_le_bytes(out[0].2[HEADER_LEN + 18..HEADER_LEN + 20].try_into().unwrap()),
        13
    );

    let clk10_req = make_ctrl_req(SVC_CLOCK, SVC_VER_CLOCK, OP_CLOCK_OP10, 0x02, 1, 2, &[]);
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &clk10_req,
        },
        70_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(
        u32::from_le_bytes(out[0].2[22..26].try_into().unwrap()),
        STATUS_OK
    );

    // clock.property 0x20 read -> u32 1
    let mut prop_req_body = [0u8; 8];
    prop_req_body[0..4].copy_from_slice(&0x20u32.to_le_bytes());
    prop_req_body[4..6].copy_from_slice(&0u16.to_le_bytes());
    prop_req_body[6..8].copy_from_slice(&TUNNEL_FLAG_READ.to_le_bytes());
    let prop_req = make_ctrl_req(
        SVC_CLOCK,
        SVC_VER_CLOCK,
        OP_CLOCK_PROPERTY,
        0x02,
        1,
        2,
        &prop_req_body,
    );
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &prop_req,
        },
        80_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    let pb = &out[0].2[HEADER_LEN..];
    assert_eq!(u32::from_le_bytes(pb[0..4].try_into().unwrap()), STATUS_OK);
    assert_eq!(u32::from_le_bytes(pb[4..8].try_into().unwrap()), 0x20);
    assert_eq!(u16::from_le_bytes(pb[8..10].try_into().unwrap()), 4);
    assert_eq!(u32::from_le_bytes(pb[12..16].try_into().unwrap()), 1);

    // svc16.op30
    let s16_req = make_ctrl_req(SVC_LOGGER, SVC_VER_LOGGER, OP_LOGGER_GET_DESC, 0x0f, 1, 2, &[]);
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &s16_req,
        },
        90_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(&out[0].2[HEADER_LEN..], &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0]);

    // sync.op04 + discovery.op03 + discovery.op01 (emits OK + ping ctx=3)
    let sync4_req = make_ctrl_req(SVC_SYNC, SVC_VER_SYNC, OP_SYNC_OP04, 0x09, 1, 2, &[]);
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &sync4_req,
        },
        100_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(
        u32::from_le_bytes(out[0].2[26..30].try_into().unwrap()),
        1
    );

    let d03_req = make_ctrl_req(SVC_DISC, SVC_VER_DISC, OP_DISC_OP03, 0x0a, 1, 2, &[]);
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &d03_req,
        },
        105_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(&out[0].2[HEADER_LEN..], &[0, 0, 0, 0, 0, 0, 0, 0]);

    let d01_req = make_ctrl_req(SVC_DISC, SVC_VER_DISC, OP_DISC_OP01, 0x0a, 1, 2, &Mac::BROADCAST.0);
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &d01_req,
        },
        110_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(out.len(), 2);
    assert_eq!(out[1].0, Mac::BROADCAST);
    let ping_hdr = CommonHeader::decode(&out[1].2).unwrap();
    assert_eq!(ping_hdr.context_id, 3);
    assert_eq!(ping_hdr.opcode, OP_DISC_PING);

    // stream.get_caps -> HardwareIo flags=2, rx_latency 16..496, kind=1
    let caps_req = make_ctrl_req(SVC_STREAM, SVC_VER_STREAM, OP_STREAM_GET_CAPS, 0x00, 1, 2, &[]);
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &caps_req,
        },
        120_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    let cb = &out[0].2[HEADER_LEN..];
    assert_eq!(u16::from_le_bytes(cb[20..22].try_into().unwrap()), 16);
    assert_eq!(u16::from_le_bytes(cb[22..24].try_into().unwrap()), 496);
    assert_eq!(u32::from_le_bytes(cb[24..28].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(cb[36..40].try_into().unwrap()), 1);

    // 4. clock.get_status before announce_master -> state 0, zeros MAC, class/prio 1/2
    let gs_req = make_ctrl_req(
        SVC_CLOCK,
        SVC_VER_CLOCK,
        OP_CLOCK_GET_STATUS,
        0x02,
        1,
        2,
        &1u32.to_le_bytes(),
    );
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &gs_req,
        },
        130_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    let sb = &out[0].2[HEADER_LEN..];
    assert_eq!(sb.len(), 52);
    assert_eq!(u32::from_le_bytes(sb[8..12].try_into().unwrap()), 0); // state=0
    assert_eq!(&sb[28..34], &Mac::ZERO.0);
    assert_eq!(sb[34], 1);
    assert_eq!(sb[35], 2);

    // 5. announce_master(IOC, 1, 3, 48000) -> syncing (state=2, field_a=2, field_c=10)
    let ann_body = clock_master_body(ioc_mac, 1, 3, 48_000, 0);
    let ann_req = make_ctrl_req(
        SVC_CLOCK,
        SVC_VER_CLOCK,
        OP_CLOCK_ANNOUNCE_MASTER,
        0x02,
        1,
        2,
        &ann_body,
    );
    out.clear();
    let ev = node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &ann_req,
        },
        200_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(
        ev,
        Some(NodeEvent::Clock(ClockEvent::MasterAnnounced {
            master: ClockId {
                mac: ioc_mac,
                class: 1,
                priority: 3,
            },
            sample_rate: 48_000,
        }))
    );

    // Tick before master beacon -> sends nothing
    out.clear();
    node.tick(250_000, |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())));
    assert!(out.is_empty());

    // Beacon from rogue MAC ignored!
    let mut bbuf = [0u8; 96];
    let blen = encode_sync_beacon_payload(
        &SyncBeacon {
            sample_time: 0x5555_0000,
            sample_rate: 48_000,
            config_token: 0,
            transition_state: 0,
            transition_value: 1,
            ..SyncBeacon::default()
        },
        &mut bbuf,
    )
    .unwrap();
    node.handle_frame(
        &EthFrame {
            src: rogue_mac,
            dst: Mac::BROADCAST,
            vlan_tci: None,
            payload: &bbuf[..blen],
        },
        260_000,
        |_| {},
    );
    node.tick(260_000, |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())));
    assert!(out.is_empty());

    // Real beacon from announced master (IOC) at t=300ms, master_st = 0x8000_0000
    let master_st_base: u32 = 0x8000_0000;
    let blen = encode_sync_beacon_payload(
        &SyncBeacon {
            sample_time: master_st_base,
            sample_rate: 48_000,
            config_token: 0,
            transition_state: 0,
            transition_value: 1,
            ..SyncBeacon::default()
        },
        &mut bbuf,
    )
    .unwrap();
    node.handle_frame(
        &EthFrame {
            src: ioc_mac,
            dst: Mac::BROADCAST,
            vlan_tci: None,
            payload: &bbuf[..blen],
        },
        300_000,
        |_| {},
    );

    // Run 10-round sync.unicast -> sync.03 exchange at 100 ms intervals
    let mut locked_ev = None;
    for round in 0..10u64 {
        let t_send = 300_000 + round * 100_000;
        out.clear();
        node.tick(t_send, |tx| {
            out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec()))
        });
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, ioc_mac);
        assert_eq!(out[0].1, Some(SYNC_VLAN_TCI));
        let uhdr = CommonHeader::decode(&out[0].2).unwrap();
        assert_eq!(uhdr.src_port, SVC_SYNC);
        assert_eq!(uhdr.dst_port, SVC_SYNC);
        assert_eq!(uhdr.opcode, OP_SYNC_UNICAST);
        let t1 = u32::from_le_bytes(out[0].2[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap());

        // Master receives 125 us later (+6 samples), responds 1 sample later
        let t2 = master_st_base.wrapping_add(((t_send - 300_000 + 125) * 48 / 1000) as u32);
        let t3 = t2.wrapping_add(1);
        let mut s03_buf = [0u8; 96];
        let s03_len = encode_sync_03_payload(t1, t2, t3, &mut s03_buf).unwrap();

        let t_recv = t_send + 250; // ~12 samples RTT
        let ev = node.handle_frame(
            &EthFrame {
                src: ioc_mac,
                dst: dev_mac,
                vlan_tci: None,
                payload: &s03_buf[..s03_len],
            },
            t_recv,
            |_| {},
        );
        // Duplicate sync.03 must be ignored
        let dup_ev = node.handle_frame(
            &EthFrame {
                src: ioc_mac,
                dst: dev_mac,
                vlan_tci: None,
                payload: &s03_buf[..s03_len],
            },
            t_recv + 10,
            |_| {},
        );
        assert_eq!(dup_ev, None);
        if round == 9 {
            locked_ev = ev;
        } else {
            assert_eq!(ev, None);
        }
    }
    assert!(matches!(
        locked_ev,
        Some(NodeEvent::Clock(ClockEvent::Locked { .. }))
    ));
    assert!(node.is_clock_locked());

    // First locked clock.get_status has field_a = 2, second has field_a = 0, and st tracks master_st!
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &gs_req,
        },
        1_300_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    let sb = &out[0].2[HEADER_LEN..];
    assert_eq!(u32::from_le_bytes(sb[8..12].try_into().unwrap()), 1); // locked
    assert_eq!(u32::from_le_bytes(sb[12..16].try_into().unwrap()), 2); // first locked field_a=2
    assert_eq!(u32::from_le_bytes(sb[20..24].try_into().unwrap()), 0); // sync_left=0
    let reported_st = u32::from_le_bytes(sb[36..40].try_into().unwrap());
    let expected_master_st = master_st_base.wrapping_add(48_000); // 1.0 s since t=300ms
    assert!((reported_st.wrapping_sub(expected_master_st) as i32).abs() <= 5);

    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &gs_req,
        },
        1_350_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(
        u32::from_le_bytes(out[0].2[HEADER_LEN + 12..HEADER_LEN + 16].try_into().unwrap()),
        0
    ); // steady locked field_a=0

    // 6. set_config with token 0 at boot -> 0x25 SAME_CONFIG
    let sc0 = build_hw_set_config(0, 48_000, ioc_mac, sgs_mac, host_mac);
    let sc0_req = make_ctrl_req(SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, 1, 2, &sc0);
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &sc0_req,
        },
        1_400_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(
        u32::from_le_bytes(out[0].2[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
        STATUS_SAME_CONFIG
    );

    // 7. Real set_config -> TX=0, RX[0]=0, RX[1]=0x000b; get_rx_table returns stream_ch (pair[0])!
    let tok = 0xaabb_ccdd;
    let sc = build_hw_set_config(tok, 48_000, ioc_mac, sgs_mac, host_mac);
    let sc_req = make_ctrl_req(SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, 1, 2, &sc);
    out.clear();
    let ev = node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &sc_req,
        },
        1_500_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(
        ev,
        Some(NodeEvent::ConfigUpdated {
            token: tok,
            sample_rate: 48_000,
            tx_count: 1,
            rx_count: 2,
        })
    );
    let sc_rep = &out[0].2[HEADER_LEN..];
    assert_eq!(u32::from_le_bytes(sc_rep[0..4].try_into().unwrap()), STATUS_OK);
    assert_eq!(u16::from_le_bytes(sc_rep[16..18].try_into().unwrap()), 0); // TX[0]
    assert_eq!(u16::from_le_bytes(sc_rep[18..20].try_into().unwrap()), 0); // RX[0] (0x0020)
    assert_eq!(
        u16::from_le_bytes(sc_rep[20..22].try_into().unwrap()),
        HW_RX_ROUTED_RESULT
    ); // RX[1] (0x0380 -> 0x000b)

    // get_rx_table: excludes 0x0380, lists stream_ch [0x0f00, 0x0f01] (pair[0])!
    let q_req = make_ctrl_req(
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_GET_RX_TABLE,
        0,
        1,
        2,
        &[0, 0, 4, 0],
    );
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &q_req,
        },
        1_510_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    let rxb = &out[0].2[HEADER_LEN..];
    assert_eq!(u16::from_le_bytes(rxb[28..30].try_into().unwrap()), 1); // returned
    assert_eq!(u16::from_le_bytes(rxb[30..32].try_into().unwrap()), 1); // total (0x0380 excluded)
    assert_eq!(u16::from_le_bytes(rxb[48..50].try_into().unwrap()), 0x0f00);
    assert_eq!(u16::from_le_bytes(rxb[50..52].try_into().unwrap()), 0x0f01);

    // get_tx_table
    let txq_req = make_ctrl_req(
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_GET_TX_TABLE,
        0,
        1,
        2,
        &[0, 0, 4, 0],
    );
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &txq_req,
        },
        1_520_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    let txb = &out[0].2[HEADER_LEN..];
    assert_eq!(u16::from_le_bytes(txb[28..30].try_into().unwrap()), 1);
    assert_eq!(u16::from_le_bytes(txb[48..50].try_into().unwrap()), 0);
    assert_eq!(u16::from_le_bytes(txb[50..52].try_into().unwrap()), 1);

    // get_rx_status before start sample -> running_token = 0, total = 0
    let mut rxs_body = [0u8; 8];
    rxs_body[2..4].copy_from_slice(&4u16.to_le_bytes());
    rxs_body[4..8].copy_from_slice(&1u32.to_le_bytes());
    let rxs_req = make_ctrl_req(
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_GET_RX_STATUS,
        0,
        1,
        2,
        &rxs_body,
    );
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &rxs_req,
        },
        1_530_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    let rxs = &out[0].2[HEADER_LEN..];
    assert_eq!(u32::from_le_bytes(rxs[4..8].try_into().unwrap()), 0);
    assert_eq!(u16::from_le_bytes(rxs[10..12].try_into().unwrap()), 0);

    // After slave start lead (~220 ms), running_token switches to `tok` and reports 1 listed RX with offset=8
    out.clear();
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &rxs_req,
        },
        1_800_000,
        |tx| out.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    let rxs = &out[0].2[HEADER_LEN..];
    assert_eq!(u32::from_le_bytes(rxs[4..8].try_into().unwrap()), tok);
    assert_eq!(u16::from_le_bytes(rxs[8..10].try_into().unwrap()), 1);
    assert_eq!(u16::from_le_bytes(rxs[10..12].try_into().unwrap()), 1);
    assert_eq!(i32::from_le_bytes(rxs[36..40].try_into().unwrap()), 8);

    // 8. Release clears owner
    let rel_req = make_ctrl_req(SVC_DEV, SVC_VER_DEV, OP_DEV_RELEASE, 0x01, 1, 2, &[]);
    let ev = node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &rel_req,
        },
        1_900_000,
        |_| {},
    );
    assert_eq!(ev, Some(NodeEvent::Released { controller: ctrl_mac }));
    assert_eq!(node.owner(), None);
}

#[test]
fn clock_master_promotion_beacons_activate_sync_answer_stand_down_and_failover() {
    let dev_mac = Mac::parse_str("00:1c:d1:fd:00:02").unwrap();
    let ctrl_mac = Mac::parse_str("02:00:00:00:00:02").unwrap();
    let ioc_mac = Mac::parse_str("00:1c:d1:00:00:01").unwrap();
    let slave_mac = Mac::parse_str("00:1c:d1:00:00:09").unwrap();

    let mut hw = test_hw_compact(dev_mac);
    hw.dedup_window_us = 0; // clean link / rapid tests
    let mut node = NodeCore::new(NodeProfile::HardwareIo(hw), 0);

    // Follow IOC and complete 10-round sync
    let ann_ioc = make_ctrl_req(
        SVC_CLOCK,
        SVC_VER_CLOCK,
        OP_CLOCK_ANNOUNCE_MASTER,
        0x02,
        1,
        2,
        &clock_master_body(ioc_mac, 1, 3, 48_000, 0),
    );
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &ann_ioc,
        },
        100_000,
        |_| {},
    );

    let mut bbuf = [0u8; 96];
    let blen = encode_sync_beacon_payload(
        &SyncBeacon {
            sample_time: 0x1000_0000,
            sample_rate: 48_000,
            config_token: 0,
            transition_state: 0,
            transition_value: 1,
            ..SyncBeacon::default()
        },
        &mut bbuf,
    )
    .unwrap();
    node.handle_frame(
        &EthFrame {
            src: ioc_mac,
            dst: Mac::BROADCAST,
            vlan_tci: None,
            payload: &bbuf[..blen],
        },
        100_000,
        |_| {},
    );

    for r in 0..10u64 {
        let t = 100_000 + r * 100_000;
        let mut t1 = 0u32;
        node.tick(t, |tx| {
            t1 = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap());
        });
        let t2 = 0x1000_0000u32.wrapping_add(((r * 100_000) * 48 / 1000) as u32);
        let mut s03 = [0u8; 96];
        let slen = encode_sync_03_payload(t1, t2, t2.wrapping_add(1), &mut s03).unwrap();
        node.handle_frame(
            &EthFrame {
                src: ioc_mac,
                dst: dev_mac,
                vlan_tci: None,
                payload: &s03[..slen],
            },
            t + 200,
            |_| {},
        );
    }
    assert!(node.is_clock_locked());

    // Master disappears (no beacons for > 1.0 s since last beacon at t=100ms):
    // tick emits MasterLost, but device stays locked & free-running!
    let ev = node.tick(1_200_000, |_| {});
    assert_eq!(
        ev,
        Some(NodeEvent::Clock(ClockEvent::MasterLost {
            master: ClockId {
                mac: ioc_mac,
                class: 1,
                priority: 3,
            },
        }))
    );
    assert!(node.is_clock_locked());

    // Controller starts failover: set_master(us) while not master -> 0x27 REFUSED
    let sm_us = make_ctrl_req(
        SVC_CLOCK,
        SVC_VER_CLOCK,
        OP_CLOCK_SET_MASTER,
        0x02,
        1,
        2,
        &clock_master_body(dev_mac, 1, 4, 48_000, 1),
    );
    let mut status = 0u32;
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &sm_us,
        },
        1_250_000,
        |tx| status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
    );
    assert_eq!(status, STATUS_REFUSED);

    // Controller promotes us: announce_master(us, 1, 2, 48000) -> OK, keeps timebase!
    let st_before = node.sample_time_now(1_260_000);
    let ann_us = make_ctrl_req(
        SVC_CLOCK,
        SVC_VER_CLOCK,
        OP_CLOCK_ANNOUNCE_MASTER,
        0x02,
        1,
        2,
        &clock_master_body(dev_mac, 1, 2, 48_000, 0),
    );
    let ev = node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &ann_us,
        },
        1_260_000,
        |tx| status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
    );
    assert_eq!(status, STATUS_OK);
    assert!(matches!(
        ev,
        Some(NodeEvent::Clock(ClockEvent::PromotedToMaster { .. }))
    ));
    assert!(node.is_clock_master());
    assert_eq!(node.sample_time_now(1_260_000), st_before); // seamless timebase

    // Immediate beacon emitted on next tick (with VLAN 0xE000), then every 100 ms
    let mut beacons = Vec::new();
    node.tick(1_260_000, |tx| {
        assert_eq!(tx.dst, Mac::BROADCAST);
        assert_eq!(tx.vlan_tci, Some(SYNC_VLAN_TCI));
        let b = SyncBeacon::decode_body(&tx.payload[HEADER_LEN..]).unwrap();
        beacons.push(b);
    });
    assert_eq!(beacons.len(), 1);
    assert_eq!(beacons[0].sample_rate, 48_000);
    assert_eq!(beacons[0].transition_state, 0);

    // No beacon at +50ms, yes at +100ms
    node.tick(1_310_000, |_| beacons.push(beacons[0]));
    assert_eq!(beacons.len(), 1);
    node.tick(1_360_000, |tx| {
        beacons.push(SyncBeacon::decode_body(&tx.payload[HEADER_LEN..]).unwrap());
    });
    assert_eq!(beacons.len(), 2);
    assert_eq!(
        beacons[1].sample_time.wrapping_sub(beacons[0].sample_time),
        4_800
    );

    // Master set_master(us): trans=0 -> OK (schedules switch trans=2); trans=2 -> OK;
    // after switch passes -> trans=1 -> set_master(us) returns 0x14 BUSY!
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &sm_us,
        },
        1_400_000,
        |tx| status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
    );
    assert_eq!(status, STATUS_OK);
    assert_eq!(node.clock().transition().0, 2);
    assert_eq!(node.clock().transition().1 & 511, 0);

    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &sm_us,
        },
        1_410_000,
        |tx| status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
    );
    assert_eq!(status, STATUS_OK);

    // Advance past 11264 samples (~235 ms) -> tick completes switch to trans=1
    node.tick(1_700_000, |_| {});
    assert_eq!(node.clock().transition(), (1, 1));

    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &sm_us,
        },
        1_710_000,
        |tx| status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
    );
    assert_eq!(status, STATUS_BUSY);

    // stream.activate_config: token 0 -> 0x25; real token -> OK + 512-aligned start, beacon trans=5
    let mut act_body = [0u8; 6];
    let act0 = make_ctrl_req(
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_ACTIVATE_CONFIG,
        0,
        1,
        2,
        &act_body,
    );
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &act0,
        },
        1_720_000,
        |tx| status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
    );
    assert_eq!(status, STATUS_SAME_CONFIG);

    let new_tok: u32 = 0xdead_beef;
    act_body[0..4].copy_from_slice(&new_tok.to_le_bytes());
    let act1 = make_ctrl_req(
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_ACTIVATE_CONFIG,
        0,
        1,
        2,
        &act_body,
    );
    let mut act_st = 0u32;
    let ev = node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &act1,
        },
        1_800_000,
        |tx| {
            status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap());
            act_st = u32::from_le_bytes(tx.payload[HEADER_LEN + 4..HEADER_LEN + 8].try_into().unwrap());
        },
    );
    assert_eq!(status, STATUS_OK);
    assert_eq!(act_st & 511, 0);
    assert_eq!(
        ev,
        Some(NodeEvent::ConfigActivated {
            token: new_tok,
            activation_sample_time: act_st,
        })
    );
    assert_eq!(node.clock().transition(), (5, act_st));

    // After activation time passes, running_token updates and transition clears to (0, 1)
    let ev = node.tick(2_100_000, |tx| {
        let b = SyncBeacon::decode_body(&tx.payload[HEADER_LEN..]).unwrap();
        assert_eq!(b.config_token, new_tok);
        assert_eq!(b.transition_state, 0);
    });
    assert_eq!(ev, Some(NodeEvent::ConfigRunning { token: new_tok }));

    // Master answers slave sync.unicast immediately with untagged sync.03 (t3 = t2 + 1) and deduplicates within 0.5s
    let mut ubuf = [0u8; 64];
    let ulen = encode_sync_unicast_payload(0x1234_5678, &mut ubuf).unwrap();
    let mut replies = Vec::new();
    node.handle_frame(
        &EthFrame {
            src: slave_mac,
            dst: dev_mac,
            vlan_tci: Some(SYNC_VLAN_TCI),
            payload: &ubuf[..ulen],
        },
        2_200_000,
        |tx| replies.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].0, slave_mac);
    assert_eq!(replies[0].1, None);
    let r_hdr = CommonHeader::decode(&replies[0].2).unwrap();
    assert_eq!(r_hdr.opcode, OP_SYNC_03);
    assert_eq!(r_hdr.msg_class, 0x09);
    let r_t1 = u32::from_le_bytes(replies[0].2[HEADER_LEN + 4..HEADER_LEN + 8].try_into().unwrap());
    let r_t2 = u32::from_le_bytes(replies[0].2[HEADER_LEN + 12..HEADER_LEN + 16].try_into().unwrap());
    let r_t3 = u32::from_le_bytes(replies[0].2[HEADER_LEN + 20..HEADER_LEN + 24].try_into().unwrap());
    assert_eq!(r_t1, 0x1234_5678);
    assert_eq!(r_t3, r_t2.wrapping_add(1));

    // Duplicate within 0.5 s suppressed
    node.handle_frame(
        &EthFrame {
            src: slave_mac,
            dst: dev_mac,
            vlan_tci: Some(SYNC_VLAN_TCI),
            payload: &ubuf[..ulen],
        },
        2_400_000,
        |tx| replies.push((tx.dst, tx.vlan_tci, tx.payload.to_vec())),
    );
    assert_eq!(replies.len(), 1);

    // Stand down when controller announces another master
    let ev = node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &ann_ioc,
        },
        2_500_000,
        |_| {},
    );
    assert!(matches!(
        ev,
        Some(NodeEvent::Clock(ClockEvent::StoodDown { .. }))
    ));
    assert!(!node.is_clock_master());
    assert_eq!(node.clock().sync_exchanges_left(), 10);

    // No master beacons emitted after stand-down
    let mut post_standdown = 0;
    node.tick(2_700_000, |_| post_standdown += 1);
    assert_eq!(post_standdown, 0);

    // Slave-only profile refuses announce_master(us) with 0x27
    hw.allow_master = false;
    node.init_in_place(NodeProfile::HardwareIo(hw), 0);
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &ann_us,
        },
        10_000,
        |tx| status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
    );
    assert_eq!(status, STATUS_REFUSED);
    assert!(!node.is_clock_master());
}

struct MockIocDevice {
    profile: HardwareProfile,
    prop_calls: usize,
}

impl SoundGridDevice for MockIocDevice {
    fn profile(&self) -> NodeProfile {
        NodeProfile::HardwareIo(self.profile)
    }

    fn handle_tunnel(
        &mut self,
        req: &TunnelRequest<'_>,
        _backend: &mut dyn IoControlBackend,
        reply: &mut [u8],
    ) -> TunnelResult {
        if req.property_id == 0x0b {
            self.prop_calls += 1;
            let n = req.data.len().min(reply.len());
            reply[..n].copy_from_slice(&req.data[..n]);
            return TunnelResult::Handled(n);
        }
        TunnelResult::Unhandled
    }
}

#[test]
fn ioc_profile_custom_property_handler_and_midi_owner_gate() {
    let mac = Mac::parse_str("00:1c:d1:00:00:01").unwrap();
    let ctrl = Mac::parse_str("02:00:00:00:00:02").unwrap();

    let mut ioc = test_hw_rack(mac);
    ioc.dedup_window_us = 0;
    let mut node = NodeCore::new(NodeProfile::HardwareIo(ioc), 0);

    // Service 6 midi.register (op=0x11) MUST reject with STATUS_NOT_OWNER (0x16) before claim!
    let reg_unclaimed = make_ctrl_req(SVC_MIDI, SVC_VER_MIDI, OP_MIDI_REGISTER, 0x06, 1, 2, &[]);
    let mut reg_status = 0u32;
    node.handle_frame(
        &EthFrame {
            src: ctrl,
            dst: mac,
            vlan_tci: None,
            payload: &reg_unclaimed,
        },
        500,
        |tx| {
            reg_status =
                u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap());
        },
    );
    assert_eq!(reg_status, STATUS_NOT_OWNER);

    // Claim device first, then midi.get_desc / midi.register / midi.unregister all return OK.
    let claim = make_ctrl_req(SVC_DEV, SVC_VER_DEV, OP_DEV_CLAIM, 0x01, 1, 2, &[]);
    node.handle_frame(
        &EthFrame {
            src: ctrl,
            dst: mac,
            vlan_tci: None,
            payload: &claim,
        },
        700,
        |_| {},
    );

    for op in [OP_MIDI_GET_DESC, OP_MIDI_REGISTER, OP_MIDI_UNREGISTER] {
        let req = make_ctrl_req(SVC_MIDI, SVC_VER_MIDI, op, 0x06, 1, 2, &[]);
        let mut ok = false;
        node.handle_frame(
            &EthFrame {
                src: ctrl,
                dst: mac,
                vlan_tci: None,
                payload: &req,
            },
            1_000,
            |tx| {
                assert_eq!(
                    u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
                    STATUS_OK
                );
                ok = true;
            },
        );
        assert!(ok);
    }

    // Tunnel flags=6 fallback echo MUST NOT overwrite flags=1 version (= 2).
    let fb_payload = [0, 0, 1, 3, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 1, 2];
    let mut fb_body = [0u8; 8 + 16];
    fb_body[0..4].copy_from_slice(&0x0cu32.to_le_bytes());
    fb_body[4..6].copy_from_slice(&16u16.to_le_bytes());
    fb_body[6..8].copy_from_slice(&TUNNEL_FLAG_FALLBACK_TABLE.to_le_bytes());
    fb_body[8..24].copy_from_slice(&fb_payload);
    let fb_req = make_ctrl_req(SVC_CLOCK, SVC_VER_CLOCK, OP_CLOCK_PROPERTY, 0x02, 1, 2, &fb_body);
    let mut got_fb = Vec::new();
    node.handle_frame(
        &EthFrame {
            src: ctrl,
            dst: mac,
            vlan_tci: None,
            payload: &fb_req,
        },
        1_200,
        |tx| got_fb = tx.payload[HEADER_LEN + 12..].to_vec(),
    );
    assert_eq!(got_fb, fb_payload);

    // Waves SPI codec roundtrip sanity check.
    let mut spi_wire = [0u8; 32];
    let n_var = waves_spi::encode_var(0x01, 0x8A, &[0x1B, 0x01, 0x01, 0x00], &mut spi_wire).unwrap();
    assert_eq!(n_var, 14);
    let mut dec_buf = [0u8; 16];
    let (hdr, cmd, plen) = waves_spi::decode_var(&spi_wire[..n_var], &mut dec_buf).unwrap();
    assert_eq!((hdr, cmd, plen), (0x01, 0x8A, 4));
    assert_eq!(&dec_buf[..4], &[0x1B, 0x01, 0x01, 0x00]);

    // IOC property 0x0b handled by SoundGridDevice; 0x0c falls back to built-in FPGA tunnel (= 2)
    let mut dev = MockIocDevice {
        profile: ioc,
        prop_calls: 0,
    };
    let mut io = NoopIoControl;

    let mut b0b = [0u8; 8 + 20];
    b0b[0..4].copy_from_slice(&0x0bu32.to_le_bytes());
    b0b[4..6].copy_from_slice(&20u16.to_le_bytes());
    b0b[6..8].copy_from_slice(&TUNNEL_FLAG_READ.to_le_bytes());
    b0b[8] = 0x03;
    b0b[27] = 0xab;
    let req_0b = make_ctrl_req(SVC_CLOCK, SVC_VER_CLOCK, OP_CLOCK_PROPERTY, 0x02, 1, 2, &b0b);
    let mut got_0b = Vec::new();
    node.handle_frame_for(
        &EthFrame {
            src: ctrl,
            dst: mac,
            vlan_tci: None,
            payload: &req_0b,
        },
        2_000,
        &mut dev,
        &mut io,
        |tx| got_0b = tx.payload[HEADER_LEN..].to_vec(),
    );
    assert_eq!(dev.prop_calls, 1);
    assert_eq!(u32::from_le_bytes(got_0b[0..4].try_into().unwrap()), STATUS_OK);
    assert_eq!(u16::from_le_bytes(got_0b[8..10].try_into().unwrap()), 20);
    assert_eq!(got_0b[12], 0x03);
    assert_eq!(got_0b[31], 0xab);

    // Fallback 0x0c flags=1 -> built-in u32 2
    let mut b0c = [0u8; 8];
    b0c[0..4].copy_from_slice(&0x0cu32.to_le_bytes());
    b0c[6..8].copy_from_slice(&TUNNEL_FLAG_READ.to_le_bytes());
    let req_0c = make_ctrl_req(SVC_CLOCK, SVC_VER_CLOCK, OP_CLOCK_PROPERTY, 0x02, 1, 2, &b0c);
    let mut got_0c = Vec::new();
    node.handle_frame_for(
        &EthFrame {
            src: ctrl,
            dst: mac,
            vlan_tci: None,
            payload: &req_0c,
        },
        3_000,
        &mut dev,
        &mut io,
        |tx| got_0c = tx.payload[HEADER_LEN..].to_vec(),
    );
    assert_eq!(u32::from_le_bytes(got_0c[0..4].try_into().unwrap()), STATUS_OK);
    assert_eq!(u16::from_le_bytes(got_0c[8..10].try_into().unwrap()), 4);
    assert_eq!(u32::from_le_bytes(got_0c[12..16].try_into().unwrap()), 2);

    // Unsupported flag (flags=8) on known FPGA endpoint 0x0c MUST return STATUS_TUNNEL_UNSUPPORTED (-7), len=0
    let mut bu = [0u8; 12];
    bu[0..4].copy_from_slice(&0x0cu32.to_le_bytes());
    bu[4..6].copy_from_slice(&4u16.to_le_bytes());
    bu[6..8].copy_from_slice(&TUNNEL_FLAG_WRITE.to_le_bytes());
    bu[8..12].copy_from_slice(&0xcafe_babeu32.to_le_bytes());
    let req_u = make_ctrl_req(SVC_CLOCK, SVC_VER_CLOCK, OP_CLOCK_PROPERTY, 0x02, 1, 2, &bu);
    let mut got_u = Vec::new();
    node.handle_frame_for(
        &EthFrame {
            src: ctrl,
            dst: mac,
            vlan_tci: None,
            payload: &req_u,
        },
        4_000,
        &mut dev,
        &mut io,
        |tx| got_u = tx.payload[HEADER_LEN..].to_vec(),
    );
    assert_eq!(
        u32::from_le_bytes(got_u[0..4].try_into().unwrap()),
        STATUS_TUNNEL_UNSUPPORTED
    );
    assert_eq!(u16::from_le_bytes(got_u[8..10].try_into().unwrap()), 0);

    // Unknown tunnel client prop_id=0x42 MUST return STATUS_TUNNEL_UNKNOWN_CLIENT (33), len=0
    let mut br = [0u8; 8];
    br[0..4].copy_from_slice(&0x42u32.to_le_bytes());
    br[6..8].copy_from_slice(&TUNNEL_FLAG_READ.to_le_bytes());
    let req_r = make_ctrl_req(SVC_CLOCK, SVC_VER_CLOCK, OP_CLOCK_PROPERTY, 0x02, 1, 2, &br);
    let mut got_r = Vec::new();
    node.handle_frame_for(
        &EthFrame {
            src: ctrl,
            dst: mac,
            vlan_tci: None,
            payload: &req_r,
        },
        4_500,
        &mut dev,
        &mut io,
        |tx| got_r = tx.payload[HEADER_LEN..].to_vec(),
    );
    assert_eq!(
        u32::from_le_bytes(got_r[0..4].try_into().unwrap()),
        STATUS_TUNNEL_UNKNOWN_CLIENT
    );
    assert_eq!(u16::from_le_bytes(got_r[8..10].try_into().unwrap()), 0);

    // IOC firmware reply is padded to 4 bytes
    let fw_req = make_ctrl_req(SVC_FW, SVC_VER_FW, OP_FW_GET_VERSION, 0x01, 1, 2, &[]);
    let mut fw_len = 0;
    node.handle_frame(
        &EthFrame {
            src: ctrl,
            dst: mac,
            vlan_tci: None,
            payload: &fw_req,
        },
        5_000,
        |tx| fw_len = tx.payload.len() - HEADER_LEN,
    );
    assert_eq!(fw_len % 4, 0);
}

#[test]
fn const_init_in_place_runtime_personality_switch_and_atomic_bad_config() {
    // Verify const construction compiles for static/Box placement without stack return
    const _STATIC_NODE_CHECK: NodeCore = NodeCore::new_unconfigured();
    const _STATIC_DRV_CHECK: DriverCore = DriverCore::new_unconfigured();

    let mac = Mac::parse_str("02:11:22:33:44:55").unwrap();
    let ctrl = Mac::parse_str("02:00:00:00:00:02").unwrap();
    let mut node = Box::new(NodeCore::new_unconfigured());

    // Start as SoftwareDriver
    let id = DriverIdentity::new(mac, "soundflex-box", "17.3.37.122", 16).unwrap();
    node.init_in_place(NodeProfile::SoftwareDriver(id), 0);
    assert!(node.profile().is_software_driver());
    assert_eq!(node.channels(), (16, 16));

    // Malformed set_config must not corrupt state and returns ConfigParseFailed
    let bad_sc = make_ctrl_req(
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_SET_CONFIG,
        0,
        1,
        2,
        &[0u8; 10],
    );
    let ev = node.handle_frame(
        &EthFrame {
            src: ctrl,
            dst: mac,
            vlan_tci: None,
            payload: &bad_sc,
        },
        10_000,
        |_| {},
    );
    assert_eq!(
        ev,
        Some(NodeEvent::ConfigParseFailed {
            err: ProtoError::TooShort
        })
    );
    assert!(node.active_config().is_none());

    // Switch same boxed NodeCore in-place to DiGiGrid D HardwareIo!
    node.init_in_place(NodeProfile::HardwareIo(test_hw_compact(mac)), 50_000);
    assert!(node.profile().is_hardware_io());
    assert_eq!(node.channels(), (4, 4));
    assert_eq!(node.owner(), None);

    // Presence now announces "DigiGridD"
    let p_req = make_ctrl_req(SVC_DEV, SVC_VER_DEV, OP_DEV_PRESENCE, 0x01, 7, 0x65787430, &[]);
    let mut name = Vec::new();
    node.handle_frame(
        &EthFrame {
            src: ctrl,
            dst: Mac::BROADCAST,
            vlan_tci: None,
            payload: &p_req,
        },
        60_000,
        |tx| name = tx.payload[34..43].to_vec(),
    );
    assert_eq!(name.as_slice(), b"DigiGridD");
}

#[test]
fn sample_conversion_helpers_and_align_up_edge_cases() {
    // align_up_512 including u32 wraparound
    assert_eq!(align_up_512(0), 0);
    assert_eq!(align_up_512(1), 512);
    assert_eq!(align_up_512(511), 512);
    assert_eq!(align_up_512(512), 512);
    assert_eq!(align_up_512(513), 1024);
    assert_eq!(align_up_512(0xffff_fe00), 0xffff_fe00);
    assert_eq!(align_up_512(0xffff_fe01), 0);
    assert_eq!(align_up_512(u32::MAX), 0);

    // f32 <-> i24
    assert_eq!(f32_to_i24(0.0), 0);
    assert_eq!(f32_to_i24(0.5), 1 << 22);
    assert_eq!(f32_to_i24(-0.5), -(1 << 22));
    assert_eq!(f32_to_i24(1.0), I24_MAX);
    assert_eq!(f32_to_i24(-1.0), I24_MIN);
    assert_eq!(f32_to_i24(2.5), I24_MAX);
    assert_eq!(f32_to_i24(-2.5), I24_MIN);
    assert_eq!(f32_to_i24(f32::NAN), 0);
    assert_eq!(f32_to_i24(f32::INFINITY), 0);
    assert_eq!(f32_to_i24(f32::NEG_INFINITY), 0);

    assert_eq!(i24_to_f32(0), 0.0);
    assert_eq!(i24_to_f32(I24_MIN), -1.0);
    assert_eq!(i24_to_f32(0x0080_0000), -1.0); // unsigned 24-bit bit 23 sign-extended
    assert!((i24_to_f32(I24_MAX) - (1.0 - 1.0 / 8_388_608.0)).abs() < 1e-7);

    // Packed 3-byte LE & BE + MSB-aligned 24-in-32
    for &v in &[-1.0f32, -0.5, -0.125, 0.0, 0.125, 0.5, 0.9999] {
        let le = f32_to_i24_le_bytes(v);
        assert!((i24_le_bytes_to_f32(le) - v).abs() < 1e-6);
        let be = f32_to_i24_be_bytes(v);
        assert!((i24_be_bytes_to_f32(be) - v).abs() < 1e-6);
        let msb = f32_to_i24_in_i32_msb(v);
        assert_eq!(msb & 0xff, 0);
        assert!((i24_in_i32_msb_to_f32(msb) - v).abs() < 1e-6);
    }

    // Slice batch i24 LE
    let src = [-1.0f32, 0.0, 0.5, f32::NAN];
    let mut packed = [0u8; 12];
    let mut decoded = [0.0f32; 4];
    assert_eq!(f32_slice_to_i24_le(&src, &mut packed), Some(12));
    assert_eq!(i24_le_to_f32_slice(&packed, &mut decoded), Some(4));
    assert_eq!(decoded, [-1.0, 0.0, 0.5, 0.0]);
    assert_eq!(i24_le_to_f32_slice(&packed[..11], &mut decoded), None);

    // f32 <-> i32
    assert_eq!(f32_to_i32(0.0), 0);
    assert_eq!(f32_to_i32(1.0), i32::MAX);
    assert_eq!(f32_to_i32(-1.0), i32::MIN);
    assert_eq!(f32_to_i32(10.0), i32::MAX);
    assert_eq!(f32_to_i32(-10.0), i32::MIN);
    assert_eq!(f32_to_i32(f32::NAN), 0);
    assert_eq!(i32_to_f32(i32::MIN), -1.0);
    assert_eq!(i32_to_f32(0), 0.0);
    assert!((i32_to_f32(i32::MAX) - 1.0).abs() < 1e-6);

    let mut s32 = [0i32; 4];
    let mut d32 = [0.0f32; 4];
    assert_eq!(f32_slice_to_i32(&src, &mut s32), Some(4));
    assert_eq!(i32_slice_to_f32(&s32, &mut d32), Some(4));
    assert_eq!(d32, [-1.0, 0.0, 0.5, 0.0]);

    // f32 <-> i16
    assert_eq!(f32_to_i16(0.0), 0);
    assert_eq!(f32_to_i16(1.0), i16::MAX);
    assert_eq!(f32_to_i16(-1.0), i16::MIN);
    assert_eq!(f32_to_i16(f32::NAN), 0);
    assert_eq!(f32_to_i16(f32::INFINITY), 0);
    assert_eq!(i16_to_f32(i16::MIN), -1.0);
    assert_eq!(i16_to_f32(16384), 0.5);

    let mut s16 = [0i16; 4];
    let mut d16 = [0.0f32; 4];
    assert_eq!(f32_slice_to_i16(&src, &mut s16), Some(4));
    assert_eq!(i16_slice_to_f32(&s16, &mut d16), Some(4));
    assert_eq!(d16, [-1.0, 0.0, 0.5, 0.0]);
}

struct LoopbackTransport {
    rx_queue: Vec<(Vec<u8>, u64)>,
    tx_log: Vec<Vec<u8>>,
}

impl FrameTransport for LoopbackTransport {
    type Error = ();

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), Self::Error> {
        self.tx_log.push(frame.to_vec());
        Ok(())
    }

    fn recv_frame(&mut self, buf: &mut [u8]) -> Result<Option<(usize, u64)>, Self::Error> {
        if self.rx_queue.is_empty() {
            return Ok(None);
        }
        let (frame, ts) = self.rx_queue.remove(0);
        let n = frame.len().min(buf.len());
        buf[..n].copy_from_slice(&frame[..n]);
        Ok(Some((n, ts)))
    }
}

#[test]
fn frame_transport_drives_node_core_cleanly() {
    let dev_mac = Mac::parse_str("00:1c:d1:fd:00:05").unwrap();
    let ctrl_mac = Mac::parse_str("02:00:00:00:00:02").unwrap();
    let mut node = NodeCore::new(NodeProfile::HardwareIo(test_hw_compact(dev_mac)), 0);

    let req = make_ctrl_req(SVC_DEV, SVC_VER_DEV, OP_DEV_PRESENCE, 0x01, 5, 0x65787430, &[]);
    let mut eth_in = [0u8; 128];
    let elen = encode_eth_frame(ctrl_mac, Mac::BROADCAST, None, &req, &mut eth_in).unwrap();

    let mut transport = LoopbackTransport {
        rx_queue: vec![(eth_in[..elen].to_vec(), 1234)],
        tx_log: Vec::new(),
    };
    let mut rx_buf = [0u8; 1600];
    let mut tx_buf = [0u8; 1600];

    let (n, ts) = transport.recv_frame(&mut rx_buf).unwrap().unwrap();
    let eth = parse_eth_frame(&rx_buf[..n]).unwrap();
    node.handle_frame(&eth, ts, |tx| {
        let wlen = tx.encode_eth(dev_mac, &mut tx_buf).unwrap();
        transport.send_frame(&tx_buf[..wlen]).unwrap();
    });

    assert_eq!(transport.tx_log.len(), 1);
    let reply_eth = parse_eth_frame(&transport.tx_log[0]).unwrap();
    assert_eq!(reply_eth.src, dev_mac);
    assert_eq!(reply_eth.dst, ctrl_mac);
    assert_eq!(&reply_eth.payload[34..43], b"DigiGridD");
}

#[test]
fn multi_io_clock_handover_sticky_w8_w9_and_sync03_cookie() {
    let dev_mac = Mac::parse_str("00:1c:d1:fd:00:06").unwrap();
    let other_mac = Mac::parse_str("00:1c:d1:01:28:b2").unwrap();
    let ctrl_mac = Mac::parse_str("58:47:ca:7e:b9:9b").unwrap();
    let sgs_mac = Mac::parse_str("02:00:00:00:00:03").unwrap();
    let host_mac = Mac::parse_str("02:00:00:00:00:04").unwrap();

    let mut hw = test_hw_compact(dev_mac);
    hw.dedup_window_us = 0;
    let mut node = NodeCore::new(NodeProfile::HardwareIo(hw), 0);

    // 1. Promotion: sticky=1 on first two beacons (0 thereafter), idle transition (0, 1).
    let ann_self = make_ctrl_req(
        SVC_CLOCK,
        SVC_VER_CLOCK,
        OP_CLOCK_ANNOUNCE_MASTER,
        0x02,
        1,
        2,
        &clock_master_body(dev_mac, 1, 2, 48_000, 1),
    );
    let mut status = 0xFFFF_FFFFu32;
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &ann_self,
        },
        100_000,
        |tx| status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
    );
    assert_eq!(status, STATUS_OK);
    assert!(node.is_clock_master());

    let mut beacons = Vec::new();
    for i in 0..3u64 {
        node.tick(100_000 + i * 100_000, |tx| {
            beacons.push(SyncBeacon::decode_body(&tx.payload[HEADER_LEN..]).unwrap());
        });
    }
    assert_eq!(beacons.len(), 3);
    assert_eq!((beacons[0].sticky, beacons[1].sticky, beacons[2].sticky), (1, 1, 0));
    assert_eq!((beacons[0].transition_state, beacons[0].transition_value), (0, 1));
    assert_eq!((beacons[0].next_token, beacons[0].activation_at), (0, 1));

    // 2. sync.03 echoes (cookie_a, cookie_b) from sync.unicast.
    let mut ubuf = [0u8; 64];
    let uhdr = CommonHeader {
        proto_version: PROTO_VERSION,
        context_id: 3,
        service_version: SVC_VER_SYNC,
        src_port: SVC_SYNC,
        dst_port: SVC_SYNC,
        opcode: OP_SYNC_UNICAST,
        msg_class: 0x09,
        reserved: 0,
        cookie_a: 0xCAFE_BABE,
        cookie_b: 0x1234_5678,
    };
    uhdr.encode(&mut ubuf[..HEADER_LEN]).unwrap();
    ubuf[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&0x0010_0000u32.to_le_bytes());
    let mut sync_rep = Vec::new();
    node.handle_frame(
        &EthFrame {
            src: other_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &ubuf[..HEADER_LEN + 20],
        },
        320_000,
        |tx| sync_rep.push(tx.payload.to_vec()),
    );
    assert_eq!(sync_rep.len(), 1);
    let r_hdr = CommonHeader::decode(&sync_rep[0]).unwrap();
    assert_eq!(r_hdr.opcode, OP_SYNC_03);
    assert_eq!(r_hdr.cookie_a, 0xCAFE_BABE);
    assert_eq!(r_hdr.cookie_b, 0x1234_5678);

    // 3. stream.activate_config advertises w8/w9 and clears them after activation.
    let new_tok = 0xBEEF_A122u32;
    let mut act_body = [0u8; 6];
    act_body[0..4].copy_from_slice(&new_tok.to_le_bytes());
    let act_req = make_ctrl_req(
        SVC_STREAM,
        SVC_VER_STREAM,
        OP_STREAM_ACTIVATE_CONFIG,
        0,
        1,
        2,
        &act_body,
    );
    let mut act_at = 0u32;
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &act_req,
        },
        350_000,
        |tx| {
            status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap());
            act_at = u32::from_le_bytes(tx.payload[HEADER_LEN + 4..HEADER_LEN + 8].try_into().unwrap());
        },
    );
    assert_eq!(status, STATUS_OK);
    let mut act_beacon = None;
    node.tick(400_000, |tx| {
        act_beacon = SyncBeacon::decode_body(&tx.payload[HEADER_LEN..]);
    });
    let ab = act_beacon.expect("master emits beacon while activation pending");
    assert_eq!(ab.config_token, 0);
    assert_eq!(ab.next_token, new_tok);
    assert_eq!(ab.activation_at, act_at);
    assert_eq!(ab.transition_state, 5);
    assert_eq!(ab.transition_value, act_at);

    let mut post_beacon = None;
    node.tick(700_000, |tx| {
        post_beacon = SyncBeacon::decode_body(&tx.payload[HEADER_LEN..]);
    });
    let pb = post_beacon.expect("post-activation beacon");
    assert_eq!(pb.config_token, new_tok);
    assert_eq!(pb.next_token, 0);
    assert_eq!(pb.activation_at, 1);
    assert_eq!((pb.transition_state, pb.transition_value), (0, 1));

    // 4. Master handover: set_master(other) transitions 2 -> 1 while staying master;
    //    announce_master(other) stands down.
    let sm_other = make_ctrl_req(
        SVC_CLOCK,
        SVC_VER_CLOCK,
        OP_CLOCK_SET_MASTER,
        0x02,
        1,
        2,
        &clock_master_body(other_mac, 1, 4, 0, 0),
    );
    let ev = node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &sm_other,
        },
        750_000,
        |tx| status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
    );
    assert_eq!(status, STATUS_OK);
    assert_eq!(ev, None);
    assert!(node.is_clock_master(), "must remain master until announce_master(other)");
    assert_eq!(node.clock().transition().0, 2);

    let mut ho_beacon = None;
    node.tick(800_000, |tx| {
        ho_beacon = SyncBeacon::decode_body(&tx.payload[HEADER_LEN..]);
    });
    assert_eq!(ho_beacon.unwrap().transition_state, 2);
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &sm_other,
        },
        810_000,
        |tx| status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
    );
    assert_eq!(status, STATUS_OK);
    assert!(node.is_clock_master());

    node.tick(1_100_000, |_| {});
    assert_eq!(node.clock().transition(), (1, 1));
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &sm_other,
        },
        1_110_000,
        |tx| status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
    );
    assert_eq!(status, STATUS_BUSY);
    assert!(node.is_clock_master());

    let ann_other = make_ctrl_req(
        SVC_CLOCK,
        SVC_VER_CLOCK,
        OP_CLOCK_ANNOUNCE_MASTER,
        0x02,
        1,
        2,
        &clock_master_body(other_mac, 1, 3, 48_000, 0),
    );
    let ev = node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &ann_other,
        },
        1_120_000,
        |tx| status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
    );
    assert_eq!(status, STATUS_OK);
    assert!(matches!(ev, Some(NodeEvent::Clock(ClockEvent::StoodDown { .. }))));
    assert!(!node.is_clock_master());

    // 5. Slave activation follows master beacon w8/w9 rather than activating on old-token beacons.
    let tok2 = 0x30A0_163Fu32;
    let sc = build_hw_set_config(tok2, 48_000, other_mac, sgs_mac, host_mac);
    let sc_req = make_ctrl_req(SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 0, 1, 2, &sc);
    node.handle_frame(
        &EthFrame {
            src: ctrl_mac,
            dst: dev_mac,
            vlan_tci: None,
            payload: &sc_req,
        },
        1_200_000,
        |_| {},
    );
    assert_ne!(node.activation().map(|(t, _)| t), Some(tok2));

    let mut bbuf = [0u8; 96];
    let blen = encode_sync_beacon_payload(
        &SyncBeacon {
            sample_time: 100_000,
            sample_rate: 48_000,
            config_token: new_tok,
            ..SyncBeacon::default()
        },
        &mut bbuf,
    )
    .unwrap();
    node.handle_frame(
        &EthFrame {
            src: other_mac,
            dst: Mac::BROADCAST,
            vlan_tci: None,
            payload: &bbuf[..blen],
        },
        1_300_000,
        |_| {},
    );
    assert_ne!(node.running_token(), tok2);
    assert_ne!(node.activation().map(|(t, _)| t), Some(tok2));

    let exact_at = 120_832u32;
    let blen = encode_sync_beacon_payload(
        &SyncBeacon {
            sample_time: 110_000,
            sample_rate: 48_000,
            config_token: new_tok,
            next_token: tok2,
            activation_at: exact_at,
            transition_state: 5,
            transition_value: exact_at,
            ..SyncBeacon::default()
        },
        &mut bbuf,
    )
    .unwrap();
    node.handle_frame(
        &EthFrame {
            src: other_mac,
            dst: Mac::BROADCAST,
            vlan_tci: None,
            payload: &bbuf[..blen],
        },
        1_400_000,
        |_| {},
    );
    assert_eq!(node.activation(), Some((tok2, exact_at)));
}

// Both storage policies must be usable in the same binary, including when Cargo
// unifies the compact feature from a different dependency.
#[cfg(feature = "compact")]
mod compact {
    use super::*;
    use core::mem::size_of;
    use soundflex_protocol::control::{CompactConfig, StreamConfig};
    use soundflex_protocol::node::CompactNodeCore;

    fn body(token: u32, tx: u16, rx: u16, channels: u16) -> Vec<u8> {
        let mut b = build_hw_set_config(token, 48_000, Mac::ZERO, Mac::ZERO, Mac::ZERO);
        b.truncate(40);
        let mut word = |v: u16| b.extend_from_slice(&v.to_le_bytes());
        word(tx);
        word(rx);
        for i in 0..tx {
            for v in [2, 4, 6, i, i + 9, 4, 8, 32, 0, channels] {
                word(v);
            }
            for k in 0..channels {
                word(0x8000 + i * 64 + k);
            }
            if channels % 2 == 1 {
                word(0);
            }
        }
        for i in 0..rx {
            let latency = if i % 2 == 0 { 48 } else { ROUTED_RX_FLAGS };
            for v in [2, 4, 6, i, 4, 8, latency, channels] {
                word(v);
            }
            for k in 0..channels {
                word(0x0f00 + k);
                word(0x2000 + i * 64 + k);
            }
        }
        b
    }

    #[test]
    fn identical_frames_and_tables_with_both_storage_policies() {
        assert!(size_of::<CompactConfig>() <= 1792);
        assert!(size_of::<NodeCore>() > size_of::<CompactNodeCore>() + 10_000);
        let mac = Mac([2, 0, 0, 0, 0, 1]);
        let src = Mac([2, 0, 0, 0, 0, 2]);
        for profile in [
            NodeProfile::HardwareIo(test_hw_rack(mac)),
            NodeProfile::SoftwareDriver(DriverIdentity::new(mac, "driver", "1.0", 16).unwrap()),
        ] {
            let mut full = NodeCore::new(profile.clone(), 0);
            let mut small = CompactNodeCore::new(profile, 0);
            let mut now = 0;
            for (token, tx, rx, n) in [
                (1, 1, 13, 3),
                (2, 32, 32, 1),
                (3, 1, 1, 64),
                (4, 0, 32, 0),
                (5, 1, 1, 0),
            ] {
                let mut config = body(token, tx, rx, n);
                for (op, data) in [
                    (OP_STREAM_SET_CONFIG, config.as_slice()),
                    (OP_STREAM_GET_TX_TABLE, &[0, 0, 32, 0][..]),
                    (OP_STREAM_GET_RX_TABLE, &[0, 0, 32, 0][..]),
                    (OP_STREAM_GET_RX_TABLE, &[1, 0, 3, 0][..]),
                    (OP_STREAM_GET_RX_STATUS, &[0, 0, 16, 0][..]),
                    (OP_STREAM_SET_CONFIG, &config[..config.len() - 1]),
                ] {
                    now += 10_000;
                    let payload = make_ctrl_req(SVC_STREAM, SVC_VER_STREAM, op, 0, 1, 2, data);
                    let frame = EthFrame {
                        src,
                        dst: mac,
                        vlan_tci: None,
                        payload: &payload,
                    };
                    let mut a = Vec::new();
                    let mut b = Vec::new();
                    let ea = full.handle_frame(&frame, now, |f| {
                        a.push((f.dst, f.vlan_tci, f.payload.to_vec()))
                    });
                    let eb = small.handle_frame(&frame, now, |f| {
                        b.push((f.dst, f.vlan_tci, f.payload.to_vec()))
                    });
                    assert_eq!(ea, eb);
                    assert_eq!(a, b);
                    assert!(!a.is_empty());
                }
                config.fill(0xff);
                let a: &StreamConfig = full.active_config().unwrap();
                let b = small.active_config().unwrap();
                assert_eq!(b.token(), token);
                assert_eq!(a.token, b.token());
                assert_eq!(a.sample_rate, b.sample_rate());
                assert_eq!(a.hw_listed_rx_count(), b.hw_listed_rx_count());
                assert!(b.tx_streams().eq(a.tx_streams().iter().copied()));
                assert!(b.rx_streams().eq(a.rx_streams().iter().copied()));
            }
            // Only the compact node has a single-frame limit. Failed loads keep the old map.
            let big = body(6, 32, 32, 4);
            let payload = make_ctrl_req(
                SVC_STREAM,
                SVC_VER_STREAM,
                OP_STREAM_SET_CONFIG,
                0,
                1,
                2,
                &big,
            );
            let frame = EthFrame {
                src,
                dst: mac,
                vlan_tci: None,
                payload: &payload,
            };
            full.handle_frame(&frame, now + 10_000, |_| {});
            assert_eq!(full.active_config().unwrap().token, 6);
            assert!(matches!(
                small.handle_frame(&frame, now + 10_000, |_| {}),
                Some(NodeEvent::ConfigParseFailed {
                    err: ProtoError::BufferTooSmall
                })
            ));
            assert_eq!(small.active_config().unwrap().token(), 5);
        }
    }
}
