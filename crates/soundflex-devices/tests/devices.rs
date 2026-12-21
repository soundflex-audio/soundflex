use soundflex_devices::{digigrid, driver, dspro, musictribe, tactus, yamaha, AnyDevice};
use soundflex_protocol::control::encode_stream_caps;
use soundflex_protocol::device::SoundGridDevice;
use soundflex_protocol::eth::{EthFrame, Mac};
use soundflex_protocol::header::{
    CommonHeader, DEV_PORT_BASE, HEADER_LEN, OP_CLOCK_GET_STATUS, OP_CLOCK_PROPERTY, OP_DEV_CLAIM,
    OP_DEV_LED_SET,
    OP_FW_GET_VERSION, OP_MIDI_REGISTER, OP_STREAM_GET_CAPS, PROTO_VERSION, STATUS_NOT_OWNER,
    STATUS_OK, STATUS_TUNNEL_UNSUPPORTED, SVC_CLOCK, SVC_DEV, SVC_FW, SVC_MIDI, SVC_STREAM,
    SVC_VER_CLOCK, SVC_VER_DEV, SVC_VER_FW, SVC_VER_MIDI, SVC_VER_STREAM,
};
use soundflex_protocol::node::NodeCore;
use soundflex_protocol::tunnel::{
    waves_spi, IoControlBackend, IoControlCommand, OutputHeadroom, TUNNEL_FLAG_FALLBACK_TABLE,
    TUNNEL_FLAG_METER, TUNNEL_FLAG_READ, TUNNEL_FLAG_WRITE,
};

const DEV_MAC: Mac = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]);
const CTRL_MAC: Mac = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);

struct TestIoControl<const IN: usize, const OUT: usize> {
    preamp_gain_tenth_db: [i16; IN],
    phantom_48v: [bool; IN],
    output_headroom: [OutputHeadroom; OUT],
    input_meters: [u32; IN],
    output_meters: [u32; OUT],
    identify_led: bool,
}

impl<const IN: usize, const OUT: usize> TestIoControl<IN, OUT> {
    const fn new(default_headroom: OutputHeadroom) -> Self {
        Self {
            preamp_gain_tenth_db: [0; IN],
            phantom_48v: [false; IN],
            output_headroom: [default_headroom; OUT],
            input_meters: [0; IN],
            output_meters: [0; OUT],
            identify_led: false,
        }
    }
}

impl<const IN: usize, const OUT: usize> IoControlBackend for TestIoControl<IN, OUT> {
    fn on_command(&mut self, cmd: IoControlCommand) {
        match cmd {
            IoControlCommand::SetPreampGain { ch, tenth_db } => {
                if let Some(slot) = self.preamp_gain_tenth_db.get_mut(usize::from(ch)) {
                    *slot = tenth_db;
                }
            }
            IoControlCommand::SetPhantom48v { ch, on } => {
                if let Some(slot) = self.phantom_48v.get_mut(usize::from(ch)) {
                    *slot = on;
                }
            }
            IoControlCommand::SetOutputHeadroom { ch, headroom } => {
                if let Some(slot) = self.output_headroom.get_mut(usize::from(ch)) {
                    *slot = headroom;
                }
            }
            IoControlCommand::SetIdentifyLed { blink } => {
                self.identify_led = blink;
            }
            _ => {}
        }
    }

    fn input_meter_24bit(&self, ch: usize) -> u32 {
        self.input_meters.get(ch).copied().unwrap_or(0)
    }

    fn output_meter_24bit(&self, slot: usize) -> u32 {
        self.output_meters.get(slot).copied().unwrap_or(0)
    }
}

fn encode_tactus_gain(hw_ch: u8, gain_db: i8) -> [u8; tactus::TACTUS_MCU_FRAME_LEN] {
    let s = (18 - i16::from(gain_db)).to_be_bytes();
    let mut f = [
        tactus::TACTUS_MCU_SOF,
        tactus::TACTUS_CMD_PREAMP_GAIN,
        hw_ch,
        s[0],
        s[1],
        0,
        0,
        0,
        0,
        0,
    ];
    f[9] = tactus::checksum(&f);
    f
}

fn encode_tactus_phantom(hw_ch: u8, on: bool) -> [u8; tactus::TACTUS_MCU_FRAME_LEN] {
    let mut f = [
        tactus::TACTUS_MCU_SOF,
        tactus::TACTUS_CMD_PHANTOM_48V,
        hw_ch,
        0,
        u8::from(on),
        0,
        0,
        0,
        0,
        0,
    ];
    f[9] = tactus::checksum(&f);
    f
}

fn encode_tactus_headroom(hw_ch: u8, dbu: u8) -> [u8; tactus::TACTUS_MCU_FRAME_LEN] {
    let mut f = [
        tactus::TACTUS_MCU_SOF,
        tactus::TACTUS_CMD_OUTPUT_HEADROOM,
        hw_ch,
        0,
        dbu,
        0,
        0,
        0,
        0,
        0,
    ];
    f[9] = tactus::checksum(&f);
    f
}

fn encode_spi_fixed(cmd: u8, data: &[u8], out: &mut [u8]) -> usize {
    let total = data.len() * 2 + 4;
    out[0] = waves_spi::SYNC_SOF;
    out[1] = cmd;
    let mut sum = cmd;
    for (idx, &b) in data.iter().enumerate() {
        let off = 2 + idx * 2;
        out[off] = waves_spi::SYNC_CONT;
        out[off + 1] = b;
        sum = sum.wrapping_add(b);
    }
    out[total - 2] = waves_spi::SYNC_CONT;
    out[total - 1] = sum;
    total
}

fn make_ctrl_req(svc: u16, svc_ver: u16, op: u8, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; HEADER_LEN + body.len()];
    let hdr = CommonHeader {
        proto_version: PROTO_VERSION,
        context_id: 1,
        service_version: svc_ver,
        src_port: svc,
        dst_port: DEV_PORT_BASE + svc,
        opcode: op,
        msg_class: 0x01,
        reserved: 0,
        cookie_a: seq,
        cookie_b: 0x1122_3344,
    };
    hdr.encode(&mut out[..HEADER_LEN]).unwrap();
    out[HEADER_LEN..].copy_from_slice(body);
    out
}

fn send_tunnel_raw<D: SoundGridDevice, B: IoControlBackend>(
    node: &mut NodeCore,
    dev: &mut D,
    io: &mut B,
    ts: u64,
    pid: u32,
    flags: u16,
    req_data: &[u8],
) -> (u32, Vec<u8>) {
    let mut body = Vec::with_capacity(8 + req_data.len());
    body.extend_from_slice(&pid.to_le_bytes());
    body.extend_from_slice(&(req_data.len() as u16).to_le_bytes());
    body.extend_from_slice(&flags.to_le_bytes());
    body.extend_from_slice(req_data);
    let wire = make_ctrl_req(SVC_CLOCK, SVC_VER_CLOCK, OP_CLOCK_PROPERTY, ts as u32, &body);
    let mut reply = Vec::new();
    node.handle_frame_for(
        &EthFrame {
            src: CTRL_MAC,
            dst: DEV_MAC,
            vlan_tci: None,
            payload: &wire,
        },
        ts,
        dev,
        io,
        |tx| reply = tx.payload[HEADER_LEN..].to_vec(),
    );
    assert!(reply.len() >= 12);
    let status = u32::from_le_bytes(reply[0..4].try_into().unwrap());
    assert_eq!(u32::from_le_bytes(reply[4..8].try_into().unwrap()), pid);
    let rlen = u16::from_le_bytes(reply[8..10].try_into().unwrap()) as usize;
    assert_eq!(u16::from_le_bytes(reply[10..12].try_into().unwrap()), flags);
    assert_eq!(reply.len(), 12 + rlen);
    (status, reply[12..].to_vec())
}

fn send_tunnel<D: SoundGridDevice, B: IoControlBackend>(
    node: &mut NodeCore,
    dev: &mut D,
    io: &mut B,
    ts: u64,
    pid: u32,
    flags: u16,
    req_data: &[u8],
) -> Vec<u8> {
    let (status, payload) = send_tunnel_raw(node, dev, io, ts, pid, flags, req_data);
    assert_eq!(status, STATUS_OK);
    payload
}

fn decode_caps_rates(caps_body: &[u8]) -> Vec<(u32, u16, u16)> {
    let count = u16::from_le_bytes(caps_body[34..36].try_into().unwrap()) as usize;
    let mut rows = Vec::with_capacity(count);
    for i in 0..count {
        let off = 36 + i * 16;
        let rate = u32::from_le_bytes(caps_body[off + 4..off + 8].try_into().unwrap());
        let rx = u16::from_le_bytes(caps_body[off + 10..off + 12].try_into().unwrap());
        let tx = u16::from_le_bytes(caps_body[off + 14..off + 16].try_into().unwrap());
        rows.push((rate, rx, tx));
    }
    rows
}

#[test]
fn yamaha_wsg_hy128_py64_my16_caps_and_tunnel_isolation() {
    let mut hy = yamaha::hy128(DEV_MAC);
    let mut node = NodeCore::simulate(&hy, 0);
    let mut io = TestIoControl::<4, 4>::new(OutputHeadroom::ProLine);

    let caps_req = make_ctrl_req(SVC_STREAM, SVC_VER_STREAM, OP_STREAM_GET_CAPS, 1, &[]);
    let mut caps_body = Vec::new();
    node.handle_frame_for(
        &EthFrame { src: CTRL_MAC, dst: DEV_MAC, vlan_tci: None, payload: &caps_req },
        100,
        &mut hy,
        &mut io,
        |tx| caps_body = tx.payload[HEADER_LEN..].to_vec(),
    );
    assert_eq!(
        decode_caps_rates(&caps_body),
        vec![(44_100, 128, 128), (48_000, 128, 128), (88_200, 128, 128), (96_000, 128, 128)]
    );

    // flags=1 returns 1, flags=6 echoes 12B fallback table, flags=1 STILL returns 1 afterward!
    let v1 = send_tunnel(&mut node, &mut hy, &mut io, 10_000, 20, TUNNEL_FLAG_READ, &[]);
    assert_eq!(v1, [1, 0, 0, 0]);
    let fb = [0, 0, 1, 3, 0, 0, 1, 0, 0, 0, 1, 2];
    let fb_rep = send_tunnel(&mut node, &mut hy, &mut io, 20_000, 20, TUNNEL_FLAG_FALLBACK_TABLE, &fb);
    assert_eq!(fb_rep, fb);
    let v1_after = send_tunnel(&mut node, &mut hy, &mut io, 30_000, 20, TUNNEL_FLAG_READ, &[]);
    assert_eq!(v1_after, [1, 0, 0, 0]);

    // Unsupported flags=8 on prop_id=20 MUST return STATUS_TUNNEL_UNSUPPORTED (-7), len=0
    let (st, data) = send_tunnel_raw(&mut node, &mut hy, &mut io, 40_000, 20, TUNNEL_FLAG_WRITE, &[1, 2, 3, 4]);
    assert_eq!(st, STATUS_TUNNEL_UNSUPPORTED);
    assert!(data.is_empty());

    // MY16 v3 halves channels at 88.2/96 kHz
    let my16 = yamaha::my16(DEV_MAC).hardware_profile().unwrap();
    let mut buf = [0u8; 256];
    let n = encode_stream_caps(&my16.caps, my16.rx_channels, my16.tx_channels, &mut buf).unwrap();
    assert_eq!(
        decode_caps_rates(&buf[..n]),
        vec![(44_100, 16, 16), (48_000, 16, 16), (88_200, 8, 8), (96_000, 8, 8)]
    );
}

#[test]
fn musictribe_dn32_and_wing_match_live_capture_and_wfi() {
    let mut dn32 = musictribe::dn32_wsg(DEV_MAC);
    dn32.hardware_profile_mut().unwrap().dedup_window_us = 0;
    let mut node = NodeCore::simulate(&dn32, 0);
    let mut io = TestIoControl::<4, 4>::new(OutputHeadroom::ProLine);

    // firmware.get_version matches live DN32-WSG-1 capture
    let fw_req = make_ctrl_req(SVC_FW, SVC_VER_FW, OP_FW_GET_VERSION, 1, &[]);
    let mut fw_body = Vec::new();
    node.handle_frame_for(
        &EthFrame { src: CTRL_MAC, dst: DEV_MAC, vlan_tci: None, payload: &fw_req },
        100,
        &mut dn32,
        &mut io,
        |tx| fw_body = tx.payload[HEADER_LEN..].to_vec(),
    );
    assert_eq!(fw_body.len(), 68);
    assert_eq!(&fw_body[4..8], &[1, 13, 4, 1]);
    assert_eq!(&fw_body[8..12], &[17, 34, 26, 0]);
    assert_eq!(u16::from_le_bytes([fw_body[16], fw_body[17]]), 11);
    assert_eq!(u16::from_le_bytes([fw_body[18], fw_body[19]]), 1);

    // Four-rate caps: 32x32 @ 44.1/48k, 0x0 @ 88.2/96k
    let caps_req = make_ctrl_req(SVC_STREAM, SVC_VER_STREAM, OP_STREAM_GET_CAPS, 2, &[]);
    let mut caps_body = Vec::new();
    node.handle_frame_for(
        &EthFrame { src: CTRL_MAC, dst: DEV_MAC, vlan_tci: None, payload: &caps_req },
        200,
        &mut dn32,
        &mut io,
        |tx| caps_body = tx.payload[HEADER_LEN..].to_vec(),
    );
    assert_eq!(
        decode_caps_rates(&caps_body),
        vec![(44_100, 32, 32), (48_000, 32, 32), (88_200, 0, 0), (96_000, 0, 0)]
    );

    // Unclaimed midi.register (Service 6 op=0x11) MUST return 0x16 NOT_OWNER
    let midi_reg = make_ctrl_req(SVC_MIDI, SVC_VER_MIDI, OP_MIDI_REGISTER, 3, &[]);
    let mut status = 0u32;
    node.handle_frame_for(
        &EthFrame { src: CTRL_MAC, dst: DEV_MAC, vlan_tci: None, payload: &midi_reg },
        300,
        &mut dn32,
        &mut io,
        |tx| status = u32::from_le_bytes(tx.payload[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()),
    );
    assert_eq!(status, STATUS_NOT_OWNER);

    // Tunnel 0x2c flags=6 echo must not overwrite flags=1
    let fb = [0, 0, 1, 3, 0, 0, 1, 0, 0, 0, 1, 2];
    assert_eq!(
        send_tunnel(&mut node, &mut dn32, &mut io, 400, 0x2c, TUNNEL_FLAG_FALLBACK_TABLE, &fb),
        fb
    );
    assert_eq!(
        send_tunnel(&mut node, &mut dn32, &mut io, 500, 0x2c, TUNNEL_FLAG_READ, &[]),
        [1, 0, 0, 0]
    );

    // Wing v2: 64x64 @ 44.1/48k, 0x0 @ 88.2/96k, 7 services (no Service 6)
    let wing = musictribe::wing_v2(DEV_MAC).hardware_profile().unwrap();
    assert!(!wing.has_service(SVC_MIDI));
    let mut buf = [0u8; 256];
    let n = encode_stream_caps(&wing.caps, wing.rx_channels, wing.tx_channels, &mut buf).unwrap();
    assert_eq!(
        decode_caps_rates(&buf[..n]),
        vec![(44_100, 64, 64), (48_000, 64, 64), (88_200, 0, 0), (96_000, 0, 0)]
    );
}

#[test]
fn tactus_stage_matches_pv_sb_wfi_and_translates_to_io_backend() {
    let mut stage = tactus::stage(DEV_MAC);
    stage.hardware_profile_mut().dedup_window_us = 0;
    let mut node = NodeCore::simulate(&stage, 0);
    let mut io = TestIoControl::<32, 23>::new(OutputHeadroom::Plus18Dbu);
    io.input_meters[0] = 0x0012_3456;
    io.input_meters[4] = 0x00AA_BBCC;
    io.output_meters[1] = 0x0001_0203;
    io.output_meters[22] = 0x0065_4321;

    // 1. Caps: ALL 4 rates report rx=22, tx=32
    let caps_req = make_ctrl_req(SVC_STREAM, SVC_VER_STREAM, OP_STREAM_GET_CAPS, 1, &[]);
    let mut caps_body = Vec::new();
    node.handle_frame_for(
        &EthFrame { src: CTRL_MAC, dst: DEV_MAC, vlan_tci: None, payload: &caps_req },
        100,
        &mut stage,
        &mut io,
        |tx| caps_body = tx.payload[HEADER_LEN..].to_vec(),
    );
    assert_eq!(
        decode_caps_rates(&caps_body),
        vec![(44_100, 22, 32), (48_000, 22, 32), (88_200, 22, 32), (96_000, 22, 32)]
    );

    // 2. Exact Blackfin version reply: 55 FF 00 02 00 1B 00 01 01 1E
    let ver_q = [0x55, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0xFF];
    assert_eq!(
        send_tunnel(&mut node, &mut stage, &mut io, 200, 1, TUNNEL_FLAG_READ, &ver_q),
        [0x55, 0xFF, 0x00, 0x02, 0x00, 0x1B, 0x00, 0x01, 0x01, 0x1E]
    );

    // 3. Gain -8 dB on ch 1 (0-based 0) and +60 dB on ch 32 (0-based 31)
    let g_min = encode_tactus_gain(1, -8);
    assert_eq!(
        send_tunnel(&mut node, &mut stage, &mut io, 300, 1, TUNNEL_FLAG_READ, &g_min),
        g_min
    );
    let g_max = encode_tactus_gain(32, 60);
    assert_eq!(
        send_tunnel(&mut node, &mut stage, &mut io, 400, 1, TUNNEL_FLAG_READ, &g_max),
        g_max
    );
    assert_eq!(io.preamp_gain_tenth_db[0], -80);
    assert_eq!(io.preamp_gain_tenth_db[31], 600);

    // 4. 48V + Headroom
    let p_on = encode_tactus_phantom(8, true);
    assert_eq!(
        send_tunnel(&mut node, &mut stage, &mut io, 500, 1, TUNNEL_FLAG_READ, &p_on),
        p_on
    );
    assert!(io.phantom_48v[7]);

    let hr = encode_tactus_headroom(16, tactus::TACTUS_HEADROOM_24_DBU);
    assert_eq!(
        send_tunnel(&mut node, &mut stage, &mut io, 600, 1, TUNNEL_FLAG_READ, &hr),
        hr
    );
    assert_eq!(io.output_headroom[15], OutputHeadroom::Plus24Dbu);

    // 5a. Standard full-table meters (in_start=0, in_count=32, out_start=0, out_count=22) -> 236 B
    let mut full_m_req = [0u8; 16];
    full_m_req[4..8].copy_from_slice(&32u32.to_le_bytes());
    full_m_req[12..16].copy_from_slice(&22u32.to_le_bytes());
    let m_rep = send_tunnel(&mut node, &mut stage, &mut io, 700, 2, TUNNEL_FLAG_METER, &full_m_req);
    assert_eq!(m_rep.len(), tactus::TACTUS_STAGE_METER_REPLY_LEN);
    assert_eq!(u32::from_le_bytes(m_rep[16..20].try_into().unwrap()), 0x0012_3456);
    assert_eq!(u32::from_le_bytes(m_rep[232..236].try_into().unwrap()), 0x0065_4321);

    // 5b. Sub-range meters (in_start=4, in_count=1, out_start=1, out_count=1) -> 24 B exact slice
    let mut sub_m_req = [0u8; 16];
    sub_m_req[0..4].copy_from_slice(&4u32.to_le_bytes());
    sub_m_req[4..8].copy_from_slice(&1u32.to_le_bytes());
    sub_m_req[8..12].copy_from_slice(&1u32.to_le_bytes());
    sub_m_req[12..16].copy_from_slice(&1u32.to_le_bytes());
    let sub_rep = send_tunnel(&mut node, &mut stage, &mut io, 750, 2, TUNNEL_FLAG_METER, &sub_m_req);
    assert_eq!(sub_rep.len(), 24);
    assert_eq!(u32::from_le_bytes(sub_rep[16..20].try_into().unwrap()), 0x00AA_BBCC);
    assert_eq!(u32::from_le_bytes(sub_rep[20..24].try_into().unwrap()), 0x0001_0203);

    // 6. Claim + point.eth_led_set (svc 0, op 0x08) routes IdentifyLed to IoControlBackend
    let claim = make_ctrl_req(SVC_DEV, SVC_VER_DEV, OP_DEV_CLAIM, 10, &[]);
    node.handle_frame_for(
        &EthFrame { src: CTRL_MAC, dst: DEV_MAC, vlan_tci: None, payload: &claim },
        800,
        &mut stage,
        &mut io,
        |_| {},
    );
    let led_on = make_ctrl_req(SVC_DEV, SVC_VER_DEV, OP_DEV_LED_SET, 11, &1u32.to_le_bytes());
    node.handle_frame_for(
        &EthFrame { src: CTRL_MAC, dst: DEV_MAC, vlan_tci: None, payload: &led_on },
        900,
        &mut stage,
        &mut io,
        |_| {},
    );
    assert!(io.identify_led);
}

#[test]
fn dspro_sg4000_and_digigrid_ioc_translate_via_waves_spi_to_io_backend() {
    // 1. DSPro StageGrid 4000 v2
    let mut sg4k = dspro::sg4000(DEV_MAC);
    sg4k.hardware_profile_mut().dedup_window_us = 0;
    let mut node = NodeCore::simulate(&sg4k, 0);
    let mut io = TestIoControl::<32, 16>::new(OutputHeadroom::ProLine);

    assert_eq!(
        send_tunnel(&mut node, &mut sg4k, &mut io, 100, 60, TUNNEL_FLAG_READ, &[]),
        [1, 0, 0, 0]
    );
    assert_eq!(
        sg4k.hardware_profile().firmware.build_string_bytes(),
        dspro::DSPRO_SG4000_V2_BUILD_DATE
    );
    // SG4000 v2 FPGA prop 60 flags=6 echoes the 28-byte Clocks Fallback priority table verbatim
    let fallback: [u8; 28] = [
        0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 1, 1, 0, 0, 1, 3, 0, 0, 1, 2,
    ];
    let (st_fb, fb_rep) = send_tunnel_raw(
        &mut node,
        &mut sg4k,
        &mut io,
        150,
        60,
        TUNNEL_FLAG_FALLBACK_TABLE,
        &fallback,
    );
    assert_eq!(st_fb, STATUS_OK);
    assert_eq!(fb_rep, fallback);

    // SG4000 v2 FPGA prop 60 flags=4 returns contiguous 288-byte meters (40 in + 28 out, no gap)
    io.input_meters[0] = 0x0040_0000;
    io.output_meters[0] = 0x0020_0000;
    let mut mreq = [0u8; 16];
    for (i, v) in [0u32, 40, 0, 28].into_iter().enumerate() {
        mreq[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    let mrep = send_tunnel(&mut node, &mut sg4k, &mut io, 175, 60, TUNNEL_FLAG_METER, &mreq);
    assert_eq!(mrep.len(), dspro::DSPRO_METER_REPLY_LEN);
    assert_eq!(u32::from_le_bytes(mrep[16..20].try_into().unwrap()), 0x0040_0000);
    assert_eq!(u32::from_le_bytes(mrep[176..180].try_into().unwrap()), 0x0020_0000);

    // SG4000 v2 clock.get_status emits 116-byte IOBoxStatusEx body (Power A=1, Power B=1)
    let mut cbuf = [0u8; HEADER_LEN];
    CommonHeader {
        proto_version: PROTO_VERSION,
        context_id: 1,
        service_version: SVC_VER_CLOCK,
        src_port: SVC_CLOCK,
        dst_port: DEV_PORT_BASE + SVC_CLOCK,
        opcode: OP_CLOCK_GET_STATUS,
        msg_class: 0x01,
        reserved: 0,
        cookie_a: 180,
        cookie_b: 0,
    }
    .encode(&mut cbuf)
    .unwrap();
    let mut cbody = Vec::new();
    let cframe = EthFrame { src: CTRL_MAC, dst: DEV_MAC, vlan_tci: None, payload: &cbuf };
    node.handle_frame_for(&cframe, 180, &mut sg4k, &mut io, |tx| {
        cbody = tx.payload[HEADER_LEN..].to_vec();
    });
    assert_eq!(cbody.len(), 116);
    assert_eq!(u32::from_le_bytes(cbody[48..52].try_into().unwrap()), 8);
    assert_eq!(u32::from_le_bytes(cbody[56..60].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(cbody[64..68].try_into().unwrap()), 1);

    let mut frame = [0u8; 64];
    let n = waves_spi::encode_var(0x01, dspro::DSPRO_CMD_GET_MCU_VERSION, &[0, 0, 0, 0], &mut frame).unwrap();
    let rep = send_tunnel(&mut node, &mut sg4k, &mut io, 200, 59, TUNNEL_FLAG_READ, &frame[..n]);
    let mut ver_payload = [0u8; 8];
    let (hdr, cmd, plen) = waves_spi::decode_var(&rep, &mut ver_payload).unwrap();
    assert_eq!((hdr, cmd, plen), (0x01, dspro::DSPRO_CMD_GET_MCU_VERSION, 4));
    let mcu_ver = u32::from_le_bytes(ver_payload[..4].try_into().unwrap());
    assert_eq!(mcu_ver, 0x0101_001B);
    assert_eq!((mcu_ver >> 24, (mcu_ver >> 16) & 0xFF, mcu_ver & 0xFFFF), (1, 1, 27));

    let n = waves_spi::encode_var(2, dspro::DSPRO_CMD_PREAMP_GAIN, &[0, (-4i8) as u8, 3, 45], &mut frame).unwrap();
    let rep = send_tunnel(&mut node, &mut sg4k, &mut io, 300, 59, TUNNEL_FLAG_READ, &frame[..n]);
    assert_eq!(rep, &frame[..n]);
    assert_eq!(io.preamp_gain_tenth_db[0], -40);
    assert_eq!(io.preamp_gain_tenth_db[3], 450);

    let n = waves_spi::encode_var(1, dspro::DSPRO_CMD_PHANTOM_48V, &[7, 1], &mut frame).unwrap();
    let rep = send_tunnel(&mut node, &mut sg4k, &mut io, 400, 59, TUNNEL_FLAG_READ, &frame[..n]);
    assert_eq!(rep, &frame[..n]);
    assert!(io.phantom_48v[7]);

    // 2. DiGiGrid IOC Tunnel v2 + 0.5 dB gain & 32-bit masks
    let mut ioc = AnyDevice::DigiGridRack(digigrid::ioc(DEV_MAC));
    let mut node_ioc = NodeCore::simulate(&ioc, 0);
    let mut io2 = TestIoControl::<32, 32>::new(OutputHeadroom::ProLine);
    assert_eq!(
        send_tunnel(&mut node_ioc, &mut ioc, &mut io2, 10_000, 12, TUNNEL_FLAG_READ, &[]),
        [2, 0, 0, 0]
    );
    let n = encode_spi_fixed(digigrid::DIGIGRID_CMD_GET_VERSION, &[0; 8], &mut frame);
    let rep = send_tunnel(&mut node_ioc, &mut ioc, &mut io2, 15_000, 11, TUNNEL_FLAG_READ, &frame[..n]);
    let mut ioc_ver = [0u8; 8];
    assert_eq!(waves_spi::decode_fixed(&rep, &mut ioc_ver), Some((digigrid::DIGIGRID_CMD_GET_VERSION, 8)));
    assert_eq!(u32::from_le_bytes(ioc_ver[4..8].try_into().unwrap()), digigrid::DIGIGRID_IOC_MCU_VERSION_U32);
    let n = encode_spi_fixed(digigrid::DIGIGRID_CMD_PREAMP_GAIN, &[2, 71, 0, 0, 0, 0, 0, 0], &mut frame);
    assert_eq!(n, 20);
    let rep = send_tunnel(&mut node_ioc, &mut ioc, &mut io2, 20_000, 11, TUNNEL_FLAG_READ, &frame[..n]);
    assert_eq!(rep, &frame[..n]);
    assert_eq!(io2.preamp_gain_tenth_db[2], 155);

    // Driver smoke check
    let drv = driver::new(DEV_MAC, "soundflex-test", "17.3.37.122", 16).unwrap();
    assert!(drv.profile().is_software_driver());
}
