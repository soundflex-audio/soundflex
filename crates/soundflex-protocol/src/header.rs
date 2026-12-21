pub const PROTO_VERSION: u16 = 0x0501;
pub const HEADER_LEN: usize = 22;

// Service numbers (controller port = n, device port = 0x64 + n)
pub const SVC_DEV: u16 = 0;
pub const SVC_STREAM: u16 = 1;
pub const SVC_CLOCK: u16 = 2;
pub const SVC_DSP: u16 = 3;
pub const SVC_FW: u16 = 4;
/// Service 6: standard SoundGrid MIDI service (owner-gated register on `op 0x11`).
pub const SVC_MIDI: u16 = 6;
pub const SVC_HOST: u16 = 7;
pub const SVC_SYNC: u16 = 9;
pub const SVC_DISC: u16 = 10;
/// Service 16: standard SoundGrid `device_logger` service.
pub const SVC_LOGGER: u16 = 16;
pub const SVC_BUS: u16 = 0x70;

pub const DEV_PORT_BASE: u16 = 0x64;

pub const DRIVER_SERVICES: [u16; 5] = [SVC_DEV, SVC_STREAM, SVC_HOST, SVC_SYNC, SVC_DISC];
/// Minimal 6-service hardware set (no MIDI, no device logger: DiGiGrid D/M/Q).
pub const HW_MINIMAL_SERVICES: [u16; 6] = [
    SVC_DEV, SVC_STREAM, SVC_CLOCK, SVC_FW, SVC_SYNC, SVC_DISC,
];
/// Artix-7 v2 7-service hardware set (no MIDI Service 6: Yamaha HY128 v2/PY64, Wing v2, DSPro v2).
pub const HW_V2_SERVICES: [u16; 7] = [
    SVC_DEV, SVC_STREAM, SVC_CLOCK, SVC_FW, SVC_SYNC, SVC_DISC, SVC_LOGGER,
];
/// Full 8-service hardware set (with MIDI Service 6: DN32-WSG, Tactus Stage, IOC, MY16 v3).
pub const HW_V1_MIDI_SERVICES: [u16; 8] = [
    SVC_DEV, SVC_STREAM, SVC_CLOCK, SVC_FW, SVC_MIDI, SVC_SYNC, SVC_DISC, SVC_LOGGER,
];
pub const DRIVER_PRESENCE_NAME: &[u8] = b"SG driver";

// Service versions (little-endian wire u16)
pub const SVC_VER_DEV: u16 = 0x0501;
pub const SVC_VER_STREAM: u16 = 0x1001;
pub const SVC_VER_CLOCK: u16 = 0x1101;
pub const SVC_VER_FW: u16 = 0x0601;
pub const SVC_VER_MIDI: u16 = 0x0701;
pub const SVC_VER_HOST: u16 = 0x0b01;
pub const SVC_VER_SYNC: u16 = 0x0401;
pub const SVC_VER_DISC: u16 = 0x0201;
pub const SVC_VER_LOGGER: u16 = 0x0101;

// Status codes
pub const STATUS_OK: u32 = 0x00;
pub const STATUS_BUSY: u32 = 0x14;
pub const STATUS_NOT_OWNER: u32 = 0x16;
pub const STATUS_CLAIMED: u32 = 0x17;
pub const STATUS_SAME_CONFIG: u32 = 0x25;
pub const STATUS_REFUSED: u32 = 0x27;
/// Non-zero status returned by MicroBlaze FPGA tunnel endpoints for unsupported flags (`-7`).
pub const STATUS_TUNNEL_UNSUPPORTED: u32 = (-7i32) as u32;
/// Non-zero status returned by MicroBlaze `SgTunnel` router for unknown tunnel client `prop_id` (`33`).
pub const STATUS_TUNNEL_UNKNOWN_CLIENT: u32 = 33;

// Opcodes
pub const OP_DEV_LIST_SERVICES: u8 = 0x02;
pub const OP_DEV_CLAIM: u8 = 0x05;
pub const OP_DEV_PRESENCE: u8 = 0x06;
/// `point_eth_led_set` (`1` = blink/identify on, `2` = off).
pub const OP_DEV_LED_SET: u8 = 0x08;
pub const OP_DEV_RELEASE: u8 = 0x0a;
pub const OP_DEV_APP_IDENTITY: u8 = 0x0b;

pub const OP_STREAM_AUDIO: u8 = 0x00;
pub const OP_STREAM_GET_CAPS: u8 = 0x10;
pub const OP_STREAM_GET_RX_TABLE: u8 = 0x14;
pub const OP_STREAM_GET_RX_STATUS: u8 = 0x17;
pub const OP_STREAM_GET_TX_TABLE: u8 = 0x18;
pub const OP_STREAM_ACTIVATE_CONFIG: u8 = 0x1c;
pub const OP_STREAM_SET_CONFIG: u8 = 0x1e;

pub const OP_CLOCK_OP10: u8 = 0x10;
pub const OP_CLOCK_ANNOUNCE_MASTER: u8 = 0x11;
pub const OP_CLOCK_GET_STATUS: u8 = 0x12;
pub const OP_CLOCK_PROPERTY: u8 = 0x16;
pub const OP_CLOCK_SET_MASTER: u8 = 0x20;

pub const OP_FW_GET_VERSION: u8 = 0x01;

// Service 6 (midi) opcodes
pub const OP_MIDI_GET_DESC: u8 = 0x10;
pub const OP_MIDI_REGISTER: u8 = 0x11;
pub const OP_MIDI_UNREGISTER: u8 = 0x12;
pub const OP_MIDI_GET: u8 = 0x13;

pub const OP_HOST_GET_INFO: u8 = 0x10;
pub const OP_HOST_POLL: u8 = 0x11;
pub const OP_HOST_SET_CHANNELS: u8 = 0x12;

pub const OP_SYNC_BEACON: u8 = 0x01;
pub const OP_SYNC_UNICAST: u8 = 0x02;
pub const OP_SYNC_03: u8 = 0x03;
pub const OP_SYNC_OP04: u8 = 0x04;

pub const OP_DISC_OP01: u8 = 0x01;
pub const OP_DISC_PING: u8 = 0x02;
pub const OP_DISC_OP03: u8 = 0x03;

// Service 16 (device_logger) opcodes
pub const OP_LOGGER_GET_DESC: u8 = 0x30;
pub const OP_LOGGER_LISTENER_ADD: u8 = 0x31;
pub const OP_LOGGER_LISTENER_DEL: u8 = 0x32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommonHeader {
    pub proto_version: u16,
    pub context_id: u16,
    pub service_version: u16,
    pub src_port: u16,
    pub dst_port: u16,
    pub opcode: u8,
    pub msg_class: u8,
    pub reserved: u16,
    pub cookie_a: u32,
    pub cookie_b: u32,
}

impl CommonHeader {
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < HEADER_LEN {
            return None;
        }
        Some(Self {
            proto_version: u16::from_le_bytes([buf[0], buf[1]]),
            context_id: u16::from_le_bytes([buf[2], buf[3]]),
            service_version: u16::from_le_bytes([buf[4], buf[5]]),
            src_port: u16::from_le_bytes([buf[6], buf[7]]),
            dst_port: u16::from_le_bytes([buf[8], buf[9]]),
            opcode: buf[10],
            msg_class: buf[11],
            reserved: u16::from_le_bytes([buf[12], buf[13]]),
            cookie_a: u32::from_le_bytes([buf[14], buf[15], buf[16], buf[17]]),
            cookie_b: u32::from_le_bytes([buf[18], buf[19], buf[20], buf[21]]),
        })
    }

    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < HEADER_LEN {
            return None;
        }
        out[0..2].copy_from_slice(&self.proto_version.to_le_bytes());
        out[2..4].copy_from_slice(&self.context_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.service_version.to_le_bytes());
        out[6..8].copy_from_slice(&self.src_port.to_le_bytes());
        out[8..10].copy_from_slice(&self.dst_port.to_le_bytes());
        out[10] = self.opcode;
        out[11] = self.msg_class;
        out[12..14].copy_from_slice(&self.reserved.to_le_bytes());
        out[14..18].copy_from_slice(&self.cookie_a.to_le_bytes());
        out[18..22].copy_from_slice(&self.cookie_b.to_le_bytes());
        Some(HEADER_LEN)
    }

    pub const fn is_reply(&self) -> bool {
        (self.msg_class & 0x80) != 0
    }

    pub const fn service(&self) -> u16 {
        if self.src_port == SVC_BUS || self.dst_port == SVC_BUS {
            SVC_BUS
        } else if self.is_reply() && self.src_port >= DEV_PORT_BASE {
            self.dst_port
        } else {
            self.src_port
        }
    }

    pub const fn is_ctrl_to_dev(&self) -> bool {
        !self.is_reply() && self.dst_port == DEV_PORT_BASE.wrapping_add(self.src_port)
    }

    pub const fn is_audio(&self) -> bool {
        self.src_port == SVC_STREAM && self.dst_port == SVC_STREAM && self.opcode == OP_STREAM_AUDIO
    }

    pub const fn make_reply(&self, cookie_b_override: Option<u32>) -> Self {
        Self {
            proto_version: self.proto_version,
            context_id: self.context_id,
            service_version: self.service_version,
            src_port: self.dst_port,
            dst_port: self.src_port,
            opcode: self.opcode,
            msg_class: self.msg_class | 0x80,
            reserved: 0,
            cookie_a: self.cookie_a,
            cookie_b: match cookie_b_override {
                Some(v) => v,
                None => self.cookie_b,
            },
        }
    }
}

pub const fn op_name(svc: u16, op: u8) -> &'static str {
    match (svc, op) {
        (SVC_DEV, OP_DEV_LIST_SERVICES) => "device.list_services",
        (SVC_DEV, OP_DEV_CLAIM) => "device.claim",
        (SVC_DEV, OP_DEV_PRESENCE) => "device.presence",
        (SVC_DEV, OP_DEV_LED_SET) => "point.eth_led_set",
        (SVC_DEV, OP_DEV_RELEASE) => "device.release",
        (SVC_DEV, OP_DEV_APP_IDENTITY) => "device.app_identity",
        (SVC_STREAM, OP_STREAM_AUDIO) => "stream.audio",
        (SVC_STREAM, OP_STREAM_GET_CAPS) => "stream.get_caps",
        (SVC_STREAM, OP_STREAM_GET_RX_TABLE) => "stream.get_rx_table",
        (SVC_STREAM, OP_STREAM_GET_RX_STATUS) => "stream.get_rx_status",
        (SVC_STREAM, OP_STREAM_GET_TX_TABLE) => "stream.get_tx_table",
        (SVC_STREAM, OP_STREAM_ACTIVATE_CONFIG) => "stream.activate_config",
        (SVC_STREAM, OP_STREAM_SET_CONFIG) => "stream.set_config",
        (SVC_CLOCK, OP_CLOCK_OP10) => "clock.op10",
        (SVC_CLOCK, OP_CLOCK_ANNOUNCE_MASTER) => "clock.announce_master",
        (SVC_CLOCK, OP_CLOCK_GET_STATUS) => "clock.get_status",
        (SVC_CLOCK, OP_CLOCK_PROPERTY) => "iobox.tunnel_get",
        (SVC_CLOCK, OP_CLOCK_SET_MASTER) => "clock.set_master",
        (SVC_FW, OP_FW_GET_VERSION) => "firmware.get_version",
        (SVC_MIDI, OP_MIDI_GET_DESC) => "midi.get_desc",
        (SVC_MIDI, OP_MIDI_REGISTER) => "midi.register",
        (SVC_MIDI, OP_MIDI_UNREGISTER) => "midi.unregister",
        (SVC_MIDI, OP_MIDI_GET) => "midi.get",
        (SVC_HOST, OP_HOST_GET_INFO) => "host.get_info",
        (SVC_HOST, OP_HOST_POLL) => "host.poll",
        (SVC_HOST, OP_HOST_SET_CHANNELS) => "host.set_channels",
        (SVC_SYNC, OP_SYNC_BEACON) => "sync.beacon",
        (SVC_SYNC, OP_SYNC_UNICAST) => "sync.unicast",
        (SVC_SYNC, OP_SYNC_03) => "sync.03",
        (SVC_SYNC, OP_SYNC_OP04) => "sync.op04",
        (SVC_DISC, OP_DISC_OP01) => "discovery.op01",
        (SVC_DISC, OP_DISC_PING) => "discovery.ping",
        (SVC_DISC, OP_DISC_OP03) => "discovery.op03",
        (SVC_LOGGER, OP_LOGGER_GET_DESC) => "logger.get_desc",
        (SVC_LOGGER, OP_LOGGER_LISTENER_ADD) => "logger.listener_add",
        (SVC_LOGGER, OP_LOGGER_LISTENER_DEL) => "logger.listener_del",
        _ => "unknown",
    }
}
