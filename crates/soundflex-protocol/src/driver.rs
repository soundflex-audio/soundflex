//! Backwards-compatible `SG driver` (`SoftwareDriver`) control-plane wrapper over [`NodeCore`].

use crate::control::{ProtoError, StreamConfig};
use crate::eth::{EthFrame, Mac};
use crate::node::{NodeCore, NodeEvent, NodeProfile};

const MAX_HOSTNAME_LEN: usize = 64;
const MAX_VERSION_LEN: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverIdentity {
    pub mac: Mac,
    hostname: [u8; MAX_HOSTNAME_LEN],
    hostname_len: usize,
    version: [u8; MAX_VERSION_LEN],
    version_len: usize,
    pub initial_channels: u16,
    /// Suppress identical unicast control packets arriving within this window (e.g. 5000 us on Windows Npcap).
    pub dedup_window_us: u64,
}

impl DriverIdentity {
    pub const fn empty_const() -> Self {
        Self {
            mac: Mac::ZERO,
            hostname: [0u8; MAX_HOSTNAME_LEN],
            hostname_len: 0,
            version: [0u8; MAX_VERSION_LEN],
            version_len: 0,
            initial_channels: 0,
            dedup_window_us: 5_000,
        }
    }

    pub fn new(mac: Mac, hostname: &str, version: &str, initial_channels: u16) -> Option<Self> {
        let hb = hostname.as_bytes();
        let vb = version.as_bytes();
        if hb.is_empty() || hb.len() > MAX_HOSTNAME_LEN || vb.is_empty() || vb.len() > MAX_VERSION_LEN
        {
            return None;
        }
        let mut hbuf = [0u8; MAX_HOSTNAME_LEN];
        hbuf[..hb.len()].copy_from_slice(hb);
        let mut vbuf = [0u8; MAX_VERSION_LEN];
        vbuf[..vb.len()].copy_from_slice(vb);
        Some(Self {
            mac,
            hostname: hbuf,
            hostname_len: hb.len(),
            version: vbuf,
            version_len: vb.len(),
            initial_channels,
            dedup_window_us: 5_000,
        })
    }

    pub fn hostname_bytes(&self) -> &[u8] {
        &self.hostname[..self.hostname_len]
    }

    pub fn version_bytes(&self) -> &[u8] {
        &self.version[..self.version_len]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverEvent {
    Claimed {
        controller: Mac,
    },
    ClaimRejected {
        requester: Mac,
        owner: Mac,
    },
    Released {
        controller: Mac,
    },
    DeviceStateChanged {
        state: u32,
    },
    ChannelsChanged {
        in_ch: u16,
        out_ch: u16,
    },
    ConfigUpdated {
        token: u32,
        sample_rate: u32,
        tx_count: u16,
        rx_count: u16,
    },
    ConfigParseFailed {
        err: ProtoError,
    },
    UnhandledOp {
        src: Mac,
        svc: u16,
        op: u8,
    },
}

/// Pure `no_std`, zero-allocation SoundGrid software-driver (`SG driver`) control-plane state machine.
///
/// Delegates to [`NodeCore`] configured with [`NodeProfile::SoftwareDriver`].
/// Supports stack-safe initialization via [`Self::new_unconfigured`] + [`Self::init_in_place`].
pub struct DriverCore {
    node: NodeCore,
}

impl DriverCore {
    pub const fn new_unconfigured() -> Self {
        Self {
            node: NodeCore::new_unconfigured(),
        }
    }

    pub fn init_in_place(&mut self, id: DriverIdentity) {
        self.node.init_in_place(NodeProfile::SoftwareDriver(id), 0);
    }

    pub fn new(id: DriverIdentity) -> Self {
        Self {
            node: NodeCore::new(NodeProfile::SoftwareDriver(id), 0),
        }
    }

    pub const fn identity(&self) -> &DriverIdentity {
        match self.node.profile() {
            NodeProfile::SoftwareDriver(id) => id,
            NodeProfile::HardwareIo(_) => unreachable!(),
        }
    }

    pub const fn owner(&self) -> Option<Mac> {
        self.node.owner()
    }

    pub const fn channels(&self) -> (u16, u16) {
        self.node.channels()
    }

    pub fn active_config(&self) -> Option<&StreamConfig> {
        self.node.active_config()
    }

    pub const fn presence_replies(&self) -> u64 {
        self.node.presence_replies()
    }

    /// Process one received SoundGrid Ethernet frame (control plane only).
    /// Calls `emit(dst_mac, sg_payload)` zero, one, or two times for outgoing control replies.
    pub fn handle_frame<F>(
        &mut self,
        frame: &EthFrame<'_>,
        now_us: u64,
        mut emit: F,
    ) -> Option<DriverEvent>
    where
        F: FnMut(Mac, &[u8]),
    {
        let ev = self
            .node
            .handle_frame(frame, now_us, |tx| emit(tx.dst, tx.payload));
        ev.and_then(|e| match e {
            NodeEvent::Claimed { controller } => Some(DriverEvent::Claimed { controller }),
            NodeEvent::ClaimRejected { requester, owner } => {
                Some(DriverEvent::ClaimRejected { requester, owner })
            }
            NodeEvent::Released { controller } => Some(DriverEvent::Released { controller }),
            NodeEvent::DeviceStateChanged { state } => {
                Some(DriverEvent::DeviceStateChanged { state })
            }
            NodeEvent::ChannelsChanged { in_ch, out_ch } => {
                Some(DriverEvent::ChannelsChanged { in_ch, out_ch })
            }
            NodeEvent::ConfigUpdated {
                token,
                sample_rate,
                tx_count,
                rx_count,
            } => Some(DriverEvent::ConfigUpdated {
                token,
                sample_rate,
                tx_count,
                rx_count,
            }),
            NodeEvent::ConfigParseFailed { err } => Some(DriverEvent::ConfigParseFailed { err }),
            NodeEvent::UnhandledOp { src, svc, op } => {
                Some(DriverEvent::UnhandledOp { src, svc, op })
            }
            NodeEvent::ConfigActivated { .. }
            | NodeEvent::ConfigRunning { .. }
            | NodeEvent::Clock(_) => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::{encode_audio_packet, parse_audio_packet, AudioPacketHeader};
    use crate::eth::{encode_eth_frame, parse_eth_frame};
    use crate::header::{
        CommonHeader, DEV_PORT_BASE, HEADER_LEN, OP_DEV_CLAIM, OP_DEV_PRESENCE, OP_HOST_GET_INFO,
        OP_STREAM_GET_CAPS, OP_STREAM_GET_RX_TABLE, OP_STREAM_SET_CONFIG, PROTO_VERSION, STATUS_OK,
        SVC_DEV, SVC_HOST, SVC_STREAM, SVC_VER_DEV, SVC_VER_HOST, SVC_VER_STREAM,
    };
    use crate::sync::{PacketOrder, StreamContinuityTracker};

    fn make_req(svc: u16, svc_ver: u16, op: u8, cookie_a: u32, body: &[u8]) -> [u8; 256] {
        let mut buf = [0u8; 256];
        let hdr = CommonHeader {
            proto_version: PROTO_VERSION,
            context_id: 0x441b,
            service_version: svc_ver,
            src_port: svc,
            dst_port: DEV_PORT_BASE + svc,
            opcode: op,
            msg_class: 0,
            reserved: 0,
            cookie_a,
            cookie_b: 0x55667788,
        };
        let _ = hdr.encode(&mut buf[..HEADER_LEN]);
        buf[HEADER_LEN..HEADER_LEN + body.len()].copy_from_slice(body);
        buf
    }

    #[test]
    fn presence_claim_services_caps_hostinfo_flow() {
        let fake_mac = Mac::parse_str("02:00:00:00:00:99").unwrap();
        let ctrl_mac = Mac::parse_str("02:00:00:00:00:02").unwrap();
        let id = DriverIdentity::new(fake_mac, "soundflex-probe", "17.3.37.122", 8).unwrap();
        let mut drv = DriverCore::new(id);

        // 1. Presence broadcast (dedup same seq)
        let req = make_req(SVC_DEV, SVC_VER_DEV, OP_DEV_PRESENCE, 42, &[]);
        let frame = EthFrame {
            src: ctrl_mac,
            dst: Mac::BROADCAST,
            vlan_tci: None,
            payload: &req[..HEADER_LEN],
        };
        let mut replies = 0;
        let mut last_len = 0;
        drv.handle_frame(&frame, 1_000, |dst, p| {
            assert_eq!(dst, ctrl_mac);
            assert_eq!(&p[34..43], b"SG driver");
            assert_eq!(u32::from_le_bytes([p[18], p[19], p[20], p[21]]), 1); // driver cookie_b = 1
            assert_eq!(u32::from_le_bytes([p[26], p[27], p[28], p[29]]), 0); // assigned=0
            replies += 1;
            last_len = p.len();
        });
        assert_eq!(replies, 1);
        assert_eq!(last_len, 43);

        // Duplicate same seq ignored
        drv.handle_frame(&frame, 1_100, |_, _| replies += 1);
        assert_eq!(replies, 1);

        // 2. Claim
        let req = make_req(SVC_DEV, SVC_VER_DEV, OP_DEV_CLAIM, 1, &[]);
        let frame = EthFrame {
            src: ctrl_mac,
            dst: fake_mac,
            vlan_tci: None,
            payload: &req[..HEADER_LEN],
        };
        let ev = drv.handle_frame(&frame, 2_000, |_, p| {
            assert_eq!(u32::from_le_bytes([p[22], p[23], p[24], p[25]]), STATUS_OK);
        });
        assert_eq!(ev, Some(DriverEvent::Claimed { controller: ctrl_mac }));

        // 3. stream.get_caps verifies fixed tx/rx bundle_count_max = 32, rx_latency = 40..1024, ranges = 8ch
        let req = make_req(SVC_STREAM, SVC_VER_STREAM, OP_STREAM_GET_CAPS, 2, &[]);
        let frame = EthFrame {
            src: ctrl_mac,
            dst: fake_mac,
            vlan_tci: None,
            payload: &req[..HEADER_LEN],
        };
        let mut got_caps = false;
        drv.handle_frame(&frame, 10_000, |_, p| {
            assert_eq!(p.len(), 22 + 36 + 4 * 16);
            assert_eq!(u16::from_le_bytes([p[30], p[31]]), 32);
            assert_eq!(u16::from_le_bytes([p[32], p[33]]), 32);
            assert_eq!(u16::from_le_bytes([p[42], p[43]]), 40);
            assert_eq!(u16::from_le_bytes([p[44], p[45]]), 1024);
            assert_eq!(u32::from_le_bytes([p[46], p[47], p[48], p[49]]), 1);
            assert_eq!(u16::from_le_bytes([p[50], p[51]]), 32);
            assert_eq!(u16::from_le_bytes([p[52], p[53]]), 512);
            assert_eq!(u32::from_le_bytes([p[58], p[59], p[60], p[61]]), 2);
            assert_eq!(u32::from_le_bytes([p[62], p[63], p[64], p[65]]), 44_100);
            assert_eq!(u16::from_le_bytes([p[68], p[69]]), 8);
            assert_eq!(u16::from_le_bytes([p[72], p[73]]), 8);
            got_caps = true;
        });
        assert!(got_caps);

        // 4. host.get_info non-NUL strings
        let req = make_req(SVC_HOST, SVC_VER_HOST, OP_HOST_GET_INFO, 3, &[]);
        let frame = EthFrame {
            src: ctrl_mac,
            dst: fake_mac,
            vlan_tci: None,
            payload: &req[..HEADER_LEN],
        };
        let mut got_info = false;
        drv.handle_frame(&frame, 20_000, |_, p| {
            assert_eq!(p[30], b"soundflex-probe".len() as u8);
            assert_eq!(&p[31..31 + 15], b"soundflex-probe");
            got_info = true;
        });
        assert!(got_info);
    }

    #[test]
    fn set_config_and_rx_table_returns_local_channels() {
        let fake_mac = Mac::parse_str("02:00:00:00:00:99").unwrap();
        let ctrl_mac = Mac::parse_str("02:00:00:00:00:02").unwrap();
        let sgs_mac = Mac::parse_str("02:00:00:00:00:04").unwrap();
        let cm_mac = Mac::parse_str("02:00:00:00:00:05").unwrap();
        let id = DriverIdentity::new(fake_mac, "soundflex-probe", "17.3.37.122", 32).unwrap();
        let mut drv = DriverCore::new(id);

        let mut body = [0u8; 128];
        let mut o = 0;
        body[o..o + 4].copy_from_slice(&1u32.to_le_bytes()); o += 4;
        body[o..o + 4].copy_from_slice(&0xc9c20937u32.to_le_bytes()); o += 4;
        body[o..o + 4].copy_from_slice(&48_000u32.to_le_bytes()); o += 4;
        body[o..o + 6].copy_from_slice(&cm_mac.0); o += 6;
        body[o..o + 2].copy_from_slice(&0u16.to_le_bytes()); o += 2;
        body[o..o + 16].copy_from_slice(&[0x11; 16]); o += 16;
        body[o..o + 4].copy_from_slice(&1u32.to_le_bytes()); o += 4;
        body[o..o + 2].copy_from_slice(&1u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&2u16.to_le_bytes()); o += 2;
        // TX[0]
        body[o..o + 6].copy_from_slice(&sgs_mac.0); o += 6;
        body[o..o + 2].copy_from_slice(&0u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&0u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&4u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&32u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&896u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&0u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&2u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&0u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&1u16.to_le_bytes()); o += 2;
        // RX[0] (SG Server-1, 0x0f00->0, 0x0f01->1)
        body[o..o + 6].copy_from_slice(&sgs_mac.0); o += 6;
        body[o..o + 2].copy_from_slice(&0u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&0u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&32u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&896u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&2u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&0x0f00u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&0u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&0x0f01u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&1u16.to_le_bytes()); o += 2;
        // RX[1] (DN32 clock-only)
        body[o..o + 6].copy_from_slice(&cm_mac.0); o += 6;
        body[o..o + 2].copy_from_slice(&1u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&4u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&32u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&0u16.to_le_bytes()); o += 2;
        body[o..o + 2].copy_from_slice(&0u16.to_le_bytes()); o += 2;

        let req = make_req(SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, 9, &body[..o]);
        let frame = EthFrame {
            src: ctrl_mac,
            dst: fake_mac,
            vlan_tci: None,
            payload: &req[..HEADER_LEN + o],
        };
        let ev = drv.handle_frame(&frame, 30_000, |_, _| {});
        assert_eq!(
            ev,
            Some(DriverEvent::ConfigUpdated {
                token: 0xc9c20937,
                sample_rate: 48_000,
                tx_count: 1,
                rx_count: 2,
            })
        );
        let cfg = drv.active_config().unwrap();
        assert_eq!(cfg.tx_streams()[0].latency_factor(), 28);
        assert_eq!(cfg.rx_streams()[0].latency_factor(), 28);
        assert!(cfg.rx_streams()[1].is_clock_only());

        // Query get_rx_table and verify returned channel IDs are local_ch [0, 1]
        let qbody = [0u8, 0, 4, 0];
        let qreq = make_req(SVC_STREAM, SVC_VER_STREAM, OP_STREAM_GET_RX_TABLE, 10, &qbody);
        let qframe = EthFrame {
            src: ctrl_mac,
            dst: fake_mac,
            vlan_tci: None,
            payload: &qreq[..HEADER_LEN + 4],
        };
        let mut verified = false;
        drv.handle_frame(&qframe, 40_000, |_, p| {
            let b = &p[HEADER_LEN..];
            assert_eq!(u16::from_le_bytes([b[28], b[29]]), 2);
            assert_eq!(u16::from_le_bytes([b[30], b[31]]), 2);
            assert_eq!(u16::from_le_bytes([b[48], b[49]]), 0);
            assert_eq!(u16::from_le_bytes([b[50], b[51]]), 1);
            verified = true;
        });
        assert!(verified);
    }

    #[test]
    fn audio_roundtrip_eth_vlan_continuity_and_nan_scrub() {
        let mut ch0 = [0.25f32; 32];
        ch0[0] = f32::NAN;
        ch0[1] = f32::INFINITY;
        ch0[2] = f32::NEG_INFINITY;
        ch0[3] = 2.5; // float headroom preserved untouched
        let ch1 = [-0.5f32; 32];
        let hdr = AudioPacketHeader {
            config_token: 0xc9c20937,
            sample_time: 0xffff_ffe0,
            fpp: 32,
            stream_id: 0,
        };
        let mut pkt = [0u8; 512];
        let plen = encode_audio_packet(&hdr, &[&ch0, &ch1], &mut pkt).unwrap();
        assert_eq!(plen, 34 + 2 * 32 * 4);

        let src = Mac::parse_str("02:00:00:00:00:04").unwrap();
        let dst = Mac::parse_str("02:00:00:00:00:99").unwrap();
        let mut wire = [0u8; 600];
        let wlen = encode_eth_frame(src, dst, Some(0xe000), &pkt[..plen], &mut wire).unwrap();
        let eth = parse_eth_frame(&wire[..wlen]).unwrap();
        assert_eq!(eth.vlan_tci, Some(0xe000));

        let view = parse_audio_packet(eth.payload).unwrap();
        assert_eq!(view.header, hdr);
        assert_eq!(view.available_channels(), 2);
        let mut out0 = [0.0f32; 32];
        let mut out1 = [0.0f32; 32];
        assert_eq!(view.read_channel_f32(0, &mut out0), Some(32));
        assert_eq!(view.read_channel_f32(1, &mut out1), Some(32));
        assert_eq!(out0[0], 0.0);
        assert_eq!(out0[1], 0.0);
        assert_eq!(out0[2], 0.0);
        assert_eq!(out0[3], 2.5);
        assert_eq!(out1[31], -0.5);

        let mut tracker = StreamContinuityTracker::new();
        assert_eq!(tracker.observe(0xc9c20937, 0xffff_ffe0, 32, 1000), PacketOrder::First);
        assert_eq!(tracker.observe(0xc9c20937, 0, 32, 1667), PacketOrder::InOrder);
        assert_eq!(
            tracker.observe(0xc9c20937, 96, 32, 3000),
            PacketOrder::Gap { missing_samples: 64 }
        );
        assert_eq!(
            tracker.observe(0xc9c20937, 32, 32, 3100),
            PacketOrder::DuplicateOrLate { delta_samples: -96 }
        );
        assert_eq!(
            tracker.observe(0x11223344, 500, 32, 4000),
            PacketOrder::ConfigChanged {
                old_token: 0xc9c20937,
                new_token: 0x11223344,
            }
        );
    }
}
