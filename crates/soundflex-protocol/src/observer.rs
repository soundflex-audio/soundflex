//! Passive read-only SoundGrid topology and configuration observer.
//!
//! Designed for side-channel capture (e.g. sniffing traffic addressed to a local Windows
//! SoundGrid driver) without generating any Layer-2 TX frames.

use crate::clock::{decode_clock_master_cmd, ClockId, DEFAULT_SAMPLE_RATE};
use crate::control::{
    decode_host_info_reply, decode_presence_reply, decode_rx_table_reply, decode_set_config_reply,
    parse_set_config, RxMapPair, RxStreamCfg, RxTableEntry, StreamConfig, SyncBeacon,
    MAX_RX_STREAMS, MAX_STREAM_CHANNELS,
};
use crate::eth::{EthFrame, Mac};
use crate::header::{
    CommonHeader, HEADER_LEN, OP_CLOCK_ANNOUNCE_MASTER, OP_CLOCK_SET_MASTER, OP_DEV_PRESENCE,
    OP_HOST_GET_INFO, OP_STREAM_ACTIVATE_CONFIG, OP_STREAM_GET_RX_TABLE, OP_STREAM_SET_CONFIG,
    OP_SYNC_BEACON, STATUS_OK, STATUS_SAME_CONFIG, SVC_CLOCK, SVC_DEV, SVC_HOST, SVC_STREAM,
    SVC_SYNC,
};

pub const MAX_OBSERVED_DEVICES: usize = 32;
pub const MAX_DEVICE_NAME_LEN: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedDevice {
    pub mac: Mac,
    pub name: [u8; MAX_DEVICE_NAME_LEN],
    pub name_len: u8,
    pub occupied: bool,
}

impl ObservedDevice {
    pub const EMPTY: Self = Self {
        mac: Mac::ZERO,
        name: [0; MAX_DEVICE_NAME_LEN],
        name_len: 0,
        occupied: false,
    };

    pub fn name_str(&self) -> Option<&str> {
        let len = usize::from(self.name_len).min(MAX_DEVICE_NAME_LEN);
        core::str::from_utf8(&self.name[..len]).ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObserverEvent {
    DeviceDiscovered { mac: Mac },
    ClockUpdated { master: ClockId, sample_rate: u32 },
    PendingConfigSeen { token: u32, sample_rate: u32, rx_streams: u16 },
    ActiveConfigChanged { token: u32, sample_rate: u32, rx_streams: u16 },
}

/// Zero-allocation passive observer that tracks active RX stream mappings, sample rate,
/// master clock, and discovered device names for `target_mac` without transmitting frames.
pub struct PassiveTopologyObserver {
    target_mac: Mac,
    sample_rate: u32,
    master_clock: ClockId,
    active: Option<StreamConfig>,
    pending: Option<StreamConfig>,
    pending_confirmed: bool,
    devices: [ObservedDevice; MAX_OBSERVED_DEVICES],
}

impl PassiveTopologyObserver {
    pub fn new(target_mac: Mac) -> Self {
        Self {
            target_mac,
            sample_rate: DEFAULT_SAMPLE_RATE,
            master_clock: ClockId::ZERO,
            active: None,
            pending: None,
            pending_confirmed: false,
            devices: [ObservedDevice::EMPTY; MAX_OBSERVED_DEVICES],
        }
    }

    pub const fn target_mac(&self) -> Mac {
        self.target_mac
    }

    pub const fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    pub const fn master_clock(&self) -> ClockId {
        self.master_clock
    }

    pub fn active_config(&self) -> Option<&StreamConfig> {
        self.active.as_ref()
    }

    pub fn device_name(&self, mac: Mac) -> Option<&str> {
        self.devices
            .iter()
            .find(|d| d.occupied && d.mac == mac)
            .and_then(|d| d.name_str())
    }

    fn record_device_name(&mut self, mac: Mac, raw_name: &[u8]) -> bool {
        let mut end = raw_name.len().min(MAX_DEVICE_NAME_LEN);
        while end > 0 && raw_name[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return false;
        }

        if let Some(slot) = self.devices.iter_mut().find(|d| d.occupied && d.mac == mac) {
            if usize::from(slot.name_len) == end && &slot.name[..end] == &raw_name[..end] {
                return false;
            }
            slot.name[..end].copy_from_slice(&raw_name[..end]);
            slot.name_len = end as u8;
            return true;
        }

        if let Some(slot) = self.devices.iter_mut().find(|d| !d.occupied) {
            slot.occupied = true;
            slot.mac = mac;
            slot.name[..end].copy_from_slice(&raw_name[..end]);
            slot.name_len = end as u8;
            return true;
        }
        false
    }

    /// Observe a parsed Layer-2 SoundGrid control/sync frame.
    pub fn observe_control_frame(&mut self, frame: &EthFrame<'_>) -> Option<ObserverEvent> {
        let hdr = CommonHeader::decode(frame.payload)?;
        if hdr.is_audio() {
            return None;
        }
        let body = &frame.payload[HEADER_LEN..];
        let svc = hdr.service();

        // 1. Device discovery names (any device on LAN)
        if hdr.is_reply() && svc == SVC_DEV && hdr.opcode == OP_DEV_PRESENCE {
            if let Some(rep) = decode_presence_reply(body) {
                if rep.status == STATUS_OK && self.record_device_name(frame.src, rep.name) {
                    return Some(ObserverEvent::DeviceDiscovered { mac: frame.src });
                }
            }
            return None;
        }

        if hdr.is_reply() && svc == SVC_HOST && hdr.opcode == OP_HOST_GET_INFO {
            if let Some(hi) = decode_host_info_reply(body) {
                if hi.status == STATUS_OK && self.record_device_name(frame.src, hi.hostname) {
                    return Some(ObserverEvent::DeviceDiscovered { mac: frame.src });
                }
            }
            return None;
        }

        // 2. Sync beacon / master clock tracking
        if svc == SVC_SYNC && hdr.opcode == OP_SYNC_BEACON {
            if let Some(beacon) = SyncBeacon::decode_body(body) {
                let allow_beacon = self.master_clock.mac == Mac::ZERO || self.master_clock.mac == frame.src;
                if allow_beacon
                    && beacon.sample_rate > 0
                    && (beacon.sample_rate != self.sample_rate || self.master_clock.mac != frame.src)
                {
                    self.sample_rate = beacon.sample_rate;
                    self.master_clock.mac = frame.src;
                    return Some(ObserverEvent::ClockUpdated {
                        master: self.master_clock,
                        sample_rate: self.sample_rate,
                    });
                }
            }
            return None;
        }

        if !hdr.is_reply()
            && svc == SVC_CLOCK
            && matches!(hdr.opcode, OP_CLOCK_ANNOUNCE_MASTER | OP_CLOCK_SET_MASTER)
            && (frame.dst == self.target_mac || frame.dst.is_broadcast())
        {
            if let Some(cmd) = decode_clock_master_cmd(body) {
                if cmd.sample_rate > 0 {
                    self.sample_rate = cmd.sample_rate;
                }
                self.master_clock = cmd.clock_id;
                return Some(ObserverEvent::ClockUpdated {
                    master: self.master_clock,
                    sample_rate: self.sample_rate,
                });
            }
            return None;
        }

        // 3. Target node stream configuration & activation
        if !hdr.is_reply() && frame.dst == self.target_mac && svc == SVC_STREAM {
            match hdr.opcode {
                OP_STREAM_SET_CONFIG => {
                    let mut cfg = StreamConfig::empty();
                    if parse_set_config(body, &mut cfg).is_ok() {
                        let token = cfg.token;
                        let sr = cfg.sample_rate;
                        let rx_streams = cfg.rx_count;
                        self.pending = Some(cfg);
                        self.pending_confirmed = false;
                        return Some(ObserverEvent::PendingConfigSeen {
                            token,
                            sample_rate: sr,
                            rx_streams,
                        });
                    }
                }
                OP_STREAM_ACTIVATE_CONFIG => {
                    if self.pending.is_some() && self.pending_confirmed {
                        return self.promote_pending();
                    }
                }
                _ => {}
            }
            return None;
        }

        if hdr.is_reply() && frame.src == self.target_mac && svc == SVC_STREAM {
            match hdr.opcode {
                OP_STREAM_SET_CONFIG => {
                    if let Some(rep) = decode_set_config_reply(body) {
                        if matches!(rep.status, STATUS_OK | STATUS_SAME_CONFIG) {
                            if let Some(ref p) = self.pending {
                                if p.token == rep.token {
                                    self.pending_confirmed = true;
                                }
                            }
                        }
                    }
                }
                OP_STREAM_ACTIVATE_CONFIG => {
                    if body.len() >= 4 {
                        let status = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                        if status == STATUS_OK && self.pending.is_some() {
                            return self.promote_pending();
                        }
                    }
                }
                OP_STREAM_GET_RX_TABLE => {
                    let mut entries = [RxTableEntry::EMPTY; MAX_RX_STREAMS];
                    if let Ok((hdr_rep, count)) = decode_rx_table_reply(body, &mut entries) {
                        if hdr_rep.status == STATUS_OK && count > 0 {
                            let need_rebuild = self
                                .active
                                .as_ref()
                                .map(|a| a.token != hdr_rep.token)
                                .unwrap_or(true);
                            if need_rebuild {
                                let mut cfg = StreamConfig::empty();
                                cfg.token = hdr_rep.token;
                                cfg.sample_rate = self.sample_rate;
                                cfg.controller_guid = hdr_rep.controller_guid;
                                cfg.rx_count = count as u16;
                                for (idx, e) in entries[..count].iter().enumerate() {
                                    let mut map = [RxMapPair {
                                        stream_ch: 0,
                                        local_ch: 0,
                                    }; MAX_STREAM_CHANNELS];
                                    for (ch_i, &local_ch) in e.channels().iter().enumerate() {
                                        map[ch_i] = RxMapPair {
                                            stream_ch: ch_i as u16,
                                            local_ch,
                                        };
                                    }
                                    cfg.rx[idx] = RxStreamCfg {
                                        src_mac: e.src_mac,
                                        stream_id: e.stream_id,
                                        flags: 0,
                                        fpp: e.fpp,
                                        latency_samples: e.latency_samples,
                                        channel_count: e.channel_count,
                                        map,
                                    };
                                }
                                self.active = Some(cfg);
                                return Some(ObserverEvent::ActiveConfigChanged {
                                    token: hdr_rep.token,
                                    sample_rate: self.sample_rate,
                                    rx_streams: count as u16,
                                });
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        None
    }

    /// Observe an incoming `stream.audio` `config_token` addressed to `target_mac`.
    /// Promotes a confirmed pending config if the audio stream already switched to its token.
    pub fn observe_audio_token(&mut self, config_token: u32) -> Option<ObserverEvent> {
        if let Some(ref p) = self.pending {
            if p.token == config_token {
                return self.promote_pending();
            }
        }
        None
    }

    fn promote_pending(&mut self) -> Option<ObserverEvent> {
        let cfg = self.pending.take()?;
        self.pending_confirmed = false;
        if cfg.sample_rate > 0 {
            self.sample_rate = cfg.sample_rate;
        }
        if cfg.clock_master != Mac::ZERO {
            self.master_clock.mac = cfg.clock_master;
        }
        let token = cfg.token;
        let sr = self.sample_rate;
        let rx_streams = cfg.rx_count;
        self.active = Some(cfg);
        Some(ObserverEvent::ActiveConfigChanged {
            token,
            sample_rate: sr,
            rx_streams,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{encode_rx_table_reply, encode_set_config_reply};
    use crate::header::{SVC_VER_DEV, SVC_VER_STREAM};

    fn wrap_sg(
        svc: u16,
        svc_ver: u16,
        op: u8,
        reply: bool,
        body: &[u8],
    ) -> [u8; 512] {
        let mut buf = [0u8; 512];
        let hdr = CommonHeader {
            proto_version: 0x0501,
            context_id: 1,
            service_version: svc_ver,
            src_port: if reply { 0x64 + svc } else { svc },
            dst_port: if reply { svc } else { 0x64 + svc },
            opcode: op,
            msg_class: (svc as u8) | if reply { 0x80 } else { 0 },
            reserved: 0,
            cookie_a: 1,
            cookie_b: 0,
        };
        hdr.encode(&mut buf[..HEADER_LEN]).unwrap();
        buf[HEADER_LEN..HEADER_LEN + body.len()].copy_from_slice(body);
        buf
    }

    #[test]
    fn passive_observer_tracks_names_and_rx_table_fallback() {
        let target = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]);
        let lv1 = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x04]);
        let mut obs = PassiveTopologyObserver::new(target);

        // 1. Presence reply from LV1 / stagebox
        let mut pbody = [0u8; 32];
        pbody[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
        pbody[4..8].copy_from_slice(&1u32.to_le_bytes());
        pbody[8..12].copy_from_slice(&8u32.to_le_bytes());
        pbody[12..20].copy_from_slice(b"StageBox");
        let pkt = wrap_sg(SVC_DEV, SVC_VER_DEV, OP_DEV_PRESENCE, true, &pbody[..20]);
        let frame = EthFrame {
            src: lv1,
            dst: target,
            vlan_tci: None,
            payload: &pkt[..HEADER_LEN + 20],
        };
        assert_eq!(
            obs.observe_control_frame(&frame),
            Some(ObserverEvent::DeviceDiscovered { mac: lv1 })
        );
        assert_eq!(obs.device_name(lv1), Some("StageBox"));

        // 2. Fallback via get_rx_table reply
        let mut cfg = StreamConfig::empty();
        cfg.token = 0xfeed_beef;
        cfg.rx_count = 1;
        cfg.rx[0] = RxStreamCfg {
            src_mac: lv1,
            stream_id: 0,
            flags: 0x0380,
            fpp: 32,
            latency_samples: 32,
            channel_count: 2,
            map: {
                let mut m = [RxMapPair {
                    stream_ch: 0,
                    local_ch: 0,
                }; MAX_STREAM_CHANNELS];
                m[0] = RxMapPair {
                    stream_ch: 0,
                    local_ch: 0,
                };
                m[1] = RxMapPair {
                    stream_ch: 1,
                    local_ch: 1,
                };
                m
            },
        };
        let mut rbuf = [0u8; 256];
        let rn = encode_rx_table_reply(&cfg, 0, 16, &mut rbuf).unwrap();
        let rpkt = wrap_sg(SVC_STREAM, SVC_VER_STREAM, OP_STREAM_GET_RX_TABLE, true, &rbuf[..rn]);
        let rframe = EthFrame {
            src: target,
            dst: lv1,
            vlan_tci: None,
            payload: &rpkt[..HEADER_LEN + rn],
        };
        assert_eq!(
            obs.observe_control_frame(&rframe),
            Some(ObserverEvent::ActiveConfigChanged {
                token: 0xfeed_beef,
                sample_rate: 48_000,
                rx_streams: 1,
            })
        );
        let active = obs.active_config().unwrap();
        assert_eq!(active.find_rx_stream(lv1, 0).unwrap().channel_count, 2);

        // 3. Pending set_config + OK reply
        let mut sbuf = [0u8; 64];
        let sn = encode_set_config_reply(1, 0xaabb_ccdd, 0, 1, &mut sbuf).unwrap();
        let spkt = wrap_sg(SVC_STREAM, SVC_VER_STREAM, OP_STREAM_SET_CONFIG, true, &sbuf[..sn]);
        let sframe = EthFrame {
            src: target,
            dst: lv1,
            vlan_tci: None,
            payload: &spkt[..HEADER_LEN + sn],
        };
        assert_eq!(obs.observe_control_frame(&sframe), None);

        // 4. Ignore foreign clock domain sync.beacon once master_clock is known
        let master_a = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let foreign_b = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x99]);
        let mut m_body = [0u8; 16];
        m_body[0..6].copy_from_slice(&master_a.0);
        m_body[6] = 1;
        m_body[7] = 2;
        m_body[8..12].copy_from_slice(&48_000u32.to_le_bytes());
        let mpkt = wrap_sg(crate::header::SVC_CLOCK, crate::header::SVC_VER_CLOCK, OP_CLOCK_ANNOUNCE_MASTER, false, &m_body);
        let mframe = EthFrame {
            src: lv1,
            dst: target,
            vlan_tci: None,
            payload: &mpkt[..HEADER_LEN + 16],
        };
        assert!(matches!(obs.observe_control_frame(&mframe), Some(ObserverEvent::ClockUpdated { sample_rate: 48_000, .. })));

        let mut b_body = [0u8; 48];
        SyncBeacon {
            sample_time: 100,
            sample_rate: 96_000,
            config_token: 1,
            transition_state: 0,
            transition_value: 0,
            ..SyncBeacon::default()
        }
        .encode_body(&mut b_body)
        .unwrap();
        let bpkt = wrap_sg(SVC_SYNC, crate::header::SVC_VER_SYNC, OP_SYNC_BEACON, false, &b_body);
        let bframe = EthFrame {
            src: foreign_b,
            dst: Mac::BROADCAST,
            vlan_tci: None,
            payload: &bpkt[..HEADER_LEN + 48],
        };
        assert_eq!(obs.observe_control_frame(&bframe), None);
        assert_eq!(obs.sample_rate(), 48_000);
    }
}
