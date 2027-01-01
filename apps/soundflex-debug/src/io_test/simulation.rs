//! In-memory protocol peer plus a synthetic, packet-delayed analog return.
//! No adapters, sockets or audio devices are opened by this path.
use super::*;
use soundflex_protocol::node::NodeCore;
use std::collections::VecDeque;

const DUT: Mac = Mac([2, 0xab, 0x11, 0x22, 0x33, 0x44]);
struct Peer {
    node: NodeCore,
    pending: VecDeque<Vec<u8>>,
    time: u64,
    st: u32,
    echo: Vec<u8>,
    delay: VecDeque<u8>,
    fpp: u16,
    active: u32,
    lead: u16,
    mirror: bool,
}
impl Peer {
    fn new(model: DeviceChoice, fpp: u16) -> Self {
        Self {
            node: NodeCore::simulate(
                &hardware_device(model, DUT).expect("validated hardware profile"),
                0,
            ),
            pending: VecDeque::new(),
            time: 0,
            st: u32::MAX - 1599,
            echo: vec![],
            delay: VecDeque::new(),
            fpp,
            active: 0,
            lead: 0,
            mirror: false,
        }
    }
}
impl Wire for Peer {
    fn send(&mut self, b: &[u8]) -> Result<(), String> {
        let f = parse_eth_frame(b).ok_or("invalid outbound Ethernet frame")?;
        if let Some(pkt) = parse_audio_packet(f.payload) {
            let at_st = self
                .st
                .wrapping_sub(u32::from(self.fpp))
                .wrapping_add(self.lead.into());
            let expect = self
                .node
                .activation()
                .filter(|(_, at)| at_st.wrapping_sub(*at) < 0x80000000)
                .map_or(self.active, |(tok, _)| tok);
            if pkt.header.config_token != expect || pkt.header.sample_time != at_st {
                return Err("inconsistent audio timestamp or token".into());
            }
            self.echo = f.payload.to_vec();
            // One packet already elapses between send and recv. Queue the
            // balance in planar sample bytes, including non-integral packets.
            for x in &mut self.echo[34..34 + 4 * self.fpp as usize] {
                self.delay.push_back(*x);
                *x = self.delay.pop_front().unwrap();
            }
            return Ok(());
        }
        if self.active == 0 {
            self.time += 2000;
        }
        self.node.handle_frame(&f, self.time, |r| {
            let mut reply = vec![0; MAX_ETH_FRAME_LEN];
            let n = r.encode_eth(DUT, &mut reply).unwrap();
            reply.truncate(n);
            self.pending.push_back(reply);
        });
        Ok(())
    }
    fn recv(&mut self, b: &mut [u8]) -> Result<Option<usize>, String> {
        if let Some(reply) = self.pending.pop_front() {
            b[..reply.len()].copy_from_slice(&reply);
            return Ok(Some(reply.len()));
        }
        if self.active == 0 {
            self.time += 5000;
        } else {
            let delta = self.st.wrapping_sub(self.node.sample_time_now(self.time));
            if delta > 64 {
                return Err(format!("bad simulated clock delta {delta}"));
            }
            self.time +=
                (u64::from(delta) * 1_000_000).div_ceil(u64::from(self.node.sample_rate()));
        }
        self.node.tick(self.time, |_| {});
        let Some(cfg) = self.node.active_config() else {
            return Ok(None);
        };
        if self.node.running_token() == 0 || !self.node.is_clock_master() {
            return Ok(None);
        }
        if cfg.tx_count == 0 {
            // SET_CONFIG stages an empty table while the old one keeps running.
            if self.active == 0
                || self
                    .node
                    .activation()
                    .is_some_and(|(t, at)| t == cfg.token && self.st.wrapping_sub(at) < 0x80000000)
            {
                return Ok(None);
            }
        } else {
            let tx = &cfg.tx_streams()[0];
            let rx = cfg.rx_streams().first().ok_or("no RX")?;
            if tx.dst_mac != HOST
                || rx.src_mac != HOST
                || !(tx.channels() == [0, 1] || tx.channels() == [0, 0])
                || rx.map().len() != 2
                || tx.fpp != self.fpp
                || rx.fpp != self.fpp
            {
                return Err("wrong simulated routes".into());
            }
            if self.active == 0 {
                self.st = self.node.sample_time_now(self.time);
                self.delay.resize(
                    4 * (rx.latency_samples + self.lead).saturating_sub(self.fpp) as usize,
                    0,
                );
            }
            // The hardware bank selects by sample timestamp. The control task's
            // microsecond deadline can be observed one poll later.
            if self.node.activation().is_some_and(|(token, at)| {
                token == cfg.token && self.st.wrapping_sub(at) < 0x8000_0000
            }) {
                self.active = cfg.token;
                self.mirror = tx.channels() == [0, 0];
            }
        }
        if self.echo.is_empty() {
            let zero = [0f32; 32];
            self.echo.resize(320, 0);
            let n = encode_audio_packet(
                &AudioPacketHeader {
                    config_token: cfg.token,
                    sample_time: self.st,
                    fpp: self.fpp,
                    stream_id: 0,
                },
                &[&zero, &zero],
                &mut self.echo,
            )
            .unwrap();
            self.echo.truncate(n);
        }
        self.echo[14..18].copy_from_slice(&self.active.to_le_bytes());
        if self.mirror {
            let end = 34 + 4 * self.fpp as usize;
            self.echo.copy_within(34..end, end);
        }
        self.echo[26..30].copy_from_slice(&self.st.to_le_bytes());
        self.st = self.st.wrapping_add(u32::from(self.fpp));
        Ok(encode_eth_frame(DUT, HOST, None, &self.echo, b))
    }
}
pub(super) fn point(p: &mut Params) -> Result<(), String> {
    let mut peer = Peer::new(p.model, p.fpp);
    peer.lead = p.tx_lead;
    p.target = DUT;
    p.tone = true;
    session(&mut peer, p, &AtomicBool::new(false), 0x1a2b3c4d, true)?;
    let (_, at) = peer.node.activation().ok_or("missing cleanup activation")?;
    let end = peer.st.wrapping_add(p.tx_lead.into());
    if end.wrapping_sub(at) >= u32::from(p.fpp) {
        return Err("return stream did not reach scheduled cleanup".into());
    }
    if peer.delay.len() != 4 * (p.latency + p.tx_lead).saturating_sub(p.fpp) as usize {
        return Err("simulated RX latency mismatch".into());
    }
    if peer.node.owner().is_some()
        || peer
            .node
            .active_config()
            .is_none_or(|cfg| cfg.tx_count != 0 || cfg.rx_count != 0)
    {
        return Err("simulated cleanup failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fault {
        peer: Peer,
        drop_reply: Option<(u16, u8)>,
        silent: bool,
        ambiguous: bool,
        fault: Option<&'static str>,
        packets: u32,
    }
    impl Wire for Fault {
        fn send(&mut self, b: &[u8]) -> Result<(), String> {
            self.peer.send(b)?;
            let f = parse_eth_frame(b).unwrap();
            let h = CommonHeader::decode(f.payload).unwrap();
            if self.drop_reply == Some((h.src_port, h.opcode)) {
                self.peer.pending.clear();
                self.drop_reply = None;
            }
            if self.silent && h.is_audio() {
                self.peer.echo[34..].fill(0);
            }
            if self.ambiguous && h.opcode == OP_DEV_PRESENCE {
                let mut second = self.peer.pending.back().unwrap().clone();
                second[11] ^= 1;
                self.peer.pending.push_back(second);
            }
            Ok(())
        }
        fn recv(&mut self, b: &mut [u8]) -> Result<Option<usize>, String> {
            let Some(n) = self.peer.recv(b)? else {
                return Ok(None);
            };
            let frame = parse_eth_frame(&b[..n]).unwrap();
            if let Some(audio) = parse_audio_packet(frame.payload) {
                self.packets += 1;
                let off = n - audio.samples_raw.len();
                let mid = off + audio.samples_raw.len() / 2;
                match self.fault {
                    Some("dropout") if (4000..4010).contains(&self.packets) => b[off..mid].fill(0),
                    Some("spike") if self.packets == 4000 => {
                        b[off..off + 4].copy_from_slice(&0.4f32.to_le_bytes())
                    }
                    Some("mirror") if self.peer.mirror => b[mid..n].fill(0),
                    Some("leak") if !self.peer.mirror => b.copy_within(off..mid, mid),
                    Some("token") if self.peer.mirror => b[off - 20] ^= 1,
                    _ => {}
                }
            }
            Ok(Some(n))
        }
    }
    fn faulty() -> Fault {
        Fault {
            peer: Peer::new(DeviceChoice::DigiGridD, 16),
            drop_reply: None,
            silent: false,
            ambiguous: false,
            fault: None,
            packets: 0,
        }
    }
    fn bench() -> Params {
        Params {
            target: DUT,
            seconds: 1,
            tone: true,
            ..Params::new(DeviceChoice::DigiGridD)
        }
    }
    #[test]
    fn injected_audio_and_route_faults_fail_and_release() {
        for fault in ["dropout", "spike", "mirror", "leak", "token"] {
            let mut w = faulty();
            w.fault = Some(fault);
            let mut p = bench();
            p.patches = 1;
            let e = session(&mut w, &mut p, &AtomicBool::new(false), 123, true).unwrap_err();
            if fault == "token" {
                assert!(e.contains("wrong token"), "{e}");
            } else {
                assert_eq!(e, "measurement failed", "{fault}");
            }
            assert_eq!(w.peer.node.owner(), None);
        }
    }
    #[test]
    fn missing_analog_return_and_muted_digital() {
        let mut w = faulty();
        w.silent = true;
        let mut p = bench();
        assert!(session(&mut w, &mut p, &AtomicBool::new(false), 123, true)
            .unwrap_err()
            .contains("measurement"));
        assert_eq!(w.peer.node.owner(), None);
        let mut w = faulty();
        p.tone = false;
        session(&mut w, &mut p, &AtomicBool::new(false), 456, true).unwrap();
    }
    #[test]
    fn refuse_ambiguous_or_busy_device() {
        let mut w = faulty();
        w.ambiguous = true;
        assert!(session(
            &mut w,
            &mut Params::new(DeviceChoice::DigiGridD),
            &AtomicBool::new(false),
            1,
            true
        )
        .unwrap_err()
        .contains("multiple"));
        assert_eq!(w.peer.node.owner(), None);
        let other = Mac([2, 1, 2, 3, 4, 5]);
        let mut p = bench();
        p.host = other;
        send(&mut w.peer, &p, &request(SVC_DEV, OP_DEV_CLAIM, 77, &[])).unwrap();
        w.peer.pending.clear();
        assert!(
            session(&mut w.peer, &mut bench(), &AtomicBool::new(false), 10, true)
                .unwrap_err()
                .contains("already claimed")
        );
        assert_eq!(w.peer.node.owner(), Some(other));
    }
    #[test]
    fn lost_control_ack_releases_only_our_claim() {
        for op in [(SVC_DEV, OP_DEV_CLAIM), (SVC_STREAM, OP_STREAM_SET_CONFIG)] {
            let mut w = faulty();
            w.drop_reply = Some(op);
            let err = session(&mut w, &mut bench(), &AtomicBool::new(false), 23, true).unwrap_err();
            assert!(err.starts_with("timeout:"), "{err}");
            assert_eq!(w.peer.node.owner(), None);
        }
    }
    #[test]
    fn auto_ignores_other_models_on_the_same_link() {
        let mut p = Params::new(DeviceChoice::DigiGridD);
        p.seconds = 1;
        let mut peer = Peer::new(p.model, 16);
        let mut other = Peer::new(DeviceChoice::DsproSg1000, 16);
        send(&mut other, &p, &request(SVC_DEV, OP_DEV_PRESENCE, 101, &[])).unwrap();
        let mut reply = other.pending.pop_front().unwrap();
        reply[11] ^= 1;
        peer.pending.push_back(reply);
        session(&mut peer, &mut p, &AtomicBool::new(false), 100, true).unwrap();
        assert_eq!(p.target, DUT);
    }

    #[test]
    fn wrong_model_does_not_claim_even_with_an_explicit_address() {
        let mut peer = Peer::new(DeviceChoice::DsproSg4000, 16);
        let err = session(&mut peer, &mut bench(), &AtomicBool::new(false), 12, true).unwrap_err();
        assert!(err.contains("expected digigrid-d"), "{err}");
        assert_eq!(peer.node.owner(), None);
        assert!(profile(DeviceChoice::DigiGridQ).is_err());
        assert!(profile(DeviceChoice::Driver).is_err());
    }

    #[test]
    fn offline() {
        for &(_, model) in DeviceChoice::MODELS {
            if profile(model).is_ok() {
                let mut p = Params {
                    seconds: 2,
                    patches: 2,
                    ..Params::new(model)
                };
                series(&mut p, false, false, true, |p, _| point(p)).unwrap();
            }
        }
    }
    #[test]
    fn queued_playout_switches_token_before_capture_and_drains() {
        let mut p = Params {
            rate: 96000,
            fpp: 16,
            latency: 64,
            tx_lead: 128,
            patches: 2,
            seconds: 2,
            ..Params::new(DeviceChoice::DsproSg4000)
        };
        point(&mut p).unwrap();
    }
    #[test]
    fn host_deadline_counts_use_rate_and_queued_samples() {
        let mut p = bench();
        p.rate = 96000;
        p.latency = 64;
        let mut m = Meter::default();
        m.host_age(666, &p);
        m.host_age(667, &p);
        assert_eq!(m.over_budget, 1);
        p.tx_lead = 128;
        m.host_age(1999, &p);
        assert_eq!(m.over_budget, 1);
        m.host_age(2000, &p);
        assert_eq!(m.over_budget, 2);
        assert_eq!(m.max_age_us, Some(2000));
    }
    #[test]
    fn discontinuities_and_wrap() {
        let mut m = Meter::default();
        assert!(m.accept(u32::MAX - 15, 16));
        assert!(m.accept(0, 16));
        assert!(!m.accept(0, 16));
        assert!(!m.accept(u32::MAX - 15, 16));
        assert!(m.accept(48, 16));
        assert_eq!((m.late, m.gaps, m.missing), (2, 1, 32));
        m.observe(f32::NAN, f32::INFINITY, 48, RATE, false);
        assert_eq!(m.bad, 2);
    }
}
