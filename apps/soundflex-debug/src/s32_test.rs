//! Two-node bench: the S32 supplies the clock. No application audio engine or DSP.
use soundflex_protocol::{
    audio::{encode_audio_packet, parse_audio_packet, AudioPacketHeader},
    eth::{encode_eth_frame, parse_eth_frame, Mac, MAX_ETH_FRAME_LEN},
    header::*,
};
use soundflex_runtime::{Link, RtGuard, TransportChoice, TransportConfig, TransportPurpose};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const RATE: u32 = 48000;
const HOST: Mac = Mac([2, 0, 0, 0, 0, 0x99]);
const FREQ: f64 = 997.0;
const LEVEL: f64 = 0.03162277660168379; // -30 dBFS peak
const HELP: &str = r#"soundflex-debug s32-test --iface NAME --target MAC|auto [--duration 10] [--fpp 8|16|32]
                         [--mac HOST_MAC] [--transport auto|npcap|...] [--loopback]
soundflex-debug s32-test --self-test

Dedicated bench only. Replaces current routes and selects S32 as 48 kHz master.
auto sends a presence request on the specified interface and requires exactly one S32flex.
Default: exchange silence for 10 seconds and check the incoming stream.
--loopback: send a -30 dBFS 997 Hz tone on OUT 1; connect only OUT 1 to IN 1,
            disconnect speakers and turn phantom power off first. OUT 2 stays silent.
Shutdown requests empty routes and releases ownership. Previous routes are not restored.
--self-test runs in memory without opening any network interface."#;

#[derive(Debug)]
struct Params {
    host: Mac,
    target: Mac,
    fpp: u16,
    seconds: u32,
    tone: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            host: HOST,
            target: Mac::BROADCAST,
            fpp: 16,
            seconds: 10,
            tone: false,
        }
    }
}

fn mac(s: &str) -> Result<Mac, String> {
    Mac::parse_str(s)
        .filter(|m| *m != Mac::ZERO && m.0[0] & 1 == 0)
        .ok_or_else(|| format!("expected unicast MAC, got {s}"))
}

pub fn run(stop: &AtomicBool) -> Result<(), String> {
    let mut args = std::env::args().skip(2).peekable();
    if args.peek().is_none()
        || args
            .peek()
            .is_some_and(|s| matches!(s.as_str(), "-h" | "--help"))
    {
        println!("{HELP}");
        return Ok(());
    }
    let mut p = Params::default();
    let mut iface = None;
    let mut choice = TransportChoice::Auto;
    let mut target = None;
    let mut host = None;
    let mut offline = false;
    while let Some(flag) = args.next() {
        let mut val = || {
            args.next()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--iface" => iface = Some(val()?),
            "--transport" => choice = TransportChoice::parse(&val()?)?,
            "--target" => {
                let v = val()?;
                target = Some(if v == "auto" {
                    Mac::BROADCAST
                } else {
                    mac(&v)?
                });
            }
            "--mac" => host = Some(mac(&val()?)?),
            "--duration" => p.seconds = val()?.parse().map_err(|_| "expected whole seconds")?,
            "--fpp" => p.fpp = val()?.parse().map_err(|_| "invalid fpp")?,
            "--loopback" => p.tone = true,
            "--self-test" => offline = true,
            _ => return Err(format!("unknown s32-test option: {flag}")),
        }
    }
    if !(1..=86400).contains(&p.seconds) || !matches!(p.fpp, 8 | 16 | 32) {
        return Err("duration must be 1..86400 seconds and fpp 8, 16 or 32".into());
    }
    if offline {
        if iface.is_some() || target.is_some() || host.is_some() || p.tone {
            return Err("use --self-test without hardware options".into());
        }
        return simulation::run();
    }
    let iface = iface
        .filter(|s| !s.is_empty())
        .ok_or("specify --iface (see list-ifaces)")?;
    p.target = target.ok_or("specify --target MAC or --target auto on a dedicated link")?;
    if choice == TransportChoice::VsgUdp {
        return Err("s32-test requires a physical L2 transport".into());
    }
    #[cfg(target_os = "linux")]
    if host.is_none() {
        p.host = soundflex_runtime::iface_hardware_mac(&iface).map_err(|e| e.to_string())?;
    }
    if let Some(h) = host {
        p.host = h;
    }
    if p.target == p.host {
        return Err("host and target cannot share a MAC".into());
    }
    let _rt = RtGuard::enter_pro_audio();
    let mut link = Link::open(&TransportConfig::new(
        iface,
        choice,
        TransportPurpose::Loopback { our_mac: p.host },
    ))
    .map_err(|e| e.to_string())?;
    eprintln!("{} host={}", link.summary(), p.host);
    let token = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u32)
        .max(1);
    session(&mut link, &mut p, stop, token, false)
}

trait Wire {
    fn send(&mut self, b: &[u8]) -> Result<(), String>;
    fn recv(&mut self, b: &mut [u8]) -> Result<Option<usize>, String>;
    fn drops(&self) -> Option<u64> {
        None
    }
}
impl Wire for Link {
    fn send(&mut self, b: &[u8]) -> Result<(), String> {
        self.send_raw(b).map_err(|e| e.to_string())
    }
    fn recv(&mut self, b: &mut [u8]) -> Result<Option<usize>, String> {
        self.recv_into(b)
            .map(|v| v.map(|(n, _)| n))
            .map_err(|e| e.to_string())
    }
    fn drops(&self) -> Option<u64> {
        self.kernel_stats()
            .map(|s| s.drop_kernel.saturating_add(s.drop_iface))
    }
}

fn word(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}
fn config(p: &Params, token: u32, enable: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(92);
    for v in [1, token, RATE] {
        b.extend(v.to_le_bytes())
    }
    b.extend(p.target.0);
    b.extend([0, 0]);
    b.extend(0u8..16);
    b.extend(1u32.to_le_bytes());
    let count = u16::from(enable);
    b.extend(count.to_le_bytes());
    b.extend(count.to_le_bytes());
    if enable {
        // One stereo stream each way, both addressed to the same laptop.
        for fields in [
            [0, 0, 4, p.fpp, 160, 0, 2, 0, 1],
            [0, 4, p.fpp, 160, 2, 0, 0, 1, 1],
        ] {
            b.extend(p.host.0);
            for v in fields {
                b.extend(v.to_le_bytes())
            }
        }
    }
    b
}

fn request(service: u16, opcode: u8, cookie: u32, body: &[u8]) -> Vec<u8> {
    let version = match service {
        SVC_DEV => SVC_VER_DEV,
        SVC_CLOCK => SVC_VER_CLOCK,
        SVC_STREAM => SVC_VER_STREAM,
        _ => unreachable!(),
    };
    let hdr = CommonHeader {
        proto_version: PROTO_VERSION,
        context_id: 0x06b9,
        service_version: version,
        src_port: service,
        dst_port: DEV_PORT_BASE + service,
        opcode,
        msg_class: 0,
        reserved: 0,
        cookie_a: cookie,
        cookie_b: 0x65787430,
    };
    let mut b = vec![0; HEADER_LEN + body.len()];
    hdr.encode(&mut b).unwrap();
    b[HEADER_LEN..].copy_from_slice(body);
    b
}
fn send(w: &mut impl Wire, p: &Params, data: &[u8]) -> Result<(), String> {
    let mut frame = [0; MAX_ETH_FRAME_LEN];
    let n = encode_eth_frame(p.host, p.target, None, data, &mut frame)
        .ok_or("oversized Ethernet frame")?;
    w.send(&frame[..n])
}
struct Controller<'a, W> {
    wire: &'a mut W,
    p: &'a Params,
    seq: u32,
    stop: &'a AtomicBool,
    cleaning: bool,
}
impl<W: Wire> Controller<'_, W> {
    fn command(&mut self, service: u16, op: u8, body: &[u8]) -> Result<Vec<u8>, String> {
        self.seq = self.seq.wrapping_add(1);
        let cookie = self.seq;
        let ping = service == SVC_DEV && op == OP_DEV_PRESENCE;
        let query = request(service, op, cookie, body);
        let mut buf = [0; MAX_ETH_FRAME_LEN];
        let mut found = None;
        let end = Instant::now() + Duration::from_millis(if ping { 600 } else { 900 });
        if !self.cleaning && self.stop.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        send(self.wire, self.p, &query)?;
        while Instant::now() < end {
            let Some(n) = self.wire.recv(&mut buf)? else {
                continue;
            };
            let Some(f) = parse_eth_frame(&buf[..n]) else {
                continue;
            };
            if f.dst != self.p.host
                || f.src == self.p.host
                || (!self.p.target.is_broadcast() && f.src != self.p.target)
            {
                continue;
            }
            let Some(h) = CommonHeader::decode(f.payload) else {
                continue;
            };
            if h.proto_version != PROTO_VERSION
                || !h.is_reply()
                || h.src_port != DEV_PORT_BASE + service
                || h.dst_port != service
                || h.opcode != op
                || h.cookie_a != cookie
            {
                continue;
            }
            let b = &f.payload[HEADER_LEN..];
            let status = word(b, 0).ok_or("short control reply")?;
            if status != STATUS_OK {
                return Err(format!(
                    "service {service} op {op:#x} status {status:#x}{}",
                    if status == STATUS_CLAIMED {
                        " (already claimed, refusing takeover)"
                    } else {
                        ""
                    }
                ));
            }
            if !ping {
                return Ok(b.to_vec());
            }
            let Some(len) = word(b, 8) else { continue };
            if f.src.0[..2] != [2, 0x53]
                || len > 32
                || b.get(12..12 + len as usize)
                    .is_none_or(|name| name.trim_ascii_end() != b"Dspro_sg4k")
            {
                continue;
            }
            if word(b, 4) == Some(1) && self.cleaning {
                return Ok(f.src.0.to_vec());
            }
            if self.cleaning {
                return Err("no claim to release".into());
            }
            if word(b, 4) != Some(0) {
                return Err(
                    "this host MAC is already assigned; stop the previous session first".into(),
                );
            }
            if found.is_some_and(|prev| prev != f.src) {
                return Err("multiple S32flex devices, use --target MAC".into());
            }
            found = Some(f.src);
            if !self.p.target.is_broadcast() {
                break;
            }
        }
        if let Some(m) = found {
            return Ok(m.0.to_vec());
        }
        Err(format!("timeout: service {service} op {op:#x} target {} (check interface, S32flex firmware and link)",self.p.target))
    }

    fn route(&mut self, token: u32, enabled: bool) -> Result<u32, String> {
        let reply = self.command(
            SVC_STREAM,
            OP_STREAM_SET_CONFIG,
            &config(self.p, token, enabled),
        )?;
        let count = u32::from(enabled);
        if word(&reply, 8) != Some(token) || word(&reply, 12) != Some(count | count << 16) {
            return Err("SET_CONFIG did not confirm token and stream counts".into());
        }
        let mut activate = token.to_le_bytes().to_vec();
        activate.extend([0, 0]);
        let r = self.command(SVC_STREAM, OP_STREAM_ACTIVATE_CONFIG, &activate)?;
        word(&r, 4).ok_or_else(|| "missing activation sample time".into())
    }
}

#[derive(Default)]
struct Meter {
    last: Option<u32>,
    frames: u64,
    gaps: u64,
    missing: u64,
    late: u64,
    bad: u64,
    peak: [f64; 2],
    squares: [f64; 2],
    sin: f64,
    cos: f64,
    samples: u64,
}
fn phase(st: u32) -> f64 {
    (st % RATE) as f64 * (std::f64::consts::TAU * FREQ / RATE as f64)
}
fn db(a: f64) -> f64 {
    20.0 * a.max(1e-9).log10()
}
impl Meter {
    fn accept(&mut self, st: u32, fpp: u16) -> bool {
        if let Some(last) = self.last {
            let delta = st.wrapping_sub(last);
            if delta == 0 || delta >= 0x80000000 {
                self.late += 1;
                return false;
            }
            if delta != u32::from(fpp) {
                self.gaps += 1;
                self.missing += u64::from(delta.saturating_sub(fpp.into()));
            }
        }
        self.last = Some(st);
        self.frames += 1;
        true
    }
    fn observe(&mut self, left: f32, right: f32, time: u32) {
        for (i, val) in [left, right].into_iter().enumerate() {
            if !val.is_finite() {
                self.bad += 1;
                continue;
            }
            let x = f64::from(val);
            self.peak[i] = self.peak[i].max(x.abs());
            self.squares[i] += x * x;
            if i == 0 {
                let (sin, cos) = phase(time).sin_cos();
                self.sin += x * sin;
                self.cos += x * cos;
            }
        }
        self.samples += 1;
    }
    fn tone_peak(&self) -> f64 {
        2.0 * self.sin.hypot(self.cos) / self.samples.max(1) as f64
    }
}

fn audio_frame(
    w: &mut impl Wire,
    p: &Params,
    token: u32,
    st: u32,
    elapsed: u32,
    ending: bool,
) -> Result<(), String> {
    let mut left = [0.0f32; 32];
    let right = [0.0f32; 32];
    if p.tone && !ending {
        for (k, x) in left[..usize::from(p.fpp)].iter_mut().enumerate() {
            let pos = elapsed + k as u32;
            let envelope =
                (pos.min((p.seconds * RATE).saturating_sub(pos)).min(480) as f64) / 480.0;
            *x = (LEVEL * phase(pos).sin() * envelope) as f32;
        }
    }
    let mut payload = [0; 320];
    let header = AudioPacketHeader {
        config_token: token,
        sample_time: st,
        fpp: p.fpp,
        stream_id: 0,
    };
    let n = encode_audio_packet(&header, &[&left, &right], &mut payload)
        .ok_or("audio encoding failed")?;
    send(w, p, &payload[..n])
}

fn measure(w: &mut impl Wire, p: &Params, token: u32, stop: &AtomicBool) -> Result<Meter, String> {
    let start = Instant::now();
    let mut last = start;
    let mut first = None;
    let mut m = Meter::default();
    let mut buf = [0; MAX_ETH_FRAME_LEN];
    let mut ch = [[0f32; 32]; 2];
    // Ignore the analog mute/relay settling period, then measure for the requested duration.
    let warm = RATE;
    let span = p.seconds * RATE;
    let mut sent = 0;
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err("interrupted".into());
        }
        if last.elapsed() > Duration::from_secs(if first.is_none() { 4 } else { 1 })
            || start.elapsed() > Duration::from_secs(u64::from(p.seconds) + 6)
        {
            return Err(format!("audio timeout after {} valid packets; check SoundGrid primary, clock, port and RX filter",m.frames));
        }
        let Some(n) = w.recv(&mut buf)? else { continue };
        let Some(f) = parse_eth_frame(&buf[..n]) else {
            continue;
        };
        if f.src != p.target || f.dst != p.host {
            continue;
        }
        if word(f.payload, 0).map(|v| v as u16) != Some(PROTO_VERSION)
            || f.payload.get(4..6) != Some(&SVC_VER_STREAM.to_le_bytes()[..])
        {
            continue;
        }
        let Some(pkt) = parse_audio_packet(f.payload) else {
            continue;
        };
        let h = pkt.header;
        if h.config_token != token || h.stream_id != 0 {
            continue;
        }
        if h.fpp != p.fpp || pkt.samples_raw.len() != usize::from(p.fpp) * 8 {
            return Err("unexpected audio packet dimensions".into());
        }
        if !m.accept(h.sample_time, p.fpp) {
            continue;
        }
        last = Instant::now();
        let pos = h
            .sample_time
            .wrapping_sub(*first.get_or_insert(h.sample_time));
        if pos > span + warm + RATE {
            return Err("unexpected sample clock jump".into());
        }
        let elapsed = pos.saturating_sub(warm);
        // Use the S32 clock, never a Windows sleep or a wall-clock packet schedule.
        audio_frame(
            w,
            p,
            token,
            h.sample_time,
            elapsed,
            pos < warm || elapsed >= span,
        )?;
        if elapsed >= span + 4800 {
            break;
        }
        if pos < warm || elapsed >= span {
            continue;
        }
        for (i, channel) in ch.iter_mut().enumerate() {
            pkt.read_channel_f32(i, channel)
                .ok_or("short stereo packet")?;
        }
        for k in 0..usize::from(p.fpp) {
            m.observe(ch[0][k], ch[1][k], elapsed + k as u32);
        }
        sent += 1;
    }
    if sent == 0 {
        return Err("no samples in measurement window".into());
    }
    Ok(m)
}

fn session(
    w: &mut impl Wire,
    p: &mut Params,
    stop: &AtomicBool,
    token: u32,
    offline: bool,
) -> Result<(), String> {
    let detected = Controller {
        wire: w,
        p,
        seq: token,
        stop,
        cleaning: false,
    }
    .command(SVC_DEV, OP_DEV_PRESENCE, &[])?;
    p.target = Mac(detected.try_into().map_err(|_| "invalid target address")?);
    eprintln!(
        "[s32-test] target={} 48000 Hz stereo fpp={} {}{}",
        p.target,
        p.fpp,
        if offline { "SIMULATED " } else { "" },
        if p.tone {
            "997 Hz OUT1 -> IN1"
        } else {
            "silent TX"
        }
    );
    let mut c = Controller {
        wire: w,
        p,
        seq: token.wrapping_add(1),
        stop,
        cleaning: false,
    };
    if let Err(e) = c.command(SVC_DEV, OP_DEV_CLAIM, &[]) {
        // Presence showed our MAC unassigned before the claim. If the reply was
        // lost, only release after a directed query confirms we became owner.
        if e.starts_with("timeout:") {
            c.cleaning = true;
            if c.command(SVC_DEV, OP_DEV_PRESENCE, &[]).is_ok() {
                c.command(SVC_DEV, OP_DEV_RELEASE, &[])
                    .map_err(|err| format!("{e}; release: {err}"))?;
            }
        }
        return Err(e);
    }
    let mut configured = false;
    let before = c.wire.drops();
    let result = (|| {
        let mut clock = p.target.0.to_vec();
        clock.extend([1, 1]);
        clock.extend(RATE.to_le_bytes());
        clock.extend([0; 4]);
        c.command(SVC_CLOCK, OP_CLOCK_ANNOUNCE_MASTER, &clock)?;
        configured = true;
        let at = c.route(token, true)?;
        eprintln!("[s32-test] token={token:08x} activation={at}, warming up for 1 s");
        measure(c.wire, p, token, stop)
    })();
    let drops = c.wire.drops().zip(before).map(|(a, b)| a.saturating_sub(b));
    c.cleaning = true;
    let mut cleaned = true;
    if configured {
        if let Err(e) = c.route(token.wrapping_add(1).max(1), false) {
            eprintln!("warning: clearing routes: {e}");
            cleaned = false;
        } else if !offline {
            std::thread::sleep(Duration::from_millis(300));
        }
    }
    if let Err(e) = c.command(SVC_DEV, OP_DEV_RELEASE, &[]) {
        eprintln!("warning: release: {e}");
        cleaned = false;
    }
    let m = result?;
    let rms = m.squares.map(|v| (v / m.samples.max(1) as f64).sqrt());
    let level = m.tone_peak();
    let tone_ok = level > 0.0001 && level > rms[0] && m.peak[0] < 0.999;
    let pass = cleaned
        && m.gaps == 0
        && m.bad == 0
        && m.late == 0
        && drops.unwrap_or(0) == 0
        && m.samples == u64::from(p.seconds) * u64::from(RATE)
        && (!p.tone || tone_ok);
    println!(
        r#"{{"test":"s32","simulated":{},"target":"{}","mode":"{}","rate":48000,"fpp":{},"frames_each_way":{},"samples_measured":{},"gaps":{},"missing_samples":{},"duplicate_or_late":{},"nonfinite":{},"capture_drops":{},"input_rms_dbfs":[{:.2},{:.2}],"input_peak_dbfs":[{:.2},{:.2}],"in1_997_dbfs":{:.2},"cleanup_ack":{},"pass":{}}}"#,
        offline,
        p.target,
        if p.tone { "analog" } else { "digital" },
        p.fpp,
        m.frames,
        m.samples,
        m.gaps,
        m.missing,
        m.late,
        m.bad,
        drops.map_or_else(|| "null".to_string(), |n| n.to_string()),
        db(rms[0]),
        db(rms[1]),
        db(m.peak[0]),
        db(m.peak[1]),
        db(level),
        cleaned,
        pass
    );
    if pass {
        Ok(())
    } else {
        Err("measurement or cleanup failed; see JSON counters".into())
    }
}

mod simulation;
