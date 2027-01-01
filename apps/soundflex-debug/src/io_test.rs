//! Two-node bench: the selected device supplies the clock. No application audio engine or DSP.
use super::{hardware_device, DeviceChoice};
use soundflex_protocol::device::SoundGridDevice;
use soundflex_protocol::node::{HardwareProfile, NodeProfile};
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
const HELP: &str = r#"soundflex-debug io-test --device MODEL --iface NAME --target MAC|auto [--duration 10] [--fpp 8|16|32]
                         [--rx-stats s32:COM6] [--cpu LIST] [--mac HOST_MAC] [--transport auto|npcap|...] [--loopback]
                         [--rate 48000|96000] [--patches N] [--tx-lead SAMPLES] [--latency SAMPLES | --sweep]
soundflex-debug io-test --device MODEL --self-test

Dedicated bench only. Replaces current routes and selects the device as master (default 48000 Hz).
--rx-stats s32:COM6 adds device-side pass criteria using an explicit Windows USB console.
--tx-lead advances generated TX timestamps by whole packets (default 0).
--patches N switches the second capture slot between IN 2 and IN 1 once per second.
--sweep runs 32/48/64/96/128/160 sample RX latency at each supported fpp (or just --fpp).
Duration is per point. Digital checks packet continuity only. Use loopback to check audio.
auto sends a presence request on the specified interface and requires exactly one matching device.
Default: exchange silence for 10 seconds and check the incoming stream.
--loopback: send a -30 dBFS 997 Hz tone on OUT 1; connect only OUT 1 to IN 1,
            disconnect speakers and turn phantom power off first. OUT 2 stays silent.
Shutdown requests empty routes and releases ownership. Previous routes are not restored.
--self-test runs in memory without opening any network interface."#;

#[derive(Debug)]
struct Params {
    model: DeviceChoice,
    host: Mac,
    target: Mac,
    fpp: u16,
    rate: u32,
    patches: u32,
    latency: u16,
    tx_lead: u16,
    rx_stats: Option<String>,
    seconds: u32,
    tone: bool,
}
impl Params {
    fn new(model: DeviceChoice) -> Self {
        Self {
            model,
            host: HOST,
            target: Mac::BROADCAST,
            fpp: 16,
            rate: RATE,
            patches: 0,
            latency: 160,
            tx_lead: 0,
            rx_stats: None,
            seconds: 10,
            tone: false,
        }
    }
}

fn profile(model: DeviceChoice) -> Result<HardwareProfile, String> {
    let NodeProfile::HardwareIo(hw) = hardware_device(model, Mac::ZERO)?.profile() else {
        return Err("expected a hardware I/O profile".into());
    };
    let caps = hw.caps;
    let rate_idx = caps
        .active_rates()
        .iter()
        .position(|&rate| rate == RATE)
        .ok_or_else(|| format!("{} lacks 48 kHz support", model.name()))?;
    let (rx, tx) = caps.channels_for_rate_idx(rate_idx, hw.rx_channels, hw.tx_channels);
    if rx < 2
        || tx < 2
        || !hw.allow_master
        || !hw.has_service(SVC_CLOCK)
        || !hw.has_service(SVC_STREAM)
    {
        return Err(format!(
            "{} cannot run the stereo, device-master test (RX {rx}, TX {tx})",
            model.name()
        ));
    }
    Ok(hw)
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
        let supported = DeviceChoice::MODELS
            .iter()
            .filter_map(|(name, model)| profile(*model).is_ok().then_some(*name))
            .collect::<Vec<_>>();
        println!("Stereo profiles: {}", supported.join(", "));
        return Ok(());
    }
    let mut model = None;
    let mut seconds = None;
    let mut fpp = None;
    let mut latency = None;
    let mut tx_lead = 0;
    let mut sweep = false;
    let mut patches = 0;
    let mut rate = RATE;
    let mut tone = false;
    let mut iface = None;
    let mut choice = TransportChoice::Auto;
    let mut target = None;
    let mut host = None;
    let mut affinity = None;
    let mut rx_stats = None;
    let mut offline = false;
    while let Some(flag) = args.next() {
        let mut val = || {
            args.next()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--device" => {
                if model.is_some() {
                    return Err("specify --device only once".into());
                }
                model = Some(DeviceChoice::parse(&val()?)?);
            }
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
            "--rx-stats" => rx_stats = Some(val()?),
            "--cpu" => affinity = Some(soundflex_runtime::parse_cpu_mask(&val()?)?),
            "--mac" => host = Some(mac(&val()?)?),
            "--duration" => seconds = Some(val()?.parse().map_err(|_| "expected whole seconds")?),
            "--fpp" => fpp = Some(val()?.parse().map_err(|_| "invalid fpp")?),
            "--sweep" => sweep = true,
            "--tx-lead" => tx_lead = val()?.parse().map_err(|_| "invalid tx lead")?,
            "--latency" => latency = Some(val()?.parse().map_err(|_| "invalid latency")?),
            "--patches" => patches = val()?.parse().map_err(|_| "invalid patch count")?,
            "--rate" => rate = val()?.parse().map_err(|_| "invalid rate")?,
            "--loopback" => tone = true,
            "--self-test" => offline = true,
            _ => return Err(format!("unknown io-test option: {flag}")),
        }
    }
    let model = model.ok_or("missing --device MODEL (see io-test --help)")?;
    let hw = profile(model)?;
    let seconds = seconds.unwrap_or(if offline { patches.max(1) } else { 10 });
    let fixed = fpp.is_some();
    let fpp = fpp.unwrap_or(16);
    if sweep && latency.is_some() {
        return Err("choose --sweep or --latency".into());
    }
    let latency = latency.unwrap_or(160);
    let idx = hw
        .caps
        .active_rates()
        .iter()
        .position(|&r| r == rate)
        .ok_or("unsupported sample rate")?;
    let (rx, tx) = hw
        .caps
        .channels_for_rate_idx(idx, hw.rx_channels, hw.tx_channels);
    if !matches!(rate, 48000 | 96000)
        || rx < 2
        || tx < 2
        || !(4..=240 - fpp.min(240)).contains(&latency)
        || seconds > (u32::MAX / rate) - 3
        || patches > seconds
    {
        return Err(
            "check stereo rate, duration, patches <= seconds and latency 4..240-fpp".into(),
        );
    }
    let mut p = Params {
        rx_stats,
        rate,
        latency,
        tx_lead,
        patches,
        seconds,
        fpp,
        tone,
        ..Params::new(model)
    };
    if !(hw.caps.tx_block_size_min..=hw.caps.tx_block_size_max).contains(&fpp)
        || !(hw.caps.rx_block_size_min..=hw.caps.rx_block_size_max).contains(&fpp)
    {
        return Err(format!("{} does not support fpp {fpp}", model.name()));
    }
    if !(1..=86400).contains(&p.seconds) || !matches!(p.fpp, 8 | 16 | 32) {
        return Err("duration must be 1..86400 seconds and fpp 8, 16 or 32".into());
    }
    let max_fpp = if !fixed && (offline || sweep) {
        32
    } else {
        fpp
    };
    let max_lat = if sweep { 160 } else { latency };
    if !tx_lead.is_multiple_of(max_fpp) || tx_lead.saturating_add(max_lat) > 240 - max_fpp {
        return Err("tx lead must be packet aligned and lead + latency + fpp <= 240".into());
    }
    if offline {
        if p.rx_stats.is_some()
            || affinity.is_some()
            || iface.is_some()
            || target.is_some()
            || host.is_some()
            || p.tone
        {
            return Err("use --self-test without hardware options".into());
        }
        if p.patches == 0 {
            p.patches = 1;
        }
        return series(&mut p, sweep, fixed, true, |p, _| simulation::point(p));
    }
    let iface = iface
        .filter(|s| !s.is_empty())
        .ok_or("specify --iface (see list-ifaces)")?;
    p.target = target.ok_or("specify --target MAC or --target auto on a dedicated link")?;
    if choice == TransportChoice::VsgUdp {
        return Err("io-test requires a physical L2 transport".into());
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
    if let Some(mask) = affinity {
        soundflex_runtime::set_current_thread_affinity(mask).map_err(|e| e.to_string())?;
    }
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
    series(&mut p, sweep, fixed, false, |p, i| {
        if stop.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        session(
            &mut link,
            p,
            stop,
            token.wrapping_add(i * 200_000).max(1),
            false,
        )
    })
}

fn series(
    p: &mut Params,
    sweep: bool,
    fixed: bool,
    offline: bool,
    mut point: impl FnMut(&mut Params, u32) -> Result<(), String>,
) -> Result<(), String> {
    let caps = profile(p.model)?.caps;
    let base = p.fpp;
    let latency = p.latency;
    let mut index = 0;
    let mut failures = 0;
    for fpp in [8, 16, 32] {
        if (fixed || !(sweep || offline)) && fpp != base {
            continue;
        }
        if !(caps.tx_block_size_min..=caps.tx_block_size_max).contains(&fpp)
            || !(caps.rx_block_size_min..=caps.rx_block_size_max).contains(&fpp)
        {
            continue;
        }
        p.fpp = fpp;
        for &lat in if sweep {
            &[32, 48, 64, 96, 128, 160][..]
        } else {
            std::slice::from_ref(&latency)
        } {
            if lat > 240 - fpp {
                return Err(format!("latency {lat} out of range for fpp {fpp}"));
            }
            p.latency = lat;
            match point(p, index) {
                Err(e) if sweep && e == "measurement failed" => failures += 1,
                other => other?,
            }
            index += 1;
        }
    }
    if failures > 0 || index == 0 {
        return Err(format!("{failures}/{index} points failed"));
    }
    Ok(())
}

trait Wire {
    fn send(&mut self, b: &[u8]) -> Result<(), String>;
    fn recv(&mut self, b: &mut [u8]) -> Result<Option<usize>, String>;
    fn recv_timed(&mut self, b: &mut [u8]) -> Result<Option<(usize, Option<u64>)>, String> {
        self.recv(b).map(|n| n.map(|n| (n, None)))
    }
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
    #[cfg(windows)]
    fn recv_timed(&mut self, b: &mut [u8]) -> Result<Option<(usize, Option<u64>)>, String> {
        self.recv_into(b)
            .map(|v| v.map(|(n, ts)| (n, Some(ts))))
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
fn config(p: &Params, token: u32, enable: bool, mirror: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(92);
    for v in [1, token, p.rate] {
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
            [0, 0, 4, p.fpp, 160, 0, 2, 0, u16::from(!mirror)],
            [0, 4, p.fpp, p.latency, 2, 0, 0, 1, 1],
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
        let expected = if ping {
            Some(profile(self.p.model)?)
        } else {
            None
        };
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
            // A broadcast can receive replies from unrelated devices. Match
            // the requested identity before interpreting ownership or status.
            if let Some(hw) = &expected {
                let Some(len) = word(b, 8) else { continue };
                let Some(name) = b.get(12..12 + len.min(32) as usize) else {
                    continue;
                };
                let wanted = hw.presence_name_bytes();
                if len > 32 || name.trim_ascii_end() != wanted.trim_ascii_end() {
                    if !self.p.target.is_broadcast() {
                        return Err(format!(
                            "{} reports {:?}, expected {} ({:?})",
                            f.src,
                            String::from_utf8_lossy(name),
                            self.p.model.name(),
                            String::from_utf8_lossy(wanted)
                        ));
                    }
                    continue;
                }
            }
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
                return Err("multiple matching devices, use --target MAC".into());
            }
            found = Some(f.src);
            if !self.p.target.is_broadcast() {
                break;
            }
        }
        if let Some(m) = found {
            return Ok(m.0.to_vec());
        }
        Err(format!("timeout: service {service} op {op:#x} target {} (check interface, {} identity and link)",self.p.target,self.p.model.name()))
    }

    fn route(&mut self, token: u32, enabled: bool) -> Result<u32, String> {
        let reply = self.command(
            SVC_STREAM,
            OP_STREAM_SET_CONFIG,
            &config(self.p, token, enabled, false),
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
    patches: u32,
    history: [f64; 2],
    residual: f64,
    quiet: u32,
    quiet_max: u32,
    leak: [f64; 2],
    leak_n: u64,
    mirror_errors: u64,
    max_age_us: Option<u64>,
    over_budget: u64,
}
fn phase(st: u32, rate: u32) -> f64 {
    (st % rate) as f64 * (std::f64::consts::TAU * FREQ / rate as f64)
}
fn db(a: f64) -> f64 {
    20.0 * a.max(1e-9).log10()
}
impl Meter {
    fn host_age(&mut self, us: u64, p: &Params) {
        self.max_age_us = Some(self.max_age_us.unwrap_or(0).max(us));
        if us.saturating_mul(u64::from(p.rate)) >= u64::from(p.latency + p.tx_lead) * 1_000_000 {
            self.over_budget += 1;
        }
    }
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
    fn observe(&mut self, left: f32, right: f32, time: u32, rate: u32, settled: bool) {
        for (i, val) in [left, right].into_iter().enumerate() {
            if !val.is_finite() {
                self.bad += 1;
                continue;
            }
            let x = f64::from(val);
            self.peak[i] = self.peak[i].max(x.abs());
            self.squares[i] += x * x;
            if i == 0 {
                let (sin, cos) = phase(time, rate).sin_cos();
                // A stationary sine satisfies this recurrence at any phase/gain.
                if settled {
                    let err = x - 2.0 * phase(1, rate).cos() * self.history[0] + self.history[1];
                    self.residual = self.residual.max(err.abs());
                    self.quiet = if x.abs() < 0.00005 { self.quiet + 1 } else { 0 };
                    self.quiet_max = self.quiet_max.max(self.quiet);
                    if self.patches.is_multiple_of(2) {
                        self.leak[0] += right as f64 * sin;
                        self.leak[1] += right as f64 * cos;
                        self.leak_n += 1;
                    } else if left != right {
                        self.mirror_errors += 1;
                    }
                }
                self.history = [x, self.history[0]];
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
                (pos.min((p.seconds * p.rate).saturating_sub(pos)).min(480) as f64) / 480.0;
            *x = (LEVEL * phase(pos, p.rate).sin() * envelope) as f32;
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

enum Pending {
    Idle,
    Config(u32),
    Activate(u32),
    Armed(u32, u32),
}

fn measure(
    w: &mut impl Wire,
    p: &Params,
    mut token: u32,
    stop: &AtomicBool,
    seq: &mut u32,
) -> Result<Meter, String> {
    let start = Instant::now();
    let mut last = start;
    let mut first = None;
    let mut m = Meter::default();
    let mut buf = [0; MAX_ETH_FRAME_LEN];
    let mut ch = [[0f32; 32]; 2];
    // Ignore the analog mute/relay settling period, then measure for the requested duration.
    let warm = p.rate;
    let span = p.seconds * p.rate;
    let mut pending = Pending::Idle;
    let mut draining = false;
    let clear_token = token.wrapping_add(100_000).max(1);
    let mut deadline = start;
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
        if !matches!(pending, Pending::Idle) && Instant::now() > deadline {
            return Err("patch timeout".into());
        }
        let Some((n, capture_us)) = w.recv_timed(&mut buf)? else {
            continue;
        };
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
        // Handle control acknowledgements inline. A blocking command would
        // starve the return stream for the entire control round trip.
        if let Some(h) = CommonHeader::decode(f.payload) {
            if h.is_reply()
                && h.src_port == DEV_PORT_BASE + SVC_STREAM
                && h.dst_port == SVC_STREAM
                && h.cookie_a == *seq
            {
                let b = &f.payload[HEADER_LEN..];
                if word(b, 0) != Some(STATUS_OK) {
                    return Err("patch refused".into());
                }
                match pending {
                    Pending::Config(next) if h.opcode == OP_STREAM_SET_CONFIG => {
                        if word(b, 8) != Some(next)
                            || word(b, 12) != Some(if draining { 0 } else { 0x10001 })
                        {
                            return Err("patch config mismatch".into());
                        }
                        *seq = seq.wrapping_add(1);
                        let mut body = [0; 6];
                        body[..4].copy_from_slice(&next.to_le_bytes());
                        send(
                            w,
                            p,
                            &request(SVC_STREAM, OP_STREAM_ACTIVATE_CONFIG, *seq, &body),
                        )?;
                        pending = Pending::Activate(next);
                    }
                    Pending::Activate(next) if h.opcode == OP_STREAM_ACTIVATE_CONFIG => {
                        pending =
                            Pending::Armed(next, word(b, 4).ok_or("missing patch activation")?);
                    }
                    _ => {}
                }
                continue;
            }
        }
        let Some(pkt) = parse_audio_packet(f.payload) else {
            continue;
        };
        let h = pkt.header;
        if h.stream_id != 0 {
            continue;
        }
        // Generated samples may be queued ahead of the device capture clock.
        // Select the bank by each direction's own timestamp, including wrap.
        let tx_st = h.sample_time.wrapping_add(p.tx_lead.into());
        let mut tx_token = token;
        let mut last_tx = false;
        if let Pending::Armed(next, at) = pending {
            if draining {
                if tx_st.wrapping_sub(at) < 0x8000_0000 {
                    return Err("missed scheduled shutdown boundary".into());
                }
                last_tx = at.wrapping_sub(tx_st) <= u32::from(p.fpp);
            } else if tx_st.wrapping_sub(at) < 0x8000_0000 {
                tx_token = next;
            }
            if h.sample_time.wrapping_sub(at) < 0x80000000 {
                if h.config_token != next {
                    return Err(format!(
                        "wrong token at ST {} (scheduled {at})",
                        h.sample_time
                    ));
                }
                token = next;
                m.patches += 1;
                pending = Pending::Idle;
            }
        }
        if h.config_token != token {
            if first.is_none() {
                continue;
            }
            return Err("unexpected audio token".into());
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
        if pos > span + warm + p.rate {
            return Err("unexpected sample clock jump".into());
        }
        let elapsed = pos.saturating_sub(warm);
        // Npcap timestamps are UNIX microseconds. Age before submission is
        // a lower bound: wire time and device processing are still ahead.
        if let Some(ts) = capture_us.filter(|&ts| ts != 0) {
            if let Some(us) = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|d| (d.as_micros() as u64).checked_sub(ts))
            {
                m.host_age(us, p);
            }
        }
        // Use the device clock, never a Windows sleep or a wall-clock packet schedule.
        audio_frame(
            w,
            p,
            tx_token,
            tx_st,
            elapsed,
            pos < warm || elapsed >= span,
        )?;
        if last_tx {
            break;
        }
        // Keep streaming while the device acknowledges and schedules empty
        // routes. Stopping before ACT_ST starves the last ~235 ms of playback.
        if elapsed >= span + p.rate / 10 && matches!(pending, Pending::Idle) {
            draining = true;
            *seq = seq.wrapping_add(1);
            send(
                w,
                p,
                &request(
                    SVC_STREAM,
                    OP_STREAM_SET_CONFIG,
                    *seq,
                    &config(p, clear_token, false, false),
                ),
            )?;
            pending = Pending::Config(clear_token);
            deadline = Instant::now() + Duration::from_secs(1);
        }
        if pos < warm || elapsed >= span {
            continue;
        }
        if m.patches < p.patches
            && matches!(pending, Pending::Idle)
            && elapsed >= m.patches * p.rate + p.rate / 4
        {
            let next = token.wrapping_add(1).max(1);
            *seq = seq.wrapping_add(1);
            send(
                w,
                p,
                &request(
                    SVC_STREAM,
                    OP_STREAM_SET_CONFIG,
                    *seq,
                    &config(p, next, true, m.patches.is_multiple_of(2)),
                ),
            )?;
            pending = Pending::Config(next);
            deadline = Instant::now() + Duration::from_secs(1);
        }
        for (i, channel) in ch.iter_mut().enumerate() {
            pkt.read_channel_f32(i, channel)
                .ok_or("short stereo packet")?;
        }
        for k in 0..usize::from(p.fpp) {
            m.observe(
                ch[0][k],
                ch[1][k],
                elapsed + k as u32,
                p.rate,
                elapsed > p.rate / 10 && elapsed < span - p.rate / 20,
            );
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
    let receiver = p.rx_stats.as_deref().map(receiver::start).transpose()?;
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
        "[io-test] device={} target={} {} Hz stereo fpp={} latency={} {}{}",
        p.model.name(),
        p.target,
        p.rate,
        p.fpp,
        p.latency,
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
        let hw = profile(p.model)?;
        clock.extend([hw.own_clock_class, hw.own_clock_prio]);
        clock.extend(p.rate.to_le_bytes());
        clock.extend([0; 4]);
        c.command(SVC_CLOCK, OP_CLOCK_ANNOUNCE_MASTER, &clock)?;
        configured = true;
        let at = c.route(token, true)?;
        eprintln!("[io-test] token={token:08x} activation={at}, warming up for 1 s");
        measure(c.wire, p, token, stop, &mut c.seq)
    })();
    let drops = c.wire.drops().zip(before).map(|(a, b)| a.saturating_sub(b));
    c.cleaning = true;
    let mut cleaned = true;
    if configured && result.is_err() {
        if let Err(e) = c.route(token.wrapping_add(100_001).max(1), false) {
            eprintln!("warning: clearing routes: {e}");
            cleaned = false;
        } else if !offline {
            std::thread::sleep(Duration::from_millis(300));
        }
    }
    if result.is_ok() && !offline {
        // Allow the final queued packet and bank swap to complete.
        std::thread::sleep(Duration::from_millis(10));
    }
    if let Err(e) = c.command(SVC_DEV, OP_DEV_RELEASE, &[]) {
        eprintln!("warning: release: {e}");
        cleaned = false;
    }
    let m = result?;
    let device = receiver
        .map(|r| r.finish(token.wrapping_add(100_000).max(1), m.frames))
        .transpose()?;
    let rms = m.squares.map(|v| (v / m.samples.max(1) as f64).sqrt());
    let level = m.tone_peak();
    let leak = 2.0 * m.leak[0].hypot(m.leak[1]) / m.leak_n.max(1) as f64;
    let tone_ok = m.quiet_max < p.rate / 1000
        && m.residual < level * 0.25
        && leak < level * 0.1
        && level > 0.0001
        && level > rms[0]
        && m.peak[0] < 0.999;
    let pass = cleaned
        && device.as_ref().is_none_or(|(pass, _)| *pass)
        && m.over_budget == 0
        && m.mirror_errors == 0
        && m.gaps == 0
        && m.bad == 0
        && m.late == 0
        && drops.unwrap_or(0) == 0
        && m.samples == u64::from(p.seconds) * u64::from(p.rate)
        && m.patches == p.patches
        && (!p.tone || tone_ok);
    println!(
        r#"{{"test":"io","device":"{}","simulated":{},"target":"{}","mode":"{}","rate":{},"fpp":{},"rx_latency":{},"tx_lead":{},"host_max_age_us":{},"host_over_budget":{},"patches":{},"residual_peak_dbfs":{:.2},"quiet_max_samples":{},"in2_997_dbfs":{:.2},"mirror_errors":{},"frames_each_way":{},"samples_measured":{},"gaps":{},"missing_samples":{},"duplicate_or_late":{},"nonfinite":{},"capture_drops":{},"input_rms_dbfs":[{:.2},{:.2}],"input_peak_dbfs":[{:.2},{:.2}],"in1_997_dbfs":{:.2},"receiver":{},"cleanup_ack":{},"pass":{}}}"#,
        p.model.name(),
        offline,
        p.target,
        if p.tone { "analog" } else { "digital" },
        p.rate,
        p.fpp,
        p.latency,
        p.tx_lead,
        m.max_age_us
            .map_or_else(|| "null".to_string(), |v| v.to_string()),
        m.over_budget,
        m.patches,
        db(m.residual),
        m.quiet_max,
        db(leak),
        m.mirror_errors,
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
        device.as_ref().map_or("null", |(_, json)| json.as_str()),
        cleaned,
        pass
    );
    if pass {
        Ok(())
    } else {
        Err(if cleaned {
            "measurement failed"
        } else {
            "cleanup failed"
        }
        .into())
    }
}

mod receiver;
mod simulation;
