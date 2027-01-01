mod edge_bridge;
mod loopback;
mod io_test;
mod tone;
mod wav;

use edge_bridge::{run_edge_bridge, EdgeBridgeConfig};
use loopback::{run_loopback, LoopbackConfig};
use soundflex_devices::AnyDevice;
use soundflex_protocol::audio::parse_audio_packet;
use soundflex_protocol::clock::ClockEvent;
use soundflex_protocol::control::{parse_set_config, StreamConfig, MAX_STREAM_CHANNELS};
use soundflex_protocol::datapath::TxClockMode;
use soundflex_protocol::device::SoundGridDevice;
use soundflex_protocol::eth::{parse_eth_frame, Mac, MAX_ETH_FRAME_LEN};
use soundflex_protocol::header::{
    op_name, CommonHeader, HEADER_LEN, OP_DEV_PRESENCE, OP_HOST_POLL, OP_STREAM_GET_RX_STATUS,
    OP_STREAM_SET_CONFIG, OP_SYNC_BEACON, SVC_BUS, SVC_CLOCK, SVC_DEV, SVC_DSP, SVC_HOST,
    SVC_STREAM, SVC_SYNC,
};
use soundflex_protocol::node::{NodeCore, NodeEvent};
use soundflex_protocol::sync::{PacketOrder, StreamContinuityTracker};
use soundflex_protocol::tunnel::{IoControlBackend, IoControlCommand};
use soundflex_runtime::{
    install_ctrl_c_handler, lin_to_dbfs, list_interfaces, stop_flag, Link, Options, RtGuard,
    TransportChoice, TransportConfig, TransportPurpose,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tone::{
    run_tone, ToneConfig, DEFAULT_TONE_CHANNEL, DEFAULT_TONE_FREQ_HZ, DEFAULT_TONE_LEVEL_DB,
};
use wav::WavWriter;

const DEFAULT_IFACE: &str = "";
const DEFAULT_MAC: &str = "02:00:00:00:00:99";
const DEFAULT_HOSTNAME: &str = "soundflex-probe";
const DEFAULT_VERSION: &str = "17.3.37.122";
const MAX_FPP: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    ListIfaces,
    Passive,
    Meter,
    Ctrl,
    RxWav,
    Loopback,
    Tone,
    EdgeBridge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeviceChoice {
    Driver,
    DigiGridD,
    DigiGridM,
    DigiGridQ,
    DigiGridIoc,
    YamahaHy128,
    YamahaPy64,
    YamahaMy16,
    Dn32Wsg,
    WingV2,
    TactusStage,
    DsproSg4000,
    DsproSg1000,
}

impl DeviceChoice {
    const MODELS: &'static [(&'static str, Self)] = &[
        ("driver", Self::Driver),
        ("digigrid-d", Self::DigiGridD),
        ("digigrid-m", Self::DigiGridM),
        ("digigrid-q", Self::DigiGridQ),
        ("digigrid-ioc", Self::DigiGridIoc),
        ("yamaha-hy128", Self::YamahaHy128),
        ("yamaha-py64", Self::YamahaPy64),
        ("yamaha-my16", Self::YamahaMy16),
        ("dn32-wsg", Self::Dn32Wsg),
        ("wing-v2", Self::WingV2),
        ("tactus-stage", Self::TactusStage),
        ("dspro-sg4000", Self::DsproSg4000),
        ("dspro-sg1000", Self::DsproSg1000),
    ];

    fn parse(name: &str) -> Result<Self, String> {
        Self::MODELS.iter().find(|(id, _)| *id == name).map(|(_, model)| *model)
            .ok_or_else(|| format!("invalid --device `{name}` (expected {})",
                Self::MODELS.iter().map(|(id, _)| *id).collect::<Vec<_>>().join("|")))
    }

    fn name(self) -> &'static str {
        Self::MODELS.iter().find(|(_, model)| *model == self).unwrap().0
    }
}

struct CliArgs {
    mode: Mode,
    iface: String,
    transport: TransportChoice,
    mac: Mac,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    mac_explicit: bool,
    hostname: String,
    driver_version: String,
    channels: u16,
    device: DeviceChoice,
    duration_sec: Option<f64>,
    wav_out: Option<PathBuf>,
    max_wav_sec: f64,
    tx_clock: TxClockMode,
    pk: Options,
    freq_hz: f64,
    level_db: f64,
    tone_ch: usize,
    udp_spec: String,
    delay_ms: u32,
    sample_rate: u32,
    master_mac: Option<Mac>,
}

fn print_usage() {
    eprintln!(
        "SoundFlex diagnostic, verification & bidirectional loopback CLI\n\
         \n\
         Usage:\n\
           soundflex-debug io-test --help   (SoundGrid hardware test)\n\
           soundflex-debug list-ifaces\n\
           soundflex-debug passive  [--iface <IFACE>] [--transport <mode>] [--duration <sec>]\n\
           soundflex-debug meter    [--iface <IFACE>] [--transport <mode>] [--duration <sec>]\n\
           soundflex-debug ctrl     [--iface <IFACE>] [--transport <mode>] [--mac <aa:bb:..>] [--hostname <name>] [--channels <N>]\n\
                                    [--device <model>] [--duration <sec>]\n\
           soundflex-debug rx-wav   [--iface <IFACE>] [--transport <mode>] [--mac <aa:bb:..>] [--hostname <name>] [--channels <N>]\n\
                                    [--device <model>] [--out <file.wav>] [--duration <sec>] [--max-wav-sec <sec>]\n\
           soundflex-debug loopback [--iface <IFACE>] [--transport <mode>] [--mac <aa:bb:..>] [--hostname <name>] [--channels <N>]\n\
                                    [--device <model>] [--tx-lead-samples <auto|N>] [--duration <sec>]\n\
                                    [--ring-len <N>] [--cpu <list>]\n\
           soundflex-debug tone     [--iface <IFACE>] [--transport <mode>] [--mac <aa:bb:..>] [--hostname <name>] [--channels <N>]\n\
                                    [--device <model>] [--freq <Hz>] [--level-db <dBFS>] [--tone-ch <N>]\n\
                                    [--tx-lead-samples <auto|N>] [--ring-len <N>] [--cpu <list>] [--duration <sec>]\n\
           soundflex-debug edge-bridge --iface <L2_IFACE> --udp <local->remote> [--transport <mode>]\n\
                                    [--delay-ms <N>] [--rate <48000>] [--master-mac <aa:bb:..>] [--cpu <list>] [--duration <sec>]\n\
         \n\
         Transports (--transport):\n\
           Windows: auto (default) | npcap | vsgudp\n\
           Linux:   auto (default: DRV+ZC -> DRV+COPY -> /dev/wsgnf -> SKB+COPY) |\n\
                    vsgudp | xdp | xdp-zc | xdp-drv | xdp-skb | wsgnf | wsgnf-fast | wsgnf-legacy\n\
           (vsgudp --iface spec: local_ip:port->remote_ip:port or listen=0.0.0.0:58908[,allow=ip1;ip2])\n\
         \n\
         Models (--device):\n\
           driver | digigrid-d | digigrid-m | digigrid-q | digigrid-ioc |\n\
           yamaha-hy128 | yamaha-py64 | yamaha-my16 | dn32-wsg | wing-v2 |\n\
           tactus-stage | dspro-sg4000 | dspro-sg1000\n\
         \n\
         Note: list-ifaces, passive, meter, ctrl, and rx-wav perform strictly ZERO stream.audio TX.\n"
    );
}

fn parse_args() -> Result<CliArgs, String> {
    let mut args = std::env::args().skip(1);
    let sub = args.next().ok_or_else(|| {
        print_usage();
        "missing subcommand".to_string()
    })?;
    let mode = match sub.as_str() {
        "list-ifaces" => Mode::ListIfaces,
        "passive" => Mode::Passive,
        "meter" => Mode::Meter,
        "ctrl" => Mode::Ctrl,
        "rx-wav" => Mode::RxWav,
        "loopback" => Mode::Loopback,
        "tone" => Mode::Tone,
        "edge-bridge" => Mode::EdgeBridge,
        "-h" | "--help" | "help" => {
            print_usage();
            std::process::exit(0);
        }
        other => {
            print_usage();
            return Err(format!("unknown subcommand: {other}"));
        }
    };

    let mut cfg = CliArgs {
        mode,
        iface: DEFAULT_IFACE.to_string(),
        transport: TransportChoice::Auto,
        mac: Mac::parse_str(DEFAULT_MAC).unwrap(),
        mac_explicit: false,
        hostname: DEFAULT_HOSTNAME.to_string(),
        driver_version: DEFAULT_VERSION.to_string(),
        channels: 8,
        device: DeviceChoice::Driver,
        duration_sec: None,
        wav_out: None,
        max_wav_sec: 30.0,
        tx_clock: TxClockMode::Recovered,
        pk: Options::default(),
        freq_hz: DEFAULT_TONE_FREQ_HZ,
        level_db: DEFAULT_TONE_LEVEL_DB,
        tone_ch: DEFAULT_TONE_CHANNEL,
        udp_spec: String::new(),
        delay_ms: 5,
        sample_rate: 48_000,
        master_mac: None,
    };

    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--ring-len" | "--cpu" if matches!(mode, Mode::Loopback | Mode::Tone | Mode::EdgeBridge) => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("{flag} requires a value"))?;
                cfg.pk.set(&flag, &value)?;
            }
            "--iface" => {
                cfg.iface = args.next().ok_or("--iface requires a value")?;
            }
            "--transport" => {
                let s = args.next().ok_or("--transport requires a value")?;
                cfg.transport = TransportChoice::parse(&s)?;
            }
            "--mac" => {
                let s = args.next().ok_or("--mac requires a value")?;
                cfg.mac = Mac::parse_str(&s).ok_or_else(|| format!("invalid MAC: {s}"))?;
                cfg.mac_explicit = true;
            }
            "--hostname" => {
                cfg.hostname = args.next().ok_or("--hostname requires a value")?;
            }
            "--driver-version" => {
                cfg.driver_version = args.next().ok_or("--driver-version requires a value")?;
            }
            "--channels" => {
                let s = args.next().ok_or("--channels requires a value")?;
                cfg.channels = s.parse().map_err(|_| format!("invalid --channels: {s}"))?;
            }
            "--device" => {
                let s = args.next().ok_or("--device requires a value")?;
                cfg.device = DeviceChoice::parse(&s)?;
            }
            "--duration" => {
                let s = args.next().ok_or("--duration requires a value")?;
                let v: f64 = s.parse().map_err(|_| format!("invalid --duration: {s}"))?;
                if v > 0.0 {
                    cfg.duration_sec = Some(v);
                }
            }
            "--out" => {
                let s = args.next().ok_or("--out requires a value")?;
                cfg.wav_out = Some(PathBuf::from(s));
            }
            "--max-wav-sec" => {
                let s = args.next().ok_or("--max-wav-sec requires a value")?;
                cfg.max_wav_sec = s
                    .parse()
                    .map_err(|_| format!("invalid --max-wav-sec: {s}"))?;
            }
            "--tx-lead-samples" => {
                let s = args.next().ok_or("--tx-lead-samples requires a value")?;
                cfg.tx_clock = if s.eq_ignore_ascii_case("auto") {
                    TxClockMode::Recovered
                } else {
                    let n: u32 = s
                        .parse()
                        .map_err(|_| format!("invalid --tx-lead-samples: {s} (expected auto or integer)"))?;
                    if n == 0 {
                        TxClockMode::ZeroOffset
                    } else {
                        TxClockMode::FixedOffset(n)
                    }
                };
            }
            "--freq" => {
                let s = args.next().ok_or("--freq requires a value")?;
                let v: f64 = s.parse().map_err(|_| format!("invalid --freq: {s}"))?;
                if !v.is_finite() || v < 0.0 {
                    return Err(format!("invalid --freq: {s}"));
                }
                cfg.freq_hz = v;
            }
            "--level-db" => {
                let s = args.next().ok_or("--level-db requires a value")?;
                let v: f64 = s.parse().map_err(|_| format!("invalid --level-db: {s}"))?;
                if !v.is_finite() || v > 0.0 {
                    return Err(format!("invalid --level-db (must be <= 0.0): {s}"));
                }
                cfg.level_db = v;
            }
            "--tone-ch" => {
                let s = args.next().ok_or("--tone-ch requires a value")?;
                cfg.tone_ch = s.parse().map_err(|_| format!("invalid --tone-ch: {s}"))?;
            }
            "--udp" => {
                cfg.udp_spec = args.next().ok_or("--udp requires a value")?;
            }
            "--delay-ms" => {
                let s = args.next().ok_or("--delay-ms requires a value")?;
                cfg.delay_ms = s.parse().map_err(|_| format!("invalid --delay-ms: {s}"))?;
            }
            "--rate" => {
                let s = args.next().ok_or("--rate requires a value")?;
                cfg.sample_rate = s.parse().map_err(|_| format!("invalid --rate: {s}"))?;
            }
            "--master-mac" => {
                let s = args.next().ok_or("--master-mac requires a value")?;
                cfg.master_mac = Some(
                    Mac::parse_str(&s).ok_or_else(|| format!("invalid --master-mac: {s}"))?,
                );
            }
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }

    if mode != Mode::ListIfaces && cfg.iface.is_empty() {
        return Err(
            "missing --iface <name> (run `soundflex-debug list-ifaces` to list interfaces)"
                .to_string(),
        );
    }

    #[cfg(target_os = "linux")]
    if cfg.transport != TransportChoice::VsgUdp
        && matches!(
            mode,
            Mode::Ctrl | Mode::RxWav | Mode::Loopback | Mode::Tone
        )
    {
        let hw_mac = soundflex_runtime::iface_hardware_mac(&cfg.iface).map_err(|e| e.to_string())?;
        if !cfg.mac_explicit {
            cfg.mac = hw_mac;
        } else if cfg.mac != hw_mac {
            eprintln!(
                "[WARN] --mac {} differs from hardware MAC {} on `{}`; Linux transports stay non-promiscuous (IFF_PROMISC=0), so unicast frames to {} may be dropped by the NIC hardware filter",
                cfg.mac, hw_mac, cfg.iface, cfg.mac
            );
        }
    }

    Ok(cfg)
}

fn build_device(args: &CliArgs) -> Result<AnyDevice, String> {
    match args.device {
        DeviceChoice::Driver => {
            let dev = soundflex_devices::driver::new(
                args.mac,
                &args.hostname,
                &args.driver_version,
                args.channels,
            )
            .ok_or("invalid driver identity (hostname/version length)")?;
            Ok(AnyDevice::Static(dev))
        }
        model => hardware_device(model, args.mac),
    }
}

fn hardware_device(model: DeviceChoice, mac: Mac) -> Result<AnyDevice, String> {
    match model {
        DeviceChoice::Driver => Err("driver is not a hardware I/O device".into()),
        DeviceChoice::DigiGridD => Ok(AnyDevice::Static(soundflex_devices::digigrid::d(mac))),
        DeviceChoice::DigiGridM => Ok(AnyDevice::Static(soundflex_devices::digigrid::m(mac))),
        DeviceChoice::DigiGridQ => Ok(AnyDevice::Static(soundflex_devices::digigrid::q(mac))),
        DeviceChoice::DigiGridIoc => Ok(AnyDevice::DigiGridRack(soundflex_devices::digigrid::ioc(
            mac,
        ))),
        DeviceChoice::YamahaHy128 => Ok(AnyDevice::Static(soundflex_devices::yamaha::hy128(
            mac,
        ))),
        DeviceChoice::YamahaPy64 => Ok(AnyDevice::Static(soundflex_devices::yamaha::py64(
            mac,
        ))),
        DeviceChoice::YamahaMy16 => Ok(AnyDevice::Static(soundflex_devices::yamaha::my16(
            mac,
        ))),
        DeviceChoice::Dn32Wsg => Ok(AnyDevice::Static(soundflex_devices::musictribe::dn32_wsg(
            mac,
        ))),
        DeviceChoice::WingV2 => Ok(AnyDevice::Static(soundflex_devices::musictribe::wing_v2(
            mac,
        ))),
        DeviceChoice::TactusStage => Ok(AnyDevice::TactusStage(soundflex_devices::tactus::stage(
            mac,
        ))),
        DeviceChoice::DsproSg4000 => Ok(AnyDevice::DsProStageGrid(
            soundflex_devices::dspro::sg4000(mac),
        )),
        DeviceChoice::DsproSg1000 => Ok(AnyDevice::DsProStageGrid(
            soundflex_devices::dspro::sg1000(mac),
        )),
    }
}

struct LogIoControl;

impl IoControlBackend for LogIoControl {
    fn on_command(&mut self, cmd: IoControlCommand) {
        match cmd {
            IoControlCommand::SetPreampGain { ch, tenth_db } => {
                println!(
                    "[IO-CTRL] preamp ch={} gain={:+.1} dB",
                    ch + 1,
                    f32::from(tenth_db) / 10.0
                );
            }
            IoControlCommand::SetPhantom48v { ch, on } => {
                println!(
                    "[IO-CTRL] preamp ch={} 48V={}",
                    ch + 1,
                    if on { "ON" } else { "OFF" }
                );
            }
            IoControlCommand::SetOutputHeadroom { ch, headroom } => {
                println!("[IO-CTRL] output ch={} headroom={headroom:?}", ch + 1);
            }
            IoControlCommand::SetClipLevel { level_db } => {
                println!("[IO-CTRL] clip_level={level_db} dBFS");
            }
            IoControlCommand::SetClipHoldTime { mode } => {
                println!("[IO-CTRL] clip_hold_mode={mode}");
            }
            IoControlCommand::SetDigitalClock { port } => {
                println!("[IO-CTRL] digital_clock_port={port}");
            }
            IoControlCommand::SetIdentifyLed { blink } => {
                println!(
                    "[IO-CTRL] identify_led={}",
                    if blink { "BLINK" } else { "OFF" }
                );
            }
        }
    }
}

fn run_list_ifaces() -> Result<(), String> {
    list_interfaces()
}

fn log_set_config(tag: &str, src: Mac, dst: Mac, cfg: &StreamConfig) {
    println!(
        "[{tag}] {src} -> {dst} tok=0x{:08x} rate={} master={} tx={} rx={} trail={}",
        cfg.token,
        cfg.sample_rate,
        cfg.clock_master,
        cfg.tx_count,
        cfg.rx_count,
        cfg.trailing_bytes
    );
    for t in cfg.tx_streams() {
        println!(
            "   TX[{}] -> {} sid={} fpp={} lat={} (0x{:04x}, factor={}) fl=0x{:04x} ch={:?}",
            t.index,
            t.dst_mac,
            t.dst_stream_id,
            t.fpp,
            t.latency_samples,
            t.latency_samples,
            t.latency_factor(),
            t.flags,
            t.channels()
        );
    }
    for (i, r) in cfg.rx_streams().iter().enumerate() {
        let pairs: Vec<(u16, u16)> = r.map().iter().map(|p| (p.stream_ch, p.local_ch)).collect();
        println!(
            "   RX[{i}] <- {} sid={} fpp={} lat={} (0x{:04x}, factor={}) fl=0x{:04x} map={pairs:?}",
            r.src_mac,
            r.stream_id,
            r.fpp,
            r.latency_samples,
            r.latency_samples,
            r.latency_factor(),
            r.flags
        );
    }
}

fn log_node_event(event: NodeEvent, src_opt: Option<Mac>, our_mac: Mac, core: &NodeCore) {
    match event {
        NodeEvent::Claimed { controller } => {
            println!("[STATE] claimed by {controller}");
        }
        NodeEvent::ClaimRejected { requester, owner } => {
            println!("[STATE] claim from {requester} rejected (owner={owner})");
        }
        NodeEvent::Released { controller } => {
            println!("[STATE] released by {controller}");
        }
        NodeEvent::DeviceStateChanged { state } => {
            println!("[STATE] device.set_state({state})");
        }
        NodeEvent::ChannelsChanged { in_ch, out_ch } => {
            println!("[STATE] host.set_channels -> in={in_ch}, out={out_ch}");
        }
        NodeEvent::ConfigUpdated { .. } => {
            if let Some(cfg) = core.active_config() {
                log_set_config("ME set_config", src_opt.unwrap_or(Mac::ZERO), our_mac, cfg);
            }
        }
        NodeEvent::ConfigActivated {
            token,
            activation_sample_time,
        } => {
            println!(
                "[STATE] activate_config tok=0x{token:08x} start_st=0x{activation_sample_time:08x}"
            );
        }
        NodeEvent::ConfigRunning { token } => {
            println!("[STATE] config running tok=0x{token:08x}");
        }
        NodeEvent::ConfigParseFailed { err } => {
            eprintln!("[WARN] set_config parse error: {err:?}");
        }
        NodeEvent::Clock(cev) => match cev {
            ClockEvent::MasterAnnounced {
                master,
                sample_rate,
            } => {
                println!(
                    "[CLOCK] master announced {} (cls={}, prio={}) @ {sample_rate} Hz",
                    master.mac, master.class, master.priority
                );
            }
            ClockEvent::PromotedToMaster {
                clock_id,
                sample_rate,
            } => {
                println!(
                    "[CLOCK] promoted to MASTER {} (cls={}, prio={}) @ {sample_rate} Hz",
                    clock_id.mac, clock_id.class, clock_id.priority
                );
            }
            ClockEvent::StoodDown {
                new_master,
                sample_rate,
            } => {
                println!(
                    "[CLOCK] stood down, following {} @ {sample_rate} Hz",
                    new_master.mac
                );
            }
            ClockEvent::Locked {
                master,
                rtt_samples,
            } => {
                println!(
                    "[CLOCK] LOCKED to {} (rtt={rtt_samples} samples)",
                    master.mac
                );
            }
            ClockEvent::MasterLost { master } => {
                println!("[CLOCK] master {} beacons lost (free-running)", master.mac);
            }
            ClockEvent::MasterRefused => {
                println!("[CLOCK] set_master refused (0x27)");
            }
        },
        NodeEvent::UnhandledOp { src, svc, op } => {
            println!("[UNHANDLED] from {src} svc={svc} op=0x{op:02x}");
        }
    }
}

fn run_passive(args: &CliArgs) -> Result<(), String> {
    println!(
        "SoundFlex PASSIVE mode | ZERO TX | non-promisc | transport={} | iface={}",
        args.transport.as_str(),
        args.iface
    );
    let mut link = Link::open(&TransportConfig::new(
        &args.iface,
        args.transport,
        TransportPurpose::Passive,
    ))
    .map_err(|e| e.to_string())?;
    println!("{}", link.summary());
    let mut raw = [0u8; MAX_ETH_FRAME_LEN + 64];
    let mut cfg_scratch = StreamConfig::empty();
    let t0 = Instant::now();
    let mut rx_total: u64 = 0;

    while !stop_flag().load(Ordering::Relaxed) {
        if let Some(limit) = args.duration_sec {
            if t0.elapsed().as_secs_f64() >= limit {
                break;
            }
        }
        let Some((n, _ts_us)) = link.recv_into(&mut raw).map_err(|e| e.to_string())? else {
            continue;
        };
        let Some(eth) = parse_eth_frame(&raw[..n]) else {
            continue;
        };
        rx_total += 1;
        if rx_total == 1 {
            println!(
                "[PASSIVE] SG frames flowing (first: {} -> {})",
                eth.src, eth.dst
            );
        }
        let Some(hdr) = CommonHeader::decode(eth.payload) else {
            continue;
        };
        let svc = hdr.service();
        if svc == SVC_BUS || svc == SVC_DSP {
            continue;
        }
        if matches!(
            (svc, hdr.opcode),
            (SVC_DEV, OP_DEV_PRESENCE)
                | (SVC_SYNC, OP_SYNC_BEACON)
                | (SVC_STREAM, OP_STREAM_GET_RX_STATUS)
                | (SVC_HOST, OP_HOST_POLL)
                | (SVC_CLOCK, 0x12)
        ) {
            continue;
        }
        if svc == SVC_STREAM && hdr.opcode == OP_STREAM_SET_CONFIG && !hdr.is_reply() {
            if parse_set_config(&eth.payload[HEADER_LEN..], &mut cfg_scratch).is_ok() {
                log_set_config("LAN set_config", eth.src, eth.dst, &cfg_scratch);
            }
        } else {
            let suffix = if hdr.is_reply() { ".reply" } else { "" };
            println!(
                "[LAN {}{suffix}] {} -> {} len={}",
                op_name(svc, hdr.opcode),
                eth.src,
                eth.dst,
                eth.payload.len()
            );
        }
    }

    if let Some(st) = link.kernel_stats() {
        println!(
            "Stopped after {:.1}s | sg_frames={rx_total} | kernel recv={} drop_kern={} drop_if={}",
            t0.elapsed().as_secs_f64(),
            st.recv,
            st.drop_kernel,
            st.drop_iface
        );
    }
    Ok(())
}

struct RxStreamMetrics {
    tracker: StreamContinuityTracker,
    is_audio: bool,
    channels: usize,
    peak: [f32; MAX_STREAM_CHANNELS],
    sum_sq: [f64; MAX_STREAM_CHANNELS],
    sample_count: u64,
    non_finite_rx: u64,
}

impl RxStreamMetrics {
    fn new(is_audio: bool, channels: usize) -> Self {
        Self {
            tracker: StreamContinuityTracker::new(),
            is_audio,
            channels,
            peak: [0.0; MAX_STREAM_CHANNELS],
            sum_sq: [0.0; MAX_STREAM_CHANNELS],
            sample_count: 0,
            non_finite_rx: 0,
        }
    }
}

/// Control-only (`ctrl`) and RX-capture (`rx-wav`) runner powered by `NodeCore`.
///
/// Strictly ZERO `stream.audio` TX; only emits control/sync/discovery frames from `NodeCore`.
fn run_node_rx_only(args: &CliArgs, capture_audio: bool) -> Result<(), String> {
    let _rt_guard = if capture_audio {
        let g = RtGuard::enter_pro_audio();
        if g.is_some() {
            println!("[RT] MMCSS 'Pro Audio' enabled");
        }
        g
    } else {
        None
    };

    let mut device = build_device(args)?;
    let mut io_backend = LogIoControl;
    let profile = device.profile();
    let device_desc = profile.display_label().to_string();
    let mut core = Box::new(NodeCore::new_unconfigured());
    core.use_device(&device, 0);

    let purpose = if capture_audio {
        TransportPurpose::RxWav { our_mac: args.mac }
    } else {
        TransportPurpose::Control { our_mac: args.mac }
    };
    let transport_cfg = TransportConfig::new(&args.iface, args.transport, purpose);
    println!(
        "SoundFlex {} mode | ZERO audio TX | device={} | MAC={} | transport={} | iface={}",
        if capture_audio {
            "RX-WAV"
        } else {
            "CTRL"
        },
        device_desc,
        args.mac,
        args.transport.as_str(),
        args.iface
    );
    if let Some(ref p) = args.wav_out {
        println!("WAV target: {} (max {:.1}s)", p.display(), args.max_wav_sec);
    }

    let mut link = Link::open(&transport_cfg).map_err(|e| e.to_string())?;
    println!("{}", link.summary());
    let mut raw = [0u8; MAX_ETH_FRAME_LEN + 64];
    let mut tx_wire = [0u8; MAX_ETH_FRAME_LEN];
    let mut streams: HashMap<(Mac, u16), RxStreamMetrics> = HashMap::new();
    let mut wav_writer: Option<WavWriter> = None;
    let mut wav_stream_key: Option<(Mac, u16)> = None;
    let mut wav_max_frames: u64 = 0;
    let mut wav_done_logged = false;

    let mut ch_bufs = [[0.0f32; MAX_FPP]; MAX_STREAM_CHANNELS];
    let t0 = Instant::now();
    let mut last_report = Instant::now();
    let mut prev_audio_pkts: u64 = 0;
    let mut prev_clock_pkts: u64 = 0;

    while !stop_flag().load(Ordering::Relaxed) {
        if let Some(limit) = args.duration_sec {
            if t0.elapsed().as_secs_f64() >= limit {
                break;
            }
        }

        let tick_us = t0.elapsed().as_micros() as u64;
        let mut tick_err: Option<String> = None;
        let tick_ev = core.tick(tick_us, |tx| {
            if let Some(wlen) = tx.encode_eth(args.mac, &mut tx_wire) {
                if let Err(e) = link.send_raw(&tx_wire[..wlen]) {
                    tick_err = Some(e.to_string());
                }
            }
        });
        if let Some(e) = tick_err {
            return Err(e);
        }
        if let Some(ev) = tick_ev {
            log_node_event(ev, None, args.mac, &core);
        }

        if capture_audio && last_report.elapsed() >= Duration::from_secs(1) {
            let dt = last_report.elapsed().as_secs_f64();
            last_report = Instant::now();
            let mut audio_pkts = 0u64;
            let mut clock_pkts = 0u64;
            for ((src, sid), m) in &streams {
                let st = m.tracker.stats();
                if m.is_audio {
                    audio_pkts += st.packets_total;
                    let max_pk = m.peak[..m.channels.min(MAX_STREAM_CHANNELS)]
                        .iter()
                        .copied()
                        .fold(0.0f32, f32::max);
                    let wav_sec = wav_writer
                        .as_ref()
                        .map(|w| w.frames_written() as f64 / 48_000.0)
                        .unwrap_or(0.0);
                    println!(
                        "[RX AUDIO] {src} sid={sid} ch={} fpp={} tok=0x{:08x} pkts={} ({:.0}/s) \
                         gaps={} miss={} dup={} dt_us=[{}..{}] peak={:.1}dBFS nan={} wav={:.2}s",
                        m.channels,
                        st.last_fpp,
                        st.last_token,
                        st.packets_total,
                        (audio_pkts - prev_audio_pkts) as f64 / dt,
                        st.gaps,
                        st.missing_samples_total,
                        st.duplicates_or_late,
                        if st.min_interarrival_us == u64::MAX {
                            0
                        } else {
                            st.min_interarrival_us
                        },
                        st.max_interarrival_us,
                        lin_to_dbfs(max_pk),
                        m.non_finite_rx,
                        wav_sec,
                    );
                } else {
                    clock_pkts += st.packets_total;
                }
            }
            if clock_pkts > prev_clock_pkts {
                println!(
                    "[RX CLOCK] pkts={clock_pkts} ({:.0}/s) | kernel_stats={:?}",
                    (clock_pkts - prev_clock_pkts) as f64 / dt,
                    link.kernel_stats()
                );
            }
            prev_audio_pkts = audio_pkts;
            prev_clock_pkts = clock_pkts;
        }

        let Some((n, _pcap_ts_us)) = link.recv_into(&mut raw).map_err(|e| e.to_string())? else {
            continue;
        };
        let Some(eth) = parse_eth_frame(&raw[..n]) else {
            continue;
        };
        if eth.src == args.mac {
            continue;
        }
        let now_us = t0.elapsed().as_micros() as u64;

        if capture_audio && eth.dst == args.mac {
            if let Some(pkt) = parse_audio_packet(eth.payload) {
                let fpp = usize::from(pkt.header.fpp);
                let avail_ch = pkt.available_channels();
                let cfg_ch = core
                    .active_config()
                    .and_then(|c| c.find_rx_stream(eth.src, pkt.header.stream_id))
                    .map(|r| usize::from(r.channel_count));
                let nch = cfg_ch
                    .unwrap_or(avail_ch)
                    .min(avail_ch)
                    .min(MAX_STREAM_CHANNELS);
                let is_audio = nch > 0;

                let key = (eth.src, pkt.header.stream_id);
                let metrics = streams
                    .entry(key)
                    .or_insert_with(|| RxStreamMetrics::new(is_audio, nch));
                metrics.is_audio = is_audio;
                metrics.channels = nch;

                let order = metrics.tracker.observe(
                    pkt.header.config_token,
                    pkt.header.sample_time,
                    pkt.header.fpp,
                    now_us,
                );

                if is_audio && fpp > 0 && fpp <= MAX_FPP {
                    for c in 0..nch {
                        if pkt.read_channel_f32(c, &mut ch_bufs[c][..fpp]).is_some() {
                            for &s in &ch_bufs[c][..fpp] {
                                if !s.is_finite() {
                                    metrics.non_finite_rx += 1;
                                } else {
                                    let a = s.abs();
                                    if a > metrics.peak[c] {
                                        metrics.peak[c] = a;
                                    }
                                    metrics.sum_sq[c] += f64::from(s) * f64::from(s);
                                }
                            }
                        }
                    }
                    metrics.sample_count += fpp as u64;

                    if let Some(ref wav_path) = args.wav_out {
                        if wav_writer.is_none() {
                            let sr = core
                                .active_config()
                                .map(|c| c.sample_rate)
                                .filter(|&r| r > 0)
                                .unwrap_or_else(|| core.sample_rate());
                            match WavWriter::create(wav_path, sr, nch as u16) {
                                Ok(w) => {
                                    wav_max_frames = (args.max_wav_sec * sr as f64) as u64;
                                    wav_stream_key = Some(key);
                                    wav_writer = Some(w);
                                    println!(
                                        "[WAV] recording {} ch @ {} Hz from {} sid={} -> {}",
                                        nch,
                                        sr,
                                        eth.src,
                                        pkt.header.stream_id,
                                        wav_path.display()
                                    );
                                }
                                Err(e) => eprintln!("[WAV] create failed: {e}"),
                            }
                        }
                        if wav_stream_key == Some(key) {
                            if let Some(ref mut w) = wav_writer {
                                if w.frames_written() < wav_max_frames {
                                    if let PacketOrder::Gap { missing_samples } = order {
                                        let pad = (missing_samples as usize).min(48_000);
                                        let _ = w.write_silence(pad);
                                    }
                                    if !matches!(order, PacketOrder::DuplicateOrLate { .. }) {
                                        let mut refs: [&[f32]; MAX_STREAM_CHANNELS] =
                                            [&[]; MAX_STREAM_CHANNELS];
                                        for c in 0..nch {
                                            refs[c] = &ch_bufs[c][..fpp];
                                        }
                                        let _ = w.write_planar(&refs[..nch], fpp);
                                    }
                                } else if !wav_done_logged {
                                    wav_done_logged = true;
                                    let _ = w.finalize();
                                    println!(
                                        "[WAV] reached {:.1}s limit, finalized {}",
                                        args.max_wav_sec,
                                        wav_path.display()
                                    );
                                }
                            }
                        }
                    }
                }
                continue;
            }
        }

        // Control/sync/discovery path (strictly ZERO stream.audio TX).
        let mut send_err: Option<String> = None;
        let ev = core.handle_frame_for(&eth, now_us, &mut device, &mut io_backend, |tx| {
            if let Some(wlen) = tx.encode_eth(args.mac, &mut tx_wire) {
                if let Err(e) = link.send_raw(&tx_wire[..wlen]) {
                    send_err = Some(e.to_string());
                }
            }
        });
        if let Some(e) = send_err {
            return Err(e);
        }
        if let Some(event) = ev {
            log_node_event(event, Some(eth.src), args.mac, &core);
        }
    }

    if let Some(mut w) = wav_writer {
        let _ = w.finalize();
        println!("[WAV] finalized ({} frames written)", w.frames_written());
    }

    println!(
        "\n=== Summary ({:.1}s, presence_replies={}, kernel={:?}) ===",
        t0.elapsed().as_secs_f64(),
        core.presence_replies(),
        link.kernel_stats()
    );
    for ((src, sid), m) in &streams {
        let st = m.tracker.stats();
        let kind = if m.is_audio { "AUDIO" } else { "CLOCK" };
        println!(
            "  [{kind}] {src} sid={sid} ch={} fpp={} pkts={} in_order={} gaps={} miss_samples={} dup_late={} tok_chg={} dt_us=[{}..{}] nan={}",
            m.channels,
            st.last_fpp,
            st.packets_total,
            st.packets_in_order,
            st.gaps,
            st.missing_samples_total,
            st.duplicates_or_late,
            st.token_changes,
            if st.min_interarrival_us == u64::MAX {
                0
            } else {
                st.min_interarrival_us
            },
            st.max_interarrival_us,
            m.non_finite_rx
        );
        if m.is_audio && m.sample_count > 0 {
            for c in 0..m.channels.min(MAX_STREAM_CHANNELS) {
                let rms = (m.sum_sq[c] / m.sample_count as f64).sqrt() as f32;
                println!(
                    "     ch[{c}]: peak={:.2} dBFS, rms={:.2} dBFS",
                    lin_to_dbfs(m.peak[c]),
                    lin_to_dbfs(rms)
                );
            }
        }
    }
    Ok(())
}

fn run_meter(args: &CliArgs) -> Result<(), String> {
    let dur = args.duration_sec.unwrap_or(3.0);
    println!(
        "SoundFlex METER mode | ZERO TX | non-promisc | duration={dur:.1}s | transport={} | iface={}",
        args.transport.as_str(),
        args.iface
    );
    let transport_cfg = TransportConfig::new(&args.iface, args.transport, TransportPurpose::Meter);
    let mut link = Link::open(&transport_cfg).map_err(|e| e.to_string())?;
    println!("{}", link.summary());
    let mut raw = [0u8; MAX_ETH_FRAME_LEN + 64];
    let mut ch_buf = [0.0f32; MAX_FPP];
    let mut streams: HashMap<(Mac, Mac, u16), RxStreamMetrics> = HashMap::new();
    let t0 = Instant::now();

    while !stop_flag().load(Ordering::Relaxed) && t0.elapsed().as_secs_f64() < dur {
        let Some((n, _)) = link.recv_into(&mut raw).map_err(|e| e.to_string())? else {
            continue;
        };
        let Some(eth) = parse_eth_frame(&raw[..n]) else {
            continue;
        };
        let Some(pkt) = parse_audio_packet(eth.payload) else {
            continue;
        };
        let fpp = usize::from(pkt.header.fpp);
        let nch = pkt.available_channels().min(MAX_STREAM_CHANNELS);
        let key = (eth.src, eth.dst, pkt.header.stream_id);
        let m = streams
            .entry(key)
            .or_insert_with(|| RxStreamMetrics::new(nch > 0, nch));
        m.is_audio = nch > 0;
        m.channels = nch;
        let now_us = t0.elapsed().as_micros() as u64;
        let order = m.tracker.observe(
            pkt.header.config_token,
            pkt.header.sample_time,
            pkt.header.fpp,
            now_us,
        );
        if nch > 0
            && fpp > 0
            && fpp <= MAX_FPP
            && !matches!(order, PacketOrder::DuplicateOrLate { .. })
        {
            for c in 0..nch {
                if pkt.read_channel_f32(c, &mut ch_buf[..fpp]).is_some() {
                    for &s in &ch_buf[..fpp] {
                        if !s.is_finite() {
                            m.non_finite_rx += 1;
                        } else {
                            let a = s.abs();
                            if a > m.peak[c] {
                                m.peak[c] = a;
                            }
                            m.sum_sq[c] += f64::from(s) * f64::from(s);
                        }
                    }
                }
            }
            m.sample_count += fpp as u64;
        }
    }

    println!(
        "\n=== Wire Audio Meter ({:.2}s, kernel={:?}) ===",
        t0.elapsed().as_secs_f64(),
        link.kernel_stats()
    );
    let mut keys: Vec<_> = streams.keys().copied().collect();
    keys.sort_by_key(|k| (k.0 .0, k.1 .0, k.2));
    for key in keys {
        let m = &streams[&key];
        let st = m.tracker.stats();
        let kind = if m.is_audio { "AUDIO" } else { "CLOCK" };
        println!(
            "  [{kind}] {} -> {} sid={} ch={} fpp={} tok=0x{:08x} pkts={} in_order={} gaps={} miss={} dup={} nan={}",
            key.0,
            key.1,
            key.2,
            m.channels,
            st.last_fpp,
            st.last_token,
            st.packets_total,
            st.packets_in_order,
            st.gaps,
            st.missing_samples_total,
            st.duplicates_or_late,
            m.non_finite_rx
        );
        if m.is_audio && m.sample_count > 0 {
            for c in 0..m.channels {
                let rms = (m.sum_sq[c] / m.sample_count as f64).sqrt() as f32;
                println!(
                    "     ch[{c}]: peak={:.2} dBFS (lin={:.6}), rms={:.2} dBFS",
                    lin_to_dbfs(m.peak[c]),
                    m.peak[c],
                    lin_to_dbfs(rms)
                );
            }
        }
    }
    Ok(())
}

fn main() {
    let stop = install_ctrl_c_handler();
    if std::env::args().nth(1).as_deref() == Some("io-test") {
        if let Err(e) = io_test::run(stop) {
            eprintln!("io-test: {e}");
            std::process::exit(1);
        }
        return;
    }
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    let res = match args.mode {
        Mode::ListIfaces => run_list_ifaces(),
        Mode::Passive => run_passive(&args),
        Mode::Meter => run_meter(&args),
        Mode::Ctrl => run_node_rx_only(&args, false),
        Mode::RxWav => run_node_rx_only(&args, true),
        Mode::Loopback => match build_device(&args) {
            Ok(device) => run_loopback(
                LoopbackConfig {
                    iface: args.iface,
                    transport: args.transport,
                    device,
                    duration_sec: args.duration_sec,
                    tx_clock: args.tx_clock,
                    pk: args.pk,
                },
                stop,
            ),
            Err(e) => Err(e),
        },
        Mode::Tone => match build_device(&args) {
            Ok(device) => run_tone(
                ToneConfig {
                    iface: args.iface,
                    transport: args.transport,
                    device,
                    duration_sec: args.duration_sec,
                    tx_clock: args.tx_clock,
                    freq_hz: args.freq_hz,
                    level_db: args.level_db,
                    tone_ch: args.tone_ch,
                    pk: args.pk,
                },
                stop,
            ),
            Err(e) => Err(e),
        },
        Mode::EdgeBridge => {
            if args.udp_spec.is_empty() {
                Err("edge-bridge requires --udp <local_ip:port->remote_ip:port>".to_string())
            } else {
                run_edge_bridge(&EdgeBridgeConfig {
                    l2_iface: args.iface,
                    l2_transport: args.transport,
                    udp_spec: args.udp_spec,
                    delay_ms: args.delay_ms,
                    sample_rate: args.sample_rate,
                    master_mac: args.master_mac,
                    cpu_mask: args.pk.cpu_mask,
                    duration_sec: args.duration_sec,
                })
            }
        }
    };
    if let Err(e) = res {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}
