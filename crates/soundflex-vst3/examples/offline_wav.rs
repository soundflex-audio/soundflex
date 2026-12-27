//! Offline WAV processor & VST3 inspector CLI example for `soundflex-vst3`.
//!
//! Usage:
//!   cargo run -p soundflex-vst3 --example offline_wav -- --list "<path.vst3>"
//!   cargo run -p soundflex-vst3 --example offline_wav -- \
//!     --plugin "<path.vst3>" [--class-index N | --name SUBSTR] \
//!     --in "<in.wav>" --out "<out.wav>" [--block-size 128] [--fpp 32] [--channels 2] [--gui]

#[cfg(not(windows))]
fn main() {
    eprintln!("offline_wav requires Windows (VST3 host).");
}

#[cfg(windows)]
mod windows_main {
use soundflex_vst3::{
    BlockAdapter, EditorWindow, PluginPresetState, ProcessConfig, ProcessMode, Vst3Module,
};
use std::env;
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

fn print_usage() {
    eprintln!("SoundFlex VST3 Offline WAV Tool");
    eprintln!("Usage:");
    eprintln!("  offline_wav --list <path.vst3>");
    eprintln!(
        "  offline_wav --plugin <path.vst3> [--class-index N | --name SUBSTR] --in <in.wav> --out <out.wav> [--block-size 128] [--fpp 32] [--channels N] [--preset-roundtrip] [--gui]"
    );
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return Ok(());
    }

    let mut list_path: Option<PathBuf> = None;
    let mut plugin_path: Option<PathBuf> = None;
    let mut class_index: Option<usize> = None;
    let mut class_name: Option<String> = None;
    let mut in_wav: Option<PathBuf> = None;
    let mut out_wav: Option<PathBuf> = None;
    let mut block_size: usize = 128;
    let mut fpp: usize = 32;
    let mut req_channels: Option<usize> = None;
    let mut preset_roundtrip = false;
    let mut open_gui = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--list" => {
                i += 1;
                list_path = Some(PathBuf::from(args.get(i).ok_or("--list requires a path")?));
            }
            "--plugin" => {
                i += 1;
                plugin_path = Some(PathBuf::from(args.get(i).ok_or("--plugin requires a path")?));
            }
            "--class-index" => {
                i += 1;
                class_index = Some(
                    args.get(i)
                        .ok_or("--class-index requires a number")?
                        .parse()?,
                );
            }
            "--name" => {
                i += 1;
                class_name = Some(args.get(i).ok_or("--name requires a substring")?.clone());
            }
            "--in" => {
                i += 1;
                in_wav = Some(PathBuf::from(args.get(i).ok_or("--in requires a path")?));
            }
            "--out" => {
                i += 1;
                out_wav = Some(PathBuf::from(args.get(i).ok_or("--out requires a path")?));
            }
            "--block-size" => {
                i += 1;
                block_size = args
                    .get(i)
                    .ok_or("--block-size requires a number")?
                    .parse()?;
            }
            "--fpp" => {
                i += 1;
                fpp = args.get(i).ok_or("--fpp requires a number")?.parse()?;
            }
            "--channels" => {
                i += 1;
                req_channels = Some(args.get(i).ok_or("--channels requires a number")?.parse()?);
            }
            "--preset-roundtrip" => {
                preset_roundtrip = true;
            }
            "--gui" => {
                open_gui = true;
            }
            other => {
                return Err(format!("unknown argument: {other}").into());
            }
        }
        i += 1;
    }

    if let Some(path) = list_path {
        let module = Vst3Module::load(&path)?;
        let fi = module.factory_info();
        println!("Binary: {}", module.binary_path().display());
        println!(
            "Factory: vendor=\"{}\" url=\"{}\" email=\"{}\"",
            fi.vendor, fi.url, fi.email
        );
        let audio_mods = module.audio_modules();
        println!(
            "Total classes: {}, Audio Module Classes: {}",
            module.classes().len(),
            audio_mods.len()
        );
        for (idx, c) in audio_mods.iter().enumerate() {
            println!(
                "  [{idx:3}] {} | sub=\"{}\" | ver=\"{}\" | cid={}",
                c.name,
                c.sub_categories,
                c.version,
                c.cid_hex()
            );
        }
        return Ok(());
    }

    let plugin_path = plugin_path.ok_or("either --list or --plugin must be specified")?;
    let module = Vst3Module::load(&plugin_path)?;

    let mut plugin = if let Some(ref substr) = class_name {
        module.instantiate_by_name(substr)?
    } else {
        module.instantiate_audio_module_index(class_index.unwrap_or(0))?
    };

    println!(
        "Loaded plugin: \"{}\" (cid={}, single_component={}, params={})",
        plugin.class_info().name,
        plugin.class_info().cid_hex(),
        plugin.is_single_component(),
        plugin.parameter_count()
    );

    for b in plugin.input_bus_infos() {
        println!(
            "  Input bus {}: \"{}\" ch={} main={} default_active={}",
            b.index, b.name, b.channel_count, b.is_main, b.default_active
        );
    }
    for b in plugin.output_bus_infos() {
        println!(
            "  Output bus {}: \"{}\" ch={} main={} default_active={}",
            b.index, b.name, b.channel_count, b.is_main, b.default_active
        );
    }

    if open_gui {
        let title = format!("SoundFlex VST3 Editor - {}", plugin.class_info().name);
        println!("Opening Win32 editor window: \"{title}\"");
        let mut editor = EditorWindow::open(&plugin, &title)?;
        editor.run_until_closed();
        println!("Editor window closed.");
        if in_wav.is_none() || out_wav.is_none() {
            return Ok(());
        }
    }

    let in_path = in_wav.ok_or("--in <in.wav> is required for offline processing")?;
    let out_path = out_wav.ok_or("--out <out.wav> is required for offline processing")?;

    let wav = read_wav_f32(&in_path)?;
    let channels = req_channels.unwrap_or(wav.channels as usize).min(wav.channels as usize);
    println!(
        "Input WAV: {} ({} Hz, {} ch, {} frames, {:.2}s)",
        in_path.display(),
        wav.sample_rate,
        wav.channels,
        wav.frames,
        wav.frames as f64 / wav.sample_rate as f64
    );

    plugin.prepare(ProcessConfig {
        sample_rate: wav.sample_rate as f64,
        max_block_size: block_size,
        input_channels: channels,
        output_channels: channels,
        mode: ProcessMode::Offline,
    })?;

    if preset_roundtrip {
        let state: PluginPresetState = plugin.save_state()?;
        println!(
            "Preset IBStream save: component={}B, controller={}B",
            state.component_state.len(),
            state.controller_state.len()
        );
        plugin.load_state(&state)?;
        println!("Preset IBStream restore: OK");
    }

    let mut adapter = BlockAdapter::for_packet_size(channels, fpp, block_size)?;
    let plugin_latency = plugin.latency_samples();
    let adapter_latency = adapter.adapter_latency_samples();
    let total_latency = adapter.total_latency_samples(plugin_latency);
    println!(
        "Prepared: negotiated_in={}ch, negotiated_out={}ch, block_size={}, fpp={}, latency(plugin={}, adapter={}, total={})",
        plugin.negotiated_input_channels(),
        plugin.negotiated_output_channels(),
        block_size,
        fpp,
        plugin_latency,
        adapter_latency,
        total_latency
    );

    let mut out_planar: Vec<Vec<f32>> = (0..channels).map(|_| vec![0.0f32; wav.frames]).collect();
    let mut pos = 0usize;
    while pos < wav.frames {
        let n = (wav.frames - pos).min(fpp);
        let in_slices: Vec<&[f32]> = (0..channels)
            .map(|c| &wav.planar[c][pos..pos + n])
            .collect();
        let mut out_slices: Vec<&mut [f32]> = out_planar
            .iter_mut()
            .map(|buf| &mut buf[pos..pos + n])
            .collect();

        // In passthrough mode, trailing tail `< fpp` uses direct `process_planar`.
        if adapter.is_passthrough() && n != block_size {
            plugin.process_planar(&in_slices, &mut out_slices, n)?;
        } else {
            adapter.process_plugin(&mut plugin, &in_slices, &mut out_slices, n)?;
        }
        pos += n;
    }

    write_wav_f32(&out_path, wav.sample_rate, &out_planar)?;

    // Print audio verification statistics.
    let in_stats = analyze_planar(&wav.planar[..channels]);
    let out_stats = analyze_planar(&out_planar);
    println!(
        "Input  stats: peak={:.6} ({:.2} dBFS), rms={:.6} ({:.2} dBFS), non_finite={}",
        in_stats.peak,
        lin_to_dbfs(in_stats.peak),
        in_stats.rms,
        lin_to_dbfs(in_stats.rms),
        in_stats.non_finite
    );
    println!(
        "Output stats: peak={:.6} ({:.2} dBFS), rms={:.6} ({:.2} dBFS), non_finite={}, written={}",
        out_stats.peak,
        lin_to_dbfs(out_stats.peak),
        out_stats.rms,
        lin_to_dbfs(out_stats.rms),
        out_stats.non_finite,
        out_path.display()
    );

    plugin.stop();
    Ok(())
}

struct WavData {
    sample_rate: u32,
    channels: u16,
    frames: usize,
    planar: Vec<Vec<f32>>,
}

struct AudioStats {
    peak: f32,
    rms: f32,
    non_finite: usize,
}

fn lin_to_dbfs(v: f32) -> f64 {
    if v <= 0.0 {
        f64::NEG_INFINITY
    } else {
        20.0 * (v as f64).log10()
    }
}

fn analyze_planar(planar: &[Vec<f32>]) -> AudioStats {
    let mut peak = 0.0f32;
    let mut sum_sq = 0.0f64;
    let mut count = 0usize;
    let mut non_finite = 0usize;
    for ch in planar {
        for &s in ch {
            if !s.is_finite() {
                non_finite += 1;
                continue;
            }
            let a = s.abs();
            if a > peak {
                peak = a;
            }
            sum_sq += (s as f64) * (s as f64);
            count += 1;
        }
    }
    let rms = if count == 0 {
        0.0
    } else {
        (sum_sq / count as f64).sqrt() as f32
    };
    AudioStats {
        peak,
        rms,
        non_finite,
    }
}

fn read_wav_f32(path: &Path) -> io::Result<WavData> {
    let mut f = File::open(path)?;
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes)?;

    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a RIFF/WAVE file",
        ));
    }

    let mut fmt_tag: u16 = 0;
    let mut channels: u16 = 0;
    let mut sample_rate: u32 = 0;
    let mut bits_per_sample: u16 = 0;
    let mut data_slice: Option<&[u8]> = None;

    let mut off = 12usize;
    while off + 8 <= bytes.len() {
        let id = &bytes[off..off + 4];
        let size = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap()) as usize;
        off += 8;
        if off + size > bytes.len() {
            break;
        }
        let chunk = &bytes[off..off + size];
        if id == b"fmt " && chunk.len() >= 16 {
            fmt_tag = u16::from_le_bytes(chunk[0..2].try_into().unwrap());
            channels = u16::from_le_bytes(chunk[2..4].try_into().unwrap());
            sample_rate = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
            bits_per_sample = u16::from_le_bytes(chunk[14..16].try_into().unwrap());
            if fmt_tag == 0xFFFE && chunk.len() >= 40 {
                // WAVE_FORMAT_EXTENSIBLE: SubFormat GUID first two bytes hold format tag.
                fmt_tag = u16::from_le_bytes(chunk[24..26].try_into().unwrap());
            }
        } else if id == b"data" {
            data_slice = Some(chunk);
        }
        off += size + (size & 1); // RIFF word alignment
    }

    if fmt_tag != 3 || bits_per_sample != 32 || channels == 0 || sample_rate == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "expected 32-bit IEEE float WAV (got fmt_tag={fmt_tag}, bits={bits_per_sample}, ch={channels}, sr={sample_rate})"
            ),
        ));
    }
    let data = data_slice.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing data chunk"))?;
    let nch = channels as usize;
    let bpf = nch * 4;
    let frames = data.len() / bpf;
    let mut planar = vec![vec![0.0f32; frames]; nch];
    for frame in 0..frames {
        let base = frame * bpf;
        for ch in 0..nch {
            let s_off = base + ch * 4;
            planar[ch][frame] =
                f32::from_le_bytes(data[s_off..s_off + 4].try_into().unwrap());
        }
    }

    Ok(WavData {
        sample_rate,
        channels,
        frames,
        planar,
    })
}

fn write_wav_f32(path: &Path, sample_rate: u32, planar: &[Vec<f32>]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let channels = planar.len() as u16;
    let frames = planar.first().map(|v| v.len()).unwrap_or(0);
    let data_bytes = (frames * planar.len() * 4) as u32;
    let block_align = channels * 4;
    let byte_rate = sample_rate * u32::from(block_align);
    let riff_size = 36u32.saturating_add(data_bytes);

    let mut hdr = [0u8; 44];
    hdr[0..4].copy_from_slice(b"RIFF");
    hdr[4..8].copy_from_slice(&riff_size.to_le_bytes());
    hdr[8..12].copy_from_slice(b"WAVE");
    hdr[12..16].copy_from_slice(b"fmt ");
    hdr[16..20].copy_from_slice(&16u32.to_le_bytes());
    hdr[20..22].copy_from_slice(&3u16.to_le_bytes());
    hdr[22..24].copy_from_slice(&channels.to_le_bytes());
    hdr[24..28].copy_from_slice(&sample_rate.to_le_bytes());
    hdr[28..32].copy_from_slice(&byte_rate.to_le_bytes());
    hdr[32..34].copy_from_slice(&block_align.to_le_bytes());
    hdr[34..36].copy_from_slice(&32u16.to_le_bytes());
    hdr[36..40].copy_from_slice(b"data");
    hdr[40..44].copy_from_slice(&data_bytes.to_le_bytes());

    let mut w = BufWriter::with_capacity(64 * 1024, File::create(path)?);
    w.write_all(&hdr)?;
    for frame in 0..frames {
        for ch in planar {
            w.write_all(&ch[frame].to_le_bytes())?;
        }
    }
    w.flush()?;
    let _ = w.seek(SeekFrom::End(0));
    Ok(())
}
}

#[cfg(windows)]
fn main() {
    if let Err(e) = windows_main::run() {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}
