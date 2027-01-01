# SoundFlex

Open-source Rust implementation of the Waves SoundGrid Layer-2 audio protocol (`EtherType 0x8908`), plus Layer-3 `SG-UDP v1` tunneling and Linux `/dev/wsgnf` backends.

## Layout

- `crates/soundflex-protocol`: `no_std` SoundGrid wire protocol, clock sync, audio packet codec, datapath, and passive topology observer.
- `crates/soundflex-devices`: `no_std` device profiles and I/O control tunnel handlers (software driver, DiGiGrid, Yamaha WSG cards, MusicTribe/WING, Tactus, DSPro).
- `crates/soundflex-transport-npcap`: Windows Layer-2 transport via runtime-loaded Npcap (`wpcap.dll`).
- `crates/soundflex-transport-linux-xdp`: Linux `AF_XDP` Layer-2 transport.
- `crates/soundflex-transport-linux-wsgnf`: Linux `/dev/wsgnf` transport (supports `openwsgnf.ko` fast path and legacy `/dev/wsgnf`).
- `crates/soundflex-transport-vsgudp`: Cross-platform (Windows, Linux, and `no_std` wire/reassembly/playout) SoundGrid-over-UDP (`SG-UDP v1`) Layer-3 transport with PLPMTUD, channel-aligned slicing, and Master-Clock-paced `FixedDelayPlayoutRing`.
- `crates/soundflex-runtime`: Cross-platform transport selection, datapath loop, passive capture, and audio buffering.
- `crates/soundflex-vst3`: Zero-dependency pure-Rust Windows VST3 host (Steinberg COM ABI, planar `f32` `BlockAdapter`, `IBStream` presets, Win32 `HWND` editor).
- `apps/soundflex-debug`: Diagnostic, loopback, tone, and edge-bridge CLI (`list-ifaces`, `passive`, `meter`, `ctrl`, `rx-wav`, `loopback`, `tone`, `edge-bridge`, `io-test`).
- `linux/openwsgnf`: Out-of-tree Linux kernel module for `/dev/wsgnf`.
- `linux/vwsgnf`: Pure userspace `LD_PRELOAD` virtual `/dev/wsgnf` shared library (`libvwsgnf.so`) for running stock `AG_NSServer` without a kernel module (supports native L2 `AF_PACKET` and built-in L3 `SG-UDP v1`).

## Build

```bash
cargo test --workspace
cargo build -p soundflex-debug --release
```

Linux kernel module:

```bash
make -C linux/openwsgnf
```

Linux userspace `LD_PRELOAD` `/dev/wsgnf` library (zero kernel module):

```bash
make -C linux/vwsgnf
```

## Embedded stream storage

`soundflex-protocol` exposes `node::NodeCore` with resident channel arrays.
For a smaller RAM footprint, enable the `compact` Cargo feature and select
`node::CompactNodeCore` explicitly. Both types can coexist. They share
wire codecs, stream limits and duplicate detection.

The compact node indexes one SET_CONFIG body of up to 1,536 bytes and
decodes entries on demand. Iterate over the entries directly to keep the
stack small. For targets with enough RAM, `NodeCore` avoids repeated
decoding. Enabling the feature alone leaves existing callers unchanged.

## CLI Examples

```bash
soundflex-debug list-ifaces
soundflex-debug passive --iface eth1 --duration 10
soundflex-debug loopback --iface eth1 --mac 02:00:00:00:00:99 --channels 8
soundflex-debug edge-bridge --iface eth1 --udp "0.0.0.0:58908->10.200.0.2:58908" --delay-ms 10
soundflex-debug --help
```

## SoundGrid two-node I/O test

Select the remote hardware profile with `--device` on a dedicated wired link.
Use the device's advertised SoundGrid identity. For example, S32flex in
SoundGrid mode identifies as `dspro-sg4000`. Use `io-test --help` for eligible
stereo profiles. The selected device is the clock master at 48 kHz by default. The host supplies control and stereo audio.
No LV1, DSP server or desktop session is required. On Windows install Npcap
and use the adapter name to the right of `|` in `list-ifaces`.

```powershell
.\soundflex-debug.exe io-test --device dspro-sg4000 --self-test
.\soundflex-debug.exe list-ifaces
$nic = '\Device\NPF_{REPLACE-WITH-ADAPTER-GUID}'
.\soundflex-debug.exe io-test --device dspro-sg4000 --iface $nic --target auto
```

The self-test uses a simulated device and a synthetic return. The live command
sends a presence query on the selected adapter. Auto selection requires exactly
one device matching the requested model. Use a specific MAC
in place of `auto` to keep the query unicast and check the model at that MAC. The session replaces routes,
requests empty routes on exit and releases the device. It does not restore
a previous show. Default TX is silence. A digital pass checks frame continuity,
valid samples and host sends. It cannot establish analog output or actual
device acceptance of every transmitted packet.

For analog testing disconnect loudspeakers, turn IN 1 phantom power off, set
a low input gain and connect XLR OUT 1 to IN 1 before using `--loopback`.
It emits 997 Hz at -30 dBFS on OUT 1 only. A pass requires a dominant
unclipped 997 Hz component on IN 1 above -80 dBFS.

```powershell
.\soundflex-debug.exe io-test --device dspro-sg4000 --iface $nic --target auto --loopback --duration 30
```

Use `--rate 96000` with a compatible device. `--latency N` sets the requested
device receive delay in samples (default 160). `--sweep` repeats the session at
32, 48, 64, 96, 128 and 160 samples for each supported packet size (8, 16, 32).
Specify `--fpp` to restrict the sweep. Each point claims and releases the same
device. A failed measurement is reported and the sweep continues. A control,
transport or cleanup error stops the run.

`--patches N` changes the second capture slot once per second, alternating
between IN 1 and IN 2. Slot one stays on IN 1. The host checks the token at
the scheduled sample time and compares both slots when mirrored. Use a
duration of at least N seconds per point. Leave IN 2 quiet and disconnected.
With `--loopback`, after settling, a quiet interval of at least 1 ms below
−86 dBFS, a sine prediction error above 25% of the tone amplitude, or 997 Hz
leakage on IN 2 above −20 dB relative to IN 1 fails the measurement. These
are bench thresholds. The reported RX latency is a setting, not a measured
round trip. The offline peer simulates a delay of at least one packet.

```powershell
.\soundflex-debug.exe io-test --device dspro-sg4000 --self-test --sweep --patches 2 --rate 96000
.\soundflex-debug.exe io-test --device dspro-sg4000 --iface $nic --target auto --loopback --sweep --duration 10 --patches 8
```

For S32flex builds supporting the extended `Q` counters on Windows,
add `--rx-stats s32:COM6` with the actual USB CDC port. Close other terminal
programs first. This explicitly selects a counter reader, independent of the
advertised `--device` model. The tool reads the console before claiming the
device and after release, checks the final empty-route token, and includes
the `receiver` object in JSON. The test fails on missing packets, early or
late arrivals, token mismatches, playback misses, stalls, TX loss or control
drops. Unrelated Ethernet rejects are excluded. Use a dedicated bench
because the counters cover the whole receiver. A null `receiver` means
only host-side checks were performed.

The default packet size is 16 samples. Use `--fpp 8` or `--fpp 32` to vary it.
One second of warmup and 100 ms of silent tail surround the measurement.
On normal shutdown, the test continues returning silence until the scheduled
empty route takes effect. Interrupts and errors use best-effort cleanup.

`--tx-lead N` optionally schedules generated samples N samples ahead of the
incoming device timestamps (default zero). N must be a multiple of the packet
size. The lead plus receive latency plus packet size must fit in 240 samples.
Only generated silence or the built-in test tone can be sent ahead this way.
Use `--cpu LIST` to pin the test thread, for example `--cpu 4`.
On Windows, `host_max_age_us` measures the largest interval from capture to
just before return submission using system time. Clock corrections can affect
this estimate. If any packet has already exhausted the receive latency plus
TX lead, `host_over_budget` increments and the test fails. A null maximum
means timing was unavailable. This check excludes wire and device delays.
The JSON reports `tx_lead` separately from `rx_latency`. Compare equal total
timing budgets when evaluating different settings. Host `pass` alone cannot
confirm delivery to the device. Check receiver diagnostics for late packets
and playback underruns.
JSON summaries go to stdout, progress and failures to stderr. Check the exit
code as well as `pass`; setup or transport failure can exit before a summary.

## License

MPL-2.0 ([LICENSE](LICENSE)), except `linux/openwsgnf/` which is GPL-2.0-only ([linux/openwsgnf/LICENSE](linux/openwsgnf/LICENSE)).

## Credit

- [WavesProtocol](https://github.com/shaneyake/WavesProtocol)
