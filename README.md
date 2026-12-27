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
- `apps/soundflex-debug`: Diagnostic, loopback, tone, and edge-bridge CLI (`list-ifaces`, `passive`, `meter`, `ctrl`, `rx-wav`, `loopback`, `tone`, `edge-bridge`).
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

## CLI Examples

```bash
soundflex-debug list-ifaces
soundflex-debug passive --iface eth1 --duration 10
soundflex-debug loopback --iface eth1 --mac 02:00:00:00:00:99 --channels 8
soundflex-debug edge-bridge --iface eth1 --udp "0.0.0.0:58908->10.200.0.2:58908" --delay-ms 10
soundflex-debug --help
```

## License

MPL-2.0 ([LICENSE](LICENSE)), except `linux/openwsgnf/` which is GPL-2.0-only ([linux/openwsgnf/LICENSE](linux/openwsgnf/LICENSE)).

## Credit

- [WavesProtocol](https://github.com/shaneyake/WavesProtocol)
