# SoundFlex

Open-source Rust implementation of the Waves SoundGrid Layer-2 audio protocol (`EtherType 0x8908`).

## Layout

- `crates/soundflex-protocol`: `no_std` SoundGrid wire protocol, clock sync, audio packet codec, datapath, and passive topology observer.
- `crates/soundflex-devices`: `no_std` device profiles and I/O control tunnel handlers (software driver, DiGiGrid, Yamaha WSG cards, MusicTribe/WING, Tactus, DSPro).
- `crates/soundflex-transport-npcap`: Windows Layer-2 transport via runtime-loaded Npcap (`wpcap.dll`).
- `crates/soundflex-transport-linux-xdp`: Linux `AF_XDP` Layer-2 transport.
- `crates/soundflex-transport-linux-wsgnf`: Linux `/dev/wsgnf` transport (supports `openwsgnf.ko` fast path and legacy `/dev/wsgnf`).
- `crates/soundflex-runtime`: Cross-platform transport selection, datapath loop, passive capture, and audio buffering.
- `apps/soundflex-debug`: Diagnostic and loopback CLI (`list-ifaces`, `passive`, `meter`, `ctrl`, `rx-wav`, `loopback`, `tone`).
- `linux/openwsgnf`: Out-of-tree Linux kernel module for `/dev/wsgnf`.

## Build

```bash
cargo test --workspace
cargo build -p soundflex-debug --release
```

Linux kernel module:

```bash
make -C linux/openwsgnf
```

## CLI Examples

```bash
soundflex-debug list-ifaces
soundflex-debug passive --iface eth1 --duration 10
soundflex-debug loopback --iface eth1 --mac 02:00:00:00:00:99 --channels 8
soundflex-debug --help
```

## License

MPL-2.0 ([LICENSE](LICENSE)), except `linux/openwsgnf/` which is GPL-2.0-only ([linux/openwsgnf/LICENSE](linux/openwsgnf/LICENSE)).

## Credit

- [WavesProtocol](https://github.com/shaneyake/WavesProtocol)
