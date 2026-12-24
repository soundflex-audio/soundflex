# libvwsgnf

Pure userspace `LD_PRELOAD` virtual `/dev/wsgnf` shared library (`libvwsgnf.so`) for stock Waves SoundGrid V17.3 `AG_NSServer`, requiring **no Linux kernel module**.

It emulates the `/dev/wsgnf` character device (`open`, `mmap` with dual-mapped 128 MiB `memfd` VRB + `0x1EC00` shared state, `ioctl`, `close`) in userspace and supports two data-plane backends:

1. **Native Layer-2 (`AF_PACKET` + cBPF)** — default when `VWSGNF_UDP_LISTEN` is unset.
2. **Native Layer-3 (`SG-UDP v1`)** — enabled when `VWSGNF_UDP_LISTEN=<ip>:<port>` is set, pairing directly with `soundflex-transport-vsgudp` / `soundflex-debug edge-bridge`:
   - Audio UDP socket (`DSCP EF 46`, `IP_PMTUDISC_DO`, 4 MiB `SO_RCVBUF`) with 8 B `AUDIO_COMPACT`, 28 B `AUDIO_FULL`, `FLOW_DEF`/`FLOW_NACK`, 4-bit `boot_epoch` restart isolation, channel-aligned `F_SLICE` tx/rx reassembly, 32-slot zero-static-latency L3 uplink reorder buffer, and `NaN / ±Inf` TX zeroing (no hard clipping).
   - Control UDP socket (`port + 1` or `VWSGNF_UDP_CTRL_PORT`) with `KEEPALIVE`, `PMTU_PROBE`, and split-horizon L2 control / `sync.beacon` (`802.1Q 0xE000`) bridging to a local SoundGrid controller (such as Virtual LV1).
   - Lockstep backpressure (`head - tail <= max_inflight`) keeps excess packets in the 4 MiB kernel socket queue during VM/container scheduling pauses without overflowing the 128-slot ABI ring.

## Build

```bash
make -C linux/vwsgnf
```

Optional install:

```bash
make -C linux/vwsgnf install DESTDIR=/path/to/rootfs LIBDIR=/lib64
```

## Usage

### Native L2 Mode (Zero Kernel Module)

```bash
LD_PRELOAD=/lib64/libvwsgnf.so \
VWSGNF_BACKPRESSURE=1 \
/usr/bin/AG_NSServer -i eth0 -k 30 -a 30
```

### Native L3 `SG-UDP v1` Mode

```bash
LD_PRELOAD=/lib64/libvwsgnf.so \
VWSGNF_UDP_LISTEN=10.200.0.2:58908 \
VWSGNF_UDP_PEER=10.200.0.1:58908 \
VWSGNF_CTRL_IFACE=eth0 \
VWSGNF_BACKPRESSURE=1 \
/usr/bin/AG_NSServer -i eth0 -k 30 -a 30
```

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `VWSGNF_UDP_LISTEN` | unset | Enable `SG-UDP v1` L3 mode and bind Audio UDP to `<ipv4>:<port>`. |
| `VWSGNF_UDP_CTRL_PORT` | `audio_port + 1` | Override Control UDP bind port. |
| `VWSGNF_UDP_PEER` | dynamic | Initial remote peer `<ipv4>:<port>` (also learned dynamically on ingress). |
| `VWSGNF_UDP_ALLOW` | any | Optional source IPv4 whitelist for incoming UDP datagrams. |
| `VWSGNF_UDP_MTU` | `1472` | Initial effective UDP payload MTU (`512..1472`). |
| `VWSGNF_REORDER_US` | `2500` | Maximum L3 uplink out-of-order wait in microseconds (`0` disables reorder buffer). |
| `VWSGNF_CTRL_BRIDGE` | `1` | Enable (`1`) or disable (`0`) split-horizon L2 control bridging in `SG-UDP v1` mode. |
| `VWSGNF_CTRL_IFACE` | `AG_NSServer` iface | Interface for receiving L2 control frames from local controller (promiscuous). |
| `VWSGNF_CTRL_TX_IFACE` | `VWSGNF_CTRL_IFACE` | Optional separate interface for injecting L2 control frames (e.g., sibling `macvlan` in bridge mode). |
| `VWSGNF_BACKPRESSURE` | `1` | Enable (`1`) or disable (`0`) lockstep RX backpressure (`head - tail <= max_inflight`). |
| `VWSGNF_MAX_INFLIGHT` | `1` | Max in-flight RX queue slots (`1` or `2`). |
| `VWSGNF_RX_RTPRIO` | `88` | `SCHED_FIFO` priority for the `vwsgnf-rx` thread (`0` leaves `SCHED_OTHER`). |
| `VWSGNF_SOFT_RT` | `0` | Set `1` in unprivileged containers without `CAP_SYS_NICE` / `CAP_IPC_LOCK` to degrade `mlockall`/`SCHED_FIFO` gracefully. |
| `VWSGNF_STATS_PATH` | `/tmp/vwsgnf_stats` | Periodic stats snapshot file path (written every 200 ms on a `SCHED_OTHER` thread). |
| `VWSGNF_CTL_PATH` | `/tmp/vwsgnf_ctl` | Runtime control file (`"<bp> <max_inflight>"`, polled every 200 ms). |

## License

MPL-2.0 (see repository root [LICENSE](../../LICENSE)).
