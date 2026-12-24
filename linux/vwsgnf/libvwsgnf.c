/* SPDX-License-Identifier: MPL-2.0 */
/*
 * libvwsgnf.c - Pure userspace LD_PRELOAD virtual /dev/wsgnf emulator for
 * stock Waves SoundGrid V17.3.52.137 AG_NSServer (ZERO kernel module).
 *
 * Dual-backend architecture:
 *   1. Native L2 AF_PACKET + cBPF mode (default when VWSGNF_UDP_LISTEN is unset).
 *   2. Native SG-UDP v1 L3 mode (enabled when VWSGNF_UDP_LISTEN=<ip>:<port> is set):
 *      - Audio UDP socket (DSCP EF 46, IP_PMTUDISC_DO, 4 MiB SO_RCVBUF) feeds
 *        vwsgnf_rx_driver & vwsgnf_tx_trigger directly in userspace with ZERO extra
 *        datacenter bridge daemon and ZERO sgbr0 audio copy!
 *      - Supports 8 B AUDIO_COMPACT, 28 B AUDIO_FULL, FLOW_DEF/FLOW_NACK, 4-bit
 *        boot_epoch restart isolation, channel-aligned F_SLICE tx/rx reassembly,
 *        NaN/Inf TX zeroing (never hard-clipping), and EMSGSIZE fallback.
 *      - Control UDP socket (port+1, or VWSGNF_UDP_CTRL_PORT) runs on a dedicated
 *        SCHED_OTHER thread handling FLOW_DEF/NACK, KEEPALIVE Pong, PMTU_PROBE Ack,
 *        and optional split-horizon L2 control/sync.beacon (802.1Q 0xE000) bridging
 *        to Virtual LV1 on the local interface (VWSGNF_CTRL_BRIDGE=1, default 1).
 *
 * Build:
 *   gcc -O2 -Wall -Wextra -Werror -shared -fPIC -o libvwsgnf.so libvwsgnf.c -ldl -lpthread
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__) || defined(__i386__)
#include <x86intrin.h>
static inline uint64_t vwsgnf_rdtsc(void)
{
    return __rdtsc();
}
#else
static inline uint64_t vwsgnf_rdtsc(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

/* ============================================================================
 * Exact Waves SoundGrid V17.3.52.137 /dev/wsgnf ABI Constants & Structures
 * ============================================================================ */

#define WSGNF_DEV_PATH              "/dev/wsgnf"
#define WSGNF_ETHERTYPE_HOST        0x8908u

#define WSGNF_AUDIO_MAGIC           0x0001100100030501ULL
#define WSGNF_AUDIO_OPCODE          0x00000001u
#define WSGNF_SHELLINFO_MAGIC       0x00032B0100030501ULL
#define WSGNF_SHELLINFO_OPCODE      0x031A0067u

#define WSGNF_SAMPLE_BUF_SIZE       0x04000000u /* 64 MiB */
#define WSGNF_MAX_CHANNELS          4096u
#define WSGNF_CHANNEL_SAMPLES       4096u
#define WSGNF_SAMPLE_BYTES          4u
#define WSGNF_CHANNEL_SHIFT_BYTES   14u
#define WSGNF_SAMPLE_INDEX_MASK     0x0FFFu

#define WSGNF_SHARED_SIZE           0x1EC00u
#define WSGNF_SHARED_ALLOC_BYTES    0x1F000u    /* 31 * 4096 */

#define WSGNF_MMAP_PGOFF_CH_MAX     0x0FFFu
#define WSGNF_MMAP_PGOFF_SHARED     0x1001u

#define WSGNF_NUM_CONFIGS           2u
#define WSGNF_MAX_BUNDLES           64u
#define WSGNF_MAX_BUNDLE_CHANNELS   128u
#define WSGNF_NUM_ARRIVAL_SLOTS     128u
#define WSGNF_ARRIVAL_SLOT_MASK     0x7Fu
#define WSGNF_TX_HEADER_SIZE        48u
#define WSGNF_AUDIO_HDR_SIZE        34u
#define WSGNF_CLEAR_SLOT_FLAGS_LEN  512u
#define WSGNF_SHELLINFO_RING_SIZE   4u
#define WSGNF_SHELLINFO_ENTRY_SIZE  36u
#define WSGNF_RX_QUEUE_SIZE         32u
#define WSGNF_MAX_FRAME_LEN         1514u

#define WSGNF_IOCTL_ENABLE          0x00007701u
#define WSGNF_IOCTL_DISABLE         0x00007702u
#define WSGNF_IOCTL_TX_TRIGGER      0x40047704u
#define WSGNF_IOCTL_SET_ETH_INDEX   0x40047707u
#define WSGNF_IOCTL_ERR_BAD_ETH_INDEX 40

#define WSGNF_TS_UNINIT             1u
#define WSGNF_SWITCH_IDLE           1u
#define WSGNF_SWITCH_NOW            2u
#define WSGNF_SWITCH_WAIT_SYNC      3u
#define WSGNF_BUNDLE_FLAG_ACTIVE    0x01u
#define WSGNF_BUNDLE_FLAG_SOE_SYNC  0x02u

/* SG-UDP v1 wire constants (exact match with crates/soundflex-transport-vsgudp/src/wire.rs) */
#define VSGUDP_MSG_AUDIO_COMPACT    0u
#define VSGUDP_MSG_AUDIO_FULL       1u
#define VSGUDP_MSG_FLOW_DEF         2u
#define VSGUDP_MSG_FLOW_NACK        3u
#define VSGUDP_MSG_CTRL_RAW         4u
#define VSGUDP_MSG_KEEPALIVE        5u
#define VSGUDP_MSG_PMTU_PROBE       6u

#define VSGUDP_FLAG_AUDIO_SLICE     0x01u
#define VSGUDP_FLAG_CTRL_FRAG       0x01u
#define VSGUDP_FLAG_CTRL_VLAN       0x02u
#define VSGUDP_FLAG_IS_REPLY        0x01u

#define VSGUDP_MAX_FLOWS            64u
#define VSGUDP_AUDIO_SLICE_SLOTS    16u
#define VSGUDP_CTRL_FRAG_SLOTS      8u
#define VSGUDP_MAX_MAC_TRACK        64u
#define VSGUDP_MAX_CTRL_BODY        1520u
#define VSGUDP_REORDER_STREAMS      8u
#define VSGUDP_REORDER_SLOTS        32u

static const uint8_t SG_AUDIO_PREFIX_14[14] = {
    0x01, 0x05, 0x03, 0x00, 0x01, 0x10, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00
};

struct wsgnf_bundle {
    uint8_t  flags;
    uint8_t  dst_bundle_handle;
    uint16_t bundle_handle;
    uint16_t block_size;
    uint16_t latency;
    uint16_t num_channels;
    int16_t  channel_map[WSGNF_MAX_BUNDLE_CHANNELS];
    uint8_t  peer_mac[6];
    uint8_t  pad_110[48];
};

struct wsgnf_rx_bundle_stats {
    uint32_t missed_frames;
    uint32_t reserved_04;
    uint32_t oos_frames;
    uint32_t reserved_0c[3];
    uint8_t  pad_18[40];
};

struct wsgnf_config {
    uint8_t  soe_master_mac[6];
    uint8_t  pad_0006[2];
    uint32_t conf_id;
    uint32_t num_rx_bundles;
    uint8_t  pad_0010[48];

    struct wsgnf_bundle rx_bundles[WSGNF_MAX_BUNDLES];
    uint64_t arrival_bitmap[WSGNF_NUM_ARRIVAL_SLOTS];

    uint32_t num_tx_bundles;
    uint8_t  pad_5444[60];

    struct wsgnf_bundle tx_bundles[WSGNF_MAX_BUNDLES];
    struct wsgnf_rx_bundle_stats rx_bundle_stats[WSGNF_MAX_BUNDLES];

    uint32_t bundle_expected_ts[WSGNF_MAX_BUNDLES];
    uint32_t bundle_oos_expected_ts[WSGNF_MAX_BUNDLES];

    uint32_t sample_rate;
    uint32_t actual_sample_rate;
    uint16_t min_block_size;
    uint16_t min_latency;
    uint16_t syncable_min_block_size;

    uint8_t  tx_headers[WSGNF_MAX_BUNDLES][WSGNF_TX_HEADER_SIZE];

    uint16_t ts_shift;
    uint8_t  config_meta[20];

    uint32_t clear_pending_count;
    int16_t  clear_num_channels;
    int16_t  clear_channel_list[WSGNF_MAX_CHANNELS];
    uint8_t  clear_slot_flags[WSGNF_CLEAR_SLOT_FLAGS_LEN];
    uint8_t  pad_e4aa[22];
};

struct wsgnf_frame_info {
    uint32_t buff_idx;
    uint32_t sample_rate;
    uint32_t block_size;
    uint32_t min_latency;
    uint32_t timestamp;
    uint32_t zero_tx;
    uint64_t rdtsc_ts;
};

struct wsgnf_shellinfo_entry {
    uint8_t data[WSGNF_SHELLINFO_ENTRY_SIZE];
};

struct wsgnf_stats {
    uint64_t audio_rx_frames;
    uint64_t audio_tx_frames;
    uint64_t tx_queue_failed;
    uint64_t tx_direct_failed;
    uint64_t tx_busy_drop;
    uint64_t tx_zero;
    uint64_t tx_sr_err;
    uint64_t all_frame_arrived;
    uint64_t new_sync_frame;
    uint64_t rx_queue_full;
    uint64_t rx_lag_recover;
    uint64_t resync;
    uint64_t sync_reorder;
    uint64_t shellinfo_rx_frames;
    uint64_t rx_filter_drop;
    uint64_t rx_ioctl_skip;
};

struct wsgnf_shared {
    uint32_t working_buff_idx;
    uint32_t working_timestamp;
    uint8_t  pad_0008[56];

    struct wsgnf_config configs[WSGNF_NUM_CONFIGS];

    uint32_t active_cfg_idx;
    uint32_t switch_ts;
    uint32_t cfg_lock;
    uint8_t  local_mac[6];
    uint8_t  pad_1c9d2[2];
    uint32_t tx_expected_sr;
    uint8_t  pad_1c9d8[40];

    struct wsgnf_frame_info rx_frame_info[WSGNF_NUM_ARRIVAL_SLOTS];
    struct wsgnf_frame_info tx_frame_info[WSGNF_NUM_ARRIVAL_SLOTS];

    struct wsgnf_shellinfo_entry shellinfo_ring[WSGNF_SHELLINFO_RING_SIZE];
    uint8_t  rx_ready_start_idx;
    uint8_t  rx_ready_count;
    uint8_t  pad_1ea92[46];

    uint8_t  rx_queue[WSGNF_RX_QUEUE_SIZE];
    uint8_t  shellinfo_write_idx;
    uint8_t  pad_1eae1[31];

    uint8_t  rx_queue_head;
    uint8_t  pad_1eb01[63];

    uint8_t  rx_queue_tail;
    uint8_t  pad_1eb41[63];

    struct wsgnf_stats stats;
};

_Static_assert(sizeof(struct wsgnf_bundle) == 0x140, "wsgnf_bundle size");
_Static_assert(sizeof(struct wsgnf_config) == 0xE4C0, "wsgnf_config size");
_Static_assert(offsetof(struct wsgnf_shared, active_cfg_idx) == 0x1C9C0, "active_cfg_idx offset");
_Static_assert(offsetof(struct wsgnf_shared, rx_frame_info) == 0x1CA00, "rx_frame_info offset");
_Static_assert(offsetof(struct wsgnf_shared, tx_frame_info) == 0x1DA00, "tx_frame_info offset");
_Static_assert(offsetof(struct wsgnf_shared, rx_queue_head) == 0x1EB00, "rx_queue_head offset");
_Static_assert(offsetof(struct wsgnf_shared, rx_queue_tail) == 0x1EB40, "rx_queue_tail offset");
_Static_assert(offsetof(struct wsgnf_shared, stats) == 0x1EB80, "stats offset");
_Static_assert(sizeof(struct wsgnf_shared) == WSGNF_SHARED_SIZE, "wsgnf_shared size");

/* ============================================================================
 * SG-UDP v1 State Structures
 * ============================================================================ */

struct vsgudp_flow_tuple {
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint32_t config_token;
    uint16_t fpp;
    uint16_t stream_id;
    uint8_t  total_ch;
};

struct vsgudp_rx_flow {
    bool valid;
    uint16_t flow_id;
    struct vsgudp_flow_tuple tuple;
};

struct vsgudp_tx_flow {
    bool valid;
    uint16_t flow_id;
    uint8_t full_remaining;
    struct vsgudp_flow_tuple tuple;
};

struct vsgudp_audio_slice_slot {
    bool active;
    uint16_t flow_id;
    uint32_t sample_time;
    uint32_t total_sample_bytes;
    uint8_t total_ch;
    uint64_t received_lo;
    uint64_t received_hi;
    uint64_t expected_lo;
    uint64_t expected_hi;
    uint64_t first_seen_ns;
    struct vsgudp_flow_tuple tuple;
    uint8_t samples[1472];
};

struct vsgudp_ctrl_frag_slot {
    bool active;
    uint16_t ctrl_seq;
    bool has_vlan;
    uint8_t total_frags;
    uint16_t received_mask;
    uint16_t total_len;
    uint64_t first_seen_ns;
    uint8_t body[VSGUDP_MAX_CTRL_BODY];
};

/* ============================================================================
 * Real libc function pointers
 * ============================================================================ */

typedef int (*fn_open_t)(const char *, int, ...);
typedef int (*fn_close_t)(int);
typedef void *(*fn_mmap_t)(void *, size_t, int, int, int, off_t);
typedef int (*fn_ioctl_t)(int, unsigned long, ...);
typedef int (*fn_mlockall_t)(int);
typedef int (*fn_sched_setscheduler_t)(pid_t, int, const struct sched_param *);
typedef int (*fn_pthread_setschedparam_t)(pthread_t, int, const struct sched_param *);

static fn_open_t real_open;
static fn_close_t real_close;
static fn_mmap_t real_mmap;
static fn_ioctl_t real_ioctl;
static fn_mlockall_t real_mlockall;
static fn_sched_setscheduler_t real_sched_setscheduler;
static fn_pthread_setschedparam_t real_pthread_setschedparam;

static int g_soft_rt;

static void resolve_real_syms(void)
{
    if (!real_open)
        real_open = (fn_open_t)dlsym(RTLD_NEXT, "open");
    if (!real_close)
        real_close = (fn_close_t)dlsym(RTLD_NEXT, "close");
    if (!real_mmap)
        real_mmap = (fn_mmap_t)dlsym(RTLD_NEXT, "mmap");
    if (!real_ioctl)
        real_ioctl = (fn_ioctl_t)dlsym(RTLD_NEXT, "ioctl");
    if (!real_mlockall)
        real_mlockall = (fn_mlockall_t)dlsym(RTLD_NEXT, "mlockall");
    if (!real_sched_setscheduler)
        real_sched_setscheduler = (fn_sched_setscheduler_t)dlsym(RTLD_NEXT, "sched_setscheduler");
    if (!real_pthread_setschedparam)
        real_pthread_setschedparam = (fn_pthread_setschedparam_t)dlsym(RTLD_NEXT, "pthread_setschedparam");
}

/* ============================================================================
 * Virtual wsgnf Context
 * ============================================================================ */

struct vsgudp_reorder_slot {
    bool     valid;
    uint32_t ts;
    uint16_t len;
    uint8_t  payload[1520];
};

struct vsgudp_reorder_stream {
    bool     active;
    uint32_t config_token;
    uint16_t stream_id;
    uint16_t fpp;
    uint32_t next_ts;
    uint32_t buffered;
    uint64_t gap_since_ns;
    struct vsgudp_reorder_slot slots[VSGUDP_REORDER_SLOTS];
};

struct vwsgnf_ctx {
    pthread_mutex_t lock;
    int vfd;
    int shared_memfd;
    int sample_memfd;
    struct wsgnf_shared *shared;
    uint8_t *sample_buf;

    uint32_t ifindex;
    char ifname[IFNAMSIZ];
    char ctrl_ifname[IFNAMSIZ];
    char ctrl_tx_ifname[IFNAMSIZ];
    uint8_t local_mac[6];
    int pkt_sock;
    int enable_refcnt;

    /* SG-UDP v1 backend fields */
    int udp_mode;
    int ctrl_bridge_enabled;
    int udp_audio_sock;
    int udp_ctrl_sock;
    int ctrl_l2_sock;
    int ctrl_l2_tx_sock;
    struct sockaddr_in listen_audio_addr;
    struct sockaddr_in listen_ctrl_addr;
    struct sockaddr_in peer_audio_addr;
    struct sockaddr_in peer_ctrl_addr;
    int peer_audio_known;
    int peer_ctrl_known;
    uint32_t allow_ip_be; /* 0 = allow any */
    uint16_t effective_udp_mtu;
    uint8_t local_boot_epoch;
    uint8_t peer_boot_epoch;
    int peer_epoch_known;
    uint16_t next_tx_flow_idx;
    uint16_t next_ctrl_seq;

    pthread_mutex_t flow_lock;
    struct vsgudp_rx_flow rx_flows[VSGUDP_MAX_FLOWS];
    struct vsgudp_tx_flow tx_flows[VSGUDP_MAX_FLOWS];
    struct vsgudp_audio_slice_slot audio_slices[VSGUDP_AUDIO_SLICE_SLOTS];
    struct vsgudp_ctrl_frag_slot ctrl_frags[VSGUDP_CTRL_FRAG_SLOTS];
    struct vsgudp_reorder_stream reorder_streams[VSGUDP_REORDER_STREAMS];
    uint32_t reorder_total_buffered;
    uint64_t reorder_max_ns;

    /* Split-horizon MAC tracking for control-plane bridge */
    uint8_t field_macs[VSGUDP_MAX_MAC_TRACK][6];
    uint32_t field_mac_count;
    uint8_t dc_macs[VSGUDP_MAX_MAC_TRACK][6];
    uint32_t dc_mac_count;

    /* Worker threads */
    pthread_t rx_thread;
    pthread_t ctrl_thread;
    pthread_t stat_thread;
    int rx_running;
    int ctrl_running;
    int stat_running;
    int rx_stop;

    /* Lockstep backpressure state */
    uint32_t backpressure;
    uint32_t max_inflight;
    uint32_t rx_rtprio;
    uint32_t consec_sync_reorder;
    uint32_t rx_wait_seq;
    uint32_t rx_waiters;

    /* Extra telemetry */
    uint64_t bp_waits;
    uint64_t tx_nan_sanitized;
    uint64_t udp_rx_slices;
    uint64_t udp_tx_slices;
    uint64_t udp_ctrl_rx;
    uint64_t udp_ctrl_tx;
    uint64_t udp_unknown_flow;
    uint64_t udp_pmtu_acks;
    uint64_t udp_reordered;
    uint64_t udp_reorder_late;
    uint64_t last_nack_ns;
    uint64_t stats_last_ns;
    char stats_path[128];
    char ctl_path[128];
};

static struct vwsgnf_ctx *g_ctx;
static pthread_mutex_t g_global_lock = PTHREAD_MUTEX_INITIALIZER;

static inline uint64_t mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint16_t get_le16(const uint8_t *p)
{
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint32_t get_le32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint64_t get_le64(const uint8_t *p)
{
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline void put_le16(uint16_t v, uint8_t *p)
{
    memcpy(p, &v, sizeof(v));
}

static inline void put_le32(uint32_t v, uint8_t *p)
{
    memcpy(p, &v, sizeof(v));
}

static inline uint8_t vsgudp_pack_vtf(uint8_t msg_type, uint8_t flags)
{
    return (uint8_t)(((msg_type & 0x07u) << 3) | (flags & 0x07u));
}

static inline uint64_t full_arrival_mask(uint32_t num_rx_bundles)
{
    if (num_rx_bundles == 0)
        return 0;
    if (num_rx_bundles >= 64)
        return ~0ULL;
    return ~0ULL >> (64u - num_rx_bundles);
}

static inline bool cfg_trylock(struct wsgnf_shared *shared)
{
    uint32_t expected = 0;
    return __atomic_compare_exchange_n(&shared->cfg_lock, &expected, 1u, false,
                                       __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}

static inline void cfg_unlock(struct wsgnf_shared *shared)
{
    __atomic_store_n(&shared->cfg_lock, 0u, __ATOMIC_RELEASE);
}

static bool mac_list_has(const uint8_t list[][6], uint32_t count, const uint8_t mac[6])
{
    for (uint32_t i = 0; i < count; i++) {
        if (memcmp(list[i], mac, 6) == 0)
            return true;
    }
    return false;
}

static void mac_list_add(uint8_t list[][6], uint32_t *count, const uint8_t mac[6])
{
    if (mac_list_has(list, *count, mac))
        return;
    if (*count < VSGUDP_MAX_MAC_TRACK) {
        memcpy(list[*count], mac, 6);
        (*count)++;
    }
}

static bool parse_ipv4_port(const char *s, struct sockaddr_in *out)
{
    if (!s || !*s)
        return false;
    const char *colon = strrchr(s, ':');
    if (!colon || colon == s)
        return false;
    char ip_buf[64];
    size_t ip_len = (size_t)(colon - s);
    if (ip_len >= sizeof(ip_buf))
        return false;
    memcpy(ip_buf, s, ip_len);
    ip_buf[ip_len] = '\0';
    int port = atoi(colon + 1);
    if (port <= 0 || port > 65535)
        return false;

    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip_buf, &out->sin_addr) != 1)
        return false;
    return true;
}

static void vwsgnf_clear_shared(struct wsgnf_shared *shared)
{
    if (!shared)
        return;

    memset((uint8_t *)shared + 0x00040, 0, 0x1CA00 - 0x00040);
    for (uint32_t i = 0; i < WSGNF_MAX_BUNDLES; i++) {
        shared->configs[0].bundle_expected_ts[i] = WSGNF_TS_UNINIT;
        shared->configs[1].bundle_expected_ts[i] = WSGNF_TS_UNINIT;
        shared->configs[0].bundle_oos_expected_ts[i] = WSGNF_TS_UNINIT;
        shared->configs[1].bundle_oos_expected_ts[i] = WSGNF_TS_UNINIT;
    }

    shared->working_buff_idx = 0;
    shared->working_timestamp = WSGNF_TS_UNINIT;
    shared->switch_ts = WSGNF_SWITCH_IDLE;
    memset((uint8_t *)shared + 0x1EAC0, 0, 0x1EC00 - 0x1EAC0);
}

static void vwsgnf_poll_ctl_and_dump_stats(struct vwsgnf_ctx *ctx, bool force)
{
    uint64_t now = mono_ns();
    if (!force && now - ctx->stats_last_ns < 200000000ULL)
        return;
    ctx->stats_last_ns = now;

    int cfd = real_open(ctx->ctl_path, O_RDONLY | O_CLOEXEC);
    if (cfd >= 0) {
        char buf[64];
        ssize_t n = read(cfd, buf, sizeof(buf) - 1);
        real_close(cfd);
        if (n > 0) {
            buf[n] = '\0';
            unsigned bp = ctx->backpressure, mi = ctx->max_inflight;
            int cnt = sscanf(buf, "%u %u", &bp, &mi);
            if (cnt >= 1)
                __atomic_store_n(&ctx->backpressure, bp ? 1u : 0u, __ATOMIC_RELAXED);
            if (cnt >= 2) {
                if (mi < 1) mi = 1;
                if (mi > 2) mi = 2;
                __atomic_store_n(&ctx->max_inflight, mi, __ATOMIC_RELAXED);
            }
        }
    }

    if (!ctx->shared)
        return;

    struct wsgnf_stats st = ctx->shared->stats;
    char tmp_path[160];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", ctx->stats_path);
    int sfd = real_open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (sfd >= 0) {
        char out[1400];
        int len = snprintf(
            out, sizeof(out),
            "mode: %s\n"
            "iface: %s (ifindex=%u)\n"
            "timestamp: 0x%x\n"
            "audio_rx_frames: %llu\n"
            "audio_tx_frames: %llu\n"
            "tx_queue_failed: %llu\n"
            "tx_direct_failed: %llu\n"
            "tx_busy_drop: %llu\n"
            "tx_zero: %llu\n"
            "tx_sr_err: %llu\n"
            "all_frame_arrived: %llu\n"
            "new_sync_frame: %llu\n"
            "rx_queue_full: %llu\n"
            "rx_lag_recover: %llu\n"
            "resync: %llu\n"
            "sync_reorder: %llu\n"
            "shellinfo_rx_frames: %llu\n"
            "rx filter drop: %llu\n"
            "rx_ioctl_skip: %llu\n"
            "vwsgnf_backpressure: %u\n"
            "vwsgnf_max_inflight: %u\n"
            "vwsgnf_bp_waits: %llu\n"
            "vwsgnf_tx_nan_sanitized: %llu\n"
            "vsgudp_mtu: %u\n"
            "vsgudp_rx_slices: %llu\n"
            "vsgudp_tx_slices: %llu\n"
            "vsgudp_ctrl_rx: %llu\n"
            "vsgudp_ctrl_tx: %llu\n"
            "vsgudp_unknown_flow: %llu\n"
            "vsgudp_pmtu_acks: %llu\n"
            "vsgudp_reordered: %llu\n"
            "vsgudp_reorder_late: %llu\n",
            ctx->udp_mode ? "userspace_vwsgnf_vsgudp" : "userspace_vwsgnf_af_packet",
            ctx->ifname, ctx->ifindex,
            __atomic_load_n(&ctx->shared->working_timestamp, __ATOMIC_RELAXED),
            (unsigned long long)st.audio_rx_frames,
            (unsigned long long)st.audio_tx_frames,
            (unsigned long long)st.tx_queue_failed,
            (unsigned long long)st.tx_direct_failed,
            (unsigned long long)st.tx_busy_drop,
            (unsigned long long)st.tx_zero,
            (unsigned long long)st.tx_sr_err,
            (unsigned long long)st.all_frame_arrived,
            (unsigned long long)st.new_sync_frame,
            (unsigned long long)st.rx_queue_full,
            (unsigned long long)st.rx_lag_recover,
            (unsigned long long)st.resync,
            (unsigned long long)st.sync_reorder,
            (unsigned long long)st.shellinfo_rx_frames,
            (unsigned long long)st.rx_filter_drop,
            (unsigned long long)st.rx_ioctl_skip,
            __atomic_load_n(&ctx->backpressure, __ATOMIC_RELAXED),
            __atomic_load_n(&ctx->max_inflight, __ATOMIC_RELAXED),
            (unsigned long long)ctx->bp_waits,
            (unsigned long long)ctx->tx_nan_sanitized,
            (unsigned)__atomic_load_n(&ctx->effective_udp_mtu, __ATOMIC_RELAXED),
            (unsigned long long)ctx->udp_rx_slices,
            (unsigned long long)ctx->udp_tx_slices,
            (unsigned long long)ctx->udp_ctrl_rx,
            (unsigned long long)ctx->udp_ctrl_tx,
            (unsigned long long)ctx->udp_unknown_flow,
            (unsigned long long)ctx->udp_pmtu_acks,
            (unsigned long long)ctx->udp_reordered,
            (unsigned long long)ctx->udp_reorder_late);
        if (len > 0)
            (void)write(sfd, out, (size_t)len);
        real_close(sfd);
        (void)rename(tmp_path, ctx->stats_path);
    }
}

/* ============================================================================
 * Legacy V17.3 RX Core Logic (direct port of openwsgnf_legacy.c)
 * ============================================================================ */

static inline void zero_bundle_slot(uint8_t *sample_buf,
                                    const struct wsgnf_bundle *b,
                                    uint32_t slot_ts,
                                    uint32_t clear_samples)
{
    uint32_t nch = b->num_channels < WSGNF_MAX_BUNDLE_CHANNELS
                   ? b->num_channels : WSGNF_MAX_BUNDLE_CHANNELS;
    uint32_t start = slot_ts & WSGNF_SAMPLE_INDEX_MASK;

    if (!sample_buf || clear_samples == 0)
        return;

    for (uint32_t c = 0; c < nch; c++) {
        int32_t ch = b->channel_map[c];
        if (ch < 0 || ch >= (int32_t)WSGNF_MAX_CHANNELS)
            continue;
        uint8_t *ch_base = sample_buf + ((size_t)ch << WSGNF_CHANNEL_SHIFT_BYTES);
        uint32_t avail = WSGNF_CHANNEL_SAMPLES - start;
        uint32_t first = clear_samples < avail ? clear_samples : avail;
        memset(ch_base + ((size_t)start * WSGNF_SAMPLE_BYTES), 0,
               (size_t)first * WSGNF_SAMPLE_BYTES);
        uint32_t rem = clear_samples - first;
        if (rem > 0)
            memset(ch_base, 0, (size_t)rem * WSGNF_SAMPLE_BYTES);
    }
}

static inline void clear_deferred_channels(uint8_t *sample_buf,
                                           struct wsgnf_config *cfg,
                                           uint32_t slot_ts,
                                           uint32_t clear_samples)
{
    if (cfg->clear_pending_count == 0 || !sample_buf)
        return;

    uint32_t slot_flag_idx = (slot_ts & WSGNF_SAMPLE_INDEX_MASK) >> (cfg->ts_shift & 0x1Fu);
    if (slot_flag_idx >= WSGNF_CLEAR_SLOT_FLAGS_LEN)
        return;
    if (!cfg->clear_slot_flags[slot_flag_idx])
        return;

    int32_t n = cfg->clear_num_channels;
    if (n > (int32_t)WSGNF_MAX_CHANNELS)
        n = (int32_t)WSGNF_MAX_CHANNELS;
    uint32_t start = slot_ts & WSGNF_SAMPLE_INDEX_MASK;

    for (int32_t i = 0; i < n; i++) {
        int32_t ch = cfg->clear_channel_list[i];
        if (ch < 0 || ch >= (int32_t)WSGNF_MAX_CHANNELS)
            continue;
        uint8_t *ch_base = sample_buf + ((size_t)ch << WSGNF_CHANNEL_SHIFT_BYTES);
        uint32_t avail = WSGNF_CHANNEL_SAMPLES - start;
        uint32_t first = clear_samples < avail ? clear_samples : avail;
        memset(ch_base + ((size_t)start * WSGNF_SAMPLE_BYTES), 0,
               (size_t)first * WSGNF_SAMPLE_BYTES);
        uint32_t rem = clear_samples - first;
        if (rem > 0)
            memset(ch_base, 0, (size_t)rem * WSGNF_SAMPLE_BYTES);
    }

    cfg->clear_slot_flags[slot_flag_idx] = 0;
    cfg->clear_pending_count--;
}

static void copy_rx_samples(uint8_t *sample_buf,
                            const struct wsgnf_bundle *b,
                            uint32_t write_ts,
                            uint32_t pkt_block_size,
                            const uint8_t *payload,
                            size_t payload_len)
{
    uint32_t nch = b->num_channels < WSGNF_MAX_BUNDLE_CHANNELS
                   ? b->num_channels : WSGNF_MAX_BUNDLE_CHANNELS;
    size_t ch_bytes = (size_t)pkt_block_size * WSGNF_SAMPLE_BYTES;
    uint32_t start = write_ts & WSGNF_SAMPLE_INDEX_MASK;

    if (!sample_buf || ch_bytes == 0)
        return;

    for (uint32_t c = 0; c < nch; c++) {
        int32_t ch = b->channel_map[c];
        size_t src_off = (size_t)c * ch_bytes;
        if (src_off + ch_bytes > payload_len)
            break;
        if (ch < 0 || ch >= (int32_t)WSGNF_MAX_CHANNELS)
            continue;

        uint8_t *ch_base = sample_buf + ((size_t)ch << WSGNF_CHANNEL_SHIFT_BYTES);
        uint32_t avail = WSGNF_CHANNEL_SAMPLES - start;
        uint32_t first = pkt_block_size < avail ? pkt_block_size : avail;
        memcpy(ch_base + ((size_t)start * WSGNF_SAMPLE_BYTES),
               payload + src_off,
               (size_t)first * WSGNF_SAMPLE_BYTES);
        uint32_t rem = pkt_block_size - first;
        if (rem > 0) {
            memcpy(ch_base,
                   payload + src_off + ((size_t)first * WSGNF_SAMPLE_BYTES),
                   (size_t)rem * WSGNF_SAMPLE_BYTES);
        }
    }
}

static int vwsgnf_rx_driver(struct vwsgnf_ctx *ctx, const uint8_t *data, size_t data_len)
{
    struct wsgnf_shared *shared = ctx->shared;
    struct wsgnf_config *cfg;
    struct wsgnf_bundle *bundle;
    uint32_t active_idx, use_idx;
    uint32_t pkt_conf_id, pkt_ts;
    uint16_t pkt_block_size, bundle_handle;
    uint64_t now_tsc;
    bool locked_cfg = false;
    bool is_alt_cfg = false;
    bool is_soe;
    uint32_t ts_shift, min_bs, sync_bs;
    uint32_t write_ts, slots_span;
    uint32_t working_ts, working_slot;
    uint64_t full_mask;
    int ret = 0;

    if (data_len < WSGNF_AUDIO_HDR_SIZE || !shared)
        return 2;

    now_tsc = vwsgnf_rdtsc();

    pkt_conf_id = get_le32(data + 0x0E);
    pkt_ts = get_le32(data + 0x1A);
    pkt_block_size = get_le16(data + 0x1E);
    bundle_handle = get_le16(data + 0x20);

    if (bundle_handle >= WSGNF_MAX_BUNDLES || pkt_block_size == 0)
        return 2;

    active_idx = __atomic_load_n(&shared->active_cfg_idx, __ATOMIC_ACQUIRE) & 1u;
    use_idx = active_idx;
    cfg = &shared->configs[active_idx];

    if (pkt_conf_id != __atomic_load_n(&cfg->conf_id, __ATOMIC_RELAXED)) {
        uint32_t alt_idx = active_idx ^ 1u;
        struct wsgnf_config *alt = &shared->configs[alt_idx];
        uint32_t sw_ts;

        if (!cfg_trylock(shared))
            return 2;
        locked_cfg = true;

        active_idx = __atomic_load_n(&shared->active_cfg_idx, __ATOMIC_ACQUIRE) & 1u;
        cfg = &shared->configs[active_idx];
        alt_idx = active_idx ^ 1u;
        alt = &shared->configs[alt_idx];

        if (pkt_conf_id != cfg->conf_id) {
            sw_ts = __atomic_load_n(&shared->switch_ts, __ATOMIC_RELAXED);
            if (alt->conf_id != pkt_conf_id || sw_ts == WSGNF_SWITCH_IDLE ||
                sw_ts == WSGNF_SWITCH_WAIT_SYNC) {
                ret = 2;
                goto out_unlock;
            }
            if (sw_ts != WSGNF_SWITCH_NOW) {
                if ((uint32_t)(pkt_ts - sw_ts) > 0x7FFFFFFEu) {
                    ret = 2;
                    goto out_unlock;
                }
            }
            use_idx = alt_idx;
            cfg = alt;
            is_alt_cfg = true;
        }
    }

    if (cfg->actual_sample_rate != 0 && cfg->actual_sample_rate != cfg->sample_rate) {
        ret = 2;
        goto out_unlock;
    }

    bundle = &cfg->rx_bundles[bundle_handle];
    if ((bundle->flags & WSGNF_BUNDLE_FLAG_ACTIVE) == 0 ||
        bundle->block_size != pkt_block_size) {
        ret = 2;
        goto out_unlock;
    }

    ts_shift = cfg->ts_shift & 0x1Fu;
    min_bs = cfg->min_block_size ? cfg->min_block_size : 16u;
    sync_bs = cfg->syncable_min_block_size ? cfg->syncable_min_block_size : min_bs;
    is_soe = (bundle->flags & WSGNF_BUNDLE_FLAG_SOE_SYNC) != 0;

    if (is_alt_cfg) {
        uint32_t sw_ts = __atomic_load_n(&shared->switch_ts, __ATOMIC_RELAXED);
        if (is_soe && (sw_ts == WSGNF_SWITCH_NOW || (uint32_t)(pkt_ts - sw_ts) <= 0x7FFFFFFEu)) {
            uint32_t old_idx = active_idx;

            shared->switch_ts = WSGNF_SWITCH_IDLE;
            __atomic_store_n(&shared->active_cfg_idx, use_idx, __ATOMIC_RELEASE);
            shared->configs[old_idx].conf_id = 0;
            active_idx = use_idx;
            is_alt_cfg = false;
            shared->working_timestamp = pkt_ts;
            shared->working_buff_idx = (pkt_ts >> ts_shift) & WSGNF_ARRIVAL_SLOT_MASK;
        }
    }

    if (shared->working_timestamp == WSGNF_TS_UNINIT) {
        shared->working_timestamp = pkt_ts;
        shared->working_buff_idx = (pkt_ts >> ts_shift) & WSGNF_ARRIVAL_SLOT_MASK;
    }

    working_ts = shared->working_timestamp;
    working_slot = shared->working_buff_idx & WSGNF_ARRIVAL_SLOT_MASK;

    if (!is_alt_cfg) {
        uint32_t oos_exp = cfg->bundle_oos_expected_ts[bundle_handle];
        if (oos_exp != WSGNF_TS_UNINIT && oos_exp != pkt_ts)
            cfg->rx_bundle_stats[bundle_handle].oos_frames++;
        cfg->bundle_oos_expected_ts[bundle_handle] = pkt_ts + pkt_block_size;
    }

    if (is_soe && !is_alt_cfg) {
        uint32_t exp = cfg->bundle_expected_ts[bundle_handle];
        if (exp != WSGNF_TS_UNINIT && exp != pkt_ts) {
            uint32_t fwd = pkt_ts - working_ts;
            uint32_t bwd = working_ts - pkt_ts;
            if (bwd > bundle->latency)
                bwd = bundle->latency;

            if (fwd > 0 && fwd < 0x80000000u && bwd < fwd &&
                (uint32_t)(pkt_ts - exp) < 0x80000000u &&
                (uint32_t)(pkt_ts - exp) >= pkt_block_size) {
                uint32_t missed = (uint32_t)(pkt_ts - exp) / pkt_block_size;
                shared->stats.resync++;
                cfg->rx_bundle_stats[bundle_handle].missed_frames += missed;
                memset(cfg->arrival_bitmap, 0, sizeof(cfg->arrival_bitmap));
                shared->working_timestamp = pkt_ts;
                shared->working_buff_idx = (pkt_ts >> ts_shift) & WSGNF_ARRIVAL_SLOT_MASK;
                working_ts = shared->working_timestamp;
                working_slot = shared->working_buff_idx;
            } else {
                shared->stats.sync_reorder++;
                ctx->consec_sync_reorder++;
                if (ctx->consec_sync_reorder >= 16u) {
                    /* Field master clock rebooted/rewound: cleanly resync working_timestamp */
                    ctx->consec_sync_reorder = 0;
                    shared->stats.resync++;
                    memset(cfg->arrival_bitmap, 0, sizeof(cfg->arrival_bitmap));
                    shared->working_timestamp = pkt_ts;
                    shared->working_buff_idx = (pkt_ts >> ts_shift) & WSGNF_ARRIVAL_SLOT_MASK;
                    working_ts = shared->working_timestamp;
                    working_slot = shared->working_buff_idx;
                } else if (fwd != 0) {
                    is_soe = false;
                }
            }
        } else {
            ctx->consec_sync_reorder = 0;
        }
    }

    write_ts = pkt_ts + bundle->latency;
    slots_span = pkt_block_size >> ts_shift;
    if (slots_span == 0)
        slots_span = 1;

    if ((int32_t)(write_ts - working_ts) < 0) {
        uint32_t behind = working_ts - write_ts;
        if (behind >= pkt_block_size) {
            ret = 2;
            goto out_unlock;
        }
    } else if (!is_soe && (uint32_t)(write_ts - working_ts) > 64u * pkt_block_size) {
        ret = 2;
        goto out_unlock;
    }

    copy_rx_samples(ctx->sample_buf, bundle, write_ts, pkt_block_size,
                    data + WSGNF_AUDIO_HDR_SIZE, data_len - WSGNF_AUDIO_HDR_SIZE);

    for (uint32_t s = 0; s < slots_span; s++) {
        uint32_t slot = ((write_ts >> ts_shift) + s) & WSGNF_ARRIVAL_SLOT_MASK;
        cfg->arrival_bitmap[slot] |= (1ULL << bundle_handle);
    }
    cfg->bundle_expected_ts[bundle_handle] = pkt_ts + pkt_block_size;

    if (is_soe) {
        uint32_t info_slot = (pkt_ts >> ts_shift) & WSGNF_ARRIVAL_SLOT_MASK;
        struct wsgnf_frame_info *fi = &shared->rx_frame_info[info_slot];
        if (fi->timestamp != pkt_ts) {
            fi->buff_idx = info_slot;
            fi->sample_rate = cfg->sample_rate;
            fi->block_size = pkt_block_size;
            fi->min_latency = cfg->min_latency;
            fi->timestamp = pkt_ts;
            fi->zero_tx = 0;
            fi->rdtsc_ts = now_tsc;
        }
    }

    if (is_alt_cfg)
        goto out_unlock;

    full_mask = full_arrival_mask(cfg->num_rx_bundles);
    if (full_mask != 0 && (cfg->arrival_bitmap[working_slot] & full_mask) == full_mask) {
        shared->stats.all_frame_arrived++;
        clear_deferred_channels(ctx->sample_buf, cfg, working_ts, sync_bs);
        shared->rx_ready_start_idx = (uint8_t)working_slot;
        shared->rx_ready_count = 1;
        cfg->arrival_bitmap[working_slot] = 0;
        shared->working_timestamp = working_ts + sync_bs;
        shared->working_buff_idx =
            (shared->working_timestamp >> ts_shift) & WSGNF_ARRIVAL_SLOT_MASK;
        ret = 1;
    } else if (is_soe && (int32_t)(pkt_ts - (working_ts + sync_bs)) >= 0) {
        uint64_t arrived = cfg->arrival_bitmap[working_slot];
        uint64_t missing = full_mask & ~arrived;

        shared->stats.new_sync_frame++;
        for (uint32_t b = 0; b < cfg->num_rx_bundles && b < WSGNF_MAX_BUNDLES; b++) {
            if (missing & (1ULL << b)) {
                cfg->rx_bundle_stats[b].missed_frames++;
                zero_bundle_slot(ctx->sample_buf, &cfg->rx_bundles[b],
                                 working_ts, sync_bs);
            }
        }
        clear_deferred_channels(ctx->sample_buf, cfg, working_ts, sync_bs);
        shared->rx_ready_start_idx = (uint8_t)working_slot;
        shared->rx_ready_count = 1;
        cfg->arrival_bitmap[working_slot] = 0;
        shared->working_timestamp = working_ts + sync_bs;
        shared->working_buff_idx =
            (shared->working_timestamp >> ts_shift) & WSGNF_ARRIVAL_SLOT_MASK;
        ret = 1;
    }

out_unlock:
    if (locked_cfg)
        cfg_unlock(shared);
    return ret;
}

static void vwsgnf_feed_audio_payload(struct vwsgnf_ctx *ctx, const uint8_t *payload, size_t payload_len)
{
    struct wsgnf_shared *shared = ctx->shared;
    int rc = vwsgnf_rx_driver(ctx, payload, payload_len);
    if (rc == 2) {
        shared->stats.rx_filter_drop++;
    } else {
        shared->stats.audio_rx_frames++;
        if (rc == 1 && shared->rx_ready_count > 0) {
            uint8_t head = shared->rx_queue_head;
            uint8_t tail = __atomic_load_n(&shared->rx_queue_tail, __ATOMIC_ACQUIRE);
            uint8_t free_space = (uint8_t)(tail - head + WSGNF_RX_QUEUE_SIZE);
            uint8_t count = shared->rx_ready_count;

            if (free_space < count) {
                shared->stats.rx_queue_full++;
            } else {
                for (uint8_t i = 0; i < count; i++) {
                    uint8_t sidx = (uint8_t)((shared->rx_ready_start_idx + i) &
                                             WSGNF_ARRIVAL_SLOT_MASK);
                    shared->rx_queue[head & (WSGNF_RX_QUEUE_SIZE - 1u)] = sidx;
                    head++;
                }
                __atomic_store_n(&shared->rx_queue_head, head, __ATOMIC_RELEASE);
            }
            shared->rx_ready_count = 0;
        }
    }
}

/* ============================================================================
 * SG-UDP v1 Helpers (Flow Tables, Audio Slicing, Control Fragmentation)
 * ============================================================================ */

static void vsgudp_write_tuple(const struct vsgudp_flow_tuple *t, uint8_t *dst)
{
    memcpy(dst + 0, t->dst_mac, 6);
    memcpy(dst + 6, t->src_mac, 6);
    put_le32(t->config_token, dst + 12);
    put_le16(t->fpp, dst + 16);
    put_le16(t->stream_id, dst + 18);
}

static void vsgudp_read_tuple(const uint8_t *src, uint8_t total_ch, struct vsgudp_flow_tuple *t)
{
    memcpy(t->dst_mac, src + 0, 6);
    memcpy(t->src_mac, src + 6, 6);
    t->config_token = get_le32(src + 12);
    t->fpp = get_le16(src + 16);
    t->stream_id = get_le16(src + 18);
    t->total_ch = total_ch;
}

static void vsgudp_handle_peer_epoch_locked(struct vwsgnf_ctx *ctx, uint8_t ep)
{
    ep &= 0x0Fu;
    if (ctx->peer_epoch_known && ctx->peer_boot_epoch != ep) {
        memset(ctx->rx_flows, 0, sizeof(ctx->rx_flows));
        memset(ctx->audio_slices, 0, sizeof(ctx->audio_slices));
    }
    ctx->peer_boot_epoch = ep;
    ctx->peer_epoch_known = 1;
}

static void vsgudp_rx_flow_put(struct vwsgnf_ctx *ctx, uint16_t flow_id,
                               const struct vsgudp_flow_tuple *t)
{
    pthread_mutex_lock(&ctx->flow_lock);
    vsgudp_handle_peer_epoch_locked(ctx, (uint8_t)(flow_id >> 12));
    int empty = -1;
    for (uint32_t i = 0; i < VSGUDP_MAX_FLOWS; i++) {
        if (ctx->rx_flows[i].valid && ctx->rx_flows[i].flow_id == flow_id) {
            ctx->rx_flows[i].tuple = *t;
            pthread_mutex_unlock(&ctx->flow_lock);
            return;
        }
        if (!ctx->rx_flows[i].valid && empty < 0)
            empty = (int)i;
    }
    int idx = empty >= 0 ? empty : (int)(flow_id % VSGUDP_MAX_FLOWS);
    ctx->rx_flows[idx].valid = true;
    ctx->rx_flows[idx].flow_id = flow_id;
    ctx->rx_flows[idx].tuple = *t;
    pthread_mutex_unlock(&ctx->flow_lock);
}

static bool vsgudp_rx_flow_get(struct vwsgnf_ctx *ctx, uint16_t flow_id,
                               struct vsgudp_flow_tuple *out)
{
    pthread_mutex_lock(&ctx->flow_lock);
    uint8_t ep = (uint8_t)(flow_id >> 12);
    if (ctx->peer_epoch_known && ctx->peer_boot_epoch != ep)
        vsgudp_handle_peer_epoch_locked(ctx, ep);
    for (uint32_t i = 0; i < VSGUDP_MAX_FLOWS; i++) {
        if (ctx->rx_flows[i].valid && ctx->rx_flows[i].flow_id == flow_id) {
            *out = ctx->rx_flows[i].tuple;
            pthread_mutex_unlock(&ctx->flow_lock);
            return true;
        }
    }
    pthread_mutex_unlock(&ctx->flow_lock);
    return false;
}

static uint16_t vsgudp_tx_flow_get_or_alloc(struct vwsgnf_ctx *ctx,
                                            const struct vsgudp_flow_tuple *t,
                                            bool *is_new,
                                            bool *want_full)
{
    pthread_mutex_lock(&ctx->flow_lock);
    int empty = -1;
    for (uint32_t i = 0; i < VSGUDP_MAX_FLOWS; i++) {
        if (ctx->tx_flows[i].valid &&
            memcmp(&ctx->tx_flows[i].tuple, t, sizeof(*t)) == 0) {
            *is_new = false;
            if (ctx->tx_flows[i].full_remaining > 0) {
                ctx->tx_flows[i].full_remaining--;
                *want_full = true;
            } else {
                *want_full = false;
            }
            uint16_t fid = ctx->tx_flows[i].flow_id;
            pthread_mutex_unlock(&ctx->flow_lock);
            return fid;
        }
        if (!ctx->tx_flows[i].valid && empty < 0)
            empty = (int)i;
    }
    uint16_t seq = ctx->next_tx_flow_idx;
    ctx->next_tx_flow_idx = (seq >= 0x0FFFu) ? 1u : (uint16_t)(seq + 1u);
    uint16_t fid = (uint16_t)(((uint16_t)(ctx->local_boot_epoch & 0x0Fu) << 12) | (seq & 0x0FFFu));
    int idx = empty >= 0 ? empty : (int)(seq % VSGUDP_MAX_FLOWS);
    ctx->tx_flows[idx].valid = true;
    ctx->tx_flows[idx].flow_id = fid;
    ctx->tx_flows[idx].full_remaining = 3;
    ctx->tx_flows[idx].tuple = *t;
    *is_new = true;
    *want_full = true;
    pthread_mutex_unlock(&ctx->flow_lock);
    return fid;
}

static bool vsgudp_tx_flow_lookup_id(struct vwsgnf_ctx *ctx, uint16_t flow_id,
                                     struct vsgudp_flow_tuple *out)
{
    pthread_mutex_lock(&ctx->flow_lock);
    for (uint32_t i = 0; i < VSGUDP_MAX_FLOWS; i++) {
        if (ctx->tx_flows[i].valid && ctx->tx_flows[i].flow_id == flow_id) {
            *out = ctx->tx_flows[i].tuple;
            pthread_mutex_unlock(&ctx->flow_lock);
            return true;
        }
    }
    pthread_mutex_unlock(&ctx->flow_lock);
    return false;
}

static void vsgudp_send_flow_def(struct vwsgnf_ctx *ctx, uint16_t flow_id,
                                 const struct vsgudp_flow_tuple *t)
{
    if (ctx->udp_ctrl_sock < 0 || !__atomic_load_n(&ctx->peer_ctrl_known, __ATOMIC_ACQUIRE))
        return;
    uint8_t def[28];
    def[0] = vsgudp_pack_vtf(VSGUDP_MSG_FLOW_DEF, 0);
    def[1] = t->total_ch;
    put_le16(flow_id, def + 2);
    put_le32(0, def + 4);
    vsgudp_write_tuple(t, def + 8);
    (void)sendto(ctx->udp_ctrl_sock, def, sizeof(def), MSG_DONTWAIT,
                 (const struct sockaddr *)&ctx->peer_ctrl_addr, sizeof(ctx->peer_ctrl_addr));
}

static void vsgudp_set_ch_bits(uint8_t offset, uint8_t count, uint64_t *lo, uint64_t *hi)
{
    for (uint8_t i = 0; i < count; i++) {
        uint8_t ch = (uint8_t)(offset + i);
        if (ch < 64u)
            *lo |= (1ULL << ch);
        else if (ch < 128u)
            *hi |= (1ULL << (ch - 64u));
    }
}

static void vsgudp_build_sg_audio_payload(const struct vsgudp_flow_tuple *t,
                                          uint32_t sample_time,
                                          const uint8_t *samples,
                                          size_t sample_bytes,
                                          uint8_t *out)
{
    memcpy(out, SG_AUDIO_PREFIX_14, 14);
    put_le32(t->config_token, out + 14);
    memset(out + 18, 0, 8);
    put_le32(sample_time, out + 26);
    put_le16(t->fpp, out + 30);
    put_le16(t->stream_id, out + 32);
    if (sample_bytes > 0)
        memcpy(out + WSGNF_AUDIO_HDR_SIZE, samples, sample_bytes);
}

static void vsgudp_reorder_clear_stream(struct vwsgnf_ctx *ctx, struct vsgudp_reorder_stream *st)
{
    if (st->buffered > 0) {
        if (ctx->reorder_total_buffered >= st->buffered)
            ctx->reorder_total_buffered -= st->buffered;
        else
            ctx->reorder_total_buffered = 0;
        for (uint32_t i = 0; i < VSGUDP_REORDER_SLOTS; i++)
            st->slots[i].valid = false;
        st->buffered = 0;
    }
    st->gap_since_ns = 0;
}

static bool vsgudp_reorder_pop_one(struct vwsgnf_ctx *ctx, uint64_t now_ns)
{
    if (ctx->reorder_total_buffered == 0)
        return false;

    for (uint32_t i = 0; i < VSGUDP_REORDER_STREAMS; i++) {
        struct vsgudp_reorder_stream *st = &ctx->reorder_streams[i];
        if (!st->active || st->buffered == 0 || st->fpp == 0)
            continue;

        uint32_t idx = (st->next_ts / st->fpp) & (VSGUDP_REORDER_SLOTS - 1u);
        struct vsgudp_reorder_slot *sl = &st->slots[idx];
        if (sl->valid && sl->ts == st->next_ts) {
            uint8_t tmp[1520];
            uint16_t len = sl->len;
            memcpy(tmp, sl->payload, len);
            sl->valid = false;
            st->buffered--;
            if (ctx->reorder_total_buffered > 0)
                ctx->reorder_total_buffered--;
            st->next_ts += st->fpp;
            st->gap_since_ns = (st->buffered > 0) ? now_ns : 0;
            vwsgnf_feed_audio_payload(ctx, tmp, len);
            return true;
        }

        if (st->gap_since_ns != 0 && (now_ns - st->gap_since_ns) >= ctx->reorder_max_ns) {
            /* Missing packet timed out: advance to earliest buffered timestamp */
            int best = -1;
            int32_t best_diff = INT32_MAX;
            for (uint32_t j = 0; j < VSGUDP_REORDER_SLOTS; j++) {
                if (!st->slots[j].valid)
                    continue;
                int32_t d = (int32_t)(st->slots[j].ts - st->next_ts);
                if (d >= 0 && d < best_diff) {
                    best_diff = d;
                    best = (int)j;
                }
            }
            if (best >= 0) {
                struct vsgudp_reorder_slot *bsl = &st->slots[best];
                uint8_t tmp[1520];
                uint16_t len = bsl->len;
                uint32_t bts = bsl->ts;
                memcpy(tmp, bsl->payload, len);
                bsl->valid = false;
                st->buffered--;
                if (ctx->reorder_total_buffered > 0)
                    ctx->reorder_total_buffered--;
                st->next_ts = bts + st->fpp;
                st->gap_since_ns = (st->buffered > 0) ? now_ns : 0;
                vwsgnf_feed_audio_payload(ctx, tmp, len);
                return true;
            } else {
                vsgudp_reorder_clear_stream(ctx, st);
            }
        }
    }
    return false;
}

static void vsgudp_reorder_submit(struct vwsgnf_ctx *ctx,
                                  const struct vsgudp_flow_tuple *t,
                                  uint32_t sample_time,
                                  const uint8_t *sg_payload,
                                  size_t sg_len)
{
    if (ctx->reorder_max_ns == 0 || t->fpp == 0 || sg_len > sizeof(ctx->reorder_streams[0].slots[0].payload)) {
        vwsgnf_feed_audio_payload(ctx, sg_payload, sg_len);
        return;
    }

    int found = -1, empty = -1;
    for (int i = 0; i < (int)VSGUDP_REORDER_STREAMS; i++) {
        struct vsgudp_reorder_stream *s = &ctx->reorder_streams[i];
        if (s->active && s->stream_id == t->stream_id && s->config_token == t->config_token && s->fpp == t->fpp) {
            found = i;
            break;
        }
        if (!s->active && empty < 0)
            empty = i;
    }
    if (found < 0) {
        int idx = (empty >= 0) ? empty : (int)(t->stream_id % VSGUDP_REORDER_STREAMS);
        struct vsgudp_reorder_stream *st = &ctx->reorder_streams[idx];
        vsgudp_reorder_clear_stream(ctx, st);
        st->active = true;
        st->config_token = t->config_token;
        st->stream_id = t->stream_id;
        st->fpp = t->fpp;
        st->next_ts = sample_time + t->fpp;
        vwsgnf_feed_audio_payload(ctx, sg_payload, sg_len);
        return;
    }

    struct vsgudp_reorder_stream *st = &ctx->reorder_streams[found];
    int32_t diff = (int32_t)(sample_time - st->next_ts);

    /* Fast path: exact in-order arrival -> ZERO added latency */
    if (diff == 0) {
        st->next_ts = sample_time + t->fpp;
        if (st->buffered == 0)
            st->gap_since_ns = 0;
        else
            st->gap_since_ns = mono_ns();
        vwsgnf_feed_audio_payload(ctx, sg_payload, sg_len);
        return;
    }

    /* Large jump (clock reboot / resync): flush and re-anchor immediately */
    int32_t huge = (int32_t)(64u * (uint32_t)t->fpp);
    if (diff < -huge || diff > huge) {
        vsgudp_reorder_clear_stream(ctx, st);
        st->next_ts = sample_time + t->fpp;
        vwsgnf_feed_audio_payload(ctx, sg_payload, sg_len);
        return;
    }

    /* Late duplicate already emitted */
    if (diff < 0) {
        ctx->udp_reorder_late++;
        return;
    }

    /* Out-of-order future packet: park in reorder ring */
    uint32_t ahead_slots = (uint32_t)diff / (uint32_t)t->fpp;
    if (ahead_slots >= VSGUDP_REORDER_SLOTS - 2u) {
        /* Window overflow due to genuine loss: advance next_ts to make room */
        uint32_t min_keep_ts = sample_time - (VSGUDP_REORDER_SLOTS - 4u) * (uint32_t)t->fpp;
        for (uint32_t j = 0; j < VSGUDP_REORDER_SLOTS; j++) {
            if (st->slots[j].valid && (int32_t)(st->slots[j].ts - min_keep_ts) < 0) {
                st->slots[j].valid = false;
                st->buffered--;
                if (ctx->reorder_total_buffered > 0)
                    ctx->reorder_total_buffered--;
            }
        }
        st->next_ts = min_keep_ts;
    }

    uint32_t sidx = (sample_time / t->fpp) & (VSGUDP_REORDER_SLOTS - 1u);
    struct vsgudp_reorder_slot *sl = &st->slots[sidx];
    if (!sl->valid) {
        st->buffered++;
        ctx->reorder_total_buffered++;
        ctx->udp_reordered++;
    }
    sl->valid = true;
    sl->ts = sample_time;
    sl->len = (uint16_t)sg_len;
    memcpy(sl->payload, sg_payload, sg_len);
    if (st->gap_since_ns == 0)
        st->gap_since_ns = mono_ns();
}

static void vsgudp_ingest_audio_datagram(struct vwsgnf_ctx *ctx,
                                         const uint8_t *buf,
                                         size_t len,
                                         const struct sockaddr_in *src)
{
    if (ctx->allow_ip_be != 0 && src->sin_addr.s_addr != ctx->allow_ip_be)
        return;

    /* Dynamically learn peer audio endpoint (and default ctrl port = audio+1 if unknown) */
    if (!__atomic_load_n(&ctx->peer_audio_known, __ATOMIC_ACQUIRE) ||
        ctx->peer_audio_addr.sin_addr.s_addr != src->sin_addr.s_addr ||
        ctx->peer_audio_addr.sin_port != src->sin_port) {
        ctx->peer_audio_addr = *src;
        __atomic_store_n(&ctx->peer_audio_known, 1, __ATOMIC_RELEASE);
        if (!__atomic_load_n(&ctx->peer_ctrl_known, __ATOMIC_ACQUIRE)) {
            ctx->peer_ctrl_addr = *src;
            ctx->peer_ctrl_addr.sin_port = htons((uint16_t)(ntohs(src->sin_port) + 1u));
            __atomic_store_n(&ctx->peer_ctrl_known, 1, __ATOMIC_RELEASE);
        }
    }

    if (len < 8)
        return;
    uint8_t vtf = buf[0];
    if ((vtf >> 6) != 0)
        return;
    uint8_t mtype = (vtf >> 3) & 0x07u;
    uint8_t flags = vtf & 0x07u;
    uint8_t nch_in_pkt = buf[1];
    uint16_t flow_id = get_le16(buf + 2);
    uint32_t sample_time = get_le32(buf + 4);

    struct vsgudp_flow_tuple tuple;
    bool is_slice = (flags & VSGUDP_FLAG_AUDIO_SLICE) != 0;
    uint8_t ch_offset = 0, total_ch = nch_in_pkt;
    const uint8_t *samples = NULL;
    size_t sample_bytes = 0;

    if (mtype == VSGUDP_MSG_AUDIO_FULL) {
        size_t hdr_len = is_slice ? 30u : 28u;
        if (len < hdr_len)
            return;
        if (is_slice) {
            ch_offset = buf[28];
            total_ch = buf[29];
        }
        vsgudp_read_tuple(buf + 8, total_ch, &tuple);
        vsgudp_rx_flow_put(ctx, flow_id, &tuple);
        samples = buf + hdr_len;
        sample_bytes = len - hdr_len;
    } else if (mtype == VSGUDP_MSG_AUDIO_COMPACT) {
        size_t hdr_len = is_slice ? 10u : 8u;
        if (len < hdr_len)
            return;
        if (is_slice) {
            ch_offset = buf[8];
            total_ch = buf[9];
        }
        if (!vsgudp_rx_flow_get(ctx, flow_id, &tuple)) {
            ctx->udp_unknown_flow++;
            uint64_t now = mono_ns();
            if (now - ctx->last_nack_ns >= 50000000ULL &&
                ctx->udp_ctrl_sock >= 0 &&
                __atomic_load_n(&ctx->peer_ctrl_known, __ATOMIC_ACQUIRE)) {
                ctx->last_nack_ns = now;
                uint8_t nack[4];
                nack[0] = vsgudp_pack_vtf(VSGUDP_MSG_FLOW_NACK, 0);
                nack[1] = 0;
                put_le16(flow_id, nack + 2);
                (void)sendto(ctx->udp_ctrl_sock, nack, sizeof(nack), MSG_DONTWAIT,
                             (const struct sockaddr *)&ctx->peer_ctrl_addr,
                             sizeof(ctx->peer_ctrl_addr));
            }
            return;
        }
        samples = buf + hdr_len;
        sample_bytes = len - hdr_len;
    } else {
        return;
    }

    if (tuple.fpp == 0)
        return;
    size_t ch_bytes = (size_t)tuple.fpp * 4u;
    if (sample_bytes != ch_bytes * (size_t)nch_in_pkt)
        return;

    uint8_t sg_payload[1520];
    if (!is_slice) {
        if (WSGNF_AUDIO_HDR_SIZE + sample_bytes > sizeof(sg_payload))
            return;
        vsgudp_build_sg_audio_payload(&tuple, sample_time, samples, sample_bytes, sg_payload);
        vsgudp_reorder_submit(ctx, &tuple, sample_time, sg_payload, WSGNF_AUDIO_HDR_SIZE + sample_bytes);
        return;
    }

    /* Channel-aligned slice reassembly */
    if (total_ch == 0 || total_ch > 128u || (size_t)ch_offset + nch_in_pkt > total_ch)
        return;
    size_t total_sample_bytes = (size_t)total_ch * ch_bytes;
    if (total_sample_bytes > sizeof(ctx->audio_slices[0].samples))
        return;

    int found = -1, empty = -1, oldest = 0;
    uint64_t oldest_ns = UINT64_MAX;
    for (int i = 0; i < (int)VSGUDP_AUDIO_SLICE_SLOTS; i++) {
        struct vsgudp_audio_slice_slot *sl = &ctx->audio_slices[i];
        if (sl->active && sl->flow_id == flow_id && sl->sample_time == sample_time) {
            found = i;
            break;
        }
        if (!sl->active && empty < 0)
            empty = i;
        if (sl->active && sl->first_seen_ns < oldest_ns) {
            oldest_ns = sl->first_seen_ns;
            oldest = i;
        }
    }
    int si = (found >= 0) ? found : (empty >= 0 ? empty : oldest);
    struct vsgudp_audio_slice_slot *sl = &ctx->audio_slices[si];
    if (found < 0) {
        sl->active = true;
        sl->flow_id = flow_id;
        sl->sample_time = sample_time;
        sl->total_sample_bytes = (uint32_t)total_sample_bytes;
        sl->total_ch = total_ch;
        sl->received_lo = 0;
        sl->received_hi = 0;
        sl->expected_lo = 0;
        sl->expected_hi = 0;
        vsgudp_set_ch_bits(0, total_ch, &sl->expected_lo, &sl->expected_hi);
        sl->first_seen_ns = mono_ns();
        sl->tuple = tuple;
        sl->tuple.total_ch = total_ch;
        memset(sl->samples, 0, total_sample_bytes);
    }

    memcpy(sl->samples + (size_t)ch_offset * ch_bytes, samples, sample_bytes);
    vsgudp_set_ch_bits(ch_offset, nch_in_pkt, &sl->received_lo, &sl->received_hi);

    if (sl->received_lo == sl->expected_lo && sl->received_hi == sl->expected_hi) {
        ctx->udp_rx_slices++;
        vsgudp_build_sg_audio_payload(&sl->tuple, sample_time, sl->samples,
                                      sl->total_sample_bytes, sg_payload);
        sl->active = false;
        vsgudp_reorder_submit(ctx, &sl->tuple, sample_time, sg_payload, WSGNF_AUDIO_HDR_SIZE + sl->total_sample_bytes);
    }
}

/* ============================================================================
 * TX Trigger (AF_PACKET or native SG-UDP v1)
 * ============================================================================ */

static inline void copy_tx_samples_sanitize(uint8_t *dst,
                                            const uint8_t *src,
                                            uint32_t nsamples,
                                            uint64_t *nan_count)
{
    uint32_t bad = 0;
    for (uint32_t i = 0; i < nsamples; i++) {
        uint32_t bits;
        memcpy(&bits, src + (size_t)i * 4u, 4u);
        if ((bits & 0x7F800000u) == 0x7F800000u) {
            bits = 0u;
            bad++;
        }
        memcpy(dst + (size_t)i * 4u, &bits, 4u);
    }
    if (bad)
        __atomic_fetch_add(nan_count, bad, __ATOMIC_RELAXED);
}

static bool vsgudp_send_audio_bundle(struct vwsgnf_ctx *ctx,
                                     const uint8_t tx_hdr[WSGNF_TX_HEADER_SIZE],
                                     uint32_t pkt_ts,
                                     uint16_t tx_bs,
                                     uint8_t nch,
                                     const uint8_t *samples,
                                     size_t sample_bytes)
{
    if (ctx->udp_audio_sock < 0 || !__atomic_load_n(&ctx->peer_audio_known, __ATOMIC_ACQUIRE))
        return false;

    struct vsgudp_flow_tuple tuple;
    memcpy(tuple.dst_mac, tx_hdr + 0, 6);
    memcpy(tuple.src_mac, tx_hdr + 6, 6);
    tuple.config_token = get_le32(tx_hdr + 28);
    tuple.fpp = tx_bs;
    tuple.stream_id = get_le16(tx_hdr + 46);
    tuple.total_ch = nch;

    bool is_new = false, want_full = false;
    uint16_t flow_id = vsgudp_tx_flow_get_or_alloc(ctx, &tuple, &is_new, &want_full);

    uint16_t mtu = __atomic_load_n(&ctx->effective_udp_mtu, __ATOMIC_RELAXED);
    if (mtu < 512) mtu = 1200;

    uint8_t pkt[1520];
    if (want_full && 28u + sample_bytes <= mtu) {
        pkt[0] = vsgudp_pack_vtf(VSGUDP_MSG_AUDIO_FULL, 0);
        pkt[1] = nch;
        put_le16(flow_id, pkt + 2);
        put_le32(pkt_ts, pkt + 4);
        vsgudp_write_tuple(&tuple, pkt + 8);
        if (sample_bytes > 0)
            memcpy(pkt + 28, samples, sample_bytes);
        if (is_new)
            vsgudp_send_flow_def(ctx, flow_id, &tuple);
        ssize_t rc = sendto(ctx->udp_audio_sock, pkt, 28u + sample_bytes, MSG_DONTWAIT,
                            (const struct sockaddr *)&ctx->peer_audio_addr,
                            sizeof(ctx->peer_audio_addr));
        if (rc >= 0)
            return true;
        if (errno == EMSGSIZE && mtu > 1200) {
            mtu = 1200;
            __atomic_store_n(&ctx->effective_udp_mtu, mtu, __ATOMIC_RELAXED);
        } else {
            return false;
        }
    }

    if (is_new) {
        vsgudp_send_flow_def(ctx, flow_id, &tuple);
        vsgudp_send_flow_def(ctx, flow_id, &tuple);
    }

    if (8u + sample_bytes <= mtu) {
        pkt[0] = vsgudp_pack_vtf(VSGUDP_MSG_AUDIO_COMPACT, 0);
        pkt[1] = nch;
        put_le16(flow_id, pkt + 2);
        put_le32(pkt_ts, pkt + 4);
        if (sample_bytes > 0)
            memcpy(pkt + 8, samples, sample_bytes);
        ssize_t rc = sendto(ctx->udp_audio_sock, pkt, 8u + sample_bytes, MSG_DONTWAIT,
                            (const struct sockaddr *)&ctx->peer_audio_addr,
                            sizeof(ctx->peer_audio_addr));
        if (rc >= 0)
            return true;
        if (errno == EMSGSIZE && mtu > 1200) {
            mtu = 1200;
            __atomic_store_n(&ctx->effective_udp_mtu, mtu, __ATOMIC_RELAXED);
        } else {
            return false;
        }
    }

    /* Channel-aligned slicing when sample_bytes + 8 > effective_udp_mtu */
    size_t ch_bytes = (size_t)tx_bs * 4u;
    if (ch_bytes == 0 || mtu < 10u + ch_bytes)
        return false;
    size_t max_ch = (mtu - 10u) / ch_bytes;
    if (max_ch == 0)
        return false;

    size_t ch_off = 0;
    bool all_ok = true;
    while (ch_off < nch) {
        size_t take = (size_t)nch - ch_off;
        if (take > max_ch)
            take = max_ch;
        size_t bytes = take * ch_bytes;
        pkt[0] = vsgudp_pack_vtf(VSGUDP_MSG_AUDIO_COMPACT, VSGUDP_FLAG_AUDIO_SLICE);
        pkt[1] = (uint8_t)take;
        put_le16(flow_id, pkt + 2);
        put_le32(pkt_ts, pkt + 4);
        pkt[8] = (uint8_t)ch_off;
        pkt[9] = nch;
        memcpy(pkt + 10, samples + ch_off * ch_bytes, bytes);
        ssize_t rc = sendto(ctx->udp_audio_sock, pkt, 10u + bytes, MSG_DONTWAIT,
                            (const struct sockaddr *)&ctx->peer_audio_addr,
                            sizeof(ctx->peer_audio_addr));
        if (rc < 0)
            all_ok = false;
        ch_off += take;
    }
    ctx->udp_tx_slices++;
    return all_ok;
}

static int vwsgnf_tx_trigger(struct vwsgnf_ctx *ctx, uint32_t slot)
{
    struct wsgnf_shared *shared = ctx->shared;
    struct wsgnf_config *cfg;
    struct wsgnf_frame_info fi;
    uint32_t active_idx, tx_expected_sr, sync_bs, base_ts, num_tx;
    bool mute, sr_err;
    uint8_t frame[WSGNF_MAX_FRAME_LEN + 16];

    if (slot >= WSGNF_NUM_ARRIVAL_SLOTS)
        return -EINVAL;
    if (!shared || !ctx->sample_buf)
        return -ENODEV;
    if (!ctx->udp_mode && ctx->pkt_sock < 0)
        return -ENODEV;

    fi = shared->tx_frame_info[slot];
    active_idx = __atomic_load_n(&shared->active_cfg_idx, __ATOMIC_ACQUIRE) & 1u;
    cfg = &shared->configs[active_idx];

    tx_expected_sr = __atomic_load_n(&shared->tx_expected_sr, __ATOMIC_RELAXED);
    sr_err = (tx_expected_sr == 0) || (cfg->sample_rate != tx_expected_sr);
    mute = (fi.zero_tx != 0) || sr_err;

    sync_bs = cfg->syncable_min_block_size ? cfg->syncable_min_block_size : 16u;
    base_ts = fi.timestamp + sync_bs;

    num_tx = cfg->num_tx_bundles < WSGNF_MAX_BUNDLES
             ? cfg->num_tx_bundles : WSGNF_MAX_BUNDLES;

    for (uint32_t b = 0; b < num_tx; b++) {
        const struct wsgnf_bundle *tb = &cfg->tx_bundles[b];
        uint32_t tx_bs = tb->block_size;
        uint32_t nch = tb->num_channels < WSGNF_MAX_BUNDLE_CHANNELS
                       ? tb->num_channels : WSGNF_MAX_BUNDLE_CHANNELS;

        if ((tb->flags & WSGNF_BUNDLE_FLAG_ACTIVE) == 0 || tx_bs == 0)
            continue;
        if (((tx_bs - 1u) & base_ts) != 0)
            continue;

        size_t payload_bytes = (size_t)tx_bs * (size_t)nch * WSGNF_SAMPLE_BYTES;
        size_t total_bytes = WSGNF_TX_HEADER_SIZE + payload_bytes;
        if (total_bytes > WSGNF_MAX_FRAME_LEN)
            continue;
        size_t send_len = total_bytes < ETH_ZLEN ? ETH_ZLEN : total_bytes;

        memcpy(frame, cfg->tx_headers[b], WSGNF_TX_HEADER_SIZE);
        uint32_t pkt_ts = base_ts - tx_bs;
        put_le32(pkt_ts, frame + 40);

        if (mute) {
            shared->stats.tx_zero++;
            if (fi.zero_tx == 0 && sr_err)
                shared->stats.tx_sr_err++;
            memset(frame + WSGNF_TX_HEADER_SIZE, 0, send_len - WSGNF_TX_HEADER_SIZE);
        } else {
            size_t ch_bytes = (size_t)tx_bs * WSGNF_SAMPLE_BYTES;
            uint32_t read_off = pkt_ts & WSGNF_SAMPLE_INDEX_MASK;

            for (uint32_t c = 0; c < nch; c++) {
                int32_t ch = tb->channel_map[c];
                uint8_t *dst = frame + WSGNF_TX_HEADER_SIZE + ((size_t)c * ch_bytes);
                if (ch < 0 || ch >= (int32_t)WSGNF_MAX_CHANNELS) {
                    memset(dst, 0, ch_bytes);
                } else {
                    const uint8_t *ch_base = ctx->sample_buf +
                                             ((size_t)ch << WSGNF_CHANNEL_SHIFT_BYTES);
                    uint32_t avail = WSGNF_CHANNEL_SAMPLES - read_off;
                    uint32_t first = tx_bs < avail ? tx_bs : avail;
                    uint32_t rem = tx_bs - first;
                    copy_tx_samples_sanitize(dst,
                                             ch_base + ((size_t)read_off * WSGNF_SAMPLE_BYTES),
                                             first, &ctx->tx_nan_sanitized);
                    if (rem > 0) {
                        copy_tx_samples_sanitize(dst + ((size_t)first * WSGNF_SAMPLE_BYTES),
                                                 ch_base, rem, &ctx->tx_nan_sanitized);
                    }
                }
            }
            if (send_len > total_bytes)
                memset(frame + total_bytes, 0, send_len - total_bytes);
        }

        if (ctx->udp_mode) {
            if (vsgudp_send_audio_bundle(ctx, frame, pkt_ts, (uint16_t)tx_bs, (uint8_t)nch,
                                         frame + WSGNF_TX_HEADER_SIZE, payload_bytes))
                shared->stats.audio_tx_frames++;
            else
                shared->stats.tx_queue_failed++;
        } else {
            ssize_t sent = send(ctx->pkt_sock, frame, send_len, MSG_DONTWAIT);
            if (sent == (ssize_t)send_len)
                shared->stats.audio_tx_frames++;
            else
                shared->stats.tx_queue_failed++;
        }
    }

    /* Wake RX thread immediately if paused under lockstep backpressure */
    __atomic_fetch_add(&ctx->rx_wait_seq, 1u, __ATOMIC_RELEASE);
    if (__atomic_load_n(&ctx->rx_waiters, __ATOMIC_ACQUIRE) > 0) {
        syscall(SYS_futex, &ctx->rx_wait_seq, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    }

    return 0;
}

/* ============================================================================
 * Socket Creation Helpers
 * ============================================================================ */

static int open_sg_audio_packet_socket(uint32_t ifindex)
{
    int sock = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(WSGNF_ETHERTYPE_HOST));
    if (sock < 0)
        return -errno;

    int rcvbuf = 4 * 1024 * 1024;
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    int sndbuf = 1 * 1024 * 1024;
    (void)setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    struct timeval tv = { .tv_sec = 0, .tv_usec = 1000 };
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sock_filter bpf_code[] = {
        /* [0] A = skb->pkt_type */
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, (uint32_t)(SKF_AD_OFF + SKF_AD_PKTTYPE)),
        /* [1] if pkt_type != PACKET_HOST (0) -> [8] drop */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_HOST, 0, 6),
        /* [2] A = be16[12] (EtherType) */
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
        /* [3] if EtherType != 0x8908 -> [8] drop */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, WSGNF_ETHERTYPE_HOST, 0, 4),
        /* [4] A = be16[0x18] (SG opcode + msgclass) */
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 0x18),
        /* [5] if 0x0000 -> [7] accept */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0000, 1, 0),
        /* [6] if 0x1a03 -> [7] accept, else [8] drop */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x1a03, 0, 1),
        /* [7] accept */
        BPF_STMT(BPF_RET | BPF_K, 0x00040000u),
        /* [8] drop */
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct sock_fprog fprog = {
        .len = (unsigned short)(sizeof(bpf_code) / sizeof(bpf_code[0])),
        .filter = bpf_code,
    };
    if (setsockopt(sock, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, sizeof(fprog)) < 0) {
        int err = -errno;
        real_close(sock);
        return err;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(WSGNF_ETHERTYPE_HOST);
    sll.sll_ifindex = (int)ifindex;
    if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        int err = -errno;
        real_close(sock);
        return err;
    }
    return sock;
}

static int open_sg_ctrl_bridge_l2_socket(uint32_t ifindex)
{
    /* ETH_P_ALL so we also see 802.1Q-tagged 0x8908 control frames (and set PACKET_AUXDATA for VLAN) */
    int sock = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (sock < 0)
        return -errno;

    int aux = 1;
    (void)setsockopt(sock, SOL_PACKET, PACKET_AUXDATA, &aux, sizeof(aux));
    int rcvbuf = 512 * 1024;
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    /* Clean verified 10-instruction cBPF: */
    struct sock_filter ctrl_bpf[] = {
        /* [0] A = be16[12] (EtherType) */
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
        /* [1] if 0x8908 -> [2], else -> [4] */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, WSGNF_ETHERTYPE_HOST, 0, 2),
        /* [2] A = be16[0x18] (SG opcode + msgclass) */
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 0x18),
        /* [3] if 0x0000 (audio) -> [9] drop, else -> [8] accept */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0000, 5, 4),
        /* [4] if 0x8100 (VLAN) -> [5], else -> [9] drop */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x8100, 0, 4),
        /* [5] A = be16[16] (inner EtherType) */
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 16),
        /* [6] if 0x8908 -> [7], else -> [9] drop */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, WSGNF_ETHERTYPE_HOST, 0, 2),
        /* [7] accept */
        BPF_STMT(BPF_RET | BPF_K, 0x00040000u),
        /* [8] accept */
        BPF_STMT(BPF_RET | BPF_K, 0x00040000u),
        /* [9] drop */
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct sock_fprog fprog = {
        .len = (unsigned short)(sizeof(ctrl_bpf) / sizeof(ctrl_bpf[0])),
        .filter = ctrl_bpf,
    };
    if (setsockopt(sock, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, sizeof(fprog)) < 0) {
        int err = -errno;
        real_close(sock);
        return err;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = (int)ifindex;
    if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        int err = -errno;
        real_close(sock);
        return err;
    }

    /* Enable promiscuous mode on the interface if permitted so we see LV1 unicast to field MACs */
    struct packet_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.mr_ifindex = (int)ifindex;
    mreq.mr_type = PACKET_MR_PROMISC;
    (void)setsockopt(sock, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));

    return sock;
}

static int open_vsgudp_socket(const struct sockaddr_in *bind_addr, int rcvbuf, int sndbuf, int dscp)
{
    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0)
        return -errno;

    int reuse = 1;
    (void)setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    (void)setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    int tos = (dscp & 0x3F) << 2;
    (void)setsockopt(sock, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
    int pmtu = IP_PMTUDISC_DO;
    (void)setsockopt(sock, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu));

    struct timeval tv = { .tv_sec = 0, .tv_usec = 1000 };
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    if (bind(sock, (const struct sockaddr *)bind_addr, sizeof(*bind_addr)) < 0) {
        int err = -errno;
        real_close(sock);
        return err;
    }
    return sock;
}

/* ============================================================================
 * Dedicated Threads: Stat, Control-Plane UDP<->L2 Bridge, and RT Audio RX
 * ============================================================================ */

static void *vwsgnf_stat_thread_main(void *arg)
{
    struct vwsgnf_ctx *ctx = (struct vwsgnf_ctx *)arg;
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    if (real_pthread_setschedparam)
        (void)real_pthread_setschedparam(pthread_self(), SCHED_OTHER, &sp);

    while (!__atomic_load_n(&ctx->rx_stop, __ATOMIC_ACQUIRE)) {
        vwsgnf_poll_ctl_and_dump_stats(ctx, true);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 200000000 };
        nanosleep(&ts, NULL);
    }
    vwsgnf_poll_ctl_and_dump_stats(ctx, true);
    return NULL;
}

static void vsgudp_inject_ctrl_to_l2(struct vwsgnf_ctx *ctx,
                                     const uint8_t dst_mac[6],
                                     const uint8_t src_mac[6],
                                     bool has_vlan,
                                     uint16_t vlan_tci,
                                     const uint8_t *payload,
                                     size_t payload_len)
{
    int tx_sock = (ctx->ctrl_l2_tx_sock >= 0) ? ctx->ctrl_l2_tx_sock : ctx->ctrl_l2_sock;
    if (!ctx->ctrl_bridge_enabled || tx_sock < 0)
        return;

    mac_list_add(ctx->field_macs, &ctx->field_mac_count, src_mac);

    uint8_t eth[1600];
    size_t hdr_len = has_vlan ? 18u : 14u;
    if (hdr_len + payload_len > sizeof(eth))
        return;

    memcpy(eth + 0, dst_mac, 6);
    memcpy(eth + 6, src_mac, 6);
    if (has_vlan) {
        eth[12] = 0x81;
        eth[13] = 0x00;
        eth[14] = (uint8_t)(vlan_tci >> 8);
        eth[15] = (uint8_t)(vlan_tci & 0xFF);
        eth[16] = 0x89;
        eth[17] = 0x08;
    } else {
        eth[12] = 0x89;
        eth[13] = 0x08;
    }
    memcpy(eth + hdr_len, payload, payload_len);
    size_t total = hdr_len + payload_len;
    if (total < ETH_ZLEN) {
        memset(eth + total, 0, ETH_ZLEN - total);
        total = ETH_ZLEN;
    }
    (void)send(tx_sock, eth, total, MSG_DONTWAIT);
    ctx->udp_ctrl_rx++;
}

static void vsgudp_handle_ctrl_udp(struct vwsgnf_ctx *ctx,
                                   const uint8_t *buf,
                                   size_t len,
                                   const struct sockaddr_in *src)
{
    if (ctx->allow_ip_be != 0 && src->sin_addr.s_addr != ctx->allow_ip_be)
        return;

    if (!__atomic_load_n(&ctx->peer_ctrl_known, __ATOMIC_ACQUIRE) ||
        ctx->peer_ctrl_addr.sin_addr.s_addr != src->sin_addr.s_addr ||
        ctx->peer_ctrl_addr.sin_port != src->sin_port) {
        ctx->peer_ctrl_addr = *src;
        __atomic_store_n(&ctx->peer_ctrl_known, 1, __ATOMIC_RELEASE);
        if (!__atomic_load_n(&ctx->peer_audio_known, __ATOMIC_ACQUIRE)) {
            ctx->peer_audio_addr = *src;
            ctx->peer_audio_addr.sin_port = htons((uint16_t)(ntohs(src->sin_port) - 1u));
            __atomic_store_n(&ctx->peer_audio_known, 1, __ATOMIC_RELEASE);
        }
    }

    if (len < 4)
        return;
    uint8_t vtf = buf[0];
    if ((vtf >> 6) != 0)
        return;
    uint8_t mtype = (vtf >> 3) & 0x07u;
    uint8_t flags = vtf & 0x07u;
    uint8_t aux = buf[1];
    uint16_t id_or_seq = get_le16(buf + 2);

    switch (mtype) {
    case VSGUDP_MSG_FLOW_DEF: {
        if (len < 28)
            return;
        struct vsgudp_flow_tuple t;
        vsgudp_read_tuple(buf + 8, aux, &t);
        vsgudp_rx_flow_put(ctx, id_or_seq, &t);
        break;
    }
    case VSGUDP_MSG_FLOW_NACK: {
        struct vsgudp_flow_tuple t;
        if (vsgudp_tx_flow_lookup_id(ctx, id_or_seq, &t))
            vsgudp_send_flow_def(ctx, id_or_seq, &t);
        break;
    }
    case VSGUDP_MSG_KEEPALIVE: {
        if (len < 14)
            return;
        pthread_mutex_lock(&ctx->flow_lock);
        vsgudp_handle_peer_epoch_locked(ctx, aux & 0x0Fu);
        pthread_mutex_unlock(&ctx->flow_lock);
        uint16_t peer_cap = get_le16(buf + 12);
        if (peer_cap >= 512 && peer_cap <= 1472) {
            uint16_t cur = __atomic_load_n(&ctx->effective_udp_mtu, __ATOMIC_RELAXED);
            if (peer_cap < cur)
                __atomic_store_n(&ctx->effective_udp_mtu, peer_cap, __ATOMIC_RELAXED);
        }
        if ((flags & VSGUDP_FLAG_IS_REPLY) == 0) {
            uint8_t pong[14];
            pong[0] = vsgudp_pack_vtf(VSGUDP_MSG_KEEPALIVE, VSGUDP_FLAG_IS_REPLY);
            pong[1] = ctx->local_boot_epoch & 0x0Fu;
            put_le16(id_or_seq, pong + 2);
            memcpy(pong + 4, buf + 4, 8); /* echo tx_mono_us */
            put_le16(__atomic_load_n(&ctx->effective_udp_mtu, __ATOMIC_RELAXED), pong + 12);
            (void)sendto(ctx->udp_ctrl_sock, pong, sizeof(pong), MSG_DONTWAIT,
                         (const struct sockaddr *)src, sizeof(*src));
        }
        break;
    }
    case VSGUDP_MSG_PMTU_PROBE: {
        if ((flags & VSGUDP_FLAG_IS_REPLY) == 0 && len >= (size_t)id_or_seq) {
            uint8_t ack[4];
            ack[0] = vsgudp_pack_vtf(VSGUDP_MSG_PMTU_PROBE, VSGUDP_FLAG_IS_REPLY);
            ack[1] = aux;
            put_le16(id_or_seq, ack + 2);
            (void)sendto(ctx->udp_ctrl_sock, ack, sizeof(ack), MSG_DONTWAIT,
                         (const struct sockaddr *)src, sizeof(*src));
            ctx->udp_pmtu_acks++;
        }
        break;
    }
    case VSGUDP_MSG_CTRL_RAW: {
        bool has_vlan = (flags & VSGUDP_FLAG_CTRL_VLAN) != 0;
        if ((flags & VSGUDP_FLAG_CTRL_FRAG) == 0) {
            size_t hdr = has_vlan ? 18u : 16u;
            if (len < hdr)
                return;
            uint16_t tci = has_vlan ? get_le16(buf + 16) : 0;
            vsgudp_inject_ctrl_to_l2(ctx, buf + 4, buf + 10, has_vlan, tci,
                                     buf + hdr, len - hdr);
        } else {
            if (len < 6)
                return;
            uint8_t total_frags = aux >> 4;
            uint8_t frag_idx = aux & 0x0Fu;
            uint16_t frag_off = get_le16(buf + 4);
            size_t chunk_len = len - 6u;
            if (total_frags < 2 || total_frags > 15 || frag_idx >= total_frags)
                return;
            if ((size_t)frag_off + chunk_len > VSGUDP_MAX_CTRL_BODY)
                return;

            int found = -1, empty = -1, oldest = 0;
            uint64_t oldest_ns = UINT64_MAX;
            for (int i = 0; i < (int)VSGUDP_CTRL_FRAG_SLOTS; i++) {
                struct vsgudp_ctrl_frag_slot *s = &ctx->ctrl_frags[i];
                if (s->active && s->ctrl_seq == id_or_seq && s->total_frags == total_frags) {
                    found = i;
                    break;
                }
                if (!s->active && empty < 0)
                    empty = i;
                if (s->active && s->first_seen_ns < oldest_ns) {
                    oldest_ns = s->first_seen_ns;
                    oldest = i;
                }
            }
            int idx = (found >= 0) ? found : (empty >= 0 ? empty : oldest);
            struct vsgudp_ctrl_frag_slot *s = &ctx->ctrl_frags[idx];
            if (found < 0) {
                s->active = true;
                s->ctrl_seq = id_or_seq;
                s->has_vlan = has_vlan;
                s->total_frags = total_frags;
                s->received_mask = 0;
                s->total_len = 0;
                s->first_seen_ns = mono_ns();
            }
            memcpy(s->body + frag_off, buf + 6, chunk_len);
            if ((uint16_t)(frag_off + chunk_len) > s->total_len)
                s->total_len = (uint16_t)(frag_off + chunk_len);
            s->received_mask |= (uint16_t)(1u << frag_idx);

            uint16_t expected = (uint16_t)((1u << total_frags) - 1u);
            if (s->received_mask == expected) {
                size_t min_hdr = s->has_vlan ? 14u : 12u;
                if (s->total_len >= min_hdr) {
                    uint16_t tci = s->has_vlan ? get_le16(s->body + 12) : 0;
                    vsgudp_inject_ctrl_to_l2(ctx, s->body + 0, s->body + 6, s->has_vlan, tci,
                                             s->body + min_hdr, s->total_len - min_hdr);
                }
                s->active = false;
            }
        }
        break;
    }
    default:
        break;
    }
}

static void vsgudp_forward_l2_ctrl_to_udp(struct vwsgnf_ctx *ctx,
                                          const uint8_t *eth,
                                          size_t len,
                                          bool aux_vlan,
                                          uint16_t aux_tci)
{
    if (len < 14 || !__atomic_load_n(&ctx->peer_ctrl_known, __ATOMIC_ACQUIRE))
        return;

    const uint8_t *dst_mac = eth + 0;
    const uint8_t *src_mac = eth + 6;

    /* Split-horizon anti-loop: never echo back frames sourced by Field MACs */
    if (mac_list_has(ctx->field_macs, ctx->field_mac_count, src_mac))
        return;
    mac_list_add(ctx->dc_macs, &ctx->dc_mac_count, src_mac);

    /* Skip purely DC-local unicast (e.g. Virtual LV1 <-> AG_NSServer control polls) */
    bool is_bcast_or_mcast = (dst_mac[0] & 0x01u) != 0;
    if (!is_bcast_or_mcast && mac_list_has(ctx->dc_macs, ctx->dc_mac_count, dst_mac))
        return;

    bool has_vlan = aux_vlan;
    uint16_t vlan_tci = aux_tci;
    size_t pay_off = 14;
    uint16_t et = (uint16_t)((eth[12] << 8) | eth[13]);
    if (et == 0x8100u && len >= 18) {
        has_vlan = true;
        vlan_tci = (uint16_t)((eth[14] << 8) | eth[15]);
        et = (uint16_t)((eth[16] << 8) | eth[17]);
        pay_off = 18;
    }
    if (et != WSGNF_ETHERTYPE_HOST || len < pay_off + 12)
        return;

    /* Drop audio frames defensively */
    const uint8_t *sg = eth + pay_off;
    size_t sg_len = len - pay_off;
    if (sg[10] == 0x00 && sg[11] == 0x00)
        return;

    uint16_t mtu = __atomic_load_n(&ctx->effective_udp_mtu, __ATOMIC_RELAXED);
    if (mtu < 512) mtu = 1200;
    uint16_t cseq = ctx->next_ctrl_seq++;

    size_t hdr = has_vlan ? 18u : 16u;
    if (hdr + sg_len <= mtu) {
        uint8_t out[1600];
        out[0] = vsgudp_pack_vtf(VSGUDP_MSG_CTRL_RAW, has_vlan ? VSGUDP_FLAG_CTRL_VLAN : 0);
        out[1] = 0;
        put_le16(cseq, out + 2);
        memcpy(out + 4, dst_mac, 6);
        memcpy(out + 10, src_mac, 6);
        if (has_vlan)
            put_le16(vlan_tci, out + 16);
        memcpy(out + hdr, sg, sg_len);
        (void)sendto(ctx->udp_ctrl_sock, out, hdr + sg_len, MSG_DONTWAIT,
                     (const struct sockaddr *)&ctx->peer_ctrl_addr, sizeof(ctx->peer_ctrl_addr));
        ctx->udp_ctrl_tx++;
        return;
    }

    /* Fragment oversized control frame */
    uint8_t logical[VSGUDP_MAX_CTRL_BODY];
    size_t lhdr = has_vlan ? 14u : 12u;
    if (lhdr + sg_len > sizeof(logical))
        return;
    memcpy(logical + 0, dst_mac, 6);
    memcpy(logical + 6, src_mac, 6);
    if (has_vlan)
        put_le16(vlan_tci, logical + 12);
    memcpy(logical + lhdr, sg, sg_len);
    size_t ltot = lhdr + sg_len;
    size_t max_chunk = (size_t)mtu - 6u;
    size_t nfrags = (ltot + max_chunk - 1u) / max_chunk;
    if (nfrags < 2 || nfrags > 15)
        return;

    uint8_t frag[1600];
    uint8_t flags = VSGUDP_FLAG_CTRL_FRAG | (has_vlan ? VSGUDP_FLAG_CTRL_VLAN : 0);
    for (size_t i = 0; i < nfrags; i++) {
        size_t off = i * max_chunk;
        size_t clen = ltot - off;
        if (clen > max_chunk) clen = max_chunk;
        frag[0] = vsgudp_pack_vtf(VSGUDP_MSG_CTRL_RAW, flags);
        frag[1] = (uint8_t)(((nfrags & 0x0Fu) << 4) | (i & 0x0Fu));
        put_le16(cseq, frag + 2);
        put_le16((uint16_t)off, frag + 4);
        memcpy(frag + 6, logical + off, clen);
        (void)sendto(ctx->udp_ctrl_sock, frag, 6u + clen, MSG_DONTWAIT,
                     (const struct sockaddr *)&ctx->peer_ctrl_addr, sizeof(ctx->peer_ctrl_addr));
    }
    ctx->udp_ctrl_tx++;
}

static void *vwsgnf_ctrl_thread_main(void *arg)
{
    struct vwsgnf_ctx *ctx = (struct vwsgnf_ctx *)arg;
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    if (real_pthread_setschedparam)
        (void)real_pthread_setschedparam(pthread_self(), SCHED_OTHER, &sp);

    uint8_t buf[2048];
    uint8_t cbuf[256];

    while (!__atomic_load_n(&ctx->rx_stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pfds[2];
        int nfds = 0;
        pfds[nfds].fd = ctx->udp_ctrl_sock;
        pfds[nfds].events = POLLIN;
        nfds++;
        if (ctx->ctrl_bridge_enabled && ctx->ctrl_l2_sock >= 0) {
            pfds[nfds].fd = ctx->ctrl_l2_sock;
            pfds[nfds].events = POLLIN;
            nfds++;
        }

        int rc = poll(pfds, (nfds_t)nfds, 50);
        if (rc <= 0)
            continue;

        if (pfds[0].revents & POLLIN) {
            for (int burst = 0; burst < 32; burst++) {
                struct sockaddr_in src;
                socklen_t slen = sizeof(src);
                ssize_t n = recvfrom(ctx->udp_ctrl_sock, buf, sizeof(buf), MSG_DONTWAIT,
                                     (struct sockaddr *)&src, &slen);
                if (n <= 0)
                    break;
                vsgudp_handle_ctrl_udp(ctx, buf, (size_t)n, &src);
            }
        }

        if (nfds > 1 && (pfds[1].revents & POLLIN)) {
            for (int burst = 0; burst < 32; burst++) {
                struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
                struct sockaddr_ll sll;
                struct msghdr msg;
                memset(&msg, 0, sizeof(msg));
                msg.msg_name = &sll;
                msg.msg_namelen = sizeof(sll);
                msg.msg_iov = &iov;
                msg.msg_iovlen = 1;
                msg.msg_control = cbuf;
                msg.msg_controllen = sizeof(cbuf);

                ssize_t n = recvmsg(ctx->ctrl_l2_sock, &msg, MSG_DONTWAIT);
                if (n <= 0)
                    break;

                bool aux_vlan = false;
                uint16_t aux_tci = 0;
                for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg;
                     cmsg = CMSG_NXTHDR(&msg, cmsg)) {
                    if (cmsg->cmsg_level == SOL_PACKET && cmsg->cmsg_type == PACKET_AUXDATA) {
                        struct tpacket_auxdata *aux = (struct tpacket_auxdata *)CMSG_DATA(cmsg);
                        if (aux->tp_status & TP_STATUS_VLAN_VALID) {
                            aux_vlan = true;
                            aux_tci = (uint16_t)aux->tp_vlan_tci;
                        }
                    }
                }
                vsgudp_forward_l2_ctrl_to_udp(ctx, buf, (size_t)n, aux_vlan, aux_tci);
            }
        }
    }
    return NULL;
}

static void vwsgnf_wait_slot_budget(struct vwsgnf_ctx *ctx)
{
    struct wsgnf_shared *shared = ctx->shared;
    if (!shared || !__atomic_load_n(&ctx->backpressure, __ATOMIC_RELAXED))
        return;

    uint32_t max_in = __atomic_load_n(&ctx->max_inflight, __ATOMIC_RELAXED);
    if (max_in < 1) max_in = 1;
    if (max_in > 2) max_in = 2;

    while (!__atomic_load_n(&ctx->rx_stop, __ATOMIC_ACQUIRE)) {
        uint8_t head = shared->rx_queue_head;
        uint8_t tail = __atomic_load_n(&shared->rx_queue_tail, __ATOMIC_ACQUIRE);
        uint8_t inflight = (uint8_t)(head - tail);
        if (inflight < max_in)
            return;

        if (!__atomic_load_n(&ctx->backpressure, __ATOMIC_RELAXED))
            return;

        uint32_t seq = __atomic_load_n(&ctx->rx_wait_seq, __ATOMIC_ACQUIRE);
        __atomic_fetch_add(&ctx->rx_waiters, 1u, __ATOMIC_RELEASE);

        tail = __atomic_load_n(&shared->rx_queue_tail, __ATOMIC_ACQUIRE);
        if ((uint8_t)(head - tail) >= max_in) {
            struct timespec to = { .tv_sec = 0, .tv_nsec = 250000 };
            ctx->bp_waits++;
            syscall(SYS_futex, &ctx->rx_wait_seq, FUTEX_WAIT_PRIVATE, seq, &to, NULL, 0);
        }
        __atomic_fetch_sub(&ctx->rx_waiters, 1u, __ATOMIC_RELEASE);
    }
}

static void *vwsgnf_rx_thread_main(void *arg)
{
    struct vwsgnf_ctx *ctx = (struct vwsgnf_ctx *)arg;
    uint8_t buf[2048];

    /* Elevate above AG_NSServer's RTPRIO=85 busy workers so RX never starves */
    if (!g_soft_rt && ctx->rx_rtprio > 0) {
        struct sched_param sp;
        memset(&sp, 0, sizeof(sp));
        sp.sched_priority = (int)ctx->rx_rtprio;
        if (real_pthread_setschedparam)
            (void)real_pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    }

    while (!__atomic_load_n(&ctx->rx_stop, __ATOMIC_ACQUIRE)) {
        vwsgnf_wait_slot_budget(ctx);
        if (__atomic_load_n(&ctx->rx_stop, __ATOMIC_ACQUIRE))
            break;

        if (ctx->udp_mode) {
            if (ctx->reorder_total_buffered > 0 && vsgudp_reorder_pop_one(ctx, mono_ns()))
                continue;
            struct sockaddr_in src;
            socklen_t slen = sizeof(src);
            ssize_t n = recvfrom(ctx->udp_audio_sock, buf, sizeof(buf), 0,
                                 (struct sockaddr *)&src, &slen);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (ctx->reorder_total_buffered > 0)
                        (void)vsgudp_reorder_pop_one(ctx, mono_ns());
                    continue;
                }
                if (__atomic_load_n(&ctx->rx_stop, __ATOMIC_ACQUIRE))
                    break;
                struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000000 };
                nanosleep(&ts, NULL);
                continue;
            }
            vsgudp_ingest_audio_datagram(ctx, buf, (size_t)n, &src);
            continue;
        }

        ssize_t n = recv(ctx->pkt_sock, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            if (__atomic_load_n(&ctx->rx_stop, __ATOMIC_ACQUIRE))
                break;
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000000 };
            nanosleep(&ts, NULL);
            continue;
        }

        struct wsgnf_shared *shared = ctx->shared;
        if (!shared || n < ETH_HLEN + 12) {
            if (shared)
                shared->stats.rx_filter_drop++;
            continue;
        }

        const uint8_t *payload = buf + ETH_HLEN;
        size_t payload_len = (size_t)n - ETH_HLEN;
        uint64_t magic = get_le64(payload);
        uint32_t opcode = get_le32(payload + 8);

        if (magic == WSGNF_AUDIO_MAGIC && opcode == WSGNF_AUDIO_OPCODE) {
            vwsgnf_feed_audio_payload(ctx, payload, payload_len);
        } else if (magic == WSGNF_SHELLINFO_MAGIC && opcode == WSGNF_SHELLINFO_OPCODE &&
                   payload_len >= 0x16u + WSGNF_SHELLINFO_ENTRY_SIZE) {
            uint8_t next_idx = (uint8_t)((shared->shellinfo_write_idx + 1u) &
                                         (WSGNF_SHELLINFO_RING_SIZE - 1u));
            memcpy(shared->shellinfo_ring[next_idx].data,
                   payload + 0x16u,
                   WSGNF_SHELLINFO_ENTRY_SIZE);
            __atomic_thread_fence(__ATOMIC_RELEASE);
            __atomic_fetch_add(&shared->shellinfo_write_idx, 1u, __ATOMIC_RELEASE);
            shared->stats.shellinfo_rx_frames++;
        } else {
            shared->stats.rx_filter_drop++;
        }
    }

    return NULL;
}

static void vwsgnf_stop_threads_locked(struct vwsgnf_ctx *ctx)
{
    if (!ctx->rx_running && !ctx->ctrl_running && !ctx->stat_running)
        return;
    __atomic_store_n(&ctx->rx_stop, 1, __ATOMIC_RELEASE);
    __atomic_fetch_add(&ctx->rx_wait_seq, 1u, __ATOMIC_RELEASE);
    syscall(SYS_futex, &ctx->rx_wait_seq, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL, NULL, 0);
    if (ctx->pkt_sock >= 0)
        shutdown(ctx->pkt_sock, SHUT_RD);
    if (ctx->udp_audio_sock >= 0)
        shutdown(ctx->udp_audio_sock, SHUT_RD);
    if (ctx->rx_running) {
        pthread_join(ctx->rx_thread, NULL);
        ctx->rx_running = 0;
    }
    if (ctx->ctrl_running) {
        pthread_join(ctx->ctrl_thread, NULL);
        ctx->ctrl_running = 0;
    }
    if (ctx->stat_running) {
        pthread_join(ctx->stat_thread, NULL);
        ctx->stat_running = 0;
    }
    ctx->rx_stop = 0;
}

static struct vwsgnf_ctx *vwsgnf_create_ctx(void)
{
    struct vwsgnf_ctx *ctx = (struct vwsgnf_ctx *)calloc(1, sizeof(*ctx));
    if (!ctx)
        return NULL;

    pthread_mutex_init(&ctx->lock, NULL);
    pthread_mutex_init(&ctx->flow_lock, NULL);
    ctx->vfd = -1;
    ctx->shared_memfd = -1;
    ctx->sample_memfd = -1;
    ctx->pkt_sock = -1;
    ctx->udp_audio_sock = -1;
    ctx->udp_ctrl_sock = -1;
    ctx->ctrl_l2_sock = -1;
    ctx->ctrl_l2_tx_sock = -1;
    ctx->next_tx_flow_idx = 1;
    ctx->next_ctrl_seq = 1;
    ctx->local_boot_epoch = (uint8_t)(((mono_ns() ^ (uint64_t)getpid()) & 0x0Fu) | 1u);

    const char *env_bp = getenv("VWSGNF_BACKPRESSURE");
    ctx->backpressure = env_bp ? (uint32_t)(atoi(env_bp) != 0) : 1u;

    const char *env_mi = getenv("VWSGNF_MAX_INFLIGHT");
    ctx->max_inflight = env_mi ? (uint32_t)atoi(env_mi) : 1u;
    if (ctx->max_inflight < 1) ctx->max_inflight = 1;
    if (ctx->max_inflight > 2) ctx->max_inflight = 2;

    const char *env_rt = getenv("VWSGNF_RX_RTPRIO");
    ctx->rx_rtprio = env_rt ? (uint32_t)atoi(env_rt) : 88u;

    const char *env_ro = getenv("VWSGNF_REORDER_US");
    ctx->reorder_max_ns = env_ro ? ((uint64_t)strtoull(env_ro, NULL, 10) * 1000ULL) : 2500000ULL;

    const char *env_mtu = getenv("VWSGNF_UDP_MTU");
    ctx->effective_udp_mtu = env_mtu ? (uint16_t)atoi(env_mtu) : 1472u;
    if (ctx->effective_udp_mtu < 512 || ctx->effective_udp_mtu > 1472)
        ctx->effective_udp_mtu = 1472u;

    const char *env_cb = getenv("VWSGNF_CTRL_BRIDGE");
    ctx->ctrl_bridge_enabled = env_cb ? (atoi(env_cb) != 0) : 1;
    const char *env_ci = getenv("VWSGNF_CTRL_IFACE");
    if (env_ci && *env_ci)
        snprintf(ctx->ctrl_ifname, sizeof(ctx->ctrl_ifname), "%s", env_ci);
    const char *env_cti = getenv("VWSGNF_CTRL_TX_IFACE");
    if (env_cti && *env_cti)
        snprintf(ctx->ctrl_tx_ifname, sizeof(ctx->ctrl_tx_ifname), "%s", env_cti);

    const char *env_allow = getenv("VWSGNF_UDP_ALLOW");
    if (env_allow && *env_allow) {
        struct in_addr a;
        if (inet_pton(AF_INET, env_allow, &a) == 1)
            ctx->allow_ip_be = a.s_addr;
    }

    const char *env_udp = getenv("VWSGNF_UDP_LISTEN");
    if (env_udp && parse_ipv4_port(env_udp, &ctx->listen_audio_addr)) {
        ctx->udp_mode = 1;
        ctx->listen_ctrl_addr = ctx->listen_audio_addr;
        const char *env_cport = getenv("VWSGNF_UDP_CTRL_PORT");
        uint16_t cport = env_cport
                         ? (uint16_t)atoi(env_cport)
                         : (uint16_t)(ntohs(ctx->listen_audio_addr.sin_port) + 1u);
        ctx->listen_ctrl_addr.sin_port = htons(cport);

        const char *env_peer = getenv("VWSGNF_UDP_PEER");
        if (env_peer && parse_ipv4_port(env_peer, &ctx->peer_audio_addr)) {
            ctx->peer_audio_known = 1;
            ctx->peer_ctrl_addr = ctx->peer_audio_addr;
            ctx->peer_ctrl_addr.sin_port = htons((uint16_t)(ntohs(ctx->peer_audio_addr.sin_port) + 1u));
            ctx->peer_ctrl_known = 1;
        }
    }

    const char *env_stats = getenv("VWSGNF_STATS_PATH");
    snprintf(ctx->stats_path, sizeof(ctx->stats_path), "%s",
             env_stats ? env_stats : "/tmp/vwsgnf_stats");
    const char *env_ctl = getenv("VWSGNF_CTL_PATH");
    snprintf(ctx->ctl_path, sizeof(ctx->ctl_path), "%s",
             env_ctl ? env_ctl : "/tmp/vwsgnf_ctl");

    ctx->vfd = eventfd(0, EFD_CLOEXEC);
    ctx->shared_memfd = memfd_create("vwsgnf_shared", MFD_CLOEXEC);
    ctx->sample_memfd = memfd_create("vwsgnf_sample", MFD_CLOEXEC);
    if (ctx->vfd < 0 || ctx->shared_memfd < 0 || ctx->sample_memfd < 0)
        goto fail;

    if (ftruncate(ctx->shared_memfd, WSGNF_SHARED_ALLOC_BYTES) != 0 ||
        ftruncate(ctx->sample_memfd, WSGNF_SAMPLE_BUF_SIZE) != 0)
        goto fail;

    ctx->shared = (struct wsgnf_shared *)real_mmap(
        NULL, WSGNF_SHARED_ALLOC_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED,
        ctx->shared_memfd, 0);
    ctx->sample_buf = (uint8_t *)real_mmap(
        NULL, WSGNF_SAMPLE_BUF_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED,
        ctx->sample_memfd, 0);
    if (ctx->shared == MAP_FAILED || ctx->sample_buf == MAP_FAILED)
        goto fail;

    vwsgnf_clear_shared(ctx->shared);
    fprintf(stderr,
            "[libvwsgnf] virtual /dev/wsgnf initialized (vfd=%d, mode=%s, bp=%u, mtu=%u, rx_rtprio=%u)\n",
            ctx->vfd, ctx->udp_mode ? "vsgudp" : "af_packet",
            ctx->backpressure, (unsigned)ctx->effective_udp_mtu, ctx->rx_rtprio);
    return ctx;

fail:
    if (ctx->shared && ctx->shared != MAP_FAILED)
        munmap(ctx->shared, WSGNF_SHARED_ALLOC_BYTES);
    if (ctx->sample_buf && ctx->sample_buf != MAP_FAILED)
        munmap(ctx->sample_buf, WSGNF_SAMPLE_BUF_SIZE);
    if (ctx->vfd >= 0) real_close(ctx->vfd);
    if (ctx->shared_memfd >= 0) real_close(ctx->shared_memfd);
    if (ctx->sample_memfd >= 0) real_close(ctx->sample_memfd);
    free(ctx);
    return NULL;
}

static void vwsgnf_destroy_ctx(struct vwsgnf_ctx *ctx)
{
    if (!ctx)
        return;
    pthread_mutex_lock(&ctx->lock);
    vwsgnf_stop_threads_locked(ctx);
    if (ctx->pkt_sock >= 0) { real_close(ctx->pkt_sock); ctx->pkt_sock = -1; }
    if (ctx->udp_audio_sock >= 0) { real_close(ctx->udp_audio_sock); ctx->udp_audio_sock = -1; }
    if (ctx->udp_ctrl_sock >= 0) { real_close(ctx->udp_ctrl_sock); ctx->udp_ctrl_sock = -1; }
    if (ctx->ctrl_l2_tx_sock >= 0) { real_close(ctx->ctrl_l2_tx_sock); ctx->ctrl_l2_tx_sock = -1; }
    if (ctx->ctrl_l2_sock >= 0) { real_close(ctx->ctrl_l2_sock); ctx->ctrl_l2_sock = -1; }
    if (ctx->shared && ctx->shared != MAP_FAILED)
        munmap(ctx->shared, WSGNF_SHARED_ALLOC_BYTES);
    if (ctx->sample_buf && ctx->sample_buf != MAP_FAILED)
        munmap(ctx->sample_buf, WSGNF_SAMPLE_BUF_SIZE);
    if (ctx->shared_memfd >= 0) real_close(ctx->shared_memfd);
    if (ctx->sample_memfd >= 0) real_close(ctx->sample_memfd);
    if (ctx->vfd >= 0) real_close(ctx->vfd);
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->flow_lock);
    pthread_mutex_destroy(&ctx->lock);
    free(ctx);
}

/* ============================================================================
 * Interposed libc API
 * ============================================================================ */

static void vwsgnf_atfork_child(void)
{
    g_ctx = NULL;
    pthread_mutex_init(&g_global_lock, NULL);
}

__attribute__((constructor))
static void vwsgnf_init(void)
{
    resolve_real_syms();
    pthread_atfork(NULL, NULL, vwsgnf_atfork_child);
    const char *env_soft = getenv("VWSGNF_SOFT_RT");
    g_soft_rt = (env_soft && atoi(env_soft) != 0) ? 1 : 0;
}

int open(const char *pathname, int flags, ...)
{
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }

    resolve_real_syms();

    if (strcmp(pathname, WSGNF_DEV_PATH) == 0) {
        pthread_mutex_lock(&g_global_lock);
        if (g_ctx) {
            vwsgnf_destroy_ctx(g_ctx);
            g_ctx = NULL;
        }
        g_ctx = vwsgnf_create_ctx();
        int fd = g_ctx ? g_ctx->vfd : -1;
        pthread_mutex_unlock(&g_global_lock);
        if (fd < 0)
            errno = ENOMEM;
        return fd;
    }

    if (flags & (O_CREAT | O_TMPFILE))
        return real_open(pathname, flags, mode);
    return real_open(pathname, flags);
}

int open64(const char *pathname, int flags, ...)
{
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
        return open(pathname, flags, mode);
    }
    return open(pathname, flags);
}

int close(int fd)
{
    resolve_real_syms();
    struct vwsgnf_ctx *ctx = __atomic_load_n(&g_ctx, __ATOMIC_ACQUIRE);
    if (ctx && fd == ctx->vfd) {
        pthread_mutex_lock(&g_global_lock);
        if (g_ctx && fd == g_ctx->vfd) {
            struct vwsgnf_ctx *old = g_ctx;
            __atomic_store_n(&g_ctx, NULL, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&g_global_lock);
            vwsgnf_destroy_ctx(old);
            return 0;
        }
        pthread_mutex_unlock(&g_global_lock);
    }
    return real_close(fd);
}

void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset)
{
    resolve_real_syms();
    struct vwsgnf_ctx *ctx = __atomic_load_n(&g_ctx, __ATOMIC_ACQUIRE);
    if (ctx && fd == ctx->vfd) {
        unsigned long pgoff = (unsigned long)offset >> 12;
        if (pgoff <= WSGNF_MMAP_PGOFF_CH_MAX) {
            uint64_t byte_off = (uint64_t)pgoff << WSGNF_CHANNEL_SHIFT_BYTES;
            if ((length & 0xFFFu) != 0 || byte_off + length > WSGNF_SAMPLE_BUF_SIZE) {
                errno = EINVAL;
                return MAP_FAILED;
            }
            return real_mmap(addr, length, prot, flags, ctx->sample_memfd, (off_t)byte_off);
        }
        if (pgoff == WSGNF_MMAP_PGOFF_SHARED) {
            if (length > WSGNF_SHARED_ALLOC_BYTES) {
                errno = EINVAL;
                return MAP_FAILED;
            }
            return real_mmap(addr, length, prot, flags, ctx->shared_memfd, 0);
        }
        errno = EINVAL;
        return MAP_FAILED;
    }
    return real_mmap(addr, length, prot, flags, fd, offset);
}

void *mmap64(void *addr, size_t length, int prot, int flags, int fd, off64_t offset)
{
    return mmap(addr, length, prot, flags, fd, (off_t)offset);
}

int ioctl(int fd, unsigned long request, ...)
{
    va_list ap;
    va_start(ap, request);
    unsigned long arg = va_arg(ap, unsigned long);
    va_end(ap);

    resolve_real_syms();
    struct vwsgnf_ctx *ctx = __atomic_load_n(&g_ctx, __ATOMIC_ACQUIRE);
    if (ctx && fd == ctx->vfd) {
        if ((uint32_t)request == WSGNF_IOCTL_TX_TRIGGER) {
            int rc = vwsgnf_tx_trigger(ctx, (uint32_t)arg);
            if (rc < 0) {
                errno = -rc;
                return -1;
            }
            return 0;
        }

        pthread_mutex_lock(&ctx->lock);
        int rc = 0;

        switch ((uint32_t)request) {
        case WSGNF_IOCTL_SET_ETH_INDEX: {
            uint32_t ifindex = (uint32_t)arg;
            char name[IFNAMSIZ];
            if (ifindex == 0 || !if_indextoname(ifindex, name)) {
                rc = -WSGNF_IOCTL_ERR_BAD_ETH_INDEX;
                break;
            }
            vwsgnf_stop_threads_locked(ctx);
            if (ctx->pkt_sock >= 0) { real_close(ctx->pkt_sock); ctx->pkt_sock = -1; }
            if (ctx->udp_audio_sock >= 0) { real_close(ctx->udp_audio_sock); ctx->udp_audio_sock = -1; }
            if (ctx->udp_ctrl_sock >= 0) { real_close(ctx->udp_ctrl_sock); ctx->udp_ctrl_sock = -1; }
            if (ctx->ctrl_l2_tx_sock >= 0) { real_close(ctx->ctrl_l2_tx_sock); ctx->ctrl_l2_tx_sock = -1; }
            if (ctx->ctrl_l2_sock >= 0) { real_close(ctx->ctrl_l2_sock); ctx->ctrl_l2_sock = -1; }

            ctx->ifindex = ifindex;
            snprintf(ctx->ifname, sizeof(ctx->ifname), "%s", name);

            if (ctx->udp_mode) {
                int as = open_vsgudp_socket(&ctx->listen_audio_addr, 4 * 1024 * 1024, 1024 * 1024, 46);
                int cs = open_vsgudp_socket(&ctx->listen_ctrl_addr, 512 * 1024, 256 * 1024, 18);
                if (as < 0 || cs < 0) {
                    if (as >= 0) real_close(as);
                    if (cs >= 0) real_close(cs);
                    fprintf(stderr, "[libvwsgnf] vsgudp bind failed (as=%d, cs=%d)\n", as, cs);
                    rc = -WSGNF_IOCTL_ERR_BAD_ETH_INDEX;
                    break;
                }
                ctx->udp_audio_sock = as;
                ctx->udp_ctrl_sock = cs;
                if (ctx->ctrl_bridge_enabled) {
                    uint32_t ctrl_idx = ctx->ctrl_ifname[0]
                                        ? if_nametoindex(ctx->ctrl_ifname)
                                        : ifindex;
                    if (ctrl_idx == 0)
                        ctrl_idx = ifindex;
                    ctx->ctrl_l2_sock = open_sg_ctrl_bridge_l2_socket(ctrl_idx);
                    if (ctx->ctrl_tx_ifname[0]) {
                        uint32_t tx_idx = if_nametoindex(ctx->ctrl_tx_ifname);
                        if (tx_idx > 0) {
                            int ts = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
                            if (ts >= 0) {
                                struct sockaddr_ll sll;
                                memset(&sll, 0, sizeof(sll));
                                sll.sll_family = AF_PACKET;
                                sll.sll_ifindex = (int)tx_idx;
                                if (bind(ts, (struct sockaddr *)&sll, sizeof(sll)) == 0)
                                    ctx->ctrl_l2_tx_sock = ts;
                                else
                                    real_close(ts);
                            }
                        }
                    }
                }
                char ip_s[32];
                inet_ntop(AF_INET, &ctx->listen_audio_addr.sin_addr, ip_s, sizeof(ip_s));
                fprintf(stderr,
                        "[libvwsgnf] bound SG-UDP v1 audio=%s:%u ctrl=%s:%u (ctrl_bridge=%d rx=%s tx=%s)\n",
                        ip_s, ntohs(ctx->listen_audio_addr.sin_port),
                        ip_s, ntohs(ctx->listen_ctrl_addr.sin_port),
                        ctx->ctrl_bridge_enabled && ctx->ctrl_l2_sock >= 0,
                        ctx->ctrl_ifname[0] ? ctx->ctrl_ifname : ctx->ifname,
                        ctx->ctrl_l2_tx_sock >= 0 ? ctx->ctrl_tx_ifname
                            : (ctx->ctrl_ifname[0] ? ctx->ctrl_ifname : ctx->ifname));
            } else {
                int s = open_sg_audio_packet_socket(ifindex);
                if (s < 0) {
                    fprintf(stderr, "[libvwsgnf] AF_PACKET bind %s (ifindex=%u) failed: %d\n",
                            name, ifindex, s);
                    rc = -WSGNF_IOCTL_ERR_BAD_ETH_INDEX;
                    break;
                }
                ctx->pkt_sock = s;
                fprintf(stderr, "[libvwsgnf] bound AF_PACKET + cBPF to %s (ifindex=%u)\n",
                        ctx->ifname, ctx->ifindex);
            }
            break;
        }

        case WSGNF_IOCTL_ENABLE: {
            if (!ctx->udp_mode && ctx->pkt_sock < 0) {
                rc = -ENODEV;
                break;
            }
            if (ctx->udp_mode && ctx->udp_audio_sock < 0) {
                rc = -ENODEV;
                break;
            }
            vwsgnf_clear_shared(ctx->shared);
            if (ctx->enable_refcnt == 0 && !ctx->rx_running) {
                if (!ctx->udp_mode) {
                    int s = open_sg_audio_packet_socket(ctx->ifindex);
                    if (s >= 0) {
                        real_close(ctx->pkt_sock);
                        ctx->pkt_sock = s;
                    }
                } else {
                    int as = open_vsgudp_socket(&ctx->listen_audio_addr, 4 * 1024 * 1024, 1024 * 1024, 46);
                    if (as >= 0) {
                        real_close(ctx->udp_audio_sock);
                        ctx->udp_audio_sock = as;
                    }
                }
                __atomic_store_n(&ctx->rx_stop, 0, __ATOMIC_RELEASE);
                if (pthread_create(&ctx->rx_thread, NULL, vwsgnf_rx_thread_main, ctx) != 0) {
                    rc = -errno;
                    break;
                }
                ctx->rx_running = 1;
                if (ctx->udp_mode && !ctx->ctrl_running) {
                    if (pthread_create(&ctx->ctrl_thread, NULL, vwsgnf_ctrl_thread_main, ctx) == 0)
                        ctx->ctrl_running = 1;
                }
                if (!ctx->stat_running) {
                    if (pthread_create(&ctx->stat_thread, NULL, vwsgnf_stat_thread_main, ctx) == 0)
                        ctx->stat_running = 1;
                }
            }
            ctx->enable_refcnt++;
            break;
        }

        case WSGNF_IOCTL_DISABLE: {
            if (ctx->enable_refcnt > 0)
                ctx->enable_refcnt--;
            if (ctx->enable_refcnt == 0)
                vwsgnf_stop_threads_locked(ctx);
            break;
        }

        default:
            rc = -EINVAL;
            break;
        }

        pthread_mutex_unlock(&ctx->lock);
        if (rc < 0) {
            errno = -rc;
            return -1;
        }
        return 0;
    }

    return real_ioctl(fd, request, arg);
}

int mlockall(int flags)
{
    resolve_real_syms();
    int rc = real_mlockall(flags);
    if (rc < 0 && g_soft_rt && (errno == EPERM || errno == ENOMEM))
        return 0;
    return rc;
}

int sched_setscheduler(pid_t pid, int policy, const struct sched_param *param)
{
    resolve_real_syms();
    int rc = real_sched_setscheduler(pid, policy, param);
    if (rc < 0 && g_soft_rt && errno == EPERM)
        return 0;
    return rc;
}

int pthread_setschedparam(pthread_t thread, int policy, const struct sched_param *param)
{
    resolve_real_syms();
    int rc = real_pthread_setschedparam(thread, policy, param);
    if (rc == EPERM && g_soft_rt)
        return 0;
    return rc;
}
