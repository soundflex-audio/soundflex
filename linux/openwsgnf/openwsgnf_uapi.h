/* SPDX-License-Identifier: GPL-2.0-only WITH Linux-syscall-note */
/*
 * openwsgnf UAPI Header
 *
 * Dual-mode ABI exposed by openwsgnf.ko on /dev/wsgnf:
 *   1. Legacy V17.3.52.137 ABI (100% byte-for-byte compatible with Waves wsgnf.ko):
 *      - ioctls 0x7701, 0x7702, 0x40047704, 0x40047707 (error -40 on invalid ifindex)
 *      - mmap vm_pgoff 0x0000..0x0FFF (64 MiB sample buffer, 16 KiB/ch, VRB double-map safe)
 *      - mmap vm_pgoff 0x1001 (0x1EC00 shared state/config/stats page)
 *   2. Extended Raw L2 Fast Path ABI (ioctls 0x7710..0x7717):
 *      - Lock-free shared RX/TX raw Ethernet II frame rings (0x8908 + 802.1Q 0x8100+0x8908)
 *      - f_op->poll + wait_queue_head_t + NEED_WAKEUP event-driven wakeup
 *      - Batch TX flush via OPENWSGNF_IOC_TX_KICK
 *      - Non-promiscuous L2 multicast MAC filter management via dev_mc_add/del
 */

#ifndef OPENWSGNF_UAPI_H
#define OPENWSGNF_UAPI_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/stddef.h>
#include <linux/types.h>
typedef __u8  wsgnf_u8;
typedef __u16 wsgnf_u16;
typedef __s16 wsgnf_s16;
typedef __u32 wsgnf_u32;
typedef __u64 wsgnf_u64;
#else
#include <stddef.h>
#include <stdint.h>
#if defined(__linux__)
#include <sys/ioctl.h>
#endif
typedef uint8_t  wsgnf_u8;
typedef uint16_t wsgnf_u16;
typedef int16_t  wsgnf_s16;
typedef uint32_t wsgnf_u32;
typedef uint64_t wsgnf_u64;
#endif

#if defined(__cplusplus)
#define WSGNF_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define WSGNF_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

/* ============================================================================
 * Device / Procfs Paths & Core Constants (Legacy V17.3 Compatible)
 * ============================================================================ */

#define WSGNF_DEV_PATH              "/dev/wsgnf"
#define WSGNF_CHRDEV_NAME           "wsgnf-chrdev"
#define WSGNF_CLASS_NAME            "wsgnf-class"
#define WSGNF_DEVICE_NAME           "wsgnf"
#define WSGNF_PROC_DIR              "wsgnf"

#define WSGNF_ETHERTYPE_HOST        0x8908u
#define WSGNF_ETHERTYPE_VLAN_HOST   0x8100u
#define WSGNF_ETHERTYPE_IPV4_HOST   0x0800u
#define WSGNF_ETHERTYPE_ARP_HOST    0x0806u
#define WSGNF_ETHERTYPE_IPV6_HOST   0x86DDu

/* Wire header discriminators (compared directly as LE host integers) */
#define WSGNF_AUDIO_MAGIC           0x0001100100030501ULL
#define WSGNF_AUDIO_OPCODE          0x00000001u
#define WSGNF_SHELLINFO_MAGIC       0x00032B0100030501ULL
#define WSGNF_SHELLINFO_OPCODE      0x031A0067u

/* Legacy sample buffer (vmalloc) & Shared state (alloc_pages_exact) geometry */
#define WSGNF_SAMPLE_BUF_SIZE       0x04000000u /* 64 MiB */
#define WSGNF_MAX_CHANNELS          4096u
#define WSGNF_CHANNEL_SAMPLES       4096u
#define WSGNF_SAMPLE_BYTES          4u
#define WSGNF_CHANNEL_STRIDE_BYTES  (WSGNF_CHANNEL_SAMPLES * WSGNF_SAMPLE_BYTES) /* 16 KiB */
#define WSGNF_CHANNEL_SHIFT_SAMPLES 12u
#define WSGNF_CHANNEL_SHIFT_BYTES   14u
#define WSGNF_SAMPLE_INDEX_MASK     0x0FFFu

#define WSGNF_SHARED_SIZE           0x1EC00u    /* 125,952 bytes */
#define WSGNF_SHARED_ALLOC_PAGES    31u         /* 126,976 bytes (0x1F000) */

/* Legacy mmap() vm_pgoff contract */
#define WSGNF_MMAP_PGOFF_CH_MAX     0x0FFFu
#define WSGNF_MMAP_PGOFF_SHARED     0x1001u
#define WSGNF_MMAP_OFF_SHARED       0x1001000ULL

/* Legacy pool / ring / config dimensions */
#define WSGNF_SKB_POOL_SIZE         512u
#define WSGNF_SKB_ALLOC_LEN         1514u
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

/* ============================================================================
 * Legacy V17.3 IOCTL Contract (scalar pass-by-value args on 0x40047704/07)
 * ============================================================================ */

#define WSGNF_IOCTL_MAGIC           'w'
#define WSGNF_IOCTL_ENABLE          0x00007701u
#define WSGNF_IOCTL_DISABLE         0x00007702u
#define WSGNF_IOCTL_TX_TRIGGER      0x40047704u
#define WSGNF_IOCTL_SET_ETH_INDEX   0x40047707u
#define WSGNF_IOCTL_ERR_BAD_ETH_INDEX 40        /* Kernel returns -40 (-ELOOP) */

/* Sentinel / Flag Values */
#define WSGNF_TS_UNINIT             1u
#define WSGNF_SWITCH_IDLE           1u
#define WSGNF_SWITCH_NOW            2u
#define WSGNF_SWITCH_WAIT_SYNC      3u
#define WSGNF_BUNDLE_FLAG_ACTIVE    0x01u
#define WSGNF_BUNDLE_FLAG_SOE_SYNC  0x02u

/* ============================================================================
 * Legacy V17.3 Shared Memory Structures (Total = 0x1EC00 = 125,952 bytes)
 * ============================================================================ */

struct wsgnf_bundle {
    wsgnf_u8  flags;
    wsgnf_u8  dst_bundle_handle;
    wsgnf_u16 bundle_handle;
    wsgnf_u16 block_size;
    wsgnf_u16 latency;
    wsgnf_u16 num_channels;
    wsgnf_s16 channel_map[WSGNF_MAX_BUNDLE_CHANNELS];
    wsgnf_u8  peer_mac[6];
    wsgnf_u8  pad_110[48];
};

struct wsgnf_rx_bundle_stats {
    wsgnf_u32 missed_frames;
    wsgnf_u32 reserved_04;
    wsgnf_u32 oos_frames;
    wsgnf_u32 reserved_0c[3];
    wsgnf_u8  pad_18[40];
};

struct wsgnf_config {
    wsgnf_u8  soe_master_mac[6];
    wsgnf_u8  pad_0006[2];
    wsgnf_u32 conf_id;
    wsgnf_u32 num_rx_bundles;
    wsgnf_u8  pad_0010[48];

    struct wsgnf_bundle rx_bundles[WSGNF_MAX_BUNDLES];
    wsgnf_u64 arrival_bitmap[WSGNF_NUM_ARRIVAL_SLOTS];

    wsgnf_u32 num_tx_bundles;
    wsgnf_u8  pad_5444[60];

    struct wsgnf_bundle tx_bundles[WSGNF_MAX_BUNDLES];
    struct wsgnf_rx_bundle_stats rx_bundle_stats[WSGNF_MAX_BUNDLES];

    wsgnf_u32 bundle_expected_ts[WSGNF_MAX_BUNDLES];
    wsgnf_u32 bundle_oos_expected_ts[WSGNF_MAX_BUNDLES];

    wsgnf_u32 sample_rate;
    wsgnf_u32 actual_sample_rate;
    wsgnf_u16 min_block_size;
    wsgnf_u16 min_latency;
    wsgnf_u16 syncable_min_block_size;

    wsgnf_u8  tx_headers[WSGNF_MAX_BUNDLES][WSGNF_TX_HEADER_SIZE];

    wsgnf_u16 ts_shift;
    wsgnf_u8  config_meta[20];

    wsgnf_u32 clear_pending_count;
    wsgnf_s16 clear_num_channels;
    wsgnf_s16 clear_channel_list[WSGNF_MAX_CHANNELS];
    wsgnf_u8  clear_slot_flags[WSGNF_CLEAR_SLOT_FLAGS_LEN];
    wsgnf_u8  pad_e4aa[22];
};

struct wsgnf_frame_info {
    wsgnf_u32 buff_idx;
    wsgnf_u32 sample_rate;
    wsgnf_u32 block_size;
    wsgnf_u32 min_latency;
    wsgnf_u32 timestamp;
    wsgnf_u32 zero_tx;
    wsgnf_u64 rdtsc_ts;
};

struct wsgnf_shellinfo_entry {
    wsgnf_u8 data[WSGNF_SHELLINFO_ENTRY_SIZE];
};

struct wsgnf_stats {
    wsgnf_u64 audio_rx_frames;
    wsgnf_u64 audio_tx_frames;
    wsgnf_u64 tx_queue_failed;
    wsgnf_u64 tx_direct_failed;
    wsgnf_u64 tx_busy_drop;
    wsgnf_u64 tx_zero;
    wsgnf_u64 tx_sr_err;
    wsgnf_u64 all_frame_arrived;
    wsgnf_u64 new_sync_frame;
    wsgnf_u64 rx_queue_full;
    wsgnf_u64 rx_lag_recover;
    wsgnf_u64 resync;
    wsgnf_u64 sync_reorder;
    wsgnf_u64 shellinfo_rx_frames;
    wsgnf_u64 rx_filter_drop;
    wsgnf_u64 rx_ioctl_skip;
};

struct wsgnf_shared {
    wsgnf_u32 working_buff_idx;
    wsgnf_u32 working_timestamp;
    wsgnf_u8  pad_0008[56];

    struct wsgnf_config configs[WSGNF_NUM_CONFIGS];

    wsgnf_u32 active_cfg_idx;
    wsgnf_u32 switch_ts;
    wsgnf_u32 cfg_lock;
    wsgnf_u8  local_mac[6];
    wsgnf_u8  pad_1c9d2[2];
    wsgnf_u32 tx_expected_sr;
    wsgnf_u8  pad_1c9d8[40];

    struct wsgnf_frame_info rx_frame_info[WSGNF_NUM_ARRIVAL_SLOTS];
    struct wsgnf_frame_info tx_frame_info[WSGNF_NUM_ARRIVAL_SLOTS];

    struct wsgnf_shellinfo_entry shellinfo_ring[WSGNF_SHELLINFO_RING_SIZE];
    wsgnf_u8  rx_ready_start_idx;
    wsgnf_u8  rx_ready_count;
    wsgnf_u8  pad_1ea92[46];

    wsgnf_u8  rx_queue[WSGNF_RX_QUEUE_SIZE];
    wsgnf_u8  shellinfo_write_idx;
    wsgnf_u8  pad_1eae1[31];

    wsgnf_u8  rx_queue_head;
    wsgnf_u8  pad_1eb01[63];

    wsgnf_u8  rx_queue_tail;
    wsgnf_u8  pad_1eb41[63];

    struct wsgnf_stats stats;
};

struct __attribute__((packed)) wsgnf_wire_audio_hdr {
    wsgnf_u8  header_ver_major;
    wsgnf_u8  header_ver_minor;
    wsgnf_u16 workgroup_id;
    wsgnf_u8  src_lun_ver_major;
    wsgnf_u8  src_lun_ver_minor;
    wsgnf_u8  dst_lun;
    wsgnf_u8  src_lun;
    wsgnf_u32 opcode;
    wsgnf_u16 reserved_0c;
    wsgnf_u32 conf_id;
    wsgnf_u32 reserved_12;
    wsgnf_u32 reserved_16;
    wsgnf_u32 timestamp;
    wsgnf_u16 block_size;
    wsgnf_u16 bundle_handle;
};

struct __attribute__((packed)) wsgnf_wire_tx_frame_hdr {
    wsgnf_u8  dst_mac[6];
    wsgnf_u8  src_mac[6];
    wsgnf_u16 ethertype_be;
    struct wsgnf_wire_audio_hdr sg;
};

/* ============================================================================
 * Extended Raw L2 Fast Path ABI (ioctls 0x7710..0x771F)
 * ============================================================================ */

#define OPENWSGNF_ABI_MAGIC         0x4F575347u /* "OWSG" */
#define OPENWSGNF_ABI_VERSION       1u

/* Capability bits returned in openwsgnf_caps.features */
#define OPENWSGNF_CAP_RAW_L2_RINGS  (1u << 0)
#define OPENWSGNF_CAP_POLL_WAKEUP   (1u << 1)
#define OPENWSGNF_CAP_RX_HANDLER    (1u << 2)
#define OPENWSGNF_CAP_VLAN_8021Q    (1u << 3)
#define OPENWSGNF_CAP_MIXED_FILTER  (1u << 4)
#define OPENWSGNF_CAP_MCAST_CTRL    (1u << 5)
#define OPENWSGNF_CAP_BATCH_TX      (1u << 6)

/* Fast Path mmap() vm_pgoff selectors (valid only after SET_FAST_CONFIG) */
#define OPENWSGNF_MMAP_PGOFF_META   0x2000u
#define OPENWSGNF_MMAP_PGOFF_RX     0x2001u
#define OPENWSGNF_MMAP_PGOFF_TX     0x2002u

#define OPENWSGNF_MMAP_OFF_META     0x2000000ULL
#define OPENWSGNF_MMAP_OFF_RX       0x2001000ULL
#define OPENWSGNF_MMAP_OFF_TX       0x2002000ULL

#define OPENWSGNF_FAST_META_SIZE    4096u
#define OPENWSGNF_FAST_SLOT_HDR_LEN 32u
#define OPENWSGNF_FAST_DEFAULT_SLOT 2048u
#define OPENWSGNF_FAST_MAX_SLOT     4096u
#define OPENWSGNF_FAST_DEFAULT_RX   1024u
#define OPENWSGNF_FAST_DEFAULT_TX   512u
#define OPENWSGNF_FAST_MAX_RING     4096u
#define OPENWSGNF_FAST_MIN_RING     64u
#define OPENWSGNF_MAX_MCAST_MACS    16u

/* Filter flags for openwsgnf_fast_config.filter_flags */
#define OPENWSGNF_FLT_DROP_MIXED_NOISE   (1u << 0) /* Drop unrelated bcast/mcast/non-local in rx_handler */
#define OPENWSGNF_FLT_PASS_BCAST_ARP     (1u << 1) /* Pass broadcast ARP even when DROP_MIXED_NOISE set */
#define OPENWSGNF_FLT_DROP_SELF_SRC      (1u << 2) /* Drop SG frames with src_mac == local_mac */
#define OPENWSGNF_FLT_SG_CONTROL_ONLY    (1u << 3) /* Drop SG stream.audio (opcode 0) */
#define OPENWSGNF_FLT_SG_UNICAST_AUDIO   (1u << 4) /* Drop SG stream.audio unless dst_mac == local_mac */

/* Hook preference for openwsgnf_fast_config.hook_preference */
#define OPENWSGNF_HOOK_AUTO         0u /* Prefer netdev_rx_handler, fallback dev_add_pack */
#define OPENWSGNF_HOOK_RX_HANDLER   1u /* Require netdev_rx_handler */
#define OPENWSGNF_HOOK_PACKET_TYPE  2u /* Force dev_add_pack (testing / bridge-slave fallback) */

/* Active hook mode reported in openwsgnf_fast_meta.active_hook */
#define OPENWSGNF_ACTIVE_HOOK_NONE        0u
#define OPENWSGNF_ACTIVE_HOOK_RX_HANDLER  1u
#define OPENWSGNF_ACTIVE_HOOK_PACKET_TYPE 2u

/* Ring wakeup flag in openwsgnf_fast_meta.rx_flags */
#define OPENWSGNF_RING_NEED_WAKEUP  (1u << 0)

/* Slot flags in openwsgnf_frame_slot_hdr.flags */
#define OPENWSGNF_SLOT_FLAG_VLAN_REBUILT (1u << 0)

struct openwsgnf_caps {
    wsgnf_u32 magic;               /* OPENWSGNF_ABI_MAGIC */
    wsgnf_u32 version;             /* OPENWSGNF_ABI_VERSION */
    wsgnf_u32 features;            /* OPENWSGNF_CAP_* bitmask */
    wsgnf_u32 default_slot_size;   /* 2048 */
    wsgnf_u32 max_slot_size;       /* 4096 */
    wsgnf_u32 default_rx_entries;  /* 1024 */
    wsgnf_u32 default_tx_entries;  /* 512 */
    wsgnf_u32 max_ring_entries;    /* 4096 */
    wsgnf_u32 meta_size;           /* 4096 */
    wsgnf_u32 reserved[3];
};

struct openwsgnf_fast_config {
    wsgnf_u32 rx_entries;          /* Power of 2 in [64..4096], 0 = default (1024) */
    wsgnf_u32 tx_entries;          /* Power of 2 in [64..4096], 0 = default (512) */
    wsgnf_u32 slot_size;           /* 2048 or 4096, 0 = default (2048) */
    wsgnf_u32 filter_flags;        /* OPENWSGNF_FLT_* */
    wsgnf_u32 hook_preference;     /* OPENWSGNF_HOOK_* */
    wsgnf_u8  local_mac[6];        /* All-zero => auto-use bound net_device MAC */
    wsgnf_u8  pad[2];
    wsgnf_u32 reserved[4];
};

struct openwsgnf_mac_arg {
    wsgnf_u8 mac[6];
    wsgnf_u8 pad[2];
};

struct openwsgnf_fast_stats {
    wsgnf_u64 rx_enqueued;
    wsgnf_u64 rx_ring_full_drops;
    wsgnf_u64 rx_filtered_drops;
    wsgnf_u64 rx_unicast_ip_arp_pass;
    wsgnf_u64 rx_noise_dropped;
    wsgnf_u64 rx_other_passed;
    wsgnf_u64 tx_sent;
    wsgnf_u64 tx_busy_drops;
    wsgnf_u64 tx_queue_failed;
    wsgnf_u64 tx_invalid_drops;
    wsgnf_u64 tx_kicks;
    wsgnf_u64 poll_wakeups;
};

/* 32-byte header at the start of every 2048B/4096B slot in RX and TX rings */
struct openwsgnf_frame_slot_hdr {
    wsgnf_u32 len;                 /* +0x00: Ethernet II frame length (14..slot_size-32) */
    wsgnf_u32 flags;               /* +0x04: OPENWSGNF_SLOT_FLAG_* */
    wsgnf_u64 timestamp_ns;        /* +0x08: ktime_get_ns() monotonic timestamp */
    wsgnf_u64 reserved[2];         /* +0x10..+0x1F */
};

/* 4096-byte shared metadata page mapped at OPENWSGNF_MMAP_PGOFF_META (0x2000) */
struct openwsgnf_fast_meta {
    /* Cacheline 0: static ring geometry (read-only after SET_FAST_CONFIG) */
    wsgnf_u32 magic;               /* +0x000 */
    wsgnf_u32 version;             /* +0x004 */
    wsgnf_u32 rx_entries;          /* +0x008 */
    wsgnf_u32 rx_mask;             /* +0x00C */
    wsgnf_u32 tx_entries;          /* +0x010 */
    wsgnf_u32 tx_mask;             /* +0x014 */
    wsgnf_u32 slot_size;           /* +0x018 */
    wsgnf_u32 active_hook;         /* +0x01C: OPENWSGNF_ACTIVE_HOOK_* */
    wsgnf_u8  pad_0020[32];        /* +0x020..+0x03F */

    /* Cacheline 1: RX producer (kernel writes rx_head) */
    wsgnf_u32 rx_head;             /* +0x040 */
    wsgnf_u8  pad_0044[60];

    /* Cacheline 2: RX consumer + wakeup flags (userspace writes rx_tail & NEED_WAKEUP) */
    wsgnf_u32 rx_tail;             /* +0x080 */
    wsgnf_u32 rx_flags;            /* +0x084: bit 0 = OPENWSGNF_RING_NEED_WAKEUP */
    wsgnf_u8  pad_0088[56];

    /* Cacheline 3: TX producer (userspace writes tx_head) */
    wsgnf_u32 tx_head;             /* +0x0C0 */
    wsgnf_u8  pad_00c4[60];

    /* Cacheline 4: TX consumer (kernel writes tx_tail) */
    wsgnf_u32 tx_tail;             /* +0x100 */
    wsgnf_u8  pad_0104[60];

    /* Cacheline 5+: live stats snapshot */
    struct openwsgnf_fast_stats stats; /* +0x140..+0x19F (96 bytes) */
    wsgnf_u8  pad_01a0[4096 - 0x1A0];
};

/* Extended ioctl numbers (0x7710..0x7717) */
#define OPENWSGNF_IOC_GET_CAPS        _IOR(WSGNF_IOCTL_MAGIC, 0x10, struct openwsgnf_caps)
#define OPENWSGNF_IOC_SET_FAST_CONFIG _IOW(WSGNF_IOCTL_MAGIC, 0x11, struct openwsgnf_fast_config)
#define OPENWSGNF_IOC_FAST_ENABLE     _IO(WSGNF_IOCTL_MAGIC,  0x12)
#define OPENWSGNF_IOC_FAST_DISABLE    _IO(WSGNF_IOCTL_MAGIC,  0x13)
#define OPENWSGNF_IOC_TX_KICK         _IO(WSGNF_IOCTL_MAGIC,  0x14)
#define OPENWSGNF_IOC_GET_FAST_STATS  _IOR(WSGNF_IOCTL_MAGIC, 0x15, struct openwsgnf_fast_stats)
#define OPENWSGNF_IOC_ADD_MCAST       _IOW(WSGNF_IOCTL_MAGIC, 0x16, struct openwsgnf_mac_arg)
#define OPENWSGNF_IOC_DEL_MCAST       _IOW(WSGNF_IOCTL_MAGIC, 0x17, struct openwsgnf_mac_arg)

/* ============================================================================
 * Compile-Time ABI Verification (_Static_assert)
 * ============================================================================ */

WSGNF_STATIC_ASSERT(sizeof(struct wsgnf_bundle) == 0x140u, "wsgnf_bundle must be 320 bytes");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_bundle, block_size) == 0x004u, "bundle.block_size offset");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_bundle, latency) == 0x006u, "bundle.latency offset");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_bundle, num_channels) == 0x008u, "bundle.num_channels offset");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_bundle, channel_map) == 0x00Au, "bundle.channel_map offset");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_bundle, peer_mac) == 0x10Au, "bundle.peer_mac offset");

WSGNF_STATIC_ASSERT(sizeof(struct wsgnf_rx_bundle_stats) == 0x40u, "wsgnf_rx_bundle_stats must be 64 bytes");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_rx_bundle_stats, missed_frames) == 0x00u, "rx_bundle_stats.missed_frames");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_rx_bundle_stats, oos_frames) == 0x08u, "rx_bundle_stats.oos_frames");

WSGNF_STATIC_ASSERT(sizeof(struct wsgnf_config) == 0xE4C0u, "wsgnf_config must be 58560 bytes");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, conf_id) == 0x0008u, "config.conf_id");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, num_rx_bundles) == 0x000Cu, "config.num_rx_bundles");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, rx_bundles) == 0x0040u, "config.rx_bundles");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, arrival_bitmap) == 0x5040u, "config.arrival_bitmap");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, num_tx_bundles) == 0x5440u, "config.num_tx_bundles");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, tx_bundles) == 0x5480u, "config.tx_bundles");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, rx_bundle_stats) == 0xA480u, "config.rx_bundle_stats");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, bundle_expected_ts) == 0xB480u, "config.bundle_expected_ts");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, bundle_oos_expected_ts) == 0xB580u, "config.bundle_oos_expected_ts");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, sample_rate) == 0xB680u, "config.sample_rate");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, actual_sample_rate) == 0xB684u, "config.actual_sample_rate");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, min_block_size) == 0xB688u, "config.min_block_size");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, min_latency) == 0xB68Au, "config.min_latency");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, syncable_min_block_size) == 0xB68Cu, "config.syncable_min_block_size");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, tx_headers) == 0xB68Eu, "config.tx_headers");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, ts_shift) == 0xC28Eu, "config.ts_shift");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, config_meta) == 0xC290u, "config.config_meta");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, clear_pending_count) == 0xC2A4u, "config.clear_pending_count");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, clear_num_channels) == 0xC2A8u, "config.clear_num_channels");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, clear_channel_list) == 0xC2AAu, "config.clear_channel_list");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_config, clear_slot_flags) == 0xE2AAu, "config.clear_slot_flags");

WSGNF_STATIC_ASSERT(sizeof(struct wsgnf_frame_info) == 0x20u, "wsgnf_frame_info must be 32 bytes");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_frame_info, timestamp) == 0x10u, "frame_info.timestamp");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_frame_info, zero_tx) == 0x14u, "frame_info.zero_tx");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_frame_info, rdtsc_ts) == 0x18u, "frame_info.rdtsc_ts");

WSGNF_STATIC_ASSERT(sizeof(struct wsgnf_shellinfo_entry) == 36u, "wsgnf_shellinfo_entry must be 36 bytes");
WSGNF_STATIC_ASSERT(sizeof(struct wsgnf_stats) == 0x80u, "wsgnf_stats must be 128 bytes");

WSGNF_STATIC_ASSERT(sizeof(struct wsgnf_shared) == 0x1EC00u, "wsgnf_shared must be 0x1EC00");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, working_buff_idx) == 0x00000u, "shared.working_buff_idx");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, working_timestamp) == 0x00004u, "shared.working_timestamp");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, configs) == 0x00040u, "shared.configs");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, active_cfg_idx) == 0x1C9C0u, "shared.active_cfg_idx");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, switch_ts) == 0x1C9C4u, "shared.switch_ts");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, cfg_lock) == 0x1C9C8u, "shared.cfg_lock");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, local_mac) == 0x1C9CCu, "shared.local_mac");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, tx_expected_sr) == 0x1C9D4u, "shared.tx_expected_sr");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, rx_frame_info) == 0x1CA00u, "shared.rx_frame_info");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, tx_frame_info) == 0x1DA00u, "shared.tx_frame_info");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, shellinfo_ring) == 0x1EA00u, "shared.shellinfo_ring");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, rx_ready_start_idx) == 0x1EA90u, "shared.rx_ready_start_idx");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, rx_ready_count) == 0x1EA91u, "shared.rx_ready_count");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, rx_queue) == 0x1EAC0u, "shared.rx_queue");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, shellinfo_write_idx) == 0x1EAE0u, "shared.shellinfo_write_idx");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, rx_queue_head) == 0x1EB00u, "shared.rx_queue_head");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, rx_queue_tail) == 0x1EB40u, "shared.rx_queue_tail");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_shared, stats) == 0x1EB80u, "shared.stats");

WSGNF_STATIC_ASSERT(sizeof(struct wsgnf_wire_audio_hdr) == 34u, "wire_audio_hdr must be 34 bytes");
WSGNF_STATIC_ASSERT(sizeof(struct wsgnf_wire_tx_frame_hdr) == 48u, "wire_tx_frame_hdr must be 48 bytes");
WSGNF_STATIC_ASSERT(offsetof(struct wsgnf_wire_tx_frame_hdr, sg) == 14u, "wire_tx_frame_hdr.sg");

WSGNF_STATIC_ASSERT(sizeof(struct openwsgnf_caps) == 48u, "openwsgnf_caps size");
WSGNF_STATIC_ASSERT(sizeof(struct openwsgnf_fast_config) == 44u, "openwsgnf_fast_config size");
WSGNF_STATIC_ASSERT(sizeof(struct openwsgnf_mac_arg) == 8u, "openwsgnf_mac_arg size");
WSGNF_STATIC_ASSERT(sizeof(struct openwsgnf_fast_stats) == 96u, "openwsgnf_fast_stats size");
WSGNF_STATIC_ASSERT(sizeof(struct openwsgnf_frame_slot_hdr) == 32u, "openwsgnf_frame_slot_hdr size");
WSGNF_STATIC_ASSERT(sizeof(struct openwsgnf_fast_meta) == 4096u, "openwsgnf_fast_meta must be 1 page");
WSGNF_STATIC_ASSERT(offsetof(struct openwsgnf_fast_meta, rx_head) == 0x040u, "fast_meta.rx_head");
WSGNF_STATIC_ASSERT(offsetof(struct openwsgnf_fast_meta, rx_tail) == 0x080u, "fast_meta.rx_tail");
WSGNF_STATIC_ASSERT(offsetof(struct openwsgnf_fast_meta, rx_flags) == 0x084u, "fast_meta.rx_flags");
WSGNF_STATIC_ASSERT(offsetof(struct openwsgnf_fast_meta, tx_head) == 0x0C0u, "fast_meta.tx_head");
WSGNF_STATIC_ASSERT(offsetof(struct openwsgnf_fast_meta, tx_tail) == 0x100u, "fast_meta.tx_tail");
WSGNF_STATIC_ASSERT(offsetof(struct openwsgnf_fast_meta, stats) == 0x140u, "fast_meta.stats");

#endif /* OPENWSGNF_UAPI_H */
