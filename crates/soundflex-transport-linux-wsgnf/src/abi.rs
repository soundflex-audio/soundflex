//! Exact byte-for-byte Rust mirror of `linux/openwsgnf/openwsgnf_uapi.h` and
//! Waves SoundGrid V17.3.52.137 `wsgnf.ko` ABI.
//!
//! All types and compile-time layout assertions are platform-independent.

use core::mem::{offset_of, size_of};

// ============================================================================
// Legacy V17.3 Constants & IOCTLs
// ============================================================================

pub const WSGNF_SAMPLE_BUF_SIZE: usize = 0x0400_0000; // 64 MiB
pub const WSGNF_VRB_TOTAL_SIZE: usize = 0x0800_0000; // 128 MiB user VRB double-map
pub const WSGNF_MAX_CHANNELS: usize = 4096;
pub const WSGNF_CHANNEL_SAMPLES: usize = 4096;
pub const WSGNF_SAMPLE_BYTES: usize = 4;
pub const WSGNF_CHANNEL_STRIDE_BYTES: usize = 0x4000; // 16 KiB
pub const WSGNF_VRB_CHANNEL_STRIDE_BYTES: usize = 0x8000; // 32 KiB
pub const WSGNF_SAMPLE_INDEX_MASK: usize = 0x0FFF;

pub const WSGNF_SHARED_SIZE: usize = 0x1EC00;
pub const WSGNF_MMAP_OFF_SHARED: i64 = 0x0100_1000;

pub const WSGNF_NUM_CONFIGS: usize = 2;
pub const WSGNF_MAX_BUNDLES: usize = 64;
pub const WSGNF_MAX_BUNDLE_CHANNELS: usize = 128;
pub const WSGNF_NUM_ARRIVAL_SLOTS: usize = 128;
pub const WSGNF_ARRIVAL_SLOT_MASK: usize = 0x7F;
pub const WSGNF_TX_HEADER_SIZE: usize = 48;
pub const WSGNF_AUDIO_HDR_SIZE: usize = 34;
pub const WSGNF_CLEAR_SLOT_FLAGS_LEN: usize = 512;
pub const WSGNF_SHELLINFO_RING_SIZE: usize = 4;
pub const WSGNF_SHELLINFO_ENTRY_SIZE: usize = 36;
pub const WSGNF_RX_QUEUE_SIZE: usize = 32;

pub const WSGNF_IOCTL_ENABLE: u64 = 0x0000_7701;
pub const WSGNF_IOCTL_DISABLE: u64 = 0x0000_7702;
pub const WSGNF_IOCTL_TX_TRIGGER: u64 = 0x4004_7704;
pub const WSGNF_IOCTL_SET_ETH_INDEX: u64 = 0x4004_7707;
pub const WSGNF_IOCTL_ERR_BAD_ETH_INDEX: i32 = 40;

pub const WSGNF_TS_UNINIT: u32 = 1;
pub const WSGNF_SWITCH_IDLE: u32 = 1;
pub const WSGNF_SWITCH_NOW: u32 = 2;
pub const WSGNF_SWITCH_WAIT_SYNC: u32 = 3;

pub const WSGNF_BUNDLE_FLAG_ACTIVE: u8 = 0x01;
pub const WSGNF_BUNDLE_FLAG_SOE_SYNC: u8 = 0x02;

pub const WSGNF_AUDIO_MAGIC: u64 = 0x0001_1001_0003_0501;
pub const WSGNF_AUDIO_OPCODE: u32 = 0x0000_0001;
pub const WSGNF_SHELLINFO_MAGIC: u64 = 0x0003_2B01_0003_0501;
pub const WSGNF_SHELLINFO_OPCODE: u32 = 0x031A_0067;

// ============================================================================
// Extended Fast Path Constants & IOCTLs (0x7710..0x7717)
// ============================================================================

pub const OPENWSGNF_ABI_MAGIC: u32 = 0x4F57_5347; // "OWSG"
pub const OPENWSGNF_ABI_VERSION: u32 = 1;

pub const OPENWSGNF_CAP_RAW_L2_RINGS: u32 = 1 << 0;
pub const OPENWSGNF_CAP_POLL_WAKEUP: u32 = 1 << 1;
pub const OPENWSGNF_CAP_RX_HANDLER: u32 = 1 << 2;
pub const OPENWSGNF_CAP_VLAN_8021Q: u32 = 1 << 3;
pub const OPENWSGNF_CAP_MIXED_FILTER: u32 = 1 << 4;
pub const OPENWSGNF_CAP_MCAST_CTRL: u32 = 1 << 5;
pub const OPENWSGNF_CAP_BATCH_TX: u32 = 1 << 6;

pub const OPENWSGNF_MMAP_OFF_META: i64 = 0x0200_0000;
pub const OPENWSGNF_MMAP_OFF_RX: i64 = 0x0200_1000;
pub const OPENWSGNF_MMAP_OFF_TX: i64 = 0x0200_2000;

pub const OPENWSGNF_FAST_META_SIZE: usize = 4096;
pub const OPENWSGNF_FAST_SLOT_HDR_LEN: usize = 32;

pub const OPENWSGNF_FLT_DROP_MIXED_NOISE: u32 = 1 << 0;
pub const OPENWSGNF_FLT_PASS_BCAST_ARP: u32 = 1 << 1;
pub const OPENWSGNF_FLT_DROP_SELF_SRC: u32 = 1 << 2;
pub const OPENWSGNF_FLT_SG_CONTROL_ONLY: u32 = 1 << 3;
pub const OPENWSGNF_FLT_SG_UNICAST_AUDIO: u32 = 1 << 4;

pub const OPENWSGNF_HOOK_AUTO: u32 = 0;
pub const OPENWSGNF_HOOK_RX_HANDLER: u32 = 1;
pub const OPENWSGNF_HOOK_PACKET_TYPE: u32 = 2;

pub const OPENWSGNF_ACTIVE_HOOK_NONE: u32 = 0;
pub const OPENWSGNF_ACTIVE_HOOK_RX_HANDLER: u32 = 1;
pub const OPENWSGNF_ACTIVE_HOOK_PACKET_TYPE: u32 = 2;

pub const OPENWSGNF_RING_NEED_WAKEUP: u32 = 1 << 0;

pub const OPENWSGNF_IOC_GET_CAPS: u64 = 0x8030_7710;
pub const OPENWSGNF_IOC_SET_FAST_CONFIG: u64 = 0x402C_7711;
pub const OPENWSGNF_IOC_FAST_ENABLE: u64 = 0x0000_7712;
pub const OPENWSGNF_IOC_FAST_DISABLE: u64 = 0x0000_7713;
pub const OPENWSGNF_IOC_TX_KICK: u64 = 0x0000_7714;
pub const OPENWSGNF_IOC_GET_FAST_STATS: u64 = 0x8060_7715;
pub const OPENWSGNF_IOC_ADD_MCAST: u64 = 0x4008_7716;
pub const OPENWSGNF_IOC_DEL_MCAST: u64 = 0x4008_7717;

// ============================================================================
// Exact 7-Instruction AG_NSServer cBPF Control Socket Filter (`SO_ATTACH_FILTER`)
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Exact 7-instruction cBPF filter from Waves `AG_NSServer` (`rodata@0x4F5220`):
/// accepts EtherType `0x8908` control/clock frames while dropping `stream.audio`
/// (`be16[0x18] == 0x0000`) and `shellinfo` (`be16[0x18] == 0x1a03`).
pub const LEGACY_CTRL_CBPF: [SockFilter; 7] = [
    SockFilter { code: 0x28, jt: 0, jf: 0, k: 0x0c },   // ldh [0x0c] (EtherType)
    SockFilter { code: 0x15, jt: 0, jf: 4, k: 0x8908 }, // jeq #0x8908, +0, +4
    SockFilter { code: 0x28, jt: 0, jf: 0, k: 0x18 },   // ldh [0x18] (proto +10..+11)
    SockFilter { code: 0x15, jt: 2, jf: 0, k: 0x0000 }, // jeq #0x0000 (audio) -> drop
    SockFilter { code: 0x15, jt: 1, jf: 0, k: 0x1a03 }, // jeq #0x1a03 (shellinfo) -> drop
    SockFilter { code: 0x06, jt: 0, jf: 0, k: 0x40000 }, // ret #0x40000 (accept)
    SockFilter { code: 0x06, jt: 0, jf: 0, k: 0x0 },    // ret #0 (drop)
];

// ============================================================================
// Legacy V17.3 Shared Memory Structs (Total = 0x1EC00)
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WsgnfBundle {
    pub flags: u8,
    pub dst_bundle_handle: u8,
    pub bundle_handle: u16,
    pub block_size: u16,
    pub latency: u16,
    pub num_channels: u16,
    pub channel_map: [i16; WSGNF_MAX_BUNDLE_CHANNELS],
    pub peer_mac: [u8; 6],
    pub pad_110: [u8; 48],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WsgnfRxBundleStats {
    pub missed_frames: u32,
    pub reserved_04: u32,
    pub oos_frames: u32,
    pub reserved_0c: [u32; 3],
    pub pad_18: [u8; 40],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WsgnfConfigSlot {
    pub soe_master_mac: [u8; 6],
    pub pad_0006: [u8; 2],
    pub conf_id: u32,
    pub num_rx_bundles: u32,
    pub pad_0010: [u8; 48],

    pub rx_bundles: [WsgnfBundle; WSGNF_MAX_BUNDLES],
    pub arrival_bitmap: [u64; WSGNF_NUM_ARRIVAL_SLOTS],

    pub num_tx_bundles: u32,
    pub pad_5444: [u8; 60],

    pub tx_bundles: [WsgnfBundle; WSGNF_MAX_BUNDLES],
    pub rx_bundle_stats: [WsgnfRxBundleStats; WSGNF_MAX_BUNDLES],

    pub bundle_expected_ts: [u32; WSGNF_MAX_BUNDLES],
    pub bundle_oos_expected_ts: [u32; WSGNF_MAX_BUNDLES],

    pub sample_rate: u32,
    pub actual_sample_rate: u32,
    pub min_block_size: u16,
    pub min_latency: u16,
    pub syncable_min_block_size: u16,

    pub tx_headers: [[u8; WSGNF_TX_HEADER_SIZE]; WSGNF_MAX_BUNDLES],

    pub ts_shift: u16,
    pub config_meta: [u8; 20],

    pub clear_pending_count: u32,
    pub clear_num_channels: i16,
    pub clear_channel_list: [i16; WSGNF_MAX_CHANNELS],
    pub clear_slot_flags: [u8; WSGNF_CLEAR_SLOT_FLAGS_LEN],
    pub pad_e4aa: [u8; 22],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WsgnfFrameInfo {
    pub buff_idx: u32,
    pub sample_rate: u32,
    pub block_size: u32,
    pub min_latency: u32,
    pub timestamp: u32,
    pub zero_tx: u32,
    pub rdtsc_ts: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WsgnfShellinfoEntry {
    pub data: [u8; WSGNF_SHELLINFO_ENTRY_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WsgnfStatsRaw {
    pub audio_rx_frames: u64,
    pub audio_tx_frames: u64,
    pub tx_queue_failed: u64,
    pub tx_direct_failed: u64,
    pub tx_busy_drop: u64,
    pub tx_zero: u64,
    pub tx_sr_err: u64,
    pub all_frame_arrived: u64,
    pub new_sync_frame: u64,
    pub rx_queue_full: u64,
    pub rx_lag_recover: u64,
    pub resync: u64,
    pub sync_reorder: u64,
    pub shellinfo_rx_frames: u64,
    pub rx_filter_drop: u64,
    pub rx_ioctl_skip: u64,
}

#[repr(C)]
pub struct WsgnfShared {
    pub working_buff_idx: u32,
    pub working_timestamp: u32,
    pub pad_0008: [u8; 56],

    pub configs: [WsgnfConfigSlot; WSGNF_NUM_CONFIGS],

    pub active_cfg_idx: u32,
    pub switch_ts: u32,
    pub cfg_lock: u32,
    pub local_mac: [u8; 6],
    pub pad_1c9d2: [u8; 2],
    pub tx_expected_sr: u32,
    pub pad_1c9d8: [u8; 40],

    pub rx_frame_info: [WsgnfFrameInfo; WSGNF_NUM_ARRIVAL_SLOTS],
    pub tx_frame_info: [WsgnfFrameInfo; WSGNF_NUM_ARRIVAL_SLOTS],

    pub shellinfo_ring: [WsgnfShellinfoEntry; WSGNF_SHELLINFO_RING_SIZE],
    pub rx_ready_start_idx: u8,
    pub rx_ready_count: u8,
    pub pad_1ea92: [u8; 46],

    pub rx_queue: [u8; WSGNF_RX_QUEUE_SIZE],
    pub shellinfo_write_idx: u8,
    pub pad_1eae1: [u8; 31],

    pub rx_queue_head: u8,
    pub pad_1eb01: [u8; 63],

    pub rx_queue_tail: u8,
    pub pad_1eb41: [u8; 63],

    pub stats: WsgnfStatsRaw,
}

// ============================================================================
// Extended Fast Path UAPI Structs
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenWsgnfCaps {
    pub magic: u32,
    pub version: u32,
    pub features: u32,
    pub default_slot_size: u32,
    pub max_slot_size: u32,
    pub default_rx_entries: u32,
    pub default_tx_entries: u32,
    pub max_ring_entries: u32,
    pub meta_size: u32,
    pub reserved: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenWsgnfFastConfig {
    pub rx_entries: u32,
    pub tx_entries: u32,
    pub slot_size: u32,
    pub filter_flags: u32,
    pub hook_preference: u32,
    pub local_mac: [u8; 6],
    pub pad: [u8; 2],
    pub reserved: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenWsgnfMacArg {
    pub mac: [u8; 6],
    pub pad: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenWsgnfFastStatsRaw {
    pub rx_enqueued: u64,
    pub rx_ring_full_drops: u64,
    pub rx_filtered_drops: u64,
    pub rx_unicast_ip_arp_pass: u64,
    pub rx_noise_dropped: u64,
    pub rx_other_passed: u64,
    pub tx_sent: u64,
    pub tx_busy_drops: u64,
    pub tx_queue_failed: u64,
    pub tx_invalid_drops: u64,
    pub tx_kicks: u64,
    pub poll_wakeups: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenWsgnfFrameSlotHdr {
    pub len: u32,
    pub flags: u32,
    pub timestamp_ns: u64,
    pub reserved: [u64; 2],
}

#[repr(C)]
pub struct OpenWsgnfFastMeta {
    pub magic: u32,
    pub version: u32,
    pub rx_entries: u32,
    pub rx_mask: u32,
    pub tx_entries: u32,
    pub tx_mask: u32,
    pub slot_size: u32,
    pub active_hook: u32,
    pub pad_0020: [u8; 32],

    pub rx_head: u32,
    pub pad_0044: [u8; 60],

    pub rx_tail: u32,
    pub rx_flags: u32,
    pub pad_0088: [u8; 56],

    pub tx_head: u32,
    pub pad_00c4: [u8; 60],

    pub tx_tail: u32,
    pub pad_0104: [u8; 60],

    pub stats: OpenWsgnfFastStatsRaw,
    pub pad_01a0: [u8; 4096 - 0x1A0],
}

// ============================================================================
// Compile-Time ABI Assertions (matching openwsgnf_uapi.h & wsgnf_v17_abi.h)
// ============================================================================

const _: () = assert!(size_of::<WsgnfBundle>() == 0x140);
const _: () = assert!(offset_of!(WsgnfBundle, channel_map) == 0x00A);
const _: () = assert!(offset_of!(WsgnfBundle, peer_mac) == 0x10A);

const _: () = assert!(size_of::<WsgnfRxBundleStats>() == 0x40);
const _: () = assert!(size_of::<WsgnfConfigSlot>() == 0xE4C0);
const _: () = assert!(offset_of!(WsgnfConfigSlot, rx_bundles) == 0x0040);
const _: () = assert!(offset_of!(WsgnfConfigSlot, arrival_bitmap) == 0x5040);
const _: () = assert!(offset_of!(WsgnfConfigSlot, num_tx_bundles) == 0x5440);
const _: () = assert!(offset_of!(WsgnfConfigSlot, tx_bundles) == 0x5480);
const _: () = assert!(offset_of!(WsgnfConfigSlot, rx_bundle_stats) == 0xA480);
const _: () = assert!(offset_of!(WsgnfConfigSlot, bundle_expected_ts) == 0xB480);
const _: () = assert!(offset_of!(WsgnfConfigSlot, bundle_oos_expected_ts) == 0xB580);
const _: () = assert!(offset_of!(WsgnfConfigSlot, sample_rate) == 0xB680);
const _: () = assert!(offset_of!(WsgnfConfigSlot, tx_headers) == 0xB68E);
const _: () = assert!(offset_of!(WsgnfConfigSlot, ts_shift) == 0xC28E);
const _: () = assert!(offset_of!(WsgnfConfigSlot, clear_pending_count) == 0xC2A4);
const _: () = assert!(offset_of!(WsgnfConfigSlot, clear_slot_flags) == 0xE2AA);

const _: () = assert!(size_of::<WsgnfFrameInfo>() == 0x20);
const _: () = assert!(size_of::<WsgnfShellinfoEntry>() == 36);
const _: () = assert!(size_of::<WsgnfStatsRaw>() == 0x80);

const _: () = assert!(size_of::<WsgnfShared>() == 0x1EC00);
const _: () = assert!(offset_of!(WsgnfShared, configs) == 0x00040);
const _: () = assert!(offset_of!(WsgnfShared, active_cfg_idx) == 0x1C9C0);
const _: () = assert!(offset_of!(WsgnfShared, switch_ts) == 0x1C9C4);
const _: () = assert!(offset_of!(WsgnfShared, cfg_lock) == 0x1C9C8);
const _: () = assert!(offset_of!(WsgnfShared, local_mac) == 0x1C9CC);
const _: () = assert!(offset_of!(WsgnfShared, tx_expected_sr) == 0x1C9D4);
const _: () = assert!(offset_of!(WsgnfShared, rx_frame_info) == 0x1CA00);
const _: () = assert!(offset_of!(WsgnfShared, tx_frame_info) == 0x1DA00);
const _: () = assert!(offset_of!(WsgnfShared, shellinfo_ring) == 0x1EA00);
const _: () = assert!(offset_of!(WsgnfShared, rx_queue) == 0x1EAC0);
const _: () = assert!(offset_of!(WsgnfShared, shellinfo_write_idx) == 0x1EAE0);
const _: () = assert!(offset_of!(WsgnfShared, rx_queue_head) == 0x1EB00);
const _: () = assert!(offset_of!(WsgnfShared, rx_queue_tail) == 0x1EB40);
const _: () = assert!(offset_of!(WsgnfShared, stats) == 0x1EB80);

const _: () = assert!(size_of::<OpenWsgnfCaps>() == 48);
const _: () = assert!(size_of::<OpenWsgnfFastConfig>() == 44);
const _: () = assert!(size_of::<OpenWsgnfMacArg>() == 8);
const _: () = assert!(size_of::<OpenWsgnfFastStatsRaw>() == 96);
const _: () = assert!(size_of::<OpenWsgnfFrameSlotHdr>() == 32);
const _: () = assert!(size_of::<OpenWsgnfFastMeta>() == 4096);
const _: () = assert!(offset_of!(OpenWsgnfFastMeta, rx_head) == 0x040);
const _: () = assert!(offset_of!(OpenWsgnfFastMeta, rx_tail) == 0x080);
const _: () = assert!(offset_of!(OpenWsgnfFastMeta, rx_flags) == 0x084);
const _: () = assert!(offset_of!(OpenWsgnfFastMeta, tx_head) == 0x0C0);
const _: () = assert!(offset_of!(OpenWsgnfFastMeta, tx_tail) == 0x100);
const _: () = assert!(offset_of!(OpenWsgnfFastMeta, stats) == 0x140);
