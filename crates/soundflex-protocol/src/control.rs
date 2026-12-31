use core::borrow::Borrow;

mod storage;
pub(crate) use storage::ConfigStorage;
#[cfg(feature = "compact")]
pub use storage::CompactConfig;

use crate::eth::Mac;
use crate::header::STATUS_OK;

pub const MAX_TX_STREAMS: usize = 32;
pub const MAX_RX_STREAMS: usize = 32;
/// Maximum per-stream audio datapath channel buffer capacity (kept at 64 for embedded RAM budget).
pub const MAX_STREAM_CHANNELS: usize = 64;
pub const MAX_CAPS_RATES: usize = 8;
pub const MAX_BUILD_STRING_LEN: usize = 48;

/// Hardware I/O (`DiGiGrid D` / `IOC`) RX `stream_flags` (`latency_samples` field) for routed
/// host-driver streams that return per-stream result `0x000b` and are omitted from
/// `get_rx_table` and `get_rx_status`.
pub const ROUTED_RX_FLAGS: u16 = 0x0380;

/// Per-RX-stream result code returned by hardware I/O for `ROUTED_RX_FLAGS` (`0x0380`) streams.
pub const HW_RX_ROUTED_RESULT: u16 = 0x000b;

/// Align a 32-bit sample counter up to the next 512-sample boundary modulo `2^32`.
#[inline]
pub const fn align_up_512(st: u32) -> u32 {
    st.wrapping_add(511) & !511
}

/// Summary fields extracted by a read-only validation pass over a `stream.set_config` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetConfigSummary {
    pub version: u32,
    pub token: u32,
    pub sample_rate: u32,
    pub tx_count: u16,
    pub rx_count: u16,
}

/// Capabilities table reported by `stream.get_caps` (`svc 1, op 0x10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamCapsProfile {
    pub tx_bundle_count_max: u16,
    pub rx_bundle_count_max: u16,
    pub tx_block_size_min: u16,
    pub tx_block_size_max: u16,
    pub rx_block_size_min: u16,
    pub rx_block_size_max: u16,
    pub rx_latency_min: u16,
    pub rx_latency_max: u16,
    pub flags: u32,
    pub max_set_bundle_count: u16,
    pub max_set_bundle_size: u16,
    pub rate_kind: u32,
    pub rates: [u32; MAX_CAPS_RATES],
    pub rate_count: u8,
    /// Optional per-rate `(rx_channels, tx_channels)` overrides matching `rates[i]`.
    /// `rx_channels` = network -> device (physical outputs); `tx_channels` = device -> network (physical inputs).
    /// `None` falls back to the node's default `(rx_channels, tx_channels)`.
    pub rate_ch_overrides: [Option<(u16, u16)>; MAX_CAPS_RATES],
}

impl StreamCapsProfile {
    pub const DEFAULT_RATES: [u32; MAX_CAPS_RATES] =
        [44_100, 48_000, 88_200, 96_000, 0, 0, 0, 0];
    pub const NO_RATE_OVERRIDES: [Option<(u16, u16)>; MAX_CAPS_RATES] = [None; MAX_CAPS_RATES];

    /// Verified `SGDawNodeService.exe` (`SG driver`) capabilities layout.
    pub const fn driver() -> Self {
        Self {
            tx_bundle_count_max: 32,
            rx_bundle_count_max: 32,
            tx_block_size_min: 8,
            tx_block_size_max: 32,
            rx_block_size_min: 8,
            rx_block_size_max: 32,
            rx_latency_min: 40,
            rx_latency_max: 1024,
            flags: 1,
            max_set_bundle_count: 32,
            max_set_bundle_size: 512,
            rate_kind: 2,
            rates: Self::DEFAULT_RATES,
            rate_count: 4,
            rate_ch_overrides: Self::NO_RATE_OVERRIDES,
        }
    }

    /// Standard SoundGrid FPGA hardware capabilities layout (Spartan-6 / Artix-7 I/O boxes).
    pub const fn hardware_default() -> Self {
        Self {
            tx_bundle_count_max: 64,
            rx_bundle_count_max: 64,
            tx_block_size_min: 4,
            tx_block_size_max: 512,
            rx_block_size_min: 4,
            rx_block_size_max: 512,
            rx_latency_min: 8,
            rx_latency_max: 1024,
            flags: 2,
            max_set_bundle_count: 64,
            max_set_bundle_size: 1200,
            rate_kind: 1,
            rates: Self::DEFAULT_RATES,
            rate_count: 4,
            rate_ch_overrides: Self::NO_RATE_OVERRIDES,
        }
    }

    /// Compact SoundGrid SoC hardware capabilities layout (small-channel portable nodes).
    pub const fn hardware_compact() -> Self {
        Self {
            tx_bundle_count_max: 4,
            rx_bundle_count_max: 4,
            tx_block_size_min: 8,
            tx_block_size_max: 32,
            rx_block_size_min: 8,
            rx_block_size_max: 32,
            rx_latency_min: 16,
            rx_latency_max: 496,
            flags: 2,
            max_set_bundle_count: 64,
            max_set_bundle_size: 1200,
            rate_kind: 1,
            rates: Self::DEFAULT_RATES,
            rate_count: 4,
            rate_ch_overrides: Self::NO_RATE_OVERRIDES,
        }
    }

    pub const fn with_bundle_max(mut self, tx_max: u16, rx_max: u16) -> Self {
        self.tx_bundle_count_max = tx_max;
        self.rx_bundle_count_max = rx_max;
        self
    }

    /// Set explicit `(rx_channels, tx_channels)` pairs for the 4 standard rates (`44.1, 48, 88.2, 96 kHz`).
    pub const fn with_four_rate_channels(
        mut self,
        r44: (u16, u16),
        r48: (u16, u16),
        r88: (u16, u16),
        r96: (u16, u16),
    ) -> Self {
        self.rate_ch_overrides = [
            Some(r44),
            Some(r48),
            Some(r88),
            Some(r96),
            None,
            None,
            None,
            None,
        ];
        self
    }

    pub fn active_rates(&self) -> &[u32] {
        &self.rates[..usize::from(self.rate_count).min(MAX_CAPS_RATES)]
    }

    /// Resolve `(rx_channels, tx_channels)` for rate index `idx`, falling back to `(default_rx, default_tx)`.
    #[inline]
    pub const fn channels_for_rate_idx(
        &self,
        idx: usize,
        default_rx: u16,
        default_tx: u16,
    ) -> (u16, u16) {
        if idx < MAX_CAPS_RATES {
            if let Some(pair) = self.rate_ch_overrides[idx] {
                return pair;
            }
        }
        (default_rx, default_tx)
    }
}

/// Configurable `firmware.get_version` (`svc 4, op 0x01`) identity payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirmwareProfile {
    pub version_a: [u8; 4],
    /// Byte 2 (`version_b[2]`) must be non-zero or controllers loop polling firmware forever.
    pub version_b: [u8; 4],
    /// Nine 16-bit ID words; words 3 and 7 carry the Waves device model number.
    pub id_words: [u16; 9],
    build_string: [u8; MAX_BUILD_STRING_LEN],
    build_string_len: usize,
    /// IOC pads the firmware reply body to a 4-byte boundary; DiGiGrid D emits 54 bytes unpadded.
    pub pad_to_4: bool,
}

const fn copy_bytes_48(src: &[u8]) -> ([u8; MAX_BUILD_STRING_LEN], usize) {
    let mut buf = [0u8; MAX_BUILD_STRING_LEN];
    let len = if src.len() < MAX_BUILD_STRING_LEN {
        src.len()
    } else {
        MAX_BUILD_STRING_LEN
    };
    let mut i = 0;
    while i < len {
        buf[i] = src[i];
        i += 1;
    }
    (buf, len)
}

impl FirmwareProfile {
    /// Construct a `FirmwareProfile` from explicit wire fields.
    ///
    /// `id_words` layout (verified against `MixerCoreSG.dll` `0x180708590`):
    /// - `[0..2]`: flash block/size pair (`u32` flash size in 64 KiB blocks when `[0]=0`)
    /// - `[2]` & `[6]`: `vendor_id`
    /// - `[3]` & `[7]`: `device_id`
    /// - `[4]`: `0xabcd` marker, `[5]`: `2`
    /// - `[8]`: `fpga_micro_protocol_version` (`0` = no MCU, `1` = MCU present)
    pub const fn new(
        version_a: [u8; 4],
        version_b: [u8; 4],
        id_words: [u16; 9],
        build: &[u8],
        pad_to_4: bool,
    ) -> Self {
        let (build_string, build_string_len) = copy_bytes_48(build);
        Self {
            version_a,
            version_b,
            id_words,
            build_string,
            build_string_len,
            pad_to_4,
        }
    }

    /// Return the vendor ID stored in ID word 2.
    pub const fn vendor_id(&self) -> u16 {
        self.id_words[2]
    }

    /// Return the model/device ID stored in ID word 3.
    pub const fn model_id(&self) -> u16 {
        self.id_words[3]
    }

    /// Return a copy with both model words (`id_words[3]` and `id_words[7]`) set to `model_id`.
    pub const fn with_model_id(mut self, model_id: u16) -> Self {
        self.id_words[3] = model_id;
        self.id_words[7] = model_id;
        self
    }

    /// Validate that `version_b[2] != 0` and the build string fits within capacity.
    pub const fn is_valid(&self) -> bool {
        self.version_b[2] != 0 && self.build_string_len <= MAX_BUILD_STRING_LEN
    }

    /// Update `version_b`, returning `false` if `version_b[2] == 0`.
    pub fn set_version_b(&mut self, version_b: [u8; 4]) -> bool {
        if version_b[2] == 0 {
            return false;
        }
        self.version_b = version_b;
        true
    }

    /// Builder variant of [`Self::set_version_b`].
    pub const fn with_version_b(mut self, version_b: [u8; 4]) -> Option<Self> {
        if version_b[2] == 0 {
            return None;
        }
        self.version_b = version_b;
        Some(self)
    }

    /// Replace the ASCII build timestamp string (without trailing NUL; NUL is appended on the wire).
    pub fn set_build_string(&mut self, s: &str) -> bool {
        let b = s.as_bytes();
        if b.len() > MAX_BUILD_STRING_LEN || b.contains(&0) {
            return false;
        }
        self.build_string = [0u8; MAX_BUILD_STRING_LEN];
        self.build_string[..b.len()].copy_from_slice(b);
        self.build_string_len = b.len();
        true
    }

    pub fn build_string_bytes(&self) -> &[u8] {
        &self.build_string[..self.build_string_len.min(MAX_BUILD_STRING_LEN)]
    }
}

/// Controls how `stream.get_rx_table` formats and filters RX entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxTableMode {
    /// Software `SG driver`: list all RX entries using `pair.local_ch` (`pair[1]`).
    SoftwareDriverLocalCh,
    /// Hardware I/O (`DiGiGrid D` / `IOC`): exclude `0x0380` routed streams and list `pair.stream_ch` (`pair[0]`).
    HardwareIoStreamCh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoError {
    TooShort,
    BufferTooSmall,
    TooManyTxStreams,
    TooManyRxStreams,
    TooManyChannels,
    InvalidLength,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RxMapPair {
    pub stream_ch: u16,
    pub local_ch: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxStreamCfg {
    pub dst_mac: Mac,
    pub index: u16,
    pub dst_stream_id: u16,
    pub flags: u16,
    pub fpp: u16,
    pub latency_samples: u16,
    pub reserved: u16,
    pub channel_count: u16,
    pub channels: [u16; MAX_STREAM_CHANNELS],
}

impl TxStreamCfg {
    pub const EMPTY: Self = Self {
        dst_mac: Mac::ZERO,
        index: 0,
        dst_stream_id: 0,
        flags: 0,
        fpp: 0,
        latency_samples: 0,
        reserved: 0,
        channel_count: 0,
        channels: [0; MAX_STREAM_CHANNELS],
    };

    pub const fn latency_factor(&self) -> u16 {
        if self.fpp == 0 {
            0
        } else {
            self.latency_samples / self.fpp
        }
    }

    pub fn channels(&self) -> &[u16] {
        &self.channels[..usize::from(self.channel_count).min(MAX_STREAM_CHANNELS)]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxStreamCfg {
    pub src_mac: Mac,
    pub stream_id: u16,
    pub flags: u16,
    pub fpp: u16,
    pub latency_samples: u16,
    pub channel_count: u16,
    pub map: [RxMapPair; MAX_STREAM_CHANNELS],
}

impl RxStreamCfg {
    pub const EMPTY: Self = Self {
        src_mac: Mac::ZERO,
        stream_id: 0,
        flags: 0,
        fpp: 0,
        latency_samples: 0,
        channel_count: 0,
        map: [RxMapPair {
            stream_ch: 0,
            local_ch: 0,
        }; MAX_STREAM_CHANNELS],
    };

    pub const fn latency_factor(&self) -> u16 {
        if self.fpp == 0 {
            0
        } else {
            self.latency_samples / self.fpp
        }
    }

    pub fn map(&self) -> &[RxMapPair] {
        &self.map[..usize::from(self.channel_count).min(MAX_STREAM_CHANNELS)]
    }

    pub const fn is_clock_only(&self) -> bool {
        self.channel_count == 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamConfig {
    pub version: u32,
    pub token: u32,
    pub sample_rate: u32,
    pub clock_master: Mac,
    pub clock_master_port: u16,
    pub controller_guid: [u8; 16],
    pub param_1: u32,
    pub tx_count: u16,
    pub rx_count: u16,
    pub tx: [TxStreamCfg; MAX_TX_STREAMS],
    pub rx: [RxStreamCfg; MAX_RX_STREAMS],
    pub parsed_bytes: usize,
    pub trailing_bytes: usize,
}

impl StreamConfig {
    pub const fn empty() -> Self {
        Self {
            version: 0,
            token: 0,
            sample_rate: 0,
            clock_master: Mac::ZERO,
            clock_master_port: 0,
            controller_guid: [0; 16],
            param_1: 0,
            tx_count: 0,
            rx_count: 0,
            tx: [TxStreamCfg::EMPTY; MAX_TX_STREAMS],
            rx: [RxStreamCfg::EMPTY; MAX_RX_STREAMS],
            parsed_bytes: 0,
            trailing_bytes: 0,
        }
    }

    pub fn tx_streams(&self) -> &[TxStreamCfg] {
        &self.tx[..usize::from(self.tx_count).min(MAX_TX_STREAMS)]
    }

    pub fn rx_streams(&self) -> &[RxStreamCfg] {
        &self.rx[..usize::from(self.rx_count).min(MAX_RX_STREAMS)]
    }

    pub fn find_rx_stream(&self, src: Mac, stream_id: u16) -> Option<&RxStreamCfg> {
        self.rx_streams()
            .iter()
            .find(|r| r.src_mac == src && r.stream_id == stream_id)
    }

    /// Count of RX entries listed in Hardware I/O `get_rx_table` / `get_rx_status`
    /// (excluding `ROUTED_RX_FLAGS == 0x0380` host-driver entries).
    pub fn hw_listed_rx_count(&self) -> u16 {
        let mut count = 0u16;
        for r in self.rx_streams() {
            if r.latency_samples != ROUTED_RX_FLAGS {
                count = count.saturating_add(1);
            }
        }
        count
    }
}

fn read_u16_le(b: &[u8], off: usize) -> Result<u16, ProtoError> {
    let end = off.checked_add(2).ok_or(ProtoError::TooShort)?;
    if end > b.len() {
        return Err(ProtoError::TooShort);
    }
    Ok(u16::from_le_bytes([b[off], b[off + 1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Result<u32, ProtoError> {
    let end = off.checked_add(4).ok_or(ProtoError::TooShort)?;
    if end > b.len() {
        return Err(ProtoError::TooShort);
    }
    Ok(u32::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
    ]))
}

fn pad4_len(n: usize) -> usize {
    (n + 3) & !3
}

/// Validate a `stream.set_config` request body without mutating or stack-allocating a `StreamConfig`.
///
/// Embedded callers can validate first and then call [`parse_set_config`] directly into their
/// persistent `StreamConfig` slot so malformed frames never corrupt active routing state.
pub fn validate_set_config(body: &[u8]) -> Result<SetConfigSummary, ProtoError> {
    visit_config(body, |_, _, _| {})
}

enum Direction {
    Tx,
    Rx,
}

// Offset callbacks are provisional until the entire packet has passed validation.
fn visit_config(
    body: &[u8],
    mut visit: impl FnMut(Direction, usize, usize),
) -> Result<SetConfigSummary, ProtoError> {
    if body.len() < 44 {
        return Err(ProtoError::TooShort);
    }
    let version = read_u32_le(body, 0)?;
    let token = read_u32_le(body, 4)?;
    let sample_rate = read_u32_le(body, 8)?;
    let tx_count = read_u16_le(body, 40)?;
    let rx_count = read_u16_le(body, 42)?;

    if usize::from(tx_count) > MAX_TX_STREAMS {
        return Err(ProtoError::TooManyTxStreams);
    }
    if usize::from(rx_count) > MAX_RX_STREAMS {
        return Err(ProtoError::TooManyRxStreams);
    }

    let mut off = 44usize;
    for i in 0..usize::from(tx_count) {
        visit(Direction::Tx, i, off);
        let entry_start = off;
        if off + 20 > body.len() {
            return Err(ProtoError::TooShort);
        }
        let n = read_u16_le(body, off + 18)?;
        off += 20;
        if usize::from(n) > MAX_STREAM_CHANNELS {
            return Err(ProtoError::TooManyChannels);
        }
        let ch_bytes = usize::from(n) * 2;
        if off + ch_bytes > body.len() {
            return Err(ProtoError::TooShort);
        }
        off += ch_bytes;
        let entry_len = off - entry_start;
        let pad = pad4_len(entry_len) - entry_len;
        if off + pad > body.len() {
            return Err(ProtoError::TooShort);
        }
        off += pad;
    }

    for i in 0..usize::from(rx_count) {
        visit(Direction::Rx, i, off);
        if off + 16 > body.len() {
            return Err(ProtoError::TooShort);
        }
        let n = read_u16_le(body, off + 14)?;
        off += 16;
        if usize::from(n) > MAX_STREAM_CHANNELS {
            return Err(ProtoError::TooManyChannels);
        }
        let map_bytes = usize::from(n) * 4;
        if off + map_bytes > body.len() {
            return Err(ProtoError::TooShort);
        }
        off += map_bytes;
    }

    Ok(SetConfigSummary {
        version,
        token,
        sample_rate,
        tx_count,
        rx_count,
    })
}

/// Parse a `stream.set_config` request body (bytes after the 22-byte header) into `out`.
pub fn parse_set_config(body: &[u8], out: &mut StreamConfig) -> Result<(), ProtoError> {
    if body.len() < 44 {
        return Err(ProtoError::TooShort);
    }

    let version = read_u32_le(body, 0)?;
    let token = read_u32_le(body, 4)?;
    let sample_rate = read_u32_le(body, 8)?;
    let clock_master = Mac([
        body[12], body[13], body[14], body[15], body[16], body[17],
    ]);
    let clock_master_port = read_u16_le(body, 18)?;
    let mut controller_guid = [0u8; 16];
    controller_guid.copy_from_slice(&body[20..36]);
    let param_1 = read_u32_le(body, 36)?;
    let tx_count = read_u16_le(body, 40)?;
    let rx_count = read_u16_le(body, 42)?;

    if usize::from(tx_count) > MAX_TX_STREAMS {
        return Err(ProtoError::TooManyTxStreams);
    }
    if usize::from(rx_count) > MAX_RX_STREAMS {
        return Err(ProtoError::TooManyRxStreams);
    }

    out.version = version;
    out.token = token;
    out.sample_rate = sample_rate;
    out.clock_master = clock_master;
    out.clock_master_port = clock_master_port;
    out.controller_guid = controller_guid;
    out.param_1 = param_1;
    out.tx_count = tx_count;
    out.rx_count = rx_count;

    let mut off = 44usize;

    for slot in &mut out.tx[..usize::from(tx_count)] {
        off = read_tx_entry(body, off, slot)?;
    }
    for slot in &mut out.rx[..usize::from(rx_count)] {
        off = read_rx_entry(body, off, slot)?;
    }

    out.parsed_bytes = off;
    out.trailing_bytes = body.len() - off;
    Ok(())
}

fn read_tx_entry(body: &[u8], mut off: usize, slot: &mut TxStreamCfg) -> Result<usize, ProtoError> {
    let entry_start = off;
    if off + 20 > body.len() {
        return Err(ProtoError::TooShort);
    }
    let dst_mac = Mac([
        body[off],
        body[off + 1],
        body[off + 2],
        body[off + 3],
        body[off + 4],
        body[off + 5],
    ]);
    let index = read_u16_le(body, off + 6)?;
    let dst_stream_id = read_u16_le(body, off + 8)?;
    let flags = read_u16_le(body, off + 10)?;
    let fpp = read_u16_le(body, off + 12)?;
    let latency_samples = read_u16_le(body, off + 14)?;
    let reserved = read_u16_le(body, off + 16)?;
    let n = read_u16_le(body, off + 18)?;
    off += 20;

    if usize::from(n) > MAX_STREAM_CHANNELS {
        return Err(ProtoError::TooManyChannels);
    }
    let ch_bytes = usize::from(n) * 2;
    if off + ch_bytes > body.len() {
        return Err(ProtoError::TooShort);
    }

    *slot = TxStreamCfg::EMPTY;
    slot.dst_mac = dst_mac;
    slot.index = index;
    slot.dst_stream_id = dst_stream_id;
    slot.flags = flags;
    slot.fpp = fpp;
    slot.latency_samples = latency_samples;
    slot.reserved = reserved;
    slot.channel_count = n;
    for c in 0..usize::from(n) {
        slot.channels[c] = read_u16_le(body, off + c * 2)?;
    }
    off += ch_bytes;

    let entry_len = off - entry_start;
    let pad = pad4_len(entry_len) - entry_len;
    if off + pad > body.len() {
        return Err(ProtoError::TooShort);
    }
    off += pad;
    Ok(off)
}

fn read_rx_entry(body: &[u8], mut off: usize, slot: &mut RxStreamCfg) -> Result<usize, ProtoError> {
    if off + 16 > body.len() {
        return Err(ProtoError::TooShort);
    }
    let src_mac = Mac([
        body[off],
        body[off + 1],
        body[off + 2],
        body[off + 3],
        body[off + 4],
        body[off + 5],
    ]);
    let stream_id = read_u16_le(body, off + 6)?;
    let flags = read_u16_le(body, off + 8)?;
    let fpp = read_u16_le(body, off + 10)?;
    let latency_samples = read_u16_le(body, off + 12)?;
    let n = read_u16_le(body, off + 14)?;
    off += 16;

    if usize::from(n) > MAX_STREAM_CHANNELS {
        return Err(ProtoError::TooManyChannels);
    }
    let map_bytes = usize::from(n) * 4;
    if off + map_bytes > body.len() {
        return Err(ProtoError::TooShort);
    }

    *slot = RxStreamCfg::EMPTY;
    slot.src_mac = src_mac;
    slot.stream_id = stream_id;
    slot.flags = flags;
    slot.fpp = fpp;
    slot.latency_samples = latency_samples;
    slot.channel_count = n;
    for c in 0..usize::from(n) {
        slot.map[c] = RxMapPair {
            stream_ch: read_u16_le(body, off + c * 4)?,
            local_ch: read_u16_le(body, off + c * 4 + 2)?,
        };
    }
    off += map_bytes;
    Ok(off)
}

/// Encode `device.list_services` reply body (padded to 4 bytes).
pub fn encode_list_services(services: &[u16], out: &mut [u8]) -> Option<usize> {
    let raw_len = 8 + services.len() * 2;
    let total = pad4_len(raw_len);
    if total > out.len() {
        return None;
    }
    out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
    out[4..8].copy_from_slice(&(services.len() as u32).to_le_bytes());
    let mut off = 8;
    for &s in services {
        out[off..off + 2].copy_from_slice(&s.to_le_bytes());
        off += 2;
    }
    out[raw_len..total].fill(0);
    Some(total)
}

/// Encode `host.get_info` reply body (`u32 status`, `u32 count=2`, length-prefixed non-NUL ASCII strings, `u32 0`).
pub fn encode_host_info(hostname: &[u8], version: &[u8], out: &mut [u8]) -> Option<usize> {
    if hostname.len() > 255 || version.len() > 255 {
        return None;
    }
    let total = 8 + 1 + hostname.len() + 1 + version.len() + 4;
    if total > out.len() {
        return None;
    }
    out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
    out[4..8].copy_from_slice(&2u32.to_le_bytes());
    let mut off = 8;
    out[off] = hostname.len() as u8;
    off += 1;
    out[off..off + hostname.len()].copy_from_slice(hostname);
    off += hostname.len();
    out[off] = version.len() as u8;
    off += 1;
    out[off..off + version.len()].copy_from_slice(version);
    off += version.len();
    out[off..off + 4].copy_from_slice(&0u32.to_le_bytes());
    Some(total)
}

/// Encode `stream.get_caps` reply body for any [`StreamCapsProfile`] (`SoftwareDriver` or `HardwareIo`).
///
/// Channel direction follows SoundGrid wire convention:
/// - `rx_ch` (`input_count` in wire struct): channels received by the device from SoundGrid (physical outputs).
/// - `tx_ch` (`output_count` in wire struct): channels transmitted by the device to SoundGrid (physical inputs).
pub fn encode_stream_caps(
    caps: &StreamCapsProfile,
    rx_ch: u16,
    tx_ch: u16,
    out: &mut [u8],
) -> Option<usize> {
    let rates = caps.active_rates();
    let total = 36 + rates.len() * 16;
    if total > out.len() {
        return None;
    }

    out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes()); // off 22..25
    out[4..8].copy_from_slice(&0u32.to_le_bytes()); // off 26..29 reserved
    out[8..10].copy_from_slice(&caps.tx_bundle_count_max.to_le_bytes()); // off 30..31
    out[10..12].copy_from_slice(&caps.rx_bundle_count_max.to_le_bytes()); // off 32..33
    out[12..14].copy_from_slice(&caps.tx_block_size_min.to_le_bytes()); // off 34..35
    out[14..16].copy_from_slice(&caps.tx_block_size_max.to_le_bytes()); // off 36..37
    out[16..18].copy_from_slice(&caps.rx_block_size_min.to_le_bytes()); // off 38..39
    out[18..20].copy_from_slice(&caps.rx_block_size_max.to_le_bytes()); // off 40..41
    out[20..22].copy_from_slice(&caps.rx_latency_min.to_le_bytes()); // off 42..43
    out[22..24].copy_from_slice(&caps.rx_latency_max.to_le_bytes()); // off 44..45
    out[24..28].copy_from_slice(&caps.flags.to_le_bytes()); // off 46..49
    out[28..30].copy_from_slice(&caps.max_set_bundle_count.to_le_bytes()); // off 50..51
    out[30..32].copy_from_slice(&caps.max_set_bundle_size.to_le_bytes()); // off 52..53
    out[32..34].copy_from_slice(&0u16.to_le_bytes()); // off 54..55 reserved
    out[34..36].copy_from_slice(&(rates.len() as u16).to_le_bytes()); // off 56..57 rate_count

    let mut off = 36;
    for (idx, &rate) in rates.iter().enumerate() {
        let (rate_rx, rate_tx) = caps.channels_for_rate_idx(idx, rx_ch, tx_ch);
        out[off..off + 4].copy_from_slice(&caps.rate_kind.to_le_bytes());
        out[off + 4..off + 8].copy_from_slice(&rate.to_le_bytes());
        out[off + 8..off + 10].copy_from_slice(&0u16.to_le_bytes()); // rx_start
        out[off + 10..off + 12].copy_from_slice(&rate_rx.to_le_bytes()); // rx_count (device RX / physical outputs)
        out[off + 12..off + 14].copy_from_slice(&0u16.to_le_bytes()); // tx_start
        out[off + 14..off + 16].copy_from_slice(&rate_tx.to_le_bytes()); // tx_count (device TX / physical inputs)
        off += 16;
    }
    Some(total)
}

/// Encode `stream.get_caps` reply body matching verified `SGDawNodeService.exe` layout (`0x28d281`).
pub fn encode_driver_caps(in_ch: u16, out_ch: u16, out: &mut [u8]) -> Option<usize> {
    encode_stream_caps(&StreamCapsProfile::driver(), in_ch, out_ch, out)
}

/// Encode `firmware.get_version` (`svc 4, op 0x01`) reply body.
///
/// Enforces non-zero `version_b[2]` on the wire (falling back to `1` if zero) so controllers
/// never enter an infinite firmware re-read loop.
pub fn encode_firmware_version(fw: &FirmwareProfile, out: &mut [u8]) -> Option<usize> {
    let build = fw.build_string_bytes();
    let str_len_with_nul = build.len().checked_add(1)?;
    if str_len_with_nul > u8::MAX as usize {
        return None;
    }
    let raw_len = 32 + str_len_with_nul;
    let total = if fw.pad_to_4 {
        pad4_len(raw_len)
    } else {
        raw_len
    };
    if total > out.len() {
        return None;
    }

    let mut ver_b = fw.version_b;
    if ver_b[2] == 0 {
        ver_b[2] = 1;
    }

    out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
    out[4..8].copy_from_slice(&fw.version_a);
    out[8..12].copy_from_slice(&ver_b);
    let mut off = 12;
    for w in fw.id_words {
        out[off..off + 2].copy_from_slice(&w.to_le_bytes());
        off += 2;
    }
    out[30] = 0;
    out[31] = str_len_with_nul as u8;
    out[32..32 + build.len()].copy_from_slice(build);
    out[32 + build.len()] = 0; // NUL terminator
    if total > raw_len {
        out[raw_len..total].fill(0);
    }
    Some(total)
}

/// Encode `svc16.op30` (`svc 16, op 0x30`) attach reply body: `u32 0, u32 0, u16 1, u16 1`.
pub fn encode_svc16_op30_reply(out: &mut [u8]) -> Option<usize> {
    if out.len() < 12 {
        return None;
    }
    out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
    out[4..8].copy_from_slice(&0u32.to_le_bytes());
    out[8..10].copy_from_slice(&1u16.to_le_bytes());
    out[10..12].copy_from_slice(&1u16.to_le_bytes());
    Some(12)
}

/// Encode `stream.activate_config` (`svc 1, op 0x1c`) OK reply body: `u32 0, u32 activation_sample_time`.
pub fn encode_activate_config_reply(activation_sample_time: u32, out: &mut [u8]) -> Option<usize> {
    if out.len() < 8 {
        return None;
    }
    out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
    out[4..8].copy_from_slice(&activation_sample_time.to_le_bytes());
    Some(8)
}

/// Encode `stream.set_config` OK reply body (`status=0`, version, token, ntx, nrx, all-zero per-stream results, padded to 4).
pub fn encode_set_config_reply(
    version: u32,
    token: u32,
    tx_count: u16,
    rx_count: u16,
    out: &mut [u8],
) -> Option<usize> {
    let count = usize::from(tx_count) + usize::from(rx_count);
    let raw_len = 16 + count * 2;
    let total = pad4_len(raw_len);
    if total > out.len() {
        return None;
    }
    out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
    out[4..8].copy_from_slice(&version.to_le_bytes());
    out[8..12].copy_from_slice(&token.to_le_bytes());
    out[12..14].copy_from_slice(&tx_count.to_le_bytes());
    out[14..16].copy_from_slice(&rx_count.to_le_bytes());
    out[16..total].fill(0);
    Some(total)
}

/// Encode `stream.set_config` OK reply body for Hardware I/O (`0x000b` per RX entry with
/// `stream_flags == 0x0380`, `0` for all TX entries and other RX entries, padded to 4).
pub fn encode_set_config_reply_hw(cfg: &StreamConfig, out: &mut [u8]) -> Option<usize> {
    encode_set_config_reply_hw_for(cfg, out)
}

pub(crate) fn encode_set_config_reply_hw_for<C: ConfigStorage>(cfg: &C, out: &mut [u8]) -> Option<usize> {
    let tx_count = cfg.tx_count();
    let rx_count = cfg.rx_count();
    let count = usize::from(tx_count) + usize::from(rx_count);
    let raw_len = 16 + count * 2;
    let total = pad4_len(raw_len);
    if total > out.len() {
        return None;
    }
    out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
    out[4..8].copy_from_slice(&cfg.version().to_le_bytes());
    out[8..12].copy_from_slice(&cfg.token().to_le_bytes());
    out[12..14].copy_from_slice(&tx_count.to_le_bytes());
    out[14..16].copy_from_slice(&rx_count.to_le_bytes());
    let mut off = 16;
    for _ in 0..usize::from(tx_count) {
        out[off..off + 2].copy_from_slice(&0u16.to_le_bytes());
        off += 2;
    }
    for i in 0..cfg.rx_len() {
        let entry = cfg.rx_at(i);
        let r = entry.borrow();
        let code = if r.latency_samples == ROUTED_RX_FLAGS {
            HW_RX_ROUTED_RESULT
        } else {
            0u16
        };
        out[off..off + 2].copy_from_slice(&code.to_le_bytes());
        off += 2;
    }
    if total > off {
        out[off..total].fill(0);
    }
    Some(total)
}

/// Encode `stream.get_rx_table` reply body for either `SoftwareDriver` (`local_ch`) or
/// `HardwareIo` (excludes `0x0380` routed streams and emits `stream_ch`).
///
/// Accepts `Option<&StreamConfig>` so callers never need to construct an empty `StreamConfig` on stack.
pub fn encode_rx_table_reply_with_mode(
    cfg: Option<&StreamConfig>,
    mode: RxTableMode,
    first: u16,
    max_entries: u16,
    out: &mut [u8],
) -> Option<usize> {
    encode_rx_table_reply_with_mode_for(cfg, mode, first, max_entries, out)
}

pub(crate) fn encode_rx_table_reply_with_mode_for<C: ConfigStorage>(
    cfg: Option<&C>,
    mode: RxTableMode,
    first: u16,
    max_entries: u16,
    out: &mut [u8],
) -> Option<usize> {
    if out.len() < 32 {
        return None;
    }
    let Some(cfg) = cfg else {
        out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
        out[4..8].copy_from_slice(&0u32.to_le_bytes());
        out[8..24].fill(0);
        out[24..28].copy_from_slice(&1u32.to_le_bytes());
        out[28..32].fill(0);
        return Some(32);
    };

    let total_listed: usize = match mode {
        RxTableMode::SoftwareDriverLocalCh => cfg.rx_len(),
        RxTableMode::HardwareIoStreamCh => usize::from(cfg.hw_listed_rx_count()),
    };
    let start = usize::from(first).min(total_listed);
    let end = start
        .saturating_add(usize::from(max_entries))
        .min(total_listed);
    let returned = end - start;

    out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
    out[4..8].copy_from_slice(&cfg.token().to_le_bytes());
    out[8..24].copy_from_slice(&cfg.controller_guid());
    out[24..28].copy_from_slice(&1u32.to_le_bytes());
    out[28..30].copy_from_slice(&(returned as u16).to_le_bytes());
    out[30..32].copy_from_slice(&(total_listed as u16).to_le_bytes());

    let mut off = 32;
    let mut listed_idx = 0usize;
    for i in 0..cfg.rx_len() {
        let entry = cfg.rx_at(i);
        let r = entry.borrow();
        if mode == RxTableMode::HardwareIoStreamCh && r.latency_samples == ROUTED_RX_FLAGS {
            continue;
        }
        let idx = listed_idx;
        listed_idx += 1;
        if idx < start || idx >= end {
            continue;
        }
        let map = r.map();
        let entry_raw = 16 + map.len() * 2;
        let entry_len = pad4_len(entry_raw);
        if off + entry_len > out.len() {
            return None;
        }
        out[off..off + 2].copy_from_slice(&r.stream_id.to_le_bytes());
        out[off + 2..off + 8].copy_from_slice(&r.src_mac.0);
        out[off + 8..off + 10].copy_from_slice(&r.fpp.to_le_bytes());
        out[off + 10..off + 12].copy_from_slice(&r.latency_samples.to_le_bytes());
        out[off + 12..off + 14].copy_from_slice(&(map.len() as u16).to_le_bytes());
        out[off + 14..off + 16].copy_from_slice(&0u16.to_le_bytes());
        let mut coff = off + 16;
        for pair in map {
            let ch = match mode {
                RxTableMode::SoftwareDriverLocalCh => pair.local_ch,
                RxTableMode::HardwareIoStreamCh => pair.stream_ch,
            };
            out[coff..coff + 2].copy_from_slice(&ch.to_le_bytes());
            coff += 2;
        }
        out[off + entry_raw..off + entry_len].fill(0);
        off += entry_len;
    }
    Some(off)
}

/// Encode `stream.get_rx_table` reply body (returns `local_ch` matching verified `SGDawNodeService.exe` behavior).
pub fn encode_rx_table_reply(
    cfg: &StreamConfig,
    first: u16,
    max_entries: u16,
    out: &mut [u8],
) -> Option<usize> {
    encode_rx_table_reply_with_mode(
        Some(cfg),
        RxTableMode::SoftwareDriverLocalCh,
        first,
        max_entries,
        out,
    )
}

/// Encode `stream.get_tx_table` reply body (stack-safe for `None`).
pub fn encode_tx_table_reply_opt(
    cfg: Option<&StreamConfig>,
    first: u16,
    max_entries: u16,
    out: &mut [u8],
) -> Option<usize> {
    encode_tx_table_reply_opt_for(cfg, first, max_entries, out)
}

pub(crate) fn encode_tx_table_reply_opt_for<C: ConfigStorage>(
    cfg: Option<&C>,
    first: u16,
    max_entries: u16,
    out: &mut [u8],
) -> Option<usize> {
    if out.len() < 32 {
        return None;
    }
    let Some(cfg) = cfg else {
        out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
        out[4..8].copy_from_slice(&0u32.to_le_bytes());
        out[8..24].fill(0);
        out[24..28].copy_from_slice(&1u32.to_le_bytes());
        out[28..32].fill(0);
        return Some(32);
    };

    let start = usize::from(first).min(cfg.tx_len());
    let end = start.saturating_add(usize::from(max_entries)).min(cfg.tx_len());

    out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
    out[4..8].copy_from_slice(&cfg.token().to_le_bytes());
    out[8..24].copy_from_slice(&cfg.controller_guid());
    out[24..28].copy_from_slice(&1u32.to_le_bytes());
    out[28..30].copy_from_slice(&((end - start) as u16).to_le_bytes());
    out[30..32].copy_from_slice(&(cfg.tx_len() as u16).to_le_bytes());

    let mut off = 32;
    for i in start..end {
        let entry = cfg.tx_at(i);
        let t = entry.borrow();
        let chs = t.channels();
        let entry_raw = 16 + chs.len() * 2;
        let entry_len = pad4_len(entry_raw);
        if off + entry_len > out.len() {
            return None;
        }
        out[off..off + 2].copy_from_slice(&t.index.to_le_bytes());
        out[off + 2..off + 8].copy_from_slice(&t.dst_mac.0);
        out[off + 8..off + 10].copy_from_slice(&t.dst_stream_id.to_le_bytes());
        out[off + 10..off + 12].copy_from_slice(&t.fpp.to_le_bytes());
        out[off + 12..off + 14].copy_from_slice(&(chs.len() as u16).to_le_bytes());
        out[off + 14..off + 16].copy_from_slice(&0u16.to_le_bytes());
        let mut coff = off + 16;
        for &c in chs {
            out[coff..coff + 2].copy_from_slice(&c.to_le_bytes());
            coff += 2;
        }
        out[off + entry_raw..off + entry_len].fill(0);
        off += entry_len;
    }
    Some(off)
}

/// Encode `stream.get_tx_table` reply body.
pub fn encode_tx_table_reply(
    cfg: &StreamConfig,
    first: u16,
    max_entries: u16,
    out: &mut [u8],
) -> Option<usize> {
    encode_tx_table_reply_opt(Some(cfg), first, max_entries, out)
}

/// Encode `stream.get_rx_status` reply body with a configurable fallback arrival offset.
pub fn encode_rx_status_reply_with_default(
    token: u32,
    total_rx: u16,
    want: u16,
    default_offset: i32,
    offsets: &[i32],
    out: &mut [u8],
) -> Option<usize> {
    let n = usize::from(want.min(total_rx));
    let total = 12 + n * 28;
    if total > out.len() {
        return None;
    }
    out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
    out[4..8].copy_from_slice(&token.to_le_bytes());
    out[8..10].copy_from_slice(&(n as u16).to_le_bytes());
    out[10..12].copy_from_slice(&total_rx.to_le_bytes());
    let mut off = 12;
    for i in 0..n {
        out[off..off + 4].copy_from_slice(&(i as u32).to_le_bytes());
        out[off + 4..off + 24].fill(0);
        let arr_off = offsets.get(i).copied().unwrap_or(default_offset);
        out[off + 24..off + 28].copy_from_slice(&arr_off.to_le_bytes());
        off += 28;
    }
    Some(total)
}

/// Encode `stream.get_rx_status` reply body (28 bytes per returned RX stream record).
pub fn encode_rx_status_reply(
    token: u32,
    total_rx: u16,
    want: u16,
    offsets: &[i32],
    out: &mut [u8],
) -> Option<usize> {
    encode_rx_status_reply_with_default(token, total_rx, want, 0, offsets, out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncBeacon {
    pub sample_time: u32,
    pub sample_rate: u32,
    /// Word 5 (`offset 20..24`): `1` on the first two beacons after taking over clock master, `0` otherwise.
    pub sticky: u32,
    pub config_token: u32,
    /// Word 8 (`offset 32..36`): pending stream configuration token scheduled for activation (`0` when idle).
    pub next_token: u32,
    /// Word 9 (`offset 36..40`): scheduled activation `sample_time` (`1` when idle).
    pub activation_at: u32,
    pub transition_state: u32,
    pub transition_value: u32,
}

impl Default for SyncBeacon {
    fn default() -> Self {
        Self {
            sample_time: 0,
            sample_rate: 0,
            sticky: 0,
            config_token: 0,
            next_token: 0,
            activation_at: 1,
            transition_state: 0,
            transition_value: 1,
        }
    }
}

impl SyncBeacon {
    /// Parse a `sync.beacon` body (48 bytes after the 22-byte SoundGrid header).
    pub fn decode_body(body: &[u8]) -> Option<Self> {
        if body.len() < 48 {
            return None;
        }
        Some(Self {
            sample_time: u32::from_le_bytes([body[0], body[1], body[2], body[3]]),
            sample_rate: u32::from_le_bytes([body[16], body[17], body[18], body[19]]),
            sticky: u32::from_le_bytes([body[20], body[21], body[22], body[23]]),
            config_token: u32::from_le_bytes([body[28], body[29], body[30], body[31]]),
            next_token: u32::from_le_bytes([body[32], body[33], body[34], body[35]]),
            activation_at: u32::from_le_bytes([body[36], body[37], body[38], body[39]]),
            transition_state: u32::from_le_bytes([body[40], body[41], body[42], body[43]]),
            transition_value: u32::from_le_bytes([body[44], body[45], body[46], body[47]]),
        })
    }

    /// Encode a `sync.beacon` body (48 bytes = 12 × u32).
    pub fn encode_body(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < 48 {
            return None;
        }
        out[0..48].fill(0);
        out[0..4].copy_from_slice(&self.sample_time.to_le_bytes());
        out[16..20].copy_from_slice(&self.sample_rate.to_le_bytes());
        out[20..24].copy_from_slice(&self.sticky.to_le_bytes());
        out[28..32].copy_from_slice(&self.config_token.to_le_bytes());
        out[32..36].copy_from_slice(&self.next_token.to_le_bytes());
        let act_at = if self.next_token == 0 && self.activation_at == 0 {
            1
        } else {
            self.activation_at
        };
        out[36..40].copy_from_slice(&act_at.to_le_bytes());
        out[40..44].copy_from_slice(&self.transition_state.to_le_bytes());
        out[44..48].copy_from_slice(&self.transition_value.to_le_bytes());
        Some(48)
    }
}

/// Decoded `device.presence` (`svc 0, op 0x06`) reply body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresenceReply<'a> {
    pub status: u32,
    pub assigned: bool,
    pub name: &'a [u8],
}

impl<'a> PresenceReply<'a> {
    /// Returns the UTF-8 device name trimmed of trailing NUL bytes, if valid UTF-8.
    pub fn name_str(&self) -> Option<&'a str> {
        let mut end = self.name.len();
        while end > 0 && self.name[end - 1] == 0 {
            end -= 1;
        }
        core::str::from_utf8(&self.name[..end]).ok()
    }
}

/// Decode a `device.presence` (`svc 0, op 0x06`) reply body.
pub fn decode_presence_reply(body: &[u8]) -> Option<PresenceReply<'_>> {
    if body.len() < 12 {
        return None;
    }
    let status = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    let assigned = u32::from_le_bytes([body[4], body[5], body[6], body[7]]) != 0;
    let name_len = u32::from_le_bytes([body[8], body[9], body[10], body[11]]) as usize;
    let end = 12usize.checked_add(name_len)?;
    if end > body.len() {
        return None;
    }
    Some(PresenceReply {
        status,
        assigned,
        name: &body[12..end],
    })
}

/// Decoded `host.get_info` (`svc 7, op 0x10`) reply body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostInfoReply<'a> {
    pub status: u32,
    pub hostname: &'a [u8],
    pub version: &'a [u8],
}

impl<'a> HostInfoReply<'a> {
    pub fn hostname_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.hostname).ok()
    }

    pub fn version_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.version).ok()
    }
}

/// Decode a `host.get_info` (`svc 7, op 0x10`) reply body.
pub fn decode_host_info_reply(body: &[u8]) -> Option<HostInfoReply<'_>> {
    if body.len() < 8 {
        return None;
    }
    let status = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    let count = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
    if count < 2 {
        return None;
    }
    let mut off = 8usize;
    let host_len = usize::from(*body.get(off)?);
    off += 1;
    let host_end = off.checked_add(host_len)?;
    let hostname = body.get(off..host_end)?;
    off = host_end;

    let ver_len = usize::from(*body.get(off)?);
    off += 1;
    let ver_end = off.checked_add(ver_len)?;
    let version = body.get(off..ver_end)?;

    Some(HostInfoReply {
        status,
        hostname,
        version,
    })
}

/// Decoded `stream.set_config` (`svc 1, op 0x1e`) reply header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetConfigReplyHeader {
    pub status: u32,
    pub version: u32,
    pub token: u32,
    pub tx_count: u16,
    pub rx_count: u16,
}

/// Decode a `stream.set_config` (`svc 1, op 0x1e`) reply body header.
pub fn decode_set_config_reply(body: &[u8]) -> Option<SetConfigReplyHeader> {
    if body.len() < 16 {
        return None;
    }
    Some(SetConfigReplyHeader {
        status: u32::from_le_bytes([body[0], body[1], body[2], body[3]]),
        version: u32::from_le_bytes([body[4], body[5], body[6], body[7]]),
        token: u32::from_le_bytes([body[8], body[9], body[10], body[11]]),
        tx_count: u16::from_le_bytes([body[12], body[13]]),
        rx_count: u16::from_le_bytes([body[14], body[15]]),
    })
}

/// Decoded entry from a `stream.get_rx_table` (`svc 1, op 0x14`) reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxTableEntry {
    pub stream_id: u16,
    pub src_mac: Mac,
    pub fpp: u16,
    pub latency_samples: u16,
    pub channel_count: u16,
    pub channels: [u16; MAX_STREAM_CHANNELS],
}

impl RxTableEntry {
    pub const EMPTY: Self = Self {
        stream_id: 0,
        src_mac: Mac::ZERO,
        fpp: 0,
        latency_samples: 0,
        channel_count: 0,
        channels: [0; MAX_STREAM_CHANNELS],
    };

    pub fn channels(&self) -> &[u16] {
        &self.channels[..usize::from(self.channel_count).min(MAX_STREAM_CHANNELS)]
    }
}

/// Header fields of a `stream.get_rx_table` (`svc 1, op 0x14`) reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxTableReplyHeader {
    pub status: u32,
    pub token: u32,
    pub controller_guid: [u8; 16],
    pub returned: u16,
    pub total_listed: u16,
}

/// Decode a `stream.get_rx_table` (`svc 1, op 0x14`) reply body into `out`.
///
/// Returns the parsed header and the number of entries written into `out`.
pub fn decode_rx_table_reply(
    body: &[u8],
    out: &mut [RxTableEntry],
) -> Result<(RxTableReplyHeader, usize), ProtoError> {
    if body.len() < 32 {
        return Err(ProtoError::TooShort);
    }
    let status = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    let token = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
    let mut controller_guid = [0u8; 16];
    controller_guid.copy_from_slice(&body[8..24]);
    let returned = u16::from_le_bytes([body[28], body[29]]);
    let total_listed = u16::from_le_bytes([body[30], body[31]]);

    let header = RxTableReplyHeader {
        status,
        token,
        controller_guid,
        returned,
        total_listed,
    };

    let want = usize::from(returned);
    if want > out.len() {
        return Err(ProtoError::TooManyRxStreams);
    }

    let mut off = 32usize;
    for i in 0..want {
        if off + 16 > body.len() {
            return Err(ProtoError::TooShort);
        }
        let stream_id = u16::from_le_bytes([body[off], body[off + 1]]);
        let src_mac = Mac([
            body[off + 2],
            body[off + 3],
            body[off + 4],
            body[off + 5],
            body[off + 6],
            body[off + 7],
        ]);
        let fpp = u16::from_le_bytes([body[off + 8], body[off + 9]]);
        let latency_samples = u16::from_le_bytes([body[off + 10], body[off + 11]]);
        let channel_count = u16::from_le_bytes([body[off + 12], body[off + 13]]);
        let ch_cnt = usize::from(channel_count);
        if ch_cnt > MAX_STREAM_CHANNELS {
            return Err(ProtoError::TooManyChannels);
        }
        let entry_raw = 16 + ch_cnt * 2;
        let entry_len = pad4_len(entry_raw);
        if off + entry_len > body.len() {
            return Err(ProtoError::TooShort);
        }
        let mut entry = RxTableEntry {
            stream_id,
            src_mac,
            fpp,
            latency_samples,
            channel_count,
            channels: [0; MAX_STREAM_CHANNELS],
        };
        let mut coff = off + 16;
        for c in 0..ch_cnt {
            entry.channels[c] = u16::from_le_bytes([body[coff], body[coff + 1]]);
            coff += 2;
        }
        out[i] = entry;
        off += entry_len;
    }

    Ok((header, want))
}

#[cfg(test)]
mod reply_decode_tests {
    use super::*;

    #[test]
    fn roundtrip_host_info_and_presence_reply() {
        let mut buf = [0u8; 128];
        let n = encode_host_info(b"WIN-STUDIO", b"17.3.52.137", &mut buf).unwrap();
        let hi = decode_host_info_reply(&buf[..n]).unwrap();
        assert_eq!(hi.status, STATUS_OK);
        assert_eq!(hi.hostname_str(), Some("WIN-STUDIO"));
        assert_eq!(hi.version_str(), Some("17.3.52.137"));

        let mut pbuf = [0u8; 64];
        pbuf[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
        pbuf[4..8].copy_from_slice(&1u32.to_le_bytes());
        pbuf[8..12].copy_from_slice(&9u32.to_le_bytes());
        pbuf[12..21].copy_from_slice(b"SG driver");
        let pr = decode_presence_reply(&pbuf[..24]).unwrap();
        assert_eq!(pr.status, STATUS_OK);
        assert!(pr.assigned);
        assert_eq!(pr.name_str(), Some("SG driver"));
    }

    #[test]
    fn roundtrip_rx_table_and_set_config_reply() {
        let mut cfg = StreamConfig::empty();
        cfg.version = 1;
        cfg.token = 0x1234_5678;
        cfg.rx_count = 1;
        cfg.rx[0] = RxStreamCfg {
            src_mac: Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x04]),
            stream_id: 2,
            flags: 0x0380,
            fpp: 32,
            latency_samples: 32,
            channel_count: 3,
            map: {
                let mut m = [RxMapPair {
                    stream_ch: 0,
                    local_ch: 0,
                }; MAX_STREAM_CHANNELS];
                m[0] = RxMapPair {
                    stream_ch: 0,
                    local_ch: 10,
                };
                m[1] = RxMapPair {
                    stream_ch: 1,
                    local_ch: 11,
                };
                m[2] = RxMapPair {
                    stream_ch: 2,
                    local_ch: 12,
                };
                m
            },
        };

        let mut buf = [0u8; 512];
        let n = encode_rx_table_reply(&cfg, 0, 16, &mut buf).unwrap();
        let mut entries = [RxTableEntry::EMPTY; 4];
        let (hdr, count) = decode_rx_table_reply(&buf[..n], &mut entries).unwrap();
        assert_eq!(hdr.status, STATUS_OK);
        assert_eq!(hdr.token, 0x1234_5678);
        assert_eq!(count, 1);
        assert_eq!(entries[0].stream_id, 2);
        assert_eq!(entries[0].src_mac, Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x04]));
        assert_eq!(entries[0].fpp, 32);
        assert_eq!(entries[0].channels(), &[10, 11, 12]);

        let mut sbuf = [0u8; 64];
        let sn = encode_set_config_reply(1, 0x1234_5678, 0, 1, &mut sbuf).unwrap();
        let sh = decode_set_config_reply(&sbuf[..sn]).unwrap();
        assert_eq!(sh.status, STATUS_OK);
        assert_eq!(sh.token, 0x1234_5678);
        assert_eq!(sh.rx_count, 1);
    }
}
