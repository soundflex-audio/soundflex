//! Unified runtime-configurable SoundGrid node (`SoftwareDriver` + `HardwareIo`).
//!
//! A single binary/firmware image switches between `SG driver` (`SoftwareDriver`) and
//! SoundGrid Hardware I/O (`DiGiGrid D`, `IOC`, `DiGiCo SD IO 64CH`, or runtime-populated
//! multi-channel digital/preamp bridge profiles) purely from runtime [`NodeProfile`] data
//! (e.g. Flash/NVS or CLI), without stack allocation
//! of the ~15 KB state machine.

use crate::clock::{
    decode_clock_master_cmd, decode_sync_03_body, encode_clock_status_reply_ex,
    encode_sync_03_payload_with_cookie, encode_sync_beacon_payload, encode_sync_unicast_payload,
    samples_to_us, scale_lead_samples, signed_samples_to_us, ClockEngine, ClockEvent, ClockId,
    DEFAULT_ACTIVATE_LEAD_48K, DEFAULT_CLOCK_SWITCH_LEAD_48K, DEFAULT_SLAVE_START_LEAD_48K,
    DEFAULT_SYNC_INTERVAL_US,
};
use crate::control::{
    align_up_512, encode_activate_config_reply, encode_firmware_version, encode_host_info,
    encode_list_services, encode_rx_status_reply_with_default, encode_rx_table_reply_with_mode_for,
    encode_set_config_reply, encode_set_config_reply_hw_for, encode_stream_caps,
    encode_svc16_op30_reply, encode_tx_table_reply_opt_for,
    FirmwareProfile, ProtoError, RxTableMode, StreamCapsProfile, StreamConfig,
};
use crate::device::SoundGridDevice;
use crate::driver::DriverIdentity;
use crate::eth::{encode_eth_frame, EthFrame, Mac};
use crate::header::{
    CommonHeader, DRIVER_PRESENCE_NAME, DRIVER_SERVICES, HEADER_LEN, OP_CLOCK_ANNOUNCE_MASTER,
    OP_CLOCK_GET_STATUS, OP_CLOCK_OP10, OP_CLOCK_PROPERTY, OP_CLOCK_SET_MASTER, OP_DEV_CLAIM,
    OP_DEV_LED_SET, OP_DEV_LIST_SERVICES, OP_DEV_PRESENCE, OP_DEV_RELEASE, OP_DISC_OP01,
    OP_DISC_OP03, OP_DISC_PING, OP_FW_GET_VERSION, OP_HOST_GET_INFO, OP_HOST_POLL,
    OP_HOST_SET_CHANNELS, OP_LOGGER_GET_DESC, OP_LOGGER_LISTENER_ADD, OP_LOGGER_LISTENER_DEL,
    OP_MIDI_GET, OP_MIDI_GET_DESC, OP_MIDI_REGISTER, OP_MIDI_UNREGISTER, OP_STREAM_ACTIVATE_CONFIG,
    OP_STREAM_GET_CAPS, OP_STREAM_GET_RX_STATUS, OP_STREAM_GET_RX_TABLE, OP_STREAM_GET_TX_TABLE,
    OP_STREAM_SET_CONFIG, OP_SYNC_03, OP_SYNC_BEACON, OP_SYNC_OP04, OP_SYNC_UNICAST, PROTO_VERSION,
    STATUS_CLAIMED, STATUS_NOT_OWNER, STATUS_OK, STATUS_SAME_CONFIG, STATUS_TUNNEL_UNKNOWN_CLIENT,
    SVC_CLOCK, SVC_DEV, SVC_DISC,
    SVC_FW, SVC_HOST, SVC_LOGGER, SVC_MIDI, SVC_STREAM, SVC_SYNC, SVC_VER_DISC,
};
use crate::tunnel::{
    FpgaTunnelSpec, IoControlBackend, IoControlCommand, NoopIoControl, TunnelRequest, TunnelResult,
};

pub const MAX_PRESENCE_NAME_LEN: usize = 32;
pub const MAX_SERVICES: usize = 12;

const DEDUP_SLOTS: usize = 32;
const PRESENCE_SEQ_SLOTS: usize = 8;
const SCRATCH_REPLY_LEN: usize = 1500;
const HW_RX_STATUS_DEFAULT_OFFSET: i32 = 8;
const DEFAULT_INITIAL_LOCAL_ST: u32 = 0x00d0_0000;

const fn copy_presence_name(src: &[u8]) -> ([u8; MAX_PRESENCE_NAME_LEN], usize) {
    let mut buf = [0u8; MAX_PRESENCE_NAME_LEN];
    let len = if src.len() < MAX_PRESENCE_NAME_LEN {
        src.len()
    } else {
        MAX_PRESENCE_NAME_LEN
    };
    let mut i = 0;
    while i < len {
        buf[i] = src[i];
        i += 1;
    }
    (buf, len)
}

const fn copy_services(src: &[u16]) -> ([u16; MAX_SERVICES], usize) {
    let mut buf = [0u16; MAX_SERVICES];
    let len = if src.len() < MAX_SERVICES {
        src.len()
    } else {
        MAX_SERVICES
    };
    let mut i = 0;
    while i < len {
        buf[i] = src[i];
        i += 1;
    }
    (buf, len)
}

/// Runtime wire profile for any SoundGrid Hardware I/O box.
///
/// Flat, fixed-size, `Copy`, and `const`-constructible so embedded firmware and
/// `soundflex-devices` hardware definitions can build it with zero heap allocation.
///
/// Channel direction follows SoundGrid wire semantics unambiguously:
/// - `rx_channels`: channels received by the device from SoundGrid (physical outputs).
/// - `tx_channels`: channels transmitted by the device to SoundGrid (physical inputs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardwareProfile {
    pub mac: Mac,
    presence_name: [u8; MAX_PRESENCE_NAME_LEN],
    presence_name_len: usize,
    pub services: [u16; MAX_SERVICES],
    pub service_count: usize,
    pub firmware: FirmwareProfile,
    pub caps: StreamCapsProfile,
    /// Default device RX channels (network -> device, i.e. physical outputs).
    pub rx_channels: u16,
    /// Default device TX channels (device -> network, i.e. physical inputs).
    pub tx_channels: u16,
    pub own_clock_class: u8,
    pub own_clock_prio: u8,
    /// When `false`, refuses master promotion (`clock.set_master(us)` / `clock.announce_master(us)` -> `0x27`).
    pub allow_master: bool,
    /// Optional 802.1Q VLAN TCI for `sync.beacon` and `sync.unicast` (`Some(0xE000)` on DiGiGrid D).
    pub sync_vlan_tci: Option<u16>,
    /// Built-in data-driven Waves FPGA tunnel endpoint (`flags=1` version, optional `flags=6` fallback echo).
    pub fpga_tunnel: Option<FpgaTunnelSpec>,
    /// Master `stream.activate_config` lead in samples at 48 kHz (aligned up to 512).
    pub activate_lead_48k: u32,
    /// Master `clock.set_master` switch lead in samples at 48 kHz (aligned up to 512).
    pub clock_switch_lead_48k: u32,
    /// Slave TX start lead after `stream.set_config` in samples at 48 kHz (aligned up to 512).
    pub slave_start_lead_48k: u32,
    /// Interval between slave `sync.unicast` exchanges during a 10-round sync (`100_000` us = 10 Hz).
    pub sync_interval_us: u64,
    /// Non-zero initial free-running sample counter at boot.
    pub initial_local_st: u32,
    /// Unicast control duplicate suppression window in microseconds (`0` disables dedup on non-echoing embedded Ethernet MACs).
    pub dedup_window_us: u64,
}

impl HardwareProfile {
    /// Construct a vendor-agnostic [`HardwareProfile`] from explicit SoundGrid wire fields.
    pub const fn new(
        mac: Mac,
        presence_name: &[u8],
        services: &[u16],
        firmware: FirmwareProfile,
        caps: StreamCapsProfile,
        rx_channels: u16,
        tx_channels: u16,
    ) -> Self {
        let (presence_name, presence_name_len) = copy_presence_name(presence_name);
        let (services, service_count) = copy_services(services);
        Self {
            mac,
            presence_name,
            presence_name_len,
            services,
            service_count,
            firmware,
            caps,
            rx_channels,
            tx_channels,
            own_clock_class: 1,
            own_clock_prio: 2,
            allow_master: true,
            sync_vlan_tci: None,
            fpga_tunnel: None,
            activate_lead_48k: DEFAULT_ACTIVATE_LEAD_48K,
            clock_switch_lead_48k: DEFAULT_SLAVE_START_LEAD_48K,
            slave_start_lead_48k: DEFAULT_SLAVE_START_LEAD_48K,
            sync_interval_us: DEFAULT_SYNC_INTERVAL_US,
            initial_local_st: DEFAULT_INITIAL_LOCAL_ST,
            dedup_window_us: 5_000,
        }
    }

    pub const fn with_fpga_tunnel(mut self, tunnel: FpgaTunnelSpec) -> Self {
        self.fpga_tunnel = Some(tunnel);
        self
    }

    pub const fn with_sync_vlan(mut self, vlan_tci: Option<u16>) -> Self {
        self.sync_vlan_tci = vlan_tci;
        self
    }

    pub const fn with_clock_priority(mut self, class: u8, prio: u8) -> Self {
        self.own_clock_class = class;
        self.own_clock_prio = prio;
        self
    }

    pub const fn with_clock_switch_lead_48k(mut self, lead: u32) -> Self {
        self.clock_switch_lead_48k = lead;
        self
    }

    pub fn presence_name_bytes(&self) -> &[u8] {
        &self.presence_name[..self.presence_name_len.min(MAX_PRESENCE_NAME_LEN)]
    }

    pub fn set_presence_name(&mut self, name: &str) -> bool {
        let b = name.as_bytes();
        if b.is_empty() || b.len() > MAX_PRESENCE_NAME_LEN {
            return false;
        }
        self.presence_name = [0u8; MAX_PRESENCE_NAME_LEN];
        self.presence_name[..b.len()].copy_from_slice(b);
        self.presence_name_len = b.len();
        true
    }

    pub fn active_services(&self) -> &[u16] {
        &self.services[..self.service_count.min(MAX_SERVICES)]
    }

    pub fn has_service(&self, svc: u16) -> bool {
        let count = self.service_count.min(MAX_SERVICES);
        let mut i = 0;
        while i < count {
            if self.services[i] == svc {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// Wire identity of a SoundGrid node: either a software `SG driver` or a SoundGrid Hardware I/O box.
#[derive(Clone, Debug)]
pub enum NodeProfile {
    SoftwareDriver(DriverIdentity),
    HardwareIo(HardwareProfile),
}

impl NodeProfile {
    pub const fn software_driver(id: DriverIdentity) -> Self {
        Self::SoftwareDriver(id)
    }

    pub const fn hardware_io(hw: HardwareProfile) -> Self {
        Self::HardwareIo(hw)
    }

    pub const fn mac(&self) -> Mac {
        match self {
            Self::SoftwareDriver(id) => id.mac,
            Self::HardwareIo(hw) => hw.mac,
        }
    }

    pub const fn is_hardware_io(&self) -> bool {
        matches!(self, Self::HardwareIo(_))
    }

    pub const fn is_software_driver(&self) -> bool {
        matches!(self, Self::SoftwareDriver(_))
    }

    pub const fn dedup_window_us(&self) -> u64 {
        match self {
            Self::SoftwareDriver(id) => id.dedup_window_us,
            Self::HardwareIo(hw) => hw.dedup_window_us,
        }
    }

    pub const fn rx_channels(&self) -> u16 {
        match self {
            Self::SoftwareDriver(id) => id.initial_channels,
            Self::HardwareIo(hw) => hw.rx_channels,
        }
    }

    pub const fn tx_channels(&self) -> u16 {
        match self {
            Self::SoftwareDriver(id) => id.initial_channels,
            Self::HardwareIo(hw) => hw.tx_channels,
        }
    }

    pub const fn channel_width(&self) -> usize {
        let rx = self.rx_channels();
        let tx = self.tx_channels();
        if rx >= tx {
            rx as usize
        } else {
            tx as usize
        }
    }

    pub fn display_name_bytes(&self) -> &[u8] {
        match self {
            Self::SoftwareDriver(id) => id.hostname_bytes(),
            Self::HardwareIo(hw) => hw.presence_name_bytes(),
        }
    }

    pub const fn display_label(&self) -> NodeProfileDisplay<'_> {
        NodeProfileDisplay(self)
    }
}

/// Zero-allocation `core::fmt::Display` formatter for [`NodeProfile`].
#[derive(Clone, Copy, Debug)]
pub struct NodeProfileDisplay<'a>(&'a NodeProfile);

impl core::fmt::Display for NodeProfileDisplay<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            NodeProfile::SoftwareDriver(id) => {
                let name = core::str::from_utf8(id.hostname_bytes()).unwrap_or("driver");
                write!(
                    f,
                    "driver ({} {}x{})",
                    name, id.initial_channels, id.initial_channels
                )
            }
            NodeProfile::HardwareIo(hw) => {
                let name = core::str::from_utf8(hw.presence_name_bytes()).unwrap_or("hw-io");
                write!(
                    f,
                    "hw-io ({} v={}:{} rx={} tx={})",
                    name,
                    hw.firmware.vendor_id(),
                    hw.firmware.model_id(),
                    hw.rx_channels,
                    hw.tx_channels
                )
            }
        }
    }
}

/// Outgoing SoundGrid payload emitted by [`NodeCore::handle_frame`] or [`NodeCore::tick`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxFrame<'a> {
    pub dst: Mac,
    pub vlan_tci: Option<u16>,
    pub payload: &'a [u8],
}

impl<'a> TxFrame<'a> {
    /// Wrap this SoundGrid payload into a padded Layer-2 Ethernet II frame (optionally 802.1Q tagged).
    pub fn encode_eth(&self, src: Mac, out: &mut [u8]) -> Option<usize> {
        encode_eth_frame(src, self.dst, self.vlan_tci, self.payload, out)
    }
}

/// Events emitted by [`NodeCore`] on control-plane or clock state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeEvent {
    Claimed {
        controller: Mac,
    },
    ClaimRejected {
        requester: Mac,
        owner: Mac,
    },
    Released {
        controller: Mac,
    },
    DeviceStateChanged {
        state: u32,
    },
    ChannelsChanged {
        in_ch: u16,
        out_ch: u16,
    },
    ConfigUpdated {
        token: u32,
        sample_rate: u32,
        tx_count: u16,
        rx_count: u16,
    },
    ConfigActivated {
        token: u32,
        activation_sample_time: u32,
    },
    ConfigRunning {
        token: u32,
    },
    ConfigParseFailed {
        err: ProtoError,
    },
    Clock(ClockEvent),
    UnhandledOp {
        src: Mac,
        svc: u16,
        op: u8,
    },
}

#[derive(Clone, Copy, Default)]
struct DedupEntry {
    valid: bool,
    src: Mac,
    dst: Mac,
    len: u16,
    hash: u64,
    ts_us: u64,
}

#[derive(Clone, Copy, Default)]
struct PresenceSeqEntry {
    valid: bool,
    src: Mac,
    seq: u32,
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

const fn is_hw_owner_only(svc: u16, op: u8) -> bool {
    matches!(
        (svc, op),
        (SVC_DEV, OP_DEV_LED_SET)
            | (SVC_STREAM, OP_STREAM_GET_RX_TABLE)
            | (SVC_STREAM, OP_STREAM_GET_RX_STATUS)
            | (SVC_STREAM, OP_STREAM_GET_TX_TABLE)
            | (SVC_STREAM, OP_STREAM_ACTIVATE_CONFIG)
            | (SVC_STREAM, OP_STREAM_SET_CONFIG)
            | (SVC_CLOCK, OP_CLOCK_ANNOUNCE_MASTER)
            | (SVC_CLOCK, OP_CLOCK_GET_STATUS)
            | (SVC_CLOCK, OP_CLOCK_SET_MASTER)
    )
}

/// Full-protocol `no_std`, zero-allocation SoundGrid control + clock + sync node.
///
/// Supports stack-safe initialization for FreeRTOS tasks (4–8 KB stacks):
/// place in a `static` via [`NodeCore::new_unconfigured`] (`const fn`) and call
/// [`NodeCore::init_in_place`] at boot with the runtime [`NodeProfile`].
pub type NodeCore = ProtocolNode<StreamConfig>;

/// Single-frame indexed storage. Opting into the feature never changes [`NodeCore`].
#[cfg(feature = "compact")]
pub type CompactNodeCore = ProtocolNode<crate::control::CompactConfig>;

/// Shared protocol engine. Construct it through one of the storage-specific aliases.
pub struct ProtocolNode<C> {
    profile: NodeProfile,
    owner: Option<Mac>,
    in_ch: u16,
    out_ch: u16,
    has_config: bool,
    config: C,
    token: u32,
    activated: u32,
    running: u32,
    pending: Option<(u32, u64)>,
    activation: Option<(u32, u32)>,
    activation_seq: u64,
    net_token: Option<u32>,
    net_start: Option<(u32, u32)>,
    clock: ClockEngine,
    presence_replies: u64,
    presence_seqs: [PresenceSeqEntry; PRESENCE_SEQ_SLOTS],
    presence_seq_cursor: usize,
    dedup: [DedupEntry; DEDUP_SLOTS],
    dedup_cursor: usize,
    reply_buf: [u8; SCRATCH_REPLY_LEN],
}

#[allow(private_bounds)]
impl<C: crate::control::ConfigStorage> ProtocolNode<C> {
    /// Construct an unconfigured `NodeCore` in `const` context (e.g. inside a `static`) without
    /// ever constructing the ~15 KB struct on a task stack. Call [`Self::init_in_place`] before use.
    pub const fn new_unconfigured() -> Self {
        Self {
            profile: NodeProfile::SoftwareDriver(DriverIdentity::empty_const()),
            owner: None,
            in_ch: 0,
            out_ch: 0,
            has_config: false,
            config: C::EMPTY,
            token: 0,
            activated: 0,
            running: 0,
            pending: None,
            activation: None,
            activation_seq: 0,
            net_token: None,
            net_start: None,
            clock: ClockEngine::new_const(),
            presence_replies: 0,
            presence_seqs: [PresenceSeqEntry {
                valid: false,
                src: Mac::ZERO,
                seq: 0,
            }; PRESENCE_SEQ_SLOTS],
            presence_seq_cursor: 0,
            dedup: [DedupEntry {
                valid: false,
                src: Mac::ZERO,
                dst: Mac::ZERO,
                len: 0,
                hash: 0,
                ts_us: 0,
            }; DEDUP_SLOTS],
            dedup_cursor: 0,
            reply_buf: [0u8; SCRATCH_REPLY_LEN],
        }
    }

    /// Initialize or reconfigure this node in-place from a runtime [`NodeProfile`].
    ///
    /// Never allocates or moves a `NodeCore` or `StreamConfig` by value on the caller's stack.
    pub fn init_in_place(&mut self, profile: NodeProfile, now_us: u64) {
        self.owner = None;
        self.has_config = false;
        self.config.clear();
        self.token = 0;
        self.activated = 0;
        self.running = 0;
        self.pending = None;
        self.activation = None;
        self.activation_seq = 0;
        self.net_token = None;
        self.net_start = None;
        self.presence_replies = 0;
        for slot in &mut self.presence_seqs {
            slot.valid = false;
        }
        self.presence_seq_cursor = 0;
        for slot in &mut self.dedup {
            slot.valid = false;
        }
        self.dedup_cursor = 0;

        match &profile {
            NodeProfile::SoftwareDriver(id) => {
                self.in_ch = id.initial_channels;
                self.out_ch = id.initial_channels;
                self.clock.reset_in_place(
                    now_us,
                    DEFAULT_INITIAL_LOCAL_ST,
                    DEFAULT_SYNC_INTERVAL_US,
                    DEFAULT_CLOCK_SWITCH_LEAD_48K,
                );
            }
            NodeProfile::HardwareIo(hw) => {
                self.in_ch = hw.rx_channels;
                self.out_ch = hw.tx_channels;
                self.clock.reset_in_place(
                    now_us,
                    hw.initial_local_st,
                    hw.sync_interval_us,
                    hw.clock_switch_lead_48k,
                );
            }
        }
        self.profile = profile;
    }

    /// Initialize or reconfigure this node in-place from any [`SoundGridDevice`].
    pub fn use_device<D: SoundGridDevice>(&mut self, device: &D, now_us: u64) {
        self.init_in_place(device.profile(), now_us);
    }

    /// Convenience constructor for host environments with large stacks.
    /// Embedded callers on small FreeRTOS stacks should use [`Self::new_unconfigured`] + [`Self::init_in_place`].
    pub fn new(profile: NodeProfile, now_us: u64) -> Self {
        let mut node = Self::new_unconfigured();
        node.init_in_place(profile, now_us);
        node
    }

    /// Convenience constructor simulating any [`SoundGridDevice`] (e.g. `NodeCore::simulate(&devices::tactus::stage(mac), 0)`).
    pub fn simulate<D: SoundGridDevice>(device: &D, now_us: u64) -> Self {
        Self::new(device.profile(), now_us)
    }

    pub const fn profile(&self) -> &NodeProfile {
        &self.profile
    }

    pub const fn mac(&self) -> Mac {
        self.profile.mac()
    }

    pub const fn owner(&self) -> Option<Mac> {
        self.owner
    }

    pub const fn channels(&self) -> (u16, u16) {
        (self.in_ch, self.out_ch)
    }

    pub fn active_config(&self) -> Option<&C> {
        if self.has_config {
            Some(&self.config)
        } else {
            None
        }
    }

    pub const fn config_token(&self) -> u32 {
        self.token
    }

    pub const fn activated_token(&self) -> u32 {
        self.activated
    }

    pub const fn running_token(&self) -> u32 {
        self.running
    }

    /// `(token, activation_sample_time)` for the audio datapath.
    pub const fn activation(&self) -> Option<(u32, u32)> {
        self.activation
    }

    pub(crate) const fn activation_seq(&self) -> u64 {
        self.activation_seq
    }

    #[inline]
    fn set_activation(&mut self, token: u32, start_st: u32) {
        self.activation = Some((token, start_st));
        self.activation_seq = self.activation_seq.wrapping_add(1);
    }

    pub const fn presence_replies(&self) -> u64 {
        self.presence_replies
    }

    pub const fn clock(&self) -> &ClockEngine {
        &self.clock
    }

    pub fn clock_mut(&mut self) -> &mut ClockEngine {
        &mut self.clock
    }

    pub const fn clock_master(&self) -> Option<ClockId> {
        self.clock.master()
    }

    pub const fn is_clock_master(&self) -> bool {
        self.clock.is_master()
    }

    pub const fn is_clock_locked(&self) -> bool {
        self.clock.is_locked()
    }

    pub const fn sample_rate(&self) -> u32 {
        self.clock.sample_rate()
    }

    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    pub fn sample_time_now(&self, now_us: u64) -> u32 {
        self.clock.now_st(now_us)
    }

    /// Current recovered network master sample time, if locked or passively observing beacons.
    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    pub fn recovered_sample_time(&self, now_us: u64) -> Option<u32> {
        self.clock.recovered_master_st(now_us)
    }

    /// Passively feed a master `clock-only` RX packet timestamp into clock recovery.
    pub fn observe_clock_stream(&mut self, now_us: u64, sample_time: u32, sample_rate: u32) {
        self.clock
            .observe_clock_stream(now_us, sample_time, sample_rate);
    }

    fn is_duplicate_presence(&mut self, src: Mac, seq: u32) -> bool {
        for slot in &mut self.presence_seqs {
            if slot.valid && slot.src == src {
                if slot.seq == seq {
                    return true;
                }
                slot.seq = seq;
                return false;
            }
        }
        self.presence_seqs[self.presence_seq_cursor] = PresenceSeqEntry {
            valid: true,
            src,
            seq,
        };
        self.presence_seq_cursor = (self.presence_seq_cursor + 1) % PRESENCE_SEQ_SLOTS;
        false
    }

    fn is_duplicate_unicast(&mut self, src: Mac, dst: Mac, payload: &[u8], now_us: u64) -> bool {
        let win = self.profile.dedup_window_us();
        if win == 0 {
            return false;
        }
        let hash = fnv1a_64(payload);
        let len = payload.len().min(u16::MAX as usize) as u16;
        for slot in &mut self.dedup {
            if slot.valid
                && slot.src == src
                && slot.dst == dst
                && slot.len == len
                && slot.hash == hash
            {
                let age = now_us.saturating_sub(slot.ts_us);
                slot.ts_us = now_us;
                return age < win;
            }
        }
        self.dedup[self.dedup_cursor] = DedupEntry {
            valid: true,
            src,
            dst,
            len,
            hash,
            ts_us: now_us,
        };
        self.dedup_cursor = (self.dedup_cursor + 1) % DEDUP_SLOTS;
        false
    }

    fn emit_simple_reply<F: FnMut(TxFrame<'_>)>(
        &mut self,
        dst: Mac,
        req: &CommonHeader,
        cookie_b_override: Option<u32>,
        body: &[u8],
        emit: &mut F,
    ) {
        let total = HEADER_LEN + body.len();
        if total > self.reply_buf.len() {
            return;
        }
        let rep = req.make_reply(cookie_b_override);
        let _ = rep.encode(&mut self.reply_buf[..HEADER_LEN]);
        self.reply_buf[HEADER_LEN..total].copy_from_slice(body);
        emit(TxFrame {
            dst,
            vlan_tci: None,
            payload: &self.reply_buf[..total],
        });
    }

    fn advance_running_token(&mut self, now_us: u64) -> Option<u32> {
        let mut became = None;
        if let Some((tok, start_us)) = self.pending {
            if now_us >= start_us {
                self.running = tok;
                self.pending = None;
                if self.activation.map(|(t, _)| t) != Some(tok) {
                    self.set_activation(tok, self.clock.now_st(now_us));
                }
                became = Some(tok);
            }
        }
        if !self.clock.is_master()
            && self.token != self.running
            && self.net_token == Some(self.token)
            && self.pending.is_none()
            && self.clock.is_locked()
        {
            let st = self.clock.now_st(now_us);
            let net_start = match self.net_start {
                Some((t, start_st)) if t == self.token => Some(start_st),
                _ => None,
            };
            let ready = match net_start {
                None => true,
                Some(start_st) => st.wrapping_sub(start_st) < 0x8000_0000,
            };
            if ready {
                self.running = self.token;
                self.set_activation(self.token, net_start.unwrap_or(st));
                became = Some(self.token);
            }
        }
        became
    }

    /// Periodic tick for Hardware I/O clock/sync state machine and config activation transitions.
    ///
    /// Call periodically (e.g. every 5–10 ms):
    /// - As Master: emits 10 Hz `sync.beacon` (with configured VLAN TCI) and advances switch/activation states.
    /// - As Slave: drives the 10-exchange `sync.unicast` round and emits [`ClockEvent::MasterLost`] if beacons stop.
    pub fn tick<F>(&mut self, now_us: u64, mut emit: F) -> Option<NodeEvent>
    where
        F: FnMut(TxFrame<'_>),
    {
        let sync_vlan_tci = match &self.profile {
            NodeProfile::SoftwareDriver(_) => return None,
            NodeProfile::HardwareIo(hw) => hw.sync_vlan_tci,
        };

        let became_running = self.advance_running_token(now_us);

        if self.clock.is_master() {
            let pending_act = match (self.pending, self.activation) {
                (Some((ptok, _)), Some((atok, at))) if ptok == atok => Some((atok, at)),
                _ => None,
            };
            if let Some(beacon) =
                self.clock
                    .tick_master_with_activation(now_us, self.running, pending_act)
            {
                if let Some(len) = encode_sync_beacon_payload(&beacon, &mut self.reply_buf) {
                    emit(TxFrame {
                        dst: Mac::BROADCAST,
                        vlan_tci: sync_vlan_tci,
                        payload: &self.reply_buf[..len],
                    });
                }
            }
            return became_running.map(|token| NodeEvent::ConfigRunning { token });
        }

        let (unicast, clk_ev) = self.clock.tick_slave(now_us);
        if let Some((master_mac, t1)) = unicast {
            if let Some(len) = encode_sync_unicast_payload(t1, &mut self.reply_buf) {
                emit(TxFrame {
                    dst: master_mac,
                    vlan_tci: sync_vlan_tci,
                    payload: &self.reply_buf[..len],
                });
            }
        }
        if let Some(ev) = clk_ev {
            return Some(NodeEvent::Clock(ev));
        }
        became_running.map(|token| NodeEvent::ConfigRunning { token })
    }

    /// Return the next known clock or synchronization service deadline.
    pub fn next_deadline_us(&self, now_us: u64) -> Option<u64> {
        if self.profile.is_software_driver() {
            return None;
        }
        let clock = self.clock.next_deadline_us(now_us);
        let start = if let Some((_, us)) = self.pending {
            us.max(now_us)
        } else if !self.clock.is_master()
            && self.token != self.running
            && self.net_token == Some(self.token)
            && self.clock.is_locked()
        {
            match self.net_start {
                Some((tok, st)) if tok == self.token => self.clock.deadline_for_st(now_us, st),
                _ => now_us,
            }
        } else {
            return clock;
        };
        Some(clock.map_or(start, |t| t.min(start)))
    }

    /// Process one received SoundGrid Ethernet frame using built-in [`HardwareProfile::fpga_tunnel`].
    pub fn handle_frame<F>(
        &mut self,
        frame: &EthFrame<'_>,
        now_us: u64,
        emit: F,
    ) -> Option<NodeEvent>
    where
        F: FnMut(TxFrame<'_>),
    {
        let mut noop_io = NoopIoControl;
        self.handle_frame_inner(frame, now_us, None, &mut noop_io, emit)
    }

    /// Process one received SoundGrid Ethernet frame for a concrete [`SoundGridDevice`]
    /// (e.g. from `soundflex-devices`), translating control commands into [`IoControlBackend`].
    pub fn handle_frame_for<D, B, F>(
        &mut self,
        frame: &EthFrame<'_>,
        now_us: u64,
        device: &mut D,
        backend: &mut B,
        emit: F,
    ) -> Option<NodeEvent>
    where
        D: SoundGridDevice,
        B: IoControlBackend,
        F: FnMut(TxFrame<'_>),
    {
        self.handle_frame_inner(frame, now_us, Some(device), backend, emit)
    }

    pub(crate) fn handle_frame_dyn<F>(
        &mut self,
        frame: &EthFrame<'_>,
        now_us: u64,
        device: Option<&mut dyn SoundGridDevice>,
        backend: &mut dyn IoControlBackend,
        emit: F,
    ) -> Option<NodeEvent>
    where
        F: FnMut(TxFrame<'_>),
    {
        self.handle_frame_inner(frame, now_us, device, backend, emit)
    }

    fn handle_frame_inner<F>(
        &mut self,
        frame: &EthFrame<'_>,
        now_us: u64,
        mut device: Option<&mut dyn SoundGridDevice>,
        backend: &mut dyn IoControlBackend,
        mut emit: F,
    ) -> Option<NodeEvent>
    where
        F: FnMut(TxFrame<'_>),
    {
        let self_mac = self.mac();
        if frame.src == self_mac {
            return None;
        }
        let hdr = CommonHeader::decode(frame.payload)?;
        if hdr.is_reply() || hdr.is_audio() {
            return None;
        }
        let body = &frame.payload[HEADER_LEN..];

        // Service 9 peer & broadcast sync frames (9 -> 9)
        if hdr.src_port == SVC_SYNC && hdr.dst_port == SVC_SYNC {
            if !self.profile.is_hardware_io() {
                if hdr.opcode == OP_SYNC_BEACON
                    && self.has_config
                    && self.config.clock_master() != Mac::ZERO
                    && frame.src == self.config.clock_master()
                {
                    if let Some(beacon) = crate::control::SyncBeacon::decode_body(body) {
                        self.clock.observe_sync_beacon(now_us, &beacon);
                    }
                }
                return None;
            }
            match hdr.opcode {
                OP_SYNC_BEACON => {
                    if let Some(beacon) = crate::control::SyncBeacon::decode_body(body) {
                        if self.clock.on_sync_beacon(now_us, frame.src, &beacon) {
                            let beacon_act = if beacon.next_token != 0
                                && beacon.next_token == self.token
                                && beacon.activation_at != 1
                            {
                                Some((beacon.next_token, beacon.activation_at))
                            } else if beacon.transition_state == 5 {
                                self.pending
                                    .map(|(ptok, _)| (ptok, beacon.transition_value))
                            } else {
                                None
                            };

                            if let Some((ptok, at)) = beacon_act {
                                if self.running != ptok && self.activated != ptok {
                                    let dt_samples = at.wrapping_sub(beacon.sample_time) as i32;
                                    let dt_us = signed_samples_to_us(
                                        dt_samples,
                                        self.clock.sample_rate(),
                                    );
                                    let start_us = if dt_us >= 0 {
                                        now_us.saturating_add(dt_us as u64)
                                    } else {
                                        now_us.saturating_sub(dt_us.unsigned_abs())
                                    };
                                    if self.activation != Some((ptok, at)) {
                                        self.set_activation(ptok, at);
                                    }
                                    self.pending = Some((ptok, start_us));
                                }
                            } else if beacon.transition_state == 2 {
                                self.net_start =
                                    Some((beacon.config_token, beacon.transition_value));
                            } else if self.token != 0
                                && self.token != self.running
                                && beacon.config_token == self.token
                                && self.activation.map(|(t, _)| t) != Some(self.token)
                            {
                                // Master already switched to our pending token; catch up immediately.
                                self.pending = None;
                            } else if self.token != 0
                                && self.token != self.running
                                && beacon.config_token != 0
                                && beacon.config_token != self.token
                                && beacon.next_token == 0
                            {
                                // Master is still running the previous token and has not armed our
                                // token yet: defer fallback timer so we wait for its activation_at.
                                if let (NodeProfile::HardwareIo(hw), Some((ptok, _))) =
                                    (&self.profile, self.pending)
                                {
                                    if ptok == self.token
                                        && self.activated != ptok
                                        && self.activation.map(|(t, _)| t) != Some(ptok)
                                    {
                                        let rate = self.clock.sample_rate();
                                        let lead = scale_lead_samples(
                                            hw.slave_start_lead_48k,
                                            rate,
                                        );
                                        let dt_us = samples_to_us(lead, rate);
                                        self.pending = Some((ptok, now_us.saturating_add(dt_us)));
                                    }
                                }
                            }
                            self.net_token = Some(beacon.config_token);
                            if let Some(tok) = self.advance_running_token(now_us) {
                                return Some(NodeEvent::ConfigRunning { token: tok });
                            }
                        }
                    }
                }
                OP_SYNC_03 if frame.dst == self_mac => {
                    if let Some(s03) = decode_sync_03_body(body) {
                        if let Some(ev) = self.clock.on_sync_03(now_us, frame.src, &s03) {
                            return Some(NodeEvent::Clock(ev));
                        }
                    }
                }
                OP_SYNC_UNICAST
                    if frame.dst == self_mac && self.clock.is_master() && body.len() >= 4 =>
                {
                    let t1 = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    if let Some((rt1, t2, t3)) = self.clock.on_sync_unicast(now_us, frame.src, t1) {
                        if let Some(len) = encode_sync_03_payload_with_cookie(
                            rt1,
                            t2,
                            t3,
                            hdr.cookie_a,
                            hdr.cookie_b,
                            &mut self.reply_buf,
                        ) {
                            emit(TxFrame {
                                dst: frame.src,
                                vlan_tci: None,
                                payload: &self.reply_buf[..len],
                            });
                        }
                    }
                }
                _ => {}
            }
            return None;
        }

        // Discovery ping (10 -> 10)
        if hdr.src_port == SVC_DISC && hdr.dst_port == SVC_DISC && hdr.opcode == OP_DISC_PING {
            if frame.dst == self_mac || frame.dst.is_broadcast() {
                if self.is_duplicate_unicast(frame.src, frame.dst, frame.payload, now_us) {
                    return None;
                }
                self.emit_simple_reply(frame.src, &hdr, None, &STATUS_OK.to_le_bytes(), &mut emit);
            }
            return None;
        }

        if !hdr.is_ctrl_to_dev() {
            return None;
        }

        let svc = hdr.src_port;

        // Controller presence broadcast (5 Hz)
        if svc == SVC_DEV && hdr.opcode == OP_DEV_PRESENCE {
            if frame.dst != self_mac && !frame.dst.is_broadcast() {
                return None;
            }
            if self.is_duplicate_presence(frame.src, hdr.cookie_a) {
                return None;
            }
            let assigned: u32 = if self.owner == Some(frame.src) { 1 } else { 0 };
            let (name_buf, name_len, cookie_b_override) = match &self.profile {
                NodeProfile::SoftwareDriver(_) => {
                    let (b, l) = copy_presence_name(DRIVER_PRESENCE_NAME);
                    (b, l, Some(1u32))
                }
                NodeProfile::HardwareIo(hw) => {
                    let (b, l) = copy_presence_name(hw.presence_name_bytes());
                    // Hardware I/O echoes request cookie_b (0x65787430).
                    (b, l, None)
                }
            };
            let mut rbody = [0u8; 12 + MAX_PRESENCE_NAME_LEN];
            rbody[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
            rbody[4..8].copy_from_slice(&assigned.to_le_bytes());
            rbody[8..12].copy_from_slice(&(name_len as u32).to_le_bytes());
            rbody[12..12 + name_len].copy_from_slice(&name_buf[..name_len]);
            self.presence_replies += 1;
            self.emit_simple_reply(
                frame.src,
                &hdr,
                cookie_b_override,
                &rbody[..12 + name_len],
                &mut emit,
            );
            return None;
        }

        // Remaining control requests must be addressed specifically to our MAC
        if frame.dst != self_mac {
            return None;
        }
        if self.is_duplicate_unicast(frame.src, frame.dst, frame.payload, now_us) {
            return None;
        }

        // Filter unlisted services
        let service_listed = match &self.profile {
            NodeProfile::SoftwareDriver(_) => DRIVER_SERVICES.contains(&svc),
            NodeProfile::HardwareIo(hw) => hw.has_service(svc),
        };
        if !service_listed {
            return Some(NodeEvent::UnhandledOp {
                src: frame.src,
                svc,
                op: hdr.opcode,
            });
        }

        // Owner-only enforcement in HardwareIo mode
        if self.profile.is_hardware_io() && is_hw_owner_only(svc, hdr.opcode) {
            if let Some(cur_owner) = self.owner {
                if cur_owner != frame.src {
                    self.emit_simple_reply(
                        frame.src,
                        &hdr,
                        None,
                        &STATUS_NOT_OWNER.to_le_bytes(),
                        &mut emit,
                    );
                    return None;
                }
            }
        }

        match (svc, hdr.opcode) {
            // ---------------- Service 0: device ----------------
            (SVC_DEV, OP_DEV_LIST_SERVICES) => {
                let rep = hdr.make_reply(None);
                let _ = rep.encode(&mut self.reply_buf[..HEADER_LEN]);
                let blen = match &self.profile {
                    NodeProfile::SoftwareDriver(_) => {
                        encode_list_services(&DRIVER_SERVICES, &mut self.reply_buf[HEADER_LEN..])
                    }
                    NodeProfile::HardwareIo(hw) => encode_list_services(
                        hw.active_services(),
                        &mut self.reply_buf[HEADER_LEN..],
                    ),
                };
                if let Some(blen) = blen {
                    emit(TxFrame {
                        dst: frame.src,
                        vlan_tci: None,
                        payload: &self.reply_buf[..HEADER_LEN + blen],
                    });
                }
                None
            }
            (SVC_DEV, OP_DEV_CLAIM) => {
                if let Some(cur) = self.owner {
                    // HardwareIo returns 0x17 for any claim while owned (even from the same controller);
                    // SoftwareDriver treats repeated claims from the current owner as idempotent.
                    if self.profile.is_hardware_io() || cur != frame.src {
                        self.emit_simple_reply(
                            frame.src,
                            &hdr,
                            None,
                            &STATUS_CLAIMED.to_le_bytes(),
                            &mut emit,
                        );
                        return Some(NodeEvent::ClaimRejected {
                            requester: frame.src,
                            owner: cur,
                        });
                    }
                }
                self.owner = Some(frame.src);
                self.emit_simple_reply(frame.src, &hdr, None, &STATUS_OK.to_le_bytes(), &mut emit);
                Some(NodeEvent::Claimed {
                    controller: frame.src,
                })
            }
            (SVC_DEV, OP_DEV_LED_SET) => {
                let state = if body.len() >= 4 {
                    u32::from_le_bytes([body[0], body[1], body[2], body[3]])
                } else {
                    0
                };
                backend.on_command(IoControlCommand::SetIdentifyLed { blink: state == 1 });
                self.emit_simple_reply(frame.src, &hdr, None, &STATUS_OK.to_le_bytes(), &mut emit);
                Some(NodeEvent::DeviceStateChanged { state })
            }
            (SVC_DEV, OP_DEV_RELEASE) => {
                self.owner = None;
                self.emit_simple_reply(frame.src, &hdr, None, &STATUS_OK.to_le_bytes(), &mut emit);
                Some(NodeEvent::Released {
                    controller: frame.src,
                })
            }

            // ---------------- Service 7: host (SoftwareDriver) ----------------
            (SVC_HOST, OP_HOST_GET_INFO) => {
                if let NodeProfile::SoftwareDriver(id) = &self.profile {
                    let rep = hdr.make_reply(None);
                    let _ = rep.encode(&mut self.reply_buf[..HEADER_LEN]);
                    if let Some(blen) = encode_host_info(
                        id.hostname_bytes(),
                        id.version_bytes(),
                        &mut self.reply_buf[HEADER_LEN..],
                    ) {
                        emit(TxFrame {
                            dst: frame.src,
                            vlan_tci: None,
                            payload: &self.reply_buf[..HEADER_LEN + blen],
                        });
                    }
                }
                None
            }
            (SVC_HOST, OP_HOST_POLL) => {
                let mut rbody = [0u8; 8];
                rbody[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
                self.emit_simple_reply(frame.src, &hdr, None, &rbody, &mut emit);
                None
            }
            (SVC_HOST, OP_HOST_SET_CHANNELS) => {
                let mut ev = None;
                if body.len() >= 8 {
                    let in_ch = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as u16;
                    let out_ch = u32::from_le_bytes([body[4], body[5], body[6], body[7]]) as u16;
                    self.in_ch = in_ch;
                    self.out_ch = out_ch;
                    ev = Some(NodeEvent::ChannelsChanged { in_ch, out_ch });
                }
                self.emit_simple_reply(frame.src, &hdr, None, &STATUS_OK.to_le_bytes(), &mut emit);
                ev
            }

            // ---------------- Service 4: firmware (HardwareIo) ----------------
            (SVC_FW, OP_FW_GET_VERSION) => {
                if let NodeProfile::HardwareIo(hw) = &self.profile {
                    let rep = hdr.make_reply(None);
                    let _ = rep.encode(&mut self.reply_buf[..HEADER_LEN]);
                    if let Some(blen) =
                        encode_firmware_version(&hw.firmware, &mut self.reply_buf[HEADER_LEN..])
                    {
                        emit(TxFrame {
                            dst: frame.src,
                            vlan_tci: None,
                            payload: &self.reply_buf[..HEADER_LEN + blen],
                        });
                    }
                }
                None
            }

            // ---------------- Service 16 (device_logger) & Service 6 (midi) ----------------
            (SVC_LOGGER, OP_LOGGER_GET_DESC) => {
                let rep = hdr.make_reply(None);
                let _ = rep.encode(&mut self.reply_buf[..HEADER_LEN]);
                if let Some(blen) = encode_svc16_op30_reply(&mut self.reply_buf[HEADER_LEN..]) {
                    emit(TxFrame {
                        dst: frame.src,
                        vlan_tci: None,
                        payload: &self.reply_buf[..HEADER_LEN + blen],
                    });
                }
                None
            }
            (SVC_LOGGER, OP_LOGGER_LISTENER_ADD | OP_LOGGER_LISTENER_DEL) => {
                self.emit_simple_reply(frame.src, &hdr, None, &STATUS_OK.to_le_bytes(), &mut emit);
                None
            }
            (SVC_MIDI, OP_MIDI_REGISTER) => {
                let status = if self.owner == Some(frame.src) {
                    STATUS_OK
                } else {
                    STATUS_NOT_OWNER
                };
                self.emit_simple_reply(frame.src, &hdr, None, &status.to_le_bytes(), &mut emit);
                None
            }
            (SVC_MIDI, OP_MIDI_GET_DESC | OP_MIDI_UNREGISTER | OP_MIDI_GET) => {
                self.emit_simple_reply(frame.src, &hdr, None, &STATUS_OK.to_le_bytes(), &mut emit);
                None
            }
            (SVC_MIDI, op) => Some(NodeEvent::UnhandledOp {
                src: frame.src,
                svc,
                op,
            }),

            // ---------------- Service 2: clock (HardwareIo) ----------------
            (SVC_CLOCK, OP_CLOCK_OP10) => {
                self.emit_simple_reply(frame.src, &hdr, None, &STATUS_OK.to_le_bytes(), &mut emit);
                None
            }
            (SVC_CLOCK, OP_CLOCK_ANNOUNCE_MASTER) => {
                let allow_master = match &self.profile {
                    NodeProfile::HardwareIo(hw) => hw.allow_master,
                    NodeProfile::SoftwareDriver(_) => false,
                };
                let cmd = decode_clock_master_cmd(body)?;
                let (status, ev) =
                    self.clock
                        .handle_announce_master(now_us, self_mac, cmd, allow_master);
                if self.clock.is_master() {
                    self.net_token = None;
                    self.net_start = None;
                }
                self.emit_simple_reply(frame.src, &hdr, None, &status.to_le_bytes(), &mut emit);
                ev.map(NodeEvent::Clock)
            }
            (SVC_CLOCK, OP_CLOCK_SET_MASTER) => {
                let allow_master = match &self.profile {
                    NodeProfile::HardwareIo(hw) => hw.allow_master,
                    NodeProfile::SoftwareDriver(_) => false,
                };
                let cmd = decode_clock_master_cmd(body)?;
                let (status, ev) =
                    self.clock
                        .handle_set_master(now_us, self_mac, cmd, allow_master);
                self.emit_simple_reply(frame.src, &hdr, None, &status.to_le_bytes(), &mut emit);
                ev.map(NodeEvent::Clock)
            }
            (SVC_CLOCK, OP_CLOCK_GET_STATUS) => {
                let (own_class, own_prio) = match &self.profile {
                    NodeProfile::HardwareIo(hw) => (hw.own_clock_class, hw.own_clock_prio),
                    NodeProfile::SoftwareDriver(_) => (1, 2),
                };
                let st = self
                    .clock
                    .build_status(now_us, self_mac, own_class, own_prio);
                let rep = hdr.make_reply(None);
                let _ = rep.encode(&mut self.reply_buf[..HEADER_LEN]);
                let mut ex_buf = [(0u32, 0u32); 16];
                let ex_len = device
                    .as_deref()
                    .and_then(|d| d.clock_status_ex(&mut ex_buf))
                    .unwrap_or(0)
                    .min(ex_buf.len());
                if let Some(blen) = encode_clock_status_reply_ex(
                    &st,
                    &ex_buf[..ex_len],
                    &mut self.reply_buf[HEADER_LEN..],
                ) {
                    emit(TxFrame {
                        dst: frame.src,
                        vlan_tci: None,
                        payload: &self.reply_buf[..HEADER_LEN + blen],
                    });
                }
                None
            }
            (SVC_CLOCK, OP_CLOCK_PROPERTY) => {
                if body.len() < 8 {
                    return None;
                }
                let pid = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                let req_len = u16::from_le_bytes([body[4], body[5]]);
                let flags = u16::from_le_bytes([body[6], body[7]]);
                let req_end = (8 + usize::from(req_len)).min(body.len());
                let req_data = &body[8..req_end];

                let rep = hdr.make_reply(None);
                let _ = rep.encode(&mut self.reply_buf[..HEADER_LEN]);
                let data_off = HEADER_LEN + 12;
                let tunnel_req = TunnelRequest {
                    property_id: pid,
                    flags,
                    data: req_data,
                };
                let fpga_tunnel = match &self.profile {
                    NodeProfile::HardwareIo(hw) => hw.fpga_tunnel,
                    NodeProfile::SoftwareDriver(_) => None,
                };

                let outcome = match device.as_deref_mut() {
                    Some(dev) => {
                        dev.handle_tunnel(&tunnel_req, backend, &mut self.reply_buf[data_off..])
                    }
                    None => TunnelResult::Unhandled,
                };
                let outcome = match outcome {
                    TunnelResult::Unhandled => fpga_tunnel.map_or(TunnelResult::Unhandled, |t| {
                        t.handle(&tunnel_req, &mut self.reply_buf[data_off..])
                    }),
                    other => other,
                };
                let (status, written) = match outcome {
                    TunnelResult::Handled(n) => (STATUS_OK, n),
                    TunnelResult::Error(st) => (st, 0),
                    TunnelResult::Unhandled => (STATUS_TUNNEL_UNKNOWN_CLIENT, 0),
                };

                self.reply_buf[HEADER_LEN..HEADER_LEN + 4]
                    .copy_from_slice(&status.to_le_bytes());
                self.reply_buf[HEADER_LEN + 4..HEADER_LEN + 8].copy_from_slice(&pid.to_le_bytes());
                self.reply_buf[HEADER_LEN + 8..HEADER_LEN + 10]
                    .copy_from_slice(&(written as u16).to_le_bytes());
                self.reply_buf[HEADER_LEN + 10..HEADER_LEN + 12]
                    .copy_from_slice(&flags.to_le_bytes());
                emit(TxFrame {
                    dst: frame.src,
                    vlan_tci: None,
                    payload: &self.reply_buf[..data_off + written],
                });
                None
            }

            // ---------------- Service 1: stream ----------------
            (SVC_STREAM, OP_STREAM_GET_CAPS) => {
                let caps = match &self.profile {
                    NodeProfile::SoftwareDriver(_) => StreamCapsProfile::driver(),
                    NodeProfile::HardwareIo(hw) => hw.caps,
                };
                let rep = hdr.make_reply(None);
                let _ = rep.encode(&mut self.reply_buf[..HEADER_LEN]);
                if let Some(blen) = encode_stream_caps(
                    &caps,
                    self.in_ch,
                    self.out_ch,
                    &mut self.reply_buf[HEADER_LEN..],
                ) {
                    emit(TxFrame {
                        dst: frame.src,
                        vlan_tci: None,
                        payload: &self.reply_buf[..HEADER_LEN + blen],
                    });
                }
                None
            }
            (SVC_STREAM, OP_STREAM_SET_CONFIG) => {
                // Reject malformed requests before replacing any active routing state.
                match C::validate(body) {
                    Ok(summary) => {
                        let is_same = match &self.profile {
                            NodeProfile::HardwareIo(_) => summary.token == self.token,
                            NodeProfile::SoftwareDriver(_) => {
                                self.has_config
                                    && summary.token == self.config.token()
                                    && summary.token != 0
                            }
                        };
                        if is_same {
                            let mut rbody = [0u8; 8];
                            rbody[0..4].copy_from_slice(&STATUS_SAME_CONFIG.to_le_bytes());
                            rbody[4..8].copy_from_slice(&summary.version.to_le_bytes());
                            self.emit_simple_reply(frame.src, &hdr, None, &rbody, &mut emit);
                            return None;
                        }

                        let prev_clock_master =
                            self.has_config.then_some(self.config.clock_master());
                        if let Err(err) = self.config.load(body) {
                            self.emit_simple_reply(
                                frame.src,
                                &hdr,
                                None,
                                &STATUS_OK.to_le_bytes(),
                                &mut emit,
                            );
                            return Some(NodeEvent::ConfigParseFailed { err });
                        }
                        self.has_config = true;
                        if !self.profile.is_hardware_io()
                            && prev_clock_master != Some(self.config.clock_master())
                        {
                            self.clock.clear_observed_clock();
                        }
                        self.token = self.config.token();
                        if self.activated == self.token {
                            self.activated = 0;
                        }

                        if let NodeProfile::HardwareIo(hw) = &self.profile {
                            if self.clock.master().is_some() && !self.clock.is_master() {
                                let rate = self.clock.sample_rate();
                                let lead = scale_lead_samples(hw.slave_start_lead_48k, rate);
                                let mst = self.clock.master_st(now_us);
                                let at = align_up_512(mst.wrapping_add(lead));
                                let dt_us = samples_to_us(at.wrapping_sub(mst), rate);
                                self.pending = Some((self.token, now_us.saturating_add(dt_us)));
                            }
                        } else {
                            self.running = self.token;
                        }

                        let rep = hdr.make_reply(None);
                        let _ = rep.encode(&mut self.reply_buf[..HEADER_LEN]);
                        let blen = if self.profile.is_hardware_io() {
                            encode_set_config_reply_hw_for(
                                &self.config,
                                &mut self.reply_buf[HEADER_LEN..],
                            )
                        } else {
                            encode_set_config_reply(
                                self.config.version(),
                                self.config.token(),
                                self.config.tx_count(),
                                self.config.rx_count(),
                                &mut self.reply_buf[HEADER_LEN..],
                            )
                        };
                        if let Some(blen) = blen {
                            emit(TxFrame {
                                dst: frame.src,
                                vlan_tci: None,
                                payload: &self.reply_buf[..HEADER_LEN + blen],
                            });
                        }
                        Some(NodeEvent::ConfigUpdated {
                            token: self.config.token(),
                            sample_rate: self.config.sample_rate(),
                            tx_count: self.config.tx_count(),
                            rx_count: self.config.rx_count(),
                        })
                    }
                    Err(err) => {
                        self.emit_simple_reply(
                            frame.src,
                            &hdr,
                            None,
                            &STATUS_OK.to_le_bytes(),
                            &mut emit,
                        );
                        Some(NodeEvent::ConfigParseFailed { err })
                    }
                }
            }
            (SVC_STREAM, OP_STREAM_ACTIVATE_CONFIG) => {
                let NodeProfile::HardwareIo(hw) = &self.profile else {
                    return Some(NodeEvent::UnhandledOp {
                        src: frame.src,
                        svc,
                        op: hdr.opcode,
                    });
                };
                if body.len() < 4 {
                    return None;
                }
                let tok = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                if tok == self.activated {
                    self.emit_simple_reply(
                        frame.src,
                        &hdr,
                        None,
                        &STATUS_SAME_CONFIG.to_le_bytes(),
                        &mut emit,
                    );
                    return None;
                }
                self.activated = tok;
                let rate = self.clock.sample_rate();
                let lead = scale_lead_samples(hw.activate_lead_48k, rate);
                let st = self.clock.now_st(now_us);
                let at = align_up_512(st.wrapping_add(lead));
                let dt_us = samples_to_us(at.wrapping_sub(st), rate);
                self.set_activation(tok, at);
                self.pending = Some((tok, now_us.saturating_add(dt_us)));
                if self.clock.is_master() {
                    self.clock.set_transition(5, at);
                }

                let rep = hdr.make_reply(None);
                let _ = rep.encode(&mut self.reply_buf[..HEADER_LEN]);
                if let Some(blen) =
                    encode_activate_config_reply(at, &mut self.reply_buf[HEADER_LEN..])
                {
                    emit(TxFrame {
                        dst: frame.src,
                        vlan_tci: None,
                        payload: &self.reply_buf[..HEADER_LEN + blen],
                    });
                }
                Some(NodeEvent::ConfigActivated {
                    token: tok,
                    activation_sample_time: at,
                })
            }
            (SVC_STREAM, OP_STREAM_GET_RX_TABLE) => {
                let (first, mx) = if body.len() >= 4 {
                    (
                        u16::from_le_bytes([body[0], body[1]]),
                        u16::from_le_bytes([body[2], body[3]]),
                    )
                } else {
                    (0, 0)
                };
                let mode = if self.profile.is_hardware_io() {
                    RxTableMode::HardwareIoStreamCh
                } else {
                    RxTableMode::SoftwareDriverLocalCh
                };
                let rep = hdr.make_reply(None);
                let _ = rep.encode(&mut self.reply_buf[..HEADER_LEN]);
                let cfg = if self.has_config {
                    Some(&self.config)
                } else {
                    None
                };
                if let Some(blen) = encode_rx_table_reply_with_mode_for(
                    cfg,
                    mode,
                    first,
                    mx,
                    &mut self.reply_buf[HEADER_LEN..],
                ) {
                    emit(TxFrame {
                        dst: frame.src,
                        vlan_tci: None,
                        payload: &self.reply_buf[..HEADER_LEN + blen],
                    });
                }
                None
            }
            (SVC_STREAM, OP_STREAM_GET_TX_TABLE) => {
                let (first, mx) = if body.len() >= 4 {
                    (
                        u16::from_le_bytes([body[0], body[1]]),
                        u16::from_le_bytes([body[2], body[3]]),
                    )
                } else {
                    (0, 0)
                };
                let rep = hdr.make_reply(None);
                let _ = rep.encode(&mut self.reply_buf[..HEADER_LEN]);
                let cfg = if self.has_config {
                    Some(&self.config)
                } else {
                    None
                };
                if let Some(blen) =
                    encode_tx_table_reply_opt_for(cfg, first, mx, &mut self.reply_buf[HEADER_LEN..])
                {
                    emit(TxFrame {
                        dst: frame.src,
                        vlan_tci: None,
                        payload: &self.reply_buf[..HEADER_LEN + blen],
                    });
                }
                None
            }
            (SVC_STREAM, OP_STREAM_GET_RX_STATUS) => {
                let want = if body.len() >= 4 {
                    u16::from_le_bytes([body[2], body[3]])
                } else {
                    0
                };
                let (tok, total_rx, default_offset) = if self.profile.is_hardware_io() {
                    let _ = self.advance_running_token(now_us);
                    let total = if self.has_config && self.running == self.token {
                        self.config.hw_listed_rx_count()
                    } else {
                        0
                    };
                    (self.running, total, HW_RX_STATUS_DEFAULT_OFFSET)
                } else if self.has_config {
                    (self.config.token(), self.config.rx_count(), 0)
                } else {
                    (0, 0, 0)
                };
                let rep = hdr.make_reply(None);
                let _ = rep.encode(&mut self.reply_buf[..HEADER_LEN]);
                if let Some(blen) = encode_rx_status_reply_with_default(
                    tok,
                    total_rx,
                    want,
                    default_offset,
                    &[],
                    &mut self.reply_buf[HEADER_LEN..],
                ) {
                    emit(TxFrame {
                        dst: frame.src,
                        vlan_tci: None,
                        payload: &self.reply_buf[..HEADER_LEN + blen],
                    });
                }
                None
            }

            // ---------------- Service 9: sync attach ----------------
            (SVC_SYNC, OP_SYNC_OP04) => {
                let mut rbody = [0u8; 8];
                rbody[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
                rbody[4..8].copy_from_slice(&1u32.to_le_bytes());
                self.emit_simple_reply(frame.src, &hdr, None, &rbody, &mut emit);
                None
            }

            // ---------------- Service 10: discovery ----------------
            (SVC_DISC, OP_DISC_OP01) => {
                self.emit_simple_reply(frame.src, &hdr, None, &STATUS_OK.to_le_bytes(), &mut emit);
                let ctx = if self.profile.is_hardware_io() { 3 } else { 7 };
                let ping_hdr = CommonHeader {
                    proto_version: PROTO_VERSION,
                    context_id: ctx,
                    service_version: SVC_VER_DISC,
                    src_port: SVC_DISC,
                    dst_port: SVC_DISC,
                    opcode: OP_DISC_PING,
                    msg_class: 0x0a,
                    reserved: 0,
                    cookie_a: 0,
                    cookie_b: 0,
                };
                let mut ping = [0u8; HEADER_LEN];
                let _ = ping_hdr.encode(&mut ping);
                emit(TxFrame {
                    dst: Mac::BROADCAST,
                    vlan_tci: None,
                    payload: &ping,
                });
                None
            }
            (SVC_DISC, OP_DISC_OP03) => {
                let mut rbody = [0u8; 8];
                rbody[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
                self.emit_simple_reply(frame.src, &hdr, None, &rbody, &mut emit);
                None
            }
            _ => Some(NodeEvent::UnhandledOp {
                src: frame.src,
                svc,
                op: hdr.opcode,
            }),
        }
    }
}
