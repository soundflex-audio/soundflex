//! Service 2 (`clock`) and Service 9 (`sync`) Slave + Master state machine and wire codecs.
//!
//! Strictly `no_std`, zero allocation, integer-only sample timekeeping (`u128` intermediate math).
//! Wire layouts follow the SoundGrid clock and sync protocol formats.

use crate::control::{align_up_512, SyncBeacon};
use crate::eth::Mac;
use crate::header::{
    CommonHeader, HEADER_LEN, OP_SYNC_03, OP_SYNC_BEACON, OP_SYNC_UNICAST, PROTO_VERSION,
    STATUS_BUSY, STATUS_OK, STATUS_REFUSED, SVC_SYNC, SVC_VER_SYNC,
};

pub const DEFAULT_SAMPLE_RATE: u32 = 48_000;
pub const DEFAULT_SYNC_EXCHANGES: u8 = 10;
pub const DEFAULT_SYNC_INTERVAL_US: u64 = 100_000; // 10 Hz
pub const DEFAULT_BEACON_INTERVAL_US: u64 = 100_000; // 10 Hz
pub const DEFAULT_MASTER_LOSS_TIMEOUT_US: u64 = 1_000_000; // 1.0 s
pub const DEFAULT_SYNC_DUP_WINDOW_US: u64 = 500_000; // 0.5 s
pub const DEFAULT_ACTIVATE_LEAD_48K: u32 = 11_264;
pub const DEFAULT_CLOCK_SWITCH_LEAD_48K: u32 = 11_264;
pub const DEFAULT_SLAVE_START_LEAD_48K: u32 = 10_240;

pub const CLOCK_STATUS_BODY_LEN: usize = 52;
pub const SYNC_UNICAST_BODY_LEN: usize = 20;
pub const SYNC_03_BODY_LEN: usize = 28;
pub const SYNC_BEACON_BODY_LEN: usize = 48;

const SYNC_USED_SLOTS: usize = 16;
const MASTER_ANSWERED_SLOTS: usize = 16;

/// Scale a 48 kHz sample lead constant proportionally to `rate`.
#[inline]
pub const fn scale_lead_samples(lead_48k: u32, rate: u32) -> u32 {
    let r = if rate == 0 { DEFAULT_SAMPLE_RATE } else { rate };
    ((lead_48k as u64 * r as u64) / 48_000) as u32
}

/// Convert a positive sample delta into microseconds at `rate`.
#[inline]
pub const fn samples_to_us(delta_samples: u32, rate: u32) -> u64 {
    let r = if rate == 0 { DEFAULT_SAMPLE_RATE } else { rate };
    (delta_samples as u64 * 1_000_000) / (r as u64)
}

/// Convert a signed sample delta into signed microseconds at `rate`.
#[inline]
pub const fn signed_samples_to_us(delta_samples: i32, rate: u32) -> i64 {
    let r = if rate == 0 { DEFAULT_SAMPLE_RATE } else { rate };
    (delta_samples as i64 * 1_000_000) / (r as i64)
}

/// 8-byte SoundGrid clock identifier (`MAC[6], class, priority`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ClockId {
    pub mac: Mac,
    pub class: u8,
    pub priority: u8,
}

impl ClockId {
    pub const ZERO: Self = Self {
        mac: Mac::ZERO,
        class: 0,
        priority: 0,
    };
}

/// Decoded `clock.announce_master` (`0x11`) or `clock.set_master` (`0x20`) request body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockMasterCommand {
    pub clock_id: ClockId,
    pub sample_rate: u32,
    pub param: u32,
}

pub fn decode_clock_master_cmd(body: &[u8]) -> Option<ClockMasterCommand> {
    if body.len() < 16 {
        return None;
    }
    let mac = Mac([body[0], body[1], body[2], body[3], body[4], body[5]]);
    let class = body[6];
    let priority = body[7];
    let sample_rate = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
    let param = u32::from_le_bytes([body[12], body[13], body[14], body[15]]);
    Some(ClockMasterCommand {
        clock_id: ClockId {
            mac,
            class,
            priority,
        },
        sample_rate,
        param,
    })
}

/// Decoded `clock.get_status` (`0x12`) 52-byte reply fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockStatusReply {
    pub sample_rate: u32,
    /// `0` = no master, `1` = locked (slave or master), `2` = syncing.
    pub clock_state: u32,
    pub field_a: u32,
    pub phase_error: i32,
    pub sync_exchanges_left: u32,
    pub master: ClockId,
    pub sample_time: u32,
    pub event: u32,
}

/// Encode a 52-byte `clock.get_status` reply body.
pub fn encode_clock_status_reply(st: &ClockStatusReply, out: &mut [u8]) -> Option<usize> {
    encode_clock_status_reply_ex(st, &[], out)
}

/// Encode a `clock.get_status` reply body with optional `IOBoxStatusEx` `(id, value)` pairs.
///
/// Body layout: 48 B base status + 4 B `ex_count` at offset `48..52` + `8 * ex_count` B pairs.
pub fn encode_clock_status_reply_ex(
    st: &ClockStatusReply,
    ex: &[(u32, u32)],
    out: &mut [u8],
) -> Option<usize> {
    let total = CLOCK_STATUS_BODY_LEN.checked_add(ex.len().checked_mul(8)?)?;
    if out.len() < total {
        return None;
    }
    out[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
    out[4..8].copy_from_slice(&st.sample_rate.to_le_bytes());
    out[8..12].copy_from_slice(&st.clock_state.to_le_bytes());
    out[12..16].copy_from_slice(&st.field_a.to_le_bytes());
    out[16..20].copy_from_slice(&st.phase_error.to_le_bytes());
    out[20..24].copy_from_slice(&st.sync_exchanges_left.to_le_bytes());
    out[24..28].copy_from_slice(&0u32.to_le_bytes()); // field_d
    out[28..34].copy_from_slice(&st.master.mac.0);
    out[34] = st.master.class;
    out[35] = st.master.priority;
    out[36..40].copy_from_slice(&st.sample_time.to_le_bytes());
    out[40..42].copy_from_slice(&0u16.to_le_bytes()); // reserved
    out[42] = st.master.class; // echo
    out[43] = st.master.priority; // echo
    out[44..48].copy_from_slice(&st.event.to_le_bytes());
    out[48..52].copy_from_slice(&(ex.len() as u32).to_le_bytes());
    let mut off = CLOCK_STATUS_BODY_LEN;
    for &(id, val) in ex {
        out[off..off + 4].copy_from_slice(&id.to_le_bytes());
        out[off + 4..off + 8].copy_from_slice(&val.to_le_bytes());
        off += 8;
    }
    Some(total)
}

/// Encode a complete `sync.unicast` (`svc 9, op 0x02`) SoundGrid payload (22B header + 20B body = 42B).
pub fn encode_sync_unicast_payload(t1: u32, out: &mut [u8]) -> Option<usize> {
    let total = HEADER_LEN + SYNC_UNICAST_BODY_LEN;
    if out.len() < total {
        return None;
    }
    let hdr = CommonHeader {
        proto_version: PROTO_VERSION,
        context_id: 3,
        service_version: SVC_VER_SYNC,
        src_port: SVC_SYNC,
        dst_port: SVC_SYNC,
        opcode: OP_SYNC_UNICAST,
        msg_class: 0x09,
        reserved: 0,
        cookie_a: 0,
        cookie_b: 0,
    };
    hdr.encode(&mut out[..HEADER_LEN])?;
    out[HEADER_LEN..total].fill(0);
    out[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&t1.to_le_bytes());
    Some(total)
}

/// Encode a complete `sync.03` (`svc 9, op 0x03`) master timestamp reply payload (22B header + 28B body = 50B).
pub fn encode_sync_03_payload(t1: u32, t2: u32, t3: u32, out: &mut [u8]) -> Option<usize> {
    encode_sync_03_payload_with_cookie(t1, t2, t3, 0, 0, out)
}

/// Encode a complete `sync.03` (`svc 9, op 0x03`) master timestamp reply payload, echoing the
/// 8-byte `(cookie_a, cookie_b)` from the slave's `sync.unicast` request header.
pub fn encode_sync_03_payload_with_cookie(
    t1: u32,
    t2: u32,
    t3: u32,
    cookie_a: u32,
    cookie_b: u32,
    out: &mut [u8],
) -> Option<usize> {
    let total = HEADER_LEN + SYNC_03_BODY_LEN;
    if out.len() < total {
        return None;
    }
    let hdr = CommonHeader {
        proto_version: PROTO_VERSION,
        context_id: 3,
        service_version: SVC_VER_SYNC,
        src_port: SVC_SYNC,
        dst_port: SVC_SYNC,
        opcode: OP_SYNC_03,
        msg_class: 0x09, // no reply bit
        reserved: 0,
        cookie_a,
        cookie_b,
    };
    hdr.encode(&mut out[..HEADER_LEN])?;
    out[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&STATUS_OK.to_le_bytes());
    out[HEADER_LEN + 4..HEADER_LEN + 8].copy_from_slice(&t1.to_le_bytes());
    out[HEADER_LEN + 8..HEADER_LEN + 12].copy_from_slice(&0u32.to_le_bytes());
    out[HEADER_LEN + 12..HEADER_LEN + 16].copy_from_slice(&t2.to_le_bytes());
    out[HEADER_LEN + 16..HEADER_LEN + 20].copy_from_slice(&0u32.to_le_bytes());
    out[HEADER_LEN + 20..HEADER_LEN + 24].copy_from_slice(&t3.to_le_bytes());
    out[HEADER_LEN + 24..HEADER_LEN + 28].copy_from_slice(&0u32.to_le_bytes());
    Some(total)
}

/// Encode a complete `sync.beacon` (`svc 9, op 0x01`) master broadcast payload (22B header + 48B body = 70B).
pub fn encode_sync_beacon_payload(beacon: &SyncBeacon, out: &mut [u8]) -> Option<usize> {
    let total = HEADER_LEN + SYNC_BEACON_BODY_LEN;
    if out.len() < total {
        return None;
    }
    let hdr = CommonHeader {
        proto_version: PROTO_VERSION,
        context_id: 0,
        service_version: SVC_VER_SYNC,
        src_port: SVC_SYNC,
        dst_port: SVC_SYNC,
        opcode: OP_SYNC_BEACON,
        msg_class: 0x09,
        reserved: 0,
        cookie_a: 0,
        cookie_b: 0,
    };
    hdr.encode(&mut out[..HEADER_LEN])?;
    beacon.encode_body(&mut out[HEADER_LEN..total])?;
    Some(total)
}

/// Decoded `sync.03` reply body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sync03Body {
    pub status: u32,
    pub t1: u32,
    pub t2: u32,
    pub t3: u32,
}

pub fn decode_sync_03_body(body: &[u8]) -> Option<Sync03Body> {
    if body.len() < SYNC_03_BODY_LEN {
        return None;
    }
    Some(Sync03Body {
        status: u32::from_le_bytes([body[0], body[1], body[2], body[3]]),
        t1: u32::from_le_bytes([body[4], body[5], body[6], body[7]]),
        t2: u32::from_le_bytes([body[12], body[13], body[14], body[15]]),
        t3: u32::from_le_bytes([body[20], body[21], body[22], body[23]]),
    })
}

/// Decoded `sync.03` timing measurement captured on a Slave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncMeasurement {
    pub t1: u32,
    pub t2: u32,
    pub t3: u32,
    pub t4: u32,
    pub rtt_samples: i32,
    pub est_master_st: u32,
    pub at_us: u64,
}

/// High-level clock/sync state transitions reported by [`ClockEngine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockEvent {
    MasterAnnounced {
        master: ClockId,
        sample_rate: u32,
    },
    PromotedToMaster {
        clock_id: ClockId,
        sample_rate: u32,
    },
    StoodDown {
        new_master: ClockId,
        sample_rate: u32,
    },
    Locked {
        master: ClockId,
        rtt_samples: i32,
    },
    MasterLost {
        master: ClockId,
    },
    MasterRefused,
}

#[derive(Clone, Copy, Debug, Default)]
struct AnsweredSyncSlot {
    valid: bool,
    slave: Mac,
    t1: u32,
    ts_us: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct TimeAnchor {
    ref_us: u64,
    ref_st: u32,
}

impl TimeAnchor {
    #[cold]
    #[inline(never)]
    fn sample_time_at_slow(ref_st: u32, dt_us: u64, rate: u32) -> u32 {
        let delta = ((u128::from(dt_us) * u128::from(rate) + 500_000) / 1_000_000) as u32;
        ref_st.wrapping_add(delta)
    }

    #[inline]
    fn sample_time_at(&self, now_us: u64, rate: u32) -> u32 {
        let dt_us = now_us.saturating_sub(self.ref_us);
        // Fast 32-bit hardware arithmetic for standard kHz rates (48/96/192 kHz) within 20 s of anchor.
        if dt_us <= 20_000_000 && rate <= 192_000 && rate % 1_000 == 0 {
            let khz = rate / 1_000;
            let delta = ((dt_us as u32) * khz + 500) / 1_000;
            return self.ref_st.wrapping_add(delta);
        }
        // Fast 32-bit hardware arithmetic for 44.1/88.2/176.4 kHz within 2 s of anchor.
        if dt_us <= 2_000_000 && rate <= 192_000 && rate % 100 == 0 {
            let hhz = rate / 100;
            let delta = ((dt_us as u32) * hhz + 5_000) / 10_000;
            return self.ref_st.wrapping_add(delta);
        }
        Self::sample_time_at_slow(self.ref_st, dt_us, rate)
    }
}

/// Complete Service 2 + Service 9 Slave & Master clock engine (`const`-constructible, zero allocation).
#[derive(Clone, Debug)]
pub struct ClockEngine {
    sample_rate: u32,
    local: TimeAnchor,
    master_anchor: Option<TimeAnchor>,
    master_heard_us: Option<u64>,
    observed_anchor: Option<TimeAnchor>,
    observed_rate: u32,
    observed_us: Option<u64>,
    observed_from_beacon: bool,
    master: Option<ClockId>,
    is_master: bool,
    sticky_beacons_left: u8,
    sync_left: u8,
    sync_t1: Option<u32>,
    sync_next_us: u64,
    sync_interval_us: u64,
    sync_used: [u32; SYNC_USED_SLOTS],
    sync_used_len: usize,
    sync_used_cursor: usize,
    last_sync: Option<SyncMeasurement>,
    synced: bool,
    lock_reported: bool,
    master_lost_reported: bool,
    trans_state: u32,
    trans_value: u32,
    switch_at_us: Option<u64>,
    next_beacon_us: u64,
    clock_switch_lead_48k: u32,
    answered: [AnsweredSyncSlot; MASTER_ANSWERED_SLOTS],
    answered_cursor: usize,
}

impl ClockEngine {
    pub const fn new_const() -> Self {
        Self {
            sample_rate: DEFAULT_SAMPLE_RATE,
            local: TimeAnchor {
                ref_us: 0,
                ref_st: 0x00d0_0000,
            },
            master_anchor: None,
            master_heard_us: None,
            observed_anchor: None,
            observed_rate: 0,
            observed_us: None,
            observed_from_beacon: false,
            master: None,
            is_master: false,
            sticky_beacons_left: 0,
            sync_left: 0,
            sync_t1: None,
            sync_next_us: 0,
            sync_interval_us: DEFAULT_SYNC_INTERVAL_US,
            sync_used: [0; SYNC_USED_SLOTS],
            sync_used_len: 0,
            sync_used_cursor: 0,
            last_sync: None,
            synced: false,
            lock_reported: false,
            master_lost_reported: false,
            trans_state: 0,
            trans_value: 1,
            switch_at_us: None,
            next_beacon_us: 0,
            clock_switch_lead_48k: DEFAULT_CLOCK_SWITCH_LEAD_48K,
            answered: [AnsweredSyncSlot {
                valid: false,
                slave: Mac::ZERO,
                t1: 0,
                ts_us: 0,
            }; MASTER_ANSWERED_SLOTS],
            answered_cursor: 0,
        }
    }

    pub fn reset_in_place(
        &mut self,
        now_us: u64,
        initial_local_st: u32,
        sync_interval_us: u64,
        clock_switch_lead_48k: u32,
    ) {
        self.sample_rate = DEFAULT_SAMPLE_RATE;
        self.local = TimeAnchor {
            ref_us: now_us,
            ref_st: initial_local_st,
        };
        self.master_anchor = None;
        self.master_heard_us = None;
        self.observed_anchor = None;
        self.observed_rate = 0;
        self.observed_us = None;
        self.observed_from_beacon = false;
        self.master = None;
        self.is_master = false;
        self.sticky_beacons_left = 0;
        self.sync_left = 0;
        self.sync_t1 = None;
        self.sync_next_us = now_us;
        self.sync_interval_us = sync_interval_us;
        self.sync_used = [0; SYNC_USED_SLOTS];
        self.sync_used_len = 0;
        self.sync_used_cursor = 0;
        self.last_sync = None;
        self.synced = false;
        self.lock_reported = false;
        self.master_lost_reported = false;
        self.trans_state = 0;
        self.trans_value = 1;
        self.switch_at_us = None;
        self.next_beacon_us = now_us;
        self.clock_switch_lead_48k = clock_switch_lead_48k;
        for slot in &mut self.answered {
            slot.valid = false;
        }
        self.answered_cursor = 0;
    }

    pub const fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    pub const fn master(&self) -> Option<ClockId> {
        self.master
    }

    pub const fn is_master(&self) -> bool {
        self.is_master
    }

    pub const fn is_locked(&self) -> bool {
        self.master.is_some() && (self.synced || self.is_master)
    }

    pub const fn sync_exchanges_left(&self) -> u8 {
        self.sync_left
    }

    pub const fn last_sync_measurement(&self) -> Option<SyncMeasurement> {
        self.last_sync
    }

    pub const fn transition(&self) -> (u32, u32) {
        (self.trans_state, self.trans_value)
    }

    pub fn set_transition(&mut self, state: u32, value: u32) {
        self.trans_state = state;
        self.trans_value = value;
    }

    /// Override the local sample counter anchor from a hardware PLL/I2S counter if available.
    pub fn set_local_sample_time(&mut self, now_us: u64, st: u32) {
        self.local = TimeAnchor {
            ref_us: now_us,
            ref_st: st,
        };
    }

    /// Synchronize the engine's software time anchor to the live hardware audio sample counter.
    ///
    /// Updates `local` unconditionally and also updates `master_anchor` while acting as Master so
    /// software-reported `t2` / `clock.get_status` stay aligned with hardware-stamped `t3` / beacons.
    pub fn sync_hardware_sample_time(&mut self, now_us: u64, st: u32) {
        let anchor = TimeAnchor {
            ref_us: now_us,
            ref_st: st,
        };
        self.local = anchor;
        if self.is_master {
            self.master_anchor = Some(anchor);
        }
    }

    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    pub fn local_st(&self, now_us: u64) -> u32 {
        self.local.sample_time_at(now_us, self.sample_rate)
    }

    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    pub fn master_st(&self, now_us: u64) -> u32 {
        match self.master_anchor {
            Some(a) => a.sample_time_at(now_us, self.sample_rate),
            None => self.local_st(now_us),
        }
    }

    /// The sample counter reported on the wire: master's timebase once locked, local counter before.
    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    pub fn now_st(&self, now_us: u64) -> u32 {
        if self.is_locked() {
            self.master_st(now_us)
        } else {
            self.local_st(now_us)
        }
    }

    /// Clear passively observed clock anchor (e.g. when switching `StreamConfig.clock_master`).
    pub fn clear_observed_clock(&mut self) {
        self.observed_anchor = None;
        self.observed_rate = 0;
        self.observed_us = None;
        self.observed_from_beacon = false;
    }

    /// Passively observe a network `sync.beacon` without participating in Service 2 clock control.
    /// Used by event-driven `SoftwareDriver` nodes to recover the live master sample clock.
    pub fn observe_sync_beacon(&mut self, now_us: u64, beacon: &SyncBeacon) {
        if beacon.sample_rate != 0 {
            self.observed_rate = beacon.sample_rate;
        }
        self.observed_anchor = Some(TimeAnchor {
            ref_us: now_us,
            ref_st: beacon.sample_time,
        });
        self.observed_us = Some(now_us);
        self.observed_from_beacon = true;
    }

    /// Passively observe a master `clock-only` stream sample time when no recent `sync.beacon`
    /// is available on the wire.
    pub fn observe_clock_stream(&mut self, now_us: u64, sample_time: u32, sample_rate: u32) {
        let fresh_beacon = self.observed_from_beacon
            && self
                .observed_us
                .is_some_and(|t| now_us.saturating_sub(t) <= DEFAULT_MASTER_LOSS_TIMEOUT_US);
        if fresh_beacon {
            return;
        }
        if sample_rate != 0 {
            self.observed_rate = sample_rate;
        }
        self.observed_anchor = Some(TimeAnchor {
            ref_us: now_us,
            ref_st: sample_time,
        });
        self.observed_us = Some(now_us);
        self.observed_from_beacon = false;
    }

    /// Recover the current master sample time if either locked (as Master or Service 2 Slave)
    /// or passively tracking a fresh `sync.beacon` / `clock-only` reference.
    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    pub fn recovered_master_st(&self, now_us: u64) -> Option<u32> {
        if self.is_locked() {
            return Some(self.master_st(now_us));
        }
        let anchor = self.observed_anchor?;
        let heard = self.observed_us?;
        if now_us.saturating_sub(heard) > DEFAULT_MASTER_LOSS_TIMEOUT_US {
            return None;
        }
        let rate = if self.observed_rate != 0 {
            self.observed_rate
        } else {
            self.sample_rate
        };
        Some(anchor.sample_time_at(now_us, rate))
    }

    pub fn set_rate(&mut self, now_us: u64, rate: u32) {
        if rate != 0 && rate != self.sample_rate {
            let cur_local = self.local_st(now_us);
            self.local = TimeAnchor {
                ref_us: now_us,
                ref_st: cur_local,
            };
            if self.master_anchor.is_some() {
                let cur_master = self.master_st(now_us);
                self.master_anchor = Some(TimeAnchor {
                    ref_us: now_us,
                    ref_st: cur_master,
                });
            }
            self.sample_rate = rate;
        }
    }

    fn clear_sync_used(&mut self) {
        self.sync_used_len = 0;
        self.sync_used_cursor = 0;
    }

    fn is_sync_t1_used(&self, t1: u32) -> bool {
        self.sync_used[..self.sync_used_len].contains(&t1)
    }

    fn mark_sync_t1_used(&mut self, t1: u32) {
        self.sync_used[self.sync_used_cursor] = t1;
        self.sync_used_cursor = (self.sync_used_cursor + 1) % SYNC_USED_SLOTS;
        if self.sync_used_len < SYNC_USED_SLOTS {
            self.sync_used_len += 1;
        }
    }

    fn start_sync(&mut self, now_us: u64) {
        self.sync_left = DEFAULT_SYNC_EXCHANGES;
        self.sync_t1 = None;
        self.sync_next_us = now_us;
        self.last_sync = None;
        self.synced = false;
        self.lock_reported = false;
        self.clear_sync_used();
    }

    fn become_master(&mut self, now_us: u64, self_mac: Mac, class: u8, priority: u8, rate: u32) {
        if !self.is_master {
            let st = match self.master_anchor {
                Some(_) => self.master_st(now_us),
                None => self.local_st(now_us),
            };
            self.master_anchor = Some(TimeAnchor {
                ref_us: now_us,
                ref_st: st,
            });
            self.is_master = true;
            self.sticky_beacons_left = 2;
            self.switch_at_us = None;
            self.sync_left = 0;
            self.sync_t1 = None;
            self.last_sync = None;
            self.synced = true;
            self.master_lost_reported = false;
            self.trans_state = 0;
            self.trans_value = 1;
            self.next_beacon_us = now_us;
        }
        self.master = Some(ClockId {
            mac: self_mac,
            class,
            priority,
        });
        if rate != 0 && rate != self.sample_rate {
            self.set_rate(now_us, rate);
        }
    }

    fn stand_down(&mut self) -> bool {
        if self.is_master {
            self.is_master = false;
            self.sticky_beacons_left = 0;
            self.switch_at_us = None;
            self.trans_state = 0;
            self.trans_value = 1;
            true
        } else {
            false
        }
    }

    fn follow(&mut self, now_us: u64, master: ClockId, rate: u32) {
        let is_new_master = self.master.map(|m| m.mac) != Some(master.mac);
        let is_rate_change = rate != 0 && rate != self.sample_rate;
        if is_new_master {
            self.master_heard_us = None;
            self.master_anchor = None;
            self.master_lost_reported = false;
        }
        self.master = Some(master);
        if rate != 0 {
            self.set_rate(now_us, rate);
        }
        if is_new_master || is_rate_change {
            self.start_sync(now_us);
        }
    }

    fn schedule_switch(&mut self, now_us: u64) {
        let lead = scale_lead_samples(self.clock_switch_lead_48k, self.sample_rate);
        let st = self.now_st(now_us);
        let at = align_up_512(st.wrapping_add(lead));
        let dt_us = samples_to_us(at.wrapping_sub(st), self.sample_rate);
        self.switch_at_us = Some(now_us.saturating_add(dt_us));
        self.trans_state = 2;
        self.trans_value = at;
    }

    /// Handle `clock.announce_master` (`svc 2, op 0x11`). Returns `(status_code, event)`.
    pub fn handle_announce_master(
        &mut self,
        now_us: u64,
        self_mac: Mac,
        cmd: ClockMasterCommand,
        allow_master: bool,
    ) -> (u32, Option<ClockEvent>) {
        if cmd.clock_id.mac == self_mac {
            if !allow_master {
                return (STATUS_REFUSED, Some(ClockEvent::MasterRefused));
            }
            self.become_master(
                now_us,
                self_mac,
                cmd.clock_id.class,
                cmd.clock_id.priority,
                cmd.sample_rate,
            );
            return (
                STATUS_OK,
                Some(ClockEvent::PromotedToMaster {
                    clock_id: cmd.clock_id,
                    sample_rate: self.sample_rate,
                }),
            );
        }
        let was_master = self.stand_down();
        self.follow(now_us, cmd.clock_id, cmd.sample_rate);
        let ev = if was_master {
            ClockEvent::StoodDown {
                new_master: cmd.clock_id,
                sample_rate: self.sample_rate,
            }
        } else {
            ClockEvent::MasterAnnounced {
                master: cmd.clock_id,
                sample_rate: self.sample_rate,
            }
        };
        (STATUS_OK, Some(ev))
    }

    /// Handle `clock.set_master` (`svc 2, op 0x20`). Returns `(status_code, event)`.
    ///
    /// While acting as clock master, both `set_master(self)` and `set_master(other)` schedule a
    /// `trans_state = 2 -> 1` transition and stay master (returning `STATUS_OK` while transitioning
    /// and `STATUS_BUSY` once `trans_state == 1`); actual demotion happens on `announce_master(other)`.
    pub fn handle_set_master(
        &mut self,
        now_us: u64,
        self_mac: Mac,
        cmd: ClockMasterCommand,
        allow_master: bool,
    ) -> (u32, Option<ClockEvent>) {
        if self.is_master {
            if !allow_master && cmd.clock_id.mac == self_mac {
                return (STATUS_REFUSED, Some(ClockEvent::MasterRefused));
            }
            return match self.trans_state {
                2 => (STATUS_OK, None),
                1 => (STATUS_BUSY, None),
                _ => {
                    self.schedule_switch(now_us);
                    (STATUS_OK, None)
                }
            };
        }
        if cmd.clock_id.mac == self_mac {
            return (STATUS_REFUSED, Some(ClockEvent::MasterRefused));
        }
        if self.master.map(|m| m.mac) == Some(cmd.clock_id.mac)
            && (cmd.sample_rate == 0 || cmd.sample_rate == self.sample_rate)
        {
            return (STATUS_BUSY, None);
        }
        self.follow(now_us, cmd.clock_id, cmd.sample_rate);
        (
            STATUS_OK,
            Some(ClockEvent::MasterAnnounced {
                master: cmd.clock_id,
                sample_rate: self.sample_rate,
            }),
        )
    }

    /// Build `clock.get_status` reply fields.
    pub fn build_status(
        &mut self,
        now_us: u64,
        self_mac: Mac,
        own_class: u8,
        own_prio: u8,
    ) -> ClockStatusReply {
        let st = self.now_st(now_us);
        if self.is_master {
            let mid = self.master.unwrap_or(ClockId {
                mac: self_mac,
                class: own_class,
                priority: own_prio,
            });
            return ClockStatusReply {
                sample_rate: self.sample_rate,
                clock_state: 1,
                field_a: 0,
                phase_error: 0,
                sync_exchanges_left: 0,
                master: ClockId {
                    mac: self_mac,
                    class: mid.class,
                    priority: mid.priority,
                },
                sample_time: st,
                event: self.trans_state,
            };
        }
        let Some(mid) = self.master else {
            return ClockStatusReply {
                sample_rate: self.sample_rate,
                clock_state: 0,
                field_a: 0,
                phase_error: 0,
                sync_exchanges_left: 0,
                master: ClockId {
                    mac: Mac::ZERO,
                    class: own_class,
                    priority: own_prio,
                },
                sample_time: st,
                event: 0,
            };
        };
        if self.is_locked() {
            let fa = if self.lock_reported { 0 } else { 2 };
            self.lock_reported = true;
            ClockStatusReply {
                sample_rate: self.sample_rate,
                clock_state: 1,
                field_a: fa,
                phase_error: 0,
                sync_exchanges_left: 0,
                master: mid,
                sample_time: st,
                event: 0,
            }
        } else {
            ClockStatusReply {
                sample_rate: self.sample_rate,
                clock_state: 2,
                field_a: 2,
                phase_error: 0,
                sync_exchanges_left: u32::from(self.sync_left),
                master: mid,
                sample_time: st,
                event: 0,
            }
        }
    }

    /// Process a `sync.beacon` (`svc 9, op 0x01`). Returns `true` if the beacon came from our
    /// currently announced clock master (beacons from any other MAC are ignored).
    pub fn on_sync_beacon(&mut self, now_us: u64, src: Mac, beacon: &SyncBeacon) -> bool {
        if self.is_master {
            return false;
        }
        let Some(m) = self.master else {
            return false;
        };
        if src != m.mac {
            return false;
        }
        if beacon.sample_rate != 0 {
            self.sample_rate = beacon.sample_rate;
        }
        self.master_anchor = Some(TimeAnchor {
            ref_us: now_us,
            ref_st: beacon.sample_time,
        });
        self.master_heard_us = Some(now_us);
        self.master_lost_reported = false;
        true
    }

    /// Process a master's `sync.03` (`svc 9, op 0x03`) timestamp reply while syncing as a slave.
    pub fn on_sync_03(&mut self, now_us: u64, src: Mac, body: &Sync03Body) -> Option<ClockEvent> {
        if self.is_master || body.status != STATUS_OK || self.sync_left == 0 {
            return None;
        }
        let master = self.master?;
        if src != master.mac {
            return None;
        }
        if self.sync_t1 != Some(body.t1) || self.is_sync_t1_used(body.t1) {
            return None;
        }
        self.mark_sync_t1_used(body.t1);
        self.sync_t1 = None;

        let t4 = self.local_st(now_us);
        let d14 = t4.wrapping_sub(body.t1) as i32;
        let d23 = body.t3.wrapping_sub(body.t2) as i32;
        let rtt = d14.wrapping_sub(d23);
        let est_master = body.t3.wrapping_add((rtt >> 1) as u32);
        self.last_sync = Some(SyncMeasurement {
            t1: body.t1,
            t2: body.t2,
            t3: body.t3,
            t4,
            rtt_samples: rtt,
            est_master_st: est_master,
            at_us: now_us,
        });
        self.master_anchor = Some(TimeAnchor {
            ref_us: now_us,
            ref_st: est_master,
        });

        self.sync_left = self.sync_left.saturating_sub(1);
        if self.sync_left == 0 {
            self.synced = true;
            return Some(ClockEvent::Locked {
                master,
                rtt_samples: rtt,
            });
        }
        None
    }

    /// Master-side handler for an incoming slave `sync.unicast` (`svc 9, op 0x02`).
    ///
    /// Deduplicates `(slave, t1)` within 0.5 s and returns `Some((t1, t2, t3))` with `t3 = t2 + 1`.
    pub fn on_sync_unicast(&mut self, now_us: u64, slave: Mac, t1: u32) -> Option<(u32, u32, u32)> {
        if !self.is_master {
            return None;
        }
        for slot in &mut self.answered {
            if slot.valid && slot.slave == slave {
                if slot.t1 == t1 && now_us.saturating_sub(slot.ts_us) < DEFAULT_SYNC_DUP_WINDOW_US {
                    return None;
                }
                slot.t1 = t1;
                slot.ts_us = now_us;
                let t2 = self.now_st(now_us);
                return Some((t1, t2, t2.wrapping_add(1)));
            }
        }
        self.answered[self.answered_cursor] = AnsweredSyncSlot {
            valid: true,
            slave,
            t1,
            ts_us: now_us,
        };
        self.answered_cursor = (self.answered_cursor + 1) % MASTER_ANSWERED_SLOTS;
        let t2 = self.now_st(now_us);
        Some((t1, t2, t2.wrapping_add(1)))
    }

    /// Periodic master tick: advances scheduled clock/activation transitions and returns a
    /// `SyncBeacon` whenever the 10 Hz beacon timer is due.
    pub fn tick_master(
        &mut self,
        now_us: u64,
        running_token: u32,
        has_pending_config: bool,
    ) -> Option<SyncBeacon> {
        let pending = has_pending_config.then_some((0, self.trans_value));
        self.tick_master_with_activation(now_us, running_token, pending)
    }

    /// Periodic master tick with optional pending `(next_token, activation_at)` for beacon words 8–9.
    pub fn tick_master_with_activation(
        &mut self,
        now_us: u64,
        running_token: u32,
        pending_activation: Option<(u32, u32)>,
    ) -> Option<SyncBeacon> {
        if !self.is_master {
            return None;
        }
        if let Some(sw_us) = self.switch_at_us {
            if now_us >= sw_us {
                self.switch_at_us = None;
                self.trans_state = 1;
                self.trans_value = 1;
            }
        }
        if self.trans_state == 5 && pending_activation.is_none() {
            self.trans_state = 0;
            self.trans_value = 1;
        }
        if now_us >= self.next_beacon_us {
            let next = self
                .next_beacon_us
                .saturating_add(DEFAULT_BEACON_INTERVAL_US);
            let floor = now_us.saturating_sub(DEFAULT_BEACON_INTERVAL_US);
            self.next_beacon_us = next.max(floor);
            let sticky = if self.sticky_beacons_left > 0 {
                self.sticky_beacons_left -= 1;
                1
            } else {
                0
            };
            let (next_token, activation_at) = match pending_activation {
                Some((tok, at)) if tok != 0 => (tok, at),
                _ => (0, 1),
            };
            return Some(SyncBeacon {
                sample_time: self.now_st(now_us),
                sample_rate: self.sample_rate,
                sticky,
                config_token: running_token,
                next_token,
                activation_at,
                transition_state: self.trans_state,
                transition_value: self.trans_value,
            });
        }
        None
    }

    /// Periodic slave tick: reports master-loss (while keeping locked/free-running) and emits
    /// `(master_mac, t1)` for `sync.unicast` during an active 10-exchange sync round.
    pub fn tick_slave(&mut self, now_us: u64) -> (Option<(Mac, u32)>, Option<ClockEvent>) {
        if self.is_master {
            return (None, None);
        }
        let Some(master) = self.master else {
            return (None, None);
        };
        let mut event = None;
        if let Some(last_heard) = self.master_heard_us {
            if now_us.saturating_sub(last_heard) >= DEFAULT_MASTER_LOSS_TIMEOUT_US {
                if self.synced && !self.master_lost_reported {
                    self.master_lost_reported = true;
                    event = Some(ClockEvent::MasterLost { master });
                }
            } else {
                self.master_lost_reported = false;
            }
        }

        let mut unicast = None;
        if self.sync_left > 0 && now_us >= self.sync_next_us && self.master_heard_us.is_some() {
            self.sync_next_us = now_us.saturating_add(self.sync_interval_us);
            let t1 = self.local_st(now_us);
            self.sync_t1 = Some(t1);
            unicast = Some((master.mac, t1));
        }
        (unicast, event)
    }

    /// Earliest clock/synchronization deadline visible to the node scheduler.
    pub fn next_deadline_us(&self, now_us: u64) -> Option<u64> {
        let due = if self.is_master {
            self.switch_at_us
                .unwrap_or(u64::MAX)
                .min(self.next_beacon_us)
        } else {
            self.master?;
            let heard = self.master_heard_us?;
            let loss = (self.synced && !self.master_lost_reported)
                .then(|| heard.saturating_add(DEFAULT_MASTER_LOSS_TIMEOUT_US));
            match (self.sync_left, loss) {
                (0, None) => return None,
                (0, Some(t)) => t,
                (_, t) => self.sync_next_us.min(t.unwrap_or(u64::MAX)),
            }
        };
        Some(due.max(now_us))
    }

    #[cold]
    #[inline(never)]
    fn deadline_for_st_slow(anchor: TimeAnchor, now: u64, st: u32, sample_rate: u32) -> u64 {
        let rate = u128::from(sample_rate);
        let elapsed = u128::from(now.saturating_sub(anchor.ref_us));
        let scaled = elapsed * rate + 500_000;
        let delta = st.wrapping_sub(anchor.ref_st.wrapping_add((scaled / 1_000_000) as u32)) as i32;
        if delta <= 0 {
            return now;
        }
        let wait_us = (u128::from(delta as u64) * 1_000_000 - scaled % 1_000_000).div_ceil(rate);
        now.saturating_add(wait_us.min(u128::from(u64::MAX)) as u64)
    }

    // Invert TimeAnchor's nearest-sample rounding, including the fractional phase.
    #[cfg_attr(feature = "inline-hotpath", inline(always))]
    pub(crate) fn deadline_for_st(&self, now: u64, st: u32) -> u64 {
        let anchor = self.master_anchor.unwrap_or(self.local);
        let dt_us = now.saturating_sub(anchor.ref_us);
        let rate = self.sample_rate;
        if dt_us <= 20_000_000 && rate != 0 && rate <= 192_000 && rate % 1_000 == 0 {
            let khz = rate / 1_000;
            let scaled = (dt_us as u32) * khz + 500;
            let cur = anchor.ref_st.wrapping_add(scaled / 1_000);
            let delta = st.wrapping_sub(cur) as i32;
            if delta <= 0 {
                return now;
            }
            if (delta as u32) <= 4_000_000 {
                let wait_us = ((delta as u32) * 1_000 - (scaled % 1_000)).div_ceil(khz);
                return now.saturating_add(u64::from(wait_us));
            }
        }
        Self::deadline_for_st_slow(anchor, now, st, rate)
    }
}
