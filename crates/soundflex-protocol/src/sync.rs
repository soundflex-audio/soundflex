/// Tracks `stream.audio` `sample_time` continuity and packet inter-arrival jitter.
///
/// Uses wraparound-safe signed 32-bit sample differences so 32-bit counter rollover
/// (~24.8 hours at 48 kHz) never causes false gap reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketOrder {
    First,
    InOrder,
    Gap { missing_samples: u32 },
    DuplicateOrLate { delta_samples: i32 },
    ConfigChanged { old_token: u32, new_token: u32 },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContinuityStats {
    pub packets_total: u64,
    pub packets_in_order: u64,
    pub gaps: u64,
    pub missing_samples_total: u64,
    pub duplicates_or_late: u64,
    pub token_changes: u64,
    pub fpp_changes: u64,
    pub min_interarrival_us: u64,
    pub max_interarrival_us: u64,
    pub last_sample_time: u32,
    pub last_token: u32,
    pub last_fpp: u16,
}

#[derive(Clone, Debug)]
pub struct StreamContinuityTracker {
    initialized: bool,
    expected_next_sample_time: u32,
    last_arrival_us: u64,
    stats: ContinuityStats,
}

impl StreamContinuityTracker {
    pub const fn new() -> Self {
        Self {
            initialized: false,
            expected_next_sample_time: 0,
            last_arrival_us: 0,
            stats: ContinuityStats {
                packets_total: 0,
                packets_in_order: 0,
                gaps: 0,
                missing_samples_total: 0,
                duplicates_or_late: 0,
                token_changes: 0,
                fpp_changes: 0,
                min_interarrival_us: u64::MAX,
                max_interarrival_us: 0,
                last_sample_time: 0,
                last_token: 0,
                last_fpp: 0,
            },
        }
    }

    pub fn observe(
        &mut self,
        config_token: u32,
        sample_time: u32,
        fpp: u16,
        arrival_us: u64,
    ) -> PacketOrder {
        self.stats.packets_total += 1;

        if !self.initialized {
            self.initialized = true;
            self.stats.last_token = config_token;
            self.stats.last_fpp = fpp;
            self.stats.last_sample_time = sample_time;
            self.expected_next_sample_time = sample_time.wrapping_add(u32::from(fpp));
            self.last_arrival_us = arrival_us;
            return PacketOrder::First;
        }

        let dt_us = arrival_us.saturating_sub(self.last_arrival_us);
        self.last_arrival_us = arrival_us;
        if dt_us < self.stats.min_interarrival_us {
            self.stats.min_interarrival_us = dt_us;
        }
        if dt_us > self.stats.max_interarrival_us {
            self.stats.max_interarrival_us = dt_us;
        }

        if config_token != self.stats.last_token {
            let old = self.stats.last_token;
            self.stats.token_changes += 1;
            self.stats.last_token = config_token;
            if fpp != self.stats.last_fpp {
                self.stats.fpp_changes += 1;
                self.stats.last_fpp = fpp;
            }
            self.stats.last_sample_time = sample_time;
            self.expected_next_sample_time = sample_time.wrapping_add(u32::from(fpp));
            return PacketOrder::ConfigChanged {
                old_token: old,
                new_token: config_token,
            };
        }

        if fpp != self.stats.last_fpp {
            self.stats.fpp_changes += 1;
            self.stats.last_fpp = fpp;
        }

        let delta = sample_time.wrapping_sub(self.expected_next_sample_time) as i32;
        if delta == 0 {
            self.stats.packets_in_order += 1;
            self.stats.last_sample_time = sample_time;
            self.expected_next_sample_time = sample_time.wrapping_add(u32::from(fpp));
            PacketOrder::InOrder
        } else if delta > 0 {
            let missing = delta as u32;
            self.stats.gaps += 1;
            self.stats.missing_samples_total += u64::from(missing);
            self.stats.last_sample_time = sample_time;
            self.expected_next_sample_time = sample_time.wrapping_add(u32::from(fpp));
            PacketOrder::Gap {
                missing_samples: missing,
            }
        } else {
            self.stats.duplicates_or_late += 1;
            PacketOrder::DuplicateOrLate {
                delta_samples: delta,
            }
        }
    }

    pub const fn stats(&self) -> ContinuityStats {
        self.stats
    }
}

impl Default for StreamContinuityTracker {
    fn default() -> Self {
        Self::new()
    }
}
