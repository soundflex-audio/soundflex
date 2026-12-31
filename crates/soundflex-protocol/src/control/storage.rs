//! Storage policy for the control engine. The default policy borrows resident
//! entries. The compact policy decodes one entry at a time from a validated frame.
use super::*;

pub(crate) trait ConfigStorage {
    const EMPTY: Self;
    fn validate(body: &[u8]) -> Result<SetConfigSummary, ProtoError> {
        validate_set_config(body)
    }
    fn load(&mut self, body: &[u8]) -> Result<(), ProtoError>;
    fn clear(&mut self);
    fn version(&self) -> u32;
    fn token(&self) -> u32;
    fn sample_rate(&self) -> u32;
    fn clock_master(&self) -> Mac;
    fn controller_guid(&self) -> [u8; 16];
    fn tx_count(&self) -> u16;
    fn rx_count(&self) -> u16;
    fn tx_len(&self) -> usize {
        usize::from(self.tx_count()).min(MAX_TX_STREAMS)
    }
    fn rx_len(&self) -> usize {
        usize::from(self.rx_count()).min(MAX_RX_STREAMS)
    }
    fn hw_listed_rx_count(&self) -> u16;
    fn tx_at(&self, i: usize) -> impl Borrow<TxStreamCfg>;
    fn rx_at(&self, i: usize) -> impl Borrow<RxStreamCfg>;
}

impl ConfigStorage for StreamConfig {
    const EMPTY: Self = Self::empty();
    fn clear(&mut self) {
        self.tx_count = 0;
        self.rx_count = 0;
        self.token = 0;
        self.version = 0;
        self.sample_rate = 0;
        self.controller_guid = [0; 16];
    }
    fn load(&mut self, body: &[u8]) -> Result<(), ProtoError> {
        parse_set_config(body, self)
    }
    fn version(&self) -> u32 {
        self.version
    }
    fn token(&self) -> u32 {
        self.token
    }
    fn sample_rate(&self) -> u32 {
        self.sample_rate
    }
    fn clock_master(&self) -> Mac {
        self.clock_master
    }
    fn controller_guid(&self) -> [u8; 16] {
        self.controller_guid
    }
    fn tx_count(&self) -> u16 {
        self.tx_count
    }
    fn rx_count(&self) -> u16 {
        self.rx_count
    }
    fn hw_listed_rx_count(&self) -> u16 {
        StreamConfig::hw_listed_rx_count(self)
    }
    fn tx_at(&self, i: usize) -> impl Borrow<TxStreamCfg> {
        &self.tx[i]
    }
    fn rx_at(&self, i: usize) -> impl Borrow<RxStreamCfg> {
        &self.rx[i]
    }
}

#[cfg(feature = "compact")]
mod compact {
    use super::*;
    /// Stores a single SET_CONFIG body plus offsets, never a reference to the RX buffer.
    /// Counts and offsets are private so all indexed reads stay within the validated body.
    #[derive(Clone, Debug)]
    pub struct CompactConfig {
        body: [u8; Self::CAPACITY],
        tx: [u16; MAX_TX_STREAMS],
        rx: [u16; MAX_RX_STREAMS],
        summary: SetConfigSummary,
    }
    impl CompactConfig {
        /// Maximum SET_CONFIG body size, not a limit on the default node.
        pub const CAPACITY: usize = 1536;
        pub fn token(&self) -> u32 {
            self.summary.token
        }
        pub fn sample_rate(&self) -> u32 {
            self.summary.sample_rate
        }
        /// Decode one entry per iteration, retaining no borrow of the receive buffer.
        pub fn tx_streams(&self) -> impl ExactSizeIterator<Item = TxStreamCfg> + Clone + '_ {
            (0..self.tx_len()).map(|i| self.decode_tx(i))
        }
        /// Includes routed entries. Filter them before assigning hardware slots.
        pub fn rx_streams(&self) -> impl ExactSizeIterator<Item = RxStreamCfg> + Clone + '_ {
            (0..self.rx_len()).map(|i| self.decode_rx(i))
        }
        pub fn hw_listed_rx_count(&self) -> u16 {
            self.rx[..self.rx_len()]
                .iter()
                .filter(|&&off| {
                    read_u16_le(&self.body, usize::from(off) + 12) != Ok(ROUTED_RX_FLAGS)
                })
                .count() as u16
        }
        fn decode_tx(&self, i: usize) -> TxStreamCfg {
            let mut entry = TxStreamCfg::EMPTY;
            read_tx_entry(&self.body, usize::from(self.tx[i]), &mut entry)
                .expect("validated TX entry");
            entry
        }
        fn decode_rx(&self, i: usize) -> RxStreamCfg {
            let mut entry = RxStreamCfg::EMPTY;
            read_rx_entry(&self.body, usize::from(self.rx[i]), &mut entry)
                .expect("validated RX entry");
            entry
        }
    }
    impl ConfigStorage for CompactConfig {
        const EMPTY: Self = Self {
            body: [0; Self::CAPACITY],
            tx: [0; MAX_TX_STREAMS],
            rx: [0; MAX_RX_STREAMS],
            summary: SetConfigSummary {
                version: 0,
                token: 0,
                sample_rate: 0,
                tx_count: 0,
                rx_count: 0,
            },
        };
        fn validate(body: &[u8]) -> Result<SetConfigSummary, ProtoError> {
            if body.len() > Self::CAPACITY {
                return Err(ProtoError::BufferTooSmall);
            }
            validate_set_config(body)
        }
        fn clear(&mut self) {
            self.summary = Self::EMPTY.summary;
            self.body[..44].fill(0);
        }
        fn load(&mut self, body: &[u8]) -> Result<(), ProtoError> {
            if body.len() > Self::CAPACITY {
                return Err(ProtoError::BufferTooSmall);
            }
            // Build offsets off to the side. Rejected packets leave the active map intact.
            let mut tx = [0; MAX_TX_STREAMS];
            let mut rx = [0; MAX_RX_STREAMS];
            let summary = visit_config(body, |direction, i, off| match direction {
                Direction::Tx => tx[i] = off as u16,
                Direction::Rx => rx[i] = off as u16,
            })?;
            self.body[..body.len()].copy_from_slice(body);
            self.tx = tx;
            self.rx = rx;
            self.summary = summary;
            Ok(())
        }
        fn version(&self) -> u32 {
            self.summary.version
        }
        fn token(&self) -> u32 {
            self.summary.token
        }
        fn sample_rate(&self) -> u32 {
            self.summary.sample_rate
        }
        fn clock_master(&self) -> Mac {
            Mac(self.body[12..18].try_into().unwrap())
        }
        fn controller_guid(&self) -> [u8; 16] {
            self.body[20..36].try_into().unwrap()
        }
        fn tx_count(&self) -> u16 {
            self.summary.tx_count
        }
        fn rx_count(&self) -> u16 {
            self.summary.rx_count
        }
        fn hw_listed_rx_count(&self) -> u16 {
            CompactConfig::hw_listed_rx_count(self)
        }
        fn tx_at(&self, i: usize) -> impl Borrow<TxStreamCfg> {
            self.decode_tx(i)
        }
        fn rx_at(&self, i: usize) -> impl Borrow<RxStreamCfg> {
            self.decode_rx(i)
        }
    }
}
#[cfg(feature = "compact")]
pub use compact::CompactConfig;
