#![no_std]
#![forbid(unsafe_code)]

//! Pure `no_std`, zero-allocation SoundGrid full-protocol library (`SoftwareDriver` + `HardwareIo`).
//!
//! Designed for cross-platform reuse across Windows, Linux, and embedded targets
//! (including embedded MCUs and bare-metal HALs) with shared protocol limits
//! and stack-safe in-place initialization (`const fn` + `init_in_place`). All wire encoding
//! and decoding operates on caller-provided byte slices with explicit little-endian / big-endian
//! conversions.
//!
//! # Choosing stream storage
//!
//! [`node::NodeCore`] always uses [`control::StreamConfig`] with resident channel arrays.
//! With the `compact` Cargo feature, embedded callers may explicitly choose
//! `node::CompactNodeCore`. It indexes one SET_CONFIG body (up to 1536 bytes) and
//! yields owned stream entries on demand. Both nodes can coexist in one program.
//! They share the same wire codecs, stream limits and deduplication history.
//! The compact iterator trades decoding work for RAM. Iterate directly rather
//! than collecting the full table on a small stack.

pub mod audio;
pub mod clock;
pub mod control;
pub mod datapath;
pub mod device;
pub mod driver;
pub mod eth;
pub mod header;
pub mod node;
pub mod observer;
pub mod sync;
pub mod transport;
pub mod tunnel;
