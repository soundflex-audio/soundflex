#![no_std]
#![forbid(unsafe_code)]

//! Pure `no_std`, zero-allocation SoundGrid full-protocol library (`SoftwareDriver` + `HardwareIo`).
//!
//! Designed for cross-platform reuse across Windows, Linux, and embedded targets
//! (including embedded MCUs and bare-metal HALs) with a single unified capacity
//! and stack-safe in-place initialization (`const fn` + `init_in_place`). All wire encoding
//! and decoding operates on caller-provided byte slices with explicit little-endian / big-endian
//! conversions.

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
