//! Independent `#![no_std]` SoundGrid hardware simulation library.
//!
//! Each supported Waves SoundGrid device family lives in its own module and implements
//! [`soundflex_protocol::device::SoundGridDevice`], translating vendor-specific tunnel and
//! preamp wire frames into [`soundflex_protocol::tunnel::IoControlBackend`].

#![no_std]
#![forbid(unsafe_code)]

pub mod any;
pub mod digigrid;
pub mod driver;
pub mod dspro;
pub mod musictribe;
pub mod tactus;
pub mod yamaha;

pub use any::AnyDevice;
