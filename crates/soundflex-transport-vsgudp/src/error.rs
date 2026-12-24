//! Error types for `soundflex-transport-vsgudp`.

use core::fmt;

#[derive(Debug)]
pub enum TransportError {
    /// Invalid configuration parameter.
    InvalidConfig(&'static str),
    /// Buffer provided by caller is too small for the frame.
    BufferTooSmall { required: usize, actual: usize },
    /// Frame cannot be encoded within the effective UDP payload limit.
    PayloadTooLarge { size: usize, limit: usize },
    /// Underlying OS socket I/O error.
    #[cfg(feature = "std")]
    Io(std::io::Error),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid vsgudp config: {msg}"),
            Self::BufferTooSmall { required, actual } => {
                write!(f, "buffer too small: required {required} B, actual {actual} B")
            }
            Self::PayloadTooLarge { size, limit } => {
                write!(f, "payload too large: {size} B exceeds limit {limit} B")
            }
            #[cfg(feature = "std")]
            Self::Io(err) => write!(f, "vsgudp socket I/O error: {err}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

#[cfg(feature = "std")]
impl From<std::io::Error> for TransportError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
