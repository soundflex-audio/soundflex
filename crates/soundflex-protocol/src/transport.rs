//! Minimal Layer-2 Ethernet frame transport abstraction (`no_std`, zero allocation).

/// Slice-based Layer-2 Ethernet frame transport for host (`soundflex-transport-npcap`)
/// and embedded (`soundflex-transport-esp`) backends.
pub trait FrameTransport {
    type Error;

    /// Transmit one complete Ethernet II frame (destination MAC, source MAC, optional 802.1Q tag,
    /// EtherType, and SoundGrid payload, padded to at least 60 bytes).
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), Self::Error>;

    /// Poll/receive the next Ethernet II frame into `buf`.
    ///
    /// Returns:
    /// - `Ok(Some((len, timestamp_us)))` when a frame was copied into `buf[..len]`.
    /// - `Ok(None)` when no frame was ready within the transport's poll timeout.
    fn recv_frame(&mut self, buf: &mut [u8]) -> Result<Option<(usize, u64)>, Self::Error>;
}
