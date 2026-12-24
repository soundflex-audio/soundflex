//! Telemetry counters for `soundflex-transport-vsgudp`.

/// Per-peer runtime counters and path state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerStats {
    pub tx_audio_frames: u64,
    pub tx_audio_udp_pkts: u64,
    pub tx_audio_sliced_frames: u64,
    pub tx_ctrl_frames: u64,
    pub tx_ctrl_udp_pkts: u64,
    pub tx_ctrl_fragged_frames: u64,
    pub tx_flow_defs: u64,
    pub tx_flow_nacks: u64,
    pub tx_nan_sanitized: u64,
    pub tx_emsgsize_fallbacks: u64,

    pub rx_audio_frames: u64,
    pub rx_audio_udp_pkts: u64,
    pub rx_audio_sliced_reassembled: u64,
    pub rx_audio_partial_flushed: u64,
    pub rx_audio_unknown_flow: u64,
    pub rx_ctrl_frames: u64,
    pub rx_ctrl_udp_pkts: u64,
    pub rx_ctrl_frags_reassembled: u64,
    pub rx_malformed: u64,

    pub pmtu_probes_tx: u64,
    pub pmtu_probes_acked: u64,
    pub keepalives_rx: u64,
    pub effective_udp_mtu: u16,
    pub rtt_us: u32,
}

/// Aggregate counters across the entire `VsgUdpTransport` instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportStats {
    pub tx_frames_in: u64,
    pub tx_non_sg_dropped: u64,
    pub tx_no_peer_dropped: u64,
    pub rx_frames_out: u64,
    pub rx_whitelist_dropped: u64,
    pub rx_unknown_peer_dropped: u64,
    pub active_peers: usize,
}
