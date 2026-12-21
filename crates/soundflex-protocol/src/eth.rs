use core::fmt;

pub const ETH_TYPE_SOUNDGRID: u16 = 0x8908;
pub const ETH_TYPE_VLAN: u16 = 0x8100;
/// 802.1Q TCI used by DiGiGrid D for `sync.beacon` and `sync.unicast` (priority 7, VLAN 0).
pub const SYNC_VLAN_TCI: u16 = 0xe000;
pub const ETH_HEADER_LEN: usize = 14;
pub const ETH_VLAN_HEADER_LEN: usize = 18;
pub const MIN_ETH_FRAME_LEN: usize = 60;
pub const MAX_ETH_FRAME_LEN: usize = 1522;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub const ZERO: Self = Self([0; 6]);
    pub const BROADCAST: Self = Self([0xff; 6]);

    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    pub const fn is_broadcast(&self) -> bool {
        self.0[0] == 0xff
            && self.0[1] == 0xff
            && self.0[2] == 0xff
            && self.0[3] == 0xff
            && self.0[4] == 0xff
            && self.0[5] == 0xff
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        let mut out = [0u8; 6];
        let mut idx = 0usize;
        for part in s.trim().split([':', '-']) {
            if idx >= 6 || part.is_empty() || part.len() > 2 {
                return None;
            }
            out[idx] = u8::from_str_radix(part, 16).ok()?;
            idx += 1;
        }
        if idx == 6 {
            Some(Self(out))
        } else {
            None
        }
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthFrame<'a> {
    pub src: Mac,
    pub dst: Mac,
    pub vlan_tci: Option<u16>,
    pub payload: &'a [u8],
}

/// Parse an Ethernet II frame carrying SoundGrid (`0x8908`), with or without an 802.1Q VLAN tag.
#[cfg_attr(feature = "inline-hotpath", inline(always))]
pub fn parse_eth_frame(raw: &[u8]) -> Option<EthFrame<'_>> {
    if raw.len() < ETH_HEADER_LEN {
        return None;
    }
    let dst = Mac([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]]);
    let src = Mac([raw[6], raw[7], raw[8], raw[9], raw[10], raw[11]]);
    let mut eth_type = u16::from_be_bytes([raw[12], raw[13]]);
    let mut off = ETH_HEADER_LEN;
    let mut vlan_tci = None;

    if eth_type == ETH_TYPE_VLAN {
        if raw.len() < ETH_VLAN_HEADER_LEN {
            return None;
        }
        vlan_tci = Some(u16::from_be_bytes([raw[14], raw[15]]));
        eth_type = u16::from_be_bytes([raw[16], raw[17]]);
        off = ETH_VLAN_HEADER_LEN;
    }

    if eth_type != ETH_TYPE_SOUNDGRID {
        return None;
    }

    Some(EthFrame {
        src,
        dst,
        vlan_tci,
        payload: &raw[off..],
    })
}

/// Encode an Ethernet II frame carrying SoundGrid (`0x8908`), padded to 60 bytes minimum.
pub fn encode_eth_frame(
    src: Mac,
    dst: Mac,
    vlan_tci: Option<u16>,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let hdr_len = if vlan_tci.is_some() {
        ETH_VLAN_HEADER_LEN
    } else {
        ETH_HEADER_LEN
    };
    let raw_len = hdr_len.checked_add(payload.len())?;
    let total_len = raw_len.max(MIN_ETH_FRAME_LEN);
    if total_len > out.len() {
        return None;
    }

    write_header(src, dst, vlan_tci, out);
    out[hdr_len..raw_len].copy_from_slice(payload);
    Some(pad_frame(out, raw_len))
}

#[cfg_attr(feature = "inline-hotpath", inline(always))]
pub(crate) fn write_header(src: Mac, dst: Mac, vlan_tci: Option<u16>, out: &mut [u8]) {
    out[0..6].copy_from_slice(&dst.0);
    out[6..12].copy_from_slice(&src.0);
    if let Some(tci) = vlan_tci {
        out[12..14].copy_from_slice(&ETH_TYPE_VLAN.to_be_bytes());
        out[14..16].copy_from_slice(&tci.to_be_bytes());
        out[16..18].copy_from_slice(&ETH_TYPE_SOUNDGRID.to_be_bytes());
    } else {
        out[12..14].copy_from_slice(&ETH_TYPE_SOUNDGRID.to_be_bytes());
    }
}

#[cfg_attr(feature = "inline-hotpath", inline(always))]
pub(crate) fn pad_frame(out: &mut [u8], raw_len: usize) -> usize {
    let total_len = raw_len.max(MIN_ETH_FRAME_LEN);
    if total_len > raw_len {
        out[raw_len..total_len].fill(0);
    }
    total_len
}
