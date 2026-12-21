use crate::header::{OP_STREAM_AUDIO, PROTO_VERSION, SVC_STREAM, SVC_VER_STREAM};

pub const AUDIO_HEADER_LEN: usize = 34;
pub const AUDIO_CONTEXT_ID: u16 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioPacketHeader {
    pub config_token: u32,
    pub sample_time: u32,
    pub fpp: u16,
    pub stream_id: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct AudioPacketView<'a> {
    pub header: AudioPacketHeader,
    pub samples_raw: &'a [u8],
}

impl<'a> AudioPacketView<'a> {
    /// Number of complete `float32 LE planar` channels present in `samples_raw`.
    /// Note: 0-channel clock-only packets carry 12 bytes of Ethernet minimum-frame
    /// zero padding (46B payload total), which cleanly yields `0` for `fpp >= 4`.
    pub const fn available_channels(&self) -> usize {
        let ch_bytes = (self.header.fpp as usize) * 4;
        if ch_bytes == 0 {
            0
        } else {
            self.samples_raw.len() / ch_bytes
        }
    }

    /// Decode channel `ch_idx` (`0..available_channels()`) into `dst[..fpp]`.
    pub fn read_channel_f32(&self, ch_idx: usize, dst: &mut [f32]) -> Option<usize> {
        let fpp = usize::from(self.header.fpp);
        if fpp == 0 || dst.len() < fpp {
            return None;
        }
        let ch_bytes = fpp.checked_mul(4)?;
        let start = ch_idx.checked_mul(ch_bytes)?;
        let end = start.checked_add(ch_bytes)?;
        if end > self.samples_raw.len() {
            return None;
        }
        let slice = &self.samples_raw[start..end];
        for (i, chunk) in slice.chunks_exact(4).enumerate() {
            dst[i] = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        Some(fpp)
    }
}

/// Parse a `stream.audio` SoundGrid payload (bytes after EtherType `0x8908`).
#[cfg_attr(feature = "inline-hotpath", inline(always))]
pub fn parse_audio_packet(payload: &[u8]) -> Option<AudioPacketView<'_>> {
    if payload.len() < AUDIO_HEADER_LEN {
        return None;
    }
    let src_port = u16::from_le_bytes([payload[6], payload[7]]);
    let dst_port = u16::from_le_bytes([payload[8], payload[9]]);
    let opcode = payload[10];
    if src_port != SVC_STREAM || dst_port != SVC_STREAM || opcode != OP_STREAM_AUDIO {
        return None;
    }
    let config_token = u32::from_le_bytes([payload[14], payload[15], payload[16], payload[17]]);
    let sample_time = u32::from_le_bytes([payload[26], payload[27], payload[28], payload[29]]);
    let fpp = u16::from_le_bytes([payload[30], payload[31]]);
    let stream_id = u16::from_le_bytes([payload[32], payload[33]]);

    Some(AudioPacketView {
        header: AudioPacketHeader {
            config_token,
            sample_time,
            fpp,
            stream_id,
        },
        samples_raw: &payload[AUDIO_HEADER_LEN..],
    })
}

/// Encode a `stream.audio` SoundGrid payload (`34 + 4 * fpp * nch` bytes, float32 LE planar).
pub fn encode_audio_packet(
    header: &AudioPacketHeader,
    planar_channels: &[&[f32]],
    out: &mut [u8],
) -> Option<usize> {
    let fpp = usize::from(header.fpp);
    let sample_bytes = fpp.checked_mul(4)?.checked_mul(planar_channels.len())?;
    let total = AUDIO_HEADER_LEN.checked_add(sample_bytes)?;
    if total > out.len() {
        return None;
    }
    for ch in planar_channels {
        if ch.len() < fpp {
            return None;
        }
    }

    write_header(header, out);
    let mut off = AUDIO_HEADER_LEN;
    for ch in planar_channels {
        for &s in &ch[..fpp] {
            let clean = if s.is_finite() { s } else { 0.0 };
            out[off..off + 4].copy_from_slice(&clean.to_le_bytes());
            off += 4;
        }
    }
    Some(total)
}

/// Minimum signed 24-bit PCM value (`-2^23`).
pub const I24_MIN: i32 = -(1 << 23);
/// Maximum signed 24-bit PCM value (`2^23 - 1`).
pub const I24_MAX: i32 = (1 << 23) - 1;
const I16_SCALE: f64 = 32_768.0; // 2^15
const I24_SCALE: f64 = 8_388_608.0; // 2^23
const I32_SCALE: f64 = 2_147_483_648.0; // 2^31

#[inline]
fn round_f64_to_i64(v: f64) -> i64 {
    if v >= 0.0 {
        (v + 0.5) as i64
    } else {
        (v - 0.5) as i64
    }
}

/// Convert normalized `f32` (`-1.0..1.0`) to signed 16-bit PCM (e.g. Bluetooth A2DP/LE Audio
/// or UAC 2.0 16-bit fallback). Non-finite inputs map to `0`; out-of-range values saturate.
#[inline]
pub fn f32_to_i16(sample: f32) -> i16 {
    if !sample.is_finite() {
        return 0;
    }
    let scaled = f64::from(sample) * I16_SCALE;
    if scaled >= i16::MAX as f64 {
        i16::MAX
    } else if scaled <= i16::MIN as f64 {
        i16::MIN
    } else {
        round_f64_to_i64(scaled).clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16
    }
}

/// Convert signed 16-bit PCM sample to normalized `f32`.
#[inline]
pub fn i16_to_f32(sample: i16) -> f32 {
    (f32::from(sample)) / (I16_SCALE as f32)
}

/// Batch convert `src` (`f32`) to signed 16-bit PCM in `dst`.
pub fn f32_slice_to_i16(src: &[f32], dst: &mut [i16]) -> Option<usize> {
    if dst.len() < src.len() {
        return None;
    }
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = f32_to_i16(s);
    }
    Some(src.len())
}

/// Batch convert signed 16-bit PCM in `src` to `dst` (`f32`).
pub fn i16_slice_to_f32(src: &[i16], dst: &mut [f32]) -> Option<usize> {
    if dst.len() < src.len() {
        return None;
    }
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = i16_to_f32(s);
    }
    Some(src.len())
}

/// Convert a normalized `f32` audio sample (`-1.0..1.0`) to a sign-extended 24-bit integer
/// (`I24_MIN..=I24_MAX`) for integer DAC/I2S/TDM DMA output.
///
/// Non-finite inputs (`NaN`, `±inf`) map to `0`. Finite inputs outside integer full-scale
/// saturate to `[I24_MIN, I24_MAX]`. (Note: SoundGrid wire `stream.audio` packets remain
/// bit-transparent `f32` via `encode_audio_packet`.)
#[inline]
pub fn f32_to_i24(sample: f32) -> i32 {
    if !sample.is_finite() {
        return 0;
    }
    let scaled = f64::from(sample) * I24_SCALE;
    if scaled >= I24_MAX as f64 {
        I24_MAX
    } else if scaled <= I24_MIN as f64 {
        I24_MIN
    } else {
        (round_f64_to_i64(scaled) as i32).clamp(I24_MIN, I24_MAX)
    }
}

/// Convert a 24-bit signed integer sample (in the low 24 bits of `i32`) to normalized `f32`.
///
/// Sign-extends from bit 23 automatically so both sign-extended and unsigned-masked 24-bit values work.
#[inline]
pub fn i24_to_f32(sample: i32) -> f32 {
    let sext = (sample << 8) >> 8;
    (sext as f32) / (I24_SCALE as f32)
}

/// Convert `f32` to packed 3-byte little-endian signed 24-bit PCM.
#[inline]
pub fn f32_to_i24_le_bytes(sample: f32) -> [u8; 3] {
    let b = f32_to_i24(sample).to_le_bytes();
    [b[0], b[1], b[2]]
}

/// Convert packed 3-byte little-endian signed 24-bit PCM to `f32`.
#[inline]
pub fn i24_le_bytes_to_f32(bytes: [u8; 3]) -> f32 {
    let raw = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]);
    i24_to_f32(raw)
}

/// Convert `f32` to packed 3-byte big-endian signed 24-bit PCM.
#[inline]
pub fn f32_to_i24_be_bytes(sample: f32) -> [u8; 3] {
    let b = f32_to_i24(sample).to_le_bytes();
    [b[2], b[1], b[0]]
}

/// Convert packed 3-byte big-endian signed 24-bit PCM to `f32`.
#[inline]
pub fn i24_be_bytes_to_f32(bytes: [u8; 3]) -> f32 {
    let raw = i32::from_le_bytes([bytes[2], bytes[1], bytes[0], 0]);
    i24_to_f32(raw)
}

/// Convert `f32` to 24-bit PCM left-justified (MSB-aligned) in a 32-bit I2S/TDM slot (`[31:8]`).
#[inline]
pub fn f32_to_i24_in_i32_msb(sample: f32) -> i32 {
    f32_to_i24(sample) << 8
}

/// Convert 24-bit PCM left-justified (MSB-aligned) in a 32-bit I2S/TDM slot (`[31:8]`) to `f32`.
#[inline]
pub fn i24_in_i32_msb_to_f32(sample: i32) -> f32 {
    i24_to_f32(sample >> 8)
}

/// Convert normalized `f32` (`-1.0..1.0`) to signed 32-bit PCM for 32-bit I2S/TDM DMA slots.
///
/// Non-finite inputs map to `0`. Finite inputs outside integer full-scale saturate to `[i32::MIN, i32::MAX]`.
#[inline]
pub fn f32_to_i32(sample: f32) -> i32 {
    if !sample.is_finite() {
        return 0;
    }
    let scaled = f64::from(sample) * I32_SCALE;
    if scaled >= i32::MAX as f64 {
        i32::MAX
    } else if scaled <= i32::MIN as f64 {
        i32::MIN
    } else {
        round_f64_to_i64(scaled).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
    }
}

/// Convert signed 32-bit PCM sample to normalized `f32`.
#[inline]
pub fn i32_to_f32(sample: i32) -> f32 {
    (f64::from(sample) / I32_SCALE) as f32
}

/// Batch convert `src` (`f32`) to packed 3-byte LE signed 24-bit PCM in `dst` (`dst.len() >= src.len() * 3`).
pub fn f32_slice_to_i24_le(src: &[f32], dst: &mut [u8]) -> Option<usize> {
    let bytes = src.len().checked_mul(3)?;
    if dst.len() < bytes {
        return None;
    }
    for (i, &s) in src.iter().enumerate() {
        let b = f32_to_i24_le_bytes(s);
        dst[i * 3..i * 3 + 3].copy_from_slice(&b);
    }
    Some(bytes)
}

/// Batch convert packed 3-byte LE signed 24-bit PCM in `src` to `dst` (`f32`).
pub fn i24_le_to_f32_slice(src: &[u8], dst: &mut [f32]) -> Option<usize> {
    if src.len() % 3 != 0 {
        return None;
    }
    let count = src.len() / 3;
    if dst.len() < count {
        return None;
    }
    for (i, chunk) in src.chunks_exact(3).enumerate() {
        dst[i] = i24_le_bytes_to_f32([chunk[0], chunk[1], chunk[2]]);
    }
    Some(count)
}

/// Batch convert `src` (`f32`) to signed 32-bit PCM in `dst`.
pub fn f32_slice_to_i32(src: &[f32], dst: &mut [i32]) -> Option<usize> {
    if dst.len() < src.len() {
        return None;
    }
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = f32_to_i32(s);
    }
    Some(src.len())
}

/// Batch convert signed 32-bit PCM in `src` to `dst` (`f32`).
pub fn i32_slice_to_f32(src: &[i32], dst: &mut [f32]) -> Option<usize> {
    if dst.len() < src.len() {
        return None;
    }
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = i32_to_f32(s);
    }
    Some(src.len())
}

#[cfg_attr(feature = "inline-hotpath", inline(always))]
pub(crate) fn write_header(header: &AudioPacketHeader, out: &mut [u8]) {
    out[0..2].copy_from_slice(&PROTO_VERSION.to_le_bytes());
    out[2..4].copy_from_slice(&AUDIO_CONTEXT_ID.to_le_bytes());
    out[4..6].copy_from_slice(&SVC_VER_STREAM.to_le_bytes());
    out[6..8].copy_from_slice(&SVC_STREAM.to_le_bytes());
    out[8..10].copy_from_slice(&SVC_STREAM.to_le_bytes());
    out[10] = OP_STREAM_AUDIO;
    out[11] = 0; // msgclass
    out[12..14].copy_from_slice(&0u16.to_le_bytes());
    out[14..18].copy_from_slice(&header.config_token.to_le_bytes());
    out[18..22].copy_from_slice(&0u32.to_le_bytes());
    out[22..26].copy_from_slice(&0u32.to_le_bytes());
    out[26..30].copy_from_slice(&header.sample_time.to_le_bytes());
    out[30..32].copy_from_slice(&header.fpp.to_le_bytes());
    out[32..34].copy_from_slice(&header.stream_id.to_le_bytes());
}

#[inline]
pub(crate) fn decode_segment(raw: &[u8], dst: &mut [f32], peak: &mut f32, invalid: &mut u64) {
    let n = dst.len().min(raw.len() / 4);
    let mut max_abs_bits = if peak.is_finite() && *peak >= 0.0 {
        peak.to_bits() & 0x7fff_ffff
    } else {
        0
    };
    let mut bad = 0u64;

    for (v, bytes) in dst[..n].iter_mut().zip(raw.chunks_exact(4)) {
        let bits = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let abs_bits = bits & 0x7fff_ffff;
        if abs_bits < 0x7f80_0000 {
            *v = f32::from_bits(bits);
            if abs_bits > max_abs_bits {
                max_abs_bits = abs_bits;
            }
        } else {
            *v = 0.0;
            bad += 1;
        }
    }
    *invalid += bad;
    *peak = f32::from_bits(max_abs_bits);
}

#[inline]
pub(crate) fn encode_segment(src: &[f32], raw: &mut [u8], peak: &mut f32) {
    let n = src.len().min(raw.len() / 4);
    let mut max_abs_bits = if peak.is_finite() && *peak >= 0.0 {
        peak.to_bits() & 0x7fff_ffff
    } else {
        0
    };

    for (&s, bytes) in src[..n].iter().zip(raw.chunks_exact_mut(4)) {
        let bits = s.to_bits();
        let abs_bits = bits & 0x7fff_ffff;
        if abs_bits < 0x7f80_0000 {
            bytes.copy_from_slice(&bits.to_le_bytes());
            if abs_bits > max_abs_bits {
                max_abs_bits = abs_bits;
            }
        } else {
            bytes.copy_from_slice(&0u32.to_le_bytes());
        }
    }
    *peak = f32::from_bits(max_abs_bits);
}
