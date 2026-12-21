use std::fs::File;
use std::io::{self, BufWriter, Seek, SeekFrom, Write};
use std::path::Path;

/// Minimal IEEE 754 `float32` WAV writer (`WAVE_FORMAT_IEEE_FLOAT = 0x0003`).
///
/// Writes a 44-byte placeholder header on creation and patches RIFF/data sizes on `finalize()` / `Drop`.
pub struct WavWriter {
    writer: BufWriter<File>,
    sample_rate: u32,
    channels: u16,
    data_bytes: u64,
    finalized: bool,
}

impl WavWriter {
    pub fn create(path: impl AsRef<Path>, sample_rate: u32, channels: u16) -> io::Result<Self> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let file = File::create(path)?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        let hdr = build_header(sample_rate, channels, 0);
        writer.write_all(&hdr)?;
        Ok(Self {
            writer,
            sample_rate,
            channels,
            data_bytes: 0,
            finalized: false,
        })
    }

    /// Write `fpp` frames from planar `channels[0..self.channels][0..fpp]` as interleaved float32 LE.
    pub fn write_planar(&mut self, planar: &[&[f32]], fpp: usize) -> io::Result<()> {
        let nch = usize::from(self.channels);
        debug_assert!(planar.len() >= nch);
        for i in 0..fpp {
            for ch in planar.iter().take(nch) {
                let s = ch.get(i).copied().unwrap_or(0.0);
                self.writer.write_all(&s.to_le_bytes())?;
            }
        }
        self.data_bytes += (fpp * nch * 4) as u64;
        Ok(())
    }

    /// Write `frames` of silence (`0.0`) across all channels (used to preserve timeline alignment on packet gaps).
    pub fn write_silence(&mut self, frames: usize) -> io::Result<()> {
        let nch = usize::from(self.channels);
        let zero = [0u8; 4];
        for _ in 0..frames.saturating_mul(nch) {
            self.writer.write_all(&zero)?;
        }
        self.data_bytes += (frames * nch * 4) as u64;
        Ok(())
    }

    pub fn frames_written(&self) -> u64 {
        let bpf = u64::from(self.channels) * 4;
        self.data_bytes.checked_div(bpf).unwrap_or(0)
    }

    pub fn finalize(&mut self) -> io::Result<()> {
        if self.finalized {
            return Ok(());
        }
        self.finalized = true;
        self.writer.flush()?;
        let data_u32 = self.data_bytes.min(u32::MAX as u64 - 36) as u32;
        let hdr = build_header(self.sample_rate, self.channels, data_u32);
        self.writer.seek(SeekFrom::Start(0))?;
        self.writer.write_all(&hdr)?;
        self.writer.flush()?;
        Ok(())
    }
}

impl Drop for WavWriter {
    fn drop(&mut self) {
        let _ = self.finalize();
    }
}

fn build_header(sample_rate: u32, channels: u16, data_bytes: u32) -> [u8; 44] {
    let mut h = [0u8; 44];
    let block_align: u16 = channels.saturating_mul(4);
    let byte_rate: u32 = sample_rate.saturating_mul(u32::from(block_align));
    let riff_size: u32 = 36u32.saturating_add(data_bytes);

    h[0..4].copy_from_slice(b"RIFF");
    h[4..8].copy_from_slice(&riff_size.to_le_bytes());
    h[8..12].copy_from_slice(b"WAVE");
    h[12..16].copy_from_slice(b"fmt ");
    h[16..20].copy_from_slice(&16u32.to_le_bytes()); // PCM/IEEE fmt chunk size
    h[20..22].copy_from_slice(&3u16.to_le_bytes()); // WAVE_FORMAT_IEEE_FLOAT
    h[22..24].copy_from_slice(&channels.to_le_bytes());
    h[24..28].copy_from_slice(&sample_rate.to_le_bytes());
    h[28..32].copy_from_slice(&byte_rate.to_le_bytes());
    h[32..34].copy_from_slice(&block_align.to_le_bytes());
    h[34..36].copy_from_slice(&32u16.to_le_bytes()); // bits per sample
    h[36..40].copy_from_slice(b"data");
    h[40..44].copy_from_slice(&data_bytes.to_le_bytes());
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wav_header_and_planar_interleave() {
        let tmp = std::env::temp_dir().join("soundflex_wav_unit_test.wav");
        {
            let mut w = WavWriter::create(&tmp, 48_000, 2).unwrap();
            let l = [0.25f32, -0.25];
            let r = [0.5f32, -0.5];
            w.write_planar(&[&l, &r], 2).unwrap();
            w.finalize().unwrap();
        }
        let bytes = std::fs::read(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(bytes.len(), 44 + 16);
        assert_eq!(&bytes[0..4], b"RIFF");
        assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 36 + 16);
        assert_eq!(u16::from_le_bytes(bytes[20..22].try_into().unwrap()), 3); // IEEE float
        assert_eq!(u16::from_le_bytes(bytes[22..24].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(bytes[24..28].try_into().unwrap()), 48_000);
        assert_eq!(u32::from_le_bytes(bytes[40..44].try_into().unwrap()), 16);
        // Frame 0: L=0.25, R=0.5; Frame 1: L=-0.25, R=-0.5
        assert_eq!(f32::from_le_bytes(bytes[44..48].try_into().unwrap()), 0.25);
        assert_eq!(f32::from_le_bytes(bytes[48..52].try_into().unwrap()), 0.5);
        assert_eq!(f32::from_le_bytes(bytes[52..56].try_into().unwrap()), -0.25);
        assert_eq!(f32::from_le_bytes(bytes[56..60].try_into().unwrap()), -0.5);
    }
}
