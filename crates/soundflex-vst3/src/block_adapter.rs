//! Real-time zero-allocation planar `f32` block-size adapter (`BlockAdapter`).
//!
//! Bridges small SoundGrid network packet sizes (`fpp = 8, 16, 32` or variable frame counts)
//! to fixed VST3 plugin processing block sizes (`64, 128, 256, 512`, etc.) with exact constant
//! latency equal to `block_size` samples and bit-transparent handling of all finite `f32` values.

use crate::error::{Result, Vst3Error};
#[cfg(windows)]
use crate::plugin::Vst3Plugin;

const MAX_STACK_CHANNELS: usize = 64;

/// Zero-allocation planar `f32` ring-buffer adapter between packet `fpp` and VST3 `block_size`.
///
/// Maintains the invariant `in_len + out_len == block_size` before and after every call,
/// guaranteeing zero underflows for any `fpp >= 1` (including non-dividing or variable packet
/// sizes) and an exact, constant adapter latency of `block_size` samples.
pub struct BlockAdapter {
    channels: usize,
    block_size: usize,
    passthrough: bool,
    fifo_cap: usize,
    in_fifo: Vec<Vec<f32>>,
    in_read: usize,
    in_write: usize,
    in_len: usize,
    out_fifo: Vec<Vec<f32>>,
    out_read: usize,
    out_write: usize,
    out_len: usize,
    proc_in: Vec<Vec<f32>>,
    proc_out: Vec<Vec<f32>>,
}

impl BlockAdapter {
    /// Create a general-purpose `BlockAdapter` for `channels` planar channels and fixed plugin
    /// `block_size` (supports arbitrary/variable `fpp`, including non-power-of-two sizes like
    /// `48, 64, 96, 128, 256, 512`).
    ///
    /// All internal buffers are allocated once here; subsequent `process*` calls perform zero
    /// heap allocations (for `channels <= 64`).
    pub fn new(channels: usize, block_size: usize) -> Result<Self> {
        Self::build(channels, block_size, false)
    }

    /// Create a `BlockAdapter` tailored to a known fixed packet size `fpp`.
    ///
    /// When `fpp == block_size`, enables a **0-latency direct pass-through fast path** (zero
    /// ring-buffer delay). Otherwise uses the general ring-buffer adapter with constant latency
    /// `block_size`.
    pub fn for_packet_size(channels: usize, fpp: usize, block_size: usize) -> Result<Self> {
        if fpp == 0 {
            return Err(Vst3Error::InvalidArgument("BlockAdapter fpp must be >= 1"));
        }
        Self::build(channels, block_size, fpp == block_size)
    }

    fn build(channels: usize, block_size: usize, passthrough: bool) -> Result<Self> {
        if channels == 0 {
            return Err(Vst3Error::InvalidArgument("BlockAdapter channels must be >= 1"));
        }
        if block_size == 0 {
            return Err(Vst3Error::InvalidArgument("BlockAdapter block_size must be >= 1"));
        }
        let fifo_cap = block_size
            .checked_mul(2)
            .ok_or(Vst3Error::InvalidArgument("BlockAdapter block_size overflow"))?;

        let (in_fifo, out_fifo, out_write, out_len) = if passthrough {
            (Vec::new(), Vec::new(), 0, 0)
        } else {
            (
                (0..channels).map(|_| vec![0.0f32; fifo_cap]).collect(),
                (0..channels).map(|_| vec![0.0f32; fifo_cap]).collect(),
                block_size,
                block_size, // primed with `block_size` zeros for exact constant latency
            )
        };
        let proc_in = (0..channels).map(|_| vec![0.0f32; block_size]).collect();
        let proc_out = (0..channels).map(|_| vec![0.0f32; block_size]).collect();

        Ok(Self {
            channels,
            block_size,
            passthrough,
            fifo_cap,
            in_fifo,
            in_read: 0,
            in_write: 0,
            in_len: 0,
            out_fifo,
            out_read: 0,
            out_write,
            out_len,
            proc_in,
            proc_out,
        })
    }

    pub fn channels(&self) -> usize {
        self.channels
    }

    pub fn block_size(&self) -> usize {
        self.block_size
    }

    /// True if configured in 0-latency direct pass-through mode (`fpp == block_size`).
    pub fn is_passthrough(&self) -> bool {
        self.passthrough
    }

    /// Exact sample latency introduced by this `BlockAdapter` alone (`0` in passthrough mode,
    /// otherwise `block_size`).
    pub fn adapter_latency_samples(&self) -> usize {
        if self.passthrough {
            0
        } else {
            self.block_size
        }
    }

    /// Combined end-to-end sample latency (`adapter_latency_samples() + plugin_latency_samples`).
    pub fn total_latency_samples(&self, plugin_latency_samples: u32) -> usize {
        self.adapter_latency_samples() + plugin_latency_samples as usize
    }

    /// Clear buffered audio and re-prime the output ring with `block_size` samples of silence
    /// (no-op on rings when in 0-latency passthrough mode).
    pub fn reset(&mut self) {
        for ch in &mut self.in_fifo {
            ch.fill(0.0);
        }
        for ch in &mut self.out_fifo {
            ch.fill(0.0);
        }
        for ch in &mut self.proc_in {
            ch.fill(0.0);
        }
        for ch in &mut self.proc_out {
            ch.fill(0.0);
        }
        self.in_read = 0;
        self.in_write = 0;
        self.in_len = 0;
        self.out_read = 0;
        if self.passthrough {
            self.out_write = 0;
            self.out_len = 0;
        } else {
            self.out_write = self.block_size;
            self.out_len = self.block_size;
        }
    }

    /// Process `frames` planar `f32` samples through a `Vst3Plugin` using fixed `block_size` calls.
    #[cfg(windows)]
    pub fn process_plugin(
        &mut self,
        plugin: &mut Vst3Plugin,
        inputs: &[&[f32]],
        outputs: &mut [&mut [f32]],
        frames: usize,
    ) -> Result<()> {
        self.process_with(inputs, outputs, frames, |in_block, out_block, n| {
            plugin.process_planar(in_block, out_block, n)
        })
    }

    /// Process `frames` planar `f32` samples using an arbitrary fixed-block callback `render_block`.
    ///
    /// `render_block(in_planar, out_planar, block_size)` is invoked zero or more times with exact
    /// length `self.block_size()`. Output samples are bit-transparent for all finite `f32` values
    /// and replace non-finite (`NaN`/`Inf`) samples inline with `0.0`.
    pub fn process_with<F>(
        &mut self,
        inputs: &[&[f32]],
        outputs: &mut [&mut [f32]],
        frames: usize,
        mut render_block: F,
    ) -> Result<()>
    where
        F: FnMut(&[&[f32]], &mut [&mut [f32]], usize) -> Result<()>,
    {
        if inputs.len() < self.channels || outputs.len() < self.channels {
            return Err(Vst3Error::InvalidArgument(
                "BlockAdapter input/output channel count is smaller than configured channels",
            ));
        }
        for ch in 0..self.channels {
            if inputs[ch].len() < frames || outputs[ch].len() < frames {
                return Err(Vst3Error::InvalidArgument(
                    "BlockAdapter input/output channel slice shorter than frames",
                ));
            }
        }
        if frames == 0 {
            return Ok(());
        }

        if self.passthrough {
            if frames != self.block_size {
                return Err(Vst3Error::InvalidArgument(
                    "BlockAdapter in passthrough mode requires frames == block_size",
                ));
            }
            for ch in 0..self.channels {
                self.proc_in[ch].copy_from_slice(&inputs[ch][..frames]);
                self.proc_out[ch].fill(0.0);
            }
            call_planar_callback(
                self.channels,
                self.block_size,
                &self.proc_in,
                &mut self.proc_out,
                &mut render_block,
            )?;
            for ch in 0..self.channels {
                for (dst, &s) in outputs[ch][..frames]
                    .iter_mut()
                    .zip(&self.proc_out[ch][..frames])
                {
                    *dst = if s.is_finite() { s } else { 0.0 };
                }
            }
            return Ok(());
        }

        // Process in chunks of at most `block_size` so `in_fifo` and `out_fifo` (cap = 2 * block_size)
        // never overflow even when caller passes `frames > block_size`.
        let mut offset = 0usize;
        while offset < frames {
            let chunk = (frames - offset).min(self.block_size);

            // 1. Push `chunk` input frames into `in_fifo`.
            for ch in 0..self.channels {
                ring_write(
                    &mut self.in_fifo[ch],
                    self.fifo_cap,
                    self.in_write,
                    &inputs[ch][offset..offset + chunk],
                );
            }
            self.in_write = (self.in_write + chunk) % self.fifo_cap;
            self.in_len += chunk;

            // 2. While a full plugin block is accumulated, run `render_block` and push to `out_fifo`.
            while self.in_len >= self.block_size {
                for ch in 0..self.channels {
                    ring_read(
                        &self.in_fifo[ch],
                        self.fifo_cap,
                        self.in_read,
                        &mut self.proc_in[ch],
                    );
                    self.proc_out[ch].fill(0.0);
                }
                self.in_read = (self.in_read + self.block_size) % self.fifo_cap;
                self.in_len -= self.block_size;

                call_planar_callback(
                    self.channels,
                    self.block_size,
                    &self.proc_in,
                    &mut self.proc_out,
                    &mut render_block,
                )?;

                for ch in 0..self.channels {
                    ring_write_sanitized(
                        &mut self.out_fifo[ch],
                        self.fifo_cap,
                        self.out_write,
                        &self.proc_out[ch],
                    );
                }
                self.out_write = (self.out_write + self.block_size) % self.fifo_cap;
                self.out_len += self.block_size;
            }

            // 3. Pop `chunk` output frames from `out_fifo` (invariant guarantees `out_len >= chunk`).
            debug_assert!(self.out_len >= chunk);
            for ch in 0..self.channels {
                ring_read(
                    &self.out_fifo[ch],
                    self.fifo_cap,
                    self.out_read,
                    &mut outputs[ch][offset..offset + chunk],
                );
            }
            self.out_read = (self.out_read + chunk) % self.fifo_cap;
            self.out_len -= chunk;

            offset += chunk;
        }

        debug_assert_eq!(self.in_len + self.out_len, self.block_size);
        Ok(())
    }
}

fn ring_write(ring: &mut [f32], cap: usize, write_pos: usize, src: &[f32]) {
    let first = (cap - write_pos).min(src.len());
    ring[write_pos..write_pos + first].copy_from_slice(&src[..first]);
    let rem = src.len() - first;
    if rem > 0 {
        ring[..rem].copy_from_slice(&src[first..]);
    }
}

/// Write samples into output ring: bit-transparent for all finite `f32`, non-finite -> `0.0`.
fn ring_write_sanitized(ring: &mut [f32], cap: usize, write_pos: usize, src: &[f32]) {
    let first = (cap - write_pos).min(src.len());
    for (dst, &s) in ring[write_pos..write_pos + first]
        .iter_mut()
        .zip(&src[..first])
    {
        *dst = if s.is_finite() { s } else { 0.0 };
    }
    let rem = src.len() - first;
    if rem > 0 {
        for (dst, &s) in ring[..rem].iter_mut().zip(&src[first..]) {
            *dst = if s.is_finite() { s } else { 0.0 };
        }
    }
}

fn ring_read(ring: &[f32], cap: usize, read_pos: usize, dst: &mut [f32]) {
    let first = (cap - read_pos).min(dst.len());
    dst[..first].copy_from_slice(&ring[read_pos..read_pos + first]);
    let rem = dst.len() - first;
    if rem > 0 {
        dst[first..].copy_from_slice(&ring[..rem]);
    }
}

/// Invoke `render_block` with planar slices using zero heap allocation for `channels <= 64`.
fn call_planar_callback<F>(
    channels: usize,
    block_size: usize,
    proc_in: &[Vec<f32>],
    proc_out: &mut [Vec<f32>],
    render_block: &mut F,
) -> Result<()>
where
    F: FnMut(&[&[f32]], &mut [&mut [f32]], usize) -> Result<()>,
{
    if channels <= MAX_STACK_CHANNELS {
        let mut in_refs: [&[f32]; MAX_STACK_CHANNELS] = [&[]; MAX_STACK_CHANNELS];
        for (dst, src) in in_refs.iter_mut().zip(proc_in.iter()).take(channels) {
            *dst = &src[..block_size];
        }

        // Build `&mut [&mut [f32]]` on the stack with zero heap allocations.
        let mut out_refs: [&mut [f32]; MAX_STACK_CHANNELS] = core::array::from_fn(|_| &mut [][..]);
        for (dst, src) in out_refs.iter_mut().zip(proc_out.iter_mut()).take(channels) {
            *dst = &mut src[..block_size];
        }

        render_block(&in_refs[..channels], &mut out_refs[..channels], block_size)
    } else {
        let in_refs: Vec<&[f32]> = proc_in.iter().map(|v| &v[..block_size]).collect();
        let mut out_refs: Vec<&mut [f32]> =
            proc_out.iter_mut().map(|v| &mut v[..block_size]).collect();
        render_block(&in_refs, &mut out_refs, block_size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_passthrough_sequence(fpp: usize, block_size: usize, total_frames: usize) {
        let mut adapter = BlockAdapter::new(2, block_size).unwrap();
        assert_eq!(adapter.adapter_latency_samples(), block_size);
        assert_eq!(adapter.total_latency_samples(64), block_size + 64);

        let in_l: Vec<f32> = (0..total_frames)
            .map(|i| (i as f32) * 0.00125 + 1.5) // values > 1.0 verify bit-transparency (no clip!)
            .collect();
        let in_r: Vec<f32> = (0..total_frames)
            .map(|i| -((i as f32) * 0.0025 + 2.25))
            .collect();
        let mut out_l = vec![0.0f32; total_frames];
        let mut out_r = vec![0.0f32; total_frames];

        let mut blocks_rendered = 0usize;
        let mut pos = 0usize;
        while pos < total_frames {
            let n = (total_frames - pos).min(fpp);
            let ins: [&[f32]; 2] = [&in_l[pos..pos + n], &in_r[pos..pos + n]];
            let (ol, or) = (&mut out_l[pos..pos + n], &mut out_r[pos..pos + n]);
            let mut outs: [&mut [f32]; 2] = [ol, or];
            adapter
                .process_with(&ins, &mut outs, n, |bi, bo, bs| {
                    assert_eq!(bs, block_size);
                    for ch in 0..2 {
                        bo[ch].copy_from_slice(bi[ch]);
                    }
                    blocks_rendered += 1;
                    Ok(())
                })
                .unwrap();
            pos += n;
        }

        assert_eq!(blocks_rendered, total_frames / block_size);
        // First `block_size` frames are exact initial silence.
        for i in 0..block_size {
            assert_eq!(out_l[i].to_bits(), 0.0f32.to_bits(), "initial silence L at {i}");
            assert_eq!(out_r[i].to_bits(), 0.0f32.to_bits(), "initial silence R at {i}");
        }
        // Remaining frames are bit-exact shifted by `block_size` (including > +1.0 / < -1.0!).
        for i in block_size..total_frames {
            assert_eq!(
                out_l[i].to_bits(),
                in_l[i - block_size].to_bits(),
                "sample-accurate continuity L at {i} (fpp={fpp}, bs={block_size})"
            );
            assert_eq!(
                out_r[i].to_bits(),
                in_r[i - block_size].to_bits(),
                "sample-accurate continuity R at {i} (fpp={fpp}, bs={block_size})"
            );
        }
    }

    #[test]
    fn sample_accurate_continuity_fpp8_and_fpp32() {
        run_passthrough_sequence(8, 64, 1024);
        run_passthrough_sequence(8, 128, 2048);
        run_passthrough_sequence(32, 128, 2048);
        run_passthrough_sequence(32, 256, 2048);
        run_passthrough_sequence(16, 512, 4096);
    }

    #[test]
    fn sample_accurate_continuity_non_dividing_and_large_fpp() {
        run_passthrough_sequence(13, 128, 2048);
        run_passthrough_sequence(300, 128, 2048);
        run_passthrough_sequence(8, 48, 960);
        run_passthrough_sequence(16, 96, 960);
    }

    #[test]
    fn zero_latency_passthrough_when_fpp_matches_block_size() {
        let mut adapter = BlockAdapter::for_packet_size(2, 64, 64).unwrap();
        assert!(adapter.is_passthrough());
        assert_eq!(adapter.adapter_latency_samples(), 0);
        assert_eq!(adapter.total_latency_samples(0), 0);

        let in_l: Vec<f32> = (0..64).map(|i| i as f32 * 0.1 - 2.5).collect();
        let in_r: Vec<f32> = (0..64).map(|i| -(i as f32) * 0.2 + 3.0).collect();
        let mut out_l = vec![0.0f32; 64];
        let mut out_r = vec![0.0f32; 64];
        let ins: [&[f32]; 2] = [&in_l, &in_r];
        let mut outs: [&mut [f32]; 2] = [&mut out_l, &mut out_r];
        adapter
            .process_with(&ins, &mut outs, 64, |bi, bo, bs| {
                assert_eq!(bs, 64);
                bo[0].copy_from_slice(bi[0]);
                bo[1].copy_from_slice(bi[1]);
                Ok(())
            })
            .unwrap();
        for i in 0..64 {
            assert_eq!(out_l[i].to_bits(), in_l[i].to_bits());
            assert_eq!(out_r[i].to_bits(), in_r[i].to_bits());
        }
    }

    #[test]
    fn non_finite_output_guard_is_bit_transparent_for_finite_samples() {
        let mut adapter = BlockAdapter::new(1, 4).unwrap();
        let input = [1.5f32, -3.25, f32::NAN, f32::INFINITY, 0.25, -0.5, 0.75, -1.0];
        let mut output = [0.0f32; 8];
        let ins: [&[f32]; 1] = [&input];
        let mut outs: [&mut [f32]; 1] = [&mut output];
        adapter
            .process_with(&ins, &mut outs, 8, |bi, bo, _| {
                bo[0].copy_from_slice(bi[0]);
                Ok(())
            })
            .unwrap();
        // First 4 samples are adapter latency silence; samples 4..8 correspond to input[0..4].
        assert_eq!(output[4].to_bits(), 1.5f32.to_bits());
        assert_eq!(output[5].to_bits(), (-3.25f32).to_bits());
        assert_eq!(output[6], 0.0);
        assert_eq!(output[7], 0.0);
    }
}
