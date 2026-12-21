//! Zero-BTF eBPF XDP bytecode builder for SoundGrid Layer-2 classification.
//!
//! This module emits raw Linux eBPF instructions (`struct bpf_insn`) with zero
//! `/sys/kernel/btf/vmlinux`, `clang`, or `libbpf` dependency. It compiles and is
//! unit-tested on all platforms (including Windows).
//!
//! The loaded eBPF program declares `Dual MPL/GPL` license metadata as required by the
//! Linux kernel verifier for `bpf_redirect_map` / XDP helpers, while all Rust source
//! code in this crate remains MPL-2.0-licensed.

use crate::config::{MixedNetFilter, SoundGridFilter};
use crate::stats::XdpFilterStats;
use soundflex_protocol::eth::{Mac, ETH_TYPE_SOUNDGRID, ETH_TYPE_VLAN};

/// License string passed to `BPF_PROG_LOAD` so the Linux kernel verifier allows
/// GPL-gated XDP redirect helpers (`bpf_redirect_map`).
pub const EBPF_LICENSE: &[u8] = b"Dual MPL/GPL\0";

/// XDP action return values (`enum xdp_action` in `<linux/bpf.h>`).
pub const XDP_ABORTED: u32 = 0;
pub const XDP_DROP: u32 = 1;
pub const XDP_PASS: u32 = 2;
pub const XDP_TX: u32 = 3;
pub const XDP_REDIRECT: u32 = 4;

/// Common EtherTypes checked by the eBPF classifier.
pub const ETH_TYPE_IPV4: u16 = 0x0800;
pub const ETH_TYPE_ARP: u16 = 0x0806;
pub const ETH_TYPE_IPV6: u16 = 0x86dd;

/// Bit flags stored in `BpfFilterConfig::flags`.
pub const CFG_FLAG_DROP_MIXED_NET_NOISE: u8 = 1 << 0;
pub const CFG_FLAG_PASS_BROADCAST_ARP: u8 = 1 << 1;
pub const CFG_FLAG_DROP_SELF_SRC: u8 = 1 << 2;
pub const CFG_FLAG_SG_CONTROL_ONLY: u8 = 1 << 3;
pub const CFG_FLAG_SG_UNICAST_AUDIO_ONLY: u8 = 1 << 4;

/// Configuration record stored at key `0` in `cfg_map` (`BPF_MAP_TYPE_ARRAY`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BpfFilterConfig {
    /// Local interface unicast MAC address in wire byte order.
    pub local_mac: [u8; 6],
    /// Bitmask of `CFG_FLAG_*` bits.
    pub flags: u8,
    pub reserved0: u8,
    pub reserved1: [u32; 2],
}

impl BpfFilterConfig {
    pub const fn from_policy(
        local_mac: Mac,
        sg_filter: SoundGridFilter,
        drop_self_src: bool,
        mixed_net: MixedNetFilter,
    ) -> Self {
        let mut flags = 0u8;
        if mixed_net.drop_unrelated_noise {
            flags |= CFG_FLAG_DROP_MIXED_NET_NOISE;
        }
        if mixed_net.pass_broadcast_arp {
            flags |= CFG_FLAG_PASS_BROADCAST_ARP;
        }
        if drop_self_src {
            flags |= CFG_FLAG_DROP_SELF_SRC;
        }
        match sg_filter {
            SoundGridFilter::All => {}
            SoundGridFilter::ControlOnly => flags |= CFG_FLAG_SG_CONTROL_ONLY,
            SoundGridFilter::ControlAndUnicastAudio => flags |= CFG_FLAG_SG_UNICAST_AUDIO_ONLY,
        }
        Self {
            local_mac: local_mac.0,
            flags,
            reserved0: 0,
            reserved1: [0; 2],
        }
    }
}

/// Per-CPU counters record stored at key `0` in `stats_map` (`BPF_MAP_TYPE_PERCPU_ARRAY`).
///
/// Field byte offsets are hard-coded into the eBPF bytecode below:
/// - `0`: `sg_redirected`
/// - `8`: `sg_redirect_fallback`
/// - `16`: `sg_filtered_drop`
/// - `24`: `unicast_ip_arp_pass`
/// - `32`: `noise_dropped`
/// - `40`: `other_passed`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BpfFilterStatsRaw {
    pub sg_redirected: u64,
    pub sg_redirect_fallback: u64,
    pub sg_filtered_drop: u64,
    pub unicast_ip_arp_pass: u64,
    pub noise_dropped: u64,
    pub other_passed: u64,
}

impl BpfFilterStatsRaw {
    pub fn accumulate_into(&self, dst: &mut XdpFilterStats) {
        dst.sg_redirected = dst.sg_redirected.wrapping_add(self.sg_redirected);
        dst.sg_redirect_fallback = dst
            .sg_redirect_fallback
            .wrapping_add(self.sg_redirect_fallback);
        dst.sg_filtered_drop = dst.sg_filtered_drop.wrapping_add(self.sg_filtered_drop);
        dst.unicast_ip_arp_pass = dst
            .unicast_ip_arp_pass
            .wrapping_add(self.unicast_ip_arp_pass);
        dst.noise_dropped = dst.noise_dropped.wrapping_add(self.noise_dropped);
        dst.other_passed = dst.other_passed.wrapping_add(self.other_passed);
    }
}

const STAT_OFF_SG_REDIRECTED: i16 = 0;
const STAT_OFF_SG_REDIRECT_FALLBACK: i16 = 8;
const STAT_OFF_SG_FILTERED_DROP: i16 = 16;
const STAT_OFF_UNICAST_IP_ARP_PASS: i16 = 24;
const STAT_OFF_NOISE_DROPPED: i16 = 32;
const STAT_OFF_OTHER_PASSED: i16 = 40;

/// Raw Linux eBPF instruction matching `struct bpf_insn` in `<linux/bpf.h>`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    #[inline]
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        #[cfg(target_endian = "little")]
        let regs = (src << 4) | (dst & 0x0f);
        #[cfg(target_endian = "big")]
        let regs = (dst << 4) | (src & 0x0f);
        Self {
            code,
            regs,
            off,
            imm,
        }
    }

    #[inline]
    pub const fn dst_reg(self) -> u8 {
        #[cfg(target_endian = "little")]
        {
            self.regs & 0x0f
        }
        #[cfg(target_endian = "big")]
        {
            self.regs >> 4
        }
    }

    #[inline]
    pub const fn src_reg(self) -> u8 {
        #[cfg(target_endian = "little")]
        {
            self.regs >> 4
        }
        #[cfg(target_endian = "big")]
        {
            self.regs & 0x0f
        }
    }
}

// eBPF instruction encoding constants (`<linux/bpf_common.h>` + `<linux/bpf.h>`).
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_ST: u8 = 0x02;
const BPF_STX: u8 = 0x03;
const BPF_ALU: u8 = 0x04;
const BPF_JMP: u8 = 0x05;
const BPF_ALU64: u8 = 0x07;

const BPF_W: u8 = 0x00;
const BPF_H: u8 = 0x08;
const BPF_B: u8 = 0x10;
const BPF_DW: u8 = 0x18;

const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;

const BPF_ADD: u8 = 0x00;
const BPF_MOV: u8 = 0xb0;

const BPF_JA: u8 = 0x00;
const BPF_JEQ: u8 = 0x10;
const BPF_JGT: u8 = 0x20;
const BPF_JSET: u8 = 0x40;
const BPF_JNE: u8 = 0x50;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;

const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;

const BPF_PSEUDO_MAP_FD: u8 = 1;
const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_FUNC_REDIRECT_MAP: i32 = 51;

// `struct xdp_md` field byte offsets (independent of BTF).
const XDP_MD_OFF_DATA: i16 = 0;
const XDP_MD_OFF_DATA_END: i16 = 4;
const XDP_MD_OFF_RX_QUEUE_INDEX: i16 = 16;

// eBPF register numbers.
const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R4: u8 = 4;
const R5: u8 = 5;
const R6: u8 = 6; // saved ctx (`struct xdp_md *`)
const R7: u8 = 7; // saved `BpfFilterConfig *`
const R8: u8 = 8; // saved `BpfFilterStatsRaw *`
const R10: u8 = 10; // stack frame pointer

/// Convert a big-endian EtherType to the host-endian `u16` value observed by a raw
/// `BPF_LDX | BPF_MEM | BPF_H` load from packet memory (zero-extended into 64 bits).
#[inline]
const fn wire_u16_imm(be_val: u16) -> i32 {
    u16::from_ne_bytes(be_val.to_be_bytes()) as i32
}

/// Map file descriptors relocated into `BPF_LD_IMM64(BPF_PSEUDO_MAP_FD)` instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XdpMapFds {
    pub xsks_map_fd: i32,
    pub cfg_map_fd: i32,
    pub stats_map_fd: i32,
}

/// Minimal label-resolving eBPF assembler.
struct Asm {
    insns: Vec<BpfInsn>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, usize)>, // (insn_idx, label_id)
}

impl Asm {
    fn new() -> Self {
        Self {
            insns: Vec::with_capacity(128),
            labels: Vec::new(),
            fixups: Vec::new(),
        }
    }

    fn new_label(&mut self) -> usize {
        let id = self.labels.len();
        self.labels.push(None);
        id
    }

    fn bind(&mut self, label: usize) {
        debug_assert!(self.labels[label].is_none(), "label bound twice");
        self.labels[label] = Some(self.insns.len());
    }

    fn emit(&mut self, insn: BpfInsn) {
        self.insns.push(insn);
    }

    fn mov64_reg(&mut self, dst: u8, src: u8) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0));
    }

    fn mov64_imm(&mut self, dst: u8, imm: i32) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm));
    }

    fn mov32_imm(&mut self, dst: u8, imm: i32) {
        self.emit(BpfInsn::new(BPF_ALU | BPF_MOV | BPF_K, dst, 0, 0, imm));
    }

    fn add64_imm(&mut self, dst: u8, imm: i32) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm));
    }

    fn ldx(&mut self, size: u8, dst: u8, src: u8, off: i16) {
        self.emit(BpfInsn::new(BPF_LDX | BPF_MEM | size, dst, src, off, 0));
    }

    fn st_imm(&mut self, size: u8, dst: u8, off: i16, imm: i32) {
        self.emit(BpfInsn::new(BPF_ST | BPF_MEM | size, dst, 0, off, imm));
    }

    fn stx(&mut self, size: u8, dst: u8, src: u8, off: i16) {
        self.emit(BpfInsn::new(BPF_STX | BPF_MEM | size, dst, src, off, 0));
    }

    fn ld_map_fd(&mut self, dst: u8, map_fd: i32) {
        self.emit(BpfInsn::new(
            BPF_LD | BPF_DW | BPF_IMM,
            dst,
            BPF_PSEUDO_MAP_FD,
            0,
            map_fd,
        ));
        self.emit(BpfInsn::new(0, 0, 0, 0, 0));
    }

    fn call(&mut self, helper_id: i32) {
        self.emit(BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, helper_id));
    }

    fn exit(&mut self) {
        self.emit(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
    }

    fn jmp(&mut self, label: usize) {
        let idx = self.insns.len();
        self.emit(BpfInsn::new(BPF_JMP | BPF_JA, 0, 0, 0, 0));
        self.fixups.push((idx, label));
    }

    fn jmp_imm(&mut self, op: u8, dst: u8, imm: i32, label: usize) {
        let idx = self.insns.len();
        self.emit(BpfInsn::new(BPF_JMP | op | BPF_K, dst, 0, 0, imm));
        self.fixups.push((idx, label));
    }

    fn jmp_reg(&mut self, op: u8, dst: u8, src: u8, label: usize) {
        let idx = self.insns.len();
        self.emit(BpfInsn::new(BPF_JMP | op | BPF_X, dst, src, 0, 0));
        self.fixups.push((idx, label));
    }

    /// Jump to `target` when `(reg & mask) == 0`.
    fn jmp_if_not_set(&mut self, reg: u8, mask: i32, target: usize) {
        let skip = self.new_label();
        self.jmp_imm(BPF_JSET, reg, mask, skip);
        self.jmp(target);
        self.bind(skip);
    }

    /// Increment `*(u64 *)(R8 + stat_off)` (per-CPU array element, no lock required).
    fn inc_stat(&mut self, stat_off: i16) {
        self.ldx(BPF_DW, R3, R8, stat_off);
        self.add64_imm(R3, 1);
        self.stx(BPF_DW, R8, R3, stat_off);
    }

    fn finish(mut self) -> Vec<BpfInsn> {
        for (insn_idx, label) in self.fixups {
            let target = self.labels[label].expect("unbound eBPF jump label");
            let delta = (target as isize) - (insn_idx as isize) - 1;
            let off = i16::try_from(delta).expect("eBPF jump offset overflow");
            self.insns[insn_idx].off = off;
        }
        self.insns
    }
}

/// Build the zero-BTF XDP eBPF classifier program bound to `maps`.
///
/// Classification rules:
/// 1. Plain SoundGrid (`0x8908`) and 802.1Q (`0x8100`) inner `0x8908`:
///    - Applies optional SoundGrid sub-filters (`drop_self_src`, `control_only`, `unicast_audio_only`);
///    - Redirects to `xsks_map[ctx->rx_queue_index]` via `bpf_redirect_map` (falling back to `XDP_PASS`
///      if the queue has no registered XSK).
/// 2. Local unicast (`dst_mac == cfg.local_mac`) IPv4 (`0x0800`), ARP (`0x0806`), or IPv6 (`0x86DD`)
///    (plain or 802.1Q-tagged):
///    - Always returns `XDP_PASS` so host management/control networking keeps working.
/// 3. All other frames (unrelated broadcast like Art-Net, mixed-network multicast like NDI/mDNS,
///    or stray non-local unicast):
///    - If `CFG_FLAG_DROP_MIXED_NET_NOISE` is set (default): returns `XDP_DROP` (unless
///      `CFG_FLAG_PASS_BROADCAST_ARP` is set and the frame is broadcast ARP).
///    - Otherwise: returns `XDP_PASS`.
pub fn build_xdp_program(maps: XdpMapFds) -> Vec<BpfInsn> {
    let mut a = Asm::new();

    let lbl_ret_pass = a.new_label();
    let lbl_sg_plain = a.new_label();
    let lbl_sg_vlan = a.new_label();
    let lbl_check_audio_plain = a.new_label();
    let lbl_check_audio_vlan = a.new_label();
    let lbl_do_redirect = a.new_label();
    let lbl_redirect_fallback = a.new_label();
    let lbl_sg_filtered_drop = a.new_label();
    let lbl_non_sg = a.new_label();
    let lbl_not_local_unicast = a.new_label();
    let lbl_check_drop_noise = a.new_label();
    let lbl_pass_local_ip_arp = a.new_label();
    let lbl_drop_noise = a.new_label();
    let lbl_pass_other = a.new_label();

    // Save `ctx` pointer in R6.
    a.mov64_reg(R6, R1);

    // Put key = 0u32 at [R10 - 4].
    a.st_imm(BPF_W, R10, -4, 0);

    // R7 = bpf_map_lookup_elem(cfg_map, &key)
    a.ld_map_fd(R1, maps.cfg_map_fd);
    a.mov64_reg(R2, R10);
    a.add64_imm(R2, -4);
    a.call(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jmp_imm(BPF_JEQ, R0, 0, lbl_ret_pass);
    a.mov64_reg(R7, R0);

    // R8 = bpf_map_lookup_elem(stats_map, &key)
    a.ld_map_fd(R1, maps.stats_map_fd);
    a.mov64_reg(R2, R10);
    a.add64_imm(R2, -4);
    a.call(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jmp_imm(BPF_JEQ, R0, 0, lbl_ret_pass);
    a.mov64_reg(R8, R0);

    // Load packet pointers from `struct xdp_md` (R1 = data, R2 = data_end).
    a.ldx(BPF_W, R1, R6, XDP_MD_OFF_DATA);
    a.ldx(BPF_W, R2, R6, XDP_MD_OFF_DATA_END);

    // Ensure at least 14-byte Ethernet II header.
    a.mov64_reg(R3, R1);
    a.add64_imm(R3, 14);
    a.jmp_reg(BPF_JGT, R3, R2, lbl_drop_noise);

    // R4 = ethertype at offset 12.
    a.ldx(BPF_H, R4, R1, 12);
    a.jmp_imm(BPF_JEQ, R4, wire_u16_imm(ETH_TYPE_SOUNDGRID), lbl_sg_plain);
    a.jmp_imm(BPF_JNE, R4, wire_u16_imm(ETH_TYPE_VLAN), lbl_non_sg);

    // 802.1Q VLAN frame: verify 18-byte header and read inner EtherType at offset 16.
    a.mov64_reg(R3, R1);
    a.add64_imm(R3, 18);
    a.jmp_reg(BPF_JGT, R3, R2, lbl_drop_noise);
    a.ldx(BPF_H, R4, R1, 16);
    a.jmp_imm(BPF_JEQ, R4, wire_u16_imm(ETH_TYPE_SOUNDGRID), lbl_sg_vlan);
    a.jmp(lbl_non_sg);

    // --- Plain SoundGrid (`0x8908`, opcode at byte 24) ---
    a.bind(lbl_sg_plain);
    a.ldx(BPF_B, R5, R7, 6); // cfg.flags
    let sg_subfilter_mask =
        (CFG_FLAG_DROP_SELF_SRC | CFG_FLAG_SG_CONTROL_ONLY | CFG_FLAG_SG_UNICAST_AUDIO_ONLY) as i32;
    a.jmp_if_not_set(R5, sg_subfilter_mask, lbl_do_redirect);
    // Optional drop_self_src: compare src_mac [6..12] with cfg.local_mac [0..6].
    a.jmp_if_not_set(R5, CFG_FLAG_DROP_SELF_SRC as i32, lbl_check_audio_plain);
    a.ldx(BPF_W, R3, R1, 6);
    a.ldx(BPF_W, R0, R7, 0);
    a.jmp_reg(BPF_JNE, R3, R0, lbl_check_audio_plain);
    a.ldx(BPF_H, R3, R1, 10);
    a.ldx(BPF_H, R0, R7, 4);
    a.jmp_reg(BPF_JEQ, R3, R0, lbl_sg_filtered_drop);

    a.bind(lbl_check_audio_plain);
    let audio_mask = (CFG_FLAG_SG_CONTROL_ONLY | CFG_FLAG_SG_UNICAST_AUDIO_ONLY) as i32;
    a.jmp_if_not_set(R5, audio_mask, lbl_do_redirect);
    // Bounds check byte 24 (SoundGrid CommonHeader.opcode).
    a.mov64_reg(R3, R1);
    a.add64_imm(R3, 25);
    a.jmp_reg(BPF_JGT, R3, R2, lbl_do_redirect);
    a.ldx(BPF_B, R0, R1, 24);
    a.jmp_imm(BPF_JNE, R0, 0, lbl_do_redirect); // opcode != 0 => control frame
    a.jmp_imm(
        BPF_JSET,
        R5,
        CFG_FLAG_SG_CONTROL_ONLY as i32,
        lbl_sg_filtered_drop,
    );
    // unicast_audio_only: allow audio only if dst_mac [0..6] == cfg.local_mac [0..6].
    a.ldx(BPF_W, R3, R1, 0);
    a.ldx(BPF_W, R0, R7, 0);
    a.jmp_reg(BPF_JNE, R3, R0, lbl_sg_filtered_drop);
    a.ldx(BPF_H, R3, R1, 4);
    a.ldx(BPF_H, R0, R7, 4);
    a.jmp_reg(BPF_JEQ, R3, R0, lbl_do_redirect);
    a.jmp(lbl_sg_filtered_drop);

    // --- 802.1Q VLAN SoundGrid (`0x8100` + `0x8908`, opcode at byte 28) ---
    a.bind(lbl_sg_vlan);
    a.ldx(BPF_B, R5, R7, 6);
    a.jmp_if_not_set(R5, sg_subfilter_mask, lbl_do_redirect);
    a.jmp_if_not_set(R5, CFG_FLAG_DROP_SELF_SRC as i32, lbl_check_audio_vlan);
    a.ldx(BPF_W, R3, R1, 6);
    a.ldx(BPF_W, R0, R7, 0);
    a.jmp_reg(BPF_JNE, R3, R0, lbl_check_audio_vlan);
    a.ldx(BPF_H, R3, R1, 10);
    a.ldx(BPF_H, R0, R7, 4);
    a.jmp_reg(BPF_JEQ, R3, R0, lbl_sg_filtered_drop);

    a.bind(lbl_check_audio_vlan);
    a.jmp_if_not_set(R5, audio_mask, lbl_do_redirect);
    // Bounds check byte 28 (VLAN-tagged SoundGrid CommonHeader.opcode).
    a.mov64_reg(R3, R1);
    a.add64_imm(R3, 29);
    a.jmp_reg(BPF_JGT, R3, R2, lbl_do_redirect);
    a.ldx(BPF_B, R0, R1, 28);
    a.jmp_imm(BPF_JNE, R0, 0, lbl_do_redirect);
    a.jmp_imm(
        BPF_JSET,
        R5,
        CFG_FLAG_SG_CONTROL_ONLY as i32,
        lbl_sg_filtered_drop,
    );
    a.ldx(BPF_W, R3, R1, 0);
    a.ldx(BPF_W, R0, R7, 0);
    a.jmp_reg(BPF_JNE, R3, R0, lbl_sg_filtered_drop);
    a.ldx(BPF_H, R3, R1, 4);
    a.ldx(BPF_H, R0, R7, 4);
    a.jmp_reg(BPF_JEQ, R3, R0, lbl_do_redirect);
    a.jmp(lbl_sg_filtered_drop);

    // --- SoundGrid redirect to XSKMAP[ctx->rx_queue_index] ---
    a.bind(lbl_do_redirect);
    a.ld_map_fd(R1, maps.xsks_map_fd);
    a.ldx(BPF_W, R2, R6, XDP_MD_OFF_RX_QUEUE_INDEX);
    a.mov64_imm(R3, XDP_PASS as i32); // fallback if queue is not bound
    a.call(BPF_FUNC_REDIRECT_MAP);
    a.jmp_imm(BPF_JNE, R0, XDP_REDIRECT as i32, lbl_redirect_fallback);
    a.inc_stat(STAT_OFF_SG_REDIRECTED);
    a.exit();

    a.bind(lbl_redirect_fallback);
    a.inc_stat(STAT_OFF_SG_REDIRECT_FALLBACK);
    a.exit();

    a.bind(lbl_sg_filtered_drop);
    a.inc_stat(STAT_OFF_SG_FILTERED_DROP);
    a.mov64_imm(R0, XDP_DROP as i32);
    a.exit();

    // --- Non-SoundGrid frames (R4 holds effective EtherType) ---
    a.bind(lbl_non_sg);
    // Check if dst_mac [0..6] == cfg.local_mac [0..6] (local unicast).
    a.ldx(BPF_W, R3, R1, 0);
    a.ldx(BPF_W, R0, R7, 0);
    a.jmp_reg(BPF_JNE, R3, R0, lbl_not_local_unicast);
    a.ldx(BPF_H, R3, R1, 4);
    a.ldx(BPF_H, R0, R7, 4);
    a.jmp_reg(BPF_JNE, R3, R0, lbl_not_local_unicast);

    // Local unicast IPv4 / ARP / IPv6 -> XDP_PASS.
    a.jmp_imm(BPF_JEQ, R4, wire_u16_imm(ETH_TYPE_IPV4), lbl_pass_local_ip_arp);
    a.jmp_imm(BPF_JEQ, R4, wire_u16_imm(ETH_TYPE_ARP), lbl_pass_local_ip_arp);
    a.jmp_imm(BPF_JEQ, R4, wire_u16_imm(ETH_TYPE_IPV6), lbl_pass_local_ip_arp);
    a.jmp(lbl_check_drop_noise);

    a.bind(lbl_not_local_unicast);
    a.ldx(BPF_B, R5, R7, 6);
    a.jmp_if_not_set(R5, CFG_FLAG_DROP_MIXED_NET_NOISE as i32, lbl_pass_other);
    // Optional broadcast ARP passthrough when configured.
    a.jmp_if_not_set(R5, CFG_FLAG_PASS_BROADCAST_ARP as i32, lbl_drop_noise);
    a.jmp_imm(BPF_JNE, R4, wire_u16_imm(ETH_TYPE_ARP), lbl_drop_noise);
    // Verify dst_mac == ff:ff:ff:ff:ff:ff (use 32-bit mov for unsigned 0xffff_ffff).
    a.ldx(BPF_W, R3, R1, 0);
    a.mov32_imm(R0, -1); // zero-extended 0x0000_0000_ffff_ffff
    a.jmp_reg(BPF_JNE, R3, R0, lbl_drop_noise);
    a.ldx(BPF_H, R3, R1, 4);
    a.jmp_imm(BPF_JEQ, R3, 0xffff, lbl_pass_other);
    a.jmp(lbl_drop_noise);

    a.bind(lbl_check_drop_noise);
    a.ldx(BPF_B, R5, R7, 6);
    a.jmp_imm(BPF_JSET, R5, CFG_FLAG_DROP_MIXED_NET_NOISE as i32, lbl_drop_noise);
    a.jmp(lbl_pass_other);

    a.bind(lbl_pass_local_ip_arp);
    a.inc_stat(STAT_OFF_UNICAST_IP_ARP_PASS);
    a.mov64_imm(R0, XDP_PASS as i32);
    a.exit();

    a.bind(lbl_drop_noise);
    a.inc_stat(STAT_OFF_NOISE_DROPPED);
    a.mov64_imm(R0, XDP_DROP as i32);
    a.exit();

    a.bind(lbl_pass_other);
    a.inc_stat(STAT_OFF_OTHER_PASSED);
    a.mov64_imm(R0, XDP_PASS as i32);
    a.exit();

    // Unreachable null-map safety fallback required by verifier.
    a.bind(lbl_ret_pass);
    a.mov64_imm(R0, XDP_PASS as i32);
    a.exit();

    a.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE_XSK_MAP_FD: i32 = 101;
    const FAKE_CFG_MAP_FD: i32 = 102;
    const FAKE_STATS_MAP_FD: i32 = 103;

    #[derive(Clone, Copy)]
    enum PtrTag {
        Scalar,
        Ctx,
        Stack,
        Cfg,
        Stats,
        Pkt,
        PktEnd,
    }

    /// Minimal exact eBPF VM for cross-platform unit testing of the emitted bytecode.
    fn eval_xdp(
        insns: &[BpfInsn],
        pkt: &[u8],
        rx_queue: u32,
        xsk_bound: bool,
        cfg: &BpfFilterConfig,
        stats: &mut BpfFilterStatsRaw,
    ) -> u32 {
        let mut regs = [0u64; 11];
        let mut tags = [PtrTag::Scalar; 11];
        let mut stack = [0u8; 64];

        // Virtual base addresses for distinct pointer spaces.
        const BASE_CTX: u64 = 0x1000_0000;
        const BASE_STACK: u64 = 0x2000_0000;
        const BASE_CFG: u64 = 0x3000_0000;
        const BASE_STATS: u64 = 0x4000_0000;
        const BASE_PKT: u64 = 0x5000_0000;

        let mut cfg_bytes = [0u8; core::mem::size_of::<BpfFilterConfig>()];
        cfg_bytes[0..6].copy_from_slice(&cfg.local_mac);
        cfg_bytes[6] = cfg.flags;

        let mut stats_bytes = [0u8; core::mem::size_of::<BpfFilterStatsRaw>()];
        let write_u64_ne = |buf: &mut [u8], off: usize, val: u64| {
            buf[off..off + 8].copy_from_slice(&val.to_ne_bytes());
        };
        let read_u64_ne = |buf: &[u8], off: usize| -> u64 {
            u64::from_ne_bytes(buf[off..off + 8].try_into().unwrap())
        };
        write_u64_ne(&mut stats_bytes, 0, stats.sg_redirected);
        write_u64_ne(&mut stats_bytes, 8, stats.sg_redirect_fallback);
        write_u64_ne(&mut stats_bytes, 16, stats.sg_filtered_drop);
        write_u64_ne(&mut stats_bytes, 24, stats.unicast_ip_arp_pass);
        write_u64_ne(&mut stats_bytes, 32, stats.noise_dropped);
        write_u64_ne(&mut stats_bytes, 40, stats.other_passed);

        regs[1] = BASE_CTX;
        tags[1] = PtrTag::Ctx;
        regs[10] = BASE_STACK + stack.len() as u64;
        tags[10] = PtrTag::Stack;

        let mut pc = 0usize;
        let mut steps = 0usize;
        while pc < insns.len() {
            steps += 1;
            assert!(steps < 500, "eBPF program exceeded step bound");
            let insn = insns[pc];
            let dst = insn.dst_reg() as usize;
            let src = insn.src_reg() as usize;
            let cls = insn.code & 0x07;
            let op = insn.code & 0xf0;
            let src_mode = insn.code & 0x08;
            let size = insn.code & 0x18;

            match cls {
                BPF_LD if insn.code == (BPF_LD | BPF_DW | BPF_IMM) => {
                    assert_eq!(src, BPF_PSEUDO_MAP_FD as usize);
                    regs[dst] = insn.imm as u32 as u64;
                    tags[dst] = PtrTag::Scalar;
                    pc += 2;
                    continue;
                }
                BPF_ALU64 => {
                    let rhs = if src_mode == BPF_X {
                        regs[src]
                    } else {
                        insn.imm as i64 as u64
                    };
                    match op {
                        BPF_MOV => {
                            regs[dst] = rhs;
                            tags[dst] = if src_mode == BPF_X {
                                tags[src]
                            } else {
                                PtrTag::Scalar
                            };
                        }
                        BPF_ADD => {
                            regs[dst] = regs[dst].wrapping_add(rhs);
                        }
                        _ => panic!("unhandled ALU64 op 0x{op:x}"),
                    }
                }
                BPF_ALU => {
                    let rhs = if src_mode == BPF_X {
                        regs[src] as u32
                    } else {
                        insn.imm as u32
                    };
                    match op {
                        BPF_MOV => {
                            regs[dst] = rhs as u64;
                            tags[dst] = PtrTag::Scalar;
                        }
                        _ => panic!("unhandled ALU32 op 0x{op:x}"),
                    }
                }
                BPF_ST => {
                    assert!(matches!(tags[dst], PtrTag::Stack));
                    let addr = (regs[dst] as i64 + insn.off as i64) as u64 - BASE_STACK;
                    let off = addr as usize;
                    assert_eq!(size, BPF_W);
                    stack[off..off + 4].copy_from_slice(&insn.imm.to_ne_bytes());
                }
                BPF_LDX => {
                    let off = insn.off as i64;
                    let load_slice = |buf: &[u8], idx: usize, sz: u8| -> u64 {
                        match sz {
                            BPF_B => buf[idx] as u64,
                            BPF_H => u16::from_ne_bytes(buf[idx..idx + 2].try_into().unwrap()) as u64,
                            BPF_W => u32::from_ne_bytes(buf[idx..idx + 4].try_into().unwrap()) as u64,
                            BPF_DW => u64::from_ne_bytes(buf[idx..idx + 8].try_into().unwrap()),
                            _ => unreachable!(),
                        }
                    };
                    match tags[src] {
                        PtrTag::Ctx => {
                            assert_eq!(size, BPF_W);
                            match off {
                                0 => {
                                    regs[dst] = BASE_PKT;
                                    tags[dst] = PtrTag::Pkt;
                                }
                                4 => {
                                    regs[dst] = BASE_PKT + pkt.len() as u64;
                                    tags[dst] = PtrTag::PktEnd;
                                }
                                16 => {
                                    regs[dst] = rx_queue as u64;
                                    tags[dst] = PtrTag::Scalar;
                                }
                                _ => panic!("unexpected xdp_md offset {off}"),
                            }
                        }
                        PtrTag::Cfg => {
                            let idx = ((regs[src] as i64 + off) as u64 - BASE_CFG) as usize;
                            regs[dst] = load_slice(&cfg_bytes, idx, size);
                            tags[dst] = PtrTag::Scalar;
                        }
                        PtrTag::Stats => {
                            let idx = ((regs[src] as i64 + off) as u64 - BASE_STATS) as usize;
                            regs[dst] = load_slice(&stats_bytes, idx, size);
                            tags[dst] = PtrTag::Scalar;
                        }
                        PtrTag::Pkt => {
                            let idx = ((regs[src] as i64 + off) as u64 - BASE_PKT) as usize;
                            regs[dst] = load_slice(pkt, idx, size);
                            tags[dst] = PtrTag::Scalar;
                        }
                        _ => panic!("unexpected LDX tag"),
                    }
                }
                BPF_STX => {
                    assert!(matches!(tags[dst], PtrTag::Stats));
                    assert_eq!(size, BPF_DW);
                    let idx = ((regs[dst] as i64 + insn.off as i64) as u64 - BASE_STATS) as usize;
                    write_u64_ne(&mut stats_bytes, idx, regs[src]);
                }
                BPF_JMP => match op {
                    BPF_JA => {
                        pc = ((pc as isize) + 1 + (insn.off as isize)) as usize;
                        continue;
                    }
                    BPF_CALL => match insn.imm {
                        BPF_FUNC_MAP_LOOKUP_ELEM => {
                            let map_fd = regs[1] as i32;
                            assert!(matches!(tags[2], PtrTag::Stack));
                            let key_off = (regs[2] - BASE_STACK) as usize;
                            let key = u32::from_ne_bytes(
                                stack[key_off..key_off + 4].try_into().unwrap(),
                            );
                            assert_eq!(key, 0);
                            if map_fd == FAKE_CFG_MAP_FD {
                                regs[0] = BASE_CFG;
                                tags[0] = PtrTag::Cfg;
                            } else if map_fd == FAKE_STATS_MAP_FD {
                                regs[0] = BASE_STATS;
                                tags[0] = PtrTag::Stats;
                            } else {
                                panic!("unknown map fd {map_fd}");
                            }
                        }
                        BPF_FUNC_REDIRECT_MAP => {
                            assert_eq!(regs[1] as i32, FAKE_XSK_MAP_FD);
                            assert_eq!(regs[2] as u32, rx_queue);
                            regs[0] = if xsk_bound {
                                XDP_REDIRECT as u64
                            } else {
                                regs[3]
                            };
                            tags[0] = PtrTag::Scalar;
                        }
                        other => panic!("unknown helper {other}"),
                    },
                    BPF_EXIT => {
                        stats.sg_redirected = read_u64_ne(&stats_bytes, 0);
                        stats.sg_redirect_fallback = read_u64_ne(&stats_bytes, 8);
                        stats.sg_filtered_drop = read_u64_ne(&stats_bytes, 16);
                        stats.unicast_ip_arp_pass = read_u64_ne(&stats_bytes, 24);
                        stats.noise_dropped = read_u64_ne(&stats_bytes, 32);
                        stats.other_passed = read_u64_ne(&stats_bytes, 40);
                        return regs[0] as u32;
                    }
                    _ => {
                        let a = regs[dst];
                        let b = if src_mode == BPF_X {
                            regs[src]
                        } else {
                            insn.imm as i64 as u64
                        };
                        let taken = match op {
                            BPF_JEQ => a == b,
                            BPF_JNE => a != b,
                            BPF_JGT => a > b,
                            BPF_JSET => (a & b) != 0,
                            _ => panic!("unhandled JMP op 0x{op:x}"),
                        };
                        if taken {
                            pc = ((pc as isize) + 1 + (insn.off as isize)) as usize;
                            continue;
                        }
                    }
                },
                _ => panic!("unhandled insn class {cls}"),
            }
            pc += 1;
        }
        panic!("eBPF program fell off end without BPF_EXIT");
    }

    fn make_eth(dst: Mac, src: Mac, vlan: Option<u16>, eth_type: u16, payload_len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&dst.0);
        out.extend_from_slice(&src.0);
        if let Some(tci) = vlan {
            out.extend_from_slice(&ETH_TYPE_VLAN.to_be_bytes());
            out.extend_from_slice(&tci.to_be_bytes());
        }
        out.extend_from_slice(&eth_type.to_be_bytes());
        out.resize(out.len() + payload_len, 0xaa);
        out
    }

    #[test]
    fn bytecode_classifies_soundgrid_ip_arp_and_mixed_noise() {
        let insns = build_xdp_program(XdpMapFds {
            xsks_map_fd: FAKE_XSK_MAP_FD,
            cfg_map_fd: FAKE_CFG_MAP_FD,
            stats_map_fd: FAKE_STATS_MAP_FD,
        });
        assert!(insns.len() < 200);
        assert_eq!(EBPF_LICENSE, b"Dual MPL/GPL\0");

        let local = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x11]);
        let peer = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x22]);
        let sg_mcast = Mac([0x01, 0x1c, 0xd1, 0x00, 0x00, 0x01]);
        let ndi_mcast = Mac([0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);

        let cfg = BpfFilterConfig::from_policy(
            local,
            SoundGridFilter::All,
            false,
            MixedNetFilter::default(),
        );
        let mut st = BpfFilterStatsRaw::default();

        // 1. Plain 0x8908 -> XDP_REDIRECT
        let sg_plain = make_eth(local, peer, None, ETH_TYPE_SOUNDGRID, 46);
        assert_eq!(eval_xdp(&insns, &sg_plain, 0, true, &cfg, &mut st), XDP_REDIRECT);
        // 2. 802.1Q 0x8100 + 0x8908 -> XDP_REDIRECT
        let sg_vlan = make_eth(Mac::BROADCAST, peer, Some(0xe000), ETH_TYPE_SOUNDGRID, 46);
        assert_eq!(eval_xdp(&insns, &sg_vlan, 2, true, &cfg, &mut st), XDP_REDIRECT);
        // 3. SoundGrid multicast 0x8908 -> XDP_REDIRECT
        let sg_mc = make_eth(sg_mcast, peer, None, ETH_TYPE_SOUNDGRID, 46);
        assert_eq!(eval_xdp(&insns, &sg_mc, 1, true, &cfg, &mut st), XDP_REDIRECT);
        // 4. Unbound queue fallback -> XDP_PASS
        assert_eq!(eval_xdp(&insns, &sg_plain, 3, false, &cfg, &mut st), XDP_PASS);

        // 5. Local unicast IPv4 / ARP / IPv6 -> XDP_PASS
        let u_ip4 = make_eth(local, peer, None, ETH_TYPE_IPV4, 46);
        let u_arp = make_eth(local, peer, None, ETH_TYPE_ARP, 28);
        let u_ip6 = make_eth(local, peer, Some(0x0001), ETH_TYPE_IPV6, 46);
        assert_eq!(eval_xdp(&insns, &u_ip4, 0, true, &cfg, &mut st), XDP_PASS);
        assert_eq!(eval_xdp(&insns, &u_arp, 0, true, &cfg, &mut st), XDP_PASS);
        assert_eq!(eval_xdp(&insns, &u_ip6, 0, true, &cfg, &mut st), XDP_PASS);

        // 6. Unrelated mixed-network traffic: Art-Net broadcast, NDI multicast, broadcast ARP,
        //    stray unicast IPv4, runt frame -> XDP_DROP
        let artnet_bcast = make_eth(Mac::BROADCAST, peer, None, ETH_TYPE_IPV4, 46);
        let ndi_mc = make_eth(ndi_mcast, peer, None, ETH_TYPE_IPV4, 46);
        let arp_bcast = make_eth(Mac::BROADCAST, peer, None, ETH_TYPE_ARP, 28);
        let stray_ip = make_eth(peer, peer, None, ETH_TYPE_IPV4, 46);
        let runt = vec![0u8; 10];
        assert_eq!(eval_xdp(&insns, &artnet_bcast, 0, true, &cfg, &mut st), XDP_DROP);
        assert_eq!(eval_xdp(&insns, &ndi_mc, 0, true, &cfg, &mut st), XDP_DROP);
        assert_eq!(eval_xdp(&insns, &arp_bcast, 0, true, &cfg, &mut st), XDP_DROP);
        assert_eq!(eval_xdp(&insns, &stray_ip, 0, true, &cfg, &mut st), XDP_DROP);
        assert_eq!(eval_xdp(&insns, &runt, 0, true, &cfg, &mut st), XDP_DROP);

        assert_eq!(st.sg_redirected, 3);
        assert_eq!(st.sg_redirect_fallback, 1);
        assert_eq!(st.unicast_ip_arp_pass, 3);
        assert_eq!(st.noise_dropped, 5);
        assert_eq!(st.other_passed, 0);

        // 7. Disabling noise drop passes broadcast/multicast.
        let cfg_pass = BpfFilterConfig::from_policy(
            local,
            SoundGridFilter::All,
            false,
            MixedNetFilter {
                drop_unrelated_noise: false,
                pass_broadcast_arp: false,
            },
        );
        assert_eq!(eval_xdp(&insns, &artnet_bcast, 0, true, &cfg_pass, &mut st), XDP_PASS);
        assert_eq!(st.other_passed, 1);

        // 8. SoundGrid sub-filters: drop_self_src + control_and_unicast_audio.
        let cfg_loop = BpfFilterConfig::from_policy(
            local,
            SoundGridFilter::ControlAndUnicastAudio,
            true,
            MixedNetFilter::default(),
        );
        // Self-echo dropped
        let self_sg = make_eth(Mac::BROADCAST, local, None, ETH_TYPE_SOUNDGRID, 46);
        assert_eq!(eval_xdp(&insns, &self_sg, 0, true, &cfg_loop, &mut st), XDP_DROP);
        // Audio (opcode 0 at byte 24) to foreign dst dropped; to local dst redirected
        let mut foreign_audio = make_eth(peer, peer, None, ETH_TYPE_SOUNDGRID, 46);
        foreign_audio[24] = 0;
        assert_eq!(eval_xdp(&insns, &foreign_audio, 0, true, &cfg_loop, &mut st), XDP_DROP);
        let mut local_audio = make_eth(local, peer, None, ETH_TYPE_SOUNDGRID, 46);
        local_audio[24] = 0;
        assert_eq!(eval_xdp(&insns, &local_audio, 0, true, &cfg_loop, &mut st), XDP_REDIRECT);
        // VLAN audio (opcode 0 at byte 28) to local dst redirected, control (opcode 1) to broadcast redirected
        let mut vlan_ctrl = make_eth(Mac::BROADCAST, peer, Some(0xe000), ETH_TYPE_SOUNDGRID, 46);
        vlan_ctrl[28] = 1;
        assert_eq!(eval_xdp(&insns, &vlan_ctrl, 0, true, &cfg_loop, &mut st), XDP_REDIRECT);
        let mut vlan_foreign_audio = make_eth(peer, peer, Some(0xe000), ETH_TYPE_SOUNDGRID, 46);
        vlan_foreign_audio[28] = 0;
        assert_eq!(eval_xdp(&insns, &vlan_foreign_audio, 0, true, &cfg_loop, &mut st), XDP_DROP);
        assert_eq!(st.sg_filtered_drop, 3);

        // 9. ControlOnly drops even local unicast stream.audio, keeps control.
        let cfg_ctrl = BpfFilterConfig::from_policy(
            local,
            SoundGridFilter::ControlOnly,
            false,
            MixedNetFilter {
                drop_unrelated_noise: true,
                pass_broadcast_arp: true,
            },
        );
        assert_eq!(eval_xdp(&insns, &local_audio, 0, true, &cfg_ctrl, &mut st), XDP_DROP);
        assert_eq!(eval_xdp(&insns, &vlan_ctrl, 0, true, &cfg_ctrl, &mut st), XDP_REDIRECT);
        // Broadcast ARP passes when pass_broadcast_arp=true, while Art-Net broadcast still drops.
        assert_eq!(eval_xdp(&insns, &arp_bcast, 0, true, &cfg_ctrl, &mut st), XDP_PASS);
        assert_eq!(eval_xdp(&insns, &artnet_bcast, 0, true, &cfg_ctrl, &mut st), XDP_DROP);
    }
}
