//! Repeating-XOR strings that x64 code builds on the stack and hands to a
//! decoder routine with a short printable key.
//!
//! The call shape, in the Windows x64 ABI (key and length may swap places):
//!
//! ```text
//! lea  r8, [rip+key]      ; "1123\0" in a data section
//! mov  rax, imm64         ; ciphertext, stored to the stack
//! mov  [rsp+0x28], rax
//! mov  edx, 16            ; length
//! lea  rcx, [rsp+0x28]    ; buffer
//! call decode             ; buf[i] ^= key[i % strlen(key)]
//! ```
//!
//! Protopterus, an x64 MinGW RAT, hides every API, DLL and C2 string this way
//! with a different key at each of about a hundred call sites, so neither the
//! whole-file key search nor the x86-32 [`pe_decoder`](super::pe_decoder)
//! reaches them. Nothing here is specific to that family: any build that
//! passes a stack buffer, a literal length and a literal key to one routine
//! is decoded.
//!
//! Most files leave after a cheap check, in this order:
//!
//! 1. Only an x86-64 PE with an exception directory goes further.
//! 2. One `memchr` pass over code finds `lea rdx|r8, [rip+disp32]` whose
//!    target is a short printable C string outside code, followed within a
//!    few instructions by a direct call. Benign code has these (format
//!    strings); the next gate drops them.
//! 3. A callee must be reached so from [`MIN_SITES`] sites with at least two
//!    distinct keys, and its body must look like a byte XOR loop.
//! 4. Only then are the functions holding those calls replayed from their
//!    `.pdata` start, tracking constants in registers and on the stack, and
//!    each buffer decoded under its key. A callee is believed only when
//!    [`MIN_DECODED`] of its sites decode to printable text.

use crate::{ExtractedString, StringFragment, StringMethod};
use goblin::pe::PE;
use goblin::pe::header::COFF_MACHINE_X86_64;
use goblin::pe::section_table::IMAGE_SCN_MEM_EXECUTE;
use iced_x86::{Decoder, DecoderOptions, Instruction, MemorySize, Mnemonic, OpKind, Register};
use std::collections::HashMap;

/// Code bytes the anchor scan reads.
const MAX_SCAN: usize = 16 << 20;
/// `lea rdx|r8, [rip+disp32]` encodings examined.
const MAX_ANCHORS: usize = 1 << 16;
/// Bytes from the key `lea` to the call that consumes it: room for the stores
/// of a buffer of a few dozen bytes.
const SITE_WINDOW: usize = 160;
const MAX_KEY: usize = 64;
const MAX_LEN: usize = 1024;
const MIN_SITES: usize = 3;
const MIN_DECODED: usize = 2;
/// Callees whose bodies are checked for a XOR loop.
const MAX_CALLEES: usize = 8;
const CALLEE_INSNS: usize = 64;
/// Largest function replayed, in bytes.
const MAX_FUNCTION: u32 = 1 << 16;
/// Instructions replayed over all functions in a file.
const MAX_REPLAY: usize = 1 << 20;

struct Section {
    rva: u32,
    size: u32,
    off: usize,
    exec: bool,
}

struct Image<'a> {
    data: &'a [u8],
    base: u64,
    sections: Vec<Section>,
}

impl<'a> Image<'a> {
    fn new(pe: &PE<'_>, data: &'a [u8]) -> Self {
        let sections = pe
            .sections
            .iter()
            .filter_map(|s| {
                let off = s.pointer_to_raw_data as usize;
                let size = match s.virtual_size {
                    0 => s.size_of_raw_data,
                    v => s.size_of_raw_data.min(v),
                };
                data.get(off..off.checked_add(size as usize)?)?;
                Some(Section {
                    rva: s.virtual_address,
                    size,
                    off,
                    exec: s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
                })
            })
            .collect();
        Self {
            data,
            base: pe.image_base,
            sections,
        }
    }

    /// The bytes from `rva` to the end of its section, with their file offset.
    fn at(&self, rva: u32, exec: bool) -> Option<(usize, &'a [u8])> {
        let s = self
            .sections
            .iter()
            .find(|s| s.exec == exec && rva.wrapping_sub(s.rva) < s.size)?;
        let off = s.off + (rva - s.rva) as usize;
        Some((off, &self.data[off..s.off + s.size as usize]))
    }

    fn rva(&self, va: u64) -> Option<u32> {
        u32::try_from(va.checked_sub(self.base)?).ok()
    }

    /// A key: a NUL-terminated run of 1..=[`MAX_KEY`] printable bytes in data.
    fn key(&self, rva: u32) -> Option<(usize, &'a [u8])> {
        let (off, bytes) = self.at(rva, false)?;
        let n = bytes.iter().take(MAX_KEY + 1).position(|&b| b == 0)?;
        let key = &bytes[..n];
        (n > 0 && key.iter().all(|b| (0x20..0x7f).contains(b))).then_some((off, key))
    }
}

/// The register-file slot and width in bytes of a general register. The
/// legacy high bytes (`AH`..`BH`) report width 0: writing one spoils its
/// slot, and reading one yields nothing usable.
fn gpr(r: Register) -> Option<(usize, u8)> {
    let n = r as usize;
    let within =
        |first: Register, count: usize| n.checked_sub(first as usize).filter(|&i| i < count);
    if let Some(i) = within(Register::RAX, 16) {
        return Some((i, 8));
    }
    if let Some(i) = within(Register::EAX, 16) {
        return Some((i, 4));
    }
    if let Some(i) = within(Register::AX, 16) {
        return Some((i, 2));
    }
    // AL CL DL BL AH CH DH BH SPL BPL SIL DIL R8L..R15L
    match within(Register::AL, 20)? {
        i @ 0..=3 => Some((i, 1)),
        i @ 4..=7 => Some((i - 4, 0)),
        i => Some((i - 4, 1)),
    }
}

const RCX: usize = 1;
const RDX: usize = 2;
const R8: usize = 8;

#[derive(Clone, Copy)]
struct Site {
    call: u32,
    callee: u32,
    key: u32,
}

/// Gate 2: call sites that load a printable key into RDX or R8 just before a
/// direct call.
fn sites(img: &Image<'_>) -> Vec<Site> {
    let mut out = Vec::new();
    let mut anchors = MAX_ANCHORS;
    let mut budget = MAX_SCAN;
    for sec in img.sections.iter().filter(|s| s.exec) {
        let len = (sec.size as usize).min(budget);
        budget -= len;
        let code = &img.data[sec.off..sec.off + len];
        for i in memchr::memchr_iter(0x8d, code) {
            let (Some(rex), Some(&modrm)) = (i.checked_sub(1).map(|j| code[j]), code.get(i + 1))
            else {
                continue;
            };
            let slot = match (rex, modrm) {
                (0x48, 0x15) => RDX,
                (0x4c, 0x05) => R8,
                _ => continue,
            };
            if anchors == 0 {
                tracing::debug!("stack XOR: anchor budget spent");
                return out;
            }
            anchors -= 1;
            let at = i - 1;
            let Some(disp) = code.get(i + 2..i + 6) else {
                continue;
            };
            let disp = i32::from_le_bytes([disp[0], disp[1], disp[2], disp[3]]);
            let Ok(after) = u32::try_from(at + 7) else {
                continue;
            };
            let next = sec.rva.wrapping_add(after);
            let key = next.wrapping_add_signed(disp);
            if img.key(key).is_none() {
                continue;
            }
            // Decode from just past the 7-byte lea.
            let end = (at + SITE_WINDOW).min(code.len());
            let Some(window) = code.get(at + 7..end) else {
                continue;
            };
            let mut d =
                Decoder::with_ip(64, window, img.base + u64::from(next), DecoderOptions::NONE);
            while d.can_decode() {
                let ins = d.decode();
                match ins.mnemonic() {
                    Mnemonic::Call => {
                        if ins.op0_kind() == OpKind::NearBranch64
                            && let Some(callee) = img.rva(ins.near_branch64())
                        {
                            let call = img.rva(ins.ip()).unwrap_or(0);
                            out.push(Site { call, callee, key });
                        }
                        break;
                    }
                    Mnemonic::INVALID | Mnemonic::Ret | Mnemonic::Jmp => break,
                    _ if writes(&ins, slot) => break,
                    _ => {}
                }
            }
        }
    }
    out
}

/// Whether `ins` overwrites general register `slot` through its first operand.
fn writes(ins: &Instruction, slot: usize) -> bool {
    ins.op0_kind() == OpKind::Register
        && gpr(ins.op0_register()).is_some_and(|(s, _)| s == slot)
        && !matches!(
            ins.mnemonic(),
            Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Bt
        )
}

/// Gate 3: callees reached from enough sites with more than one key, whose
/// bodies look like a byte XOR loop.
fn decoders(img: &Image<'_>, sites: &mut [Site]) -> Vec<u32> {
    sites.sort_unstable_by_key(|s| (s.callee, s.key));
    let mut groups: Vec<(usize, u32)> = sites
        .chunk_by(|a, b| a.callee == b.callee)
        .filter(|g| g.len() >= MIN_SITES && distinct_keys(img, g))
        .map(|g| (g.len(), g[0].callee))
        .collect();
    groups.sort_unstable_by(|a, b| b.cmp(a));
    groups
        .into_iter()
        .take(MAX_CALLEES)
        .map(|(_, callee)| callee)
        .filter(|&callee| xor_loop(img, callee))
        .collect()
}

/// Whether the sites, sorted by key address, pass more than one key text.
fn distinct_keys(img: &Image<'_>, sites: &[Site]) -> bool {
    let first = img.key(sites[0].key).map(|k| k.1);
    sites[1..]
        .iter()
        .any(|s| img.key(s.key).map(|k| k.1) != first)
}

/// Whether the routine at `callee` looks like a byte XOR loop: a XOR that is
/// not a register clear, a byte-wide memory access, and a backward branch
/// within its first [`CALLEE_INSNS`] instructions. Optimized builds XOR a
/// byte in place; unoptimized ones widen with `movzx`, XOR in 32 bits and
/// store the low byte.
fn xor_loop(img: &Image<'_>, callee: u32) -> bool {
    let Some((_, code)) = img.at(callee, true) else {
        return false;
    };
    let mut d = Decoder::with_ip(64, code, img.base + u64::from(callee), DecoderOptions::NONE);
    let (mut xor, mut bytes, mut back) = (false, false, false);
    for _ in 0..CALLEE_INSNS {
        if !d.can_decode() {
            break;
        }
        let ins = d.decode();
        let m = ins.mnemonic();
        if matches!(m, Mnemonic::INVALID | Mnemonic::Ret) {
            break;
        }
        xor |= m == Mnemonic::Xor
            && !(ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && ins.op0_register() == ins.op1_register());
        bytes |= (0..ins.op_count()).any(|op| ins.op_kind(op) == OpKind::Memory)
            && matches!(ins.memory_size(), MemorySize::UInt8 | MemorySize::Int8);
        back |= m == Mnemonic::Loop
            || (ins.is_jcc_short_or_near() && ins.near_branch_target() < ins.ip());
    }
    xor && bytes && back
}

#[derive(Clone, Copy, Default)]
enum Val {
    #[default]
    Unknown,
    /// A constant; its low `n` bytes came from the file at `src`.
    Const { v: u64, src: usize, n: u8 },
    /// The address `[base + disp]`, base RSP (0) or RBP (1).
    Stack { base: u8, disp: i64 },
}

/// A known stack byte and the file offset it was written from, if any.
type Byte = (u8, Option<usize>);

/// Constant state of one linear pass through a function.
struct Frame {
    regs: [Val; 16],
    xmm: [Option<([u8; 16], usize)>; 16],
    stack: HashMap<(u8, i64), Byte>,
}

impl Frame {
    fn new() -> Self {
        Self {
            regs: [Val::Unknown; 16],
            xmm: [None; 16],
            stack: HashMap::new(),
        }
    }

    fn write(&mut self, at: (u8, i64), bytes: impl IntoIterator<Item = Byte>) {
        for (k, b) in (0..).zip(bytes) {
            self.stack.insert((at.0, at.1 + k), b);
        }
    }

    fn spoil(&mut self, at: (u8, i64), len: usize) {
        for k in (0..).take(len) {
            self.stack.remove(&(at.0, at.1 + k));
        }
    }

    /// Advances the state over `ins`; `imm` is the file offset of its immediate.
    fn step(&mut self, img: &Image<'_>, ins: &Instruction, imm: Option<usize>) {
        let m = ins.mnemonic();
        let dst = (ins.op0_kind() == OpKind::Register)
            .then(|| gpr(ins.op0_register()))
            .flatten();
        let mem = (ins.op0_kind() == OpKind::Memory)
            .then(|| stack_slot(ins))
            .flatten();
        if ins.op0_kind() == OpKind::Memory && mem.is_none() {
            // An indexed store into the frame may land on any tracked byte.
            match ins.memory_base() {
                Register::RSP => self.drop_base(0),
                Register::RBP => self.drop_base(1),
                _ => {}
            }
        }
        match m {
            Mnemonic::Mov => match (dst, mem) {
                (Some((r, w)), _) => self.regs[r] = self.mov_reg(ins, w, imm),
                (None, Some(at)) => self.mov_mem(ins, at, imm),
                _ => {}
            },
            Mnemonic::Lea if matches!(dst, Some((_, 8))) => {
                let r = dst.map_or(0, |(r, _)| r);
                self.regs[r] = match (ins.memory_base(), ins.memory_index()) {
                    (Register::RIP, Register::None) => Val::Const {
                        v: ins.memory_displacement64(),
                        src: 0,
                        n: 0,
                    },
                    (Register::RSP, Register::None) => Val::Stack {
                        base: 0,
                        disp: ins.memory_displacement64() as i64,
                    },
                    (Register::RBP, Register::None) => Val::Stack {
                        base: 1,
                        disp: ins.memory_displacement64() as i64,
                    },
                    _ => Val::Unknown,
                };
            }
            Mnemonic::Xor | Mnemonic::Sub
                if ins.op1_kind() == OpKind::Register
                    && ins.op0_register() == ins.op1_register()
                    && matches!(dst, Some((_, 4 | 8))) =>
            {
                let r = dst.map_or(0, |(r, _)| r);
                self.regs[r] = Val::Const { v: 0, src: 0, n: 0 };
            }
            Mnemonic::Movdqu
            | Mnemonic::Movdqa
            | Mnemonic::Movups
            | Mnemonic::Movaps
            | Mnemonic::Vmovdqu
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovups
            | Mnemonic::Vmovaps => self.move_xmm(img, ins, mem),
            Mnemonic::Call => {
                for r in [0, RCX, RDX, R8, 9, 10, 11] {
                    self.regs[r] = Val::Unknown;
                }
                self.xmm[..6].fill(None);
            }
            Mnemonic::Push | Mnemonic::Pop => {
                self.drop_base(0);
                if let Some((r, _)) = dst
                    && m == Mnemonic::Pop
                {
                    self.regs[r] = Val::Unknown;
                }
            }
            _ if string_op(m) => {
                // `rep stos`/`movs` write through RDI, which is not tracked.
                self.stack.clear();
                for r in [RCX, 6, 7] {
                    self.regs[r] = Val::Unknown;
                }
            }
            _ => {
                if let Some(at) = mem {
                    self.spoil(at, mem_bytes(ins.memory_size()).unwrap_or(32));
                }
                if matches!(m, Mnemonic::Xchg | Mnemonic::Xadd | Mnemonic::Cmpxchg)
                    && ins.op1_kind() == OpKind::Register
                    && let Some((r, _)) = gpr(ins.op1_register())
                {
                    self.regs[r] = Val::Unknown;
                }
                if implicit_rax_rdx(m) {
                    self.regs[0] = Val::Unknown;
                    self.regs[RDX] = Val::Unknown;
                    if m == Mnemonic::Cpuid {
                        self.regs[RCX] = Val::Unknown;
                        self.regs[3] = Val::Unknown;
                    }
                }
                if writes(ins, 4) {
                    self.drop_base(0);
                }
                if let Some((r, _)) = dst
                    && writes(ins, r)
                {
                    self.regs[r] = Val::Unknown;
                }
                if ins.op0_kind() == OpKind::Register
                    && let Some(x) = xmm(ins.op0_register())
                {
                    self.xmm[x] = None;
                }
            }
        }
    }

    fn mov_reg(&self, ins: &Instruction, w: u8, imm: Option<usize>) -> Val {
        match ins.op1_kind() {
            OpKind::Register => match (gpr(ins.op1_register()), w) {
                (Some((r, 8)), 8) => self.regs[r],
                (Some((r, 4)), 4) => match self.regs[r] {
                    Val::Const { v, src, n } => Val::Const {
                        v: v & 0xffff_ffff,
                        src,
                        n: n.min(4),
                    },
                    _ => Val::Unknown,
                },
                _ => Val::Unknown,
            },
            OpKind::Memory if w >= 4 => stack_slot(ins).map_or(Val::Unknown, |at| self.load(at, w)),
            k if is_immediate(k) && w >= 4 => {
                let v = ins.immediate(1);
                let v = if w == 4 { v & 0xffff_ffff } else { v };
                Val::Const {
                    v,
                    src: imm.unwrap_or(0),
                    n: if imm.is_some() { immediate_size(k) } else { 0 },
                }
            }
            _ => Val::Unknown,
        }
    }

    /// The `w` known stack bytes at `at` as a constant, as unoptimized code
    /// reloads a spilled length. Its source is the run of file bytes that
    /// lead it contiguously.
    fn load(&self, at: (u8, i64), w: u8) -> Val {
        let mut v = 0;
        let mut src = 0;
        let mut n = 0;
        for k in 0..w {
            let Some(&(byte, from)) = self.stack.get(&(at.0, at.1 + i64::from(k))) else {
                return Val::Unknown;
            };
            v |= u64::from(byte) << (8 * k);
            match from {
                Some(f) if k == 0 => (src, n) = (f, 1),
                Some(f) if n == k && f == src + usize::from(k) => n += 1,
                _ => {}
            }
        }
        Val::Const { v, src, n }
    }

    fn mov_mem(&mut self, ins: &Instruction, at: (u8, i64), imm: Option<usize>) {
        let Some(len) = mem_bytes(ins.memory_size()) else {
            self.spoil(at, 32);
            return;
        };
        let (v, src, n) = match ins.op1_kind() {
            k if is_immediate(k) => (
                ins.immediate(1),
                imm,
                if imm.is_some() { immediate_size(k) } else { 0 },
            ),
            OpKind::Register => match gpr(ins.op1_register()) {
                Some((r, w)) if usize::from(w) == len => match self.regs[r] {
                    Val::Const { v, src, n } => (v, Some(src), n),
                    _ => return self.spoil(at, len),
                },
                _ => return self.spoil(at, len),
            },
            _ => return self.spoil(at, len),
        };
        let bytes = v.to_le_bytes();
        let sourced = |k: usize| src.filter(|_| k < usize::from(n)).map(|s| s + k);
        self.write(
            at,
            bytes
                .into_iter()
                .take(len)
                .enumerate()
                .map(|(k, b)| (b, sourced(k))),
        );
    }

    fn move_xmm(&mut self, img: &Image<'_>, ins: &Instruction, mem: Option<(u8, i64)>) {
        if ins.op0_kind() == OpKind::Register
            && let Some(x) = xmm(ins.op0_register())
        {
            self.xmm[x] = (ins.op1_kind() == OpKind::Memory && ins.memory_base() == Register::RIP)
                .then(|| img.rva(ins.memory_displacement64()))
                .flatten()
                .and_then(|rva| img.at(rva, false))
                .and_then(|(off, b)| Some((b.get(..16)?.try_into().ok()?, off)));
        } else if let Some(at) = mem {
            match xmm(ins.op1_register()).and_then(|x| self.xmm[x]) {
                Some((bytes, off)) => self.write(at, (0..16).map(|k| (bytes[k], Some(off + k)))),
                None => self.spoil(at, 16),
            }
        }
    }

    fn drop_base(&mut self, base: u8) {
        self.stack.retain(|&(b, _), _| b != base);
    }

    /// Decodes the buffer of the call about to execute, if its arguments are
    /// a known stack buffer, a key and a length.
    fn decode(&self, img: &Image<'_>, min_length: usize) -> Option<(String, Vec<StringFragment>)> {
        let Val::Stack { base, disp } = self.regs[RCX] else {
            return None;
        };
        let constant = |r: usize| match self.regs[r] {
            Val::Const { v, .. } => Some(v),
            _ => None,
        };
        let (a, b) = (constant(RDX)?, constant(R8)?);
        let key_of = |va: u64| img.rva(va).and_then(|rva| img.key(rva));
        let ((key_off, key), len) = match (key_of(a), key_of(b)) {
            (Some(k), None) => (k, b),
            (None, Some(k)) => (k, a),
            _ => return None,
        };
        let len = usize::try_from(len)
            .ok()
            .filter(|l| (1..=MAX_LEN).contains(l))?;
        let mut plain = Vec::with_capacity(len);
        let mut spans: Vec<StringFragment> = Vec::new();
        for (k, at) in (disp..).take(len).enumerate() {
            let &(c, src) = self.stack.get(&(base, at))?;
            plain.push(c ^ key[k % key.len()]);
            if let Some(src) = src {
                match spans.last_mut() {
                    Some(f) if f.offset + f.length as u64 == src as u64 => f.length += 1,
                    _ => spans.push(StringFragment::new(src as u64, 1)),
                }
            }
        }
        while plain.last() == Some(&0) {
            plain.pop();
        }
        if plain.len() < min_length || !plain.iter().all(|b| (0x20..0x7f).contains(b)) {
            return None;
        }
        spans.push(StringFragment::new(key_off as u64, key.len()));
        Some((plain.into_iter().map(char::from).collect(), spans))
    }
}

fn stack_slot(ins: &Instruction) -> Option<(u8, i64)> {
    if ins.memory_index() != Register::None || ins.segment_prefix() != Register::None {
        return None;
    }
    let base = match ins.memory_base() {
        Register::RSP => 0,
        Register::RBP => 1,
        _ => return None,
    };
    Some((base, ins.memory_displacement64() as i64))
}

fn xmm(r: Register) -> Option<usize> {
    (r as usize)
        .checked_sub(Register::XMM0 as usize)
        .filter(|&i| i < 16)
}

fn mem_bytes(size: MemorySize) -> Option<usize> {
    Some(match size {
        MemorySize::UInt8 | MemorySize::Int8 => 1,
        MemorySize::UInt16 | MemorySize::Int16 => 2,
        MemorySize::UInt32 | MemorySize::Int32 => 4,
        MemorySize::UInt64 | MemorySize::Int64 => 8,
        _ => return None,
    })
}

fn is_immediate(k: OpKind) -> bool {
    immediate_size(k) > 0
}

/// Bytes of the immediate as encoded in the instruction.
fn immediate_size(k: OpKind) -> u8 {
    match k {
        OpKind::Immediate8
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64 => 1,
        OpKind::Immediate16 => 2,
        OpKind::Immediate32 | OpKind::Immediate32to64 => 4,
        OpKind::Immediate64 => 8,
        _ => 0,
    }
}

fn string_op(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        Stosb | Stosw | Stosd | Stosq | Movsb | Movsw | Movsd | Movsq
    )
}

fn implicit_rax_rdx(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        Div | Idiv | Mul | Cdq | Cqo | Cwd | Rdtsc | Rdtscp | Cpuid
    )
}

/// Gate 4: replays each function holding a call to an accepted decoder and
/// decodes the buffers passed to it.
fn replay(
    pe: &PE<'_>,
    img: &Image<'_>,
    sites: &[Site],
    callees: &[u32],
    min_length: usize,
) -> Vec<ExtractedString> {
    let Some(exceptions) = pe.exception_data.as_ref() else {
        return Vec::new();
    };
    // (function start, function end, call) for every call to a decoder.
    let mut calls: Vec<(u32, u32, u32)> =
        sites
            .iter()
            .filter(|s| callees.contains(&s.callee))
            .filter_map(|s| {
                let f = exceptions.find_function(s.call).ok()??;
                (s.call < f.end_address && f.end_address - f.begin_address <= MAX_FUNCTION)
                    .then_some((f.begin_address, f.end_address, s.call))
            })
            .collect();
    calls.sort_unstable();
    calls.dedup();
    let mut found: HashMap<u32, Vec<ExtractedString>> = HashMap::new();
    let mut budget = MAX_REPLAY;
    for function in calls.chunk_by(|a, b| a.0 == b.0) {
        let (begin, last) = (function[0].0, function[function.len() - 1].2);
        let Some((off, code)) = img.at(begin, true) else {
            continue;
        };
        let code = &code[..code.len().min((last - begin) as usize + 16)];
        let mut d = Decoder::with_ip(64, code, img.base + u64::from(begin), DecoderOptions::NONE);
        let mut frame = Frame::new();
        while d.can_decode() && budget > 0 {
            budget -= 1;
            let ins = d.decode();
            if ins.is_invalid() {
                break;
            }
            let rva = img.rva(ins.ip()).unwrap_or(0);
            if rva > last {
                break;
            }
            let start = off + (rva - begin) as usize;
            if ins.mnemonic() == Mnemonic::Call
                && function.iter().any(|c| c.2 == rva)
                && let Some(callee) = img.rva(ins.near_branch_target())
                && let Some((value, spans)) = frame.decode(img, min_length)
            {
                found.entry(callee).or_default().push(ExtractedString {
                    kind: crate::classifier::classify_string(&value),
                    value,
                    data_offset: start as u64,
                    data_len: 0,
                    method: StringMethod::XorDecode,
                    fragments: Some(Box::new(spans)),
                });
            }
            let co = d.get_constant_offsets(&ins);
            let imm = co.has_immediate().then(|| start + co.immediate_offset());
            frame.step(img, &ins, imm);
        }
    }
    let mut out = Vec::new();
    for (callee, strings) in found {
        if strings.len() >= MIN_DECODED {
            tracing::debug!(
                "stack XOR: decoder {callee:#x} yielded {} strings",
                strings.len()
            );
            out.extend(strings);
        }
    }
    out.sort_unstable_by_key(|s| s.data_offset);
    out
}

/// Strings an x64 PE decodes from stack buffers with a per-call printable key.
pub(crate) fn extract(pe: &PE<'_>, data: &[u8], min_length: usize) -> Vec<ExtractedString> {
    if pe.header.coff_header.machine != COFF_MACHINE_X86_64
        || !pe.is_64
        || pe.exception_data.is_none()
    {
        return Vec::new();
    }
    let img = Image::new(pe, data);
    let mut sites = sites(&img);
    if sites.len() < MIN_SITES {
        return Vec::new();
    }
    let callees = decoders(&img, &mut sites);
    if callees.is_empty() {
        return Vec::new();
    }
    replay(pe, &img, &sites, &callees, min_length)
}

#[cfg(test)]
mod tests;
