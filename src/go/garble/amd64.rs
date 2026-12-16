//! The x86-64 back end: where Go's amd64 compiler puts things, and the
//! instructions its decoders use.
//!
//! The emulator is not a full CPU. It models the instructions Go emits around
//! these decoders, treats what it does not model as producing unknowns, and
//! drops a store whose address is unknown.

use super::{
    Arch, Emulator, Flags, Goal, Image, MAX_DEPTH, MAX_LITERAL, Path, STACK_TOP, Step, Text,
    dominant, mask, sign_bit, sign_extend,
};
use iced_x86::{ConditionCode, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use memchr::{memchr_iter, memmem};
use std::collections::HashMap;

/// Go's amd64 register ABI.
pub(crate) struct Amd64;

const RAX: usize = 0;
const RCX: usize = 1;
const RDX: usize = 2;
const RBX: usize = 3;
const RSP: usize = 4;
const RBP: usize = 5;
const RDI: usize = 7;
const R14: usize = 14;

impl Arch for Amd64 {
    const ARGS: [usize; 4] = [RAX, RBX, RCX, RDI];
    const CALL_LEN: u32 = 5;

    fn start(ip: u64) -> Path {
        let mut path = Path::new(ip);
        path.regs[RSP] = Some(STACK_TOP);
        // Go keeps X15 zero.
        path.vectors[15] = Some(0);
        path
    }

    /// The callee of `lea rbx, [rsp+disp]` + `mov ecx, imm` + `call`,
    /// tolerating `disp32` stack offsets, reversed arg order, and an
    /// intervening `rax` (`*tmpBuf`) setup such as `xor eax, eax` or
    /// `lea rax, [rsp+disp]`.
    fn slicebytetostring(text: &[u8]) -> Option<usize> {
        let mut votes: HashMap<usize, u32> = HashMap::new();
        for &(prefix, lea_len) in &[
            (&[0x48u8, 0x8D, 0x5C, 0x24][..], 5usize),
            (&[0x48u8, 0x8D, 0x9C, 0x24][..], 8usize),
        ] {
            for at in memmem::find_iter(text, prefix) {
                let after = at + lea_len;
                let call_at = match_len_then_call(text, after).or_else(|| {
                    // Reversed order: `mov ecx, imm` right before `lea rbx`,
                    // optionally followed by `rax` setup then `call`.
                    let before = at.checked_sub(5)?;
                    has_mov_ecx_len(text, before).then(|| {
                        let skip = rax_setup_len(text, after);
                        (text.get(after + skip) == Some(&0xE8)).then_some(after + skip)
                    })?
                });
                if let Some(site) = call_at
                    && let Some(target) = call_target(text, site)
                {
                    *votes.entry(target).or_default() += 1;
                }
            }
        }
        dominant(&votes)
    }

    /// The callee of garble v0.15+ `garbleStringCaster` wrappers:
    /// - v0.15-v0.18.0: `lea rbx, [rax+disp]` (or `mov rbx, rax`);
    ///   `xor eax, eax`; `mov ecx, imm`; `call slicebytetostring`.
    /// - v0.18.1+ (`stringConversionAdapter(x, low, high)`):
    ///   `lea rbx, [rax+rdx]`; `xor eax, eax`; `mov rcx, rsi`; `call slicebytetostring`.
    fn proxy_slicebytetostring(text: &[u8]) -> Option<usize> {
        let mut votes: HashMap<usize, u32> = HashMap::new();
        for at in memmem::find_iter(text, &[0x31, 0xC0, 0xB9]) {
            let call_at = at + 7;
            if text.get(call_at) != Some(&0xE8) {
                continue;
            }
            if !has_mov_ecx_len(text, at + 2) {
                continue;
            }
            let has_slice_ptr = at
                .checked_sub(4)
                .is_some_and(|p| text[p..at].starts_with(&[0x48, 0x8D, 0x58]))
                || at
                    .checked_sub(7)
                    .is_some_and(|p| text[p..at].starts_with(&[0x48, 0x8D, 0x98]))
                || at
                    .checked_sub(3)
                    .is_some_and(|p| text[p..at] == [0x48, 0x89, 0xC3]);
            if has_slice_ptr && let Some(target) = call_target(text, call_at) {
                *votes.entry(target).or_default() += 1;
            }
        }
        // Shared `func(x []byte, low, high int) string` adapter.
        const ADAPTER: [u8; 10] = [0x48, 0x8D, 0x1C, 0x10, 0x31, 0xC0, 0x48, 0x89, 0xF1, 0xE8];
        for at in memmem::find_iter(text, &ADAPTER) {
            if let Some(target) = call_target(text, at + 9) {
                *votes.entry(target).or_default() += 1;
            }
        }
        dominant(&votes)
    }

    /// Indirect Go closure call sites (`mov reg, [rdx]; ...; call *reg`).
    fn proxy_call_sites(text: &[u8]) -> Vec<usize> {
        const MAX_LOOKAHEAD: usize = 96;
        let mut sites = Vec::new();
        for at in memchr_iter(0x8B, text) {
            let Some(rex) = at.checked_sub(1).and_then(|i| text.get(i).copied()) else {
                continue;
            };
            if !matches!(rex, 0x48 | 0x4C) {
                continue;
            }
            let Some(&modrm) = text.get(at + 1) else {
                continue;
            };
            if modrm & 0xC7 != 0x02 {
                continue;
            }
            let reg_low = (modrm >> 3) & 7;
            let is_high = rex == 0x4C;
            let search_start = at + 2;
            let search_end = (search_start + MAX_LOOKAHEAD).min(text.len());
            let window = &text[search_start..search_end];
            let found = if is_high {
                memmem::find(window, &[0x41, 0xFF, 0xD0 + reg_low])
            } else {
                memmem::find(window, &[0xFF, 0xD0 + reg_low])
            };
            if let Some(rel) = found {
                sites.push(search_start + rel);
            }
        }
        sites.sort_unstable();
        sites.dedup();
        sites
    }

    /// The entry of every function that checks its stack, in address order. A
    /// function that calls another opens with the check: `cmp rsp, [r14+16]` in
    /// either operand order, or for a larger frame the same comparison with R12
    /// after `lea r12, [rsp-n]` or `mov r12, rsp; sub r12, n; jb`.
    fn function_entries(text: &[u8]) -> Vec<usize> {
        memmem::find_iter(text, &[0x66, 0x10])
            .filter_map(|at| {
                let check = at.checked_sub(2)?;
                let before = |len: usize, bytes: &[u8]| {
                    let start = check.checked_sub(len)?;
                    text[start..].starts_with(bytes).then_some(start)
                };
                match text[check..at] {
                    [0x49, 0x3B | 0x39] => Some(check),
                    [0x4D, 0x3B | 0x39] => before(5, &[0x4C, 0x8D, 0x64, 0x24])
                        .or_else(|| before(8, &[0x4C, 0x8D, 0xA4, 0x24]))
                        .or_else(|| before(16, &[0x49, 0x89, 0xE4, 0x49, 0x81, 0xEC])),
                    _ => None,
                }
            })
            .collect()
    }

    fn call_sites(text: &[u8], target: usize) -> impl Iterator<Item = usize> {
        memchr_iter(0xE8, text).filter(move |&site| call_target(text, site) == Some(target))
    }

    /// The offset just past the last call before `site`, decoding from `from`:
    /// the function's entry or a later instruction in it. `None` when the decode
    /// does not land on `site`.
    fn after_previous_call(text: Text<'_>, from: usize, site: usize) -> Option<usize> {
        let slice = text.bytes.get(from..site)?;
        let mut decoder = Decoder::with_ip(64, slice, text.va + from as u64, DecoderOptions::NONE);
        let mut start = from;
        let mut ins = Instruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut ins);
            if ins.is_invalid() {
                return None;
            }
            if ins.mnemonic() == Mnemonic::Call {
                start = from + decoder.position();
            }
        }
        (from + decoder.position() == site).then_some(start)
    }

    /// Every register a Go call may change: all but the stack, frame and g.
    fn after_call(path: &mut Path) {
        for (index, reg) in path.regs.iter_mut().enumerate() {
            if !matches!(index, RSP | RBP | R14) {
                *reg = None;
            }
        }
        path.vectors[..15].fill(None);
        path.flags = Flags::default();
    }

    fn step(emulator: &Emulator<'_, '_>, path: &mut Path) -> Step {
        let Some(ins) = decode(emulator.text, path.ip) else {
            return Step::Dead;
        };
        let here = path.ip;
        path.ip = ins.next_ip();
        let image = emulator.image;
        let size = Path::op_size(&ins, 0);

        match ins.mnemonic() {
            Mnemonic::Nop | Mnemonic::Endbr64 => {}
            Mnemonic::Mov | Mnemonic::Movzx => {
                let value = path.read(image, &ins, 1);
                path.write(&ins, 0, value);
            }
            Mnemonic::Movsx | Mnemonic::Movsxd => {
                let from = Path::op_size(&ins, 1);
                let value = path.read(image, &ins, 1).map(|v| sign_extend(v, from));
                path.write(&ins, 0, value);
            }
            Mnemonic::Lea => {
                let value = path.address(&ins);
                path.write(&ins, 0, value);
            }
            Mnemonic::Add | Mnemonic::Sub | Mnemonic::Cmp => {
                let operands = path.read(image, &ins, 0).zip(path.read(image, &ins, 1));
                let computed = operands.map(|(a, b)| {
                    if ins.mnemonic() == Mnemonic::Add {
                        add_flags(a, b, size)
                    } else {
                        sub_flags(a, b, size)
                    }
                });
                path.flags = computed.map(|(_, f)| f).unwrap_or_default();
                if ins.mnemonic() == Mnemonic::Cmp {
                    // Go's stack check compares the stack pointer with g's
                    // stack bound, in either order; the stack is always
                    // above the bound here.
                    if ins.memory_base() == Register::R14 {
                        path.flags = Flags {
                            zero: Some(false),
                            carry: Some(ins.op_kind(0) == OpKind::Memory),
                            ..Flags::default()
                        };
                    }
                } else {
                    path.write(&ins, 0, computed.map(|(r, _)| r));
                }
            }
            Mnemonic::Xor | Mnemonic::Or | Mnemonic::And | Mnemonic::Test => {
                let zeroing = ins.mnemonic() == Mnemonic::Xor
                    && ins.op_kind(0) == OpKind::Register
                    && ins.op_kind(1) == OpKind::Register
                    && ins.op_register(0) == ins.op_register(1);
                let result = if zeroing {
                    Some(0)
                } else {
                    path.read(image, &ins, 0)
                        .zip(path.read(image, &ins, 1))
                        .map(|(a, b)| match ins.mnemonic() {
                            Mnemonic::Xor => a ^ b,
                            Mnemonic::Or => a | b,
                            _ => a & b,
                        })
                };
                path.flags = result.map(|r| logic_flags(r, size)).unwrap_or_default();
                if ins.mnemonic() != Mnemonic::Test {
                    path.write(&ins, 0, result);
                }
            }
            Mnemonic::Inc | Mnemonic::Dec => {
                let carry = path.flags.carry;
                let computed = path.read(image, &ins, 0).map(|a| {
                    if ins.mnemonic() == Mnemonic::Inc {
                        add_flags(a, 1, size)
                    } else {
                        sub_flags(a, 1, size)
                    }
                });
                // INC and DEC leave the carry flag alone.
                path.flags = Flags {
                    carry,
                    ..computed.map(|(_, f)| f).unwrap_or_default()
                };
                path.write(&ins, 0, computed.map(|(r, _)| r));
            }
            Mnemonic::Neg => {
                let computed = path.read(image, &ins, 0).map(|a| sub_flags(0, a, size));
                path.flags = computed.map(|(_, f)| f).unwrap_or_default();
                path.write(&ins, 0, computed.map(|(r, _)| r));
            }
            Mnemonic::Not => {
                let value = path.read(image, &ins, 0).map(|a| !a & mask(size));
                path.write(&ins, 0, value);
            }
            Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sar | Mnemonic::Rol | Mnemonic::Ror => {
                let bits = mask(size).count_ones();
                let value = path
                    .read(image, &ins, 0)
                    .zip(path.read(image, &ins, 1))
                    .map(|(a, count)| {
                        let a = a & mask(size);
                        // The CPU masks the count to six bits for a 64-bit
                        // operand and five otherwise.
                        let count =
                            u32::try_from(count & if size == 8 { 63 } else { 31 }).unwrap_or(0);
                        let rot = count % bits;
                        let wide = match ins.mnemonic() {
                            Mnemonic::Shl => a.checked_shl(count).unwrap_or(0),
                            Mnemonic::Shr => a.checked_shr(count).unwrap_or(0),
                            Mnemonic::Sar => {
                                (sign_extend(a, size).cast_signed() >> count).cast_unsigned()
                            }
                            _ if rot == 0 => a,
                            Mnemonic::Rol => a << rot | a >> (bits - rot),
                            _ => a >> rot | a << (bits - rot),
                        };
                        wide & mask(size)
                    });
                path.flags = Flags::default();
                path.write(&ins, 0, value);
            }
            Mnemonic::Bt => {
                // The selected bit goes to the carry flag; a register
                // operand's bit index wraps at its width.
                let bit = path
                    .read(image, &ins, 0)
                    .zip(path.read(image, &ins, 1))
                    .filter(|_| ins.op_kind(0) == OpKind::Register)
                    .map(|(a, index)| a >> (index % (size as u64 * 8)) & 1 == 1);
                path.flags = Flags {
                    carry: bit,
                    ..Flags::default()
                };
            }
            Mnemonic::Mul | Mnemonic::Imul if ins.op_count() == 1 => {
                // RDX:RAX = RAX * operand, for the 32- and 64-bit forms.
                let signed = ins.mnemonic() == Mnemonic::Imul;
                let widen = |v: u64| {
                    if signed {
                        i128::from(sign_extend(v, size).cast_signed()).cast_unsigned()
                    } else {
                        u128::from(v & mask(size))
                    }
                };
                let product = path.regs[RAX]
                    .zip(path.read(image, &ins, 0))
                    .filter(|_| size >= 4)
                    .map(|(a, b)| widen(a).wrapping_mul(widen(b)));
                let half = |shift: usize| {
                    product.and_then(|p| u64::try_from(p >> shift & u128::from(mask(size))).ok())
                };
                path.regs[RAX] = half(0);
                path.regs[RDX] = half(size * 8);
                path.flags = Flags::default();
            }
            Mnemonic::Cqo => {
                path.regs[RDX] = path.regs[RAX].map(|a| if sign_bit(a, 8) { u64::MAX } else { 0 });
            }
            Mnemonic::Cdqe => {
                path.regs[RAX] = path.regs[RAX].map(|a| sign_extend(a, 4));
            }
            Mnemonic::Xchg => {
                let (first, second) = (path.read(image, &ins, 0), path.read(image, &ins, 1));
                path.write(&ins, 0, second);
                path.write(&ins, 1, first);
            }
            Mnemonic::Imul if ins.op_count() >= 2 => {
                let (a_op, b_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let value = path
                    .read(image, &ins, a_op)
                    .zip(path.read(image, &ins, b_op))
                    .map(|(a, b)| a.wrapping_mul(b) & mask(size));
                path.flags = Flags::default();
                path.write(&ins, 0, value);
            }
            Mnemonic::Movups | Mnemonic::Movdqu | Mnemonic::Movaps | Mnemonic::Movdqa => {
                let value = match ins.op_kind(1) {
                    OpKind::Register => xmm(ins.op_register(1)).and_then(|i| path.vectors[i]),
                    _ => path.address(&ins).and_then(|va| {
                        (0..16).try_fold(0u128, |value, i| {
                            let byte = path.byte(image, va.wrapping_add(i))?;
                            Some(value | u128::from(byte) << (i * 8))
                        })
                    }),
                };
                match ins.op_kind(0) {
                    OpKind::Register => {
                        if let Some(index) = xmm(ins.op_register(0)) {
                            path.vectors[index] = value;
                        }
                    }
                    _ => {
                        if let Some(va) = path.address(&ins) {
                            for (i, offset) in (0u64..16).enumerate() {
                                let byte = value.map(|v| u64::from(v.to_le_bytes()[i]));
                                path.store(va.wrapping_add(offset), 1, byte);
                            }
                        }
                    }
                }
            }
            Mnemonic::Push => {
                let value = path.read(image, &ins, 0);
                if path.push(value).is_none() {
                    return Step::Dead;
                }
            }
            Mnemonic::Pop => {
                let Some(value) = path.pop(image) else {
                    return Step::Dead;
                };
                path.write(&ins, 0, value);
            }
            Mnemonic::Jmp => match ins.op_kind(0) {
                OpKind::NearBranch64 => path.ip = ins.near_branch_target(),
                OpKind::Register | OpKind::Memory => match path.read(image, &ins, 0) {
                    Some(target) if emulator.text.has(target) => path.ip = target,
                    _ => return Step::Dead,
                },
                _ => return Step::Dead,
            },
            Mnemonic::Call => {
                let direct = ins.op_kind(0) == OpKind::NearBranch64;
                let target = if direct {
                    Some(ins.near_branch_target())
                } else {
                    path.read(image, &ins, 0)
                };
                let is_goal = match emulator.goal {
                    Goal::Site(va) => here == va,
                    Goal::Proxy { .. } => {
                        direct && target == Some(emulator.callee) && path.depth >= 1
                    }
                };
                if is_goal {
                    return emulator.result::<Self>(path).map_or(Step::Dead, Step::Done);
                }
                if !emulator.follow_calls {
                    return Step::Dead;
                }
                if let Goal::Proxy { call_site } = emulator.goal
                    && here == call_site
                    && (direct || !target.is_some_and(|t| emulator.text.has(t)))
                {
                    return Step::Dead;
                }
                match target {
                    // A closure the decoder built, or a proxy decoder/caster call.
                    Some(target)
                        if !direct && emulator.text.has(target) && path.depth < MAX_DEPTH =>
                    {
                        if path.push(Some(ins.next_ip())).is_none() {
                            return Step::Dead;
                        }
                        path.depth += 1;
                        path.ip = target;
                    }
                    Some(target) if direct && target != emulator.callee => {
                        emulator.runtime_call::<Self>(path)
                    }
                    _ => Self::after_call(path),
                }
            }
            Mnemonic::Ret => {
                if path.depth == 0
                    || (path.depth == 1 && matches!(emulator.goal, Goal::Proxy { .. }))
                {
                    return Step::Dead;
                }
                path.depth -= 1;
                match path.pop(image) {
                    Some(Some(target)) => path.ip = target,
                    _ => return Step::Dead,
                }
            }
            _ if ins.condition_code() != ConditionCode::None => {
                let taken = path.condition(ins.condition_code());
                match (ins.op_kind(0), ins.op_count()) {
                    (OpKind::NearBranch64, _) => match taken {
                        Some(true) => path.ip = ins.near_branch_target(),
                        Some(false) => {}
                        None => return Step::Fork(ins.near_branch_target()),
                    },
                    // SETcc.
                    (_, 1) => path.write(&ins, 0, taken.map(u64::from)),
                    // CMOVcc writes its destination either way, which
                    // zero-extends a 32-bit register.
                    _ => {
                        let value =
                            taken.and_then(|taken| path.read(image, &ins, u32::from(taken)));
                        path.write(&ins, 0, value);
                    }
                }
            }
            // Traps end a path, and so does anything whose effect on memory
            // or control flow is not modelled.
            Mnemonic::Int3 | Mnemonic::Ud2 | Mnemonic::Hlt | Mnemonic::Syscall => {
                return Step::Dead;
            }
            _ if ins.is_string_instruction()
                || matches!(ins.op_kind(0), OpKind::NearBranch64 | OpKind::FarBranch32) =>
            {
                return Step::Dead;
            }
            _ => {
                // Unmodelled: whatever it writes becomes unknown. Without a
                // table of implicit operands, that includes RAX and RDX,
                // which division and the sign-extending forms write.
                if ins.op_count() > 0 {
                    path.write(&ins, 0, None);
                    if let Some(index) = xmm(ins.op_register(0)) {
                        path.vectors[index] = None;
                    }
                }
                if matches!(
                    ins.mnemonic(),
                    Mnemonic::Div
                        | Mnemonic::Idiv
                        | Mnemonic::Cdq
                        | Mnemonic::Cwd
                        | Mnemonic::Cbw
                        | Mnemonic::Cwde
                        | Mnemonic::Cmpxchg
                        | Mnemonic::Xadd
                        | Mnemonic::Cpuid
                        | Mnemonic::Rdtsc
                ) {
                    path.regs[RAX] = None;
                    path.regs[RDX] = None;
                    path.regs[RBX] = None;
                    path.regs[RCX] = None;
                }
                path.flags = Flags::default();
            }
        }
        Step::Next
    }
}

/// The offset in `text` that a `call rel32` at `site` transfers to.
fn call_target(text: &[u8], site: usize) -> Option<usize> {
    let rel = i32::from_le_bytes(text.get(site + 1..site + 5)?.try_into().ok()?);
    let target = i64::try_from(site).ok()? + 5 + i64::from(rel);
    usize::try_from(target).ok().filter(|&t| t < text.len())
}

/// The instruction at `ip`.
fn decode(text: Text<'_>, ip: u64) -> Option<Instruction> {
    if !text.has(ip) {
        return None;
    }
    let at = usize::try_from(ip - text.va).ok()?;
    let end = (at + 15).min(text.bytes.len());
    let mut decoder = Decoder::with_ip(64, &text.bytes[at..end], ip, DecoderOptions::NONE);
    let ins = decoder.decode();
    (!ins.is_invalid()).then_some(ins)
}

/// The general register index and width of `reg`; `None` for the legacy
/// high-byte registers and everything that is not a general register.
fn gpr(reg: Register) -> Option<(usize, usize)> {
    if matches!(
        reg,
        Register::AH | Register::BH | Register::CH | Register::DH
    ) {
        return None;
    }
    let full = reg.full_register();
    (Register::RAX..=Register::R15)
        .contains(&full)
        .then(|| (full.number(), reg.size()))
}

impl Path {
    fn reg(&self, reg: Register) -> Option<u64> {
        let (index, size) = gpr(reg)?;
        Some(self.regs[index]? & mask(size))
    }

    fn set_reg(&mut self, reg: Register, value: Option<u64>) {
        let Some((index, size)) = gpr(reg) else {
            // A high-byte write leaves the full register unknown.
            if let Some((index, _)) = gpr_of_high(reg) {
                self.regs[index] = None;
            }
            return;
        };
        self.regs[index] = match size {
            8 => value,
            4 => value.map(|v| v & mask(4)),
            _ => value
                .zip(self.regs[index])
                .map(|(v, old)| old & !mask(size) | v & mask(size)),
        };
    }

    /// The address of `ins`'s memory operand.
    fn address(&self, ins: &Instruction) -> Option<u64> {
        if !matches!(ins.segment_prefix(), Register::None) {
            return None;
        }
        if ins.is_ip_rel_memory_operand() {
            return Some(ins.ip_rel_memory_address());
        }
        let mut va = ins.memory_displacement64();
        if ins.memory_base() != Register::None {
            va = va.wrapping_add(self.reg(ins.memory_base())?);
        }
        if ins.memory_index() != Register::None {
            let index = self.reg(ins.memory_index())?;
            va = va.wrapping_add(index.wrapping_mul(u64::from(ins.memory_index_scale())));
        }
        Some(va)
    }

    fn op_size(ins: &Instruction, op: u32) -> usize {
        match ins.op_kind(op) {
            OpKind::Register => ins.op_register(op).size(),
            OpKind::Memory => ins.memory_size().size(),
            _ => 8,
        }
    }

    fn read(&self, image: &Image<'_>, ins: &Instruction, op: u32) -> Option<u64> {
        match ins.op_kind(op) {
            OpKind::Register => self.reg(ins.op_register(op)),
            OpKind::Memory => self.load(image, self.address(ins)?, ins.memory_size().size()),
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => Some(ins.immediate(op)),
            _ => None,
        }
    }

    fn write(&mut self, ins: &Instruction, op: u32, value: Option<u64>) {
        match ins.op_kind(op) {
            OpKind::Register => self.set_reg(ins.op_register(op), value),
            OpKind::Memory => {
                // A store through an unknown pointer is lost.
                if let Some(va) = self.address(ins) {
                    self.store(va, ins.memory_size().size(), value);
                }
            }
            _ => {}
        }
    }

    fn push(&mut self, value: Option<u64>) -> Option<()> {
        let sp = self.regs[RSP]?.wrapping_sub(8);
        self.regs[RSP] = Some(sp);
        self.store(sp, 8, value);
        Some(())
    }

    fn pop(&mut self, image: &Image<'_>) -> Option<Option<u64>> {
        let sp = self.regs[RSP]?;
        self.regs[RSP] = Some(sp.wrapping_add(8));
        Some(self.load(image, sp, 8))
    }

    fn condition(&self, code: ConditionCode) -> Option<bool> {
        let f = self.flags;
        Some(match code {
            ConditionCode::o => f.overflow?,
            ConditionCode::no => !f.overflow?,
            ConditionCode::b => f.carry?,
            ConditionCode::ae => !f.carry?,
            ConditionCode::e => f.zero?,
            ConditionCode::ne => !f.zero?,
            ConditionCode::be => f.carry? || f.zero?,
            ConditionCode::a => !f.carry? && !f.zero?,
            ConditionCode::s => f.sign?,
            ConditionCode::ns => !f.sign?,
            ConditionCode::l => f.sign? != f.overflow?,
            ConditionCode::ge => f.sign? == f.overflow?,
            ConditionCode::le => f.zero? || f.sign? != f.overflow?,
            ConditionCode::g => !f.zero? && f.sign? == f.overflow?,
            _ => return None,
        })
    }
}

/// The index of an XMM register.
fn xmm(reg: Register) -> Option<usize> {
    (Register::XMM0..=Register::XMM15)
        .contains(&reg)
        .then(|| reg.number())
}

/// The register a legacy high-byte register belongs to.
fn gpr_of_high(reg: Register) -> Option<(usize, usize)> {
    match reg {
        Register::AH => Some((RAX, 1)),
        Register::CH => Some((RCX, 1)),
        Register::DH => Some((RDX, 1)),
        Register::BH => Some((RBX, 1)),
        _ => None,
    }
}

fn logic_flags(result: u64, size: usize) -> Flags {
    Flags {
        zero: Some(result & mask(size) == 0),
        sign: Some(sign_bit(result, size)),
        carry: Some(false),
        overflow: Some(false),
    }
}

fn add_flags(a: u64, b: u64, size: usize) -> (u64, Flags) {
    let m = mask(size);
    let (a, b) = (a & m, b & m);
    let result = a.wrapping_add(b) & m;
    let flags = Flags {
        zero: Some(result == 0),
        sign: Some(sign_bit(result, size)),
        carry: Some(result < a),
        overflow: Some(
            sign_bit(a, size) == sign_bit(b, size) && sign_bit(result, size) != sign_bit(a, size),
        ),
    };
    (result, flags)
}

/// Returns whether `text[at..at+5]` is `mov ecx, imm32` with a plausible
/// literal length (`1..=MAX_LITERAL`).
fn has_mov_ecx_len(text: &[u8], at: usize) -> bool {
    let Some(&[0xB9, lo, hi, 0, 0]) = text.get(at..).and_then(<[u8]>::first_chunk::<5>) else {
        return false;
    };
    let len = u64::from(u16::from_le_bytes([lo, hi]));
    (1..=MAX_LITERAL).contains(&len)
}

/// Byte length of an optional `rax` (`*tmpBuf`) setup instruction at `at`:
/// `xor eax, eax` (`31 C0`), `xor rax, rax` (`48 31 C0`), `lea rax, [rsp+d8]`
/// (`48 8D 44 24 d8`), or `lea rax, [rsp+d32]` (`48 8D 84 24 d32`).
fn rax_setup_len(text: &[u8], at: usize) -> usize {
    let rest = text.get(at..).unwrap_or_default();
    if rest.starts_with(&[0x31, 0xC0]) {
        2
    } else if rest.starts_with(&[0x48, 0x31, 0xC0]) {
        3
    } else if rest.starts_with(&[0x48, 0x8D, 0x44, 0x24]) && rest.len() >= 5 {
        5
    } else if rest.starts_with(&[0x48, 0x8D, 0x84, 0x24]) && rest.len() >= 8 {
        8
    } else {
        0
    }
}

/// Matches `[rax setup?] mov ecx, imm [rax setup?] call` starting at `at`,
/// returning the byte offset of the `0xE8` `call` opcode.
fn match_len_then_call(text: &[u8], at: usize) -> Option<usize> {
    let s1 = rax_setup_len(text, at);
    let len_at = at + s1;
    if !has_mov_ecx_len(text, len_at) {
        return None;
    }
    let after_len = len_at + 5;
    let s2 = rax_setup_len(text, after_len);
    let call_at = after_len + s2;
    (text.get(call_at) == Some(&0xE8)).then_some(call_at)
}

fn sub_flags(a: u64, b: u64, size: usize) -> (u64, Flags) {
    let m = mask(size);
    let (a, b) = (a & m, b & m);
    let result = a.wrapping_sub(b) & m;
    let flags = Flags {
        zero: Some(result == 0),
        sign: Some(sign_bit(result, size)),
        carry: Some(a < b),
        overflow: Some(
            sign_bit(a, size) != sign_bit(b, size) && sign_bit(result, size) != sign_bit(a, size),
        ),
    };
    (result, flags)
}
