//! The arm64 back end: where Go's arm64 compiler puts things, and the
//! instructions its decoders use.
//!
//! Integer arithmetic, moves, loads, stores and branches are executed. Any
//! other instruction is looked up in [`effects::writes`]: the registers it
//! writes become unknown, and an instruction that table does not know ends
//! the path. A store whose address is unknown is dropped.
//!
//! Register 31 is the stack pointer in [`Path::regs`]; instructions that read
//! it as the zero register go through [`zr`].

use super::{
    Arch, Emulator, Flags, Goal, Image, MAX_DEPTH, Path, STACK_TOP, Step, Text, dominant,
    sign_extend,
};
use crate::arm64::{
    adrp_page, bitmask_imm, branch_target, conditional, effects, is_b, is_bl, move_wide, relative,
    word,
};
use std::collections::HashMap;

/// Go's arm64 register ABI.
pub(crate) struct Arm64;

const SP: usize = 31;
const LR: usize = 30;
const FP: usize = 29;
/// The register holding the current goroutine.
const G: usize = 28;
/// `ldr x16, [x28, #16]`: the load of g's stack bound that opens every
/// function's stack check.
const STACK_CHECK: u32 = 0xf940_0b90;
const BLR: u32 = 0xd63f_0000;
const RET: u32 = 0xd65f_0000;
const BR: u32 = 0xd61f_0000;
/// The bits of `BR`, `BLR` and `RET` other than the register.
const INDIRECT: u32 = 0xffff_fc1f;
const LOW32: u64 = 0xffff_ffff;

/// The instructions of `text`, in order.
fn words(text: &[u8]) -> impl DoubleEndedIterator<Item = u32> + ExactSizeIterator + '_ {
    text.as_chunks::<4>()
        .0
        .iter()
        .map(|w| u32::from_le_bytes(*w))
}

impl Arch for Arm64 {
    const ARGS: [usize; 4] = [0, 1, 2, 3];
    const CALL_LEN: u32 = 4;

    fn start(ip: u64) -> Path {
        let mut path = Path::new(ip);
        path.regs[SP] = Some(STACK_TOP);
        path
    }

    /// The callee of a `bl` that `add x1, sp, #n` and a constant move into
    /// X2 closely precede.
    fn slicebytetostring(text: &[u8]) -> Option<usize> {
        let buffer = |w: &[u8; 4]| u32::from_le_bytes(*w) & 0xffc0_03ff == 0x9100_03e1;
        // movz x2/w2, #n, or orr x2, xzr, #n.
        let length = |w: &[u8; 4]| {
            let w = u32::from_le_bytes(*w);
            w & 0x7fe0_001f == 0x5280_0002 || w & 0x7f80_03ff == 0x3200_03e2
        };
        let mut votes: HashMap<usize, u32> = HashMap::new();
        for (index, window) in text.as_chunks::<4>().0.windows(5).enumerate() {
            let (inst, before) = (u32::from_le_bytes(window[4]), &window[..4]);
            if is_bl(inst)
                && before.iter().any(buffer)
                && before.iter().any(length)
                && let Some(target) = call_target(text, (index + 4) * 4, inst)
            {
                *votes.entry(target).or_default() += 1;
            }
        }
        dominant(&votes)
    }

    /// The callee of garble v0.15+ `garbleStringCaster` wrappers:
    /// - v0.15-v0.18.0: `add x1, x0, #imm` (or `mov x1, x0`); `mov x0, xzr`;
    ///   `movz/orr x2, #len`; `bl slicebytetostring`.
    /// - v0.18.1+ (`stringConversionAdapter(x, low, high)`):
    ///   `add x1, x0, x3`; `mov x0, xzr`; `mov x2, x4`; `bl slicebytetostring`.
    fn proxy_slicebytetostring(text: &[u8]) -> Option<usize> {
        let mut votes: HashMap<usize, u32> = HashMap::new();
        for (index, window) in text.as_chunks::<4>().0.windows(4).enumerate() {
            let w0 = u32::from_le_bytes(window[0]);
            let w1 = u32::from_le_bytes(window[1]);
            let w2 = u32::from_le_bytes(window[2]);
            let w3 = u32::from_le_bytes(window[3]);
            if w1 != 0xaa1f_03e0 || !is_bl(w3) {
                continue;
            }
            let fixed_caster = ((w0 & 0xffc0_03ff == 0x9100_0001) || w0 == 0xaa00_03e1)
                && ((w2 & 0x7fe0_001f == 0x5280_0002) || (w2 & 0x7f80_03ff == 0x3200_03e2));
            let shared_adapter = w0 == 0x8b03_0001 && w2 == 0xaa04_03e2;
            if (fixed_caster || shared_adapter)
                && let Some(target) = call_target(text, (index + 3) * 4, w3)
            {
                *votes.entry(target).or_default() += 1;
            }
        }
        dominant(&votes)
    }

    /// Indirect Go closure call sites (`ldr xN, [x26]; ...; blr xN`).
    fn proxy_call_sites(text: &[u8]) -> Vec<usize> {
        const MAX_LOOKAHEAD_WORDS: usize = 32;
        let chunks = text.as_chunks::<4>().0;
        let mut sites = Vec::new();
        for (index, raw) in chunks.iter().enumerate() {
            let w = u32::from_le_bytes(*raw);
            if w & 0xffff_ffe0 != 0xf940_0340 {
                continue;
            }
            let reg = w & 31;
            let want_blr = BLR | (reg << 5);
            let end = (index + 1 + MAX_LOOKAHEAD_WORDS).min(chunks.len());
            for (j, next) in chunks[index + 1..end].iter().enumerate() {
                let nw = u32::from_le_bytes(*next);
                if nw == want_blr {
                    let site = (index + 1 + j) * 4;
                    if sites.last().copied() != Some(site) {
                        sites.push(site);
                    }
                    break;
                }
                if is_bl(nw) || nw & INDIRECT == BLR || nw & INDIRECT == RET {
                    break;
                }
            }
        }
        sites
    }

    fn function_entries(text: &[u8]) -> Vec<usize> {
        words(text)
            .enumerate()
            .filter_map(|(index, inst)| (inst == STACK_CHECK).then_some(index * 4))
            .collect()
    }

    fn call_sites(text: &[u8], target: usize) -> impl Iterator<Item = usize> {
        words(text).enumerate().filter_map(move |(index, inst)| {
            let site = index * 4;
            (is_bl(inst) && call_target(text, site, inst) == Some(target)).then_some(site)
        })
    }

    fn after_previous_call(text: Text<'_>, from: usize, site: usize) -> Option<usize> {
        let code = text.bytes.get(from..site)?;
        if !from.is_multiple_of(4) || !site.is_multiple_of(4) {
            return None;
        }
        let calls = words(code).rposition(|inst| is_bl(inst) || inst & INDIRECT == BLR);
        Some(calls.map_or(from, |index| from + (index + 1) * 4))
    }

    /// Every register a Go call may change: all but the stack, frame and g.
    fn after_call(path: &mut Path) {
        for (index, reg) in path.regs.iter_mut().enumerate() {
            if !matches!(index, SP | FP | G) {
                *reg = None;
            }
        }
        path.vectors.fill(None);
        path.flags = Flags::default();
    }

    fn step(emulator: &Emulator<'_, '_>, path: &mut Path) -> Step {
        let pc = path.ip;
        let inst = emulator
            .text
            .has(pc)
            .then(|| usize::try_from(pc - emulator.text.va).ok())
            .flatten()
            .and_then(|at| word(emulator.text.bytes, at));
        let Some(inst) = inst else {
            return Step::Dead;
        };
        path.ip = pc.wrapping_add(4);
        let reg = (inst & 31) as usize;
        let jump = |path: &mut Path, target: Option<u64>| match target {
            Some(target) => {
                path.ip = target;
                Step::Next
            }
            None => Step::Dead,
        };

        if is_bl(inst) {
            let target = branch_target(pc, inst);
            let is_goal = match emulator.goal {
                Goal::Site(va) => pc == va,
                Goal::Proxy { .. } => target == Some(emulator.callee) && path.depth >= 1,
            };
            if is_goal {
                return emulator.result::<Self>(path).map_or(Step::Dead, Step::Done);
            }
            if !emulator.follow_calls {
                return Step::Dead;
            }
            if target == Some(emulator.callee) {
                Self::after_call(path);
            } else {
                emulator.runtime_call::<Self>(path);
            }
            return Step::Next;
        }
        if is_b(inst) {
            return jump(path, branch_target(pc, inst));
        }
        match inst & INDIRECT {
            BLR => {
                if !emulator.follow_calls {
                    return Step::Dead;
                }
                let target = path.regs[((inst >> 5) & 31) as usize];
                if let Goal::Proxy { call_site } = emulator.goal
                    && pc == call_site
                    && !target.is_some_and(|t| emulator.text.has(t))
                {
                    return Step::Dead;
                }
                // A closure the decoder built, or a proxy decoder/caster call.
                match target {
                    Some(target) if emulator.text.has(target) && path.depth < MAX_DEPTH => {
                        path.regs[LR] = Some(path.ip);
                        path.depth += 1;
                        path.ip = target;
                    }
                    _ => Self::after_call(path),
                }
                return Step::Next;
            }
            RET => {
                if path.depth == 0
                    || (path.depth == 1 && matches!(emulator.goal, Goal::Proxy { .. }))
                {
                    return Step::Dead;
                }
                path.depth -= 1;
                return jump(path, path.regs[((inst >> 5) & 31) as usize]);
            }
            BR => {
                let target = path.regs[((inst >> 5) & 31) as usize];
                return match target {
                    Some(target) if emulator.text.has(target) => jump(path, Some(target)),
                    _ => Step::Dead,
                };
            }
            _ => {}
        }
        if let Some((field, width)) = conditional(inst) {
            let wide = inst >> 31 == 1;
            let taken = if inst & 0xff00_0010 == 0x5400_0000 {
                condition(path.flags, inst & 15)
            } else if inst & 0x7e00_0000 == 0x3400_0000 {
                // CBZ, CBNZ
                narrow(zr(path, reg), wide).map(|v| (v == 0) != (inst >> 24 & 1 == 1))
            } else {
                // TBZ, TBNZ
                let bit = (inst >> 31) << 5 | (inst >> 19 & 31);
                zr(path, reg).map(|v| (v >> bit & 1 == 0) != (inst >> 24 & 1 == 1))
            };
            let target = relative(pc, field, width);
            return match taken {
                Some(true) => jump(path, target),
                Some(false) => Step::Next,
                None => target.map_or(Step::Dead, Step::Fork),
            };
        }

        if execute(emulator.image, path, pc, inst).is_some() {
            return Step::Next;
        }
        // Not modelled: what it writes is unknown, and so are the flags.
        let Some(written) = effects::writes(inst) else {
            return Step::Dead;
        };
        for (index, reg) in path.regs.iter_mut().enumerate() {
            if written >> index & 1 == 1 {
                *reg = None;
            }
        }
        path.flags = Flags::default();
        Step::Next
    }
}

/// The offset in `text` that the `bl` at offset `site` calls.
fn call_target(text: &[u8], site: usize, inst: u32) -> Option<usize> {
    let target = usize::try_from(branch_target(site as u64, inst)?).ok()?;
    (target < text.len()).then_some(target)
}

/// Register `r` read as a source that is the zero register at 31.
fn zr(path: &Path, r: usize) -> Option<u64> {
    if r == SP { Some(0) } else { path.regs[r] }
}

/// Writes register `r` as a destination that is the zero register at 31.
fn set_zr(path: &mut Path, r: usize, value: Option<u64>) {
    if r != SP {
        path.regs[r] = value;
    }
}

/// `value` as an X register holds it after a write of the given width.
fn narrow(value: Option<u64>, wide: bool) -> Option<u64> {
    value.map(|v| if wide { v } else { v & LOW32 })
}

fn condition(flags: Flags, cond: u32) -> Option<bool> {
    let holds = match cond >> 1 {
        0 => flags.zero?,
        1 => flags.carry?,
        2 => flags.sign?,
        3 => flags.overflow?,
        4 => flags.carry? && !flags.zero?,
        5 => flags.sign? == flags.overflow?,
        6 => flags.sign? == flags.overflow? && !flags.zero?,
        _ => return Some(true),
    };
    Some(holds != (cond & 1 == 1))
}

/// `a + b + carry` at the register width, and the flags `ADDS` would set.
/// A subtraction is `a + !b + 1`.
fn add_with_carry(a: u64, b: u64, carry: bool, wide: bool) -> (u64, Flags) {
    let limit = if wide { u64::MAX } else { LOW32 };
    let (a, b) = (a & limit, b & limit);
    let full = u128::from(a) + u128::from(b) + u128::from(carry);
    let result = a.wrapping_add(b).wrapping_add(u64::from(carry)) & limit;
    let negative = |v: u64| v >> (if wide { 63 } else { 31 }) & 1 == 1;
    let flags = Flags {
        zero: Some(result == 0),
        sign: Some(negative(result)),
        carry: Some(full > u128::from(limit)),
        overflow: Some(negative(a) == negative(b) && negative(result) != negative(a)),
    };
    (result, flags)
}

/// The flags a logical operation sets from its result.
fn logic_flags(result: u64, wide: bool) -> Flags {
    Flags {
        zero: Some(result == 0),
        sign: Some(result >> (if wide { 63 } else { 31 }) & 1 == 1),
        carry: Some(false),
        overflow: Some(false),
    }
}

/// `value` shifted as LSL, LSR, ASR or ROR (`kind` 0 to 3) at the register
/// width.
fn shifted(value: u64, kind: u32, amount: u64, wide: bool) -> u64 {
    let (bits, bytes, limit) = if wide {
        (64, 8, u64::MAX)
    } else {
        (32, 4, LOW32)
    };
    let value = value & limit;
    let amount = u32::try_from(amount % bits).unwrap_or(0);
    let out = match kind {
        0 => value << amount,
        1 => value >> amount,
        2 => (sign_extend(value, bytes).cast_signed() >> amount).cast_unsigned(),
        _ if wide => value.rotate_right(amount),
        _ => u32::try_from(value).map_or(0, |low| u64::from(low.rotate_right(amount))),
    };
    out & limit
}

/// `value` extended as an extended-register operand: UXTB, UXTH, UXTW, UXTX,
/// SXTB, SXTH, SXTW, SXTX for `option` 0 to 7.
fn extended(value: u64, option: u32) -> u64 {
    match option {
        0 => value & 0xff,
        1 => value & 0xffff,
        2 => value & LOW32,
        4 => sign_extend(value, 1),
        5 => sign_extend(value, 2),
        6 => sign_extend(value, 4),
        _ => value,
    }
}

/// The low `count` bits set.
fn ones(count: u32) -> u64 {
    u64::MAX.checked_shr(64 - count).unwrap_or(0)
}

/// Executes one instruction that is not a branch. `None` when it is not
/// modelled; an operand whose value is unknown gives an unknown result, not
/// `None`.
fn execute(image: &Image<'_>, path: &mut Path, pc: u64, inst: u32) -> Option<()> {
    let field = |shift: u32| ((inst >> shift) & 31) as usize;
    let (rd, rn, rm) = (field(0), field(5), field(16));
    let wide = inst >> 31 == 1;

    // g's stack bound reads as zero: the stack never needs to grow here.
    if inst == STACK_CHECK {
        path.regs[16] = Some(0);
        return Some(());
    }
    // NOP and the rest of the hint space.
    if inst & 0xffff_f01f == 0xd503_201f {
        return Some(());
    }
    // MOVI Vd.2D, #0
    if inst & !31 == 0x6f00_e400 {
        path.vectors[rd] = Some(0);
        return Some(());
    }
    // ADR, ADRP
    if inst & 0x1f00_0000 == 0x1000_0000 {
        let value = if wide {
            adrp_page(pc, inst)
        } else {
            let imm = i64::from(((inst >> 5) & 0x7ffff) << 2 | ((inst >> 29) & 3));
            pc.checked_add_signed(imm << 43 >> 43)
        };
        set_zr(path, rd, value);
        return Some(());
    }
    // ADD, SUB (immediate), and CMP, CMN.
    if inst & 0x1f80_0000 == 0x1100_0000 {
        let imm = u64::from((inst >> 10) & 0xfff) << if inst >> 22 & 1 == 1 { 12 } else { 0 };
        arithmetic(path, inst, path.regs[rn], Some(imm), true);
        return Some(());
    }
    // AND, ORR, EOR, ANDS (immediate).
    if inst & 0x1f80_0000 == 0x1200_0000 {
        let imm = bitmask_imm(inst)?;
        let opc = (inst >> 29) & 3;
        let value = narrow(zr(path, rn).map(|a| logical(opc, a, imm)), wide);
        if opc == 3 {
            path.flags = value.map(|v| logic_flags(v, wide)).unwrap_or_default();
            set_zr(path, rd, value);
        } else {
            path.regs[rd] = value;
        }
        return Some(());
    }
    // MOVN, MOVZ, MOVK.
    if inst & 0x1f80_0000 == 0x1280_0000 {
        let value = if (inst >> 29) & 3 == 0 {
            let shift = ((inst >> 21) & 3) * 16;
            Some(!(u64::from((inst >> 5) & 0xffff) << shift))
        } else {
            let mov = move_wide(inst)?;
            if mov.keep {
                zr(path, rd).map(|before| mov.apply(before))
            } else {
                Some(mov.apply(0))
            }
        };
        set_zr(path, rd, narrow(value, wide));
        return Some(());
    }
    // SBFM, UBFM: shifts by a constant, extensions and bit-field extracts.
    if inst & 0x1f80_0000 == 0x1300_0000 {
        let (signed, bits) = ((inst >> 29) & 3 == 0, if wide { 64 } else { 32 });
        let (immr, imms) = ((inst >> 16) & 63, (inst >> 10) & 63);
        if (inst >> 29) & 3 == 1 || immr >= bits || imms >= bits {
            return None;
        }
        let value = narrow(zr(path, rn), wide).map(|src| {
            let (moved, length) = if imms >= immr {
                (src >> immr & ones(imms - immr + 1), imms - immr + 1)
            } else {
                (
                    (src & ones(imms + 1)) << (bits - immr),
                    bits - immr + imms + 1,
                )
            };
            if signed && moved >> (length - 1) & 1 == 1 {
                moved | !ones(length)
            } else {
                moved
            }
        });
        set_zr(path, rd, narrow(value, wide));
        return Some(());
    }
    // EXTR, and ROR by a constant.
    if inst & 0x7fa0_0000 == 0x1380_0000 {
        let (lsb, bits) = ((inst >> 10) & 63, if wide { 64 } else { 32 });
        if lsb >= bits {
            return None;
        }
        let pair = narrow(zr(path, rn), wide).zip(narrow(zr(path, rm), wide));
        let value = pair.map(|(high, low)| {
            if lsb == 0 {
                low
            } else {
                low >> lsb | high << (bits - lsb)
            }
        });
        set_zr(path, rd, narrow(value, wide));
        return Some(());
    }
    // AND, BIC, ORR, ORN, EOR, EON, ANDS, BICS (shifted register); MOV, MVN.
    if inst & 0x1f00_0000 == 0x0a00_0000 {
        let opc = (inst >> 29) & 3;
        let amount = u64::from((inst >> 10) & 63);
        let value = zr(path, rn).zip(zr(path, rm)).map(|(a, b)| {
            let b = shifted(b, (inst >> 22) & 3, amount, wide);
            logical(opc, a, if inst >> 21 & 1 == 1 { !b } else { b })
        });
        let value = narrow(value, wide);
        if opc == 3 {
            path.flags = value.map(|v| logic_flags(v, wide)).unwrap_or_default();
        }
        set_zr(path, rd, value);
        return Some(());
    }
    // ADD, SUB (shifted register), and CMP, CMN, NEG.
    if inst & 0x1f20_0000 == 0x0b00_0000 {
        let amount = u64::from((inst >> 10) & 63);
        let b = zr(path, rm).map(|b| shifted(b, (inst >> 22) & 3, amount, wide));
        arithmetic(path, inst, zr(path, rn), b, false);
        return Some(());
    }
    // ADD, SUB (extended register): the forms that take the stack pointer.
    if inst & 0x1fe0_0000 == 0x0b20_0000 {
        let b = zr(path, rm).map(|b| extended(b, (inst >> 13) & 7) << ((inst >> 10) & 7));
        arithmetic(path, inst, path.regs[rn], b, true);
        return Some(());
    }
    // CSEL, CSINC, CSINV, CSNEG.
    if inst & 0x3fe0_0800 == 0x1a80_0000 {
        let value = condition(path.flags, (inst >> 12) & 15).and_then(|holds| {
            if holds {
                return zr(path, rn);
            }
            let other = zr(path, rm)?;
            Some(match (inst >> 30 & 1, inst >> 10 & 1) {
                (0, 0) => other,
                (0, _) => other.wrapping_add(1),
                (_, 0) => !other,
                _ => other.wrapping_neg(),
            })
        });
        set_zr(path, rd, narrow(value, wide));
        return Some(());
    }
    // CCMN, CCMP: compare if the condition holds, else set the given flags.
    if inst & 0x3fe0_0410 == 0x3a40_0000 {
        let b = if inst >> 11 & 1 == 1 {
            Some(u64::from((inst >> 16) & 31))
        } else {
            zr(path, rm)
        };
        let compared = zr(path, rn).zip(b).map(|(a, b)| {
            if inst >> 30 & 1 == 1 {
                add_with_carry(a, !b, true, wide).1
            } else {
                add_with_carry(a, b, false, wide).1
            }
        });
        let given = Flags {
            sign: Some(inst >> 3 & 1 == 1),
            zero: Some(inst >> 2 & 1 == 1),
            carry: Some(inst >> 1 & 1 == 1),
            overflow: Some(inst & 1 == 1),
        };
        path.flags = match condition(path.flags, (inst >> 12) & 15) {
            Some(true) => compared.unwrap_or_default(),
            Some(false) => given,
            None => Flags::default(),
        };
        return Some(());
    }
    // UDIV, SDIV, LSLV, LSRV, ASRV, RORV.
    if inst & 0x7fe0_0000 == 0x1ac0_0000 {
        let opcode = (inst >> 10) & 63;
        if !matches!(opcode, 2 | 3 | 8..=11) {
            return None;
        }
        let bytes = if wide { 8 } else { 4 };
        let pair = narrow(zr(path, rn), wide).zip(narrow(zr(path, rm), wide));
        let value = pair.map(|(a, b)| match opcode {
            2 => a.checked_div(b).unwrap_or(0),
            3 => {
                let (a, b) = (sign_extend(a, bytes), sign_extend(b, bytes));
                if b == 0 {
                    0
                } else {
                    a.cast_signed()
                        .wrapping_div(b.cast_signed())
                        .cast_unsigned()
                }
            }
            _ => shifted(a, opcode - 8, b, wide),
        });
        set_zr(path, rd, narrow(value, wide));
        return Some(());
    }
    // MADD, MSUB, and the widening and high-half multiplies.
    if inst & 0x7f00_0000 == 0x1b00_0000 {
        let (kind, subtract) = ((inst >> 21) & 7, inst >> 15 & 1 == 1);
        let operands = zr(path, rn).zip(zr(path, rm));
        let product = match kind {
            0 => operands.map(|(a, b)| a.wrapping_mul(b)),
            1 if wide => operands.map(|(a, b)| sign_extend(a, 4).wrapping_mul(sign_extend(b, 4))),
            5 if wide => operands.map(|(a, b)| (a & LOW32).wrapping_mul(b & LOW32)),
            2 | 6 if wide && !subtract => {
                let high = operands.and_then(|(a, b)| {
                    let full = if kind == 2 {
                        (i128::from(a.cast_signed()) * i128::from(b.cast_signed())).cast_unsigned()
                    } else {
                        u128::from(a) * u128::from(b)
                    };
                    u64::try_from(full >> 64).ok()
                });
                set_zr(path, rd, high);
                return Some(());
            }
            _ => return None,
        };
        let value = product.zip(zr(path, field(10))).map(|(product, addend)| {
            if subtract {
                addend.wrapping_sub(product)
            } else {
                addend.wrapping_add(product)
            }
        });
        set_zr(path, rd, narrow(value, wide));
        return Some(());
    }
    if inst & 0x0a00_0000 == 0x0800_0000 {
        return load_store(image, path, pc, inst);
    }
    None
}

fn logical(opc: u32, a: u64, b: u64) -> u64 {
    match opc {
        1 => a | b,
        2 => a ^ b,
        _ => a & b,
    }
}

/// `ADD`, `SUB` and their flag-setting forms of `a` and `b`. `stack` is
/// whether register 31 is the stack pointer as a destination, which it is not
/// once the instruction sets flags.
fn arithmetic(path: &mut Path, inst: u32, a: Option<u64>, b: Option<u64>, stack: bool) {
    let wide = inst >> 31 == 1;
    let rd = (inst & 31) as usize;
    let computed = a.zip(b).map(|(a, b)| {
        if inst >> 30 & 1 == 1 {
            add_with_carry(a, !b, true, wide)
        } else {
            add_with_carry(a, b, false, wide)
        }
    });
    let value = computed.map(|(value, _)| value);
    if inst >> 29 & 1 == 1 {
        path.flags = computed.map(|(_, flags)| flags).unwrap_or_default();
        set_zr(path, rd, value);
    } else if stack {
        path.regs[rd] = value;
    } else {
        set_zr(path, rd, value);
    }
}

/// How a load or store forms its address and whether it writes the base back.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Index {
    Offset,
    Pre,
    Post,
}

/// The address of an access at `offset` from register `rn`, after writing
/// the base back when the form calls for it.
fn address(path: &mut Path, rn: usize, offset: u64, index: Index) -> Option<u64> {
    let base = path.regs[rn];
    let moved = base.map(|b| b.wrapping_add(offset));
    if index != Index::Offset {
        path.regs[rn] = moved;
    }
    if index == Index::Post { base } else { moved }
}

/// `value` sign-extended from `bits` bits.
fn signed_field(value: u32, bits: u32) -> u64 {
    (i64::from(value) << (64 - bits) >> (64 - bits)).cast_unsigned()
}

/// Loads and stores of one register, a pair, or a literal. `None` for the
/// exclusive, atomic and structure forms.
fn load_store(image: &Image<'_>, path: &mut Path, pc: u64, inst: u32) -> Option<()> {
    let field = |shift: u32| ((inst >> shift) & 31) as usize;
    let (rt, rn, rt2) = (field(0), field(5), field(10));
    let vector = inst >> 26 & 1 == 1;
    let size = inst >> 30;
    let opc = (inst >> 22) & 3;

    // LDR (literal), LDRSW (literal).
    if inst & 0x3b00_0000 == 0x1800_0000 {
        let at = relative(pc, (inst >> 5) & 0x7ffff, 19);
        if vector {
            path.vectors[rt] = None;
            return Some(());
        }
        let value = match size {
            0 => at.and_then(|at| path.load(image, at, 4)),
            1 => at.and_then(|at| path.load(image, at, 8)),
            2 => at
                .and_then(|at| path.load(image, at, 4))
                .map(|v| sign_extend(v, 4)),
            _ => return Some(()),
        };
        set_zr(path, rt, value);
        return Some(());
    }
    // LDP, STP.
    if inst & 0x3a00_0000 == 0x2800_0000 {
        let width: usize = match (vector, size) {
            (true, 0) | (false, 0) => 4,
            (true, 1) | (false, 2) => 8,
            (true, 2) => 16,
            _ => return None,
        };
        let index = match (inst >> 23) & 3 {
            1 => Index::Post,
            3 => Index::Pre,
            _ => Index::Offset,
        };
        let offset = signed_field((inst >> 15) & 0x7f, 7).wrapping_mul(width as u64);
        let first = address(path, rn, offset, index);
        let second = first.map(|at| at.wrapping_add(width as u64));
        let load = inst >> 22 & 1 == 1;
        for (reg, at) in [(rt, first), (rt2, second)] {
            match (vector, load) {
                (false, true) => {
                    let value = at.and_then(|at| path.load(image, at, width));
                    set_zr(path, reg, value);
                }
                (true, true) => {
                    path.vectors[reg] = at
                        .filter(|_| width == 16)
                        .and_then(|at| path.load_vector(image, at));
                }
                (false, false) => {
                    if let Some(at) = at {
                        path.store(at, width, zr(path, reg));
                    }
                }
                (true, false) => {
                    if let Some(at) = at {
                        store_vector(path, at, width, reg);
                    }
                }
            }
        }
        return Some(());
    }
    if inst & 0x3a00_0000 != 0x3800_0000 {
        return None;
    }
    // One register: a 128-bit vector, or `1 << size` bytes.
    let width: usize = if vector && opc & 2 != 0 {
        if size != 0 {
            return None;
        }
        16
    } else {
        1 << size
    };
    let at = if inst >> 24 & 1 == 1 {
        let offset = u64::from((inst >> 10) & 0xfff).wrapping_mul(width as u64);
        address(path, rn, offset, Index::Offset)
    } else if inst >> 21 & 1 == 0 {
        let index = match (inst >> 10) & 3 {
            0 => Index::Offset,
            1 => Index::Post,
            3 => Index::Pre,
            _ => return None,
        };
        address(path, rn, signed_field((inst >> 12) & 0x1ff, 9), index)
    } else if (inst >> 10) & 3 == 2 {
        let option = (inst >> 13) & 7;
        if !matches!(option, 2 | 3 | 6 | 7) {
            return None;
        }
        let scale = if inst >> 12 & 1 == 1 {
            width.trailing_zeros()
        } else {
            0
        };
        let offset = zr(path, field(16)).map(|index| extended(index, option) << scale);
        path.regs[rn]
            .zip(offset)
            .map(|(base, offset)| base.wrapping_add(offset))
    } else {
        return None;
    };
    if vector {
        if opc & 1 == 1 {
            path.vectors[rt] = at
                .filter(|_| width == 16)
                .and_then(|at| path.load_vector(image, at));
        } else if let Some(at) = at {
            store_vector(path, at, width, rt);
        }
        return Some(());
    }
    match opc {
        0 => {
            if let Some(at) = at {
                path.store(at, width, zr(path, rt));
            }
        }
        // PRFM takes the encoding of a 64-bit sign-extending load.
        2 if size == 3 => {}
        _ => {
            let loaded = at.and_then(|at| path.load(image, at, width));
            let value = match opc {
                1 => loaded,
                2 => loaded.map(|v| sign_extend(v, width)),
                _ => loaded.map(|v| sign_extend(v, width) & LOW32),
            };
            set_zr(path, rt, value);
        }
    }
    Some(())
}

/// Stores `width` bytes of vector register `reg` at `at`: its value when all
/// 16 bytes are stored, unknown bytes for the narrower scalar forms.
fn store_vector(path: &mut Path, at: u64, width: usize, reg: usize) {
    if width == 16 {
        path.store_vector(at, path.vectors[reg]);
    } else {
        path.store(at, width, None);
    }
}
