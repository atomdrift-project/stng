//! 32-bit x86 inline strings addressed by absolute `LEA` or direct `MOV`
//! immediate with a matching length in an adjacent register or `[base+disp+4]`
//! header store.
//!
//! 32-bit Go (`GOARCH=386`) uses the stack-based ABI0 and materializes almost
//! every string literal as:
//! ```text
//! lea  eax, [0x00801871]         ; 8D 05 <va32>
//! mov  [esp], eax                ; 89 04 24
//! mov  dword [esp+4], 0x2d       ; C7 44 24 04 <len32>
//! ```
//! or with the length loaded into a register (`mov ecx, len; lea eax, [va32]`).

use super::amd64::{mem_operand, read_i32};
use super::decode_rodata_string;
use crate::classifier::classify_string;
use crate::types::{ExtractedString, StringMethod};
use std::collections::HashSet;

/// Bytes after a string-pointer `LEA` searched for its header stores.
const X86_STORED_AHEAD: usize = 48;

/// Bytes before a `LEA` searched for an earlier length-register load.
const X86_STORED_BEHIND: usize = 32;

/// Furthest a header's length store may sit from its pointer store.
const X86_STORED_PAIR_GAP: usize = 16;

/// Extract inline strings from 32-bit x86 executable code.
pub(super) fn extract_inline_strings_x86(
    text: &[u8],
    rodata: &[u8],
    rodata_addr: u64,
    min_length: usize,
) -> Vec<ExtractedString> {
    let rodata_end = rodata_addr.saturating_add(rodata.len() as u64);
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    let mut strings = Vec::new();

    extract_x86_lea_strings(
        text,
        rodata,
        rodata_addr,
        rodata_end,
        min_length,
        &mut seen,
        &mut strings,
    );
    extract_x86_direct_store_strings(
        text,
        rodata,
        rodata_addr,
        rodata_end,
        min_length,
        &mut seen,
        &mut strings,
    );

    crate::types::dedup_by_value(&mut strings);
    strings
}

/// Recover strings loaded via `LEA r32, [disp32]` (`8D /r`, mod=00 rm=101)
/// and paired with either a `[base+disp]` / `[base+disp+4]` store or an
/// immediately adjacent `MOV r32, imm32` length load.
fn extract_x86_lea_strings(
    text: &[u8],
    rodata: &[u8],
    rodata_addr: u64,
    rodata_end: u64,
    min_length: usize,
    seen: &mut HashSet<(u64, u64)>,
    strings: &mut Vec<ExtractedString>,
) {
    for op in memchr::memchr_iter(0x8D, text) {
        let Some(&modrm) = text.get(op + 1) else {
            continue;
        };
        // mod=00, rm=101 in 32-bit mode encodes absolute `[disp32]`.
        if modrm & 0xC7 != 0x05 {
            continue;
        }
        let Some(target) = read_u32(text, op + 2).map(u64::from) else {
            continue;
        };
        if !(rodata_addr..rodata_end).contains(&target) {
            continue;
        }
        let ptr_reg = (modrm >> 3) & 7;
        let end = op + 6;

        let len = find_stored_length(text, op, end, ptr_reg)
            .or_else(|| find_adjacent_reg_length(text, op, end, ptr_reg));
        let Some(len) = len else { continue };
        emit_string(target, len, rodata, rodata_addr, min_length, seen, strings);
    }
}

/// Find the length paired with a `LEA ptr_reg, [target]` stored to `[base+d]`
/// and `[base+d+4]`.
fn find_stored_length(text: &[u8], lea: usize, end: usize, ptr_reg: u8) -> Option<u64> {
    let mut limit = text.len().min(end + X86_STORED_AHEAD);
    // Stop where the pointer register is overwritten by another absolute LEA.
    if let Some(next) = (end..limit).find(|&j| {
        let Some(&[op, modrm]) = text.get(j..j + 2) else {
            return false;
        };
        op == 0x8D && modrm & 0xC7 == 0x05 && ((modrm >> 3) & 7) == ptr_reg
    }) {
        limit = next;
    }

    let (ptr_at, base, d, ptr_store_len) = (end..limit).find_map(|j| {
        let (src, base, d, ilen) = store_reg32(text, j)?;
        (src == ptr_reg).then_some((j, base, d, ilen))
    })?;
    let len_disp = d.checked_add(4)?;

    let near_start = lea.saturating_sub(X86_STORED_PAIR_GAP);
    let near_end = limit.min(ptr_at + ptr_store_len + X86_STORED_PAIR_GAP);
    let probe = |j: usize| -> Option<u64> {
        // Never probe inside the LEA itself or the pointer store.
        if (lea..end).contains(&j) || (ptr_at..ptr_at + ptr_store_len).contains(&j) {
            return None;
        }
        if let Some((b, dd, imm, _)) = store_imm32(text, j)
            && b == base
            && dd == len_disp
        {
            return Some(u64::from(imm));
        }
        let (src, b, dd, _) = store_reg32(text, j)?;
        if b != base || dd != len_disp {
            return None;
        }
        (lea.saturating_sub(X86_STORED_BEHIND)..j)
            .rev()
            .find_map(|k| mov_imm32(text, k).filter(|&(r, _)| r == src))
            .map(|(_, imm)| u64::from(imm))
    };

    // Prefer the instruction immediately following the pointer store (the
    // standard Go ABI0 sequence) before probing the surrounding window.
    probe(ptr_at + ptr_store_len).or_else(|| (near_start..near_end).find_map(probe))
}

/// Immediate length loaded into a different register immediately before or
/// after the 6-byte `LEA r32, [disp32]`.
fn find_adjacent_reg_length(text: &[u8], lea: usize, end: usize, ptr_reg: u8) -> Option<u64> {
    if let Some((reg, imm)) = mov_imm32(text, end)
        && reg != ptr_reg
    {
        return Some(u64::from(imm));
    }
    if let Some(prev) = lea.checked_sub(5)
        && let Some((reg, imm)) = mov_imm32(text, prev)
        && reg != ptr_reg
    {
        return Some(u64::from(imm));
    }
    None
}

/// Recover strings materialized by back-to-back immediate stores:
/// `MOV DWORD [base+d], rodata_va; MOV DWORD [base+d+4], len`.
fn extract_x86_direct_store_strings(
    text: &[u8],
    rodata: &[u8],
    rodata_addr: u64,
    rodata_end: u64,
    min_length: usize,
    seen: &mut HashSet<(u64, u64)>,
    strings: &mut Vec<ExtractedString>,
) {
    for op in memchr::memchr_iter(0xC7, text) {
        let Some((base, d, ptr, ilen)) = store_imm32_raw(text, op) else {
            continue;
        };
        let target = u64::from(ptr);
        if !(rodata_addr..rodata_end).contains(&target) {
            continue;
        }
        let Some(len_disp) = d.checked_add(4) else {
            continue;
        };
        let after = op + ilen;
        let len = store_imm32(text, after)
            .filter(|&(b, dd, _, _)| b == base && dd == len_disp)
            .map(|(_, _, imm, _)| u64::from(imm))
            .or_else(|| {
                let start = op.saturating_sub(X86_STORED_PAIR_GAP);
                let end = text.len().min(after + X86_STORED_PAIR_GAP);
                (start..end).find_map(|j| {
                    if (op..after).contains(&j) {
                        return None;
                    }
                    store_imm32(text, j)
                        .filter(|&(b, dd, _, _)| b == base && dd == len_disp)
                        .map(|(_, _, imm, _)| u64::from(imm))
                })
            });
        let Some(len) = len else { continue };
        emit_string(target, len, rodata, rodata_addr, min_length, seen, strings);
    }
}

fn emit_string(
    target: u64,
    len: u64,
    rodata: &[u8],
    rodata_addr: u64,
    min_length: usize,
    seen: &mut HashSet<(u64, u64)>,
    strings: &mut Vec<ExtractedString>,
) {
    if !seen.insert((target, len)) {
        return;
    }
    if let Some(value) = decode_rodata_string(target, len, rodata, rodata_addr)
        && value.len() >= min_length
    {
        let kind = classify_string(&value);
        strings.push(ExtractedString {
            value,
            data_offset: target,
            method: StringMethod::InstructionPattern,
            kind,
            ..Default::default()
        });
    }
}

fn read_u32(b: &[u8], at: usize) -> Option<u32> {
    crate::bytes::array(b, at).map(u32::from_le_bytes)
}

/// `MOV [base+disp], r32` (`89 /r`): source register, base, displacement,
/// total instruction length.
fn store_reg32(b: &[u8], at: usize) -> Option<(u8, u8, i64, usize)> {
    if *b.get(at)? != 0x89 {
        return None;
    }
    let src = (*b.get(at + 1)? >> 3) & 7;
    let (base, disp, mem_len) = mem_operand(b, at + 1, 0)?;
    Some((src, base, disp, 1 + mem_len))
}

/// `MOV DWORD [base+disp], imm32` (`C7 /0`): base, displacement, raw `u32`
/// immediate, total instruction length.
fn store_imm32_raw(b: &[u8], at: usize) -> Option<(u8, i64, u32, usize)> {
    if *b.get(at)? != 0xC7 || (*b.get(at + 1)? >> 3) & 7 != 0 {
        return None;
    }
    let (base, disp, mem_len) = mem_operand(b, at + 1, 0)?;
    let imm = read_u32(b, at + 1 + mem_len)?;
    Some((base, disp, imm, 1 + mem_len + 4))
}

/// `MOV DWORD [base+disp], imm32` (`C7 /0`) with a non-negative 32-bit length.
fn store_imm32(b: &[u8], at: usize) -> Option<(u8, i64, u32, usize)> {
    if *b.get(at)? != 0xC7 || (*b.get(at + 1)? >> 3) & 7 != 0 {
        return None;
    }
    let (base, disp, mem_len) = mem_operand(b, at + 1, 0)?;
    let imm = u32::try_from(read_i32(b, at + 1 + mem_len)?).ok()?;
    Some((base, disp, imm, 1 + mem_len + 4))
}

/// `MOV r32, imm32` (`B8+r id`) with a non-negative 32-bit immediate.
fn mov_imm32(b: &[u8], at: usize) -> Option<(u8, u32)> {
    let op = *b.get(at)?;
    if !(0xB8..=0xBF).contains(&op) {
        return None;
    }
    let imm = u32::try_from(read_i32(b, at + 1)?).ok()?;
    Some((op - 0xB8, imm))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lea_abs(reg: u8, addr: u32) -> Vec<u8> {
        let mut out = vec![0x8D, ((reg & 7) << 3) | 0x05];
        out.extend_from_slice(&addr.to_le_bytes());
        out
    }

    #[test]
    fn recovers_go_abi0_stack_call_strings() {
        let rodata = b"eth_callSoftware\\Microsoft\\Windows\\CurrentVersion\\Run";
        let base_va: u32 = 0x007e_b236;
        let run_va = base_va + 8;

        let mut text = Vec::new();
        // lea ecx, [base_va]; mov [esp+0x4c], ecx; mov dword [esp+0x50], 8
        text.extend_from_slice(&lea_abs(1, base_va));
        text.extend_from_slice(&[0x89, 0x4C, 0x24, 0x4C]);
        text.extend_from_slice(&[0xC7, 0x44, 0x24, 0x50]);
        text.extend_from_slice(&8u32.to_le_bytes());

        // lea eax, [run_va]; mov [esp], eax; mov dword [esp+4], 45
        text.extend_from_slice(&lea_abs(0, run_va));
        text.extend_from_slice(&[0x89, 0x04, 0x24]);
        text.extend_from_slice(&[0xC7, 0x44, 0x24, 0x04]);
        text.extend_from_slice(&45u32.to_le_bytes());

        let found = extract_inline_strings_x86(&text, rodata, u64::from(base_va), 4);
        let values: Vec<&str> = found.iter().map(|s| s.value.as_str()).collect();
        assert!(values.contains(&"eth_call"), "got {values:?}");
        assert!(
            values.contains(&r"Software\Microsoft\Windows\CurrentVersion\Run"),
            "got {values:?}"
        );
        assert!(
            found
                .iter()
                .all(|s| s.method == StringMethod::InstructionPattern)
        );
    }

    #[test]
    fn recovers_stored_header_with_register_length_and_disp32() {
        let rodata = b"CommandLineEventConsumer";
        let base_va: u32 = 0x0080_ab77;

        let mut text = Vec::new();
        // mov edx, 24
        text.push(0xBA);
        text.extend_from_slice(&24u32.to_le_bytes());
        // lea eax, [base_va]
        text.extend_from_slice(&lea_abs(0, base_va));
        // mov [esp+0x88], eax (mod=10, reg=0, rm=4, sib=0x24, disp32=0x88)
        text.extend_from_slice(&[0x89, 0x84, 0x24]);
        text.extend_from_slice(&0x88u32.to_le_bytes());
        // mov [esp+0x8c], edx
        text.extend_from_slice(&[0x89, 0x94, 0x24]);
        text.extend_from_slice(&0x8Cu32.to_le_bytes());

        let found = extract_inline_strings_x86(&text, rodata, u64::from(base_va), 4);
        assert!(
            found.iter().any(|s| s.value == "CommandLineEventConsumer"),
            "got {found:?}"
        );
    }

    #[test]
    fn recovers_adjacent_register_length_before_and_after_lea() {
        let rodata = b"alpha_keybeta_val";
        let base_va: u32 = 0x0041_0000;

        let mut text = Vec::new();
        // mov eax, 9; lea ecx, [base_va]
        text.push(0xB8);
        text.extend_from_slice(&9u32.to_le_bytes());
        text.extend_from_slice(&lea_abs(1, base_va));
        text.extend_from_slice(&[0x90; 4]);
        // lea eax, [base_va+9]; mov ecx, 8
        text.extend_from_slice(&lea_abs(0, base_va + 9));
        text.push(0xB9);
        text.extend_from_slice(&8u32.to_le_bytes());

        let found = extract_inline_strings_x86(&text, rodata, u64::from(base_va), 4);
        let values: Vec<&str> = found.iter().map(|s| s.value.as_str()).collect();
        assert!(values.contains(&"alpha_key"), "got {values:?}");
        assert!(values.contains(&"beta_val"), "got {values:?}");
    }

    #[test]
    fn recovers_direct_immediate_stores_and_high_bit_va() {
        let rodata = b"high_address_literal";
        // VA with bit 31 set must not be rejected by signed i32 parsing.
        let base_va: u32 = 0x8001_0000;

        let mut text = Vec::new();
        // mov dword [esp], base_va
        text.extend_from_slice(&[0xC7, 0x04, 0x24]);
        text.extend_from_slice(&base_va.to_le_bytes());
        // mov dword [esp+4], 20
        text.extend_from_slice(&[0xC7, 0x44, 0x24, 0x04]);
        text.extend_from_slice(&20u32.to_le_bytes());

        let found = extract_inline_strings_x86(&text, rodata, u64::from(base_va), 4);
        assert!(
            found.iter().any(|s| s.value == "high_address_literal"),
            "got {found:?}"
        );
    }

    #[test]
    fn reload_closes_window_and_wrong_stride_is_rejected() {
        let rodata = b"first_strsecond_str";
        let base_va: u32 = 0x0041_0000;

        let mut text = Vec::new();
        // First LEA into eax without a store; reloaded into eax before storing second_str.
        text.extend_from_slice(&lea_abs(0, base_va));
        text.extend_from_slice(&lea_abs(0, base_va + 9));
        text.extend_from_slice(&[0x89, 0x04, 0x24]);
        text.extend_from_slice(&[0xC7, 0x44, 0x24, 0x04]);
        text.extend_from_slice(&10u32.to_le_bytes());

        let found = extract_inline_strings_x86(&text, rodata, u64::from(base_va), 4);
        let values: Vec<&str> = found.iter().map(|s| s.value.as_str()).collect();
        assert_eq!(values, vec!["second_str"]);

        // Stride +8 instead of +4 must not match.
        let mut bad = Vec::new();
        bad.extend_from_slice(&lea_abs(0, base_va));
        bad.extend_from_slice(&[0x89, 0x04, 0x24]);
        bad.extend_from_slice(&[0xC7, 0x44, 0x24, 0x08]);
        bad.extend_from_slice(&9u32.to_le_bytes());
        assert!(extract_inline_strings_x86(&bad, rodata, u64::from(base_va), 4).is_empty());
    }

    #[test]
    fn recovers_disp32_length_stored_before_lea() {
        // Go 386 emits the length store (11 bytes for disp32) before the 6-byte LEA:
        //   mov dword [esp+0x98], 24
        //   lea ecx, [base_va]
        //   mov [esp+0x94], ecx
        let rodata = b"Local Extension Settings";
        let base_va: u32 = 0x007f_4f97;

        let mut text = Vec::new();
        text.extend_from_slice(&[0xC7, 0x84, 0x24]);
        text.extend_from_slice(&0x98u32.to_le_bytes());
        text.extend_from_slice(&24u32.to_le_bytes());
        text.extend_from_slice(&lea_abs(1, base_va));
        text.extend_from_slice(&[0x89, 0x8C, 0x24]);
        text.extend_from_slice(&0x94u32.to_le_bytes());

        let found = extract_inline_strings_x86(&text, rodata, u64::from(base_va), 4);
        assert!(
            found.iter().any(|s| s.value == "Local Extension Settings"),
            "got {found:?}"
        );
    }
}
