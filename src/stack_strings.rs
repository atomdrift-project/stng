//! Extraction of stack-constructed strings (immediate values).
//!
//! Identifies strings built at runtime via:
//! - Immediate loads to registers (`mov reg, imm`).
//! - Immediate stores to memory (`mov [mem], imm`).
//! - Register stores to memory (`mov [mem], reg`).
//! - Inlined `strcat` of short literals (see `extract_strcat_chains`).
//! - Characters computed into registers and stored one at a time, narrow
//!   or UTF-16, through a pointer reloaded from a global or frame slot
//!   (see [`facts`]).
//!
//! Tracks register state and memory offsets to correctly reconstruct
//! strings that are built out-of-order or with overlaps.

mod facts;

use crate::types::{ExtractedString, StringFragment, StringKind, StringMethod};
use facts::{Base, Facts};
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Check if bytes are printable ASCII and meet minimum length.
fn check_printable(bytes: &[u8], min_length: usize) -> Option<String> {
    let mut trimmed = bytes;
    while let Some((last, rest)) = trimmed.split_last() {
        if *last == 0 {
            trimmed = rest;
        } else {
            break;
        }
    }
    if trimmed.len() < min_length {
        return None;
    }
    if trimmed.iter().all(|&b| b.is_ascii_graphic() || b == b' ') {
        return String::from_utf8(trimmed.to_vec()).ok();
    }
    None
}

/// The UTF-16LE text of `bytes` when every code unit is printable ASCII,
/// ignoring trailing NUL units; `None` when that leaves nothing.
fn wide_printable(bytes: &[u8]) -> Option<String> {
    let (units, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    // A unit with a high byte is not ASCII; 0xff fails the check below.
    let mut text: Vec<u8> = units
        .iter()
        .map(|&[lo, hi]| if hi == 0 { lo } else { 0xff })
        .collect();
    while text.last() == Some(&0) {
        text.pop();
    }
    if text.is_empty() || !text.iter().all(|&b| b.is_ascii_graphic() || b == b' ') {
        return None;
    }
    String::from_utf8(text).ok()
}

/// The text a store of `bytes` lays down, and whether it is UTF-16: all
/// printable bytes are narrow text, then printable UTF-16 code units, then
/// narrow text ending in NULs.
fn decode_store(bytes: &[u8]) -> Option<(String, bool)> {
    if !bytes.is_empty() && bytes.iter().all(|&b| b.is_ascii_graphic() || b == b' ') {
        return String::from_utf8(bytes.to_vec()).ok().map(|s| (s, false));
    }
    if let Some(s) = wide_printable(bytes) {
        return Some((s, true));
    }
    check_printable(bytes, 1).map(|s| (s, false))
}

/// Score a decoded string for likelihood of being valid text.
fn score_decoded_string(s: &str) -> i32 {
    let mut score = 0i32;
    for c in s.chars() {
        if c.is_ascii_alphabetic() {
            score += 3;
        } else if c.is_ascii_digit() {
            score += 1;
        } else if matches!(c, '_' | '-' | '.' | '/' | ':' | ' ') {
            score += 2;
        } else if c.is_ascii_punctuation() {
            // neutral
        } else {
            score -= 1;
        }
    }
    score
}

/// Extract strings constructed on the stack by `bits`-bit x86 code.
pub(crate) fn extract_stack_strings(
    data: &[u8],
    min_length: usize,
    bits: u32,
) -> Vec<ExtractedString> {
    StackStringExtractor::new(data, min_length, None, 0, 0, bits).extract()
}

/// Extract strings with full file context for resolving RIP-relative addresses.
pub(crate) fn extract_stack_strings_with_context(
    section_data: &[u8],
    min_length: usize,
    full_data: &[u8],
    section_vma: u64,
    image_base: u64,
    bits: u32,
) -> Vec<ExtractedString> {
    StackStringExtractor::new(
        section_data,
        min_length,
        Some(full_data),
        section_vma,
        image_base,
        bits,
    )
    .extract()
}

struct StackStringExtractor<'a> {
    data: &'a [u8],
    min_length: usize,
    full_data: Option<&'a [u8]>,
    section_vma: u64,
    image_base: u64,
    /// x86 decoder width: 32 or 64.
    bits: u32,
    // Register state: (value, instruction offset).
    regs: HashMap<Register, (String, u64)>,
    // Raw (non-printable) immediate bytes held in registers, kept for XOR pairing.
    raw_regs: HashMap<Register, Vec<u8>>,
    // XMM register state: raw bytes (16 bytes each) for SSE operations.
    xmm_regs: HashMap<Register, [u8; 16]>,
    /// Constant registers, frame slots and pointer bases in this block.
    facts: Facts,
    /// Captured writes, grouped by the buffer they land in.
    writes: BTreeMap<WriteKey, Vec<StackWrite>>,
    // Non-printable raw blobs written to the stack, grouped by base register.
    raw_blobs: BTreeMap<Register, Vec<RawBlob>>,
    /// Set once the decoder has resynced past an invalid instruction. Plain
    /// stack-string extraction continues after resync, while the all-pairs
    /// `XorStackPair` matcher stays off so large code/data regions past an
    /// inline table do not flood output with 4-byte false positives.
    resynced: bool,
}

/// The buffer a write lands in, and whether it holds UTF-16 text. Narrow
/// keys sort first, in register order, as they did before wide text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct WriteKey {
    wide: bool,
    base: Base,
}

impl WriteKey {
    fn narrow(base: Register) -> Self {
        Self {
            wide: false,
            base: Base::Reg(base),
        }
    }
}

#[derive(Debug, Clone)]
struct StackWrite {
    /// Printable ASCII only, so any byte index is a char boundary.
    string: String,
    disp: i64,
    instr_off: u64,
}

#[derive(Debug, Clone)]
struct RawBlob {
    bytes: Vec<u8>,
    disp: i64,
    instr_off: u64,
}

impl<'a> StackStringExtractor<'a> {
    fn new(
        data: &'a [u8],
        min_length: usize,
        full_data: Option<&'a [u8]>,
        section_vma: u64,
        image_base: u64,
        bits: u32,
    ) -> Self {
        Self {
            data,
            min_length,
            full_data,
            section_vma,
            image_base,
            bits,
            regs: HashMap::with_capacity(16),
            raw_regs: HashMap::with_capacity(16),
            xmm_regs: HashMap::with_capacity(16),
            facts: Facts::default(),
            writes: BTreeMap::new(),
            raw_blobs: BTreeMap::new(),
            resynced: false,
        }
    }

    /// `MOV` of an immediate into a register, or of an immediate or a tracked
    /// register into memory.
    fn on_mov(&mut self, instr: &Instruction, instr_off: u64) {
        let op0_kind = instr.op0_kind();
        let op1_kind = instr.op1_kind();

        match (op0_kind, op1_kind) {
            // mov reg, imm
            (
                OpKind::Register,
                OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64,
            ) => {
                let reg = instr.op0_register();
                // Extract immediate bytes directly from the instruction's data if possible,
                // or use iced's value. Using raw bytes is safer for printable check.
                let imm_val = if op1_kind == OpKind::Immediate64 {
                    instr.immediate64().to_le_bytes().to_vec()
                } else {
                    instr.immediate32().to_le_bytes().to_vec()
                };

                if let Some(s) = check_printable(&imm_val, self.min_length) {
                    self.regs.insert(reg, (s, instr_off));
                    self.raw_regs.remove(&reg);
                } else {
                    self.regs.remove(&reg);
                    self.raw_regs.insert(reg, imm_val);
                }
            }
            // mov [mem], imm
            (OpKind::Memory, OpKind::Immediate32 | OpKind::Immediate32to64) => {
                let base = instr.memory_base();
                let disp = instr.memory_displacement64().cast_signed();
                let imm_val = instr.immediate32().to_le_bytes();
                let key = self.store_key(instr, false);

                if let Some(s) = check_printable(&imm_val, 4) {
                    self.add_write(key, disp, s, instr_off);
                } else {
                    self.add_raw_blob(base, disp, imm_val.to_vec(), instr_off);
                    self.add_wide_store(instr, instr.immediate(1), instr_off);
                }
            }
            // mov [mem], imm16
            (OpKind::Memory, OpKind::Immediate16) => {
                self.add_decoded_store(instr, u64::from(instr.immediate16()), 2, instr_off);
            }
            // mov [mem], imm8
            (OpKind::Memory, OpKind::Immediate8) => {
                let disp = instr.memory_displacement64().cast_signed();
                let b = instr.immediate8();
                if b.is_ascii_graphic() || b == b' ' {
                    let key = self.store_key(instr, false);
                    self.add_write(key, disp, (b as char).to_string(), instr_off);
                }
            }
            // mov [mem], reg
            (OpKind::Memory, OpKind::Register) => {
                let base = instr.memory_base();
                let disp = instr.memory_displacement64().cast_signed();
                let src_reg = instr.op1_register();

                if let Some((s, _off)) = self.regs.get(&src_reg).cloned() {
                    let key = self.store_key(instr, false);
                    self.add_write(key, disp, s, instr_off);
                } else if let Some(value) = self.facts.value(src_reg) {
                    self.add_decoded_store(instr, value, src_reg.size(), instr_off);
                }
                if let Some(raw) = self.raw_regs.get(&src_reg).cloned() {
                    self.add_raw_blob(base, disp, raw, instr_off);
                }
            }
            _ => {}
        }
    }

    /// The buffer `instr`'s memory operand writes into.
    fn store_key(&self, instr: &Instruction, wide: bool) -> WriteKey {
        WriteKey {
            wide,
            base: self.facts.base(instr),
        }
    }

    /// A store of the low `size` bytes of the known `value`: recorded as
    /// narrow or UTF-16 text when it decodes as either.
    fn add_decoded_store(&mut self, instr: &Instruction, value: u64, size: usize, instr_off: u64) {
        let bytes = value.to_le_bytes();
        let Some((s, wide)) = bytes.get(..size).and_then(decode_store) else {
            return;
        };
        let key = self.store_key(instr, wide);
        let disp = instr.memory_displacement64().cast_signed();
        self.add_write(key, disp, s, instr_off);
    }

    /// A store of `value` across the memory operand's width, recorded only
    /// when it is UTF-16 text: `mov dword [ebp-8], 0x0065006b` is L"ke".
    fn add_wide_store(&mut self, instr: &Instruction, value: u64, instr_off: u64) {
        let size = instr.memory_size().size();
        let bytes = value.to_le_bytes();
        let Some(s) = bytes.get(..size).and_then(wide_printable) else {
            return;
        };
        let key = self.store_key(instr, true);
        let disp = instr.memory_displacement64().cast_signed();
        self.add_write(key, disp, s, instr_off);
    }

    /// An SSE load into an XMM register, or a store of a tracked one.
    fn on_sse_mov(&mut self, instr: &Instruction, instr_off: u64) {
        let op0_kind = instr.op0_kind();
        let op1_kind = instr.op1_kind();

        match (op0_kind, op1_kind) {
            // Load from memory to XMM (especially RIP-relative)
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = instr.op0_register();
                if (Register::XMM0..=Register::XMM15).contains(&dst_reg)
                    && let Some(data) = self.read_memory_for_instr(instr, 1, 16)
                {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(&data);
                    self.xmm_regs.insert(dst_reg, arr);
                }
            }
            // Store from XMM to memory
            (OpKind::Memory, OpKind::Register) => {
                let src_reg = instr.op1_register();
                if (Register::XMM0..=Register::XMM15).contains(&src_reg)
                    && let Some(data) = self.xmm_regs.get(&src_reg).cloned()
                {
                    let base = instr.memory_base();
                    let disp = instr.memory_displacement64().cast_signed();
                    self.add_raw_blob(base, disp, data.to_vec(), instr_off);
                }
            }
            _ => {}
        }
    }

    fn extract(self) -> Vec<ExtractedString> {
        // The chains pass and the sweep each decode all of `data` and share
        // nothing, so input worth splitting gets them side by side: one
        // after the other they held one thread for 0.3 s over the code of a
        // 148 MB Go binary.
        let chains = Self::new(
            self.data,
            self.min_length,
            self.full_data,
            self.section_vma,
            self.image_base,
            self.bits,
        );
        let (bits, code_len) = (self.bits, self.data.len());
        let (mut results, swept) = crate::par::join(
            code_len,
            move || chains.extract_strcat_chains(),
            move || self.sweep(),
        );
        results.extend(swept);
        tracing::trace!(
            bits,
            code_len,
            strings = results.len(),
            "stack strings recovered"
        );
        results
    }

    /// The strings written a store at a time, by one pass over the code.
    fn sweep(mut self) -> Vec<ExtractedString> {
        let mut results = Vec::new();

        let mut decoder =
            Decoder::with_ip(self.bits, self.data, self.section_vma, DecoderOptions::NONE);

        // Shellcode stages often open with a forward `jmp +N` over an embedded
        // string/config table. Follow that entry jump so the scan lands on the
        // real code instead of tripping over the inline data header.
        if decoder.can_decode() {
            let first = decoder.decode();
            let jumped = if first.mnemonic() == Mnemonic::Jmp {
                let target_ip = match first.op0_kind() {
                    OpKind::NearBranch64 => Some(first.near_branch64()),
                    OpKind::NearBranch32 => Some(u64::from(first.near_branch32())),
                    OpKind::NearBranch16 => Some(u64::from(first.near_branch16())),
                    _ => None,
                };
                if let Some(ip) = target_ip
                    && let Some(off) = ip
                        .checked_sub(self.section_vma)
                        .and_then(|d| usize::try_from(d).ok())
                    && off > decoder.position()
                    && off < self.data.len()
                    && decoder.set_position(off).is_ok()
                {
                    decoder.set_ip(ip);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if !jumped {
                let _ = decoder.set_position(0);
                decoder.set_ip(self.section_vma);
            }
        }

        while decoder.can_decode() {
            let instr = decoder.decode();
            // Do not step blindly 1 byte past an invalid instruction — that
            // decodes embedded data as code and feeds junk to the pair matcher.
            // Instead, flush state and resync only to an unambiguous function
            // prologue or stack-string-write anchor validated by lookahead.
            if instr.is_invalid() {
                results.extend(self.finalize_writes());
                self.regs.clear();
                self.raw_regs.clear();
                self.xmm_regs.clear();
                self.facts.clear();
                let Some(next_pos) = find_code_resync(self.data, decoder.position(), self.bits)
                else {
                    break;
                };
                if decoder.set_position(next_pos).is_err() {
                    break;
                }
                decoder.set_ip(self.section_vma.wrapping_add(next_pos as u64));
                self.resynced = true;
                continue;
            }

            let instr_off = instr.ip().wrapping_sub(self.section_vma);

            match instr.mnemonic() {
                Mnemonic::Mov => self.on_mov(&instr, instr_off),
                Mnemonic::Movups | Mnemonic::Movaps | Mnemonic::Movdqu | Mnemonic::Movdqa => {
                    self.on_sse_mov(&instr, instr_off);
                }
                // `xor` of a stored immediate: a stack string decoded in place.
                Mnemonic::Xor => {
                    let op1_kind = instr.op1_kind();
                    let imm_val = match op1_kind {
                        OpKind::Immediate8
                        | OpKind::Immediate8to16
                        | OpKind::Immediate8to32
                        | OpKind::Immediate8to64 => Some(vec![instr.immediate8()]),
                        OpKind::Immediate16 => Some(instr.immediate16().to_le_bytes().to_vec()),
                        OpKind::Immediate32 | OpKind::Immediate32to64 => {
                            Some(instr.immediate32().to_le_bytes().to_vec())
                        }
                        OpKind::Immediate64 => Some(instr.immediate64().to_le_bytes().to_vec()),
                        _ => None,
                    };

                    if let Some(val) = imm_val
                        && let Some(s) = check_printable(&val, self.min_length.min(val.len()))
                    {
                        self.add_write(
                            WriteKey::narrow(Register::None),
                            instr_off as i64,
                            s,
                            instr_off,
                        );
                    }
                }
                // --- 4. Control Flow (Finalize/Clear) ---
                Mnemonic::Ret
                | Mnemonic::Call
                | Mnemonic::Jmp
                | Mnemonic::Jrcxz
                | Mnemonic::Je
                | Mnemonic::Jne
                | Mnemonic::Jl
                | Mnemonic::Jle
                | Mnemonic::Jg
                | Mnemonic::Jge
                | Mnemonic::Jb
                | Mnemonic::Jbe
                | Mnemonic::Ja
                | Mnemonic::Jae
                | Mnemonic::Js
                | Mnemonic::Jns
                | Mnemonic::Jp
                | Mnemonic::Jnp
                | Mnemonic::Jo
                | Mnemonic::Jno => {
                    results.extend(self.finalize_writes());
                    self.regs.clear();
                    self.raw_regs.clear();
                    self.xmm_regs.clear();
                    self.facts.clear();
                    continue;
                }
                _ => {}
            }
            self.facts.update(&instr, self.bits);
        }

        results.extend(self.finalize_writes());
        results
    }

    fn read_memory_for_instr(
        &self,
        instr: &iced_x86::Instruction,
        op: u32,
        size: usize,
    ) -> Option<Vec<u8>> {
        if instr.op_kind(op) != OpKind::Memory {
            return None;
        }

        let base = instr.memory_base();
        if base == Register::RIP {
            // Calculate target RIP-relative address
            let next_rip = instr.next_ip();
            let disp = instr.memory_displacement64();
            let target_vma = next_rip.wrapping_add(disp);
            let target_file_offset =
                usize::try_from(target_vma.saturating_sub(self.image_base)).unwrap_or(usize::MAX);

            let read_from = self.full_data.unwrap_or(self.data);
            if let Some(end) = target_file_offset.checked_add(size)
                && end <= read_from.len()
            {
                return Some(read_from[target_file_offset..end].to_vec());
            }
        }
        None
    }

    fn add_write(&mut self, key: WriteKey, disp: i64, s: String, instr_off: u64) {
        self.writes.entry(key).or_default().push(StackWrite {
            string: s,
            disp,
            instr_off,
        });
    }

    fn add_raw_blob(&mut self, base: Register, disp: i64, bytes: Vec<u8>, instr_off: u64) {
        if self.resynced {
            return;
        }
        self.raw_blobs.entry(base).or_default().push(RawBlob {
            bytes,
            disp,
            instr_off,
        });
    }

    fn finalize_writes(&mut self) -> Vec<ExtractedString> {
        let mut results = Vec::new();
        let mut wide_results = Vec::new();
        let writes_map = std::mem::take(&mut self.writes);

        for (key, mut writes) in writes_map {
            writes.sort_by_key(|write| write.disp);
            // Bytes per character, and how far past the string so far a
            // write may land and still extend it. UTF-16 text and text
            // stored through a reloaded pointer must be exactly contiguous:
            // integers stored to adjacent slots are not text, and a hole is
            // a character patched elsewhere, not one to drop.
            let (unit, allowed_gap): (i64, i64) = match key {
                WriteKey { wide: true, .. } => (2, 0),
                WriteKey {
                    base: Base::Loaded { .. },
                    ..
                } => (1, 0),
                WriteKey {
                    base: Base::Reg(Register::None),
                    ..
                } => (1, 16),
                WriteKey { .. } => (1, 4),
            };
            // Values are printable ASCII: `unit` bytes per character.
            let byte_len = |w: &StackWrite| {
                i64::try_from(w.string.len()).map_or(i64::MAX, |n| n.saturating_mul(unit))
            };
            let start = |w: StackWrite| ExtractedString {
                data_offset: w.instr_off,
                method: StringMethod::StackString,
                kind: Some(StringKind::StackString),
                fragments: Some(Box::new(vec![StringFragment {
                    offset: w.instr_off,
                    length: usize::try_from(byte_len(&w)).unwrap_or(usize::MAX),
                }])),
                value: w.string,
                ..Default::default()
            };

            let out = if key.wide {
                &mut wide_results
            } else {
                &mut results
            };
            let mut iter = writes.into_iter();
            let Some(first) = iter.next() else { continue };
            // RIP-relative displacements are absolute addresses derived from
            // header fields, so this arithmetic saturates instead of wrapping.
            let mut current_end_disp = first.disp.saturating_add(byte_len(&first));
            let mut current = start(first);

            for w in iter {
                let end_disp = w.disp.saturating_add(byte_len(&w));
                // A write may overlap the end of the string so far; only the
                // characters past it are new. Half a UTF-16 unit of overlap
                // is a different buffer layout, not a continuation.
                let overlap = current_end_disp.saturating_sub(w.disp).max(0);
                if w.disp.saturating_sub(current_end_disp) > allowed_gap || overlap % unit != 0 {
                    out.push(std::mem::replace(&mut current, start(w)));
                    current_end_disp = end_disp;
                    continue;
                }
                let skip = usize::try_from(overlap / unit).unwrap_or(usize::MAX);
                if let Some(new_part) = w.string.get(skip..).filter(|p| !p.is_empty()) {
                    current.value.push_str(new_part);
                    if let Some(frags) = &mut current.fragments {
                        frags.push(StringFragment {
                            offset: w.instr_off,
                            length: usize::try_from(byte_len(&w)).unwrap_or(usize::MAX),
                        });
                    }
                    current_end_disp = end_disp;
                }
            }
            out.push(current);
        }

        // Fragment merging joins narrow pieces by instruction distance; a
        // UTF-16 run is already whole, and must not absorb narrow text.
        results = self.merge_adjacent_fragments(results);
        results.append(&mut wide_results);
        results.extend(self.finalize_garble_pairs());
        results.retain(|s| s.value.len() >= self.min_length);
        results
    }

    fn merge_adjacent_fragments(&self, strings: Vec<ExtractedString>) -> Vec<ExtractedString> {
        let mut merged = Vec::new();
        let mut strings = strings.into_iter();
        let Some(first) = strings.next() else {
            return Vec::new();
        };
        let mut current_group = vec![first];

        for next_str in strings {
            if let Some(last) = current_group.last() {
                let last_end = last.data_offset + last.value.len() as u64;
                let gap = next_str.data_offset as i64 - last_end as i64;

                if (-4..8).contains(&gap) && (last.value.len() < 4 || next_str.value.len() < 4) {
                    current_group.push(next_str);
                } else {
                    if current_group.len() > 1 {
                        merged.push(self.merge_group(&current_group));
                    } else {
                        merged.extend(current_group);
                    }
                    current_group = vec![next_str];
                }
            }
        }

        if !current_group.is_empty() {
            if current_group.len() > 1 {
                merged.push(self.merge_group(&current_group));
            } else {
                merged.extend(current_group);
            }
        }
        merged
    }

    /// Join a run of two or more adjacent fragments into one string.
    fn merge_group(&self, group: &[ExtractedString]) -> ExtractedString {
        let mut merged_value = String::new();
        let first_offset = group[0].data_offset;
        let mut merged_fragments = Vec::new();

        for s in group {
            merged_value.push_str(&s.value);
            if let Some(frags) = &s.fragments {
                merged_fragments.extend(frags.iter().cloned());
            }
        }

        ExtractedString {
            value: merged_value,
            data_offset: first_offset,
            data_len: 0,
            method: StringMethod::StackString,
            kind: Some(StringKind::StackString),
            fragments: if merged_fragments.is_empty() {
                None
            } else {
                Some(Box::new(merged_fragments))
            },
        }
    }

    fn finalize_garble_pairs(&mut self) -> Vec<ExtractedString> {
        let raw_blobs = std::mem::take(&mut self.raw_blobs);
        let mut results = Vec::new();

        for (_base, blobs) in raw_blobs {
            if blobs.len() < 2 {
                continue;
            }

            let mut by_len: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for (idx, blob) in blobs.iter().enumerate() {
                by_len.entry(blob.bytes.len()).or_default().push(idx);
            }

            for (chunk_size, mut indices) in by_len {
                if indices.len() < 2 {
                    continue;
                }
                // Cap pairing to avoid O(n^2) blowup on crafted binaries
                indices.truncate(500);

                struct Pair {
                    decoded: String,
                    disp_lo: i64,
                    disp_hi: i64,
                    instr_off: u64,
                }
                let mut pair_seen: HashSet<(i64, i64)> = HashSet::new();
                let mut pairs: Vec<Pair> = Vec::new();

                for (i, &idx_i) in indices.iter().enumerate() {
                    let a = &blobs[idx_i];
                    for &idx_j in &indices[i + 1..] {
                        let b = &blobs[idx_j];
                        let disp_lo = a.disp.min(b.disp);
                        let disp_hi = a.disp.max(b.disp);

                        let mut best: Option<(String, i32)> = None;
                        for op in [
                            (|x: u8, y: u8| x ^ y) as fn(u8, u8) -> u8,
                            |x, y| x.wrapping_sub(y),
                            |x, y| x.wrapping_add(y),
                        ] {
                            let decoded_bytes: Vec<u8> = a
                                .bytes
                                .iter()
                                .zip(b.bytes.iter())
                                .map(|(&x, &y)| op(x, y))
                                .collect();

                            if let Some(decoded) = check_printable(&decoded_bytes, 1) {
                                let score = score_decoded_string(&decoded);
                                if best.as_ref().is_none_or(|b| score > b.1) {
                                    best = Some((decoded, score));
                                }
                            }
                        }

                        if let Some((decoded, _)) = best
                            && pair_seen.insert((disp_lo, disp_hi))
                        {
                            pairs.push(Pair {
                                decoded,
                                disp_lo,
                                disp_hi,
                                instr_off: a.instr_off.min(b.instr_off),
                            });
                        }
                    }
                }

                if pairs.is_empty() {
                    continue;
                }

                let chunk_stride = chunk_size as i64;
                pairs.sort_unstable_by(|a, b| {
                    let ka = a.disp_lo.abs_diff(a.disp_hi);
                    let kb = b.disp_lo.abs_diff(b.disp_hi);
                    ka.cmp(&kb).then(a.disp_lo.cmp(&b.disp_lo))
                });

                let mut seen: HashSet<String> = HashSet::new();
                let mut i = 0;
                while i < pairs.len() {
                    let key_offset = pairs[i].disp_lo.abs_diff(pairs[i].disp_hi);
                    let mut value = pairs[i].decoded.clone();
                    let mut min_off = pairs[i].instr_off;
                    let mut j = i + 1;
                    while j < pairs.len() {
                        let p = &pairs[j];
                        if p.disp_lo.abs_diff(p.disp_hi) != key_offset {
                            break;
                        }
                        if pairs[j - 1].disp_lo.checked_add(chunk_stride) != Some(p.disp_lo) {
                            break;
                        }
                        value.push_str(&p.decoded);
                        min_off = min_off.min(p.instr_off);
                        j += 1;
                    }

                    let trimmed = value.trim_end_matches('\0');
                    if trimmed.len() >= self.min_length && seen.insert(trimmed.to_string()) {
                        results.push(ExtractedString {
                            value: trimmed.to_string(),
                            data_offset: min_off,
                            data_len: 0,
                            method: StringMethod::XorStackPair,
                            kind: Some(StringKind::StackString),
                            ..Default::default()
                        });
                    }
                    i = j;
                }
            }
        }
        results
    }

    /// GCC inlines `strcat(buf, "lit")` for a short literal: it computes
    /// `buf + strlen(buf)` and stores the literal, NUL included, as
    /// immediates at that pointer.
    ///
    /// ```text
    /// lea rax, [rbp-0x90]; mov rdi, rax; call strlen; mov rdx, rax
    /// lea rax, [rbp-0x90]; add rax, rdx
    /// mov dword [rax], 0x6d742f          ; "/tm\0"
    /// ```
    ///
    /// Consecutive appends to one frame buffer spell one string; anything
    /// else between them ends it.
    fn extract_strcat_chains(&self) -> Vec<ExtractedString> {
        /// Instructions an append may take between its stores and the next.
        const MAX_GAP: usize = 12;
        let mut results = Vec::new();
        let mut decoder =
            Decoder::with_ip(self.bits, self.data, self.section_vma, DecoderOptions::NONE);
        // The frame buffer whose address `rax` holds, then its end.
        let mut start_in_rax: Option<(Register, i64)> = None;
        let mut end_in_rax: Option<(Register, i64)> = None;
        // The literal being stored at the end, and the chain so far.
        let mut chunk = [0u8; 32];
        let mut chain = String::new();
        let mut chain_buf: Option<(Register, i64)> = None;
        let mut fragments: Vec<StringFragment> = Vec::new();
        let mut gap = 0;

        let mut flush = |chain: &mut String, fragments: &mut Vec<StringFragment>| {
            if chain.len() >= self.min_length && self.looks_like_real_string(chain) {
                results.push(ExtractedString {
                    value: std::mem::take(chain),
                    data_offset: fragments.first().map_or(0, |f| f.offset),
                    data_len: 0,
                    method: StringMethod::StackString,
                    kind: Some(StringKind::StackString),
                    fragments: Some(Box::new(std::mem::take(fragments))),
                });
            }
            chain.clear();
            fragments.clear();
        };
        // Append the stored literal, up to its NUL, to the chain; false if
        // it is not printable text.
        let take_chunk = |chunk: &mut [u8; 32], chain: &mut String| -> bool {
            let len = chunk.iter().position(|&b| b == 0).unwrap_or(chunk.len());
            let text = &chunk[..len];
            let ok = !text.is_empty() && text.iter().all(|&b| b.is_ascii_graphic() || b == b' ');
            if ok {
                chain.extend(text.iter().map(|&b| char::from(b)));
            }
            *chunk = [0; 32];
            ok
        };

        while decoder.can_decode() {
            let instr = decoder.decode();
            gap += 1;
            let writes_rax = instr.op_count() > 0
                && instr.op0_kind() == OpKind::Register
                && instr.op0_register() == Register::RAX;
            match instr.mnemonic() {
                Mnemonic::Lea
                    if writes_rax
                        && matches!(instr.memory_base(), Register::RBP | Register::RSP) =>
                {
                    start_in_rax =
                        Some((instr.memory_base(), instr.memory_displacement64() as i64));
                }
                Mnemonic::Add
                    if writes_rax
                        && instr.op1_kind() == OpKind::Register
                        && start_in_rax.is_some() =>
                {
                    let buf = start_in_rax.take();
                    if chain_buf != buf || !take_chunk(&mut chunk, &mut chain) {
                        flush(&mut chain, &mut fragments);
                    }
                    chain_buf = buf;
                    end_in_rax = buf;
                    gap = 0;
                }
                Mnemonic::Mov
                    if end_in_rax.is_some()
                        && instr.op0_kind() == OpKind::Memory
                        && instr.memory_base() == Register::RAX
                        && instr.memory_index() == Register::None
                        && matches!(
                            instr.op1_kind(),
                            OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32
                        ) =>
                {
                    let at = usize::try_from(instr.memory_displacement64()).unwrap_or(usize::MAX);
                    let bytes = instr.immediate32().to_le_bytes();
                    let size = match instr.op1_kind() {
                        OpKind::Immediate8 => 1,
                        OpKind::Immediate16 => 2,
                        _ => 4,
                    };
                    // A negative displacement reads as a huge `at`; `get_mut`
                    // rejects it along with any store past the chunk.
                    if let Some(dst) = at.checked_add(size).and_then(|end| chunk.get_mut(at..end)) {
                        dst.copy_from_slice(&bytes[..size]);
                        fragments.push(StringFragment {
                            offset: instr.ip().wrapping_sub(self.section_vma),
                            length: size,
                        });
                    }
                    gap = 0;
                }
                _ => {
                    if writes_rax {
                        start_in_rax = None;
                        end_in_rax = None;
                    }
                    if matches!(instr.mnemonic(), Mnemonic::Call) {
                        start_in_rax = None;
                        end_in_rax = None;
                    }
                }
            }
            if gap > MAX_GAP || instr.is_invalid() {
                if chain_buf.is_some() && take_chunk(&mut chunk, &mut chain) {
                    flush(&mut chain, &mut fragments);
                } else {
                    chain.clear();
                    fragments.clear();
                }
                chain_buf = None;
                end_in_rax = None;
            }
        }
        if take_chunk(&mut chunk, &mut chain) || !chain.is_empty() {
            flush(&mut chain, &mut fragments);
        }
        results
    }

    fn looks_like_real_string(&self, s: &str) -> bool {
        if s.len() < 4 {
            return false;
        }
        let special_count = s.chars().filter(|c| !c.is_alphanumeric()).count();
        if special_count > s.len() / 2 {
            return false;
        }
        let mut alphanumeric_runs = 0;
        let mut in_run = false;
        for c in s.chars() {
            if c.is_alphanumeric() {
                if !in_run {
                    alphanumeric_runs += 1;
                    in_run = true;
                }
            } else {
                in_run = false;
            }
        }
        alphanumeric_runs >= 2
    }
}

#[cfg(test)]
mod tests;

/// Find the next unambiguous x86/x64 function prologue or stack-string-write
/// anchor at or after `start`, validated by decoding at least 3 consecutive
/// non-trivial valid instructions.
fn find_code_resync(data: &[u8], start: usize, bits: u32) -> Option<usize> {
    let mut i = start;
    let end = data.len();
    while i + 4 <= end {
        let rest = data.get(i..)?;
        let candidate = if bits == 64 {
            is_x64_prologue_anchor(rest) || is_stack_write_anchor(rest)
        } else {
            is_x86_prologue_anchor(rest) || is_stack_write_anchor(rest)
        };
        if candidate && decodes_valid_run(rest, bits) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_x64_prologue_anchor(bytes: &[u8]) -> bool {
    match bytes {
        // `sub rsp, imm8` (aligned stack allocation >= 0x10)
        [0x48, 0x83, 0xEC, imm, ..] if *imm >= 0x10 && *imm % 8 == 0 => true,
        // `sub rsp, imm32` (aligned, < 1 MiB)
        [0x48, 0x81, 0xEC, b0, b1, b2, b3, ..] => {
            let imm = u32::from_le_bytes([*b0, *b1, *b2, *b3]);
            (0x80..0x10_0000).contains(&imm) && imm % 8 == 0
        }
        // `push rbp; mov rbp, rsp`
        [0x55, 0x48, 0x89, 0xE5, ..] | [0x55, 0x48, 0x8B, 0xEC, ..] => true,
        // MSVC x64 home-space saves: `mov [rsp+disp8], rbx/rcx/rdx/rsi/rdi`
        [0x48, 0x89, 0x5C | 0x4C | 0x54 | 0x74 | 0x7C, 0x24, disp, ..] if *disp % 8 == 0 => true,
        // REX push + `sub rsp, imm8`
        [0x40, 0x53 | 0x55 | 0x56 | 0x57, 0x48, 0x83, 0xEC, imm, ..]
            if *imm >= 0x10 && *imm % 8 == 0 =>
        {
            true
        }
        _ => false,
    }
}

fn is_x86_prologue_anchor(bytes: &[u8]) -> bool {
    matches!(bytes, [0x55, 0x8B, 0xEC, ..] | [0x55, 0x89, 0xE5, ..])
}

fn is_stack_write_anchor(bytes: &[u8]) -> bool {
    // Require `mov byte [rsp/rbp+disp], ascii` followed shortly by another
    // `mov byte` (`0xC6`) so random bytes never trigger a resync.
    let (ok, after) = match bytes {
        [0xC6, 0x44, 0x24, _, imm, ..] if imm.is_ascii_graphic() => (true, 5_usize),
        [0xC6, 0x84, 0x24, _, _, _, _, imm, ..] if imm.is_ascii_graphic() => (true, 8_usize),
        [0xC6, 0x45, _, imm, ..] if imm.is_ascii_graphic() => (true, 4_usize),
        [0xC6, 0x85, _, _, _, _, imm, ..] if imm.is_ascii_graphic() => (true, 7_usize),
        _ => (false, 0),
    };
    ok && bytes
        .get(after..after.saturating_add(16).min(bytes.len()))
        .is_some_and(|tail| tail.contains(&0xC6))
}

/// Confirm at least 3 consecutive non-invalid, non-zero-sled instructions decode
/// from `bytes` before accepting a resync offset.
fn decodes_valid_run(bytes: &[u8], bits: u32) -> bool {
    let slice = bytes.get(..bytes.len().min(48)).unwrap_or(bytes);
    let mut decoder = Decoder::new(bits, slice, DecoderOptions::NONE);
    let mut count = 0_usize;
    while decoder.can_decode() && count < 3 {
        let instr = decoder.decode();
        if instr.is_invalid() {
            return false;
        }
        // Reject `00 00` (`add [rax], al` / `add [eax], al`) zero-padding runs.
        if instr.mnemonic() == Mnemonic::Add
            && instr.len() == 2
            && slice.get(decoder.position().saturating_sub(2)..decoder.position())
                == Some(&[0x00, 0x00])
        {
            return false;
        }
        count += 1;
    }
    count == 3
}
