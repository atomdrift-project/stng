//! Strings that x86 and x86-64 code decodes with an XOR loop, recovered by
//! interpreting the loop.
//!
//! Key searches cannot reach a keystream computed from the byte index, a
//! rolling state, or a key held in another stack buffer. The loop itself says
//! exactly what the plaintext is, so it is interpreted over the constants the
//! surrounding function sets up:
//!
//! ```text
//! mov    dword [rbp+8], imm32     ; ciphertext
//! loop:
//! imul   eax, r8d, 0x7a143595     ; keystream from the index
//! ...
//! xor    al, [rbp+r8-0x20]
//! mov    [r9+r8], al              ; r9: a heap buffer, never resolved
//! inc    r8
//! cmp    r8, 0x2e
//! jb     loop
//! ```
//!
//! Most files leave after cheap checks, in this order:
//!
//! 1. Only an x86 or x86-64 PE, or an x86-64 Mach-O slice, goes further.
//! 2. One pass over code looks for a short backward branch whose body holds
//!    an XOR opcode byte.
//! 3. The body must decode to a call-free loop that XORs and stores bytes or
//!    vectors. Call-free loops that only store, a little ahead of one, are
//!    run too but not reported: they copy ciphertext into place.
//! 4. Only then is the enclosing function interpreted from its start. A loop
//!    that XORs anything unknown is dropped on the spot.
//! 5. Only for loops that then lacked their inputs are the direct calls to
//!    their functions looked up, and each caller interpreted into the callee:
//!    a decoder routine gets its buffer and length from there.
//!
//! Nothing is executed: see [`machine`].

mod machine;

use self::machine::{Flow, Machine, Memory, NO_SOURCE, Pointer, memory_len};
use crate::xor::classify::{Verdict, classify_xor_string};
use crate::xor::validate::is_valid_xor_string;
use crate::{ExtractedString, StringFragment, StringMethod};
use goblin::elf::Elf;
use goblin::elf::program_header::{PF_X, PT_LOAD};
use goblin::elf::section_header::{SHF_ALLOC, SHF_EXECINSTR, SHT_NOBITS};
use goblin::mach::MachO;
use goblin::mach::constants::{
    S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL,
    S_ZEROFILL, SECTION_TYPE,
};
use goblin::pe::PE;
use goblin::pe::exception::ExceptionData;
use goblin::pe::section_table::IMAGE_SCN_MEM_EXECUTE;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, MemorySize, Mnemonic, OpKind};

/// Code bytes the loop scan reads.
const MAX_SCAN: usize = 16 << 20;
/// Bytes from a loop's head through its back edge.
const MAX_BODY: usize = 160;
/// Candidate loops interpreted in one file, and copy loops run ahead of
/// them.
const MAX_LOOPS: usize = 4096;
/// How far ahead of a decoding loop a copy loop is run.
const COPY_REACH: usize = 1024;
/// Longest run of decoded bytes still taken for a string or a few: past it,
/// a blob.
const MAX_STRING: usize = 256;
/// Shortest text without a kind kept from a blob: the validators pass short
/// printable noise.
const MIN_BLOB_TEXT: usize = 12;
/// Calls to decoder routines followed in one file.
const MAX_CALLS: usize = 256;
/// Largest stretch of a function interpreted ahead of a loop, in bytes.
const MAX_PREFIX: u32 = 1 << 16;
/// Instructions interpreted ahead of loops, over the whole file.
const MAX_LINEAR: usize = 1 << 20;
/// Instructions interpreted inside loops, over the whole file.
const MAX_LOOPED: usize = 1 << 21;
/// Instructions one entry into a loop may take.
const MAX_ENTRY: usize = 1 << 17;
/// Instructions a loop may run before it has stored anything XOR-derived.
const MAX_BARREN: usize = 512;
/// Shortest decoded string reported. Interpreting an unrelated loop can only
/// yield noise, and six printable bytes of noise are already rare.
const MIN_DECODED: usize = 6;

#[derive(Clone, Copy)]
struct Section {
    rva: u32,
    size: u32,
    off: usize,
    exec: bool,
}

struct Image<'a> {
    data: &'a [u8],
    base: u64,
    /// Non-empty, by ascending `rva`; see [`Image::new`].
    sections: Vec<Section>,
}

impl<'a> Image<'a> {
    /// Orders `sections` for [`Memory::byte`], which runs for every byte the
    /// replay reads: a file can declare tens of thousands of sections, too
    /// many to walk each time.
    fn new(data: &'a [u8], base: u64, mut sections: Vec<Section>) -> Self {
        sections.retain(|s| s.size > 0);
        sections.sort_by_key(|s| s.rva);
        Self {
            data,
            base,
            sections,
        }
    }

    fn from_pe(pe: &PE<'_>, data: &'a [u8]) -> Self {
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
        Self::new(data, pe.image_base, sections)
    }

    /// The sections of the Mach-O slice at `slice_base` in `data` that hold
    /// file bytes, relative to the lowest of their addresses.
    fn from_macho(macho: &MachO<'_>, data: &'a [u8], slice_base: u64) -> Self {
        let raw: Vec<_> = crate::binary::macho_sections(macho)
            .map(|(s, _)| s)
            .filter(|s| {
                !matches!(
                    s.flags & SECTION_TYPE,
                    S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
                ) && s.offset != 0
            })
            .collect();
        let base = raw.iter().map(|s| s.addr).min().unwrap_or(0);
        let sections = raw
            .iter()
            .filter_map(|s| {
                let rva = u32::try_from(s.addr - base).ok()?;
                let size = u32::try_from(s.size).ok()?;
                let off = usize::try_from(slice_base.checked_add(u64::from(s.offset))?).ok()?;
                data.get(off..off.checked_add(size as usize)?)?;
                Some(Section {
                    rva,
                    size,
                    off,
                    exec: s.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0,
                })
            })
            .collect();
        Self::new(data, base, sections)
    }

    /// The allocated, file-backed sections of an ELF image (falling back to
    /// `PT_LOAD` segments when section headers are absent), relative to the
    /// lowest virtual address.
    fn from_elf(elf: &Elf<'_>, data: &'a [u8]) -> Self {
        let alloc: Vec<_> = elf
            .section_headers
            .iter()
            .filter(|sh| {
                sh.sh_type != SHT_NOBITS
                    && sh.sh_size > 0
                    && sh.sh_flags & u64::from(SHF_ALLOC) != 0
            })
            .collect();
        if !alloc.is_empty() {
            let base = alloc.iter().map(|sh| sh.sh_addr).min().unwrap_or(0);
            let sections = alloc
                .iter()
                .filter_map(|sh| {
                    let rva = u32::try_from(sh.sh_addr.checked_sub(base)?).ok()?;
                    let size = u32::try_from(sh.sh_size).ok()?;
                    let off = usize::try_from(sh.sh_offset).ok()?;
                    data.get(off..off.checked_add(size as usize)?)?;
                    Some(Section {
                        rva,
                        size,
                        off,
                        exec: sh.sh_flags & u64::from(SHF_EXECINSTR) != 0,
                    })
                })
                .collect();
            return Self::new(data, base, sections);
        }
        let loads: Vec<_> = elf
            .program_headers
            .iter()
            .filter(|ph| ph.p_type == PT_LOAD && ph.p_filesz > 0)
            .collect();
        let base = loads.iter().map(|ph| ph.p_vaddr).min().unwrap_or(0);
        let sections = loads
            .iter()
            .filter_map(|ph| {
                let rva = u32::try_from(ph.p_vaddr.checked_sub(base)?).ok()?;
                let size = u32::try_from(ph.p_filesz).ok()?;
                let off = usize::try_from(ph.p_offset).ok()?;
                data.get(off..off.checked_add(size as usize)?)?;
                Some(Section {
                    rva,
                    size,
                    off,
                    exec: ph.p_flags & PF_X != 0,
                })
            })
            .collect();
        Self::new(data, base, sections)
    }

    /// The bytes of `section`.
    fn bytes(&self, section: &Section) -> &'a [u8] {
        &self.data[section.off..section.off + section.size as usize]
    }
}

impl Memory for Image<'_> {
    fn byte(&self, va: u64) -> Option<(u8, u32)> {
        let rva = u32::try_from(va.checked_sub(self.base)?).ok()?;
        let after = self.sections.partition_point(|s| s.rva <= rva);
        let s = self.sections[..after].last()?;
        if rva - s.rva >= s.size {
            return None;
        }
        let off = s.off + (rva - s.rva) as usize;
        Some((self.data[off], u32::try_from(off).ok()?))
    }
}

/// A candidate decoding loop, as offsets into its code section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Loop {
    head: usize,
    /// Just past the back edge.
    end: usize,
    /// Whether it XORs; a loop that only stores is run for its effect.
    xor: bool,
}

/// Whether the bytes could encode a XOR: the cheap test ahead of decoding.
fn may_xor(body: &[u8]) -> bool {
    body.windows(2).any(|w| match w[0] {
        0x30..=0x34 => true,
        // Group 1 with /6.
        0x80 | 0x81 | 0x83 => w[1] & 0x38 == 0x30,
        // `xorps` and `pxor`.
        0x0f => matches!(w[1], 0x57 | 0xef),
        _ => false,
    })
}

/// What the pass over a function stops for.
#[derive(Clone, Copy)]
enum Event {
    /// A loop to run.
    Loop(Loop),
    /// A call at `at` into the decoder routine starting at `target`, which is
    /// to be followed.
    Call { at: usize, target: usize },
}

impl Event {
    fn at(self) -> usize {
        match self {
            Self::Loop(l) => l.head,
            Self::Call { at, .. } => at,
        }
    }
}

/// Whether `code[head..end]` is a call-free loop that stores bytes or
/// vectors, `end` following its back edge, and if so whether it XORs.
fn stores(code: &[u8], head: usize, end: usize, bits: u32) -> Option<bool> {
    let mut d = Decoder::with_ip(bits, &code[head..end], head as u64, DecoderOptions::NONE);
    let (mut xor, mut store) = (false, false);
    let mut last = None;
    while d.can_decode() {
        let ins = d.decode();
        match ins.mnemonic() {
            Mnemonic::INVALID
            | Mnemonic::Call
            | Mnemonic::Ret
            | Mnemonic::Int3
            | Mnemonic::Int
            | Mnemonic::Syscall => return None,
            Mnemonic::Xor | Mnemonic::Pxor | Mnemonic::Xorps | Mnemonic::Xorpd => {
                xor |= !(ins.op0_kind() == OpKind::Register
                    && ins.op1_kind() == OpKind::Register
                    && ins.op0_register() == ins.op1_register());
            }
            _ => {}
        }
        store |= ins.op_count() > 0
            && ins.op0_kind() == OpKind::Memory
            && !matches!(
                ins.mnemonic(),
                Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push
            )
            && narrow_or_vector(ins.memory_size());
        last = Some(ins);
    }
    let closed = last.is_some_and(|ins| {
        ins.next_ip() == end as u64 && back_edge(&ins) && ins.near_branch_target() == head as u64
    });
    (store && closed).then_some(xor)
}

fn back_edge(ins: &Instruction) -> bool {
    ins.is_jcc_short_or_near() || matches!(ins.mnemonic(), Mnemonic::Loop | Mnemonic::Jmp)
}

/// Byte, word and vector stores: the widths decoders write.
fn narrow_or_vector(size: MemorySize) -> bool {
    matches!(memory_len(size), Some(1 | 2 | 16))
}

/// The head of the whole loop around `code[head..end]`. Some compilers put
/// the counter's step ahead of the test, so the back edge enters below the
/// loop's head and another branch inside leads further back to it.
fn outer_head(code: &[u8], head: usize, end: usize, bits: u32) -> usize {
    let mut head = head;
    loop {
        let mut d = Decoder::with_ip(bits, &code[head..end], head as u64, DecoderOptions::NONE);
        let further = std::iter::from_fn(|| d.can_decode().then(|| d.decode()))
            .filter(back_edge)
            .filter_map(|ins| usize::try_from(ins.near_branch_target()).ok())
            .filter(|&to| to > 0 && to < head && end - to <= MAX_BODY)
            .min();
        match further {
            Some(to) => head = to,
            None => return head,
        }
    }
}

/// The short backward branch at `code[i..]`, if there is one: the head it
/// returns to and the offset just past it. Matches `jcc`, `loop` and `jmp`.
fn backward_branch(code: &[u8], i: usize) -> Option<(usize, usize)> {
    let (end, back) = match *code.get(i..i + 2)? {
        [0x70..=0x7f | 0xe2 | 0xeb, d] if d >= 0x80 => (i + 2, 0x100 - usize::from(d)),
        [0x0f, op] if op & 0xf0 == 0x80 => (i + 6, backward32(code, i + 2)?),
        [0xe9, _] => (i + 5, backward32(code, i + 1)?),
        _ => return None,
    };
    let head = end.checked_sub(back)?;
    (head < i && end - head <= MAX_BODY).then_some((head, end))
}

/// The candidate loops of one code section, by head, with the copy loops
/// that end shortly ahead of them.
fn loops(code: &[u8], bits: u32, limit: usize) -> Vec<Loop> {
    let mut out = Vec::new();
    for i in 0..code.len() {
        let Some((head, end)) = backward_branch(code, i) else {
            continue;
        };
        if may_xor(&code[head..i]) && stores(code, head, end, bits) == Some(true) {
            let head = outer_head(code, head, end, bits);
            out.push(Loop {
                head,
                end,
                xor: true,
            });
            if out.len() == limit {
                tracing::debug!("XOR replay: loop budget spent");
                break;
            }
        }
    }
    out.sort_unstable_by_key(|l| (l.head, l.end));
    out.dedup_by_key(|l| l.head);
    // Copies are looked for only just ahead of a decoding loop, so code
    // without one costs nothing more.
    let mut copies = Vec::new();
    let mut from = 0;
    for l in &out {
        for i in from.max(l.head.saturating_sub(COPY_REACH))..l.head {
            let Some((head, end)) = backward_branch(code, i) else {
                continue;
            };
            if end <= l.head && stores(code, head, end, bits) == Some(false) {
                copies.push(Loop {
                    head,
                    end,
                    xor: false,
                });
            }
        }
        from = l.head;
        if copies.len() >= limit {
            break;
        }
    }
    copies.truncate(limit);
    out.extend(copies);
    out.sort_unstable_by_key(|l| (l.head, l.end));
    out.dedup_by_key(|l| l.head);
    out
}

/// How far back the displacement at `code[at..]` branches, if it is negative.
fn backward32(code: &[u8], at: usize) -> Option<usize> {
    let rel = i32::from_le_bytes(code.get(at..at + 4)?.try_into().ok()?);
    usize::try_from(rel.checked_neg()?).ok().filter(|&b| b > 0)
}

/// The direct calls in `code` to any of the sorted offsets `targets`, as
/// `(call offset, target)`.
fn calls_to(code: &[u8], targets: &[usize]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for at in memchr::memchr_iter(0xe8, code) {
        let Some(rel) = code.get(at + 1..at + 5).and_then(|b| b.try_into().ok()) else {
            continue;
        };
        let to = (at + 5).checked_add_signed(i32::from_le_bytes(rel) as isize);
        if let Some(target) = to.filter(|t| targets.binary_search(t).is_ok()) {
            out.push((at, target));
            if out.len() == MAX_CALLS {
                tracing::debug!("XOR replay: call budget spent");
                break;
            }
        }
    }
    out
}

/// Where the function holding `head` starts, as a section offset.
fn function_start(
    unwind: Option<&ExceptionData<'_>>,
    bits: u32,
    section: &Section,
    code: &[u8],
    head: usize,
) -> usize {
    let floor = head.saturating_sub(MAX_PREFIX as usize);
    if let Some(exceptions) = unwind {
        let found = u32::try_from(head)
            .ok()
            .and_then(|h| exceptions.find_function(section.rva.checked_add(h)?).ok()?)
            .and_then(|f| f.begin_address.checked_sub(section.rva));
        if let Some(begin) = found {
            return (begin as usize).clamp(floor, head);
        }
    }
    // Without unwind data: the nearest frame prologue, else a short run-up.
    // `mov ebp, esp` has two encodings.
    let prologues: &[&[u8]] = if bits == 64 {
        &[b"\x55\x48\x89\xe5"]
    } else {
        &[b"\x55\x8b\xec", b"\x55\x89\xe5"]
    };
    let near = head.saturating_sub(4096);
    prologues
        .iter()
        .filter_map(|p| memchr::memmem::rfind(&code[near..head], p))
        .max()
        .map_or_else(|| head.saturating_sub(256), |i| near + i)
}

struct Replay<'a> {
    image: Image<'a>,
    bits: u32,
    min_length: usize,
    linear: usize,
    looped: usize,
    /// Loops entered, and of those the ones that ran to an end.
    entered: usize,
    finished: usize,
    out: Vec<ExtractedString>,
}

impl Replay<'_> {
    /// Interprets `code[begin..]` in address order up to the last of `events`,
    /// running each loop and following each call as the pass reaches it.
    /// Returns whether any loop lacked its inputs.
    fn function(&mut self, section: &Section, begin: usize, events: &[Event]) -> bool {
        let code = self.image.bytes(section);
        let base = self.image.base + u64::from(section.rva);
        let Some(last) = events.last().map(|e| e.at()) else {
            return false;
        };
        let mut machine = Machine::new(self.bits);
        let mut starved = false;
        let mut at = begin;
        let mut next = 0;
        while at <= last && self.linear > 0 {
            while events.get(next).is_some_and(|e| e.at() < at) {
                next += 1;
            }
            if let Some(&Event::Loop(l)) = events.get(next)
                && l.head == at
            {
                starved |= !self.enter(&mut machine, section, l) && l.xor;
                at = l.end;
                next += 1;
                continue;
            }
            self.linear -= 1;
            let mut d = Decoder::with_ip(
                self.bits,
                &code[at..],
                base + at as u64,
                DecoderOptions::NONE,
            );
            if !d.can_decode() {
                break;
            }
            let ins = d.decode();
            if ins.is_invalid() {
                at += 1;
                continue;
            }
            let immediate = immediate_offset(&d, &ins, section.off + at);
            match ins.mnemonic() {
                Mnemonic::Call => {
                    if let Some(&Event::Call { at: call, target }) = events.get(next)
                        && call == at
                    {
                        self.follow(machine.clone(), section, target);
                    }
                    machine.clobber_call();
                }
                // A forward jump skips code reached from elsewhere, often a
                // loop's step: follow it unless that skips something to run.
                Mnemonic::Jmp => {
                    let to = ins
                        .near_branch_target()
                        .checked_sub(base)
                        .and_then(|to| usize::try_from(to).ok())
                        .filter(|&to| to > at && to <= last);
                    if let Some(to) = to
                        && events.get(next).is_none_or(|e| e.at() >= to)
                    {
                        at = to;
                        continue;
                    }
                }
                // Other branches are not followed: the pass is in address
                // order.
                Mnemonic::Ret => {}
                _ if ins.is_jcc_short_or_near() => {}
                _ => {
                    if matches!(machine.step(&self.image, &ins, immediate), Flow::Stop) {
                        machine.spoil(&ins);
                    }
                }
            }
            // An event can sit inside a misread instruction: resync on it.
            at += match events.get(next).map(|e| e.at()) {
                Some(e) if e > at && e < at + ins.len() => e - at,
                _ => ins.len(),
            };
        }
        starved
    }

    /// Runs `l` from its head until control leaves it, then reports what it
    /// decoded. Returns whether it ran to an end.
    fn enter(&mut self, machine: &mut Machine, section: &Section, l: Loop) -> bool {
        let code = self.image.bytes(section);
        let base = self.image.base + u64::from(section.rva);
        let (head, end) = (base + l.head as u64, base + l.end as u64);
        // Decode the body once; iterations look instructions up.
        let mut body = Vec::new();
        let mut d = Decoder::with_ip(self.bits, &code[l.head..l.end], head, DecoderOptions::NONE);
        while d.can_decode() {
            let start = section.off + l.head + d.position();
            let ins = d.decode();
            let immediate = immediate_offset(&d, &ins, start);
            body.push((ins, immediate));
        }
        // Decoders count from zero, often copying it from a register that a
        // pass ignoring branches has lost track of.
        for (ins, _) in &body {
            let counts = match ins.mnemonic() {
                Mnemonic::Inc => true,
                Mnemonic::Add => !matches!(ins.op1_kind(), OpKind::Register | OpKind::Memory),
                _ => false,
            };
            if counts && ins.op0_kind() == OpKind::Register {
                machine.zero_if_unknown(ins.op0_register());
            }
        }
        machine.written.clear();
        machine.starved = false;
        let mut pc = head;
        let mut i = 0;
        let mut steps = 0;
        let finished = loop {
            if !(head..end).contains(&pc) {
                break true;
            }
            if body.get(i).is_none_or(|(ins, _)| ins.ip() != pc) {
                match body.binary_search_by_key(&pc, |(ins, _)| ins.ip()) {
                    Ok(found) => i = found,
                    Err(_) => break false,
                }
            }
            let (ins, immediate) = &body[i];
            if l.xor && steps == MAX_BARREN && machine.written.is_empty() {
                break false;
            }
            // A decode of a whole payload outlasts the budget: what it has
            // stored by then is still its plaintext.
            if steps == MAX_ENTRY || self.looped == 0 {
                break true;
            }
            steps += 1;
            self.looped -= 1;
            match machine.step(&self.image, ins, *immediate) {
                Flow::Next => {
                    pc = ins.next_ip();
                    i += 1;
                }
                Flow::Jump(to) => pc = to,
                Flow::Call | Flow::Return | Flow::Stop => break false,
            }
            if machine.starved {
                break false;
            }
        };
        if l.xor {
            self.entered += 1;
        }
        if finished && l.xor {
            self.finished += 1;
            self.report(machine, section.off + l.head);
        }
        machine.written.clear();
        finished
    }

    /// Runs the routine at `code[target..]` as a call from `machine`'s state,
    /// taking its branches, then reports what its XORs stored. Its own calls
    /// are stepped over.
    fn follow(&mut self, mut machine: Machine, section: &Section, target: usize) {
        let code = self.image.bytes(section);
        let base = self.image.base + u64::from(section.rva);
        machine.enter_call();
        machine.written.clear();
        machine.starved = false;
        let mut pc = base + target as u64;
        let mut steps = 0;
        while steps < MAX_ENTRY && self.looped > 0 && !machine.starved {
            let Some(at) = pc
                .checked_sub(base)
                .and_then(|at| usize::try_from(at).ok())
                .filter(|&at| at < code.len())
            else {
                break;
            };
            if steps == MAX_BARREN && machine.written.is_empty() {
                break;
            }
            steps += 1;
            self.looped -= 1;
            let mut d = Decoder::with_ip(self.bits, &code[at..], pc, DecoderOptions::NONE);
            let ins = d.decode();
            if ins.is_invalid() {
                break;
            }
            let immediate = immediate_offset(&d, &ins, section.off + at);
            pc = match machine.step(&self.image, &ins, immediate) {
                Flow::Next => ins.next_ip(),
                Flow::Jump(to) => to,
                Flow::Call => {
                    machine.clobber_call();
                    ins.next_ip()
                }
                Flow::Return => break,
                // Where an unknown branch goes cannot be guessed; anything
                // else unmodelled only spoils what it writes.
                Flow::Stop if ins.flow_control() != FlowControl::Next => break,
                Flow::Stop => {
                    machine.spoil(&ins);
                    ins.next_ip()
                }
            };
        }
        self.report(&mut machine, section.off + target);
    }

    /// Interprets each function of `section` that holds an event. Returns the
    /// starts of those whose loops lacked their inputs.
    fn run(
        &mut self,
        unwind: Option<&ExceptionData<'_>>,
        section: &Section,
        mut events: Vec<Event>,
    ) -> Vec<usize> {
        let code = self.image.bytes(section);
        events.sort_unstable_by_key(|e| e.at());
        let starts: Vec<usize> = events
            .iter()
            .map(|e| function_start(unwind, self.bits, section, code, e.at()))
            .collect();
        let mut starved = Vec::new();
        let mut first = 0;
        while first < events.len() {
            let n = starts[first..]
                .iter()
                .take_while(|&&s| s == starts[first])
                .count();
            if self.function(section, starts[first], &events[first..first + n]) {
                starved.push(starts[first]);
            }
            first += n;
        }
        starved.sort_unstable();
        starved
    }

    /// Reports the text among the bytes the last loop stored.
    fn report(&mut self, machine: &mut Machine, at: usize) {
        let mut written = std::mem::take(&mut machine.written);
        written.sort_unstable();
        written.dedup();
        for run in written.chunk_by(|a, b| a.base == b.base && a.offset.wrapping_add(1) == b.offset)
        {
            self.text(machine, run, at);
        }
    }

    /// Reports the NUL-separated strings leading a contiguous run, narrow or
    /// UTF-16LE. A run holding a program image is binary throughout, so there
    /// any stretch of text counts, split at control characters. Text from a
    /// run longer than a string must have a kind, or be long and pass the XOR
    /// scan's checks: decoded blobs, compressed sections above all, are full
    /// of short printable runs.
    fn text(&mut self, machine: &Machine, run: &[Pointer], at: usize) {
        let bytes: Vec<_> = run.iter().filter_map(|&p| machine.stored(p)).collect();
        let image = matches!(&bytes[..], [m, z, rest @ ..]
            if m.value == b'M' && z.value == b'Z' && rest.len() >= 0x40);
        let blob = image || bytes.len() > MAX_STRING;
        let printable = |b: u8| matches!(b, 0x20..=0x7e) || !image && b"\t\r\n".contains(&b);
        let wide = bytes.len() >= 4 && bytes[1].value == 0 && bytes[3].value == 0;
        let stride = if wide { 2 } else { 1 };
        let units: Vec<_> = bytes
            .chunks_exact(stride)
            .map(|c| (c[0], c.iter().skip(1).all(|b| b.value == 0)))
            .collect();
        let mut start = 0;
        while start < units.len() {
            let n = units[start..]
                .iter()
                .take_while(|(b, high)| *high && printable(b.value))
                .count();
            let end = start + n;
            let terminated = units.get(end).is_none_or(|(b, high)| *high && b.value == 0);
            if !terminated && !image {
                break;
            }
            let found = &units[start..end];
            let judged = || {
                let s: String = found.iter().map(|(b, _)| char::from(b.value)).collect();
                match classify_xor_string(&s) {
                    Verdict::Keep(Some(_)) => true,
                    Verdict::Keep(None) => s.len() >= MIN_BLOB_TEXT && is_valid_xor_string(&s),
                    Verdict::Reject => false,
                }
            };
            if n >= self.min_length
                && found.iter().any(|(b, _)| b.value.is_ascii_alphabetic())
                && (!blob || judged())
            {
                self.push(found, stride, at);
            }
            start = end + 1;
        }
    }

    fn push(&mut self, units: &[(machine::Byte, bool)], stride: usize, at: usize) {
        let data = self.image.data;
        let tracks = [|b: &machine::Byte| b.source, |b: &machine::Byte| b.other];
        // Text equal to the file bytes either operand came from was not
        // encoded: a key XORed with zeros, or a copy.
        let copied = tracks.iter().any(|track| {
            units.iter().all(|(b, _)| {
                usize::try_from(track(b))
                    .ok()
                    .and_then(|s| data.get(s))
                    .is_some_and(|&raw| raw == b.value)
            })
        });
        if copied || counted(units) {
            return;
        }
        // Of the two operands, the ciphertext is the one whose bytes are not
        // reused: a key repeats, and a keystream comes from a few constants.
        // On a tie it is the source operand: decoders XOR the key into the
        // buffer more often than the reverse, and strings decoded under one
        // key must not all claim its offset.
        let distinct = |track: &dyn Fn(&machine::Byte) -> u32| {
            let mut offsets: Vec<u32> = units
                .iter()
                .map(|(b, _)| track(b))
                .filter(|&s| s != NO_SOURCE)
                .collect();
            offsets.sort_unstable();
            offsets.dedup();
            offsets.len()
        };
        let track = if distinct(&tracks[1]) >= distinct(&tracks[0]) {
            tracks[1]
        } else {
            tracks[0]
        };
        // Bytes that are text in the file may be a key or a string of their
        // own: claiming them would drop that raw string, so they are not.
        let text = units.iter().all(|(b, _)| {
            usize::try_from(track(b))
                .ok()
                .and_then(|s| data.get(s))
                .is_some_and(|raw| matches!(raw, 0x20..=0x7e))
        });
        let value: String = units.iter().map(|(b, _)| char::from(b.value)).collect();
        let mut spans: Vec<StringFragment> = Vec::new();
        for (b, _) in units.iter().filter(|_| !text) {
            let source = track(b);
            if source == NO_SOURCE {
                continue;
            }
            let source = u64::from(source);
            match spans.last_mut() {
                Some(f) if f.offset + f.length as u64 == source => f.length += stride,
                _ => spans.push(StringFragment::new(source, stride)),
            }
        }
        let data_offset = spans.first().map_or(at as u64, |f| f.offset);
        self.out.push(ExtractedString {
            kind: crate::classifier::classify_string(&value),
            value,
            data_offset,
            data_len: 0,
            method: StringMethod::XorDecode,
            fragments: (!spans.is_empty()).then(|| Box::new(spans)),
        });
    }
}

/// Whether `units` count up only once unmasked, `(base + j) ^ k`: a table
/// filled from a loop counter, not decoded text. A run that already counts
/// up, an alphabet, is kept: encoding tables decode to those.
fn counted(units: &[(machine::Byte, bool)]) -> bool {
    let Some(((first, _), rest)) = units.split_first() else {
        return false;
    };
    let counts = |k: u8| {
        let base = first.value ^ k;
        rest.iter()
            .zip(1u8..)
            .all(|((b, _), j)| b.value ^ k == base.wrapping_add(j))
    };
    !counts(0) && (1..=u8::MAX).any(counts)
}

/// The file offset of `ins`'s immediate, `start` being the instruction's.
fn immediate_offset(d: &Decoder<'_>, ins: &Instruction, start: usize) -> u32 {
    let co = d.get_constant_offsets(ins);
    if co.has_immediate() {
        u32::try_from(start + co.immediate_offset()).unwrap_or(NO_SOURCE)
    } else {
        NO_SOURCE
    }
}

/// The strings the XOR loops of an x86 or x86-64 PE decode.
pub(crate) fn extract(pe: &PE<'_>, data: &[u8], min_length: usize) -> Vec<ExtractedString> {
    let Some(bits) = crate::x86::bits_pe(pe.header.coff_header.machine) else {
        return Vec::new();
    };
    let image = Image::from_pe(pe, data);
    extract_image(image, bits, pe.exception_data.as_ref(), min_length)
}

/// The strings the XOR loops of an x86-64 Mach-O slice decode, `slice_base`
/// being the slice's offset in `data`. Offsets are file offsets.
pub(crate) fn extract_macho(
    macho: &MachO<'_>,
    data: &[u8],
    slice_base: u64,
    min_length: usize,
) -> Vec<ExtractedString> {
    if macho.header.cputype != goblin::mach::constants::cputype::CPU_TYPE_X86_64 {
        return Vec::new();
    }
    let image = Image::from_macho(macho, data, slice_base);
    extract_image(image, 64, None, min_length)
}

/// The strings the XOR loops of an x86 or x86-64 ELF image decode.
pub(crate) fn extract_elf(elf: &Elf<'_>, data: &[u8], min_length: usize) -> Vec<ExtractedString> {
    let Some(bits) = crate::x86::bits_elf(elf.header.e_machine) else {
        return Vec::new();
    };
    let image = Image::from_elf(elf, data);
    extract_image(image, bits, None, min_length)
}

fn extract_image(
    image: Image<'_>,
    bits: u32,
    unwind: Option<&ExceptionData<'_>>,
    min_length: usize,
) -> Vec<ExtractedString> {
    let data = image.data;
    let mut replay = Replay {
        image,
        bits,
        min_length: min_length.max(MIN_DECODED),
        linear: MAX_LINEAR,
        looped: MAX_LOOPED,
        entered: 0,
        finished: 0,
        out: Vec::new(),
    };
    let sections = std::mem::take(&mut replay.image.sections);
    let (mut scan, mut allowed) = (MAX_SCAN, MAX_LOOPS);
    let mut found = Vec::new();
    for (index, section) in sections.iter().enumerate().filter(|(_, s)| s.exec) {
        let len = (section.size as usize).min(scan);
        scan -= len;
        let code = &data[section.off..section.off + len];
        let candidates = loops(code, bits, allowed);
        allowed -= candidates.len();
        if !candidates.is_empty() {
            found.push((index, candidates));
        }
        if allowed == 0 || scan == 0 {
            break;
        }
    }
    if found.is_empty() {
        return Vec::new();
    }
    replay.image.sections = sections;
    for (index, candidates) in found {
        let section = replay.image.sections[index];
        let events = candidates.into_iter().map(Event::Loop).collect();
        let starved = replay.run(unwind, &section, events);
        if !starved.is_empty() {
            let calls = calls_to(replay.image.bytes(&section), &starved)
                .into_iter()
                .map(|(at, target)| Event::Call { at, target })
                .collect();
            replay.run(unwind, &section, calls);
        }
    }
    replay
        .out
        .sort_unstable_by(|a, b| (a.data_offset, &a.value).cmp(&(b.data_offset, &b.value)));
    replay
        .out
        .dedup_by(|a, b| a.data_offset == b.data_offset && a.value == b.value);
    tracing::debug!(
        entered = replay.entered,
        finished = replay.finished,
        linear_left = replay.linear,
        looped_left = replay.looped,
        decoded = replay.out.len(),
        "XOR replay"
    );
    replay.out
}

#[cfg(test)]
mod tests;
