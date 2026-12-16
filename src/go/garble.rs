//! Strings hidden by garble's `-literals` obfuscation.
//!
//! garble replaces each string literal with a small decoder: a closure that
//! rebuilds the bytes with one of several randomly chosen schemes and returns
//! `string(data)`. Whatever the scheme, the decoder ends in a call to
//! `runtime.slicebytetostring(buf, ptr, len)` with the plaintext at `ptr`.
//! Emulating the code that leads to that call recovers the string without
//! knowing which scheme produced it.
//!
//! The gate is a vote, one linear pass over the code of a Go binary. garble
//! hashes the name of `slicebytetostring`, so it is found as the function most
//! often called with a stack buffer and a constant length. A
//! literal-obfuscated binary casts hundreds of such votes and a plain one
//! almost none, so a plain binary costs that pass and nothing more. Function
//! names are no evidence either way: some garble builds keep `main.main`.
//!
//! Each call site is emulated twice at most: from the previous call in its
//! function, which covers decoders inlined into larger functions, and then
//! from the function's entry, which covers standalone decoders that allocate
//! and call closures. Values the emulator cannot know stay unknown, and a
//! string is reported only when every byte of it is known and it is printable
//! text. A decoder that takes key bytes from another function's stack results
//! is not followed.
//!
//! This module holds what the architectures share: the gate, the walk over
//! call sites, and the machine state. [`Amd64`] and [`Arm64`] supply the
//! instruction semantics and Go's conventions for each.

mod amd64;
mod arm64;

pub(crate) use amd64::Amd64;
pub(crate) use arm64::Arm64;

use crate::{ExtractedString, StringMethod};
use memchr::memmem;
use std::collections::HashMap;

/// Votes the winning callee needs, and its margin over the runner-up.
const MIN_VOTES: u32 = 32;
const VOTE_MARGIN: u32 = 8;
/// garble obfuscates literals up to 2 KiB byte by byte.
const MAX_LITERAL: u64 = 2048;
/// Instructions one emulation attempt may cost across all explored paths.
/// Decoding takes a few dozen per byte; most of a pass's time goes to call
/// sites that are not decoders and spend the whole budget.
const STEP_BUDGET: u32 = 30_000;
/// Unknown branches one call site may explore both ways.
const MAX_FORKS: usize = 8;
/// A standalone decoder is small; larger functions are only tried from the
/// previous call.
const MAX_ENTRY_DISTANCE: usize = 4096;
/// Closure calls a path may be inside at once.
const MAX_DEPTH: u32 = 4;

const STACK_TOP: u64 = 0x7FFF_0000_0000;
const HEAP_BASE: u64 = 0x6000_0000_0000;
const HEAP_CHUNK: u64 = 0x1000;

/// A loaded range of the file: `size` bytes at address `va`, the first
/// `file_size` of them stored at `offset` and the rest zero.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Segment {
    pub va: u64,
    pub size: u64,
    pub offset: u64,
    pub file_size: u64,
}

/// The executable's memory image, read by address.
pub(crate) struct Image<'d> {
    pub data: &'d [u8],
    pub segments: Vec<Segment>,
}

impl Image<'_> {
    fn byte(&self, va: u64) -> Option<u8> {
        let seg = self
            .segments
            .iter()
            .find(|s| va >= s.va && va - s.va < s.size)?;
        let rel = va - seg.va;
        if rel >= seg.file_size {
            return Some(0);
        }
        let off = usize::try_from(seg.offset.checked_add(rel)?).ok()?;
        self.data.get(off).copied()
    }

    fn contains(&self, va: u64) -> bool {
        self.segments
            .iter()
            .any(|s| va >= s.va && va - s.va < s.size)
    }
}

/// The code section: its bytes, address and file offset.
#[derive(Clone, Copy)]
pub(crate) struct Text<'d> {
    pub bytes: &'d [u8],
    pub va: u64,
    pub offset: u64,
}

impl Text<'_> {
    fn has(&self, va: u64) -> bool {
        va >= self.va && va - self.va < self.bytes.len() as u64
    }
}

/// What differs between architectures: where Go's compiler puts things, and
/// what each instruction does.
pub(crate) trait Arch {
    /// The registers of the first four integer arguments, which also carry
    /// the first results. `slicebytetostring` takes its pointer in the second
    /// and its length in the third.
    const ARGS: [usize; 4];

    /// The length of a direct call instruction.
    const CALL_LEN: u32;

    /// A path about to execute `ip`, with a stack and nothing else known.
    fn start(ip: u64) -> Path;

    /// The offset of `slicebytetostring`: the callee that dominates calls
    /// passing a stack buffer and a constant length (garble v0.12-v0.14).
    fn slicebytetostring(text: &[u8]) -> Option<usize>;

    /// The offset of `slicebytetostring` when called from garble v0.15+
    /// `garbleStringCaster` wrappers (`string(x[lo:hi])`).
    fn proxy_slicebytetostring(text: &[u8]) -> Option<usize>;

    /// Offsets of indirect closure calls (`mov reg, [rdx]; ...; call *reg`
    /// on amd64, `ldr xN, [x26]; ...; blr xN` on arm64) that may invoke
    /// garble v0.15+ proxy literal decoders, in address order.
    fn proxy_call_sites(text: &[u8]) -> Vec<usize>;

    /// The entry of every function that checks its stack, in address order.
    /// A function that calls another opens with the check.
    fn function_entries(text: &[u8]) -> Vec<usize>;

    /// The offsets of the direct calls to `target`, in address order.
    fn call_sites(text: &[u8], target: usize) -> impl Iterator<Item = usize>;

    /// The offset just past the last call before `site`, decoding from
    /// `from`: the function's entry or a later instruction in it. `None` when
    /// the decode does not land on `site`.
    fn after_previous_call(text: Text<'_>, from: usize, site: usize) -> Option<usize>;

    /// Forgets every register a Go call may change.
    fn after_call(path: &mut Path);

    /// Executes the instruction at `path.ip`.
    fn step(emulator: &Emulator<'_, '_>, path: &mut Path) -> Step;
}

/// Whether `section` holds Go's pclntab header, for a binary whose sections
/// do not name it. garble randomises the header's magic number, so the header
/// is recognised by the fields after it: two zero pad bytes, the architecture
/// instruction quantum (`1` on amd64, `4` on arm64) and pointer size (`8`),
/// plausible function and file counts, and a text start inside the code
/// section (Go 1.18 and later).
pub(crate) fn has_pclntab(section: &[u8], text: &Text<'_>, quantum: u8) -> bool {
    let needle = [0, 0, quantum, 8];
    memmem::find_iter(section, &needle).any(|at| {
        let word = |index: usize| {
            let from = at.checked_sub(4)? + 8 * index;
            let bytes = section.get(from..from + 8)?;
            Some(u64::from_le_bytes(bytes.try_into().ok()?))
        };
        matches!(
            (word(1), word(2), word(3)),
            (Some(functions), Some(files), Some(text_start))
                if (1..1 << 24).contains(&functions)
                    && files < 1 << 20
                    && (text.has(text_start)
                        || (text_start == 0
                            && word(4) == Some(0x48)
                            && 0x48 < section.len()))
        )
    })
}

/// Strings decoded from garble literal decoders in the code of a Go binary,
/// located at the call that converts each to a string (v0.12-v0.14) or at the
/// indirect proxy call site (v0.15+). Empty unless the binary was built with
/// garble's `-literals`.
pub(crate) fn literals<A: Arch>(
    image: &Image<'_>,
    text: Text<'_>,
    min_length: usize,
) -> Vec<ExtractedString> {
    if let Some(target) = A::slicebytetostring(text.bytes) {
        return direct_literals::<A>(image, text, target, min_length);
    }
    if let Some(target) = A::proxy_slicebytetostring(text.bytes) {
        return proxy_literals::<A>(image, text, target, min_length);
    }
    Vec::new()
}

fn direct_literals<A: Arch>(
    image: &Image<'_>,
    text: Text<'_>,
    target: usize,
    min_length: usize,
) -> Vec<ExtractedString> {
    let started = std::time::Instant::now();
    let entries = A::function_entries(text.bytes);
    let mut out = Vec::new();
    let mut sites = 0u32;
    // The last call site seen and its function's entry.
    let mut previous = None;
    for site in A::call_sites(text.bytes, target) {
        sites += 1;
        let Some(&entry) = entries[..entries.partition_point(|&e| e <= site)].last() else {
            continue;
        };
        // An earlier site in the same function is a known instruction
        // boundary, so a large function is decoded once, not once per site.
        let from = previous
            .filter(|&(_, earlier)| earlier == entry)
            .map_or(entry, |(at, _)| at);
        previous = Some((site, entry));
        let Some(value) = decode_site::<A>(image, text, target, entry, from, site) else {
            continue;
        };
        if value.len() >= min_length {
            let offset = text.offset + site as u64;
            out.push(
                ExtractedString::new(value, offset, StringMethod::GarbleLiteral)
                    .with_data_len(A::CALL_LEN),
            );
        }
    }
    tracing::debug!(sites, strings = out.len(), elapsed = ?started.elapsed(), "garble literal decoders emulated");
    out
}

/// Recover strings from garble v0.15+ proxy-struct decoders: each literal is
/// decoded via an indirect call loaded from a statically initialized global
/// struct, passing keys and a `garbleStringCaster` funcval that calls
/// `runtime.slicebytetostring`.
fn proxy_literals<A: Arch>(
    image: &Image<'_>,
    text: Text<'_>,
    target: usize,
    min_length: usize,
) -> Vec<ExtractedString> {
    let started = std::time::Instant::now();
    let entries = A::function_entries(text.bytes);
    let sites = A::proxy_call_sites(text.bytes);
    let mut out = Vec::new();
    let mut previous = None;
    let callee = text.va + target as u64;
    for &site in &sites {
        let Some(&entry) = entries[..entries.partition_point(|&e| e <= site)].last() else {
            continue;
        };
        let from = previous
            .filter(|&(_, earlier)| earlier == entry)
            .map_or(entry, |(at, _)| at);
        previous = Some((site, entry));
        let Some(start) = A::after_previous_call(text, from, site) else {
            continue;
        };
        let value = Emulator {
            image,
            text,
            goal: Goal::Proxy {
                call_site: text.va + site as u64,
            },
            callee,
            follow_calls: true,
        }
        .run::<A>(text.va + start as u64);
        if let Some(value) = value
            && value.len() >= min_length
        {
            let offset = text.offset + site as u64;
            out.push(
                ExtractedString::new(value, offset, StringMethod::GarbleLiteral)
                    .with_data_len(A::CALL_LEN),
            );
        }
    }
    tracing::debug!(
        sites = sites.len(),
        strings = out.len(),
        elapsed = ?started.elapsed(),
        "garble v0.15+ proxy literal decoders emulated"
    );
    out
}

/// The callee with the most votes, when it has enough and leads clearly.
fn dominant(votes: &HashMap<usize, u32>) -> Option<usize> {
    let (&best, &count) = votes.iter().max_by_key(|&(_, &n)| n)?;
    let runner_up = votes
        .iter()
        .filter(|&(&t, _)| t != best)
        .map(|(_, &n)| n)
        .max()
        .unwrap_or(0);
    (count >= MIN_VOTES && count >= runner_up.saturating_mul(VOTE_MARGIN)).then_some(best)
}

/// The string handed to the `slicebytetostring` call at `site`, in the
/// function at `entry`. `from` is where instruction decoding can start: the
/// entry, or an earlier call site in the same function.
fn decode_site<A: Arch>(
    image: &Image<'_>,
    text: Text<'_>,
    target: usize,
    entry: usize,
    from: usize,
    site: usize,
) -> Option<String> {
    let start = A::after_previous_call(text, from, site)?;
    let goal = text.va + site as u64;
    let callee = text.va + target as u64;
    let run = |from: usize, follow_calls: bool| {
        Emulator {
            image,
            text,
            goal: Goal::Site(goal),
            callee,
            follow_calls,
        }
        .run::<A>(text.va + from as u64)
    };
    run(start, false).or_else(|| {
        (start != entry && site - entry <= MAX_ENTRY_DISTANCE)
            .then(|| run(entry, true))
            .flatten()
    })
}

/// The status flags; `None` is a flag whose value is not known. `carry` holds
/// the architecture's own carry flag: after a subtraction that is a borrow on
/// x86-64 and its inverse on arm64.
#[derive(Clone, Copy, Default)]
pub(crate) struct Flags {
    zero: Option<bool>,
    sign: Option<bool>,
    carry: Option<bool>,
    overflow: Option<bool>,
}

/// One execution path: registers, flags and the bytes it has written.
#[derive(Clone)]
pub(crate) struct Path {
    ip: u64,
    /// General registers by the architecture's own numbering; arm64 keeps
    /// the stack pointer in 31.
    regs: [Option<u64>; 32],
    /// Vector registers, each known whole or not at all.
    vectors: [Option<u128>; 32],
    flags: Flags,
    /// Bytes written so far; `None` is a byte overwritten with an unknown.
    mem: HashMap<u64, Option<u8>>,
    heap: u64,
    depth: u32,
}

impl Path {
    fn new(ip: u64) -> Self {
        Self {
            ip,
            regs: [None; 32],
            vectors: [None; 32],
            flags: Flags::default(),
            mem: HashMap::new(),
            heap: HEAP_BASE,
            depth: 0,
        }
    }

    fn alloc(&mut self) -> u64 {
        let at = self.heap;
        self.heap += HEAP_CHUNK;
        at
    }

    fn heap_ptr(&self, va: u64) -> bool {
        (HEAP_BASE..self.heap).contains(&va)
    }

    fn byte(&self, image: &Image<'_>, va: u64) -> Option<u8> {
        if let Some(&written) = self.mem.get(&va) {
            return written;
        }
        if self.heap_ptr(va) {
            return Some(0);
        }
        image.byte(va)
    }

    /// The little-endian value of `size` bytes at `va`, at most eight.
    fn load(&self, image: &Image<'_>, va: u64, size: usize) -> Option<u64> {
        (0..size.min(8)).try_fold(0u64, |value, i| {
            let byte = self.byte(image, va.wrapping_add(i as u64))?;
            Some(value | u64::from(byte) << (i * 8))
        })
    }

    /// The 16 bytes at `va`.
    fn load_vector(&self, image: &Image<'_>, va: u64) -> Option<u128> {
        (0u64..16).try_fold(0u128, |value, i| {
            let byte = self.byte(image, va.wrapping_add(i))?;
            Some(value | u128::from(byte) << (i * 8))
        })
    }

    fn store(&mut self, va: u64, size: usize, value: Option<u64>) {
        for i in 0..size {
            // A value is at most eight bytes; anything wider is unknown.
            let byte = value.and_then(|v| v.to_le_bytes().get(i).copied());
            self.mem.insert(va.wrapping_add(i as u64), byte);
        }
    }

    fn store_vector(&mut self, va: u64, value: Option<u128>) {
        for (i, offset) in (0u64..16).enumerate() {
            let byte = value.map(|v| v.to_le_bytes()[i]);
            self.mem.insert(va.wrapping_add(offset), byte);
        }
    }
}

pub(crate) enum Step {
    Next,
    /// An unknown condition: continue here, and also at this address.
    Fork(u64),
    /// The goal call was reached with this string.
    Done(String),
    /// The path cannot go on, or reached the goal without a string.
    Dead,
}

#[derive(Clone, Copy)]
pub(crate) enum Goal {
    /// Direct mode (garble v0.12-v0.14): stop at this specific call VA.
    Site(u64),
    /// Proxy mode (garble v0.15+): follow the indirect call at `call_site` and
    /// stop at any direct call to `callee` (`slicebytetostring`) at depth >= 1.
    Proxy { call_site: u64 },
}

pub(crate) struct Emulator<'a, 'd> {
    image: &'a Image<'d>,
    text: Text<'d>,
    /// Termination criterion for this emulation attempt.
    goal: Goal,
    /// Address of `slicebytetostring`.
    callee: u64,
    /// Whether other calls are modelled, or end the path.
    follow_calls: bool,
}

fn mask(size: usize) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (size * 8)) - 1
    }
}

fn sign_bit(value: u64, size: usize) -> bool {
    value >> (size * 8 - 1) & 1 == 1
}

fn sign_extend(value: u64, size: usize) -> u64 {
    if size >= 8 {
        return value;
    }
    let shift = 64 - size * 8;
    ((value << shift).cast_signed() >> shift).cast_unsigned()
}

impl Emulator<'_, '_> {
    /// Explore paths from `start` until one reaches the goal call with a
    /// fully known string.
    fn run<A: Arch>(&self, start: u64) -> Option<String> {
        const PROXY_SETUP_BUDGET: u32 = 160;
        let is_proxy = matches!(self.goal, Goal::Proxy { .. });
        let mut pending = vec![A::start(start)];
        let mut forks = 0;
        let mut steps = STEP_BUDGET;
        while let Some(mut path) = pending.pop() {
            let mut setup_steps = 0u32;
            loop {
                steps = steps.checked_sub(1)?;
                if is_proxy && path.depth == 0 {
                    setup_steps += 1;
                    if setup_steps > PROXY_SETUP_BUDGET {
                        break;
                    }
                }
                match A::step(self, &mut path) {
                    Step::Next => {}
                    Step::Fork(other) => {
                        if !is_proxy && forks < MAX_FORKS {
                            forks += 1;
                            let mut branch = path.clone();
                            branch.ip = other;
                            pending.push(branch);
                        }
                    }
                    Step::Done(value) => return Some(value),
                    Step::Dead => break,
                }
            }
        }
        None
    }

    /// The bytes `slicebytetostring` is about to convert, when they form
    /// printable text.
    fn result<A: Arch>(&self, path: &Path) -> Option<String> {
        let ptr = path.regs[A::ARGS[1]]?;
        let len = path.regs[A::ARGS[2]]?;
        if len == 0 || len > MAX_LITERAL {
            return None;
        }
        let bytes: Vec<u8> = (0..len)
            .map(|i| path.byte(self.image, ptr.wrapping_add(i)))
            .collect::<Option<_>>()?;
        let value = String::from_utf8(bytes).ok()?;
        value
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
            .then_some(value)
    }

    /// A direct call to a runtime function the emulator cannot name, modelled
    /// by its arguments.
    fn runtime_call<A: Arch>(&self, path: &mut Path) {
        let [first, second, third, fourth] = A::ARGS.map(|i| path.regs[i]);
        let grown = match (first, second, third, fourth) {
            // growslice(oldPtr, newLen, oldCap, num, type): the old bytes in
            // a larger buffer.
            (Some(old), Some(new_len), Some(_), Some(num))
                if (old == 0 || path.heap_ptr(old)) && new_len <= HEAP_CHUNK && num <= new_len =>
            {
                let fresh = path.alloc();
                for i in 0..new_len - num {
                    let byte = path.byte(self.image, old.wrapping_add(i));
                    path.store(fresh + i, 1, byte.map(u64::from));
                }
                Some((fresh, new_len))
            }
            _ => None,
        };
        // newobject(type) / makeslice(type, len, cap): first arg is a type pointer.
        // mallocgc(size, type, needzero): first arg is size <= HEAP_CHUNK,
        // second is a type pointer (or nil), third is a boolean (0 or 1).
        let is_data_ptr = |va: u64| self.image.contains(va) && !self.text.has(va);
        let mallocgc = first.is_some_and(|n| (1..=HEAP_CHUNK).contains(&n))
            && second.is_some_and(|va| va == 0 || is_data_ptr(va))
            && matches!(third, Some(0 | 1));
        let object = first.is_some_and(is_data_ptr) || mallocgc;
        A::after_call(path);
        if let Some((fresh, new_len)) = grown {
            path.regs[A::ARGS[0]] = Some(fresh);
            path.regs[A::ARGS[1]] = Some(new_len);
            path.regs[A::ARGS[2]] = Some(HEAP_CHUNK);
        } else if object {
            path.regs[A::ARGS[0]] = Some(path.alloc());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_pclntab_recognizes_amd64_and_arm64_quanta() {
        let text = Text {
            bytes: &[0u8; 0x1000],
            va: 0x40_1000,
            offset: 0x1000,
        };
        let make_header = |quantum: u8| {
            let mut buf = vec![0xDE, 0xAD, 0xBE, 0xEF, 0, 0, quantum, 8];
            buf.extend_from_slice(&500u64.to_le_bytes()); // nfunc
            buf.extend_from_slice(&42u64.to_le_bytes()); // nfiles
            buf.extend_from_slice(&0x40_1000u64.to_le_bytes()); // textStart
            buf
        };
        let amd64_hdr = make_header(1);
        let arm64_hdr = make_header(4);
        assert!(has_pclntab(&amd64_hdr, &text, 1));
        assert!(!has_pclntab(&amd64_hdr, &text, 4));
        assert!(has_pclntab(&arm64_hdr, &text, 4));
        assert!(!has_pclntab(&arm64_hdr, &text, 1));

        // Go 1.26+ leaves pclntab textStart == 0 while funcnameOff == 0x48.
        let mut go126_hdr = vec![0x21, 0xA2, 0xBB, 0x94, 0, 0, 4, 8];
        go126_hdr.extend_from_slice(&500u64.to_le_bytes()); // nfunc
        go126_hdr.extend_from_slice(&42u64.to_le_bytes()); // nfiles
        go126_hdr.extend_from_slice(&0u64.to_le_bytes()); // textStart = 0
        go126_hdr.extend_from_slice(&0x48u64.to_le_bytes()); // funcnameOff = 0x48
        go126_hdr.resize(0x80, 0);
        assert!(has_pclntab(&go126_hdr, &text, 4));
        assert!(!has_pclntab(&go126_hdr, &text, 1));
    }

    #[test]
    fn proxy_voters_recognize_v18_casters_and_head_adapters() {
        let target = 0x2000usize;
        // 1. amd64: both fixed caster (`lea rbx, [rax+1]; xor eax, eax; mov ecx, 29; call`)
        //    and shared adapter (`lea rbx, [rax+rdx]; xor eax, eax; mov rcx, rsi; call`).
        let mut amd64_text = vec![0x90u8; 0x3000];
        let emit_call = |buf: &mut [u8], pos: usize| {
            let rel = (target as isize - (pos + 5) as isize) as i32;
            buf[pos] = 0xE8;
            buf[pos + 1..pos + 5].copy_from_slice(&rel.to_le_bytes());
        };
        let mut pos = 0x100;
        for _ in 0..20 {
            amd64_text[pos..pos + 4].copy_from_slice(&[0x48, 0x8D, 0x58, 0x01]);
            amd64_text[pos + 4..pos + 11].copy_from_slice(&[0x31, 0xC0, 0xB9, 29, 0, 0, 0]);
            emit_call(&mut amd64_text, pos + 11);
            pos += 24;

            amd64_text[pos..pos + 9]
                .copy_from_slice(&[0x48, 0x8D, 0x1C, 0x10, 0x31, 0xC0, 0x48, 0x89, 0xF1]);
            emit_call(&mut amd64_text, pos + 9);
            pos += 24;
        }
        assert_eq!(Amd64::proxy_slicebytetostring(&amd64_text), Some(target));

        // 2. arm64: both fixed caster and shared adapter.
        let mut arm64_text = vec![0u8; 0x3000];
        let emit_word = |buf: &mut [u8], at: usize, w: u32| {
            buf[at..at + 4].copy_from_slice(&w.to_le_bytes());
        };
        let emit_bl = |buf: &mut [u8], at: usize| {
            let rel = ((target as isize - at as isize) / 4) as i32;
            let w = 0x9400_0000 | (rel.cast_unsigned() & 0x03ff_ffff);
            emit_word(buf, at, w);
        };
        let mut pos = 0x100;
        for _ in 0..20 {
            // add x1, x0, #1; mov x0, xzr; mov x2, #29; bl target
            emit_word(&mut arm64_text, pos, 0x9100_0401);
            emit_word(&mut arm64_text, pos + 4, 0xaa1f_03e0);
            emit_word(&mut arm64_text, pos + 8, 0xd280_03a2);
            emit_bl(&mut arm64_text, pos + 12);
            pos += 24;

            // add x1, x0, x3; mov x0, xzr; mov x2, x4; bl target
            emit_word(&mut arm64_text, pos, 0x8b03_0001);
            emit_word(&mut arm64_text, pos + 4, 0xaa1f_03e0);
            emit_word(&mut arm64_text, pos + 8, 0xaa04_03e2);
            emit_bl(&mut arm64_text, pos + 12);
            pos += 24;
        }
        assert_eq!(Arm64::proxy_slicebytetostring(&arm64_text), Some(target));
    }

    #[test]
    fn amd64_voter_handles_disp32_and_intervening_rax_setup() {
        // Place dummy callee at offset 0x2000; emit 36 varied call sites to it.
        let target = 0x2000usize;
        let mut text = vec![0x90u8; 0x3000];
        let emit_call = |buf: &mut [u8], pos: usize| {
            let rel = (target as isize - (pos + 5) as isize) as i32;
            buf[pos] = 0xE8;
            buf[pos + 1..pos + 5].copy_from_slice(&rel.to_le_bytes());
        };
        let mut pos = 0x100;
        for i in 0..12 {
            // 1. lea rbx, [rsp+disp32]; mov ecx, 16; call target
            text[pos..pos + 8].copy_from_slice(&[0x48, 0x8D, 0x9C, 0x24, 0x90, 0x01, 0x00, 0x00]);
            text[pos + 8..pos + 13].copy_from_slice(&[0xB9, 16, 0, 0, 0]);
            emit_call(&mut text, pos + 13);
            pos += 24;

            // 2. lea rbx, [rsp+d8]; xor eax, eax; mov ecx, 24; call target
            text[pos..pos + 5].copy_from_slice(&[0x48, 0x8D, 0x5C, 0x24, 0x20]);
            text[pos + 5..pos + 7].copy_from_slice(&[0x31, 0xC0]);
            text[pos + 7..pos + 12].copy_from_slice(&[0xB9, 24, 0, 0, 0]);
            emit_call(&mut text, pos + 12);
            pos += 24;

            // 3. mov ecx, 12; lea rbx, [rsp+d8]; lea rax, [rsp+d8]; call target
            text[pos..pos + 5].copy_from_slice(&[0xB9, 12, 0, 0, 0]);
            text[pos + 5..pos + 10].copy_from_slice(&[0x48, 0x8D, 0x5C, 0x24, 0x30]);
            text[pos + 10..pos + 15].copy_from_slice(&[0x48, 0x8D, 0x44, 0x24, 0x40]);
            emit_call(&mut text, pos + 15);
            pos += 24 + (i % 2);
        }
        assert_eq!(Amd64::slicebytetostring(&text), Some(target));
    }
}
