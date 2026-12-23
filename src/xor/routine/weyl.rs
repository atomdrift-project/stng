//! Stack-built ciphertext under a seeded xorshift keystream.
//!
//! The state is a 64-bit seed plus the index times the golden ratio, mixed by
//! `s ^= s << 13; s ^= s >> 7; s ^= s << 17`, and a byte of keystream is its
//! low byte. That byte depends on the low fifteen bits of the state alone.
//!
//! The seed is an immediate in the decoder, next to the ratio's low half. A
//! caller writes the ciphertext to its frame, pushes the length and passes
//! the buffer in `ecx`:
//!
//! ```text
//! mov  dword [ebp-0x70], imm32   ; ciphertext, four bytes at a time
//! ...
//! push imm32
//! lea  ecx, [ebp-0x70]
//! call decode
//! ```
#![expect(
    clippy::cast_possible_truncation,
    reason = "the keystream wraps, and text is at most a frame's reach long"
)]

use super::{Image, decoded, is_text, word};
use crate::ExtractedString;
use memchr::memmem;
use std::collections::HashMap;

/// `mov eax, 0x7f4a7c15`: the low half of the golden ratio.
const RATIO: &[u8] = &[0xb8, 0x15, 0x7c, 0x4a, 0x7f];
/// Where `add esi|edi, seed` follows it.
const SEED_AT: usize = 11;
/// How far into a decoder the ratio stands.
const PROLOGUE: usize = 777;
/// How far ahead of the call its ciphertext is stored.
const REACH: usize = 800;
/// Shortest text reported: shorter runs decode by chance.
const MIN_TEXT: usize = 8;
/// Text this long stands even where what follows it does not decode, as when
/// the last bytes are stored another way.
const MIN_PREFIX: usize = 12;

/// The keystream byte of index `i`.
fn key(seed: u32, i: usize) -> u8 {
    let s = seed.wrapping_add((i as u32).wrapping_mul(0x7c15));
    (s ^ (s >> 7) ^ (s << 6)) as u8
}

/// A frame slot: whether it is named from `esp`, and its displacement.
type Slot = (bool, i32);

/// The slot a memory operand after its opcode names, and its length.
fn slot(operand: &[u8], reg: u8) -> Option<(Slot, usize)> {
    let wide = |b: &[u8]| Some(word(b, 0)?.cast_signed());
    match *operand {
        [m, d, ..] if m == 0x45 | reg => Some(((false, i32::from(d.cast_signed())), 2)),
        [m, ref d @ ..] if m == 0x85 | reg => Some(((false, wide(d)?), 5)),
        [m, 0x24, d, ..] if m == 0x44 | reg => Some(((true, i32::from(d.cast_signed())), 3)),
        [m, 0x24, ref d @ ..] if m == 0x84 | reg => Some(((true, wide(d)?), 6)),
        _ => None,
    }
}

/// The bytes that immediates in `code`, at file offset `base`, store to the
/// frame, with where each is in the file.
fn stores(code: &[u8], base: usize) -> HashMap<Slot, (u8, usize)> {
    let mut frame = HashMap::new();
    let mut at = 0;
    while at < code.len() {
        let (lead, size) = match code[at..] {
            [0xc7, ..] => (1, 4),
            [0x66, 0xc7, ..] => (2, 2),
            [0xc6, ..] => (1, 1),
            _ => (0, 0),
        };
        let store = (size > 0)
            .then(|| slot(&code[at + lead..], 0))
            .flatten()
            .and_then(|(to, len)| {
                let from = at + lead + len;
                Some((to, from, code.get(from..from + size)?))
            });
        let Some((((esp, to), from, bytes), next)) = store.map(|s| (s, s.1 + size)) else {
            at += 1;
            continue;
        };
        for (i, &byte) in bytes.iter().enumerate() {
            frame.insert((esp, to.wrapping_add(i as i32)), (byte, base + from + i));
        }
        at = next;
    }
    frame
}

pub(super) fn extract(image: &Image<'_>) -> Vec<ExtractedString> {
    let mut found = Vec::new();
    for (span, code) in image.code() {
        // Each decoder: where its ratio stands, and its seed.
        let decoders: Vec<(usize, u32)> = memmem::find_iter(code, RATIO)
            .filter(|at| matches!(code.get(at + SEED_AT..), Some([0x81, 0xc6 | 0xc7, ..])))
            .filter_map(|at| Some((at, word(code, at + SEED_AT + 2)?)))
            .collect();
        if decoders.is_empty() {
            continue;
        }
        for call in memchr::memchr_iter(0xe8, code) {
            let Some(target) = word(code, call + 1).and_then(|rel| {
                (call + 5).checked_add_signed(isize::try_from(rel.cast_signed()).ok()?)
            }) else {
                continue;
            };
            let first = decoders.partition_point(|&(at, _)| at < target);
            let Some(&(_, seed)) = decoders.get(first).filter(|d| d.0 - target < PROLOGUE) else {
                continue;
            };
            // `lea ecx, [slot]` ends at the call, the length pushed before it.
            let Some((esp, buffer)) = [3, 4, 6, 7].into_iter().find_map(|len| {
                let lea = call.checked_sub(len)?;
                let (to, used) = slot(code.get(lea + 1..call)?, 0x08)?;
                let pushed = lea.checked_sub(5).is_some_and(|p| code[p] == 0x68);
                (code[lea] == 0x8d && used + 1 == len && pushed).then_some(to)
            }) else {
                continue;
            };
            // The push moved `esp` between the stores and the `lea`.
            let buffer = if esp { buffer - 4 } else { buffer };
            let from = call.saturating_sub(REACH);
            let frame = stores(&code[from..call], span.offset + from);
            let mut text = String::new();
            let mut ended = true;
            while let Some(&(byte, _)) = frame.get(&(esp, buffer.wrapping_add(text.len() as i32))) {
                match byte ^ key(seed, text.len()) {
                    byte if is_text(byte) => text.push(char::from(byte)),
                    byte => {
                        ended = byte == 0;
                        break;
                    }
                }
            }
            if text.len() >= if ended { MIN_TEXT } else { MIN_PREFIX }
                && let Some(&(_, offset)) = frame.get(&(esp, buffer))
            {
                found.push(decoded(text, offset));
            }
        }
    }
    found
}
