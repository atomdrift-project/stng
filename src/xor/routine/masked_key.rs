//! Text under a repeating key indexed through a mask.
//!
//! ```text
//! lea   r14, [rip+key]
//! and   eax, 0x1f
//! movzx r9d, byte [rax+r14]
//! xor   r9b, byte [rdi+rbp]
//! ```
//!
//! A key whose length is a power of two needs no division, so compilers for
//! any language reduce `i % key.len()` to an `and`, and the mask gives the
//! length. The code names the key but not the text, which callers pass in. The
//! key is long, though, so it decodes nothing but its own text to a run of
//! printable bytes, and the text is found by trying each place.

use super::{Image, MAX_LEN, MAX_SCAN, decoded, is_text, relative, word};
use crate::ExtractedString;

/// Shortest text taken for one: 16 million places decode to this many
/// printable bytes by chance less than once in ten files.
const MIN_TEXT: usize = 20;
/// Most keys tried in one file. A program has one or two.
const MAX_KEYS: usize = 4;
/// Most key steps followed to their key in one file, so that code made of
/// nothing else costs no more than any other.
const MAX_STEPS: usize = 1024;
/// Most texts decoded in one file.
const MAX_TEXTS: usize = 1024;
/// How far before the mask the address of the key may be loaded.
const LOOKBACK: usize = 96;
/// How far after an instruction the next one of the key step may start.
const NEAR: usize = 12;

/// The address and length of the key of the step whose `and` is at `at`.
///
/// The registers must agree: the masked index loads the byte, and the byte
/// loaded is what is XORed. Without that, every hex encoder has a key step.
/// Only the low three bits of a register are compared, which leaves out the
/// prefixes.
fn key_step(code: &[u8], at: usize, address: u64) -> Option<(u64, usize)> {
    // and r32, imm8, by a mask of low bits.
    let &[0x83, and @ 0xe0..=0xe7, mask @ (7 | 15 | 31 | 63 | 127)] = code.get(at..at + 3)? else {
        return None;
    };
    let index = and & 7;
    // movzx r32, byte [base+index*1], with or without a displacement.
    let rest = code.get(at + 3..)?;
    let load = rest.windows(4).take(NEAR).position(|w| {
        w[..2] == [0x0f, 0xb6]
            && matches!(w[2] & 0xc7, 0x04 | 0x44 | 0x84)
            && w[3] >> 6 == 0
            && (w[3] & 7 == index || w[3] >> 3 & 7 == index)
    })?;
    let (modrm, sib) = (rest[load + 2], rest[load + 3]);
    let byte = modrm >> 3 & 7;
    let displacement = match modrm >> 6 {
        0 => 0,
        1 => 1,
        _ => 4,
    };
    // xor of that byte with memory or a register, in either direction.
    rest.get(load + 4 + displacement..)?
        .windows(2)
        .take(NEAR)
        .position(|w| {
            let register = w[1] >> 6 == 3;
            matches!(w[0], 0x30..=0x33) && (w[1] >> 3 & 7 == byte || register && w[1] & 7 == byte)
        })?;
    let key = if displacement == 4 {
        // The base is the image base, so the displacement is the address.
        word(rest, load + 4)?.into()
    } else {
        // The last lea r64, [rip+disp32] of the other register.
        let base = if sib & 7 == index {
            sib >> 3 & 7
        } else {
            sib & 7
        };
        let from = at.saturating_sub(LOOKBACK);
        let lea = code[from..at]
            .windows(7)
            .rposition(|w| matches!(w[0], 0x48 | 0x4c) && w[1] == 0x8d && w[2] == base << 3 | 5)?;
        let lea = from + lea;
        relative(address + lea as u64 + 7, word(code, lea + 3)?)?
    };
    Some((key, usize::from(mask) + 1))
}

/// Whether `key` may be one. Code masks indexes into lookup tables too. Those
/// repeat a few small values, where the bytes of a key mostly differ, or are
/// text, such as the hex digits. A key that is itself text is not tried: it
/// turns padding and small numbers into more text, so nothing tells what it
/// hides from what it does not.
fn is_key(key: &[u8]) -> bool {
    let mut seen = [0u64; 4];
    for &byte in key {
        seen[usize::from(byte >> 6)] |= 1 << (byte & 63);
    }
    let distinct: u32 = seen.iter().map(|bits| bits.count_ones()).sum();
    distinct as usize * 2 > key.len() && !key.iter().copied().all(is_text)
}

/// The keys of the key steps in `image`.
fn keys<'a>(image: &Image<'a>) -> Vec<&'a [u8]> {
    let mut keys: Vec<&[u8]> = Vec::new();
    let steps = image.code().flat_map(|(span, code)| {
        memchr::memchr_iter(0x83, code).filter_map(move |at| key_step(code, at, span.address))
    });
    for (address, len) in steps.take(MAX_STEPS) {
        let Some(key) = image.at(address).and_then(|(_, bytes)| bytes.get(..len)) else {
            continue;
        };
        if !keys.contains(&key) && is_key(key) {
            keys.push(key);
            if keys.len() == MAX_KEYS {
                break;
            }
        }
    }
    keys
}

/// The length of the text at the start of `cipher`, up to [`MAX_LEN`].
fn text_len(cipher: &[u8], key: &[u8]) -> usize {
    cipher
        .iter()
        .zip(key.iter().cycle())
        .take(MAX_LEN)
        .take_while(|(byte, key)| is_text(*byte ^ *key))
        .count()
}

/// Every text of `data` under `key`; `offset` is that of `data` in the file.
fn decode(data: &[u8], key: &[u8], offset: usize, found: &mut Vec<ExtractedString>) {
    let mut at = 0;
    while at + MIN_TEXT <= data.len() && found.len() < MAX_TEXTS {
        let mut len = text_len(&data[at..], key);
        if len < MIN_TEXT {
            at += 1;
            continue;
        }
        // Chance may read a few bytes past the end: into the text that
        // follows, or into padding, which gives the key itself.
        let next = (len.saturating_sub(NEAR)..len).find(|&i| {
            i > 0 && len < MAX_LEN && text_len(&data[at + i..], key) >= (len - i).max(MIN_TEXT)
        });
        len = next.unwrap_or(len);
        let end = at + len;
        let cipher = &data[at..end];
        let cipher = &cipher[..cipher.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1)];
        // Plain text can decode to printable bytes.
        if cipher.len() >= MIN_TEXT && !cipher.iter().copied().all(is_text) {
            let text = cipher.iter().zip(key.iter().cycle());
            let text = text.map(|(byte, key)| char::from(byte ^ key)).collect();
            found.push(decoded(text, offset + at));
        }
        at = end;
    }
}

pub(super) fn extract(image: &Image<'_>) -> Vec<ExtractedString> {
    let keys = keys(image);
    if keys.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    // All keys share one allowance, so more of them cost no more.
    let mut left = MAX_SCAN;
    for key in &keys {
        for span in image.spans.iter().filter(|s| !s.code) {
            let len = span.len.min(left);
            left -= len;
            let data = &image.data[span.offset..span.offset + len];
            decode(data, key, span.offset, &mut found);
        }
    }
    found
}
