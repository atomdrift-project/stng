//! Text under a key that grows by a constant with each byte.
//!
//! Two 32-bit routines, told apart by how a call hands them the text:
//!
//! ```text
//! mov ecx, length            plain[i] = cipher[i] ^ key ^ (i * mul + add)
//! mov edx, text              mul and add are immediates of the loop called
//! mov eax, _
//! mov dword [esp], key
//! call decode
//!
//! push length                plain[i] = cipher[i] ^ (i * mul + add + i % 2)
//! push text                  mul and add are set up before the call:
//! push esi                   mov ebx, mul; lea edi, [ebx+n]
//! call decode
//! ```
#![expect(clippy::cast_possible_truncation, reason = "the key wraps at a byte")]

use super::{Image, MAX_LEN, decoded, is_text, relative, word};
use crate::ExtractedString;
use memchr::memmem;

/// `mov dword [esp], imm32`, less the immediate: the last argument of the
/// first routine.
const KEY_ARGUMENT: &[u8] = &[0xc7, 0x04, 0x24];
/// How far into the first routine its loop may start.
const MAX_PROLOGUE: usize = 96;
/// How far before a call of the second routine its key may be set up.
const MAX_SETUP: usize = 512;
/// Shortest text reported.
const MIN_TEXT: usize = 4;

pub(super) fn extract(image: &Image<'_>, base: u64) -> Vec<ExtractedString> {
    let mut found = Vec::new();
    for (span, code) in image.code() {
        for at in memmem::find_iter(code, KEY_ARGUMENT) {
            let text = at
                .checked_sub(15)
                .and_then(|start| keyed_call(image, base, span.address, code, start));
            found.extend(text);
        }
        for at in memmem::find_iter(code, &[0x53, 0x57, 0x68]) {
            found.extend(stepped_call(image, base, code, at));
        }
    }
    found
}

/// The text a call of the first routine decodes, its arguments at `at`.
fn keyed_call(
    image: &Image<'_>,
    base: u64,
    address: u64,
    code: &[u8],
    at: usize,
) -> Option<ExtractedString> {
    let call = code.get(at..at + 27)?;
    if (call[0], call[5], call[10], call[22]) != (0xb9, 0xba, 0xb8, 0xe8) {
        return None;
    }
    let (_, body) = image.at(relative(address + (at + 27) as u64, word(call, 23)?)?)?;
    let (mul, add) = body
        .windows(16)
        .take(MAX_PROLOGUE)
        .find_map(|step| match *step {
            // mov al, mul; mov dl, [ebp+_]; xor dl, [edi+ecx]; imul eax, ecx; add eax, add
            [0xb0, mul, 0x8a, 0x55, _, 0x32, 0x14, 0x0f, 0x0f, 0xaf, 0xc1, 0x83, 0xc0, add, ..]
            // mov cl, mul; mov dl, [ebp+_]; xor dl, [eax+ebx]; mov al, cl; imul eax, ebx; lea ecx, [eax+add]
            | [0xb1, mul, 0x8a, 0x55, _, 0x32, 0x14, 0x18, 0x88, 0xc8, 0x0f, 0xaf, 0xc3, 0x8d, 0x48, add] => {
                Some((mul, add))
            }
            _ => None,
        })?;
    let key = call[18];
    let len = usize::try_from(word(call, 1)?).ok()?;
    text(image, base, word(call, 6)?, len, |i| {
        key ^ (i as u8).wrapping_mul(mul).wrapping_add(add)
    })
}

/// The text a call of the second routine decodes, its arguments at `at`.
fn stepped_call(image: &Image<'_>, base: u64, code: &[u8], at: usize) -> Option<ExtractedString> {
    let call = code.get(at..at + 14)?;
    if (call[7], call[12], call[13]) != (0x68, 0x56, 0xe8) {
        return None;
    }
    // mov ebx, mul; lea eax, [ebp+_]; lea edi, [ebx+n]
    let (mul, add) = code[at.saturating_sub(MAX_SETUP)..at]
        .windows(14)
        .rev()
        .find_map(|setup| match *setup {
            [0xbb, mul, 0, 0, 0, 0x8d, 0x85, _, _, _, _, 0x8d, 0x7b, n] => {
                Some((mul, mul.wrapping_add(n)))
            }
            _ => None,
        })?;
    let len = usize::try_from(word(call, 3)?).ok()?;
    text(image, base, word(call, 8)?, len, |i| {
        (i as u8)
            .wrapping_mul(mul)
            .wrapping_add(add)
            .wrapping_add((i % 2) as u8)
    })
}

/// The `len` bytes at `pointer` under `key`, up to a terminator if they hold
/// one.
fn text(
    image: &Image<'_>,
    base: u64,
    pointer: u32,
    len: usize,
    key: impl Fn(usize) -> u8,
) -> Option<ExtractedString> {
    if !(MIN_TEXT..=MAX_LEN).contains(&len) {
        return None;
    }
    let (offset, cipher) = image.at(u64::from(pointer).checked_sub(base)?)?;
    let plain = cipher.get(..len)?.iter().enumerate();
    let text: String = plain
        .map(|(i, byte)| byte ^ key(i))
        .take_while(|&byte| byte != 0)
        .map(char::from)
        .collect();
    (text.len() >= MIN_TEXT && text.bytes().all(is_text)).then(|| decoded(text, offset))
}
