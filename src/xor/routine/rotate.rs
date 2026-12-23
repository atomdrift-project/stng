//! Bytes rotated by their index, then XORed with an affine function of it.
//!
//! ```text
//! plain[i] = ror8(cipher[i], i % 7 + 1) ^ (i * mul + add)
//! ```
//!
//! The key step is `movzx eax, al; imul eax, eax, mul; add eax, add;
//! and eax, 0xff`. Every string has its own wrapper, called with the
//! ciphertext in `rcx`, that decodes it once and caches it; the wrapper's
//! prologue holds the length. UTF-16 text is encoded a character at a time,
//! its high bytes left at zero.
#![expect(
    clippy::cast_possible_truncation,
    reason = "the key step wraps at a byte"
)]

use super::{Image, decoded, is_text, relative, word};
use crate::ExtractedString;
use memchr::memmem;

/// `movzx eax, al; imul eax, eax, imm8`, less the immediate.
const KEY_STEP: &[u8] = &[0x0f, 0xb6, 0xc0, 0x6b, 0xc0];
/// `lea rcx, [rip+disp32]`, less the displacement.
const LEA_RCX: &[u8] = &[0x48, 0x8d, 0x0d];
/// `push rsi; sub rsp, imm8`: how a wrapper starts.
const WRAPPER: &[u8] = &[0x56, 0x48, 0x83, 0xec];
/// Where a wrapper holds the length of its string, terminator included.
const LENGTH_AT: usize = 34;
/// Shortest text reported: `send` and `recv` are among the names hidden.
const MIN_TEXT: usize = 4;
/// Key steps tried in one file. A program has one, or a few copies.
const MAX_KEYS: usize = 8;

/// The constants of a key step.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    mul: u8,
    add: u8,
}

impl Key {
    /// The key step at the start of `code`, if one is there. Only the low
    /// byte of the addend is left by the mask.
    fn read(code: &[u8]) -> Option<Self> {
        match *code.get(KEY_STEP.len()..KEY_STEP.len() + 11)? {
            [mul, 0x05, add, _, _, _, 0x25, 0xff, 0, 0, 0] => Some(Self { mul, add }),
            _ => None,
        }
    }

    /// The byte that `cipher`, character `i` of its string, stands for.
    fn plain(self, cipher: u8, i: usize) -> u8 {
        let step = (i as u8).wrapping_mul(self.mul).wrapping_add(self.add);
        cipher.rotate_right((i % 7 + 1) as u32) ^ step
    }

    /// The text of at most `length` characters, terminator included, that
    /// `cipher` holds in characters of `width` bytes.
    fn decode(self, cipher: &[u8], length: usize, width: usize) -> Option<String> {
        let mut text = String::new();
        for (i, unit) in cipher.chunks_exact(width).take(length).enumerate() {
            if unit[1..].iter().any(|&high| high != 0) {
                return None;
            }
            match self.plain(unit[0], i) {
                0 => return (text.len() >= MIN_TEXT).then_some(text),
                byte if is_text(byte) => text.push(char::from(byte)),
                _ => return None,
            }
        }
        None
    }
}

pub(super) fn extract(image: &Image<'_>) -> Vec<ExtractedString> {
    let mut keys: Vec<Key> = Vec::new();
    for (_, code) in image.code() {
        for at in memmem::find_iter(code, KEY_STEP) {
            if let Some(key) = Key::read(&code[at..])
                && !keys.contains(&key)
                && keys.len() < MAX_KEYS
            {
                keys.push(key);
            }
        }
    }
    if keys.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for (span, code) in image.code() {
        for at in memmem::find_iter(code, LEA_RCX) {
            if code.get(at + 7) != Some(&0xe8) {
                continue;
            }
            let after = |len: usize, rel: usize| {
                relative(span.address + (at + len) as u64, word(code, at + rel)?)
            };
            let Some(length) = after(12, 8)
                .and_then(|callee| image.at(callee))
                .filter(|(_, body)| body.starts_with(WRAPPER))
                .and_then(|(_, body)| body.get(LENGTH_AT))
            else {
                continue;
            };
            let Some((offset, cipher)) = after(7, 3).and_then(|buffer| image.at(buffer)) else {
                continue;
            };
            found.extend(
                keys.iter()
                    .flat_map(|key| [(key, 1), (key, 2)])
                    .find_map(|(key, width)| key.decode(cipher, usize::from(*length), width))
                    .map(|text| decoded(text, offset)),
            );
        }
    }
    found
}
