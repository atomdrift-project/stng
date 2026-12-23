//! A string stored to the frame one masked byte at a time.
//!
//! ```text
//! mov byte [ebp-0x114], 0x74     ; 'A' ^ 0x35
//! mov byte [ebp-0x113], 0x45     ; 'p' ^ 0x35
//! ...
//! mov byte [ebp-0x108], 0x35     ; the terminator
//! ```
//!
//! The terminator is masked like the rest, so the last byte is the key. That
//! needs no search, and holds wherever the loop that unmasks it is.

use super::{Image, decoded, word};
use crate::ExtractedString;

/// Shortest text reported. Other runs of byte stores set flags and small
/// tables, which rarely read as this many printable characters.
const MIN_TEXT: usize = 8;

/// A `mov byte [slot], imm8`: its length, whether the slot is named from the
/// stack pointer, its displacement and the byte.
fn store(code: &[u8]) -> Option<(usize, bool, i32, u8)> {
    let near = |d: u8| i32::from(d.cast_signed());
    let far = |at: usize| Some(word(code, at)?.cast_signed());
    match *code {
        [0xc6, 0x45, d, byte, ..] => Some((4, false, near(d), byte)),
        [0xc6, 0x85, _, _, _, _, byte, ..] => Some((7, false, far(2)?, byte)),
        [0xc6, 0x44, 0x24, d, byte, ..] => Some((5, true, near(d), byte)),
        [0xc6, 0x84, 0x24, _, _, _, _, byte, ..] => Some((8, true, far(3)?, byte)),
        _ => None,
    }
}

/// The text of `run`, whose last byte is its masked terminator.
///
/// A run that is text itself, its last byte included, may be a plain string
/// stored without a terminator: it is taken for one unless unmasking gives
/// it more word characters.
fn unmask(run: &[u8]) -> Option<String> {
    let printable = |b: &u8| matches!(b, b' '..=b'~');
    let words = |bytes: &[u8]| {
        let word = |b: &&u8| b.is_ascii_alphanumeric() || **b == b'_';
        bytes.iter().filter(word).count()
    };
    let (&key, masked) = run.split_last()?;
    if key == 0 || masked.len() < MIN_TEXT {
        return None;
    }
    let plain: Vec<u8> = masked.iter().map(|b| b ^ key).collect();
    let is_text = plain.iter().all(printable) && words(&plain) * 4 >= plain.len() * 3;
    let was_text = run.iter().all(printable) && words(masked) >= words(&plain);
    (is_text && !was_text).then(|| plain.into_iter().map(char::from).collect())
}

pub(super) fn extract(image: &Image<'_>) -> Vec<ExtractedString> {
    let mut found = Vec::new();
    let mut run: Vec<u8> = Vec::new();
    for (span, code) in image.code() {
        let mut from = 0;
        while let Some(at) = memchr::memchr(0xc6, &code[from..]).map(|i| from + i) {
            from = at + 1;
            let Some((mut len, base, slot, byte)) = store(&code[at..]) else {
                continue;
            };
            // The stores that follow it directly, to the slots after its own.
            let first = at + len - 1;
            run.clear();
            run.push(byte);
            let mut next = at + len;
            while let Some((l, b, s, byte)) = store(&code[next..])
                && b == base
                && usize::try_from(s.wrapping_sub(slot)) == Ok(run.len())
            {
                run.push(byte);
                len += l;
                next = at + len;
            }
            from = next;
            found.extend(unmask(&run).map(|text| decoded(text, span.offset + first)));
        }
    }
    found
}
