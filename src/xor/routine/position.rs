//! UTF-16 text under the multiples of a 16-bit key.
//!
//! ```text
//! plain[i] = cipher[i] ^ (i + 1) * key
//! ```
//!
//! Every string has a key of its own, passed to a decoder far from the text,
//! so the text is found by itself. ASCII leaves the upper nine bits of each
//! unit to the key: they say what the key's are, and each further unit has to
//! agree with its multiple. The masked terminator settles the rest.
#![expect(
    clippy::cast_possible_truncation,
    reason = "multiples of the key wrap at 16 bits"
)]

use super::{Image, MAX_SCAN, decoded};
use crate::ExtractedString;

/// Shortest text reported.
const MIN_TEXT: usize = 6;
/// Longest text looked for.
const MAX_TEXT: usize = 512;
/// Smallest key. Under a smaller one the first units stay ASCII, and plain
/// UTF-16 looks the same.
const MIN_KEY: u16 = 0x100;
/// Units whose upper bits are compared before any key is tried.
const PROBE: usize = 5;

pub(super) fn extract(image: &Image<'_>) -> Vec<ExtractedString> {
    let mut found = Vec::new();
    let mut left = MAX_SCAN;
    for span in image.spans.iter().filter(|s| !s.code) {
        let len = span.len.min(left);
        left -= len;
        let data = &image.data[span.offset..span.offset + len];
        let mut at = 0;
        while let Some(window) = data.get(at..at + 2 * PROBE) {
            if let Some((text, end)) = keyed(window).then(|| decode(&data[at..])).flatten() {
                found.push(decoded(text, span.offset + at));
                at += end;
            } else {
                at += 2;
            }
        }
    }
    found
}

/// The little-endian units of `bytes`.
fn units(bytes: &[u8]) -> impl Iterator<Item = u16> {
    bytes
        .as_chunks()
        .0
        .iter()
        .map(|&unit| u16::from_le_bytes(unit))
}

/// Whether the upper bits of `window` step like multiples of one key. What
/// the key's lower seven bits carry into the `i`th multiple is below `i`.
fn keyed(window: &[u8]) -> bool {
    let upper = u16::from_le_bytes([window[0], window[1]]) >> 7;
    upper >= MIN_KEY >> 7
        && (1_u16..).zip(units(window)).all(|(i, unit)| {
            let carried = (unit >> 7).wrapping_sub(upper.wrapping_mul(i)) & 0x1ff;
            carried < i
        })
}

/// The text at the start of `data` and the bytes it takes, terminator
/// included. A wrong key drifts from the right one with every unit, so where
/// two give a text, the longer is right.
fn decode(data: &[u8]) -> Option<(String, usize)> {
    let upper = u16::from_le_bytes([data[0], data[1]]) & !0x7f;
    let text = (upper..=upper | 0x7f)
        .filter_map(|key| {
            let mut text = String::new();
            for (i, unit) in units(data).take(MAX_TEXT).enumerate() {
                match unit ^ key.wrapping_mul(i as u16 + 1) {
                    0 => return plausible(&text).then_some(text),
                    byte @ 0x20..=0x7e => text.push(char::from(byte as u8)),
                    _ => return None,
                }
            }
            None
        })
        .max_by_key(String::len)?;
    let end = 2 * (text.len() + 1);
    Some((text, end))
}

/// Whether `text` reads like a name, a path or a sentence: long enough, and
/// mostly word characters. A table of evenly spaced numbers decodes to a run
/// of one character, or to symbols.
fn plausible(text: &str) -> bool {
    let is_word = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    let words = text.bytes().filter(is_word).count();
    let first = text.bytes().next();
    text.len() >= MIN_TEXT && words * 4 >= text.len() * 3 && text.bytes().any(|b| Some(b) != first)
}
