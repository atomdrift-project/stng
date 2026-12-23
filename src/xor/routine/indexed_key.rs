//! UTF-16 registry paths under a 16-byte key mixed with the index.
//!
//! ```text
//! plain[i] = cipher[i] ^ key[i % 16] ^ i
//! ```
//!
//! The key sits apart from the text, but it repeats: bytes 16 apart differ as
//! the plain text does, whatever the key is. So the text is found by how it
//! starts, that start gives the key, and the key gives the rest.
#![expect(
    clippy::cast_possible_truncation,
    reason = "the index is mixed in as a byte"
)]

use super::{Image, MAX_LEN, MAX_SCAN, decoded, is_text};
use crate::ExtractedString;

/// How a text may start: the policy and settings trees of the registry.
const OPENINGS: [&str; 2] = [
    "SOFTWARE\\Policies\\Microsoft\\",
    "SOFTWARE\\Microsoft\\Windows",
];
const KEY: usize = 16;

pub(super) fn extract(image: &Image<'_>) -> Vec<ExtractedString> {
    let openings = OPENINGS.map(|text| -> Vec<u8> {
        let masked = text.bytes().flat_map(|byte| [byte, 0]).enumerate();
        masked.map(|(i, byte)| byte ^ i as u8).collect()
    });
    let mut found = Vec::new();
    let mut left = MAX_SCAN;
    for span in image.spans.iter().filter(|s| !s.code) {
        let len = span.len.min(left);
        left -= len;
        let data = &image.data[span.offset..span.offset + len];
        for opening in &openings {
            let differs = |bytes: &[u8]| {
                let block = |at: usize| -> [u8; 4] { [0, 1, 2, 3].map(|i| bytes[at + i]) };
                u32::from_le_bytes(block(0)) ^ u32::from_le_bytes(block(KEY))
            };
            let wanted = differs(opening);
            let places = data.windows(opening.len()).enumerate();
            found.extend(
                places
                    .filter(|(_, window)| differs(window) == wanted)
                    .filter_map(|(at, _)| {
                        Some(decoded(decode(&data[at..], opening)?, span.offset + at))
                    }),
            );
        }
    }
    found
}

/// The text of `cipher`, which starts with `opening`.
fn decode(cipher: &[u8], opening: &[u8]) -> Option<String> {
    let key: [u8; KEY] = std::array::from_fn(|i| cipher[i] ^ opening[i]);
    let repeats = |(i, byte): (usize, &u8)| byte ^ opening[i] == key[i % KEY];
    // A key of zeros and one byte repeated are no key.
    if key.iter().all(|&byte| byte == key[0])
        || !cipher[..opening.len()].iter().enumerate().all(repeats)
    {
        return None;
    }
    let mut text = String::new();
    for (i, unit) in cipher.as_chunks::<2>().0.iter().take(MAX_LEN).enumerate() {
        let plain = |at: usize| unit[at % 2] ^ key[at % KEY] ^ at as u8;
        match (plain(2 * i), plain(2 * i + 1)) {
            (0, 0) => return Some(text),
            (byte, 0) if is_text(byte) => text.push(char::from(byte)),
            _ => return None,
        }
    }
    None
}
