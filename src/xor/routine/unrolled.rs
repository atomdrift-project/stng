//! A global string decoded by one load, XOR and store for each byte.
//!
//! ```text
//! movzx eax, byte [rip+cipher]
//! xor   al, 0x53
//! mov   byte [rip+plain], al
//! ```
//!
//! With the loop unrolled every byte has a key of its own, an immediate.

use super::{Image, decoded, is_text, relative, word};
use crate::ExtractedString;
use memchr::memmem;
use std::collections::BTreeMap;

/// `movzx eax, byte [rip+disp32]`, less the displacement.
const LOAD: &[u8] = &[0x0f, 0xb6, 0x05];
/// Bytes of one load, XOR and store.
const STEP: usize = 15;
/// Shortest text reported. A flag or a counter is a byte or a few.
const MIN_TEXT: usize = 6;

/// The step at the start of `code`, mapped at `address`: where it stores,
/// where it loads from, and the key.
fn step(code: &[u8], address: u64) -> Option<(u64, u64, u8)> {
    if !(code.starts_with(LOAD) && code.get(7) == Some(&0x34)) {
        return None;
    }
    if code.get(9..11) != Some(&[0x88, 0x05]) {
        return None;
    }
    let from = relative(address + 7, word(code, 3)?)?;
    let to = relative(address + STEP as u64, word(code, 11)?)?;
    Some((to, from, code[8]))
}

pub(super) fn extract(image: &Image<'_>) -> Vec<ExtractedString> {
    let mut found = Vec::new();
    for (span, code) in image.code() {
        let mut next = 0;
        while let Some(at) = memmem::find(&code[next..], LOAD).map(|i| next + i) {
            // What the steps that follow one another store, by address.
            let mut stored = BTreeMap::new();
            let mut end = at;
            while let Some((to, from, key)) = step(&code[end..], span.address + end as u64) {
                if let Some((offset, bytes)) = image.at(from) {
                    stored.insert(to, (bytes[0] ^ key, offset));
                }
                end += STEP;
            }
            next = end.max(at + 1);
            let stored: Vec<_> = stored.into_iter().collect();
            for run in stored.chunk_by(|a, b| a.0 + 1 == b.0) {
                let text: String = run
                    .iter()
                    .map_while(|(_, (byte, _))| is_text(*byte).then_some(char::from(*byte)))
                    .collect();
                let ends = run.get(text.len()).is_none_or(|(_, (byte, _))| *byte == 0);
                if ends && text.len() >= MIN_TEXT {
                    found.push(decoded(text, run[0].1.1));
                }
            }
        }
    }
    found
}
