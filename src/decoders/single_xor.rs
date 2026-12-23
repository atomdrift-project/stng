//! Text hidden as Base64 of bytes XORed with one key byte.
//!
//! A page that rebuilds itself with `atob(blob)` and XORs every character
//! with one byte leaves a Base64 token whose bytes are not text, so the plain
//! Base64 pass drops it. The key is not searched for in the source: every key
//! is tried at once, against a histogram of the token's bytes.
//!
//! The pass is built to cost a base64-heavy file next to nothing:
//!
//! 1. **Gate.** ASCII under one key keeps that key's top bit in every byte,
//!    so a token stops at its first byte of the other kind: a binary payload
//!    within a few bytes. What is left is counted into one histogram, and
//!    fewer than [`MIN_DISTINCT`] byte values (padding, bitmaps) end it.
//! 2. **Solve.** Each key that turns every byte value into printable text is
//!    scored by the unigram model the keystream tables use, from the
//!    histogram alone. Several keys usually pass the printable test; only one
//!    reads as text.
//! 3. **Accept.** The best key must read better than the bytes as they are,
//!    by any margin: a key of 1 leaves letters as letters. What it yields
//!    must be mostly lowercase letters and name something a program hides or
//!    a page is made of; without that a table of small integers "decodes" to
//!    letters. The words are sought in one pass.
//!
//! Every step is linear in the token, so a file of hostile tokens costs no
//! more than its size. Keys of more than one byte are out of scope:
//! [`super::keystream`] solves tables that share a keystream.

use super::keystream::{MIN_TEXT_LL, VOCABULARY, WEIGHTS};
use aho_corasick::AhoCorasick;
use std::sync::LazyLock;

/// Shortest decoded token tried: sixteen random bytes share a top bit once
/// in 32,768 tokens.
const MIN_LEN: usize = 16;
/// Byte values a token must use. Text of [`MIN_LEN`] bytes uses more.
const MIN_DISTINCT: usize = 8;
/// A key of 0x20 only swaps the case of letters.
const CASE_KEY: u8 = 0x20;

/// What a web page is made of, beside what [`VOCABULARY`] names. Lowercase;
/// matched against lowercased output.
const MARKUP: &[&[u8]] = &[
    b"function",
    b"document",
    b"window",
    b"script",
    b"return",
    b"html",
    b"href",
    b"<div",
    b"eval(",
    b"://",
    b".exe",
    b".dll",
];

/// [`VOCABULARY`] and [`MARKUP`], whatever the case of the text.
static WORDS: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(VOCABULARY.iter().chain(MARKUP))
        .unwrap_or_else(crate::invalid_pattern)
});

/// The text `bytes` are under one XOR key byte, trimmed, or `None` when no
/// key makes text of them.
pub(super) fn xored_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    let top = bytes.first()? & 0x80;
    let mut counts = [0_usize; 256];
    for &byte in bytes {
        if byte & 0x80 != top {
            return None;
        }
        counts[usize::from(byte)] = counts[usize::from(byte)].saturating_add(1);
    }
    // The byte values in use: half of all there are, at most.
    let mut values = [0_u8; 128];
    let mut used = 0;
    for byte in (0..=u8::MAX).filter(|&byte| counts[usize::from(byte)] > 0) {
        values[used] = byte;
        used += 1;
    }
    let values = &values[..used];
    if used < MIN_DISTINCT {
        return None;
    }
    // The summed log-likelihood of the bytes under `key`.
    let score = |key: u8| -> f32 {
        values
            .iter()
            .map(|&byte| counts[usize::from(byte)] as f32 * WEIGHTS[usize::from(byte ^ key)])
            .sum()
    };
    let (key, best) = (1..=u8::MAX)
        .filter(|&key| key & 0x80 == top && key != CASE_KEY)
        .filter(|&key| values.iter().all(|&byte| is_text(byte ^ key)))
        .map(|key| (key, score(key)))
        .max_by(|a, b| a.1.total_cmp(&b.1))?;
    let len = bytes.len() as f32;
    if best < MIN_TEXT_LL * len || best <= score(0) {
        return None;
    }
    // Lowercase letters among what is not whitespace, from the histogram.
    let count = |keep: fn(&u8) -> bool| -> usize {
        values
            .iter()
            .filter(|&&byte| keep(&(byte ^ key)))
            .map(|&byte| counts[usize::from(byte)])
            .sum()
    };
    let inked = count(|byte| !byte.is_ascii_whitespace());
    if inked < MIN_LEN || count(u8::is_ascii_lowercase) * 100 < inked * 55 {
        return None;
    }
    let plain: Vec<u8> = bytes.iter().map(|byte| byte ^ key).collect();
    if !WORDS.is_match(&plain) {
        return None;
    }
    let text = String::from_utf8(plain).ok()?;
    Some(text.trim().to_string())
}

/// Printable ASCII, or the whitespace text is laid out with.
const fn is_text(byte: u8) -> bool {
    matches!(byte, 0x20..=0x7e | b'\t' | b'\n' | b'\r')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xored(text: &str, key: u8) -> Vec<u8> {
        text.bytes().map(|byte| byte ^ key).collect()
    }

    #[test]
    fn a_page_under_any_key_is_read() {
        let page = "<!DOCTYPE html><html><body><h1>No Threats Detected</h1>\
                    <p>247 objects scanned; 0 threats found</p></body></html>";
        for key in (1..=u8::MAX).filter(|&key| key != CASE_KEY) {
            assert_eq!(
                xored_text(&xored(page, key)).as_deref(),
                Some(page),
                "key {key:#x}"
            );
        }
    }

    #[test]
    fn a_token_inside_a_script_line_is_decoded_where_it_sits() {
        use base64::Engine as _;
        let page = "<h2>No Threats Detected</h2><script>window.location.href='http://a.test/'";
        let token = base64::engine::general_purpose::STANDARD.encode(xored(page, 0xe3));
        let prefix = "var k=227,e=atob(\"";
        let line = crate::ExtractedString {
            value: format!("{prefix}{token}\");"),
            data_offset: 36,
            ..Default::default()
        };
        let decoded = crate::decode_encoded_strings(&[line]);
        let [only] = decoded.as_slice() else {
            panic!("one decoded string, not {decoded:?}");
        };
        assert_eq!(only.value, page);
        assert_eq!(only.method, crate::StringMethod::Base64KeystreamDecode);
        assert_eq!(only.data_offset, 36 + prefix.len() as u64);
        assert_eq!(only.data_len as usize, token.len());
    }

    #[test]
    fn padding_around_the_text_is_trimmed() {
        let padded = format!(
            "{}window.location.href='http://example.test/'",
            " ".repeat(4000)
        );
        assert_eq!(
            xored_text(&xored(&padded, 0xe3)).as_deref(),
            Some("window.location.href='http://example.test/'")
        );
    }

    #[test]
    fn text_as_it_is_gains_nothing_from_a_key() {
        assert_eq!(
            xored_text(b"the process could not open the config file"),
            None
        );
    }

    #[test]
    fn a_table_of_small_integers_is_not_text() {
        let table: Vec<u8> = (0..26).cycle().take(260).collect();
        assert_eq!(xored_text(&table), None);
    }

    #[test]
    fn bytes_of_mixed_top_bits_are_not_tried() {
        let mut bytes = xored("the process could not open the config file", 0x41);
        bytes.push(0x80);
        assert_eq!(xored_text(&bytes), None);
    }

    #[test]
    fn short_or_uniform_bytes_are_not_text() {
        assert_eq!(xored_text(&xored("http://a.test", 0x55)), None);
        assert_eq!(xored_text(&[0xc3; 4096]), None);
    }
}
