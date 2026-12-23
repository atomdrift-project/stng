//! Keys that grow by the index: each step adds the position to the key.
//!
//! ```text
//! plain[i] = cipher[i] ^ key;  key = (key + i) & 0x7f
//! ```
//!
//! The stream starts over with each string, so it is looked for where a
//! string starts: the first byte of a known opening gives the key, and the
//! rest of the opening must follow from it.
#![expect(
    clippy::cast_possible_truncation,
    reason = "the key wraps at seven bits"
)]

use crate::{ExtractedString, StringMethod};

/// How strings worth hiding start. All are long enough that six or more
/// bytes check the key the first one gives.
const OPENINGS: [&[u8]; 12] = [
    b"SELECT ",
    b"select ",
    b"INSERT ",
    b"http://",
    b"https://",
    b"Mozilla/",
    b"Software\\",
    b"SOFTWARE\\",
    b"powershell",
    b"cmd.exe",
    b"kernel32",
    b"%APPDATA%",
];

/// Whether some opening's first two bytes differ by the index.
const HEADS: [bool; 128] = {
    let (mut heads, mut i) = ([false; 128], 0);
    while i < OPENINGS.len() {
        heads[(OPENINGS[i][0] ^ OPENINGS[i][1]) as usize] = true;
        i += 1;
    }
    heads
};

/// `cipher` decoded under the key its first byte has if it starts with
/// `opening`, up to where it stops being text.
fn plain(cipher: &[u8], opening: &[u8]) -> impl Iterator<Item = u8> {
    let (mut key, known) = (cipher[0] ^ opening[0], opening.len());
    cipher.iter().enumerate().map_while(move |(i, &byte)| {
        // A lone zero is a character equal to its key; two are padding, which
        // costs a string its last character where that one equals its key.
        if byte == 0 && i >= known && cipher.get(i + 1).is_none_or(|&next| next == 0) {
            return None;
        }
        let decoded = byte ^ key;
        key = key.wrapping_add(i as u8) & 0x7f;
        matches!(decoded, b' '..=b'~').then_some(decoded)
    })
}

/// The strings of `data` under an index-summed key, outside the sorted
/// `excluded` ranges.
pub(crate) fn extract_summed_xor_strings(
    data: &[u8],
    excluded: &[std::ops::Range<usize>],
) -> Vec<ExtractedString> {
    let mut found = Vec::new();
    let mut from = 0;
    // Past the first byte the key has seven bits, so ASCII stays ASCII. That
    // and the first two bytes rule out nearly every place.
    while let Some(at) = data[from..]
        .windows(4)
        .position(|w| (w[1] | w[2] | w[3]) < 0x80 && HEADS[usize::from((w[0] ^ w[1]) & 0x7f)])
        .map(|i| from + i)
    {
        from = at + 1;
        let cipher = &data[at..];
        let Some(opening) = OPENINGS.iter().find(|opening| {
            cipher[0] != opening[0]
                && plain(cipher, opening)
                    .take(opening.len())
                    .eq(opening.iter().copied())
        }) else {
            continue;
        };
        if let Some(range) = excluded.iter().find(|range| range.contains(&at)) {
            from = range.end.min(data.len());
            continue;
        }
        let value: String = plain(cipher, opening).map(char::from).collect();
        from = at + value.len();
        found.push(ExtractedString {
            kind: crate::classifier::classify_string(&value),
            value,
            data_offset: at as u64,
            data_len: 0,
            method: StringMethod::XorDecode,
            fragments: None,
        });
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUERY: &str = "SELECT origin_url, username_value, password_value FROM logins";

    fn under(key: u8, text: &str) -> Vec<u8> {
        let mut key = key;
        text.bytes()
            .enumerate()
            .map(|(i, byte)| {
                let cipher = byte ^ key;
                key = key.wrapping_add(i as u8) & 0x7f;
                cipher
            })
            .collect()
    }

    fn values(data: &[u8]) -> Vec<(u64, String)> {
        extract_summed_xor_strings(data, &[])
            .into_iter()
            .map(|s| (s.data_offset, s.value))
            .collect()
    }

    #[test]
    fn every_key_is_read_from_the_opening() {
        for key in 1..=u8::MAX {
            let mut data = vec![0; 24];
            // A terminator that is not zero, so that a last character equal
            // to its key is seen.
            data.extend(under(key, QUERY));
            data.push(0xff);
            data.extend([0; 8]);
            data.extend(under(key ^ 0x55, "https://example.com/a"));
            data.push(0xff);
            data.extend([0; 8]);
            let found = values(&data);
            assert_eq!(found[0], (24, QUERY.to_owned()), "key {key:#x}");
            // Under key 0x55 the second string's key is zero at its start,
            // which is where a plain string is, too.
            assert_eq!(found.len(), if key == 0x55 { 1 } else { 2 }, "key {key:#x}");
        }
    }

    #[test]
    fn plain_text_and_code_are_left_alone() {
        assert!(values(QUERY.as_bytes()).is_empty());
        let hidden = under(0x35, QUERY);
        let code = 0..hidden.len();
        assert!(extract_summed_xor_strings(&hidden, std::slice::from_ref(&code)).is_empty());
        for short in 0..3 {
            assert!(values(&hidden[..short]).is_empty());
        }
    }
}
