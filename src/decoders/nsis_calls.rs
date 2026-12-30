//! NSIS System plug-in calls hidden in a file beside the installer script.
//!
//! An installer that loads code through `System::Call` keeps the calls, such
//! as `kernel32::VirtualAlloc(i 0,i 8192, i 0x3000, i 0x40)p.r7`, out of its
//! script and rebuilds them from a data file. Two spellings are read:
//!
//! - **Strided.** One character of the text every so many bytes, among
//!   filler, from near the start of the file.
//! - **Hex.** The text under a repeating four-byte XOR key, written out as
//!   hexadecimal digits.
//!
//! Both are anchored on the library a call starts with, which also gives the
//! key.

use crate::{ExtractedString, StringMethod};

/// How a call to an API that loads code starts.
const LIBRARIES: [&[u8]; 6] = [
    b"kernel32::",
    b"KERNEL32::",
    b"user32::",
    b"USER32::",
    b"ntdll::",
    b"NTDLL::",
];
/// How far into the file strided text may start.
const MAX_START: usize = 1024;
/// Bytes from one character to the next. Two is UTF-16.
const STRIDES: std::ops::RangeInclusive<usize> = 3..=1024;
/// Longest text rebuilt.
const MAX_TEXT: usize = 1 << 16;
/// Shortest call: a library, an API name and its arguments.
const MIN_CALL: usize = 16;
/// Hexadecimal digits a run needs to be read.
const MIN_DIGITS: usize = 128;
const KEY: usize = 4;

/// The calls hidden in `data`, input of no known binary format.
pub(crate) fn decode_nsis_calls(data: &[u8]) -> Vec<ExtractedString> {
    let mut found = Vec::new();
    strided(data, &mut found);
    hexadecimal(data, &mut found);
    found
}

/// The text `bytes` start with.
fn text(bytes: impl Iterator<Item = u8>) -> String {
    bytes
        .take(MAX_TEXT)
        .take_while(|byte| matches!(byte, b' '..=b'~'))
        .map(char::from)
        .collect()
}

/// Adds each call in `text`, whose character `i` is at offset `at(i)`, and
/// returns where the last of them starts.
fn calls(
    text: &str,
    method: StringMethod,
    at: impl Fn(usize) -> usize,
    found: &mut Vec<ExtractedString>,
) -> usize {
    let starts: Vec<usize> = (0..text.len())
        .filter(|&i| {
            LIBRARIES
                .iter()
                .any(|l| text.as_bytes()[i..].starts_with(l))
        })
        .collect();
    let ends = starts.iter().skip(1).copied().chain([text.len()]);
    for (&start, end) in starts.iter().zip(ends) {
        let call = text[start..end].trim_end();
        if call.len() >= MIN_CALL {
            found.push(ExtractedString {
                value: call.to_owned(),
                data_offset: at(start) as u64,
                data_len: 0,
                method,
                kind: None,
                fragments: None,
            });
        }
    }
    starts.last().copied().unwrap_or_default()
}

fn strided(data: &[u8], found: &mut Vec<ExtractedString>) {
    // Every library signature ends with `::` at `(len - 2, len - 1)`.
    // Minimum offset of the first `:` is `0 + (7 - 2) * 3 = 15`; maximum offset
    // of the second `:` is `(MAX_START - 1) + (10 - 1) * 1024`.
    const MIN_FIRST_COLON: usize = 5 * 3;
    const MAX_SECOND_COLON_END: usize = MAX_START + 9 * 1024;
    if data.len() <= MIN_FIRST_COLON + 3 {
        return;
    }
    let colon_end = data.len().min(MAX_SECOND_COLON_END);
    let colon_slice = &data[MIN_FIRST_COLON..colon_end];
    let mut colons = Vec::new();
    let mut too_many_colons = false;
    for rel in memchr::memchr_iter(b':', colon_slice) {
        if colons.len() >= 512 {
            too_many_colons = true;
            break;
        }
        colons.push(MIN_FIRST_COLON + rel);
    }
    if !too_many_colons {
        if colons.len() < 2 {
            return;
        }
        let mut best: Option<(usize, usize, usize)> = None;
        for (i, &c1) in colons.iter().enumerate() {
            for &c2 in &colons[i + 1..] {
                let stride = c2 - c1;
                if stride < *STRIDES.start() {
                    continue;
                }
                if stride > *STRIDES.end() {
                    break;
                }
                for (lib_idx, &library) in LIBRARIES.iter().enumerate() {
                    let Some(start) = c1.checked_sub((library.len() - 2) * stride) else {
                        continue;
                    };
                    if start >= MAX_START {
                        continue;
                    }
                    if best.is_some_and(|b| (start, lib_idx, stride) >= b) {
                        continue;
                    }
                    if data[start] == library[0]
                        && data[start + stride] == library[1]
                        && (2..library.len() - 2).all(|k| data[start + k * stride] == library[k])
                    {
                        best = Some((start, lib_idx, stride));
                    }
                }
            }
        }
        if let Some((start, _, stride)) = best {
            let every = |s| data[start..].iter().copied().step_by(s);
            let method = StringMethod::SpacedAscii;
            calls(&text(every(stride)), method, |i| start + i * stride, found);
        }
        return;
    }

    for start in 0..data.len().min(MAX_START) {
        for library in LIBRARIES.iter().filter(|l| l[0] == data[start]) {
            let every = |stride| data[start..].iter().copied().step_by(stride);
            let spelled = STRIDES.clone().find(|&stride| {
                data.get(start + stride) == Some(&library[1])
                    && every(stride)
                        .take(library.len())
                        .eq(library.iter().copied())
            });
            if let Some(stride) = spelled {
                let method = StringMethod::SpacedAscii;
                calls(&text(every(stride)), method, |i| start + i * stride, found);
                return;
            }
        }
    }
}

fn hexadecimal(data: &[u8], found: &mut Vec<ExtractedString>) {
    let mut next = 0;
    while let Some(start) = digits(data, next) {
        let len = data[start..]
            .iter()
            .take_while(|byte| byte.is_ascii_hexdigit())
            .count();
        let run = &data[start..start + len];
        next = start + len;
        // The run may start with a stray digit, or anything else that pads
        // the calls to where the script cuts them out.
        for phase in 0..2 {
            let bytes: Vec<u8> = run[phase..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&[high, low]| digit(high) << 4 | digit(low))
                .collect();
            let mut at = 0;
            while at < bytes.len() {
                let cipher = &bytes[at..];
                let Some(library) = LIBRARIES.iter().find(|l| hides(cipher, l)) else {
                    at += 1;
                    continue;
                };
                let key = [0, 1, 2, 3].map(|i: usize| cipher[i] ^ library[i]);
                let plain = cipher.iter().zip(key.iter().cycle()).map(|(c, k)| c ^ k);
                let offset = |i| start + phase + 2 * (at + i);
                // Another key may start at a later call, so go on from the
                // last one this key reads.
                at += calls(&text(plain), StringMethod::XorDecode, offset, found) + library.len();
            }
        }
    }
}

/// Where the next [`MIN_DIGITS`] hexadecimal digits in a row start, from
/// `from` on. Looks at the last of them first, so data with few digits is
/// passed over in long steps.
fn digits(data: &[u8], mut from: usize) -> Option<usize> {
    loop {
        let window = data.get(from..from.checked_add(MIN_DIGITS)?)?;
        match window.iter().rposition(|byte| !byte.is_ascii_hexdigit()) {
            Some(other) => from += other + 1,
            None => return Some(from),
        }
    }
}

/// Whether `cipher` starts with `library` under a repeating key that is not
/// zero. What such a key leaves of a text does not depend on it.
fn hides(cipher: &[u8], library: &[u8]) -> bool {
    cipher.len() >= library.len()
        && !cipher.starts_with(library)
        && (KEY..library.len())
            .all(|i| cipher[i] ^ cipher[i - KEY] == library[i] ^ library[i - KEY])
}

/// The value of a hexadecimal digit.
fn digit(digit: u8) -> u8 {
    (digit & 0x0f) + 9 * (digit >> 6)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALLOCATE: &str = "kernel32::VirtualAlloc(i 0,i 65536, i 0x3000, i 0x40)p.r1";
    const RUN: &str = "user32::CallWindowProcW(i r1 ,i 0,i 0, i 0, i 0)";

    #[test]
    fn strided_text_is_read_back() {
        for (start, stride) in [(0, 3), (1, 17), (19, 83), (1023, 1024)] {
            let script = format!("{ALLOCATE}{RUN}");
            let mut data = vec![0xa7; start + script.len() * stride];
            for (i, byte) in script.bytes().enumerate() {
                data[start + i * stride] = byte;
            }
            let found = decode_nsis_calls(&data);
            assert_eq!(found.len(), 2, "stride {stride}");
            assert_eq!([&*found[0].value, &*found[1].value], [ALLOCATE, RUN]);
            assert_eq!(
                found[1].data_offset,
                (start + ALLOCATE.len() * stride) as u64
            );
        }
    }

    #[test]
    fn hexadecimal_calls_are_read_under_any_key() {
        for (key, lead) in [
            ([0x5a, 0xc3, 0x11, 0x87], ""),
            ([1, 2, 3, 4], "7"),
            ([9; 4], "A0F"),
        ] {
            let mut data = b"\x00filler ".to_vec();
            let start = data.len() + lead.len();
            data.extend(lead.bytes());
            for call in [ALLOCATE, RUN] {
                let call = format!("{call:80}");
                for (byte, key) in call.bytes().zip(key.iter().cycle()) {
                    data.extend(format!("{:02X}", byte ^ key).bytes());
                }
            }
            data.push(b'\n');
            let found = decode_nsis_calls(&data);
            let at = |i: usize| found[i].data_offset;
            assert_eq!(found.len(), 2, "{found:?}");
            assert_eq!([&*found[0].value, &*found[1].value], [ALLOCATE, RUN]);
            assert_eq!([at(0), at(1)], [start as u64, start as u64 + 160]);
        }
    }

    #[test]
    fn plain_calls_and_plain_hex_are_left_alone() {
        assert!(decode_nsis_calls(ALLOCATE.as_bytes()).is_empty());
        let hex: String = format!("{ALLOCATE:80}")
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(decode_nsis_calls(hex.as_bytes()).is_empty());
        assert!(decode_nsis_calls(b"").is_empty());
    }
}
