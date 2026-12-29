//! Hex-encoded strings XORed with an affine (strided-index) key:
//!
//! ```text
//! plain[i] = cipher[i] ^ ((base + i * step) & 0xff)
//! ```
//!
//! Builders such as ToShell / `god-implant` encode every sensitive literal as a
//! lowercase hex string in `.rodata` under one per-build `(base, step)` pair
//! (for example `base = 0x57, step = 0x23`). Because byte 0 fixes `base` and
//! byte 1 fixes `step` for any known plaintext opening `p[0..L]`, discovery is
//! O(1) per `(hex_string, opening)` with no 65,536-key search:
//!
//! 1. **Gate.** Scan already-extracted strings for even-length hex literals
//!    containing at least one hex letter `a-f`/`A-F` (skipping decimal tables).
//!    Exit with zero allocations when none reach [`MIN_ANCHOR_BYTES`].
//! 2. **Discover.** For each decoded hex blob, test each known opening: compute
//!    `base = blob[0] ^ p[0]` and `step = (blob[1] ^ p[1]).wrapping_sub(base)`,
//!    verify `blob[2..p.len()]`, and require the *entire* blob to decode to
//!    printable ASCII.
//! 3. **Expand.** Apply each discovered `(base, step)` across all candidate hex
//!    blobs in the file and emit every entry that decodes cleanly to printable
//!    ASCII. A 6-byte opening requires at least [`MIN_CORROBORATING_ENTRIES`]
//!    cleanly decoded entries; openings of 7+ bytes stand on their own.

use crate::{ExtractedString, StringMethod};
use std::collections::HashSet;

/// Shortest decoded entry emitted during table expansion (e.g. `YTuO`, `http`).
const MIN_EMIT_BYTES: usize = 4;
/// Shortest decoded blob tested against anchor openings.
const MIN_ANCHOR_BYTES: usize = 6;
/// Openings of at least this many bytes have <= 2^-40 random match probability
/// before full-blob ASCII validation, so a single hit suffices.
const STRONG_ANCHOR_BYTES: usize = 7;
/// Cleanly decoded entries required to accept a key found only by a 6-byte opening.
const MIN_CORROBORATING_ENTRIES: usize = 2;
/// Longest single decoded hex blob considered (string tables hold short literals).
const MAX_BLOB_BYTES: usize = 4096;
/// Most hex strings decoded per file (bounds work on hash-list inputs).
const MAX_BLOBS: usize = 4096;
/// Total decoded bytes budgeted per file.
const MAX_TOTAL_BYTES: usize = 256 * 1024;
/// Most distinct `(base, step)` keys expanded per file.
const MAX_KEYS: usize = 4;

/// Known plaintext openings (`>= 6` bytes) common in C2 implants, loaders, and
/// Go/native network programs. Bytes 0..2 derive `(base, step)`; bytes 2..len
/// verify it.
const OPENINGS: &[&[u8]] = &[
    // URLs and network protocols
    b"https://",
    b"http://",
    b"wss://",
    b"socks5://",
    b"Mozilla/",
    b"User-Agent",
    b"Authorization",
    b"websocket",
    // Shells and commands
    b"/bin/bash",
    b"/bin/sh",
    b"cmd.exe",
    b"powershell",
    b"netstat ",
    b"ps -eo ",
    // System paths and registry
    b"/proc/self",
    b"/etc/passwd",
    b"/etc/hosts",
    b"/etc/resolv.conf",
    b"/var/tmp",
    b"/dev/shm",
    b"C:\\Windows",
    b"SOFTWARE\\",
    // Go / HTTP / JSON literals commonly encrypted by whole-program obfuscators
    b"application/json",
    b"Content-Type",
    b"X-Forwarded-For",
    b"localhost",
    b"127.0.0.1",
];

#[inline]
const fn is_printable_ascii(byte: u8) -> bool {
    matches!(byte, b' '..=b'~' | b'\t' | b'\r' | b'\n')
}

/// True if `s` is an even-length hex literal within size bounds and not purely
/// decimal digits (which skips numeric tables such as Go's `strconv` powers).
fn is_hex_candidate(s: &str) -> bool {
    let bytes = s.trim().as_bytes();
    let len = bytes.len();
    if !(MIN_EMIT_BYTES * 2..=MAX_BLOB_BYTES * 2).contains(&len) || !len.is_multiple_of(2) {
        return false;
    }
    let mut has_hex_letter = false;
    for &b in bytes {
        match b {
            b'0'..=b'9' => {}
            b'a'..=b'f' | b'A'..=b'F' => has_hex_letter = true,
            _ => return false,
        }
    }
    has_hex_letter
}

/// True if `cipher` starts with `opening` under `(base, step)` and every byte
/// of `cipher` decodes to printable ASCII.
fn matches_opening_and_ascii(cipher: &[u8], opening: &[u8], base: u8, step: u8) -> bool {
    // Bytes 0 and 1 already derived (base, step); verify from byte 2 onward.
    let mut key = base.wrapping_add(step).wrapping_add(step);
    for (&c, &p) in cipher[2..opening.len()].iter().zip(&opening[2..]) {
        if c ^ key != p {
            return false;
        }
        key = key.wrapping_add(step);
    }
    for &c in &cipher[opening.len()..] {
        if !is_printable_ascii(c ^ key) {
            return false;
        }
        key = key.wrapping_add(step);
    }
    true
}

/// Decode `cipher` under `(base, step)` if every byte is printable ASCII and
/// the result is not all whitespace.
fn decode_affine(cipher: &[u8], base: u8, step: u8) -> Option<String> {
    let mut out = Vec::with_capacity(cipher.len());
    let mut key = base;
    let mut has_graphic = false;
    for &c in cipher {
        let plain = c ^ key;
        if !is_printable_ascii(plain) {
            return None;
        }
        if plain.is_ascii_graphic() {
            has_graphic = true;
        }
        out.push(plain);
        key = key.wrapping_add(step);
    }
    if !has_graphic {
        return None;
    }
    // Every byte was verified ASCII above, so UTF-8 conversion cannot fail.
    String::from_utf8(out).ok()
}

/// Decode hex-encoded string tables obfuscated with an affine XOR key
/// `base + i * step (mod 256)`.
pub(crate) fn decode_hex_affine_xor_strings(strings: &[ExtractedString]) -> Vec<ExtractedString> {
    // Fast gate: skip files with no hex string long enough to hold an opening.
    let has_anchor_candidate = strings
        .iter()
        .any(|s| s.value.trim().len() >= MIN_ANCHOR_BYTES * 2 && is_hex_candidate(&s.value));
    if !has_anchor_candidate {
        return Vec::new();
    }

    // Decode candidate hex strings once within bounded count and byte budgets.
    let mut blobs: Vec<(&ExtractedString, Vec<u8>)> = Vec::new();
    let mut total_bytes = 0usize;
    for s in strings {
        if blobs.len() >= MAX_BLOBS {
            break;
        }
        if !is_hex_candidate(&s.value) {
            continue;
        }
        let trimmed = s.value.trim().as_bytes();
        let decoded_len = trimmed.len() / 2;
        if total_bytes.saturating_add(decoded_len) > MAX_TOTAL_BYTES {
            break;
        }
        if let Some(decoded) = crate::bytes::from_hex(trimmed) {
            total_bytes += decoded.len();
            blobs.push((s, decoded));
        }
    }

    if blobs.is_empty() {
        return Vec::new();
    }

    // Discover (base, step) keys from known openings. Track whether any hit
    // used a strong (>= 7 byte) opening.
    let mut discovered: Vec<(u8, u8, bool)> = Vec::new();
    for (_, blob) in &blobs {
        if blob.len() < MIN_ANCHOR_BYTES {
            continue;
        }
        for &opening in OPENINGS {
            if blob.len() < opening.len() {
                continue;
            }
            let base = blob[0] ^ opening[0];
            let step = (blob[1] ^ opening[1]).wrapping_sub(base);
            // Skip plaintext (0, 0) and ASCII case-flip (0x20, 0).
            if step == 0 && (base == 0 || base == 0x20) {
                continue;
            }
            if !matches_opening_and_ascii(blob, opening, base, step) {
                continue;
            }
            let strong = opening.len() >= STRONG_ANCHOR_BYTES;
            if let Some(existing) = discovered
                .iter_mut()
                .find(|(b, st, _)| *b == base && *st == step)
            {
                existing.2 |= strong;
            } else if discovered.len() < MAX_KEYS {
                discovered.push((base, step, strong));
            }
        }
    }

    if discovered.is_empty() {
        return Vec::new();
    }

    // Expand each discovered key across all hex blobs.
    let mut results = Vec::new();
    let mut seen: HashSet<(u64, String)> = HashSet::new();
    for (base, step, strong) in discovered {
        let mut decoded_for_key: Vec<(&ExtractedString, String)> = Vec::new();
        for (src, blob) in &blobs {
            if let Some(value) = decode_affine(blob, base, step) {
                decoded_for_key.push((src, value));
            }
        }
        if !strong && decoded_for_key.len() < MIN_CORROBORATING_ENTRIES {
            continue;
        }
        for (src, value) in decoded_for_key {
            if !seen.insert((src.data_offset, value.clone())) {
                continue;
            }
            results.push(ExtractedString {
                kind: crate::classifier::classify_string(&value),
                value,
                data_offset: src.data_offset,
                data_len: u32::try_from(src.value.len()).unwrap_or(u32::MAX),
                method: StringMethod::HexDecode,
                fragments: None,
            });
        }
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_hex_affine(plain: &str, base: u8, step: u8) -> String {
        let mut out = String::with_capacity(plain.len() * 2);
        let mut key = base;
        for b in plain.bytes() {
            use std::fmt::Write;
            let _ = write!(out, "{:02x}", b ^ key);
            key = key.wrapping_add(step);
        }
        out
    }

    fn make_str(value: String, offset: u64) -> ExtractedString {
        ExtractedString {
            value,
            data_offset: offset,
            method: StringMethod::RawScan,
            ..Default::default()
        }
    }

    #[test]
    fn recovers_god_implant_style_affine_table() {
        let plaintexts = [
            "wss://www.aws-s3.org",
            "/bin/bash",
            "/bin/sh",
            "cmd.exe",
            "YTuO",
            "edr_kill",
            "bof_load",
            "netstat -tulnp 2>/dev/null || netstat -an",
        ];
        let inputs: Vec<ExtractedString> = plaintexts
            .iter()
            .enumerate()
            .map(|(i, p)| make_str(encode_hex_affine(p, 0x57, 0x23), (i as u64) * 64))
            .collect();

        let decoded = decode_hex_affine_xor_strings(&inputs);
        let values: HashSet<&str> = decoded.iter().map(|s| s.value.as_str()).collect();
        for p in plaintexts {
            assert!(values.contains(p), "missing decoded string: {p}");
        }
        assert!(decoded.iter().all(|s| s.method == StringMethod::HexDecode));
    }

    #[test]
    fn works_for_arbitrary_stride_including_negative() {
        // Negative stride (-0x11 mod 256 == 0xef) is handled identically.
        let step = 0u8.wrapping_sub(0x11);
        let inputs = vec![
            make_str(
                encode_hex_affine("https://example.invalid/stage", 0xa3, step),
                0,
            ),
            make_str(encode_hex_affine("shell", 0xa3, step), 100),
        ];
        let decoded = decode_hex_affine_xor_strings(&inputs);
        let values: HashSet<&str> = decoded.iter().map(|s| s.value.as_str()).collect();
        assert!(values.contains("https://example.invalid/stage"));
        assert!(values.contains("shell"));
    }

    #[test]
    fn ignores_plaintext_hex_and_decimal_tables_and_sha256_hashes() {
        let inputs = vec![
            // Plaintext hex ("https://") -> base=0, step=0 must be skipped.
            make_str(encode_hex_affine("https://plain.example", 0x00, 0x00), 0),
            // Case-flip XOR (0x20, 0) must be skipped.
            make_str(encode_hex_affine("https://case.example", 0x20, 0x00), 100),
            // Decimal power-of-5 constant.
            make_str("11102230246251565404236316680908203125".to_owned(), 200),
            // Real SHA-256 hashes.
            make_str(
                "3da23aa3b2b0d8cb3424f0ba1622d87856bd253eb00ce9f9b448a77f6e757203".to_owned(),
                300,
            ),
            make_str(
                "976629dbf1e44b93ac99bfb69dbf6bf6bd8e8fe4ae510bc96a2d67aa64d0ff39".to_owned(),
                400,
            ),
        ];
        assert!(decode_hex_affine_xor_strings(&inputs).is_empty());
    }

    #[test]
    fn god_implant_table_decodes_through_the_pipeline() {
        let Some(data) = crate::test_sample("elf/god_implant_hex_affine_xor") else {
            return;
        };
        let strings = crate::extract_strings_with_options(data, &crate::ExtractOptions::new(4));
        let decoded: HashSet<&str> = strings
            .iter()
            .filter(|s| s.method == StringMethod::HexDecode)
            .map(|s| s.value.as_str())
            .collect();
        for want in [
            "wss://www.aws-s3.org",
            "/bin/bash",
            "/bin/sh",
            "cmd.exe",
            "powershell.exe",
            "bof_load",
            "edr_kill",
            "ppl_kill",
            "edr_blind",
            "av_detect",
            "god-tunnel-v1",
            "plugin_exe",
            "ps -eo comm --no-headers",
        ] {
            assert!(
                decoded.contains(want),
                "missing {want:?} among {} decoded strings",
                decoded.len()
            );
        }
        assert!(
            decoded.len() >= 180,
            "expected at least 180 decoded table entries, got {}",
            decoded.len()
        );
    }
}
