//! Encoding detection for string classification.
//!
//! Detects Base64, Base32, Base58, Base85, hex, Unicode escape, URL encoding, and cryptographic hashes.

use crate::bytes::{contains_ignore_ascii_case, hex_digit, hex_number};

/// The bytes the hex digit pairs in `s` spell, skipping any pair that is not
/// two hex digits.
fn hex_pairs(s: &str) -> impl Iterator<Item = u8> + '_ {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .filter_map(|&[h, l]| Some(hex_digit(h)? << 4 | hex_digit(l)?))
}

/// Check if a string looks like a cryptographic hash (MD5, SHA1, SHA256, SHA512).
///
/// Returns true for hex strings of length 32/40/64/128 that decode to mostly non-printable bytes.
/// This distinguishes hashes from hex-encoded ASCII text.
pub(super) fn is_cryptographic_hash(s: &str) -> bool {
    // Must be a valid hash length: MD5=32, SHA1=40, SHA256=64, SHA512=128
    if !matches!(s.len(), 32 | 40 | 64 | 128) {
        return false;
    }

    // Must be all hex digits
    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }

    // Decode and check printability without allocating: each hex pair -> one byte.
    // Hashes decode to random bytes (<50% printable); hex-encoded text is >70% printable.
    let mut decoded_len = 0usize;
    let mut printable = 0usize;
    for b in hex_pairs(s) {
        decoded_len += 1;
        if b.is_ascii_graphic() {
            printable += 1;
        }
    }

    if decoded_len == 0 {
        return false;
    }

    // Use 50% threshold for safety margin.
    printable * 2 < decoded_len
}

/// Whether `s` is shaped like base64 rather than an identifier: 16+ bytes in
/// whole quanta of the alphabet, with upper, lower and digits, and none of the
/// shapes base64 rarely takes but names often do.
fn base64_shaped(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 16
        || !b.len().is_multiple_of(4)
        || !b
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
    {
        return false;
    }
    let has = |class: fn(&u8) -> bool| b.iter().any(class);
    if !has(u8::is_ascii_uppercase) || !has(u8::is_ascii_lowercase) || !has(u8::is_ascii_digit) {
        return false;
    }
    // Four leading capitals are a framework prefix (HTTP*, NSURL*), which only
    // ~1.7% of real base64 has; four leading lowercase are lowerCamelCase
    // (`wants10KeepAlive`).
    let leading = |class: fn(&u8) -> bool| b.iter().take_while(|c| class(c)).count();
    if leading(u8::is_ascii_uppercase) >= 4 || leading(u8::is_ascii_lowercase) >= 4 {
        return false;
    }
    // Go package and type names.
    if b.len() < 40
        && [&b"http2"[..], b"grpc", b"proto"]
            .iter()
            .any(|word| contains_ignore_ascii_case(b, word))
    {
        return false;
    }
    // Alphabet tables and prose.
    if ["ABCDE", "012345", "the ", "and "]
        .iter()
        .any(|p| s.contains(p))
    {
        return false;
    }
    // Eight or more digits in a row: ASN.1 timestamps (`201229235959Z0b1`)
    // and version data.
    !b.split(|c| !c.is_ascii_digit()).any(|run| run.len() >= 8)
}

/// Whether `s` is base64-encoded data: base64-shaped and, when it reads
/// like text, no less readable once decoded.
pub(super) fn is_base64(s: &str) -> bool {
    if !base64_shaped(s) {
        return false;
    }
    let bytes = s.as_bytes();

    // Strings with many repeated characters are encoded binary, not readable text
    // (e.g. "TVqQAAMAAAAEAAAA" has many 'A's from null-byte padding). This uses only
    // the input, so accept without paying for a base64 decode.
    let max_char_count = bytes
        .iter()
        .fold([0u8; 256], |mut acc, &b| {
            acc[b as usize] = acc[b as usize].saturating_add(1);
            acc
        })
        .into_iter()
        .max()
        .unwrap_or(0);
    let max_char_ratio = (max_char_count as usize * 100) / bytes.len();
    if max_char_ratio > 30 && bytes.len() >= 24 {
        return true; // Likely encoded binary, not a readable identifier
    }

    // The remaining disambiguation needs the decoded bytes: if the input reads like
    // text but decodes to garbage, it's an identifier, not base64. Input that
    // only decodes leniently (unpadded, or with non-zero trailing bits, as many
    // encoders emit) is accepted as it stands; input that cannot decode at
    // all (an `=` mid-string, an impossible length) is not base64.
    let decoded = {
        use base64::Engine;
        use base64::engine::DecodePaddingMode;
        use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
        const LENIENT: GeneralPurpose = GeneralPurpose::new(
            &base64::alphabet::STANDARD,
            GeneralPurposeConfig::new()
                .with_decode_padding_mode(DecodePaddingMode::Indifferent)
                .with_decode_allow_trailing_bits(true),
        );
        match STANDARD.decode(s) {
            Ok(decoded) => decoded,
            Err(_) => return LENIENT.decode(s).is_ok(),
        }
    };
    let (input_quality, input_vowel_ratio) = crate::text::quality(s.as_bytes());

    // For short strings (< 24 chars) with high character repetition AND few input
    // vowels, verify the decoded output is mostly printable. This catches x86
    // instruction patterns like "rtVHHtRHt2HtLHHu" where repeated opcodes (e.g.
    // 'H' = REX prefix) inflate max_char_ratio but the decoded output is largely
    // non-printable.
    if max_char_ratio > 30 && bytes.len() < 24 && input_vowel_ratio < 10 {
        let printable = decoded
            .iter()
            .filter(|&&b| b.is_ascii_graphic() || b == b' ')
            .count();
        if printable * 2 < decoded.len() {
            return false;
        }
    }

    // Only check quality comparison if input looks like natural language.
    // Real identifiers have ~30%+ vowels; random base64-ish strings have ~20%.
    if input_vowel_ratio >= 28 {
        let (output_quality, _) = crate::text::quality(&decoded);

        // If input is more readable than output, it's likely an identifier, not base64.
        if input_quality > output_quality {
            return false;
        }
    }

    true
}

/// Check if a string looks like hex-encoded ASCII data
pub(super) fn is_hex_encoded(s: &str) -> bool {
    // Must be reasonably long (at least 16 chars = 8 decoded bytes)
    if s.len() < 16 {
        return false;
    }

    // Must be even length (pairs of hex digits)
    if !s.len().is_multiple_of(2) {
        return false;
    }

    // Must be all hex digits
    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }

    // Decode in one pass without allocating: track printability and distinct byte
    // values together (each hex pair -> one byte).
    let mut decoded_len = 0usize;
    let mut printable = 0usize;
    let mut distinct = [false; 256];
    for b in hex_pairs(s) {
        decoded_len += 1;
        if b.is_ascii_graphic() || b.is_ascii_whitespace() {
            printable += 1;
        }
        distinct[usize::from(b)] = true;
    }

    if decoded_len == 0 {
        return false;
    }

    // At least 70% printable
    if printable * 10 <= decoded_len * 7 {
        return false;
    }

    // Reject sentinel/poison patterns: strings whose decoded bytes are all
    // identical (e.g. `4444...` → `DDDDDDDD`, a Go runtime memory poison) or
    // which use fewer than 3 distinct byte values. Real hex-encoded text or
    // code has more variety than that.
    let distinct_count = distinct.iter().filter(|&&b| b).count();
    distinct_count >= 3
}

/// Check if a string looks like Unicode-escaped data (\xXX or \uXXXX format)
pub(super) fn is_unicode_escaped(s: &str) -> bool {
    // Must be reasonably long
    if s.len() < 20 {
        return false;
    }

    // Count escape sequences
    let mut escape_count = 0;
    let mut chars = s.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(&next) = chars.peek()
            && (next == 'x' || next == 'u')
        {
            escape_count += 1;
        }
    }

    // Need at least 5 escape sequences to be confident
    if escape_count < 5 {
        return false;
    }

    // Try to decode and check if result is mostly printable
    let decoded = unescape_to_bytes(s);
    if decoded.is_empty() {
        return false;
    }

    let printable = decoded
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();

    // At least 60% printable (slightly more lenient than hex)
    printable * 10 > decoded.len() * 6
}

/// The bytes `\xHH` and `\uHHHH` escapes in `s` spell; `\xHH` is one byte.
#[must_use]
pub(crate) fn unescape_to_bytes(s: &str) -> Vec<u8> {
    let mut result = Vec::new();
    let mut chars = s.chars();

    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                match next {
                    // \xXX format (2 hex digits)
                    'x' => {
                        let hex: String = chars.by_ref().take(2).collect();
                        if hex.len() == 2
                            && let Some(byte) = hex_number(&hex).and_then(|n| u8::try_from(n).ok())
                        {
                            result.push(byte);
                            continue;
                        }
                        // Failed to parse, add literal characters
                        result.push(b'\\');
                        result.push(b'x');
                        result.extend(hex.as_bytes());
                    }
                    // \uXXXX format (4 hex digits)
                    'u' => {
                        let hex: String = chars.by_ref().take(4).collect();
                        if hex.len() == 4
                            && let Some(ch) = hex_number(&hex).and_then(char::from_u32)
                        {
                            let mut buf = [0u8; 4];
                            result.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            continue;
                        }
                        // Failed to parse, add literal characters
                        result.push(b'\\');
                        result.push(b'u');
                        result.extend(hex.as_bytes());
                    }
                    // Other escape sequences - just add as-is
                    _ => {
                        result.push(b'\\');
                        let mut buf = [0u8; 4];
                        result.extend_from_slice(next.encode_utf8(&mut buf).as_bytes());
                    }
                }
            } else {
                result.push(b'\\');
            }
        } else {
            // Regular character
            let mut buf = [0u8; 4];
            result.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }

    result
}

/// Check if a string looks like URL-encoded data (%XX format)
pub(super) fn is_url_encoded(s: &str) -> bool {
    // Must be reasonably long
    if s.len() < 12 {
        return false;
    }

    // Quick check: must contain '%' to be URL-encoded
    if !s.as_bytes().contains(&b'%') {
        return false;
    }

    // Count VALID percent-encoded sequences (%XX where XX are hex digits)
    // Also track if any decode to control characters (sign of C format strings)
    let mut valid_percent_count = 0;
    let mut total_percent_count = 0;
    let mut control_char_count = 0;
    // `%` and hex digits are ASCII, so byte scanning matches char scanning here
    // (multi-byte chars match neither `%` nor `is_ascii_hexdigit`).
    let bytes = s.as_bytes();

    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            total_percent_count += 1;
            // Check if followed by two hex digits
            if i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                valid_percent_count += 1;

                // Check what this decodes to
                if let (Some(hi), Some(lo)) = (
                    crate::bytes::hex_digit(bytes[i + 1]),
                    crate::bytes::hex_digit(bytes[i + 2]),
                ) {
                    let byte = hi << 4 | lo;
                    // Control characters (0x00-0x1F except tab/newline/carriage return, and 0x7F)
                    // are unusual in real URL encoding and common in C format strings
                    // (e.g., %02d where %02 decodes to STX)
                    if byte < 0x09
                        || (byte > 0x0D && byte < 0x20)
                        || byte == 0x7F
                        || byte == 0x0B
                        || byte == 0x0C
                    {
                        control_char_count += 1;
                    }
                }

                i += 3;
                continue;
            }
        }
        i += 1;
    }

    // Need at least 2 VALID %XX sequences (not just % signs)
    if valid_percent_count < 2 {
        return false;
    }

    // If most decoded bytes are control characters, it's likely a C format string
    // not URL encoding (e.g., "%02d" decodes %02 to STX control char)
    if control_char_count > 0 && control_char_count * 2 >= valid_percent_count {
        return false;
    }

    // Most % signs should be valid %XX sequences (reject printf format strings)
    if total_percent_count > 0 && valid_percent_count * 10 < total_percent_count * 7 {
        return false;
    }

    // Try to decode and check if result is mostly printable
    let decoded = decode_url_encoding(s);
    if decoded.is_empty() {
        return false;
    }

    let printable = decoded
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();

    // At least 60% printable
    printable * 10 > decoded.len() * 6
}

/// Decode `%XX` escapes. `+` stays a plus, as in the extraction decoder
/// (`decoders::decode_url_string`) and IOC host parsing: form encoding's
/// space is not what obfuscators use.
#[must_use]
pub(crate) fn decode_url_encoding(s: &str) -> Vec<u8> {
    let mut result = Vec::new();
    let mut chars = s.chars();

    while let Some(c) = chars.next() {
        if c == '%' {
            let hex: String = chars.by_ref().take(2).collect();
            if hex.len() == 2
                && let Some(byte) = hex_number(&hex).and_then(|n| u8::try_from(n).ok())
            {
                result.push(byte);
                continue;
            }
            // Failed to parse, add literal characters
            result.push(b'%');
            result.extend(hex.as_bytes());
        } else {
            // Regular character
            let mut buf = [0u8; 4];
            result.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }

    result
}

/// Check if a string looks like Base32-encoded data
pub(super) fn is_base32(s: &str) -> bool {
    // Must be reasonably long (at least 16 chars = 10 bytes)
    if s.len() < 16 {
        return false;
    }

    // Single pass: validate all constraints at once
    let bytes = s.as_bytes();
    let mut valid_count = 0;
    let mut has_letters = false;
    let mut has_digits = false;

    for &b in bytes {
        match b {
            b'A'..=b'Z' => {
                has_letters = true;
                valid_count += 1;
            }
            b'2'..=b'7' => {
                has_digits = true;
                valid_count += 1;
            }
            b'=' => valid_count += 1, // Padding
            // Invalid characters for Base32
            b'0' | b'1' | b'8' | b'9' | b'a'..=b'z' => return false,
            _ => {} // Other invalid chars reduce the valid percentage
        }
    }

    // Must have both letters and digits (not pure text or pure numbers)
    if !has_letters || !has_digits {
        return false;
    }

    // At least 90% valid Base32 characters
    valid_count * 10 >= s.len() * 9
}

/// Check if a string looks like Base58-encoded data (Bitcoin alphabet)
pub(super) fn is_base58(s: &str) -> bool {
    // Must be reasonably long (Bitcoin addresses are typically 26-35 chars)
    if s.len() < 20 {
        return false;
    }

    // Single pass validation
    // Base58 alphabet: 123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz
    // Excludes: 0, O, I, l (confusing characters)
    let bytes = s.as_bytes();
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut camel_case_transitions = 0;
    let mut consecutive_upper_at_start = 0;
    let mut found_non_upper = false;
    let mut prev_was_lower = false;

    for &b in bytes {
        let is_upper = matches!(b, b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z');
        let is_lower = matches!(b, b'a'..=b'k' | b'm'..=b'z');

        match b {
            b'1'..=b'9' => has_digit = true,
            b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' => has_upper = true,
            b'a'..=b'k' | b'm'..=b'z' => has_lower = true,
            // Invalid characters for Base58 (0, O, I, l)
            _ => return false,
        }

        // Detect CamelCase/PascalCase patterns
        if prev_was_lower && is_upper {
            camel_case_transitions += 1;
        }

        // Track consecutive uppercase letters at the START only
        // (characteristic of class names like "NSKnown", "XMLParser", "UIViewController")
        if !found_non_upper {
            if is_upper {
                consecutive_upper_at_start += 1;
            } else {
                found_non_upper = true;
            }
        }

        prev_was_lower = is_lower;
    }

    // Base58 must have all three types
    if !(has_upper && has_lower && has_digit) {
        return false;
    }

    // Reject strings that look like class names/identifiers:
    // 1. Long uppercase prefixes (3+) indicate framework prefixes (NSU*, HTTP*, XML*)
    if consecutive_upper_at_start >= 3 {
        return false;
    }

    // 2. Two-letter prefixes with CamelCase = class names (NS*, UI*, CA*)
    //    e.g., "NSKnownKeysDictionary1"
    if consecutive_upper_at_start >= 2 && camel_case_transitions >= 2 {
        return false;
    }

    // 3. Single uppercase start + many transitions = structured identifier
    //    e.g., "TheQuickBrownFoxJumpsOverTheLazyDog1"
    //    Use 7+ to avoid false positives on crypto addresses (some have 6 by chance)
    if consecutive_upper_at_start == 1 && camel_case_transitions >= 7 {
        return false;
    }

    // 4. Go package/type names (common patterns)
    //    These start lowercase but contain distinctive keywords
    if s.len() < 40
        && (contains_ignore_ascii_case(s.as_bytes(), b"http2")
            || contains_ignore_ascii_case(s.as_bytes(), b"grpc")
            || contains_ignore_ascii_case(s.as_bytes(), b"proto"))
    {
        return false;
    }

    // 5. Reject readable identifiers: if input is more text-like than it would be as base58
    //    Real base58 is random; readable PascalCase identifiers have high vowel ratios
    let (_, input_vowel_ratio) = crate::text::quality(s.as_bytes());
    if input_vowel_ratio >= 28 {
        // High vowel ratio indicates readable text, not random encoding
        return false;
    }

    true
}

/// Check if a string looks like Base85-encoded data (ASCII85 or Z85)
pub(super) fn is_base85(s: &str) -> bool {
    // Require minimum length
    if s.len() < 20 {
        return false;
    }

    let has_delimiters = s.starts_with("<~") && s.ends_with("~>");

    // Delimited data is judged by decoding it.
    if has_delimiters {
        return validate_base85_by_decoding(s);
    }

    // Quick rejection: check start/end characters before scanning
    let first = s.as_bytes()[0];
    if matches!(first, b'@' | b'/' | b'+' | b' ') {
        return false;
    }
    if s.as_bytes()[s.len() - 1] == b'=' {
        return false;
    }

    // Nine characters in ten must be base85's, and a space is not one: most
    // prose and source lines fail on that count alone. Counting them first,
    // in a loop that compiles to vector code, spares those strings the pass
    // below with its dozen signals a byte, which was 0.9% of the CPU of an
    // APK scan. Every other rejection below is also a plain `false`, so the
    // order they are tried in cannot change the answer.
    let valid_count = s
        .bytes()
        .filter(|b| matches!(b, b'!'..=b'u' | b'z'))
        .count();
    if valid_count * 10 < s.len() * 9 {
        return false;
    }

    // Single pass: validate base85 charset AND collect rejection signals.
    // This avoids separate .contains() scans over the same string data.
    let bytes = s.as_bytes();
    let mut has_lowercase = false;
    let mut is_env_var_like = true;
    let mut seen_chars = 0u128;
    let mut punct_count = 0;
    let mut dot_count = 0;
    let mut colon_count = 0;
    let mut has_plus = false;
    let mut has_slash = false;

    for &b in bytes {
        if matches!(b, b'!'..=b'u' | b'z') {
            // Every base85 character is below 128.
            seen_chars |= 1u128 << b;
        }
        has_lowercase |= b.is_ascii_lowercase();

        if b.is_ascii_punctuation() {
            punct_count += 1;
        }
        match b {
            b'.' => dot_count += 1,
            b':' => colon_count += 1,
            b'+' => has_plus = true,
            b'/' => has_slash = true,
            _ => {}
        }

        if !matches!(b, b'A'..=b'Z' | b'_' | b'0'..=b'9') {
            is_env_var_like = false;
        }
    }

    if is_env_var_like {
        return false;
    }

    // URLs and dotted names. Words in readable strings are rejected below by
    // the vowel ratio and the decode check, not by a word list.
    if (has_slash && colon_count > 0 && contains_ignore_ascii_case(bytes, b"://")) || dot_count > 2
    {
        return false;
    }

    // Reject passwd-style entries
    if s.contains(":*:")
        || (colon_count >= 6
            && (s.contains("/usr/bin/") || s.contains("/bin/") || s.contains("/var/")))
    {
        return false;
    }

    if punct_count * 2 > s.len() {
        return false;
    }

    // Reject base64-like strings
    if has_plus && has_slash {
        return false;
    }

    if !has_lowercase && punct_count == 0 {
        return false;
    }

    // For longer strings (>= 50), be very strict to reduce false positives
    let len = s.len();
    let unique_char_count = seen_chars.count_ones();
    if len >= 50 {
        // Require 98% valid chars AND good character distribution
        if valid_count * 100 < len * 98 || unique_char_count < 15 {
            return false;
        }
        // Still need to validate by decoding - fall through
    }

    // Must have good character distribution (at least 8 unique chars)
    if unique_char_count < 8 {
        return false;
    }

    // Reject readable identifiers: high vowel ratio indicates text, not encoding
    let (_, input_vowel_ratio) = crate::text::quality(s.as_bytes());
    if input_vowel_ratio >= 28 {
        return false;
    }

    // Final validation: try decoding and check if result is higher quality
    validate_base85_by_decoding(s)
}

/// Validate base85 by attempting to decode and checking if result is higher quality.
/// Returns true only if decoding produces better text than the original.
fn validate_base85_by_decoding(s: &str) -> bool {
    use crate::decoders::decode_ascii85;

    let original_quality = crate::text::quality(s.as_bytes()).0;

    if let Some(decoded_bytes) = decode_ascii85(s) {
        // Check if decoded is valid UTF-8 and higher quality
        if let Ok(decoded_str) = String::from_utf8(decoded_bytes) {
            let decoded_quality = crate::text::quality(decoded_str.as_bytes()).0;

            // Decoded should be better quality (at least 5 points higher)
            // Otherwise it's probably not actually base85
            return decoded_quality > original_quality + 5;
        }
    }

    // If we can't decode or result is worse, it's not real base85
    false
}

#[cfg(test)]
mod tests;
