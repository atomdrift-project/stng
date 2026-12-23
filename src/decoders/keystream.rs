//! String tables hidden as Base64 of text XORed with one shared keystream.
//!
//! Each entry is `base64(p[i] ^ k[i])`, and `k` restarts at index 0 for every
//! string. A 2026 Swift browser hijacker derived `k[i]` from the high nibble
//! of a 162-character literal; other builders use raw key bytes or an LCG.
//! Whatever the derivation, every entry reuses the same keystream, so the
//! table is a many-time pad: each keystream byte is the XOR value that makes
//! that column of the table read as text. No key, and no knowledge of how it
//! was derived, is needed.
//!
//! The pass is built to cost nothing on ordinary files:
//!
//! 1. **Gate.** At least [`MIN_PADDED`] strictly valid, `=`-padded Base64
//!    strings. A table of arbitrary-length plaintexts is mostly padded, while
//!    identifier-like tokens almost never are. On 1,706 benign macOS binaries,
//!    dylibs and JS/JSON bundles, 4 (0.23%) passed this; the hijacker had 118.
//! 2. **Solve.** One 256-bin histogram per column, scored against a unigram
//!    model of English and code text. Entries that still read as noise (the
//!    other Base64-looking tokens of the file) are dropped and the columns
//!    solved again.
//! 3. **Accept.** A keystream fitted on half of the table must improve the
//!    other half; the output must be diverse, word-like text; and it must hit
//!    a short vocabulary far more often than the undecoded bytes do. Without
//!    these checks, near-constant columns of shared-prefix tokens "decode" to
//!    runs of spaces.
//! 4. **Extend.** Columns reached by few entries are unreliable. When an
//!    embedded literal, read through a simple byte transform, reproduces the
//!    trusted keystream prefix, it is the key and every entry decodes in full.
//!    Otherwise output stops where the solved columns end.
//!
//! Keystreams that continue across strings, and per-string keys, are out of
//! scope.

use super::base64_text::decode_base64_bytes;
use crate::{ExtractedString, StringMethod};
use std::collections::HashSet;
use std::sync::LazyLock;

/// Strictly valid `=`-padded Base64 strings needed before any decoding.
const MIN_PADDED: usize = 16;
/// Shortest Base64 token considered (see [`super::MIN_BASE64_LENGTH`]).
const MIN_TOKEN_LEN: usize = super::MIN_BASE64_LENGTH;
/// Longest decoded entry considered. String tables hold short literals.
const MAX_BLOB_LEN: usize = 4096;
/// Most entries solved. Bounds the work on an adversarial file.
const MAX_BLOBS: usize = 20_000;
/// Entries that must reach a column before its keystream byte is trusted.
const MIN_COLUMN: usize = 8;
/// Longest keystream solved from the table itself.
const MAX_KEYSTREAM: usize = 512;
/// Entries that must read as text under the solved keystream.
const MIN_KEPT: usize = 16;
/// Keystream prefix an embedded key literal must reproduce exactly.
const TRUSTED_PREFIX: usize = 16;
/// Longest literal tried as an embedded key.
const MAX_KEY_LITERAL: usize = 4096;
/// Mean per-byte log-likelihood gain, in nats, an entry or a held-out half
/// must show over its undecoded bytes.
const MIN_GAIN: f32 = 0.5;
/// Mean per-byte log-likelihood below which an entry is still noise.
pub(super) const MIN_TEXT_LL: f32 = -4.5;

/// Words common in the strings malware hides: paths, errors, protocols,
/// targets. Lowercase; matched against lowercased output.
pub(super) const VOCABULARY: &[&[u8]] = &[
    b"error", b"fail", b"http", b"librar", b"/usr/", b"%@", b".com", b"select", b"insert",
    b"passw", b"found", b"invalid", b"user", b"file", b"data", b"path", b"open", b"the ", b"not ",
    b"applica", b"support", b"/bin/", b"/tmp/", b"chrome", b"safari", b"firefox", b".app",
    b"cookie", b"token", b"key", b"json", b"string", b"start", b"update", b"browser", b"version",
    b"name", b"wallet", b"system", b"process", b"windows", b"config",
];

/// Natural-log unigram probabilities of English prose plus code and paths.
/// Uppercase is a quarter as likely as lowercase; bytes outside printable
/// ASCII are near-impossible.
pub(super) static WEIGHTS: LazyLock<[f32; 256]> = LazyLock::new(|| {
    const LETTERS: &[(u8, f32)] = &[
        (b'e', 10.0),
        (b't', 7.5),
        (b'a', 6.5),
        (b'o', 6.5),
        (b'i', 6.0),
        (b'n', 6.0),
        (b's', 5.5),
        (b'r', 5.5),
        (b'h', 4.0),
        (b'l', 3.5),
        (b'd', 3.3),
        (b'c', 2.8),
        (b'u', 2.6),
        (b'm', 2.4),
        (b'f', 2.2),
        (b'p', 2.0),
        (b'g', 1.8),
        (b'w', 1.5),
        (b'y', 1.5),
        (b'b', 1.3),
        (b'v', 1.0),
        (b'k', 0.7),
        (b'x', 0.2),
        (b'j', 0.15),
        (b'q', 0.1),
        (b'z', 0.1),
    ];
    let mut percent = [0.0005_f32; 256];
    for c in 0x20..0x7f_u8 {
        percent[usize::from(c)] = 0.05;
    }
    for &c in b"/._-:%@'\",=()[]{}?&*\n" {
        percent[usize::from(c)] = 0.5;
    }
    for c in b'0'..=b'9' {
        percent[usize::from(c)] = 0.6;
    }
    for &(c, p) in LETTERS {
        percent[usize::from(c)] = p;
        percent[usize::from(c.to_ascii_uppercase())] = p * 0.25;
    }
    percent[usize::from(b' ')] = 13.0;
    percent.map(|p| (p / 100.0).ln())
});

/// Methods whose text is extracted rather than decoded: only those can hold
/// the encoded table or its key.
fn is_source(method: StringMethod) -> bool {
    !method.decodes_a_string()
        && !matches!(
            method,
            StringMethod::XorDecode
                | StringMethod::XorStackPair
                | StringMethod::XorRepeatingKey
                | StringMethod::Base64KeystreamDecode
        )
}

fn is_base64_token(token: &str) -> bool {
    token.len() >= MIN_TOKEN_LEN
        && token.len().is_multiple_of(4)
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
}

/// Decode a table hidden behind a shared keystream, or return nothing.
///
/// Each decoded entry carries its Base64 source's offset and extent, so it
/// supersedes the plain Base64 decode of the same token.
pub(crate) fn decode_keystream_strings(strings: &[ExtractedString]) -> Vec<ExtractedString> {
    // Gate: one cheap pass over the extracted strings, no decoding.
    let padded = strings
        .iter()
        .filter(|s| is_source(s.method))
        .filter(|s| {
            let token = s.value.trim();
            token.ends_with('=') && is_base64_token(token)
        })
        .take(MIN_PADDED)
        .count();
    if padded < MIN_PADDED {
        return Vec::new();
    }

    let mut entries: Vec<(&ExtractedString, Vec<u8>)> = Vec::new();
    let mut valid_padded = 0usize;
    for s in strings.iter().filter(|s| is_source(s.method)) {
        let token = s.value.trim();
        if !is_base64_token(token) {
            continue;
        }
        let Some(bytes) = decode_base64_bytes(token) else {
            continue;
        };
        if !(4..=MAX_BLOB_LEN).contains(&bytes.len()) {
            continue;
        }
        valid_padded += usize::from(token.ends_with('='));
        entries.push((s, bytes));
        if entries.len() == MAX_BLOBS {
            break;
        }
    }
    if valid_padded < MIN_PADDED {
        return Vec::new();
    }

    let mut seen = HashSet::new();
    let unique: Vec<&[u8]> = entries
        .iter()
        .map(|(_, b)| b.as_slice())
        .filter(|b| seen.insert(*b))
        .collect();
    let Some(table) = Table::solve(&unique) else {
        return Vec::new();
    };
    let echo = key_echo(strings, &table.keystream);
    tracing::debug!(
        candidates = entries.len(),
        kept = table.kept,
        columns = table.keystream.len(),
        key_literal = echo.as_ref().map(|k| k.key.len()),
        "keystream string table recovered"
    );

    entries
        .iter()
        .filter_map(|(s, bytes)| {
            let len = if echo.is_some() {
                bytes.len()
            } else {
                bytes.len().min(table.keystream.len())
            };
            let keystream: Vec<u8> = match &echo {
                Some(k) => (0..len).map(|i| k.at(i)).collect(),
                None => table.keystream[..len].to_vec(),
            };
            let source = &bytes[..len];
            // Entries outside the table (random identifiers that also look
            // like Base64) stay noise under its keystream. A confirmed key
            // decodes them to binary, which `entry_text` rejects; a solved
            // keystream alone must also improve the entry, since a small
            // keystream leaves some entries (format strings, hex) as
            // plausible text before decoding.
            if echo.is_none() && mean_ll(source, &keystream) < mean_ll(source, &[]) + MIN_GAIN {
                return None;
            }
            let plain: Vec<u8> = source.iter().zip(&keystream).map(|(c, k)| c ^ k).collect();
            entry_text(plain).map(|value| ExtractedString {
                kind: crate::classify_string(&value),
                value,
                data_offset: s.data_offset,
                data_len: s.contiguous_source_len(),
                method: StringMethod::Base64KeystreamDecode,
                ..Default::default()
            })
        })
        .collect()
}

/// Printable text of a decoded entry, or `None` for noise.
fn entry_text(plain: Vec<u8>) -> Option<String> {
    let printable = plain
        .iter()
        .filter(|&&b| (0x20..0x7f).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'))
        .count();
    if printable * 20 < plain.len() * 19 {
        return None;
    }
    let text = String::from_utf8(plain).ok()?;
    (text.trim().len() >= 4).then_some(text)
}

/// Mean per-byte log-likelihood of `bytes` XORed with `keystream`. A short
/// keystream leaves the remaining bytes as they are: `&[]` scores the
/// undecoded bytes.
fn mean_ll(bytes: &[u8], keystream: &[u8]) -> f32 {
    if bytes.is_empty() {
        return f32::NEG_INFINITY;
    }
    let total: f32 = bytes
        .iter()
        .enumerate()
        .map(|(i, &c)| WEIGHTS[usize::from(c ^ keystream.get(i).copied().unwrap_or(0))])
        .sum();
    total / bytes.len() as f32
}

/// Keystream byte that makes column `i` of `blobs` most text-like. Ties keep
/// the smaller byte, so an undecodable column stays 0.
fn solve_column(blobs: &[&[u8]], i: usize) -> u8 {
    let mut hist = [0u32; 256];
    for b in blobs {
        if let Some(&c) = b.get(i) {
            hist[usize::from(c)] += 1;
        }
    }
    let bins: Vec<(u8, f32)> = (0u8..=255)
        .zip(hist)
        .filter(|&(_, n)| n > 0)
        .map(|(c, n)| (c, n as f32))
        .collect();
    let score = |k: u8| -> f32 {
        bins.iter()
            .map(|&(c, n)| n * WEIGHTS[usize::from(c ^ k)])
            .sum()
    };
    let mut best = (0u8, score(0));
    for k in 1..=255u8 {
        let s = score(k);
        if s > best.1 {
            best = (k, s);
        }
    }
    best.0
}

/// Columns reached by at least [`MIN_COLUMN`] of `blobs`.
fn trusted_columns(blobs: &[&[u8]]) -> usize {
    let mut lens: Vec<usize> = blobs.iter().map(|b| b.len()).collect();
    lens.sort_unstable_by(|a, b| b.cmp(a));
    lens.get(MIN_COLUMN - 1)
        .map_or(0, |&n| n.min(MAX_KEYSTREAM))
}

fn solve_keystream(blobs: &[&[u8]], len: usize) -> Vec<u8> {
    (0..len).map(|i| solve_column(blobs, i)).collect()
}

/// Entries of `blobs` that read as text under `keystream` and did not before.
fn text_entries<'a>(blobs: &[&'a [u8]], keystream: &[u8]) -> Vec<&'a [u8]> {
    blobs
        .iter()
        .copied()
        .filter(|b| {
            let n = b.len().min(keystream.len());
            let decoded = mean_ll(&b[..n], keystream);
            decoded > MIN_TEXT_LL && decoded > mean_ll(&b[..n], &[]) + MIN_GAIN
        })
        .collect()
}

/// A recovered table: its keystream and how many entries read under it.
struct Table {
    keystream: Vec<u8>,
    kept: usize,
}

impl Table {
    fn solve(blobs: &[&[u8]]) -> Option<Self> {
        let len = trusted_columns(blobs);
        if len < TRUSTED_PREFIX.min(MIN_TOKEN_LEN) {
            return None;
        }
        let mut keystream = solve_keystream(blobs, len);
        let mut kept: Vec<&[u8]> = blobs.to_vec();
        // Drop entries outside the table, then solve again without them.
        for _ in 0..2 {
            let text = text_entries(blobs, &keystream);
            if text.len() < MIN_KEPT {
                return None;
            }
            let len = trusted_columns(&text);
            if len == 0 {
                return None;
            }
            keystream = solve_keystream(&text, len);
            kept = text;
        }
        let prefix = &keystream[..keystream.len().min(TRUSTED_PREFIX)];
        if prefix.iter().all(|&k| k == 0) {
            // Plain Base64: the ordinary decoder already reads it.
            return None;
        }
        (holdout_gain(&kept) > MIN_GAIN && reads_as_words(&kept, &keystream)).then_some(Self {
            keystream,
            kept: kept.len(),
        })
    }
}

/// Mean per-byte gain on the odd entries of a keystream fitted on the even
/// ones. A keystream fitted to noise does not carry over.
fn holdout_gain(kept: &[&[u8]]) -> f32 {
    let fit: Vec<&[u8]> = kept.iter().step_by(2).copied().collect();
    let held: Vec<&[u8]> = kept.iter().skip(1).step_by(2).copied().collect();
    let keystream = solve_keystream(&fit, trusted_columns(&fit));
    let (gain, bytes) = held.iter().fold((0.0_f32, 0usize), |(gain, bytes), b| {
        let n = b.len().min(keystream.len());
        let delta = (mean_ll(&b[..n], &keystream) - mean_ll(&b[..n], &[])) * n as f32;
        (gain + delta, bytes + n)
    });
    if bytes == 0 { 0.0 } else { gain / bytes as f32 }
}

/// Whether the decoded table is diverse, word-like text that names things a
/// program hides far more often than its undecoded bytes do.
fn reads_as_words(kept: &[&[u8]], keystream: &[u8]) -> bool {
    let decode = |b: &[u8], k: &[u8]| -> Vec<u8> {
        b.iter()
            .take(k.len())
            .zip(k)
            .map(|(c, k)| (c ^ k).to_ascii_lowercase())
            .collect()
    };
    let hits = |k: &[u8]| {
        kept.iter()
            .filter(|b| {
                let text = decode(b, k);
                VOCABULARY
                    .iter()
                    .any(|w| memchr::memmem::find(&text, w).is_some())
            })
            .count()
    };
    let (mut total, mut alpha, mut space) = (0usize, 0usize, 0usize);
    let mut openings = HashSet::new();
    for b in kept {
        let text = decode(b, keystream);
        total += text.len();
        alpha += text.iter().filter(|c| c.is_ascii_lowercase()).count();
        space += text.iter().filter(|&&c| c == b' ').count();
        openings.insert(text.into_iter().take(12).collect::<Vec<u8>>());
    }
    let decoded_hits = hits(keystream);
    let plain_hits = hits(&vec![0; keystream.len()]);
    total > 0
        && alpha * 100 >= total * 55
        && space * 10 < total * 3
        && openings.len() * 5 >= kept.len() * 4
        && decoded_hits >= (kept.len() / 10).max(8)
        && decoded_hits >= 3 * plain_hits + 5
}

/// An embedded literal that, read through `transform`, is the keystream.
struct EchoKey {
    key: Vec<u8>,
    offset: usize,
}

impl EchoKey {
    fn at(&self, i: usize) -> u8 {
        self.key[(self.offset + i) % self.key.len()]
    }
}

/// Byte transforms a builder may apply to a key literal.
const TRANSFORMS: &[fn(u8) -> u8] = &[|b| b, |b| b >> 4, |b| b & 0x0f, |b| b & 0x07];

/// Solved columns compared against a candidate key. Low-support columns are
/// sometimes solved wrong, so agreement is scored rather than required.
const ECHO_COLUMNS: usize = 64;
/// Mismatches tolerated in the first [`TRUSTED_PREFIX`] columns before a
/// candidate offset is abandoned.
const ECHO_PREFIX_MISSES: usize = 3;

/// Find the literal whose transformed bytes best agree with the solved
/// keystream: at least four in five of the compared columns.
fn key_echo(strings: &[ExtractedString], keystream: &[u8]) -> Option<EchoKey> {
    let solved = &keystream[..keystream.len().min(ECHO_COLUMNS)];
    if solved.len() < TRUSTED_PREFIX {
        return None;
    }
    let mut best: Option<(usize, EchoKey)> = None;
    for literal in strings
        .iter()
        .filter(|s| is_source(s.method))
        .map(|s| s.value.as_bytes())
        .filter(|v| (TRUSTED_PREFIX..=MAX_KEY_LITERAL).contains(&v.len()))
    {
        for f in TRANSFORMS {
            let key: Vec<u8> = literal.iter().map(|&b| f(b)).collect();
            for offset in 0..key.len() {
                let at = |i: usize| key[(offset + i) % key.len()];
                let mut misses = 0;
                if !solved[..TRUSTED_PREFIX].iter().enumerate().all(|(i, &k)| {
                    misses += usize::from(at(i) != k);
                    misses <= ECHO_PREFIX_MISSES
                }) {
                    continue;
                }
                let agree = solved
                    .iter()
                    .enumerate()
                    .filter(|&(i, &k)| at(i) == k)
                    .count();
                if agree * 5 >= solved.len() * 4 && best.as_ref().is_none_or(|(n, _)| agree > *n) {
                    best = Some((
                        agree,
                        EchoKey {
                            key: key.clone(),
                            offset,
                        },
                    ));
                }
            }
        }
    }
    best.map(|(_, echo)| echo)
}

#[cfg(test)]
mod tests;
