//! The XOR passes over a whole input: single-byte, auto-detected,
//! user-supplied, rolling and incremental keys.

use crate::XorMode;
use crate::types::StringBoundary;
use crate::{
    ExtractOptions, ExtractedString, FormatHint, StringKind, StringMethod, binary, detect, xor,
};

/// Inputs past this size get no extents to aim XOR decoding at: each extent
/// is decoded once per key byte.
const MAX_EXTENT_INPUT: usize = 10 * 1024 * 1024;

/// Longest extent [`string_extents`] proposes.
const MAX_EXTENT: usize = 1024;

/// Where to aim XOR decoding when the caller supplied no extents: around
/// each plain byte run already extracted from `data`. An XOR-encoded table mostly stays printable (Mirai's 0x22-folded key
/// does), so the raw scan has found pieces of its entries; the bytes that
/// split them (`\r`, `\t`, `\x0e` under that key) are encoded `/`, `+` and
/// `,`, so an extent runs on to the entry's terminator. Decoding stops at
/// the first byte that does not decode printable, so a long extent costs
/// nothing.
fn string_extents(strings: &[ExtractedString], data: &[u8]) -> Vec<StringBoundary> {
    if data.len() > MAX_EXTENT_INPUT {
        return Vec::new();
    }
    let mut starts: Vec<usize> = strings
        .iter()
        .filter(|s| s.method == StringMethod::RawScan && s.fragments.is_none())
        .filter_map(|s| usize::try_from(s.data_offset).ok())
        .collect();
    starts.sort_unstable();
    starts.dedup();
    // Each run on to the NUL after it, both from where the run starts and
    // from the NUL before it, where an encoded entry starts. Neither alone
    // suffices: a table's entries begin at the NUL, but a key whose phase
    // follows the run, not the entry, decodes only from the run's start.
    let mut extents: Vec<std::ops::Range<usize>> = starts
        .into_iter()
        .filter_map(|start| {
            let head = data.get(start.saturating_sub(MAX_EXTENT)..start)?;
            let begin = start
                - head
                    .iter()
                    .rev()
                    .position(|&b| b == 0)
                    .unwrap_or(head.len());
            let rest = data.get(start..)?;
            let end = start
                + rest
                    .iter()
                    .take(MAX_EXTENT)
                    .position(|&b| b == 0)
                    .unwrap_or(rest.len().min(MAX_EXTENT));
            Some([begin..end, start..end])
        })
        .flatten()
        .collect();
    extents.sort_unstable_by_key(|r| (r.start, r.end));
    extents.dedup();
    extents
        .into_iter()
        .map(|r| StringBoundary::new(r.start as u64, r.len()))
        .collect()
}

/// Whether the XOR scanners may run over `data`.
///
/// They hunt obfuscation in executable code and binary data. On text —
/// source, documents, hex dumps — they find only noise: no real-world sample
/// shows them recovering anything from text, and on source carrying a `^` they
/// cost about a tenth of extraction. So text is skipped, unless the caller
/// names the key and so knows better. Text carriers keep decoders shaped for
/// them: hex-then-XOR over decoded hex strings ([`decoders`]), and script
/// deobfuscation, which recovers the key from the code.
pub(crate) fn scans_for_xor(data: &[u8], opts: &ExtractOptions) -> bool {
    opts.xor_key().is_some() || (opts.format_hint != FormatHint::Text && detect::is_binary(data))
}

/// Whether a lone decoded string of `kind` proves its key well enough to
/// decode the region around it. A path, command or URL decodes from a
/// trigger pattern only under the right key. A dotted number decodes under
/// many: digits and dots survive keys that leave the bytes around them
/// noise, and regions decoded around such hits ("101.1.11.1") held nothing
/// but noise.
fn proves_region_key(kind: Option<StringKind>) -> bool {
    matches!(
        kind,
        Some(StringKind::SuspiciousPath | StringKind::ShellCmd | StringKind::Url)
    )
}

/// The single-byte XOR pattern scan. A key that decodes two or more strings,
/// or an image's [DOS stub](xor::DOS_STUB), is in use throughout the file, so
/// it gets a full extraction pass, which
/// also finds strings with no trigger pattern (syscall names, log paths) and
/// supersedes that key's pattern hits. Machine code decodes to short runs of
/// plausible text under any key, so in `code_ranges` the pass counts only near
/// a pattern hit, where a table may sit. A key that decodes one string that
/// [proves it](proves_region_key) gets that string's region decoded instead
/// (see [`xor::single_byte_region_strings`]), which supersedes the hits it
/// overlaps.
pub(crate) fn single_byte_xor_scan(
    strings: &mut Vec<ExtractedString>,
    data: &[u8],
    opts: &ExtractOptions,
    is_pe: bool,
    boundaries: &[StringBoundary],
    code_ranges: &[std::ops::Range<usize>],
) {
    let code = binary::RangeSet::new(code_ranges.iter().cloned());
    let found = xor::extract_xor_strings(data, opts.xor_min_length, is_pe);
    // Each result is a single-byte decode, so `value[0] == data[offset] ^
    // key` (for UTF-16 too: the first character's low byte) recovers its key.
    let key_of = |r: &ExtractedString| -> Option<u8> {
        let off = usize::try_from(r.data_offset).ok()?;
        Some(data.get(off)? ^ r.value.as_bytes().first()?)
    };
    let mut counts = [0usize; 256];
    for r in &found {
        if let Some(key) = key_of(r) {
            // An encoded DOS stub is a whole image under this key.
            counts[usize::from(key)] += if r.value.contains(xor::DOS_STUB) {
                2
            } else {
                1
            };
        }
    }
    let mut full = [false; 256];
    for key in 0..=u8::MAX {
        if counts[usize::from(key)] >= 2 && !xor::SKIP_XOR_KEYS.contains(&key) {
            let decoded = xor::extract_custom_xor_strings_with_hints(
                data,
                &[key],
                opts.xor_min_length,
                boundaries,
                opts.filter_garbage,
                false,
            );
            let anchors: Vec<u64> = found
                .iter()
                .filter(|r| key_of(r) == Some(key))
                .map(|r| r.data_offset)
                .collect();
            strings.extend(decoded.into_iter().filter(|s| {
                !usize::try_from(s.data_offset).is_ok_and(|at| code.contains(at))
                    || anchors
                        .iter()
                        .any(|at| at.abs_diff(s.data_offset) <= xor::REGION_RADIUS as u64)
            }));
            full[usize::from(key)] = true;
        }
    }
    let mut regional: Vec<(u8, ExtractedString)> = Vec::new();
    for r in found.iter().filter(|r| proves_region_key(r.kind)) {
        let (Some(key), Ok(at)) = (key_of(r), usize::try_from(r.data_offset)) else {
            continue;
        };
        if counts[usize::from(key)] == 1 && !xor::SKIP_XOR_KEYS.contains(&key) {
            regional.extend(
                xor::single_byte_region_strings(data, key, opts.xor_min_length, at)
                    .into_iter()
                    .map(|s| (key, s)),
            );
        }
    }
    // Single-byte decodes are as long as their source bytes.
    let covered = |key: u8, at: u64| {
        regional.iter().any(|(k, q)| {
            *k == key && (q.data_offset..q.data_offset + q.value.len() as u64).contains(&at)
        })
    };
    let rest: Vec<ExtractedString> = found
        .into_iter()
        .filter(|r| key_of(r).is_none_or(|k| !full[usize::from(k)] && !covered(k, r.data_offset)))
        .collect();
    strings.extend(regional.into_iter().map(|(_, s)| s));
    strings.extend(rest);
}

/// Run XOR scanning and extend `strings` with any decoded results.
///
/// `excluded_ranges` is a sorted list of `[start, end)` byte ranges the
/// scanner must skip. Callers with a parsed binary pass the file offsets of
/// executable sections — XOR-obfuscated strings don't live in `.text`, so
/// skipping those ranges cuts the scanned-byte count on a typical binary
/// by 60-80% with near-zero risk of missing legitimate hits.
pub(crate) fn apply_xor_scan(
    strings: &mut Vec<ExtractedString>,
    data: &[u8],
    opts: &ExtractOptions,
    is_pe: bool,
    excluded_ranges: &[std::ops::Range<usize>],
) {
    tracing::debug!(mode = ?opts.xor, "apply_xor_scan");
    if opts.xor == XorMode::Off || data.is_empty() || opts.is_cancelled() {
        return;
    }
    // Every return below precedes the first string this scan adds.
    let first_added = strings.len();

    if !scans_for_xor(data, opts) {
        tracing::debug!("Skipping XOR scan: text input");
        return;
    }

    // On request, OS binaries (a platform signing CA in the embedded
    // signature) skip the XOR passes: the largest saving on system-binary
    // corpora. Off by default because the signature is not verified. An
    // explicit key or `XorMode::Scan` scans regardless.
    if opts.skip_platform_signed && !opts.xor_explicit() && binary::is_platform_signed(data) {
        tracing::debug!("Skipping XOR scan: platform-signed binary");
        return;
    }

    let t_xor = std::time::Instant::now();

    // PEs also get rolling XOR from known plaintext: .NET stealers encrypt
    // their configuration strings with short cycling keys.
    if is_pe && data.len() <= xor::MAX_XOR_SCAN_SIZE {
        let rolling_results = xor::extract_rolling_xor_with_known_plaintext(
            data,
            opts.xor_min_length,
            excluded_ranges,
        );
        strings.extend(rolling_results);
    }

    let extents = string_extents(strings, data);
    let boundaries = extents.as_slice();

    if let Some(key) = opts.xor_key() {
        let key_str = String::from_utf8_lossy(key);
        if let Some(ks) = strings.iter_mut().find(|s| s.value == key_str.as_ref()) {
            ks.kind = Some(StringKind::XorKey);
        }
        strings.extend(xor::extract_custom_xor_strings_with_hints(
            data,
            key,
            opts.xor_min_length,
            boundaries,
            opts.filter_garbage,
            false, // User-provided key: disable early termination for complete extraction
        ));
    } else if opts.xor_scans() {
        let auto_key = if data.len() <= xor::MAX_AUTO_DETECT_SIZE {
            xor::auto_detect_xor_key(data, strings, opts.xor_min_length, excluded_ranges)
        } else {
            None
        };
        if let Some((key, key_str, key_offset)) = auto_key {
            // Mark ALL occurrences of the key string as XorKey. Fat binaries
            // contain the same string at multiple arch offsets, and a caller
            // that keeps one copy per value (the CLI does) keeps the first, so
            // every copy must carry the XorKey kind.
            let mut marked = false;
            for ks in strings.iter_mut().filter(|s| s.value == key_str) {
                ks.kind = Some(StringKind::XorKey);
                marked = true;
            }
            if !marked {
                tracing::debug!(
                    key = ?key_str,
                    "XOR key not found in extracted strings — injecting"
                );
                strings.push(ExtractedString {
                    value: key_str.clone(),
                    data_offset: key_offset,
                    data_len: 0,
                    method: StringMethod::XorDecode,
                    kind: Some(StringKind::XorKey),
                    fragments: None,
                });
            }
            strings.extend(xor::extract_custom_xor_strings_with_hints(
                data,
                &key,
                opts.xor_min_length,
                boundaries,
                opts.filter_garbage,
                false, // Even for auto-detected keys, extract completely for final results
            ));
        } else {
            single_byte_xor_scan(strings, data, opts, is_pe, boundaries, excluded_ranges);
        }

        // Always run incremental XOR detection if enabled - it might complement regular XOR
        let inc_results =
            xor::extract_incremental_xor_strings(data, opts.xor_min_length, excluded_ranges);
        strings.extend(inc_results);
        strings.extend(xor::extract_summed_xor_strings(data, excluded_ranges));
    }

    xor::report_kinds(&mut strings[first_added..]);
    tracing::debug!(elapsed = ?t_xor.elapsed(), "XOR key scan finished");
}

#[cfg(test)]
mod tests {
    use super::apply_xor_scan;
    use crate::{ExtractOptions, XorMode};

    /// Two of the rolling pass's known plaintexts under the key 0x42, inside
    /// binary padding: what the PE rolling-XOR pass decodes.
    fn encoded() -> Vec<u8> {
        let mut data = vec![0u8; 200];
        for (i, b) in b"%USERPROFILE%\\Microsoft\\Windows".iter().enumerate() {
            data[30 + i] = b ^ 0x42;
        }
        data
    }

    #[test]
    fn off_runs_no_xor_pass_even_for_pe() {
        let mut strings = Vec::new();
        apply_xor_scan(&mut strings, &encoded(), &ExtractOptions::new(4), true, &[]);
        assert!(strings.is_empty(), "{strings:?}");
    }

    /// `encoded()` inside a PE whose certificate table names Microsoft's
    /// platform CA: what a sample with a copied signature looks like.
    fn platform_signed() -> Vec<u8> {
        let mut data = vec![0u8; 0x400];
        let mut put = |at: usize, bytes: &[u8]| data[at..at + bytes.len()].copy_from_slice(bytes);
        put(0, b"MZ");
        put(0x3c, &0x80u32.to_le_bytes());
        put(0x80, b"PE\0\0");
        let optional = 0x80 + 24;
        put(optional, &0x20bu16.to_le_bytes());
        put(optional + 108, &16u32.to_le_bytes());
        put(optional + 112 + 32, &0x300u32.to_le_bytes());
        put(optional + 112 + 36, &0x100u32.to_le_bytes());
        put(0x320, b"Microsoft Windows Production PCA 2011");
        put(0x180, &encoded()[..64]);
        data
    }

    #[test]
    fn platform_signatures_are_scanned_unless_asked_to_skip() {
        let data = platform_signed();
        assert!(crate::binary::is_platform_signed(&data));
        let auto = ExtractOptions::new(4).with_xor(XorMode::Auto);
        let mut scanned = Vec::new();
        apply_xor_scan(&mut scanned, &data, &auto, true, &[]);
        assert!(
            scanned.iter().any(|s| s.value.contains("USERPROFILE")),
            "{scanned:?}"
        );
        let mut skipped = Vec::new();
        apply_xor_scan(
            &mut skipped,
            &data,
            &auto.with_platform_signed_skip(true),
            true,
            &[],
        );
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    /// A compile-time XOR table as a Linux implant builds one: each entry is
    /// encoded under 0x5a and ended by a raw NUL, so the walk for encoded
    /// terminators never starts. Only `lead` carries a trigger pattern;
    /// `neighbour`, an SSH key whose two `Z`s encode as raw NULs, carries
    /// none. Raw NUL padding fills the rest.
    fn raw_nul_table(lead: &[u8], neighbour: &[u8]) -> Vec<u8> {
        let mut data = vec![0u8; 0x800];
        for (at, text) in [(0x400, lead), (0x440, neighbour)] {
            for (i, &b) in text.iter().enumerate() {
                data[at + i] = b ^ 0x5a;
            }
        }
        data
    }

    const SSH_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPgXUSrO9z6UTnzBT9Cu9BL1tKMs72Iqol12OZEYbuFG";

    /// One anchored path proves its key for the table around it: the
    /// neighbouring key decodes whole, its `Z`s rejoined.
    #[test]
    fn a_lone_anchored_path_decodes_its_table() {
        let data = raw_nul_table(b"/tmp/.log/bin/sh", SSH_KEY.as_bytes());
        let mut strings = Vec::new();
        super::single_byte_xor_scan(
            &mut strings,
            &data,
            &ExtractOptions::new(4),
            false,
            &[],
            &[],
        );
        let values: Vec<&str> = strings.iter().map(|s| s.value.as_str()).collect();
        assert!(values.contains(&SSH_KEY), "{values:?}");
        assert!(values.contains(&"/tmp/.log/bin/sh"), "{values:?}");
    }

    /// Two strings prove a key for the whole file, but code decodes to
    /// plausible text under any key. There, only a string's neighbours count.
    #[test]
    fn a_proven_key_decodes_code_only_beside_its_strings() {
        let mut data = vec![0u8; 0x8000];
        let code = 0x1000..data.len();
        for (at, text) in [
            (0x100, "/tmp/.log/bin/sh"),
            (0x200, "/usr/local/bin/helper"),
            (0x1100, "operator name beside it"),
            (0x6000, "nothing proves this one"),
        ] {
            for (i, b) in text.bytes().enumerate() {
                data[at + i] = b ^ 0x5a;
            }
        }
        let decode = |code: &[std::ops::Range<usize>]| {
            let mut strings = Vec::new();
            let opts = ExtractOptions::new(4);
            super::single_byte_xor_scan(&mut strings, &data, &opts, false, &[], code);
            strings.into_iter().map(|s| s.value).collect::<Vec<_>>()
        };
        let all = decode(&[]);
        assert!(
            all.iter().any(|s| s == "nothing proves this one"),
            "{all:?}"
        );
        let found = decode(&[code]);
        assert!(
            !found.iter().any(|s| s == "nothing proves this one"),
            "{found:?}"
        );
        for kept in [
            "/tmp/.log/bin/sh",
            "/usr/local/bin/helper",
            "operator name beside it",
        ] {
            assert!(found.iter().any(|s| s == kept), "{kept}: {found:?}");
        }
    }

    /// A lone dotted number proves nothing: digits and dots decode under many
    /// keys, so its neighbours stay encoded.
    #[test]
    fn a_lone_dotted_number_decodes_no_table() {
        let data = raw_nul_table(b"200.115.173.83", SSH_KEY.as_bytes());
        let mut strings = Vec::new();
        super::single_byte_xor_scan(
            &mut strings,
            &data,
            &ExtractOptions::new(4),
            false,
            &[],
            &[],
        );
        assert!(
            strings.iter().any(|s| s.value == "200.115.173.83"),
            "{strings:?}"
        );
        assert!(
            !strings.iter().any(|s| s.value.contains("ssh-ed25519")),
            "{strings:?}"
        );
    }

    /// The control: the same bytes do decode once XOR is on.
    #[test]
    fn a_key_decodes_the_same_input() {
        let mut strings = Vec::new();
        let opts = ExtractOptions::new(4).with_xor(XorMode::Key(vec![0x42]));
        apply_xor_scan(&mut strings, &encoded(), &opts, true, &[]);
        assert!(
            strings.iter().any(|s| s.value.contains("USERPROFILE")),
            "{strings:?}"
        );
    }
}
