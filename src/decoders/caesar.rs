//! Anchored Caesar/ROT-N cipher decoder for obfuscated indicators.
//!
//! Unlike ROT13-under-base64, an arbitrary Caesar shift cannot be applied
//! blindly to every string: rotating normal prose or identifiers produces
//! noise. Instead, each candidate must satisfy a strict structural anchor
//! whose shift `k in 1..26` is determined or validated by a high-signal
//! indicator that was absent before rotation:
//!
//! 1. **URL scheme anchor** (`"://"`): the scheme prefix shifts to a known
//!    protocol (`http`, `https`, `ftp`, `ws`, `wss`, `smb`).
//! 2. **System binary anchor** (`.dll` / `.exe`): the 3-letter extension fixes
//!    a unique shift and the rotated filename matches a known Windows system
//!    binary (e.g. `ztgcta32.saa` -> `kernel32.dll`).
//! 3. **Cloud / C2 host suffix anchor**: a whitespace-free host/URL fragment
//!    shifts to contain a known multi-label cloud or C2 hosting suffix (e.g.
//!    `.fjj-te-svzazex.rczpletj.tfd/` -> `.oss-cn-beijing.aliyuncs.com/`).

use rayon::prelude::*;

use crate::decoders::decoded_from;
use crate::{ExtractedString, StringMethod};

/// Minimum length of a string considered for Caesar decoding.
const MIN_CAESAR_LEN: usize = 6;
/// Maximum length of a string considered for Caesar decoding.
const MAX_CAESAR_LEN: usize = 256;

/// Known URL schemes for Anchor A. Schemes shorter than 4 letters require a
/// dotted host after `"://"` to avoid colliding with random 2-3 letter tokens.
const URL_SCHEMES: &[&str] = &["https", "http", "ftp", "wss", "ws", "smb"];

/// Curated Windows system DLLs and security-relevant executables for Anchor B.
const SYSTEM_BINARIES: &[&str] = &[
    "advapi32.dll",
    "amsi.dll",
    "bcdedit.exe",
    "bcrypt.dll",
    "certutil.exe",
    "cmd.exe",
    "crypt32.dll",
    "explorer.exe",
    "gdi32.dll",
    "iphlpapi.dll",
    "kernel32.dll",
    "mshta.exe",
    "msvcrt.dll",
    "netapi32.dll",
    "netsh.exe",
    "ntdll.dll",
    "ole32.dll",
    "powershell.exe",
    "psapi.dll",
    "regsvr32.exe",
    "rundll32.exe",
    "sc.exe",
    "schtasks.exe",
    "secur32.dll",
    "shell32.dll",
    "shlwapi.dll",
    "svchost.exe",
    "taskkill.exe",
    "urlmon.dll",
    "user32.dll",
    "vssadmin.exe",
    "winhttp.dll",
    "wininet.dll",
    "wintrust.dll",
    "wmic.exe",
    "ws2_32.dll",
];

/// High-signal multi-label cloud storage and C2 hosting suffixes for Anchor C.
/// Every entry starts with `.` and is long enough that accidental Caesar
/// collisions on arbitrary identifiers are negligible.
const CLOUD_HOST_SUFFIXES: &[&str] = &[
    ".aliyuncs.com",
    ".amazonaws.com",
    ".azurewebsites.net",
    ".blob.core.windows.net",
    ".cloudfront.net",
    ".ddns.net",
    ".discord.com",
    ".discordapp.com",
    ".duckdns.org",
    ".githubusercontent.com",
    ".googleapis.com",
    ".huaweicloud.com",
    ".myqcloud.com",
    ".ngrok-free.app",
    ".no-ip.org",
    ".oss-cn-",
    ".pages.dev",
    ".pastebin.com",
    ".telegram.org",
    ".trycloudflare.com",
    ".workers.dev",
];

/// Decode Caesar-shifted URLs, system DLL/EXE names, and cloud host fragments.
///
/// Returns newly decoded strings with [`StringMethod::CaesarDecode`].
pub(crate) fn decode_caesar_strings(strings: &[ExtractedString]) -> Vec<ExtractedString> {
    strings
        .par_iter()
        .with_min_len(crate::par::MIN_ITEMS_PER_JOB)
        .filter_map(decode_caesar_string)
        .collect()
}

fn decode_caesar_string(s: &ExtractedString) -> Option<ExtractedString> {
    let trimmed = s.value.trim();
    if !(MIN_CAESAR_LEN..=MAX_CAESAR_LEN).contains(&trimmed.len()) {
        return None;
    }
    if !trimmed.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return None;
    }
    if trimmed.bytes().filter(u8::is_ascii_alphabetic).count() < 4 {
        return None;
    }

    let decoded = try_url_scheme_anchor(trimmed)
        .or_else(|| try_system_binary_anchor(trimmed))
        .or_else(|| try_cloud_host_anchor(trimmed))?;

    decoded_from(s, decoded, StringMethod::CaesarDecode)
}

/// Rotate ASCII letters in `s` forward by `shift` (`0..26`); leave all other
/// characters untouched.
fn rotate_str(s: &str, shift: u8) -> String {
    s.chars().map(|c| crate::text::rot(c, shift)).collect()
}

/// Find the unique non-zero shift `k in 1..26` such that rotating `src` by `k`
/// produces `target` (ASCII case-insensitive). Returns `None` if `src` already
/// equals `target` (`k == 0`), has a different length, contains non-letters,
/// or no uniform shift matches.
fn uniform_shift_to(src: &str, target: &str) -> Option<u8> {
    if src.len() != target.len() || src.is_empty() {
        return None;
    }
    let mut expected: Option<u8> = None;
    for (sb, tb) in src.bytes().zip(target.bytes()) {
        if !sb.is_ascii_alphabetic() || !tb.is_ascii_alphabetic() {
            return None;
        }
        let s_idx = sb.to_ascii_lowercase() - b'a';
        let t_idx = tb.to_ascii_lowercase() - b'a';
        let shift = (26 + t_idx - s_idx) % 26;
        if shift == 0 {
            return None;
        }
        match expected {
            None => expected = Some(shift),
            Some(prev) if prev != shift => return None,
            Some(_) => {}
        }
    }
    expected
}

fn is_url_body_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'.' | b'-' | b'/' | b':' | b'_' | b'?' | b'=' | b'&' | b'%' | b'+' | b'~' | b'#'
        )
}

/// Anchor A: `<shifted-scheme>://[host/path]`.
fn try_url_scheme_anchor(s: &str) -> Option<String> {
    let sep = s.find("://")?;
    let scheme = s.get(..sep)?;
    if !(2..=6).contains(&scheme.len()) || !scheme.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let rest = s.get(sep + 3..)?;
    if !rest.bytes().all(is_url_body_char) {
        return None;
    }
    // Skip strings whose scheme is already plaintext.
    let lower_scheme = scheme.to_ascii_lowercase();
    if URL_SCHEMES.contains(&lower_scheme.as_str()) {
        return None;
    }

    for &target in URL_SCHEMES {
        let Some(shift) = uniform_shift_to(scheme, target) else {
            continue;
        };
        // Short schemes (`ws`, `wss`, `ftp`, `smb`) need a dotted host to
        // prevent accidental collisions on random 2–3 letter prefixes.
        if target.len() < 4 && !rest.contains('.') {
            continue;
        }
        return Some(rotate_str(s, shift));
    }
    None
}

/// Anchor B: `<stem>.<shifted-dll-or-exe>` decoding to a known Windows system
/// binary (optionally preceded by a directory path).
fn try_system_binary_anchor(s: &str) -> Option<String> {
    if s.contains(' ') {
        return None;
    }
    let dot = s.rfind('.')?;
    let ext = s.get(dot + 1..)?;
    if ext.len() != 3 || !ext.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let lower_ext = ext.to_ascii_lowercase();
    if lower_ext == "dll" || lower_ext == "exe" {
        return None;
    }

    for target_ext in ["dll", "exe"] {
        let Some(shift) = uniform_shift_to(ext, target_ext) else {
            continue;
        };
        let rotated = rotate_str(s, shift);
        let base = rotated
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&rotated)
            .to_ascii_lowercase();
        if SYSTEM_BINARIES.binary_search(&base.as_str()).is_ok() {
            return Some(rotated);
        }
    }
    None
}

/// Anchor C: whitespace-free host/URL fragment shifting to a known cloud/C2
/// hosting suffix.
fn try_cloud_host_anchor(s: &str) -> Option<String> {
    if !s.bytes().all(is_url_body_char) {
        return None;
    }
    let dot_count = s.bytes().filter(|&b| b == b'.').count();
    if dot_count == 0 || (dot_count < 2 && !s.contains('/')) {
        return None;
    }
    // Every suffix starts with a dot, and no shift moves a dot: a shifted
    // suffix starts at one of the string's own dots. The smallest shift
    // wins, and a suffix already in plain sight (shift 0) means there is
    // nothing to decode.
    let bytes = s.as_bytes();
    let shift = memchr::memchr_iter(b'.', bytes)
        .flat_map(|dot| {
            let from = bytes.get(dot..).unwrap_or_default();
            CLOUD_HOST_SUFFIXES
                .iter()
                .filter_map(move |suffix| shift_onto(from, suffix.as_bytes()))
        })
        .min()
        .filter(|&shift| shift != 0)?;
    Some(rotate_str(s, shift))
}

/// The shift in `0..26` that turns the start of `text` into `target`, letter
/// case aside: every letter of `target` by the same amount, and every other
/// byte of it as it stands.
fn shift_onto(text: &[u8], target: &[u8]) -> Option<u8> {
    let text = text.get(..target.len())?;
    let mut shift = None;
    for (from, &to) in text.iter().map(u8::to_ascii_lowercase).zip(target) {
        if !to.is_ascii_lowercase() {
            if from != to {
                return None;
            }
            continue;
        }
        if !from.is_ascii_lowercase() {
            return None;
        }
        let by = (26 + to - from) % 26;
        if shift.is_some_and(|shift| shift != by) {
            return None;
        }
        shift = Some(by);
    }
    shift
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(val: &str) -> ExtractedString {
        ExtractedString::new(val, 0x100, StringMethod::StackString)
    }

    #[test]
    fn decodes_caesar_url_scheme_and_full_url() {
        // Shift -17 (+9 mod 26) as seen in Silver Fox / ValleyRAT loaders.
        let out = decode_caesar_strings(&[
            raw("ykkgj://"),
            raw("ykkgj://3spp0a.fjj-te-svzazex.rczpletj.tfd/j.urk"),
        ]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].value, "https://");
        assert_eq!(out[0].method, StringMethod::CaesarDecode);
        assert_eq!(
            out[1].value,
            "https://3byy0j.oss-cn-beijing.aliyuncs.com/s.dat"
        );
    }

    #[test]
    fn decodes_caesar_cloud_host_fragment() {
        let out = decode_caesar_strings(&[raw(".fjj-te-svzazex.rczpletj.tfd/")]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].value, ".oss-cn-beijing.aliyuncs.com/");
        assert_eq!(out[0].method, StringMethod::CaesarDecode);
    }

    #[test]
    fn decodes_caesar_system_binary_names() {
        // kernel32.dll shifted by +15 -> ztgcta32.saa (decode shift +11)
        // powershell.exe shifted by +13 -> cbjrefuryy.rkr (decode shift +13)
        let out = decode_caesar_strings(&[raw("ztgcta32.saa"), raw("cbjrefuryy.rkr")]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].value, "kernel32.dll");
        assert_eq!(out[1].value, "powershell.exe");
    }

    #[test]
    fn ignores_plaintext_urls_and_ordinary_identifiers() {
        let out = decode_caesar_strings(&[
            raw("https://example.com/index.html"),
            raw("kernel32.dll"),
            raw(".oss-cn-beijing.aliyuncs.com/"),
            raw("normal.identifier.name"),
            raw("ab://cd"),
        ]);
        assert!(out.is_empty(), "unexpected false positives: {out:?}");
    }

    #[test]
    fn decodes_diverse_caesar_shifts_and_cloud_providers() {
        let shift_by = |text: &str, k: u8| -> String {
            text.chars().map(|c| crate::text::rot(c, k)).collect()
        };
        let cases = [
            (
                shift_by("http://cdn.evil.test/stage.bin", 3),
                "http://cdn.evil.test/stage.bin",
            ),
            (
                shift_by("bucket.s3.amazonaws.com/p.bin", 7),
                "bucket.s3.amazonaws.com/p.bin",
            ),
            (
                shift_by("acct.blob.core.windows.net/c/x", 13),
                "acct.blob.core.windows.net/c/x",
            ),
            (
                shift_by("cdn.discord.com/attachments/1/2", 21),
                "cdn.discord.com/attachments/1/2",
            ),
            (shift_by("ntdll.dll", 5), "ntdll.dll"),
            (
                shift_by("C:\\Windows\\System32\\cmd.exe", 19),
                "C:\\Windows\\System32\\cmd.exe",
            ),
        ];
        let inputs: Vec<ExtractedString> = cases.iter().map(|(enc, _)| raw(enc)).collect();
        let out = decode_caesar_strings(&inputs);
        for (_, expected) in &cases {
            assert!(
                out.iter()
                    .any(|s| s.value == *expected && s.method == StringMethod::CaesarDecode),
                "missing Caesar decode for {expected:?} in {out:?}"
            );
        }
    }

    #[test]
    fn silverfox_stage3_recovers_stack_strings_and_caesar_c2() {
        let Some(data) = crate::test_sample("fragments/silverfox_stage3_shellcode.bin") else {
            return;
        };
        let strings = crate::extract_strings(data, 4);

        // Stack strings past the initial `jmp 0x525` and inline data caves.
        for needle in [
            "NtTraceEvent",
            "360safe.exe",
            "HipsTray.exe",
            "SetTcpEntry",
            "InternetOpenUrlA",
            "MpDefenderCoreService.exe",
            "VirtualAllocExNuma",
        ] {
            assert!(
                strings
                    .iter()
                    .any(|s| s.method == StringMethod::StackString && s.value.contains(needle)),
                "expected stack string containing {needle:?}"
            );
        }

        // Caesar-decoded Alibaba Cloud OSS C2 URL components.
        for decoded in ["https://", ".oss-cn-beijing.aliyuncs.com/"] {
            assert!(
                strings
                    .iter()
                    .any(|s| s.method == StringMethod::CaesarDecode && s.value == decoded),
                "expected Caesar-decoded indicator {decoded:?}"
            );
        }

        // Embedded plaintext strings from the pre-jump header.
        for plain in ["kernel32.dll", "powershell.exe"] {
            assert!(
                strings.iter().any(|s| s.value.contains(plain)),
                "expected plaintext indicator {plain:?}"
            );
        }
    }

    /// Anchor C as it reads: each shift tried in turn, and each suffix
    /// sought in what it gives.
    fn cloud_host_shift_by_shift(s: &str) -> Option<String> {
        if !s.bytes().all(is_url_body_char) {
            return None;
        }
        let dots = s.bytes().filter(|&b| b == b'.').count();
        if dots == 0 || (dots < 2 && !s.contains('/')) {
            return None;
        }
        let holds = |text: &str| {
            let lower = text.to_ascii_lowercase();
            CLOUD_HOST_SUFFIXES.iter().any(|suf| lower.contains(suf))
        };
        if holds(s) {
            return None;
        }
        (1_u8..26).map(|k| rotate_str(s, k)).find(|r| holds(r))
    }

    #[test]
    fn the_cloud_host_anchor_reads_as_trying_each_shift_would() {
        let plain = [
            "cdn.Storage.GoogleAPIs.com/x",
            "a.b.oss-cn-hangzhou.aliyuncs.com/k",
            "x.no-ip.org/",
            "foo.ngrok-free.app/hook?id=1",
            "github.com/pkg/errors.(*fundamental).Error",
            "a.b.c.d",
            "..../",
            "v.pages.dev",
            ".pages.devx/.workers.dev",
            "media.discordapp.com.evil.duckdns.org/a",
        ];
        let mut seen = 0;
        for text in plain {
            for shift in 0_u8..26 {
                let shifted = rotate_str(text, shift);
                // A second host under another shift: the smaller one wins.
                let both = format!("{shifted}/{}", rotate_str(".ddns.net", 26 - shift.min(3)));
                // A suffix cut short at the end of the string is none.
                let cut = shifted.get(..shifted.len() - 2).unwrap_or_default();
                for case in [shifted.as_str(), both.as_str(), cut] {
                    let want = cloud_host_shift_by_shift(case);
                    assert_eq!(try_cloud_host_anchor(case), want, "{case}");
                    seen += usize::from(want.is_some());
                }
            }
        }
        assert!(seen > 300, "only {seen} cases decode");
    }
}
