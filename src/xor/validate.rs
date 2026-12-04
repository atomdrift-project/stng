//! String validation helpers for XOR-decoded strings.
//!
//! Pure predicate functions that determine whether a decoded string is
//! meaningful, valid, or matches known patterns (IPs, ports, locale codes,
//! paths). Shared by the classify and scan submodules.

mod meaningful;

pub(crate) use meaningful::is_meaningful_string;

use crate::StringKind;
use aho_corasick::AhoCorasick;
use std::sync::LazyLock;

pub(crate) fn is_printable_char(b: u8) -> bool {
    // Accept ASCII printable characters
    if b.is_ascii_graphic() || b == b' ' || b == b'\t' {
        return true;
    }
    // Accept UTF-8 continuation bytes (0x80-0xBF) and UTF-8 start bytes (0xC0-0xF7)
    // This allows Unicode text (Russian, Chinese, Arabic, etc.) to pass through
    // Invalid UTF-8 will be caught later by String::from_utf8()
    (0x80..=0xF7).contains(&b)
}

/// Whether the raw NUL at `data[i]` ends a string XOR-encoded with `key`.
///
/// A NUL is where a C string ends, but it is also how a plaintext byte equal
/// to the key encodes (`k ^ k = 0`): "password" under key 0x77 (`w`) is stored
/// as `pass\0ord`, and a domain under 0x7a (`z`) as `a\0ure`. Only that
/// second reading keeps the text a word, so the NUL stays inside the string
/// when it stands alone and its decoded byte, a word character or joiner,
/// sits between two alphanumerics. Anything else ends the string: padding,
/// or the lone NUL between two packed C strings, which under key 0x26 would
/// otherwise read `/tmp/.b&/proc/self/exe`.
pub(crate) fn nul_ends_string(data: &[u8], i: usize, key: u8) -> bool {
    let alnum_at = |j: usize| {
        data.get(j)
            .is_some_and(|&b| b != 0 && (b ^ key).is_ascii_alphanumeric())
    };
    !(joins_words(key) && i > 0 && alnum_at(i - 1) && alnum_at(i + 1))
}

/// Whether `key` is a byte a word holds: a word character or a joiner. Only
/// under such a key can a raw NUL be plaintext.
pub(crate) fn joins_words(key: u8) -> bool {
    key.is_ascii_alphanumeric() || matches!(key, b'.' | b'/' | b'\\' | b'-' | b'_' | b':')
}

/// Whether `raw` already reads as text (NULs aside). Such bytes may well be
/// plaintext: a key below 0x40 only permutes plaintext into more printable
/// text, and "No such process" under 0x26 is "hI&USEN&VTIECUU".
fn reads_as_text(raw: &[u8]) -> bool {
    raw.iter()
        .all(|&b| b == 0 || b == b' ' || b.is_ascii_graphic())
}

/// Whether `raw`, rather than its decode `decoded` of the given kind, should
/// be taken as the plaintext.
///
/// Printable bytes alone do not settle it: under a low key the ciphertext is
/// printable too, "RegSetValueExA" under 0x02 being "PgeQgvTcnwgGzC". So the
/// two readings are weighed by their letter pairs. An unclassified decode of
/// printable bytes must clearly read better than they do. A base64
/// classification is weak evidence, since any alphanumeric run earns it
/// ("Process32First" decodes to "Rpmagqq10Dkpqv"), so such a decode is dropped
/// when the printable bytes clearly read better. Any other classification
/// stands.
pub(crate) fn is_plaintext(raw: &[u8], decoded: &str, kind: Option<StringKind>) -> bool {
    reads_as_text(raw)
        && match kind {
            None => !reads_better(decoded.as_bytes(), raw),
            Some(StringKind::Base64) => reads_better(raw, decoded.as_bytes()),
            Some(_) => false,
        }
}

/// Whether `a` is mostly words, a third of its letter pairs common ones, and
/// holds clearly more of those than `b`.
fn reads_better(a: &[u8], b: &[u8]) -> bool {
    let (common, pairs) = word_pairs(a);
    common >= MIN_COMMON_PAIRS
        && 3 * common >= pairs
        && 2 * pairs >= a.len()
        && common >= 2 * word_pairs(b).0 + 2
}

/// Common letter pairs a reading needs before it can outweigh another.
const MIN_COMMON_PAIRS: usize = 6;

/// Letter pairs frequent in English and in identifiers, by first letter.
const COMMON_PAIRS: [u32; 26] = common_pairs(
    b"ac ad ai al am an ar as at au be bl ca ce ch co ct de di dl do ea ec ed ee eg el em en er \
      es et ex fi fo ge ha he hi ho ib ic id ie il im in io ir is it ke la le li ll lo ly ma me \
      mi mo na nc nd ne ng ni no ns nt ny ob od of ol om on op or os ot ou ow pa pe po pr ra rd \
      re ri ro rs rt ru ry se si so ss st su ta te th ti to tr ts tu ul um un ur us ut ve we wi \
      wo",
);

/// A bit per second letter for each first letter of the space-separated
/// lowercase `list`.
const fn common_pairs(list: &[u8]) -> [u32; 26] {
    let mut table = [0u32; 26];
    let mut i = 0;
    while i + 1 < list.len() {
        if list[i].is_ascii_lowercase() && list[i + 1].is_ascii_lowercase() {
            table[(list[i] - b'a') as usize] |= 1 << (list[i + 1] - b'a');
            i += 2;
        } else {
            i += 1;
        }
    }
    table
}

/// How many adjacent letters of `s` form a common pair, and how many pairs of
/// adjacent letters there are.
fn word_pairs(s: &[u8]) -> (usize, usize) {
    s.windows(2)
        .filter(|w| w[0].is_ascii_alphabetic() && w[1].is_ascii_alphabetic())
        .fold((0, 0), |(common, pairs), w| {
            let (a, b) = (w[0].to_ascii_lowercase(), w[1].to_ascii_lowercase());
            let hit = COMMON_PAIRS[usize::from(a - b'a')] >> (b - b'a') & 1;
            (common + hit as usize, pairs + 1)
        })
}

/// Check if a decoded XOR string is valid (not garbage with unusual punctuation).
/// Returns true if the string passes basic sanity checks.
pub(crate) fn is_valid_xor_string(s: &str) -> bool {
    // Check for specific malicious indicators (not just any system path)
    // Uses cached case-insensitive Aho-Corasick automata — no allocation
    let has_shell_command = SHELL_COMMAND_AC.is_match(s);

    let has_suspicious_path = SUSPICIOUS_PATH_AC.is_match(s)
        || s.contains("/tmp/") && (s.contains(".sh") || s.contains("payload"));

    // Windows API names dynamically resolved via GetProcAddress to evade static analysis.
    // These have long consonant runs (e.g., "BCryptS..." = 7 consonsants) that would
    // otherwise fail the is_meaningful_string linguistic check.
    let has_win_api = WIN_API_AC.is_match(s);

    let has_suspicious_url = s.contains("://") && !crate::ioc::only_metadata_urls(s);

    // Check for IP addresses (likely C2 infrastructure) - pattern: N.N.N.N
    let has_ip = memchr::memchr_iter(b'.', s.as_bytes()).count() == 3
        && s.split('.')
            .filter(|seg| {
                !seg.is_empty() && seg.len() <= 3 && seg.bytes().all(|b| b.is_ascii_digit())
            })
            .count()
            == 4;

    // Check for unicode escape sequences (legitimate obfuscation)
    let has_unicode_escapes = s.contains("\\x") || s.contains("\\u");

    // Check for shell heredoc patterns
    let has_heredoc =
        s.contains("<<") && (s.contains("EOF") || s.contains("EOD") || s.contains("END"));

    // Count truly bad punctuation (control chars and unusual symbols)
    // Allow newlines in heredocs
    let control_chars = s
        .chars()
        .filter(|&c| {
            if has_heredoc && c == '\n' {
                return false;
            }
            matches!(c, '\x00'..='\x1f' | '\x7f')
        })
        .count();

    // If string has SPECIFIC malicious indicators OR encoding, allow them
    // This bypass ensures high-value IOCs pass validation even with unusual chars
    if has_shell_command
        || has_suspicious_path
        || has_win_api
        || has_suspicious_url
        || has_ip
        || has_unicode_escapes
        || has_heredoc
    {
        // Only reject if mostly control characters (> 30%)
        return control_chars * 3 < s.len();
    }

    // For all other strings, apply strict filtering
    // But allow certain metacharacters in specific contexts
    let has_xml_tags = s.starts_with('<') && s.ends_with('>') && !s.contains(' ');
    let has_shell_metacharacters = s.contains('<') || s.contains('>') || s.contains('|');
    let looks_like_shell = has_shell_metacharacters
        && s.len() >= 15
        && ((s.contains("EOF") || s.contains("END"))
            || (s.contains(">>") || s.contains("<<"))
            || (s.contains("/dev/") && s.contains('>'))
            || (s.contains("2>&1") || s.contains("1>&2")));

    let paired_braces = s.contains(' ') && {
        let mut depth = 0usize;
        s.chars().all(|c| match c {
            '{' => {
                depth += 1;
                true
            }
            '}' => depth.checked_sub(1).map(|d| depth = d).is_some(),
            _ => true,
        }) && depth == 0
    };

    let bad_punct_count = s
        .chars()
        .filter(|&c| {
            // Allow <, > for XML tags or shell commands
            if (has_xml_tags || looks_like_shell) && matches!(c, '<' | '>') {
                return false;
            }
            // Allow | for shell commands
            if looks_like_shell && c == '|' {
                return false;
            }
            // Allow braces that pair up in multi-word text: AppleScript
            // lists, format placeholders, code.
            if paired_braces && matches!(c, '{' | '}') {
                return false;
            }
            matches!(
                c,
                '^' | '~' | '`' | '[' | ']' | '{' | '}' | '<' | '>' | '|' | '\x00'
                    ..='\x1f' | '\x7f' // Control characters
            )
        })
        .count();

    // Count "questionable" punctuation that can appear in valid strings
    let questionable_punct = s
        .chars()
        .filter(|&c| matches!(c, '$' | '#' | '@' | '!' | '"' | '\'' | '\\'))
        .count();

    // Count additional special chars that often indicate garbage (but can be legitimate)
    let additional_special = s
        .chars()
        .filter(|&c| matches!(c, ':' | '+' | '=' | '*' | '&' | '%'))
        .count();

    // Reject if we have ANY bad punctuation characters
    if bad_punct_count > 0 {
        return false;
    }

    // Also reject strings with excessive "questionable" punctuation
    // Allow max 2 questionable punctuation chars, or 20% of string length
    if questionable_punct > 2 && questionable_punct * 5 > s.len() {
        return false;
    }

    // Reject if total special character density is too high (likely garbage)
    let total_special = questionable_punct + additional_special;
    if !s.is_empty() && (total_special as u64 * 100) / s.len() as u64 > 40 {
        return false;
    }

    // Always check meaningfulness for non-IOC strings
    // This catches garbage fragments like " j3/ N1 9-P" that have few special chars
    // but lack linguistic patterns (vowels, word structure, etc.)
    if !is_meaningful_string(s) {
        return false;
    }

    // Reject partial XOR decodes that start like known patterns but diverge
    // (e.g., "%UsERP4NFINE%\" instead of "%USERPROFILE%\")
    if is_partial_xor_decode(s) {
        return false;
    }

    true
}

/// Automaton for shell command indicators (case-insensitive).
static SHELL_COMMAND_AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build([
            "osascript",
            "screencapture",
            "bash ",
            "sh -",
            "curl ",
            "wget ",
            "chmod ",
            "python ",
            "perl ",
            "ruby ",
            "/bin/",
            "sleep ",
            " rm ",
            "rm -",
            "echo ",
            "kill ",
            "ps ",
            "powershell",
            "cmd.exe",
            "xattr",
        ])
        .unwrap_or_else(crate::invalid_pattern)
});

/// Automaton for suspicious path indicators (case-insensitive).
static SUSPICIOUS_PATH_AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build([
            "ethereum/keystore",
            "/etc/passwd",
            "/etc/shadow",
            "appdata",
            "programdata",
            "launchagents",
            "launchdaemons",
            // Linux rootkit indicators
            "/proc/net/",
            "ld.so.preload",
            "/proc/self/",
        ])
        .unwrap_or_else(crate::invalid_pattern)
});

/// Automaton for Windows API names resolved via GetProcAddress (dynamic loading).
/// These indicate covert capability loading and commonly fail linguistic checks due to
/// long consonant runs (e.g., "BCryptS..." = 7 consecutive consonants).
static WIN_API_AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new([
        // Windows crypto API (AES-CBC decryption capability)
        "BCrypt",
        // Windows process injection / execution APIs
        "CreateProcess",
        "VirtualAlloc",
        "WriteProcessMemory",
        "ReadProcessMemory",
        "GetProcAddress",
        "LoadLibrary",
        "FindWindow",
        "GetWindow",
        "ShowWindow",
        // Registry / persistence APIs
        "RegOpenKey",
        "RegSetValue",
        "RegCreateKey",
    ])
    .unwrap_or_else(crate::invalid_pattern)
});

pub(crate) fn is_valid_ip(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }

    let mut octets: Vec<u16> = Vec::with_capacity(4);
    for part in &parts {
        match part.parse::<u16>() {
            Ok(n) if n <= 255 => octets.push(n),
            _ => return false,
        }
        // Reject leading zeros (e.g., "01.02.03.04")
        if part.len() > 1 && part.starts_with('0') {
            return false;
        }
    }

    // Reject x.0.0.0 patterns
    if octets[1] == 0 && octets[2] == 0 && octets[3] == 0 {
        return false;
    }

    // Reject loopback (0.0.0.0 fell to the x.0.0.0 rule above)
    if s.starts_with("127.") {
        return false;
    }

    // Reject if first octet < 10: 0.x.x.x is not a host address, and other
    // very low octets are usually XOR artifacts, not real C2
    if octets[0] < 10 {
        return false;
    }

    // Reject if all four octets are the same (clear XOR artifact like 182.182.182.182)
    if octets[0] == octets[1] && octets[1] == octets[2] && octets[2] == octets[3] {
        return false;
    }

    // Reject a trailing .0 (a network address)
    if octets[3] == 0 {
        return false;
    }

    // Reject version-like patterns where last three octets are all small (< 10)
    // e.g., 30.2.2.4, 33.4.2.2 - these look like version numbers, not real IPs
    // But exclude private IP ranges (10.x.x.x, 172.16-31.x.x, 192.168.x.x)
    let is_private = octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168);
    !(!is_private && octets[1] < 10 && octets[2] < 10 && octets[3] < 10)
}

pub(crate) fn is_valid_port(s: &str) -> bool {
    matches!(s.parse::<u32>(), Ok(n) if n > 0 && n <= 65535)
}

/// Well-known UNIX/macOS/Windows path prefixes.
const KNOWN_PATH_PREFIXES: &[&str] = &[
    // UNIX/Linux common paths
    "/bin/",
    "/usr/bin/",
    "/usr/local/",
    "/etc/",
    "/var/",
    "/tmp/",
    "/dev/",
    "/proc/",
    "/sys/",
    "/opt/",
    "/home/",
    "/root/",
    // macOS specific
    "/Library/",
    "/Users/",
    "/Applications/",
    "/System/Library/",
    "/private/",
    // Windows paths
    "C:\\Windows\\",
    "C:\\Program Files\\",
    "C:\\Users\\",
    "C:\\ProgramData\\",
    "C:\\Temp\\",
    "%APPDATA%",
    "%USERPROFILE%",
];

/// Check if a string is a locale identifier (e.g., en-US, ru-RU, zh-CN).
pub(crate) fn is_locale_string(s: &str) -> bool {
    let s = s.trim();
    if s.len() < 5 || s.len() > 6 {
        return false;
    }

    let chars: Vec<char> = s.chars().collect();
    if chars.len() < 5 {
        return false;
    }

    // Pattern: 2-3 lowercase + underscore/hyphen + 2-3 uppercase
    // en-US, ru-RU, zh-CN, eng-US, etc.
    let has_separator = chars[2] == '_'
        || chars[2] == '-'
        || (chars.len() == 6 && (chars[3] == '_' || chars[3] == '-'));

    if !has_separator {
        return false;
    }

    let sep_idx = if chars[2] == '_' || chars[2] == '-' {
        2
    } else {
        3
    };

    // Check lowercase before separator
    for &ch in chars.iter().take(sep_idx) {
        if !ch.is_ascii_lowercase() {
            return false;
        }
    }

    // Check uppercase after separator
    for &ch in chars.iter().skip(sep_idx + 1) {
        if !ch.is_ascii_uppercase() {
            return false;
        }
    }

    true
}

/// Check if a path starts with a known OS path prefix.
pub(crate) fn has_known_path_prefix(path: &str) -> bool {
    if KNOWN_PATH_PREFIXES.iter().any(|p| path.starts_with(p)) {
        return true;
    }

    // Also check for relative paths
    // ./ with any name (common for malware: ./malware, ./payload, etc.)
    // ../ needs at least 2 levels
    if let Some(after_dot_slash) = path.strip_prefix("./") {
        // Must have some content after ./ and the first character must be alphanumeric
        if !after_dot_slash.is_empty()
            && let Some(first_char) = after_dot_slash.chars().next()
            && first_char.is_ascii_alphanumeric()
        {
            return true;
        }
    }

    if path.starts_with("../") {
        return path.matches('/').count() >= 2; // At least 2 levels
    }

    false
}

/// Known plaintext patterns that malware commonly XOR-encodes.
/// Used to detect partial/incorrect XOR decodes.
///
/// These should be COMPLETE patterns (not prefixes) that, when partially decoded,
/// indicate a wrong XOR key. Protocol prefixes like "http://" are intentionally
/// excluded since they naturally have content after them.
const KNOWN_XOR_PLAINTEXTS: &[&str] = &[
    "%USERPROFILE%",
    "%APPDATA%",
    "%LOCALAPPDATA%",
    "%TEMP%",
    "%PROGRAMDATA%",
    "%SYSTEMROOT%",
    "HKEY_LOCAL_MACHINE",
    "HKEY_CURRENT_USER",
];

/// Check if a string is a "near-miss" XOR decode - starts like a known pattern
/// but diverges into garbage. These are usually wrong-key decodes and should be rejected.
///
/// Returns true if the string looks like a failed/partial XOR decode.
pub(crate) fn is_partial_xor_decode(s: &str) -> bool {
    // Only check ASCII strings - non-ASCII can't be these patterns
    if !s.is_ascii() {
        return false;
    }

    // Only check strings that could be partial matches
    if s.len() < 6 {
        return false;
    }

    for pattern in KNOWN_XOR_PLAINTEXTS {
        // A near miss keeps the pattern's lead ('%' or 'H'). Without this,
        // "/proc/..." matches "%PROG" on P-R-O and reads as a garbled
        // "%PROGRAMDATA%", which rejects every XOR-decoded /proc path.
        if !s.as_bytes()[0].eq_ignore_ascii_case(&pattern.as_bytes()[0]) {
            continue;
        }
        let prefix_len = pattern.len().min(5).min(s.len());
        let pattern_chars: Vec<char> = pattern.chars().take(prefix_len).collect();
        let string_chars: Vec<char> = s.chars().take(prefix_len).collect();

        // Count matching characters at the start (case-insensitive)
        let matching_chars = pattern_chars
            .iter()
            .zip(string_chars.iter())
            .filter(|(a, b)| a.eq_ignore_ascii_case(b))
            .count();

        // If at least 60% of prefix matches but the full pattern doesn't match
        if matching_chars >= (prefix_len * 3 / 5) {
            if s.len() >= pattern.len() {
                let pattern_lower = pattern.to_ascii_lowercase();
                let s_lower = s.to_ascii_lowercase();
                if s_lower.starts_with(&pattern_lower) {
                    // Full match - not a partial decode
                    continue;
                }
            }

            // Partial match - count how many characters diverge
            let mut divergence_start = 0;
            let mut divergence_count = 0;

            for (i, (pc, sc)) in pattern.chars().zip(s.chars()).enumerate() {
                if !pc.eq_ignore_ascii_case(&sc) {
                    if divergence_start == 0 {
                        divergence_start = i;
                    }
                    divergence_count += 1;
                }
            }

            // If we have matches at the start but significant divergence after
            if divergence_start > 0 && divergence_start <= 8 && divergence_count >= 2 {
                // Count character type mismatches: digits where letters expected, etc.
                let mut type_mismatches = 0;
                let mut wrong_letter_count = 0;

                for (i, (pc, sc)) in pattern.chars().zip(s.chars()).enumerate() {
                    if i >= divergence_start {
                        // If pattern has letter but string has non-letter (or vice versa)
                        if pc.is_ascii_alphabetic() && !sc.is_ascii_alphabetic() {
                            type_mismatches += 1;
                        }
                        // Count letters that are wrong (different letter, not just case)
                        if pc.is_ascii_alphabetic()
                            && sc.is_ascii_alphabetic()
                            && !pc.eq_ignore_ascii_case(&sc)
                        {
                            wrong_letter_count += 1;
                        }
                    }
                }

                // If we have type mismatches (digit where letter expected), it's bad
                if type_mismatches >= 1 {
                    return true;
                }

                // If multiple wrong letters in a row, likely bad decode
                if wrong_letter_count >= 3 {
                    return true;
                }

                let divergent_part: String = s.chars().skip(divergence_start).collect();

                // Check if the divergent part contains garbage characters
                let garbage_chars = divergent_part
                    .chars()
                    .filter(|c| {
                        !c.is_ascii_alphanumeric()
                            && !matches!(*c, '\\' | '/' | ':' | '.' | '_' | '-' | '%')
                    })
                    .count();

                let div_char_count = divergent_part.chars().count();

                // If any garbage in what should be clean path-like content
                if div_char_count > 2 && garbage_chars >= 1 {
                    return true;
                }

                // Check for case inconsistency (mixed case in what should be consistent)
                let upper_in_div = divergent_part
                    .chars()
                    .filter(char::is_ascii_uppercase)
                    .count();
                let lower_in_div = divergent_part
                    .chars()
                    .filter(char::is_ascii_lowercase)
                    .count();
                let alpha_in_div = upper_in_div + lower_in_div;

                // Wild case mixing is suspicious (e.g., "ROViLE" instead of "ROFILE")
                if alpha_in_div >= 4 && upper_in_div > 0 && lower_in_div > 0 {
                    let upper_ratio = upper_in_div * 100 / alpha_in_div;
                    if (20..=80).contains(&upper_ratio) {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// Check if a string looks like natural/structured text (not random garbage).
/// Used for generic XOR classification of longer strings with spaces.
pub(crate) fn looks_like_text(s: &str) -> bool {
    let words: Vec<&str> = s.split_whitespace().collect();

    // Need at least 3 words
    if words.len() < 3 {
        return false;
    }

    // Count character types
    let mut alpha = 0usize;
    let mut digit = 0usize;
    let mut space = 0usize;

    for c in s.chars() {
        if c.is_ascii_alphabetic() {
            alpha += 1;
        } else if c.is_ascii_digit() {
            digit += 1;
        } else if c == ' ' {
            space += 1;
        }
    }

    let len = s.len();

    // Must be mostly alphanumeric + spaces (at least 80%)
    let text_chars = alpha + digit + space;
    if (text_chars as u64 * 100) / (len as u64) < 80 {
        return false;
    }

    // Alphabetic chars should dominate (at least 50% of non-space)
    let non_space = len - space;
    if non_space > 0 && (alpha as u64 * 100) / (non_space as u64) < 50 {
        return false;
    }

    // Reasonable word lengths (average 2-15 chars)
    let avg_word_len = non_space / words.len().max(1);
    (2..=15).contains(&avg_word_len)
}
