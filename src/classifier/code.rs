//! Code pattern detection for string classification.
//!
//! Detects Python, JavaScript, PHP, AppleScript, and shell command patterns.

use crate::bytes::contains_ignore_ascii_case;
use aho_corasick::AhoCorasick;
use std::sync::LazyLock;

/// AppleScript source indicators (matched case-insensitively).
static APPLESCRIPT_PATTERNS: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build([
            "tell application",
            "path to desktop",
            "path to documents",
            "every file of",
            "whose name extension",
            "posix file",
            "end tell",
            "do shell script",
            " dialog",
            "choose file",
            "choose folder",
            // Finder's verb, with what it copies: "duplicate key" is SQL.
            "duplicate file",
            "duplicate folder",
            "duplicate every",
            " to posix file",
            "repeat with",
            "end repeat",
            " as alias",
            " with replacing",
            "set volume",
        ])
        .unwrap_or_else(crate::invalid_pattern)
});

/// Error-message patterns used to reject format-string placeholders that look
/// like shell commands (e.g. "Error: could not {0} the {1}").
static SHELL_ERROR_PATTERNS: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new([
        "Error",
        "error",
        "Failed",
        "Could not",
        "Unable to",
        "Cannot",
        "Invalid",
        "Unsupported",
        "not supported",
        "not found",
        "access",
        "service",
        "[Click",
        "prompt",
    ])
    .unwrap_or_else(crate::invalid_pattern)
});

/// Comparison operators that indicate programming expressions, not shell commands.
static SHELL_COMPARISON_OPS: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new(["!=", "==", "<=", ">="]).unwrap_or_else(crate::invalid_pattern)
});

/// Shell redirection patterns that are strong shell indicators.
static SHELL_REDIRECTS: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new([">/dev/null", "2>/dev/null", "2>&1"]).unwrap_or_else(crate::invalid_pattern)
});

/// Shell command keywords that confirm a pipe `|` is part of a real pipeline.
static SHELL_PIPE_COMMANDS: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new([
        "grep", "awk", "sed", "sort", "uniq", "head", "tail", "cat ", "xargs", "wc ", "cut ", "tr ",
    ])
    .unwrap_or_else(crate::invalid_pattern)
});

/// Trigger substrings for Python detection in one string. Script language
/// detection (`script/detect.rs`) scores whole files with its own list.
/// A positive `is_python_code` result
/// always requires at least two of the `matches += 1` checks below to fire, and
/// every one of those checks needs one of these substrings — so a string
/// containing none of them cannot be Python. A single Aho-Corasick scan rejects
/// such strings (the overwhelming majority, e.g. Go symbol-table entries) in
/// place of ~20 sequential `contains` probes.
static PYTHON_INDICATORS: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new([
        "import ",
        "from ",
        "def ",
        "class ",
        "exec(",
        "eval(",
        "__import__",
        "subprocess",
        "getattr(",
        "lambda ",
        "sys.",
        "os.path",
        "os.system",
        "os.environ",
        "os.name",
        "os.getcwd",
        "__name__",
    ])
    .unwrap_or_else(crate::invalid_pattern)
});

/// Trigger substrings for JavaScript detection. As with [`PYTHON_INDICATORS`],
/// a match needs at least two of the keyword checks, each of which requires one
/// of these substrings, so a single scan can reject everything else.
static JAVASCRIPT_INDICATORS: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new([
        "function ",
        "const ",
        "let ",
        "var ",
        "require(",
        "document.",
        "window.",
        "console.log",
        "=>",
    ])
    .unwrap_or_else(crate::invalid_pattern)
});

/// Command prefixes (with trailing space, or absolute interpreter paths) that
/// mark a string as a shell command. Shared by [`is_shell_command`] and the
/// Aho-Corasick gate below so the two never drift.
const SHELL_CMD_PREFIXES: &[&str] = &[
    "sed ",
    "rm ",
    "kill ",
    "chmod ",
    "chown ",
    "wget ",
    "curl ",
    "bash ",
    "sh ",
    "/bin/sh",
    "/bin/bash",
    "nc ",
    "ncat ",
    "python ",
    "perl ",
    "ruby ",
    "php ",
    "echo ",
    "cat ",
    "mkdir ",
    "cp ",
    "mv ",
    "touch ",
    "tar ",
    "gzip ",
    "gunzip ",
    "base64 ",
    "openssl ",
    "dd ",
    "mount ",
    "umount ",
    "iptables ",
    "systemctl ",
    "service ",
    "crontab ",
    "useradd ",
    "userdel ",
    "passwd ",
    "sudo ",
    "su ",
    "chroot ",
    "nohup ",
    "setsid ",
    "eval ",
    // macOS: stealers screenshot the desktop and script the GUI
    "screencapture ",
    "osascript ",
    // Windows interpreters and the system tools droppers run through them,
    // with the switch each takes so prose naming them does not match.
    "powershell -",
    "PowerShell -",
    "powershell.exe -",
    "pwsh -",
    "cmd /c ",
    "cmd.exe /c ",
    "cmd /k ",
    "cmd.exe /k ",
    "schtasks /",
    "reg add ",
    "reg delete ",
    "certutil -",
    "bitsadmin /",
    "vssadmin delete ",
    "wmic ",
    "regsvr32 /",
];

/// Every occurrence of every one of `SHELL_CMD_PREFIXES`, for the
/// [`is_shell_command`] prefix probe: pattern `i` is prefix `i`. Standard
/// match semantics, which an overlapping search needs.
static SHELL_CMD_PREFIX_AC: LazyLock<AhoCorasick> =
    LazyLock::new(|| AhoCorasick::new(SHELL_CMD_PREFIXES).unwrap_or_else(crate::invalid_pattern));

/// Check if a string looks like Python code
pub(super) fn is_python_code(s: &str) -> bool {
    let len = s.len();

    // Must have some length
    if len < 8 {
        return false;
    }

    // Quick rejection: reject any string lacking a Python trigger substring.
    // See [`PYTHON_INDICATORS`] for why this preserves every positive match.
    if !PYTHON_INDICATORS.is_match(s) {
        return false;
    }

    // Reject Go symbol-table strings up-front: Go's pclntab embeds type
    // metadata like `sync/atomic.(*Pointer[go.shape.struct { os.mu sync.Mutex;
    // os.class uint32 }]).Swap` which trips the `class ` + `os.` Python
    // heuristic below. Go's symbol syntax `.(*` (pointer method), `go.shape.`,
    // and `syscall.Handle` never appear in Python source.
    if s.contains(".(*") || s.contains("go.shape.") || s.contains("syscall.Handle") {
        return false;
    }

    // Reject Java/Kotlin/Android imports and package patterns
    if (s.contains("import ") || s.contains("package "))
        && (s.contains("android.")
            || s.contains("java.")
            || s.contains("javax.")
            || s.contains("kotlin.")
            || s.contains("com.google.")
            || s.contains("org.apache."))
    {
        return false;
    }

    // Java/Kotlin imports often end with semicolon
    if s.starts_with("import ") && s.ends_with(';') {
        return false;
    }

    // HTML/Svelte/Vue component markup can contain `class ` attributes and
    // method-like expressions such as `onclick(...)` or `rgba(...)`. Those are
    // not embedded Python payloads.
    if looks_like_component_markup(s) {
        return false;
    }

    let mut matches = 0;

    // Strong Python indicators (word boundaries matter)
    if s.contains("import ") || s.starts_with("import ") {
        matches += 1;
    }
    if s.contains("from ") && s.contains(" import") {
        matches += 1;
    }
    if s.contains("def ") {
        matches += 1;
    }
    if s.contains("class ") {
        matches += 1;
    }
    if s.contains("exec(") {
        matches += 1;
    }
    if s.contains("eval(") {
        matches += 1;
    }
    // `__import__(...)` is the dynamic-import builtin — unambiguously Python and
    // a staple of `python -c` obfuscation (`getattr(__import__('os'),'system')`).
    if s.contains("__import__") {
        matches += 2;
    }
    // Python stdlib execution modules / builtins that one-liner droppers lean on
    // even without an `import os; os.system` pair.
    if s.contains("subprocess") {
        matches += 1;
    }
    if s.contains("getattr(") {
        matches += 1;
    }
    if s.contains("lambda ") {
        matches += 1;
    }
    if s.contains("sys.") {
        matches += 1;
    }
    // Refine 'os.' to avoid matching 'android.os' or 'ios'
    if s.contains("os.path")
        || s.contains("os.system")
        || s.contains("os.environ")
        || s.contains("os.name")
        || s.contains("os.getcwd")
        || (s.contains("os.") && (s.contains("import os") || s.contains("from os")))
    {
        matches += 1;
    }
    if s.contains("__name__") && s.contains("__main__") {
        matches += 1;
    }

    // Require at least 2 matches to reduce false positives
    matches >= 2
}

fn looks_like_component_markup(s: &str) -> bool {
    let trimmed = s.trim_start();
    if !(trimmed.starts_with('<') && s.contains('>')) {
        return false;
    }

    let markup_markers = [
        "<script",
        "</script",
        "<style",
        "</style",
        "<template",
        "</template",
        "<svelte:",
        "<div",
        "</div",
        "<span",
        "</span",
        "<button",
        "</button",
        " class=",
        "class=\"",
        "class='",
    ];

    markup_markers.iter().any(|marker| s.contains(marker))
}

/// Check if a string looks like JavaScript code
pub(super) fn is_javascript_code(s: &str) -> bool {
    let len = s.len();

    // Must have some length
    if len < 8 {
        return false;
    }

    // Quick rejection: reject any string lacking a JavaScript trigger
    // substring. See [`JAVASCRIPT_INDICATORS`] for why this is loss-free.
    if !JAVASCRIPT_INDICATORS.is_match(s) {
        return false;
    }

    let mut matches = 0;

    // JavaScript-specific patterns
    if s.contains("function ") {
        matches += 1;
    }
    if s.contains("const ") && s.contains(" = ") {
        matches += 1;
    }
    if s.contains("let ") && s.contains(" = ") {
        matches += 1;
    }
    if s.contains("var ") && s.contains(" = ") {
        matches += 1;
    }
    if s.contains("require(") {
        matches += 1;
    }
    if s.contains("document.") {
        matches += 1;
    }
    if s.contains("window.") {
        matches += 1;
    }
    if s.contains("console.log") {
        matches += 1;
    }
    // Arrow functions: => {
    if s.contains("=>") && s.contains('{') {
        matches += 1;
    }

    // Require at least 2 matches to reduce false positives
    matches >= 2
}

/// Check if a string looks like PHP code
pub(super) fn is_php_code(s: &str) -> bool {
    let len = s.len();

    // Must have some length
    if len < 5 {
        return false;
    }

    // Strong PHP indicators - opening tags are very distinctive
    if s.contains("<?php") {
        return true;
    }

    // Short echo tag <?= requires plausible PHP content after it.
    // Random binary data in .reloc sections can produce <?= followed by garbage
    // (e.g. `<?=">.>|>`). Require a space, letter, or $ after the tag.
    if let Some(pos) = s.find("<?=") {
        let after = &s[pos + 3..];
        if after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == ' ' || c == '$') {
            return true;
        }
    }

    // Fallback: look for PHP-specific patterns
    // PHP variables always start with $, so require multiple $ signs
    let dollar_count = memchr::memchr_iter(b'$', s.as_bytes()).count();
    if dollar_count < 2 {
        return false;
    }

    let mut matches = 0;

    // PHP variable assignment: $var =
    if s.contains('$') && s.contains(" = ") {
        matches += 1;
    }

    // Common PHP obfuscation: eval(base64_decode
    if s.contains("eval") && s.contains("base64_decode") {
        matches += 1;
    }

    // PHP function with $ variable in body
    if s.contains("function ") && s.contains('$') && s.contains('{') {
        matches += 1;
    }

    // Require at least 2 matches if no PHP tags
    matches >= 2
}

/// Check if a string looks like AppleScript code
pub(super) fn is_applescript(s: &str) -> bool {
    // Quick rejection: AppleScript needs spaces and reasonable length
    if s.len() < 8 || !s.contains(' ') {
        return false;
    }

    if APPLESCRIPT_PATTERNS.is_match(s.as_bytes()) {
        return true;
    }

    // "set " only if it appears at word boundaries and is followed by assignment.
    let bytes = s.as_bytes();
    has_set_word(bytes) && (contains_ignore_ascii_case(bytes, b" to ") || s.contains('='))
}

/// Whether `set ` (in any case) starts `bytes` or follows a newline, tab or
/// space in them.
///
/// Every occurrence ends in a space, so only the bytes before each space are
/// compared. Three case-insensitive searches of the whole string, one for
/// each separator, found the same occurrences at 0.4% of the CPU of an APK
/// scan: nearly every line of source reaches this check.
fn has_set_word(bytes: &[u8]) -> bool {
    memchr::memchr_iter(b' ', bytes).any(|space| {
        let Some(word) = space.checked_sub(3).and_then(|at| bytes.get(at..space)) else {
            return false;
        };
        word.eq_ignore_ascii_case(b"set")
            && (space == 3 || matches!(bytes.get(space - 4), Some(b'\n' | b'\t' | b' ')))
    })
}

/// Strings that cannot be shell commands: no shell punctuation, error
/// messages built from format strings, `ABC12345:` error codes, no space
/// (outside `/bin/...` and `$(...)`), .NET generic names (`List`1`), and
/// expressions with comparison operators.
fn cannot_be_shell(s: &str) -> bool {
    // Quick byte-level check: shell commands typically contain key indicators
    // If none of these bytes are present, it's very unlikely to be a shell command
    let has_shell_indicators = s
        .as_bytes()
        .iter()
        .any(|&b| matches!(b, b' ' | b'/' | b'$' | b'|' | b'&' | b'>' | b';' | b'`'));
    if !has_shell_indicators {
        return true;
    }

    // Reject common error message patterns (not shell commands)
    // Format string placeholders, error codes, UI text markers
    if s.contains("{0}") || s.contains("{1}") || s.contains("%s") || s.contains("%d") {
        let is_error_message = SHELL_ERROR_PATTERNS.is_match(s);
        if is_error_message {
            return true;
        }
    }

    // Skip strings with error code patterns like "ABC12345:" or "TTF24041:"
    // (uppercase letters followed by digits and colon at start)
    if s.len() >= 6 {
        let chars: Vec<char> = s.chars().take(10).collect();
        let mut has_letters = false;
        let mut has_digits = false;
        let mut found_colon = false;
        for &c in &chars {
            if c == ':' {
                found_colon = true;
                break;
            }
            if c.is_ascii_uppercase() {
                has_letters = true;
            }
            if c.is_ascii_digit() {
                has_digits = true;
            }
        }
        if has_letters && has_digits && found_colon {
            return true;
        }
    }

    // Fast path: shell commands almost always contain a space
    // Exceptions: paths like /bin/sh, command substitution $(...)
    if memchr::memchr(b' ', s.as_bytes()).is_none()
        && !s.starts_with("/bin/")
        && !s.starts_with("$(")
    {
        return true;
    }

    // Skip if it looks like a .NET generic type (contains backtick followed by digit)
    // e.g., IEnumerable`1, Dictionary`2, etc.
    if s.contains('`') {
        // Check if it's a .NET generic pattern: Name`N where N is a digit
        let has_generic_pattern = s
            .chars()
            .zip(s.chars().skip(1))
            .any(|(a, b)| a == '`' && b.is_ascii_digit());
        if has_generic_pattern {
            return true;
        }
    }

    // Skip strings that look like code/programming expressions
    // These contain comparison operators that wouldn't appear in shell commands
    SHELL_COMPARISON_OPS.is_match(s)
}

/// Whether `s` has a `$(...)` substitution holding a command: something with
/// arguments, or a bare reconnaissance command, in mostly-ASCII alphanumeric
/// text rather than binary noise.
pub(super) fn substitution_runs_command(s: &str) -> bool {
    let Some(start) = s.find("$(") else {
        return false;
    };
    let Some(end) = s[start + 2..].find(')') else {
        return false;
    };
    let inner = &s[start + 2..start + 2 + end];
    let commands = ["whoami", "id", "pwd", "hostname", "uname"];
    let command = inner.contains(' ') || commands.iter().any(|c| inner.starts_with(c));
    let ascii = inner.bytes().filter(u8::is_ascii).count();
    let alnum = inner.bytes().filter(u8::is_ascii_alphanumeric).count();
    command && inner.len() >= 2 && ascii * 100 / inner.len() > 90 && alnum * 100 / inner.len() > 40
}

/// Check if a string looks like a shell command
pub(super) fn is_shell_command(s: &str) -> bool {
    let len = s.len();

    if len < 4 {
        return false;
    }

    // Shebang for shell interpreters is a strong indicator.
    // Only match actual shell interpreters, not #!/usr/bin/env ruby, python, etc.
    if s.starts_with("#!/bin/bash")
        || s.starts_with("#!/bin/sh")
        || s.starts_with("#!/bin/zsh")
        || s.starts_with("#!/bin/dash")
        || s.starts_with("#!/bin/ksh")
    {
        return true;
    }
    if let Some(after_env) = s.strip_prefix("#!/usr/bin/env ") {
        let interpreter = after_env.split_whitespace().next().unwrap_or("");
        if matches!(interpreter, "bash" | "sh" | "zsh" | "dash" | "ksh") {
            return true;
        }
        return false;
    }

    if cannot_be_shell(s) {
        return false;
    }

    // Shell operators and redirects
    // Note: " | " alone is not enough - UI strings often use | as a separator
    // e.g., "Click here | Don't show again" - must have actual shell context
    if SHELL_REDIRECTS.is_match(s) {
        return true;
    }

    // Pipe requires additional shell context (command-like words around it)
    if s.contains(" | ") {
        // Check if it looks like a shell pipeline (has command-like patterns)
        let has_shell_context = SHELL_PIPE_COMMANDS.is_match(s)
            || s.starts_with("ls ")
            || s.starts_with("find ")
            || s.starts_with("ps ");
        if has_shell_context {
            return true;
        }
    }

    // && requires shell context too - common in error messages
    if s.contains(" && ") {
        let has_shell_context = s.contains("cd ") || s.contains("mkdir ") || s.contains("rm ");
        if has_shell_context {
            return true;
        }
    }

    if substitution_runs_command(s) {
        return true;
    }

    // Backtick command substitution - must start with backtick and look like actual command
    // Skip documentation references like "see `go doc ...`" or inline code in error messages
    // Skip strings with escaped backticks (complicated to parse correctly)
    if s.starts_with('`')
        && !s.contains("\\`")
        && let Some(rest) = s.strip_prefix('`')
        && let Some(end) = rest.find('`')
    {
        let content = &rest[..end];
        // Must have command-like content and not look like a doc reference
        if !content.is_empty()
            && content.contains(' ')
            && !content.starts_with("go ")
            && !content.contains(" doc ")
        {
            // Must be mostly ASCII (>90%) - reject garbage with non-ASCII chars
            let ascii_count = content.bytes().filter(u8::is_ascii).count();
            let content_len = content.len();
            if content_len > 0 && ascii_count * 100 / content_len > 90 {
                return true;
            }
        }
    }

    // Common command prefixes with arguments (see SHELL_CMD_PREFIXES), each
    // wherever it occurs. One overlapping Aho-Corasick scan reports every
    // occurrence of every prefix. A search per prefix found the same ones,
    // but ran all 62 searches on any string holding one of them, and prose
    // and source lines do (`sh ` ends "push ", `cp ` ends "tcp "): that was
    // half of this function's time, 0.7% of the CPU of an APK scan.
    shell_prefix_occurrences(s).any(|(prefix, at)| command_at(s, prefix, at))
}

/// Every occurrence in `s` of one of `SHELL_CMD_PREFIXES`, with where it starts.
fn shell_prefix_occurrences(s: &str) -> impl Iterator<Item = (&'static str, usize)> + '_ {
    SHELL_CMD_PREFIX_AC
        .find_overlapping_iter(s)
        .filter_map(|found| {
            let prefix = SHELL_CMD_PREFIXES.get(found.pattern().as_usize())?;
            Some((*prefix, found.start()))
        })
}

/// Whether the command `prefix` at `at` in `s` is where a shell would run it.
fn command_at(s: &str, prefix: &str, at: usize) -> bool {
    // "service restart" is a command; "service provider" is prose.
    let verbs = ["start", "stop", "restart", "status", "enable", "disable"];
    in_command_position(&s[..at])
        && (prefix != "service " || verbs.iter().any(|v| s[at + prefix.len()..].starts_with(v)))
}

/// Whether a word after `before` is where a shell reads a command name: the
/// start, after a separator or substitution, or after a word that runs the
/// rest of the line (`sudo rm`). "the cat sat" puts `cat` mid-sentence.
fn in_command_position(before: &str) -> bool {
    const RUNNERS: &[&str] = &[
        "sudo", "exec", "nohup", "xargs", "env", "then", "do", "else",
    ];
    let before = before.trim_end_matches([' ', '\t']);
    before.is_empty()
        || before.ends_with([';', '|', '&', '\n', '\r', '(', '`', '{', '"', '\''])
        || RUNNERS.iter().any(|runner| {
            before.strip_suffix(runner).is_some_and(|head| {
                head.is_empty() || head.ends_with([' ', '\t', ';', '|', '&', '('])
            })
        })
}

#[cfg(test)]
mod applescript_tests {
    use super::{contains_ignore_ascii_case, has_set_word};

    /// The `set` probe as it was: the start of the string, then a search of
    /// all of it for each separator.
    fn set_word_by_searches(bytes: &[u8]) -> bool {
        bytes
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"set "))
            || contains_ignore_ascii_case(bytes, b"\nset ")
            || contains_ignore_ascii_case(bytes, b"\tset ")
            || contains_ignore_ascii_case(bytes, b" set ")
    }

    #[test]
    fn set_is_found_where_three_searches_found_it() {
        let pieces = [
            "", " ", "  ", "\n", "\t", "x", "set", "SET", "sEt", "set ", "Set\t", "reset ", "se",
            "t ", "é", "=",
        ];
        let mut found = 0;
        let mut cases = 0;
        for a in pieces {
            for b in pieces {
                for c in pieces {
                    for d in pieces {
                        let s = format!("{a}{b}{c}{d}");
                        let want = set_word_by_searches(s.as_bytes());
                        assert_eq!(has_set_word(s.as_bytes()), want, "{s:?}");
                        found += usize::from(want);
                        cases += 1;
                    }
                }
            }
        }
        assert!(found > 1000 && found < cases - 1000, "{found} of {cases}");
    }
}

#[cfg(test)]
mod shell_prefix_tests {
    use super::{SHELL_CMD_PREFIXES, command_at, is_shell_command, shell_prefix_occurrences};

    /// The prefix probe as it was before one overlapping scan replaced it: a
    /// search for each prefix in turn.
    fn probe_prefix_by_prefix(s: &str) -> bool {
        SHELL_CMD_PREFIXES.iter().any(|&prefix| {
            s.match_indices(prefix)
                .any(|(at, _)| command_at(s, prefix, at))
        })
    }

    fn probe(s: &str) -> bool {
        shell_prefix_occurrences(s).any(|(prefix, at)| command_at(s, prefix, at))
    }

    /// `match_indices` skips an occurrence that overlaps the one before it;
    /// the overlapping scan does not. No prefix can overlap itself (none has
    /// a proper suffix that is also its prefix), so the two see the same
    /// occurrences. A new prefix that could must not be added unnoticed.
    #[test]
    fn no_prefix_overlaps_itself() {
        for prefix in SHELL_CMD_PREFIXES {
            for border in 1..prefix.len() {
                assert!(
                    !prefix.ends_with(&prefix[..border]),
                    "{prefix:?} overlaps itself by {border}"
                );
            }
        }
    }

    #[test]
    fn one_scan_finds_what_a_search_per_prefix_did() {
        let words = [
            "", " ", "; ", "| ", "&& ", "sudo ", "then ", "the ", "push ", "x", "\"", "(", "\n",
            "start", "status", "provider", "-c", "/tmp/a", "tcp ", "ssh ", "ééé ",
        ];
        let mut cases = 0;
        let mut commands = 0;
        for before in words {
            for prefix in SHELL_CMD_PREFIXES {
                for after in words {
                    for tail in ["", "sh ", "rm -rf /", "service stop"] {
                        let s = format!("{before}{prefix}{after}{tail}");
                        assert_eq!(probe(&s), probe_prefix_by_prefix(&s), "{s:?}");
                        cases += 1;
                        commands += usize::from(is_shell_command(&s));
                    }
                }
            }
        }
        assert!(
            commands > cases / 10,
            "{commands} commands in {cases} cases"
        );
        assert!(commands < cases, "every case is a command");
    }
}

#[cfg(test)]
mod python_oneliner_tests {
    use super::is_python_code;

    /// Obfuscated `python -c` one-liner bodies must classify as Python so the
    /// embedded-code detector re-analyzes them and Python rules run.
    #[test]
    fn obfuscated_python_oneliners_are_python() {
        for s in [
            "getattr(__import__('os'), 'sy'+'stem')('bun install bad-pkg')",
            "eval('__import__(\\'os\\').system(\\'bun install bad-pkg\\')')",
            "(o:=__import__('os')).system('bun install bad-pkg')",
            "(lambda o: o.system('bun install bad-pkg'))(__import__('os'))",
            "import subprocess; subprocess.run('bun install bad-pkg', shell=True)",
            "exec(__import__('base64').b64decode('aW1wb3J0IG9z'))",
            "import os; os.system('gkp-dab llatsni nub'[::-1])",
        ] {
            assert!(is_python_code(s), "should classify as Python: {s}");
        }
    }

    /// Guard against over-classifying non-Python strings.
    #[test]
    fn non_python_strings_are_not_python() {
        for s in [
            "the quick brown fox jumps over the lazy dog today",
            "https://example.com/path/to/resource?query=value",
            "SELECT * FROM users WHERE id = 1 AND name = 'bob'",
            "<script>\n  let count = 0;\n</script>\n<button class=\"primary\" onclick={() => count += 1}>Click</button>",
        ] {
            assert!(!is_python_code(s), "should NOT classify as Python: {s}");
        }
    }
}
