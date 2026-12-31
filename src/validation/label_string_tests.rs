use super::is_garbage;

/// Field-name labels ending in a colon must survive extraction.
///
/// `TracerPid:` is the literal an anti-debug check compares against when
/// parsing /proc/<pid>/status, so dropping it makes that behaviour
/// invisible in compiled binaries. It was observed missing from a real ELF
/// while its immediate neighbours (`/proc/self/status`, and a 5-character
/// `aeiou`) were both extracted, so neither length nor position explains
/// the loss — the trailing colon does, by adding one character-class run.
#[test]
fn colon_terminated_labels_are_not_garbage() {
    for s in [
        "TracerPid:",
        "Content-Length:",
        "Name:",
        "SigBlkd:",
        "VmRSS:",
        "Uid:",
    ] {
        assert!(!is_garbage(s), "label dropped: {s:?}");
    }
}

/// A scanf or printf format for a /proc/<pid>/status line has a tab after the
/// label. The tab is layout; other control characters are still noise.
#[test]
fn tab_separated_label_formats_are_not_garbage() {
    for s in ["TracerPid:\t%d", "VmRSS:\t%lu kB", "Uid:\t%u\t%u"] {
        assert!(!is_garbage(s), "format dropped: {s:?}");
    }
    for s in [
        "TracerPid:\x01%d",
        "a:\t%d",
        "hv8:\t}",
        "ib8:\t~",
        "Uid:\t%\u{2}",
    ] {
        assert!(is_garbage(s), "noise kept: {s:?}");
    }
}
