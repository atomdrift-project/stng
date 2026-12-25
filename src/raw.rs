//! Raw string scanning for binaries without structure information.

use crate::binary::RangeSet;
use crate::classifier;
use crate::types::{ExtractedString, StringKind, StringMethod};
use memchr::memchr;
use std::collections::HashSet;
use std::ops::Range;

pub(crate) fn extract_raw_strings(
    data: &[u8],
    min_length: usize,
    segment_names: &[String],
    skip_ranges: &[Range<usize>],
) -> Vec<ExtractedString> {
    scan_raw_strings(
        data,
        PrintableRunContext {
            min_length,
            segment_names_set: &segment_names.iter().map(String::as_str).collect(),
            skip_ranges: &RangeSet::new(skip_ranges.iter().cloned()),
        },
    )
}

/// [`extract_raw_strings`] with the lookup sets already built, for a caller
/// that scans many pieces of one file: the names are the file's to choose,
/// and rebuilding their set for every section is quadratic in sections.
pub(crate) fn scan_raw_strings<'d>(
    data: &'d [u8],
    context: PrintableRunContext<'_>,
) -> Vec<ExtractedString> {
    let PrintableRunContext {
        min_length,
        skip_ranges,
        ..
    } = context;
    // Strategy 1: null-terminated strings.
    let null_terminated = |strings: &mut Vec<ExtractedString>, seen: &mut HashSet<&'d str>| {
        let mut batch = Batch::new(context, false, None, strings, seen);
        for run in null_terminated_runs(data, min_length) {
            if !skip_ranges.contains(run.start) {
                batch.offer(run.start, &data[run]);
            }
        }
        batch.flush();
    };

    // Strategy 2 (printable runs, like traditional `strings`) catches strings
    // that aren't null-terminated (common in JPEG, PDF). Strategy 1 wins
    // ties, so Strategy 2 contributes only values Strategy 1 did not find.
    if !crate::par::splits(data.len()) {
        // Too small to split, so Strategy 2 runs second and can see what
        // Strategy 1 kept. It skips those values before classifying them:
        // every NUL-terminated string of a small binary is also a printable
        // run, which would otherwise be classified a second time only to be
        // dropped.
        let mut strings = Vec::new();
        let mut seen1 = HashSet::new();
        null_terminated(&mut strings, &mut seen1);
        printable_runs(
            data,
            context,
            Some(&seen1),
            &mut strings,
            &mut HashSet::new(),
        );
        return strings;
    }

    // The two strategies are independent full passes over `data`, so run
    // them concurrently, each with its own dedup set, and merge after.
    let ((mut strings, seen1), strings2) = rayon::join(
        || {
            let mut strings = Vec::new();
            let mut seen = HashSet::new();
            null_terminated(&mut strings, &mut seen);
            (strings, seen)
        },
        || {
            let mut strings = Vec::new();
            extract_printable_runs(data, context, &mut strings, &mut HashSet::new());
            strings
        },
    );

    // Merge: keep every Strategy 2 string whose value Strategy 1 didn't produce.
    strings.extend(
        strings2
            .into_iter()
            .filter(|s| !seen1.contains(s.value.as_str())),
    );

    strings
}

/// Each run of at least `min_length` printable bytes that a NUL ends, in
/// order: the printable bytes just before the NUL, back to the first byte
/// that is not one.
fn null_terminated_runs(data: &[u8], min_length: usize) -> impl Iterator<Item = Range<usize>> {
    let mut next = 0;
    std::iter::from_fn(move || {
        loop {
            let null = next + memchr(0, data.get(next..)?)?;
            let printable = |b: &&u8| b.is_ascii_graphic() || b.is_ascii_whitespace();
            let run = data[next..null].iter().rev().take_while(printable).count();
            next = null + 1;
            // A binary's zeros come in runs, a quarter of its bytes, and no
            // run ends at a zero that follows a zero: step over them, where
            // a search for each cost more than the rest of the pass. (An
            // empty run is one when no length is asked for.)
            if min_length > 0 {
                next += data[next..].iter().take_while(|&&b| b == 0).count();
            }
            if run >= min_length {
                return Some(null - run..null);
            }
        }
    })
}

/// Extract strings by scanning for runs of printable ASCII characters.
/// This mimics the behavior of the traditional `strings` command.
#[derive(Clone, Copy)]
pub(crate) struct PrintableRunContext<'a> {
    pub(crate) min_length: usize,
    pub(crate) segment_names_set: &'a HashSet<&'a str>,
    /// Regions a higher-fidelity pass covers (Go and Rust string data,
    /// which a byte scan would merge into garbage).
    pub(crate) skip_ranges: &'a RangeSet,
}

/// Runs are processed in batches of this many so the intermediate
/// candidate vector stays bounded (~2 MB) regardless of how
/// string-dense the input is. Each batch is still large enough to keep
/// every core busy in the parallel classify stage.
const RUN_BATCH: usize = 1 << 16;

pub(crate) fn extract_printable_runs<'d>(
    data: &'d [u8],
    context: PrintableRunContext<'_>,
    strings: &mut Vec<ExtractedString>,
    seen: &mut HashSet<&'d str>,
) {
    printable_runs(data, context, None, strings, seen);
}

/// [`extract_printable_runs`], leaving out the values in `claimed`: those a
/// pass that takes precedence already kept.
fn printable_runs<'d>(
    data: &'d [u8],
    context: PrintableRunContext<'_>,
    claimed: Option<&HashSet<&'d str>>,
    strings: &mut Vec<ExtractedString>,
    seen: &mut HashSet<&'d str>,
) {
    let mut batch = Batch::new(context, true, claimed, strings, seen);
    let mut run_start: Option<usize> = None;

    for (i, &b) in data.iter().enumerate() {
        let is_printable = b.is_ascii_graphic() || matches!(b, b' ' | b'\t');

        if is_printable {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(start) = run_start {
            if i - start >= context.min_length && !context.skip_ranges.contains(start) {
                batch.offer(start, &data[start..i]);
            }
            run_start = None;
        }
    }

    if let Some(start) = run_start
        && data.len() - start >= context.min_length
        && !context.skip_ranges.contains(start)
    {
        batch.offer(start, &data[start..]);
    }

    batch.flush();
}

/// A run that is a string worth classifying: its trimmed text, where that
/// starts in the data, and whether the run began the data.
struct Candidate<'d> {
    text: &'d str,
    offset: usize,
    at_start: bool,
}

/// The runs of one strategy, deduplicated by value as they are offered (the
/// first occurrence wins) and classified a batch at a time.
///
/// Deduplicating comes first because classifying is the expensive step and
/// a file repeats itself (`}`, `return nil`, licence headers): classifying
/// every run before dropping the repeats was 4.4% of the CPU of a scan of an
/// APK with 10,000 members, most of them source files.
struct Batch<'a, 'd> {
    context: PrintableRunContext<'a>,
    /// Clear the `ShellCmd` kind of a shebang at offset 0 (the file's
    /// interpreter declaration, not an embedded shell command); only the
    /// printable-run strategy applies that rule.
    demote_shebang: bool,
    /// Values a pass that takes precedence already kept.
    claimed: Option<&'a HashSet<&'d str>>,
    strings: &'a mut Vec<ExtractedString>,
    seen: &'a mut HashSet<&'d str>,
    pending: Vec<Candidate<'d>>,
}

impl<'a, 'd> Batch<'a, 'd> {
    fn new(
        context: PrintableRunContext<'a>,
        demote_shebang: bool,
        claimed: Option<&'a HashSet<&'d str>>,
        strings: &'a mut Vec<ExtractedString>,
        seen: &'a mut HashSet<&'d str>,
    ) -> Self {
        Self {
            context,
            demote_shebang,
            claimed,
            strings,
            seen,
            pending: Vec::new(),
        }
    }

    /// Take the run at `start` if its trimmed text is long enough and new.
    fn offer(&mut self, start: usize, run: &'d [u8]) {
        let Ok(s) = std::str::from_utf8(run) else {
            return;
        };
        let text = s.trim();
        if text.len() < self.context.min_length
            || self.claimed.is_some_and(|claimed| claimed.contains(text))
            || !self.seen.insert(text)
        {
            return;
        }
        // Exactly the trimmed value's bytes: decoders that find a token
        // inside the value add its position to this offset.
        let lead = s.len() - s.trim_start().len();
        self.pending.push(Candidate {
            text,
            offset: start + lead,
            at_start: start == 0,
        });
        if self.pending.len() >= RUN_BATCH {
            self.flush();
        }
    }

    /// Classify the pending candidates in parallel and append them, in the
    /// order they were offered.
    fn flush(&mut self) {
        use rayon::prelude::*;
        let Self {
            context,
            demote_shebang,
            ..
        } = *self;
        let classify = |candidate: Candidate<'_>| {
            let Candidate {
                text,
                offset,
                at_start,
            } = candidate;
            let mut kind = if context.segment_names_set.contains(text) {
                Some(StringKind::Section)
            } else {
                classifier::classify_string(text)
            };
            // Shebangs at offset 0 are the file's interpreter declaration,
            // not embedded shell commands.
            if demote_shebang
                && at_start
                && kind == Some(StringKind::ShellCmd)
                && text.starts_with("#!")
            {
                kind = None;
            }
            ExtractedString {
                value: text.to_string(),
                data_offset: offset as u64,
                data_len: 0,
                method: StringMethod::RawScan,
                kind,
                fragments: None,
            }
        };
        // A batch too small to split is classified where it stands: most
        // inputs are small files, and rayon's collect allocates a list of
        // vectors even when it runs on one thread.
        if self.pending.len() < 2 * crate::par::MIN_ITEMS_PER_JOB {
            self.strings.extend(self.pending.drain(..).map(classify));
        } else {
            self.strings.par_extend(
                self.pending
                    .par_drain(..)
                    .with_min_len(crate::par::MIN_ITEMS_PER_JOB)
                    .map(classify),
            );
        }
    }
}

/// Extract UTF-16LE wide strings from binary data.
///
/// Windows binaries commonly use UTF-16LE for strings (file paths, registry keys,
/// .NET strings, resource data), and .NET Native AOT does on every platform.
/// This scans for the characteristic pattern of ASCII bytes alternating with
/// null bytes, at any alignment: packed data puts strings at odd offsets too.
pub(crate) fn extract_wide_strings(
    data: &[u8],
    min_length: usize,
    segment_names: &[String],
    skip_ranges: &[Range<usize>],
) -> Vec<ExtractedString> {
    let segment_names_set: HashSet<&str> = segment_names.iter().map(String::as_str).collect();
    let skip_ranges = &RangeSet::new(skip_ranges.iter().cloned());
    let native_aot = segment_names
        .iter()
        .any(|name| matches!(name.as_str(), "__managedcode" | ".managed"));
    let mut strings = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // Need at least 4 bytes for a 2-char wide string
    if data.len() < 4 {
        return strings;
    }

    // Reusable buffer to avoid per-string allocation
    let mut code_units: Vec<u16> = Vec::with_capacity(256);

    let mut i = 0;
    for unit in wide_ascii_units(data) {
        // Skip positions we've already consumed
        if unit < i {
            continue;
        }

        // Walk backward to find the true start of this wide string run,
        // but never before the last consumed position.
        let mut start = unit;
        while start >= i + 2 {
            let prev_lo = data[start - 2];
            let prev_hi = data[start - 1];
            if prev_hi == 0 && is_valid_wide_char(u16::from(prev_lo)) {
                start -= 2;
            } else {
                break;
            }
        }

        if skip_ranges.contains(start) {
            continue;
        }

        // Collect UTF-16LE code units from start
        code_units.clear();
        let mut j = start;
        while j + 1 < data.len() {
            let code_unit = u16::from_le_bytes([data[j], data[j + 1]]);
            if code_unit == 0 {
                break;
            }
            if is_valid_wide_char(code_unit) {
                code_units.push(code_unit);
                j += 2;
            } else {
                break;
            }
        }
        if native_aot
            && let Some(&[last, command]) = data.get(j..j + 2)
            && (last.is_ascii_graphic() || last == b' ')
            && is_dehydrated_zero_fill(command)
        {
            code_units.push(u16::from(last));
            j += 1;
        }
        // Advance past this run (and null terminator if present)
        i = j;
        if j + 1 < data.len() && data[j] == 0 && data[j + 1] == 0 {
            i = j + 2;
        }

        if code_units.len() < min_length {
            continue;
        }
        // Compilers align UTF-16, so an odd offset is weaker evidence: tables of
        // small integers read there as a few ASCII letters among other scripts.
        if start % 2 == 1 {
            let ascii = code_units.iter().filter(|&&unit| unit < 0x80).count();
            if ascii * 2 < code_units.len() {
                continue;
            }
        }

        let decoded = String::from_utf16_lossy(&code_units);
        let trimmed = decoded.trim();

        if trimmed.len() < min_length || trimmed.is_empty() || seen.contains(trimmed) {
            continue;
        }

        let kind = if segment_names_set.contains(trimmed) {
            Some(StringKind::Section)
        } else {
            classifier::classify_string(trimmed)
        };

        seen.insert(trimmed.to_string());
        strings.push(ExtractedString {
            value: trimmed.to_string(),
            data_offset: start as u64,
            // Source extent is the UTF-16LE run `[start, j)` (~2× the decoded
            // value), excluding the NUL terminator.
            data_len: u32::try_from(j - start).unwrap_or(u32::MAX),
            method: StringMethod::WideString,
            kind,
            fragments: None,
        });
    }

    strings
}

/// Offsets of every printable ASCII byte followed by a zero: the UTF-16LE code
/// units a wide string is recognized by.
///
/// Binaries are full of zeros and nearly free of these, so whole blocks are
/// ruled out first, in a loop without branches that compiles to vector code.
fn wide_ascii_units(data: &[u8]) -> impl Iterator<Item = usize> + '_ {
    const BLOCK: usize = 64;
    let is_unit = |(&lo, &hi): (&u8, &u8)| {
        (hi == 0) & (matches!(lo, b' '..=b'~') | matches!(lo, b'\t' | b'\n' | b'\r'))
    };
    let highs = data.get(1..).unwrap_or_default();
    data.chunks(BLOCK)
        .zip(highs.chunks(BLOCK))
        .enumerate()
        .filter(move |(_, (lows, highs))| {
            lows.iter()
                .zip(*highs)
                .fold(false, |any, pair| any | is_unit(pair))
        })
        .flat_map(move |(block, (lows, highs))| {
            lows.iter()
                .zip(highs)
                .enumerate()
                .filter(move |&(_, pair)| is_unit(pair))
                .map(move |(at, _)| block * BLOCK + at)
        })
}

/// Whether `command` is a zero fill long enough to end a string in .NET Native
/// AOT's dehydrated data.
///
/// That format stores literal bytes between one-byte commands: the operation in
/// the low three bits (1 fills zeros), its length above them. A string's closing
/// zeros (its last character's high byte and the terminator, three at least)
/// become one such command, right after that character's low byte.
const fn is_dehydrated_zero_fill(command: u8) -> bool {
    command & 0b111 == 1 && command >> 3 >= 3
}

/// Check if a UTF-16 code unit represents a valid printable character.
#[inline]
#[expect(clippy::match_same_arms, reason = "one arm per Unicode block")]
fn is_valid_wide_char(code_unit: u16) -> bool {
    match code_unit {
        // ASCII printable range (space through tilde) plus tab, newline, carriage return
        0x0009 | 0x000A | 0x000D | 0x0020..=0x007E => true,
        // Latin-1 Supplement (common accented characters)
        0x00A0..=0x00FF => true,
        // Latin Extended-A and B (European languages)
        0x0100..=0x024F => true,
        // Greek and Coptic
        0x0370..=0x03FF => true,
        // Cyrillic
        0x0400..=0x04FF => true,
        // CJK ranges would add too much noise, skip them
        // General punctuation
        0x2000..=0x206F => true,
        // Currency symbols
        0x20A0..=0x20CF => true,
        // Arrows, math operators, etc. - skip as they add noise
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The runs as they read: the bytes between each NUL and the one before
    /// it, and the printable bytes they end with.
    fn runs_null_by_null(data: &[u8], min_length: usize) -> Vec<Range<usize>> {
        let mut runs = Vec::new();
        let mut prev_end = 0;
        for null in memchr::memchr_iter(0, data) {
            let chunk = &data[prev_end..null];
            prev_end = null + 1;
            let run = chunk
                .iter()
                .rev()
                .take_while(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
                .count();
            if chunk.len() >= min_length && run >= min_length {
                runs.push(null - run..null);
            }
        }
        runs
    }

    #[test]
    fn runs_that_a_nul_ends_are_found_as_reading_every_nul_would() {
        let mut seed = 7_u64;
        let mut byte = |alphabet: &[u8]| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            alphabet[(seed >> 33) as usize % alphabet.len()]
        };
        let mut found = 0;
        for alphabet in [
            &b"\0\0\0ab \n\x01"[..],
            b"\0abcdefgh\t\xff",
            b"abc",
            b"\0",
            b"\0\0a",
        ] {
            for len in [0, 1, 2, 9, 400] {
                let data: Vec<u8> = (0..len).map(|_| byte(alphabet)).collect();
                for min_length in 0..6 {
                    let want = runs_null_by_null(&data, min_length);
                    let got: Vec<_> = null_terminated_runs(&data, min_length).collect();
                    assert_eq!(got, want, "{min_length} in {}", data.escape_ascii());
                    found += want.len();
                }
            }
        }
        assert!(found > 500, "only {found} runs");
    }

    /// A UTF-16LE wide string records its *source* extent in `data_len`, which is
    /// ~2× the decoded value's byte length — the documented headline case.
    #[test]
    fn wide_string_data_len_is_source_extent() {
        // "Hello" UTF-16LE followed by a NUL terminator.
        let data = b"H\0e\0l\0l\0o\0\0\0";
        let out = extract_wide_strings(data, 4, &[], &[]);

        assert_eq!(out.len(), 1, "expected exactly one wide string");
        let s = &out[0];
        assert_eq!(s.value, "Hello");
        assert_eq!(s.data_offset, 0);
        assert_eq!(
            s.data_len as usize,
            2 * s.value.len(),
            "wide data_len must be the encoded extent, not the decoded length"
        );
        // The NUL terminator is excluded from the recorded span.
        assert_eq!(s.source_spans().collect::<Vec<_>>(), vec![(0, 10)]);
    }

    /// Packed formats align nothing, so one file holds runs at odd and even
    /// offsets.
    #[test]
    fn wide_strings_are_found_at_any_alignment() {
        let data = b"\x01H\0e\0l\0l\0o\0\0\0\x07w\0o\0r\0l\0d\0\0\0";
        let found: Vec<_> = extract_wide_strings(data, 4, &[], &[])
            .into_iter()
            .map(|s| (s.value, s.data_offset))
            .collect();
        assert_eq!(found, [("Hello".to_string(), 1), ("world".to_string(), 14)]);
    }

    /// The block filter loses nothing at block edges or at the end of input.
    #[test]
    fn wide_ascii_units_cover_every_offset() {
        for len in 0..200 {
            for at in 0..len {
                let mut data = vec![0xFF; len];
                data[at] = b'A';
                if at + 1 < len {
                    data[at + 1] = 0;
                }
                let expected: &[usize] = if at + 1 < len { &[at] } else { &[] };
                assert_eq!(wide_ascii_units(&data).collect::<Vec<_>>(), expected);
            }
        }
    }

    /// A table of small 16-bit integers reads as mixed scripts. Taken at an odd
    /// offset it is noise; aligned, the same text stands.
    #[test]
    fn misaligned_wide_strings_must_be_mostly_ascii() {
        let table: Vec<u8> = "P\u{100}\u{204}\u{405}\u{103}\u{150}"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .chain([0, 0])
            .collect();
        assert_eq!(extract_wide_strings(&table, 4, &[], &[]).len(), 1);
        let misaligned = [&[1], table.as_slice()].concat();
        assert!(extract_wide_strings(&misaligned, 4, &[], &[]).is_empty());
    }

    /// Native AOT's zero-fill command replaces the last character's high byte.
    /// Only a file with a Native AOT code section is read that way, and only a
    /// command that could hold the terminator.
    #[test]
    fn native_aot_zero_fill_ends_a_wide_string() {
        let scan = |data: &[u8], section: &str| -> Vec<(String, u32)> {
            extract_wide_strings(data, 4, &[section.to_string()], &[])
                .into_iter()
                .map(|s| (s.value, s.data_len))
                .collect()
        };
        // Zero fill of five bytes: 5 << 3 | 1.
        let filled = b"/\0b\0a\0s\0h\x29\x05";
        for section in ["__managedcode", ".managed"] {
            assert_eq!(scan(filled, section), [("/bash".to_string(), 9)]);
        }
        assert_eq!(scan(filled, "__text"), [("/bas".to_string(), 8)]);
        // A two-byte fill cannot close a string; 0x2A is another operation.
        for command in [0x11, 0x2A] {
            let mut other = filled.to_vec();
            other[9] = command;
            assert_eq!(
                scan(&other, "__managedcode"),
                [("/bas".to_string(), 8)],
                "{command:#x}"
            );
        }
    }

    /// A raw ASCII run is located at its trimmed value's own bytes, so a
    /// position inside the value maps straight to the file.
    #[test]
    fn raw_run_span_is_the_trimmed_value() {
        let empty: HashSet<&str> = HashSet::new();
        let ctx = PrintableRunContext {
            min_length: 4,
            segment_names_set: &empty,
            skip_ranges: &RangeSet::default(),
        };
        let mut strings = Vec::new();
        let mut seen = HashSet::new();
        // A 9-byte printable run "  hello  " terminated by a NUL.
        extract_printable_runs(b"  hello  \0", ctx, &mut strings, &mut seen);

        assert_eq!(strings.len(), 1);
        let s = &strings[0];
        assert_eq!(s.value, "hello");
        assert_eq!(s.source_spans().collect::<Vec<_>>(), vec![(2, 5)]);
    }
}
