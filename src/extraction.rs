//! String extraction utilities.
//!
//! Functions for finding and extracting strings from binary data using
//! pointer+length structures.

use crate::types::{BinaryInfo, ExtractedString, StringKind, StringMethod, StringStruct};
use rayon::prelude::*;
use std::collections::BTreeMap;

/// The parts of each section that a `{ptr, len}` scan has not already covered,
/// in section order, as `(address, bytes)` ready for
/// [`find_string_structures`]. Sections are `(address, file offset, bytes)`.
///
/// A pair is read at every pointer-size step from a section's start, and what
/// it yields depends only on the bytes there, so two sections that cover one
/// file position read the same pair. Headers can declare the same bytes
/// thousands of times: scanning each copy again cost gigabytes of duplicate
/// pairs. Positions are tracked per phase (offset modulo the step), so a
/// section is never scanned at an alignment other than its own, and the first
/// section to reach a position still reads it first.
pub(crate) fn uncovered_pair_ranges<'a>(
    sections: impl IntoIterator<Item = (u64, usize, &'a [u8])>,
    info: &BinaryInfo,
) -> Vec<(u64, &'a [u8])> {
    let step = info.ptr_size.max(1);
    let pair = 2 * step;
    // Per phase: scanned pair positions as disjoint `first -> last` intervals.
    let mut covered: Vec<BTreeMap<usize, usize>> = vec![BTreeMap::new(); step];
    let mut out = Vec::new();
    for (addr, start, bytes) in sections {
        if bytes.len() < pair {
            continue;
        }
        let first = start;
        let Some(last) = start.checked_add((bytes.len() - pair) / step * step) else {
            continue;
        };
        let map = &mut covered[start % step];
        let before = map
            .range(..first)
            .next_back()
            .filter(|&(_, &end)| end >= first)
            .map(|(&s, &e)| (s, e));
        let overlapping: Vec<(usize, usize)> = before
            .into_iter()
            .chain(map.range(first..=last).map(|(&s, &e)| (s, e)))
            .collect();
        let mut pos = first;
        let mut gaps = Vec::new();
        for &(s, e) in &overlapping {
            if s > pos {
                gaps.push((pos, s - step));
            }
            pos = pos.max(e.saturating_add(step));
        }
        if pos <= last {
            gaps.push((pos, last));
        }
        for (g0, g1) in gaps {
            out.push((
                addr.wrapping_add((g0 - start) as u64),
                &bytes[g0 - start..g1 - start + pair],
            ));
        }
        let mut merged = (first, last);
        for (s, e) in overlapping {
            map.remove(&s);
            merged = (merged.0.min(s), merged.1.max(e));
        }
        map.insert(merged.0, merged.1);
    }
    out
}

/// Strings in `target` that a `{ptr, len}` pair in `sections` points at, at
/// least `min_length` bytes long. Sections are `(address, file offset,
/// bytes)`; bytes several sections share are scanned once.
pub(crate) fn pair_strings<'a>(
    sections: impl IntoIterator<Item = (u64, usize, &'a [u8])>,
    (target_addr, target): (u64, &[u8]),
    info: &BinaryInfo,
    min_length: usize,
) -> Vec<ExtractedString> {
    let ranges = uncovered_pair_ranges(sections, info);
    let bytes = ranges.iter().map(|(_, data)| data.len()).sum();
    let structs: Vec<StringStruct> = ranges
        .par_iter()
        .with_min_len(crate::par::job_len(ranges.len(), bytes))
        // Each range's finds are appended on the thread that found them.
        // `flat_map` would drain every one of those lists as a parallel
        // iterator of its own: thousands of joins over a few bytes each, any
        // of which can leave this pass waiting on a thread that picked up a
        // second-long job while it waited (a 148 MB Go binary's strings were
        // held up for 0.9 s this way).
        .flat_map_iter(|(addr, data)| {
            find_string_structures(data, *addr, target_addr, target.len() as u64, info)
        })
        .collect();
    let mut strings =
        extract_from_structures(target, target_addr, &structs, crate::classify_string);
    strings.retain(|s| s.value.len() >= min_length);
    strings
}

/// Find pointer+length structures that point into a data blob.
///
/// This scans section data looking for consecutive pointer+length pairs
/// where the pointer falls within the target blob's address range.
///
/// # Arguments
///
/// * `section_data` - Raw bytes of the section to scan
/// * `section_addr` - Virtual address of the section
/// * `blob_addr` - Virtual address of the target data blob
/// * `blob_size` - Size of the target data blob in bytes
/// * `info` - Binary architecture information
///
/// # Returns
///
/// A vector of string structures found, each representing a potential string reference.
pub(crate) fn find_string_structures(
    section_data: &[u8],
    section_addr: u64,
    blob_addr: u64,
    blob_size: u64,
    info: &BinaryInfo,
) -> Vec<StringStruct> {
    // Fast path for 64-bit little-endian (most common case)
    if info.is_64bit && info.is_little_endian {
        return find_string_structures_64le(section_data, section_addr, blob_addr, blob_size);
    }

    // Generic path for other architectures
    find_string_structures_generic(section_data, section_addr, blob_addr, blob_size, info)
}

/// Specialized fast path for 64-bit little-endian (no runtime checks in loop)
#[inline]
fn find_string_structures_64le(
    section_data: &[u8],
    section_addr: u64,
    blob_addr: u64,
    blob_size: u64,
) -> Vec<StringStruct> {
    let mut structs = Vec::new();
    let blob_end = blob_addr.saturating_add(blob_size);

    if section_data.len() < 16 {
        return structs;
    }

    let mut i = 0;
    let end = section_data.len() - 15;

    while i < end {
        // Direct LE reads without runtime endianness checks
        // Loop ensures we have 16 bytes available (end = len - 15)
        let Some(ptr) = section_data
            .get(i..i + 8)
            .and_then(|s| s.try_into().ok())
            .map(u64::from_le_bytes)
        else {
            i += 8;
            continue;
        };
        let Some(len) = section_data
            .get(i + 8..i + 16)
            .and_then(|s| s.try_into().ok())
            .map(u64::from_le_bytes)
        else {
            i += 8;
            continue;
        };

        if ptr >= blob_addr
            && ptr < blob_end
            && len > 0
            && len < 1024 * 1024
            && ptr.checked_add(len).is_some_and(|end| end <= blob_end)
        {
            structs.push(StringStruct {
                struct_offset: section_addr.wrapping_add(i as u64),
                ptr,
                len,
            });
        }
        i += 8;
    }

    structs
}

/// Generic path for non-64-bit-LE architectures
fn find_string_structures_generic(
    section_data: &[u8],
    section_addr: u64,
    blob_addr: u64,
    blob_size: u64,
    info: &BinaryInfo,
) -> Vec<StringStruct> {
    let mut structs = Vec::new();
    let struct_size = info.ptr_size * 2;

    if section_data.len() < struct_size {
        return structs;
    }

    for i in (0..=section_data.len() - struct_size).step_by(info.ptr_size) {
        // Loop ensures we have struct_size bytes available at position i
        let (ptr, len) = if info.is_64bit {
            let Some(ptr) = section_data
                .get(i..i + 8)
                .and_then(|s| s.try_into().ok())
                .map(u64::from_be_bytes)
            else {
                continue;
            };
            let Some(len) = section_data
                .get(i + 8..i + 16)
                .and_then(|s| s.try_into().ok())
                .map(u64::from_be_bytes)
            else {
                continue;
            };
            (ptr, len)
        } else if info.is_little_endian {
            let Some(ptr) = section_data
                .get(i..i + 4)
                .and_then(|s| s.try_into().ok())
                .map(u32::from_le_bytes)
                .map(u64::from)
            else {
                continue;
            };
            let Some(len) = section_data
                .get(i + 4..i + 8)
                .and_then(|s| s.try_into().ok())
                .map(u32::from_le_bytes)
                .map(u64::from)
            else {
                continue;
            };
            (ptr, len)
        } else {
            let Some(ptr) = section_data
                .get(i..i + 4)
                .and_then(|s| s.try_into().ok())
                .map(u32::from_be_bytes)
                .map(u64::from)
            else {
                continue;
            };
            let Some(len) = section_data
                .get(i + 4..i + 8)
                .and_then(|s| s.try_into().ok())
                .map(u32::from_be_bytes)
                .map(u64::from)
            else {
                continue;
            };
            (ptr, len)
        };

        if ptr >= blob_addr
            && ptr < blob_addr.saturating_add(blob_size)
            && len > 0
            && len < 1024 * 1024 // Max 1MB string
            && ptr
                .checked_add(len)
                .is_some_and(|end| end <= blob_addr.saturating_add(blob_size))
        {
            structs.push(StringStruct {
                struct_offset: section_addr.wrapping_add(i as u64),
                ptr,
                len,
            });
        }
    }

    structs
}

/// Extract strings from a data blob using string structures as boundaries.
///
/// Uses the pointer and length information from string structures to precisely
/// extract string data, avoiding concatenation issues common in packed string sections.
///
/// # Arguments
///
/// * `blob` - Raw bytes of the data blob containing string data
/// * `blob_addr` - Virtual address of the blob
/// * `structs` - String structures pointing into the blob
/// * `classify_fn` - Function to classify each extracted string
///
/// # Type Parameters
///
/// * `F` - Closure that takes a string slice and returns its `StringKind`
///
/// # Returns
///
/// A vector of extracted strings with metadata.
pub(crate) fn extract_from_structures<F>(
    blob: &[u8],
    blob_addr: u64,
    structs: &[StringStruct],
    classify_fn: F,
) -> Vec<ExtractedString>
where
    F: Fn(&str) -> Option<StringKind> + Sync,
{
    structs
        .par_iter()
        .with_min_len(crate::par::MIN_ITEMS_PER_JOB)
        .filter_map(|s| {
            if s.ptr < blob_addr {
                return None;
            }

            let offset = usize::try_from(s.ptr - blob_addr).ok()?;
            let end = offset.checked_add(usize::try_from(s.len).ok()?)?;

            if end > blob.len() {
                return None;
            }

            let bytes = &blob[offset..end];

            // A structure spanning a NUL is a byte slice of C strings (Go's
            // file table is one), not a string; the raw scan and the
            // pclntab report its pieces. Asked first: a pointer and a
            // length that only look like a string header often span
            // megabytes, where the search stops at the first NUL and the
            // count below reads every byte. In a 148 MB Go binary the count
            // was 3.4 CPU-seconds, 4% of the whole scan.
            if memchr::memchr(0, bytes).is_some() {
                return None;
            }

            // Fast ASCII printability check before UTF-8 validation
            let printable_count = bytes
                .iter()
                .filter(|&&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
                .count();

            if printable_count * 2 < bytes.len() {
                return None;
            }
            let string = std::str::from_utf8(bytes).ok()?;
            let trimmed = string.trim();
            if trimmed.is_empty() {
                return None;
            }
            Some(ExtractedString {
                value: trimmed.to_string(),
                data_offset: s.ptr,
                method: StringMethod::Structure,
                kind: classify_fn(trimmed),
                ..Default::default()
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_64bit_le_header_at_section_offset() {
        let info = BinaryInfo::from_elf(true, true);

        // Create section with one valid string structure
        // ptr = 0x1000, len = 5
        let mut section_data = vec![0u8; 32];
        section_data[0..8].copy_from_slice(&0x1000u64.to_le_bytes());
        section_data[8..16].copy_from_slice(&5u64.to_le_bytes());

        let structs = find_string_structures(
            &section_data,
            0x2000, // section_addr
            0x1000, // blob_addr
            0x100,  // blob_size
            &info,
        );

        assert_eq!(structs.len(), 1);
        assert_eq!(structs[0].ptr, 0x1000);
        assert_eq!(structs[0].len, 5);
        assert_eq!(structs[0].struct_offset, 0x2000);
    }

    #[test]
    fn finds_nothing_in_empty_section() {
        let info = BinaryInfo::from_elf(true, true);
        let structs = find_string_structures(&[], 0x2000, 0x1000, 0x100, &info);
        assert!(structs.is_empty());
    }

    #[test]
    fn finds_nothing_in_section_shorter_than_header() {
        let info = BinaryInfo::from_elf(true, true);
        let section_data = vec![0u8; 8]; // Only 8 bytes, need 16 for struct
        let structs = find_string_structures(&section_data, 0x2000, 0x1000, 0x100, &info);
        assert!(structs.is_empty());
    }

    #[test]
    fn finds_32bit_le_header() {
        let info = BinaryInfo::from_elf(false, true);

        let mut section_data = vec![0u8; 16];
        section_data[0..4].copy_from_slice(&0x1000u32.to_le_bytes());
        section_data[4..8].copy_from_slice(&5u32.to_le_bytes());

        let structs = find_string_structures(&section_data, 0x2000, 0x1000, 0x100, &info);

        assert_eq!(structs.len(), 1);
        assert_eq!(structs[0].ptr, 0x1000);
        assert_eq!(structs[0].len, 5);
    }

    #[test]
    fn finds_64bit_be_header() {
        let info = BinaryInfo::from_elf(true, false);

        let mut section_data = vec![0u8; 32];
        section_data[0..8].copy_from_slice(&0x1000u64.to_be_bytes());
        section_data[8..16].copy_from_slice(&5u64.to_be_bytes());

        let structs = find_string_structures(&section_data, 0x2000, 0x1000, 0x100, &info);

        assert_eq!(structs.len(), 1);
        assert_eq!(structs[0].ptr, 0x1000);
        assert_eq!(structs[0].len, 5);
    }

    #[test]
    fn finds_32bit_be_header() {
        let info = BinaryInfo::from_elf(false, false);

        let mut section_data = vec![0u8; 16];
        section_data[0..4].copy_from_slice(&0x1000u32.to_be_bytes());
        section_data[4..8].copy_from_slice(&5u32.to_be_bytes());

        let structs = find_string_structures(&section_data, 0x2000, 0x1000, 0x100, &info);

        assert_eq!(structs.len(), 1);
    }

    #[test]
    fn reads_each_struct_as_structure_string() {
        let blob = b"HelloWorld";
        let structs = vec![
            StringStruct {
                struct_offset: 0,
                ptr: 0x1000,
                len: 5,
            },
            StringStruct {
                struct_offset: 16,
                ptr: 0x1005,
                len: 5,
            },
        ];

        let strings = extract_from_structures(blob, 0x1000, &structs, |_| None);

        assert_eq!(strings.len(), 2);
        assert_eq!(strings[0].value, "Hello");
        assert_eq!(strings[1].value, "World");
        assert_eq!(strings[0].method, StringMethod::Structure);
    }

    #[test]
    fn skips_invalid_utf8() {
        let blob = &[0xFF, 0xFE, 0xFD, 0xFC, 0xFB];
        let structs = vec![StringStruct {
            struct_offset: 0,
            ptr: 0x1000,
            len: 5,
        }];

        let strings = extract_from_structures(blob, 0x1000, &structs, |_| None);

        // Invalid UTF-8 should be skipped
        assert!(strings.is_empty());
    }

    #[test]
    fn skips_non_printable() {
        let blob = b"\x01\x02\x03\x04\x05";
        let structs = vec![StringStruct {
            struct_offset: 0,
            ptr: 0x1000,
            len: 5,
        }];

        let strings = extract_from_structures(blob, 0x1000, &structs, |_| None);

        // Mostly non-printable should be skipped
        assert!(strings.is_empty());
    }

    #[test]
    fn skips_pointer_outside_blob() {
        let blob = b"Hello";
        let structs = vec![StringStruct {
            struct_offset: 0,
            ptr: 0x5000, // Out of range
            len: 5,
        }];

        let strings = extract_from_structures(blob, 0x1000, &structs, |_| None);

        assert!(strings.is_empty());
    }

    #[test]
    fn skips_length_past_blob_end() {
        let blob = b"Hello";
        let structs = vec![StringStruct {
            struct_offset: 0,
            ptr: 0x1000,
            len: 100, // Longer than blob
        }];

        let strings = extract_from_structures(blob, 0x1000, &structs, |_| None);

        assert!(strings.is_empty());
    }

    #[test]
    fn keeps_single_in_range_string() {
        let blob = b"Hello";
        let structs = vec![StringStruct {
            struct_offset: 0,
            ptr: 0x1000,
            len: 5,
        }];

        let strings = extract_from_structures(blob, 0x1000, &structs, |_| None);

        assert_eq!(strings.len(), 1);
    }

    #[test]
    fn applies_classifier_kind() {
        let blob = b"/usr/bin";
        let structs = vec![StringStruct {
            struct_offset: 0,
            ptr: 0x1000,
            len: 8,
        }];

        let strings = extract_from_structures(blob, 0x1000, &structs, |s| {
            if s.starts_with('/') {
                Some(StringKind::Path)
            } else {
                None
            }
        });

        assert_eq!(strings.len(), 1);
        assert_eq!(strings[0].kind, Some(StringKind::Path));
    }

    #[test]
    fn pair_ranges_scan_each_position_once() {
        let info = BinaryInfo::from_elf(true, true);
        let data = vec![0u8; 256];
        let section =
            |start: usize, len: usize| (0x1000 + start as u64, start, &data[start..start + len]);

        // A repeated header adds nothing; a shifted one adds only its tail.
        let out = uncovered_pair_ranges([section(0, 64), section(0, 64), section(8, 64)], &info);
        let spans: Vec<(u64, usize)> = out.iter().map(|(a, b)| (*a, b.len())).collect();
        assert_eq!(spans, [(0x1000, 64), (0x1000 + 56, 16)]);

        // Another phase is never merged into this one's scan.
        let out = uncovered_pair_ranges([section(0, 64), section(4, 64)], &info);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].1.len(), 64);

        // A section spanning earlier ones reads only the gaps between them.
        let out = uncovered_pair_ranges([section(16, 32), section(96, 32), section(0, 160)], &info);
        let spans: Vec<(u64, usize)> = out.iter().map(|(a, b)| (*a - 0x1000, b.len())).collect();
        assert_eq!(spans, [(16, 32), (96, 32), (0, 24), (40, 64), (120, 40)]);
    }
}
