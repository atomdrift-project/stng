//! Mach-O: thin and universal binaries.

use super::{
    Scan, extend_unclaimed, extract_stack_strings_from_ranges, merge_imports, unclaimed_raw_strings,
};
use crate::binary::{
    self, RangeSet, collect_macho_section_info, macho_go_skip_ranges, macho_has_go_sections,
    macho_section_names,
};
use crate::go::{GoStringExtractor, pclntab_strings};
use crate::imports::extract_macho_imports;
use crate::layouts::Layouts;
use crate::raw::{
    PrintableRunContext, extract_raw_strings, extract_wide_strings, scan_raw_strings,
};
use crate::rust::RustStringExtractor;
use crate::types::dedup_by_value;
use crate::{
    ExtractOptions, ExtractedString, StringKind, StringMethod, entitlements, swift_small_strings,
    xor,
};
use goblin::Object;
use goblin::mach::{MachO, MultiArch};
use std::collections::HashSet;

/// Decoders that read one slice's own sections, given the slice's offset in
/// the file. Every slice of a universal binary gets them: an x86-first file
/// may carry ARM-only encodings.
fn slice_decoders(
    macho: &MachO<'_>,
    data: &[u8],
    slice_base: u64,
    min_length: usize,
) -> Vec<ExtractedString> {
    let passes = [
        (
            "heap XOR",
            xor::heap::extract_macho(macho, slice_base, min_length),
        ),
        (
            "pointer XOR",
            xor::pointer::extract_macho(macho, slice_base, min_length),
        ),
        (
            "Swift small strings",
            swift_small_strings::extract_macho(macho, slice_base, min_length),
        ),
        (
            "fmix XOR",
            xor::fmix::extract_macho(macho, slice_base, min_length),
        ),
        (
            "LCG XOR",
            xor::lcg::extract_macho_lcg_xor(macho, data, slice_base, min_length),
        ),
        (
            "XOR-encoded Mach-O",
            xor::lcg::extract_macho_xor_macho_strings(macho, data, slice_base, min_length),
        ),
        (
            "XOR replay",
            xor::replay::extract_macho(macho, data, slice_base, min_length),
        ),
    ];
    let mut strings = Vec::new();
    for (pass, found) in passes {
        if !found.is_empty() {
            tracing::debug!(slice_base, found = found.len(), "{pass}: recovered strings");
        }
        strings.extend(found);
    }
    strings
}

/// Append the section scan and the raw scan, each value once, skipping
/// values `strings` already holds: the section-tagged copy wins.
fn extend_with_section_scan(
    strings: &mut Vec<ExtractedString>,
    data: &[u8],
    min_length: usize,
    segments: &[String],
    section_info: &[binary::SectionInfo],
    packed_literals: bool,
) {
    let mut candidates = scan_macho_sections(data, min_length, segments, section_info);
    candidates.extend(extract_raw_strings(data, min_length, segments, &[]));
    if packed_literals {
        candidates = unclaimed_raw_strings(candidates, strings, min_length);
    }
    dedup_by_value(&mut candidates);
    extend_unclaimed(strings, candidates);
}

/// Strings from a thin (single-architecture) Mach-O.
pub(super) fn scan_thin<'d>(
    macho: &MachO<'_>,
    layouts: &Layouts<'_, 'd>,
    data: &'d [u8],
    opts: &ExtractOptions,
) -> Scan {
    let min_length = opts.min_length;
    let mut strings = Vec::new();
    let mut is_go_binary = false;
    let segments = macho_section_names(macho);
    let section_info = collect_macho_section_info(macho);
    // Go's packed string data, which byte scans would misread.
    let mut skip = Vec::new();
    // Thin binary: the slice is the whole file, so no slice base.
    strings.extend(slice_decoders(macho, data, 0, min_length));
    if macho_has_go_sections(macho) {
        is_go_binary = true;
        let extractor = GoStringExtractor::new(min_length);
        // Thin binary: the slice is the whole file, so no slice base.
        strings.extend(extractor.extract_macho(macho, 0));
        strings.extend(extract_macho_pclntab_strings(macho, data, 0, min_length));
        strings.extend(garble_literals(macho, data, 0, min_length));

        // Raw scan fallback for Go shared libraries / cgo binaries.
        // Skip raw-scanning the Go string-blob sections — strings there
        // are packed back-to-back without null terminators, so a raw
        // scan emits the entire blob as one merged garbage string. The
        // structure-based + inline-pattern extractors already cover
        // these regions with correct boundaries.
        skip = macho_go_skip_ranges(macho);
        extend_unclaimed(
            &mut strings,
            extract_raw_strings(data, min_length, &segments, &skip),
        );
    } else if binary::macho_is_rust(macho) {
        let extractor = RustStringExtractor::new(min_length);
        // Thin binary: the slice is the whole file, so no slice base.
        strings.extend(extractor.extract_macho(macho, 0));
        // Same fallback an unknown Mach-O gets (see below): the Rust
        // passes only cover the literals Rust code names. rustc packs
        // `&str` literals back to back, so raw runs are cut around the
        // sliced ones; offset dedup would otherwise drop every run that
        // starts at a literal, unreferenced text after it included.
        extend_with_section_scan(
            &mut strings,
            data,
            min_length,
            &segments,
            &section_info,
            true,
        );
    } else {
        // Unknown Mach-O (C/C++/Objective-C/asm). The targeted extractor,
        // then an unconditional per-section
        // scan. The targeted extractor only covers __cstring/__const/
        // __text and silently skips other string-literal sections
        // (notably __objc_methname); without the section scan those
        // strings — and any IOC fragments split across literals — are
        // lost. ELF and Go always run a raw scan for the same reason.
        let extractor = RustStringExtractor::new(min_length);
        // Thin binary: the slice is the whole file, so no slice base.
        strings.extend(extractor.extract_macho(macho, 0));
        // Per-section scan first (section-tagged, file-relative offsets)
        // so __objc_methname and the like are correlatable by their
        // section; whole-file scan second as a backstop for bytes
        // outside any enumerated section (__LINKEDIT, padding, minimal
        // layouts). Merge by value: the section-tagged copy wins and
        // nothing already held by the targeted extractor is duped.
        extend_with_section_scan(
            &mut strings,
            data,
            min_length,
            &segments,
            &section_info,
            false,
        );
    }
    if !is_go_binary {
        // Capture opacity before adding instruction-derived stack
        // strings; the admission signal should describe what the
        // ordinary string pass could see in the file.
        let profile = arm64_stack_xor_profile(data.len(), &strings);
        // Only disassemble executable sections — feeding the whole
        // Mach-O to iced-x86 wastes cycles on __LINKEDIT and
        // non-code segments.
        let exec_ranges = binary::code_ranges_from_sections(&section_info);
        strings.extend(extract_stack_strings_from_ranges(
            data,
            min_length,
            &exec_ranges,
            crate::x86::bits_macho(macho.header.cputype),
        ));
        let xor_strings = xor::arm64_stack::extract_arm64_stack_xor_strings(
            macho,
            || layouts.with(0, data, xor::arm64_stack::imports_system),
            data,
            0,
            profile,
            min_length,
        );
        strings.extend(xor_strings);
    }
    strings.extend(extract_wide_strings(data, min_length, &segments, &skip));
    if !opts.caller_provides_symbols {
        let imports = layouts.with(0, data, |layout| {
            extract_macho_imports(macho, layout, data, 0, min_length)
        });
        merge_imports(&mut strings, imports);
    }
    apply_entitlements(&mut strings, macho, data, 0);
    Scan {
        strings,
        sections: section_info,
        is_go: is_go_binary,
    }
}

/// Strings from a universal (fat) Mach-O: every slice's own decoders, and
/// one pass over the file.
pub(super) fn scan_fat<'d>(
    fat: &MultiArch<'_>,
    layouts: &Layouts<'_, 'd>,
    data: &'d [u8],
    opts: &ExtractOptions,
) -> Scan {
    let min_length = opts.min_length;
    let mut strings = Vec::new();
    let mut section_info = Vec::new();
    // Fat binary - check for Go/Rust first
    let mut is_go = false;
    let mut is_rust = false;
    let mut segments = Vec::new();
    // Go's packed string data, which byte scans would misread.
    let mut skip = Vec::new();
    // Every Mach-O slice, with where it starts in the file and its size.
    let mut slices: Vec<(MachO<'_>, u64, u64)> = Vec::new();
    // Fat-header offsets of each slice within the whole file, so a slice's
    // strings can be rebased onto the file (a slice's own load commands are
    // slice-relative). Indexed in lockstep with the iteration below.
    let arch_offsets: Vec<(u64, u64)> = fat
        .arches()
        .map(|a| {
            a.iter()
                .map(|x| (u64::from(x.offset), u64::from(x.size)))
                .collect()
        })
        .unwrap_or_default();
    for (idx, arch_result) in fat.into_iter().enumerate() {
        if let Ok(goblin::mach::SingleArch::MachO(macho)) = arch_result {
            let Some(&(slice_base, slice_size)) = arch_offsets.get(idx) else {
                continue;
            };
            // Instruction decoders must visit every architecture: an
            // x86-first universal file may carry ARM-only encodings.
            // Keep whole-file raw scanning below to one pass.
            strings.extend(slice_decoders(&macho, data, slice_base, min_length));
            if !slices.is_empty() {
                if macho_has_go_sections(&macho) {
                    let extractor = GoStringExtractor::new(min_length);
                    strings.extend(extractor.extract_macho(&macho, slice_base));
                    strings.extend(extract_macho_pclntab_strings(
                        &macho, data, slice_base, min_length,
                    ));
                    strings.extend(garble_literals(&macho, data, slice_base, min_length));
                } else if binary::macho_is_rust(&macho) {
                    let extractor = RustStringExtractor::new(min_length);
                    strings.extend(extractor.extract_macho(&macho, slice_base));
                }
                slices.push((macho, slice_base, slice_size));
                continue;
            }
            segments = macho_section_names(&macho);
            // A slice's load commands are slice-relative; the
            // whole-file passes here and after the match need file
            // offsets.
            section_info = collect_macho_section_info(&macho);
            for info in &mut section_info {
                info.file_offset += slice_base;
            }
            if macho_has_go_sections(&macho) {
                is_go = true;
                let extractor = GoStringExtractor::new(min_length);
                strings.extend(extractor.extract_macho(&macho, slice_base));
                strings.extend(extract_macho_pclntab_strings(
                    &macho, data, slice_base, min_length,
                ));
                strings.extend(garble_literals(&macho, data, slice_base, min_length));

                // Raw scan fallback, skipping the packed Go string blobs
                // (see `elf_go_skip_ranges`).
                let base = usize::try_from(slice_base).unwrap_or(usize::MAX);
                skip = macho_go_skip_ranges(&macho)
                    .into_iter()
                    .map(|r| r.start.saturating_add(base)..r.end.saturating_add(base))
                    .collect();
                extend_unclaimed(
                    &mut strings,
                    extract_raw_strings(data, min_length, &segments, &skip),
                );
            } else if binary::macho_is_rust(&macho) {
                is_rust = true;
                let extractor = RustStringExtractor::new(min_length);
                strings.extend(extractor.extract_macho(&macho, slice_base));
            }
            slices.push((macho, slice_base, slice_size));
        }
    }
    // Non-Go fat binaries get a raw scan. Rust
    // slices get it too, after their structure pass: that pass only
    // covers the literals Rust code names (see the thin branch).
    if !is_go {
        let raw = extract_raw_strings(data, min_length, &segments, &[]);
        if is_rust {
            // Cut around packed literals; see the thin branch.
            let fresh = unclaimed_raw_strings(raw, &strings, min_length);
            extend_unclaimed(&mut strings, fresh);
        } else {
            strings.extend(raw);
        }
    }
    if !is_go {
        // See the thin Mach-O branch: measure opacity before adding
        // instruction-derived stack strings.
        let profile = arm64_stack_xor_profile(data.len(), &strings);
        // `section_info` is the first slice's.
        let exec_ranges = binary::code_ranges_from_sections(&section_info);
        strings.extend(extract_stack_strings_from_ranges(
            data,
            min_length,
            &exec_ranges,
            slices
                .first()
                .and_then(|(macho, ..)| crate::x86::bits_macho(macho.header.cputype)),
        ));
        if let Ok(arches) = fat.arches() {
            for (idx, arch) in arches.iter().enumerate() {
                let Ok(goblin::mach::SingleArch::MachO(macho)) = fat.get(idx) else {
                    continue;
                };
                let arch_start = arch.offset as usize;
                let arch_size = arch.size as usize;
                let Some(arch_end) = arch_start.checked_add(arch_size) else {
                    continue;
                };
                let Some(arch_data) = data.get(arch_start..arch_end) else {
                    continue;
                };
                let profile = xor::arm64_stack::AdmissionProfile {
                    input_size: arch_data.len(),
                    ..profile
                };
                let xor_strings = xor::arm64_stack::extract_arm64_stack_xor_strings(
                    &macho,
                    || {
                        layouts.with(
                            u64::from(arch.offset),
                            arch_data,
                            xor::arm64_stack::imports_system,
                        )
                    },
                    arch_data,
                    u64::from(arch.offset),
                    profile,
                    min_length,
                );
                strings.extend(xor_strings);
            }
        }
    }
    strings.extend(extract_wide_strings(data, min_length, &segments, &skip));
    // Each slice has its own imports and code signature.
    for (macho, base, size) in &slices {
        let slice = binary::file_range_clamped(data, *base, *size).unwrap_or_default();
        if !opts.caller_provides_symbols {
            let imports = layouts.with(*base, slice, |layout| {
                extract_macho_imports(macho, layout, slice, *base, min_length)
            });
            merge_imports(&mut strings, imports);
        }
        // A slice's load commands hold slice-relative offsets.
        apply_entitlements(&mut strings, macho, slice, *base);
    }
    // The XOR passes read the whole file, so they need every slice's code.
    for (macho, base, _) in slices.iter().skip(1) {
        section_info.extend(collect_macho_section_info(macho).into_iter().map(|info| {
            binary::SectionInfo {
                file_offset: info.file_offset.saturating_add(*base),
                ..info
            }
        }));
    }
    Scan {
        strings,
        sections: section_info,
        is_go,
    }
}

/// How many times the file's size the per-section scans may read in total.
/// Real sections do not overlap, so they add up to about one; a zerofill
/// section, whose offset is 0, can add a pass each. Forged headers can name
/// the same bytes thousands of times, which cost minutes for a small file.
const MAX_SECTION_PASSES: usize = 8;

/// Raw-scan every non-executable Mach-O section so string-literal sections the
/// targeted extractor skips — notably `__objc_methname` — and the leading entry
/// of each section still surface. Each section is
/// scanned as a slice, so the raw scanner yields section-relative offsets; they
/// are rebased to the section's file offset before being emitted, because every
/// offset stng reports indexes the file, never a section. The section name is
/// tagged so callers can still correlate fragments by location. Executable
/// sections are covered by the stack-string / disassembly passes, so raw-scanning
/// their instruction bytes here would only add noise. Results are de-duplicated
/// by value within this pass; callers merge them against what they already hold.
/// Sections past [`MAX_SECTION_PASSES`] are left to the caller's whole-file scan.
fn scan_macho_sections(
    data: &[u8],
    min_length: usize,
    segments: &[String],
    section_info: &[binary::SectionInfo],
) -> Vec<ExtractedString> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let context = PrintableRunContext {
        min_length,
        segment_names_set: &segments.iter().map(String::as_str).collect(),
        skip_ranges: &RangeSet::default(),
    };
    let mut budget = data.len().saturating_mul(MAX_SECTION_PASSES);
    // The first section to yield a value claims it, so walk sections in file
    // order.
    let mut sections: Vec<&binary::SectionInfo> = section_info.iter().collect();
    sections.sort_by(|a, b| (a.file_offset, &a.name).cmp(&(b.file_offset, &b.name)));
    for info in sections {
        if info.is_executable || info.size == 0 {
            continue;
        }
        let Some(section_bytes) = binary::file_range(data, info.file_offset, info.size) else {
            continue;
        };
        let Some(left) = budget.checked_sub(section_bytes.len()) else {
            tracing::debug!(
                MAX_SECTION_PASSES,
                "Mach-O section scan: overlapping sections exhausted the budget"
            );
            break;
        };
        budget = left;
        for mut s in scan_raw_strings(section_bytes, context) {
            // The raw scanner offsets are relative to `section_bytes`; lift them
            // to the file by adding the section's file offset.
            s.rebase(info.file_offset);
            if seen.insert(s.value.clone()) {
                out.push(s);
            }
        }
    }
    out
}

/// Apply Mach-O entitlements: remove overlapping strings, then append entitlement XML.
/// `image` is the Mach-O's bytes, at file offset `base`.
fn apply_entitlements(
    strings: &mut Vec<ExtractedString>,
    macho: &MachO<'_>,
    image: &[u8],
    base: u64,
) {
    let mut entitlements = entitlements::extract_macho_entitlements(macho, image);
    for ent in &mut entitlements {
        ent.rebase(base);
    }
    for ent in &entitlements {
        if ent.kind == Some(StringKind::EntitlementsXml) {
            let ent_start = ent.data_offset;
            let ent_end = ent_start.saturating_add(ent.value.len() as u64);
            strings.retain(|s| {
                s.data_offset.saturating_add(s.value.len() as u64) <= ent_start
                    || s.data_offset >= ent_end
            });
        }
    }
    strings.extend(entitlements);
}

/// Strings decoded from garble `-literals` decoders in an x86-64 or arm64 Go
/// Mach-O slice. Returns at once for a binary whose pclntab still names `main.main`.
fn garble_literals(
    macho: &MachO<'_>,
    data: &[u8],
    slice_base: u64,
    min_length: usize,
) -> Vec<ExtractedString> {
    use crate::go::garble::{Amd64, Arm64, Image, Segment, Text, literals};
    use goblin::mach::constants::cputype::{CPU_TYPE_ARM64, CPU_TYPE_X86_64};
    let section = |want: &str| {
        let sec = macho
            .segments
            .iter()
            .filter_map(|seg| seg.sections().ok())
            .flatten()
            .map(|(sec, _)| sec)
            .find(|sec| sec.name().is_ok_and(|n| n == want))?;
        let offset = slice_base.checked_add(u64::from(sec.offset))?;
        Some((
            sec.addr,
            offset,
            binary::file_range(data, offset, sec.size)?,
        ))
    };
    // The pclntab section is the evidence that this is Go code.
    let (Some((text_va, text_offset, text_bytes)), Some(_)) =
        (section("__text"), section("__gopclntab"))
    else {
        return Vec::new();
    };
    let segments = macho
        .segments
        .iter()
        .map(|seg| Segment {
            va: seg.vmaddr,
            size: seg.vmsize,
            offset: slice_base.saturating_add(seg.fileoff),
            file_size: seg.filesize,
        })
        .collect();
    let image = Image { data, segments };
    let text = Text {
        bytes: text_bytes,
        va: text_va,
        offset: text_offset,
    };
    match macho.header.cputype {
        CPU_TYPE_X86_64 => literals::<Amd64>(&image, text, min_length),
        CPU_TYPE_ARM64 => literals::<Arm64>(&image, text, min_length),
        _ => Vec::new(),
    }
}

/// Go function and package names from a Mach-O `__gopclntab` section.
///
/// The Mach-O counterpart of `elf::extract_elf_pclntab_strings`. The raw scan
/// skips `__gopclntab` (see `binary::macho_go_skip_ranges`) because its
/// strings are packed without terminators the raw scanner understands, and the
/// structure-based Go extractor recovers string literals rather than function
/// names — so without this pass a Mach-O Go binary exposed none of the
/// `pkg.Function` names its ELF and PE builds do, and every rule keyed on them
/// went blind on macOS. `slice_base` rebases a fat slice's section offsets onto
/// the whole file.
fn extract_macho_pclntab_strings(
    macho: &MachO<'_>,
    data: &[u8],
    slice_base: u64,
    min_length: usize,
) -> Vec<ExtractedString> {
    let Some(sec) = macho
        .segments
        .iter()
        .filter_map(|seg| seg.sections().ok())
        .flatten()
        .map(|(sec, _)| sec)
        .find(|sec| sec.name().is_ok_and(|n| n == "__gopclntab"))
    else {
        return Vec::new();
    };
    let Some(start) = slice_base.checked_add(u64::from(sec.offset)) else {
        return Vec::new();
    };
    let (Ok(start), Ok(size)) = (usize::try_from(start), usize::try_from(sec.size)) else {
        return Vec::new();
    };
    let end = start.saturating_add(size).min(data.len());
    let Some(section_bytes) = data.get(start..end) else {
        return Vec::new();
    };

    let t_pcln = std::time::Instant::now();
    // Same two encodings as the ELF pass: NUL-separated funcnametab and
    // varint-prefixed pkgnamestab.
    let (mut nulls, varints) = pclntab_strings(section_bytes, start as u64, min_length);
    nulls.extend(varints);
    tracing::debug!(elapsed = ?t_pcln.elapsed(), symbols = nulls.len(), "Go Mach-O __gopclntab scan finished");
    nulls
}

/// File-offset range(s) of the Mach-O `__LINKEDIT` segment (which holds the
/// code-signature blob). Returns one range for a thin binary and one per slice
/// for a fat binary; empty for non-Mach-O. Strings carry no section name, so
/// code-signature reclassification is scoped by these offsets.
pub(crate) fn macho_linkedit_ranges(object: &Object<'_>) -> Vec<std::ops::Range<u64>> {
    fn from_macho(macho: &MachO<'_>, base: u64) -> Option<std::ops::Range<u64>> {
        macho.segments.iter().find_map(|seg| {
            (seg.name().ok() == Some("__LINKEDIT")).then(|| {
                let start = base.saturating_add(seg.fileoff);
                start..start.saturating_add(seg.filesize)
            })
        })
    }
    let mut ranges = Vec::new();
    match object {
        Object::Mach(goblin::mach::Mach::Binary(macho)) => ranges.extend(from_macho(macho, 0)),
        Object::Mach(goblin::mach::Mach::Fat(fat)) => {
            // `iter_arches` runs to the header's `nfat_arch` (up to u32::MAX)
            // without checking it against the buffer; entries are contiguous,
            // so the first unreadable one ends the table.
            let offsets: Vec<u64> = fat
                .iter_arches()
                .map_while(std::result::Result::ok)
                .map(|a| u64::from(a.offset))
                .collect();
            for (arch, base) in fat.into_iter().zip(offsets) {
                if let Ok(goblin::mach::SingleArch::MachO(macho)) = arch {
                    ranges.extend(from_macho(&macho, base));
                }
            }
        }
        _ => {}
    }
    ranges
}

/// Check if a string looks like a bundle ID (reverse domain notation).
/// Examples: com.apple.ls, org.example.app, net.something.tool
fn is_bundle_id(s: &str) -> bool {
    if !s.starts_with("com.")
        && !s.starts_with("org.")
        && !s.starts_with("net.")
        && !s.starts_with("io.")
        && !s.starts_with("app.")
        && !s.starts_with("dev.")
    {
        return false;
    }
    let mut count = 0;
    for part in s.split('.') {
        if part.is_empty() {
            return false;
        }
        if !part
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
        {
            return false;
        }
        count += 1;
    }
    count >= 3
}

/// Check if a string looks like it's part of an X.509 certificate.
/// Certificates are embedded in the code signature blob and contain:
/// - Distinguished Names (DN): "Apple Inc.1", "Apple Certification Authority1"
/// - ASN.1 dates: "111024173941Z", "261024173941Z0"
/// - CRL URLs: `"http://crl.apple.com/codesigning.crl0"`
/// - Policy text: "This certificate is to be used exclusively for..."
fn is_certificate_string(s: &str) -> bool {
    // Certificate Authority names
    if s.contains("Certification Authority")
        || s.contains("Certificate Authority")
        || s.contains("Root CA")
    {
        return true;
    }

    // Code signing related
    if s.contains("Code Signing") || s.contains("Software Signing") {
        return true;
    }

    // CRL (Certificate Revocation List) URLs
    if s.contains("crl.apple.com")
        || s.contains("appleca")
        || (s.contains(".crl") && s.contains("http"))
    {
        return true;
    }

    // ASN.1 date format: YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ
    // Examples: "111024173941Z", "261024173941Z0", "201029183238Z"
    if s.len() >= 13 && s.ends_with('Z') {
        let without_z = &s[..s.len() - 1];
        if without_z.chars().all(|c| c.is_ascii_digit())
            && (without_z.len() == 12 || without_z.len() == 14)
        {
            return true;
        }
    }
    // Sometimes has trailing digits/chars after Z
    if s.len() >= 14
        && s.contains('Z')
        && let Some(z_pos) = s.find('Z')
        && z_pos >= 12
    {
        let before_z = &s[..z_pos];
        if before_z.chars().rev().take(12).all(|c| c.is_ascii_digit()) {
            return true;
        }
    }

    // Certificate policy text
    if s.contains("certificate is to be used")
        || s.contains("Reliance on this certificate")
        || s.contains("terms and conditions")
    {
        return true;
    }

    // Apple Inc. and related organizational units (but not just "Apple"),
    // kept short to avoid false positives.
    (s.contains("Apple Inc.") || s.contains("Apple Software")) && s.len() < 50
}

fn arm64_stack_xor_profile(
    input_size: usize,
    strings: &[ExtractedString],
) -> xor::arm64_stack::AdmissionProfile {
    let mut string_count = 0_usize;
    let mut string_bytes = 0_usize;
    for string in strings {
        if string.method == StringMethod::XorStackPair {
            continue;
        }
        string_count = string_count.saturating_add(1);
        string_bytes = string_bytes.saturating_add(string.value.len());
    }
    xor::arm64_stack::AdmissionProfile {
        input_size,
        content_size: input_size,
        string_count,
        string_bytes,
    }
}

/// Upgrade strings in the Mach-O __LINKEDIT segment related to code
/// signatures, gated on the segment's file-offset range(s) (thin: one; fat:
/// per slice).
pub(super) fn classify_code_signature(strings: &mut [ExtractedString], object: &Object<'_>) {
    let linkedit_ranges = macho_linkedit_ranges(object);
    for s in strings.iter_mut() {
        if linkedit_ranges.iter().any(|r| r.contains(&s.data_offset)) {
            // Base64 strings in __LINKEDIT that decode to SHA-1 (20 bytes) or
            // SHA-256 (32 bytes) are CD hashes. Other base64 content (certificate
            // data, etc.) decodes to different sizes and must not be promoted.
            if s.kind == Some(StringKind::Base64) {
                let decoded_len = base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    s.value.trim(),
                )
                .map(|b| b.len())
                .unwrap_or(0);
                if decoded_len == 20 || decoded_len == 32 {
                    s.kind = Some(StringKind::CodeSignatureHash);
                    s.method = StringMethod::CodeSignature;
                }
            }

            // XML/plist strings in __LINKEDIT are part of code signature
            if s.kind.is_none()
                && (s.value.starts_with("<?xml")
                    || s.value.starts_with("<!DOCTYPE plist")
                    || s.value.starts_with("<plist")
                    || s.value.starts_with("<dict")
                    || s.value.starts_with("</dict>")
                    || s.value.starts_with("</plist>")
                    || s.value.starts_with("<key>")
                    || s.value.starts_with("<array>")
                    || s.value.starts_with("</array>")
                    || s.value.starts_with("<data>")
                    || s.value.starts_with("</data>"))
            {
                s.method = StringMethod::CodeSignature;
            }

            // Certificate-related strings in __LINKEDIT (X.509 certificate chain)
            if (s.kind.is_none() || s.kind == Some(StringKind::Base64))
                && is_certificate_string(&s.value)
            {
                s.method = StringMethod::CodeSignature;
            }

            // Bundle IDs (reverse domain notation) in __LINKEDIT are often app identifiers
            if s.kind.is_none() && is_bundle_id(&s.value) {
                s.kind = Some(StringKind::AppId);
            }
        }
    }
}
