//! ELF binaries.

use super::{Scan, merge_imports, parallel, unclaimed_raw_strings};
use crate::binary::{self, collect_elf_section_info, elf_go_skip_ranges, elf_section_names};
use crate::go::{GoStringExtractor, pclntab_strings};
use crate::imports::extract_layout_imports;
use crate::layouts::Layouts;
use crate::raw::{extract_raw_strings, extract_wide_strings};
use crate::rust::RustStringExtractor;
use crate::sockaddr::scan_binary_ips;
use crate::stack_strings::extract_stack_strings_with_context;
use crate::{ExtractOptions, ExtractedString, StringMethod, overlay};
use goblin::elf::Elf;
use std::collections::HashSet;

/// Strings from an ELF binary.
pub(super) fn scan<'d>(
    elf: &Elf<'_>,
    layouts: &Layouts<'_, 'd>,
    data: &'d [u8],
    opts: &ExtractOptions,
) -> Scan {
    let min_length = opts.min_length;
    let mut strings = Vec::new();
    let mut is_go_binary = false;
    let segments = elf_section_names(elf);
    let section_info = collect_elf_section_info(elf);

    // Detect overlay first to avoid scanning it during normal extraction.
    // Reuse the already-parsed ELF — detect_elf_overlay(data) would re-parse.
    let overlay_info = overlay::elf_overlay(elf, data);
    let scan_data = if let Some(ref overlay) = overlay_info {
        // Only scan up to overlay start (safe cast: min with data.len())
        let end = usize::try_from(overlay.start_offset)
            .unwrap_or(data.len())
            .min(data.len());
        &data[..end]
    } else {
        data
    };

    let has_go = elf.section_headers.iter().any(|sh| {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("");
        name == ".gopclntab" || name == ".go.buildinfo"
    });

    // Check for Rust (rustc metadata sections or panic-location paths).
    // Only asked of non-Go binaries: the content probe scans .rodata.
    let has_rust = !has_go && binary::elf_is_rust(elf, scan_data);

    if has_go {
        is_go_binary = scan_go(elf, scan_data, opts, &segments, &mut strings);
    } else if has_rust {
        let extractor = RustStringExtractor::new(min_length);
        strings.extend(extractor.extract_elf(elf, scan_data));
        // The structure and instruction passes slice rustc's packed
        // `&str` blob; everything else -- libc strings, C dependencies,
        // data the Rust code never names -- still needs the raw scan an
        // unknown ELF gets.
        let raw = extract_raw_strings(scan_data, min_length, &segments, &[]);
        let fresh = unclaimed_raw_strings(raw, &strings, min_length);
        strings.extend(fresh);
    } else {
        // Unknown ELF (C, C++, assembly, or section-stripped Go): raw scan,
        // plus garble literal recovery if a Go pclntab lives in PT_LOAD.
        strings.extend(extract_raw_strings(scan_data, min_length, &segments, &[]));
        strings.extend(extract_garble_literals(elf, scan_data, min_length));
    }

    // Wide strings, network IPs, and stack strings for non-Go ELF.
    // Go ELF runs these concurrently with its raw-string fallback above.
    if !is_go_binary {
        // Extract UTF-16LE wide strings (less common in ELF but can
        // occur, especially in malware).
        strings.extend(extract_wide_strings(scan_data, min_length, &segments, &[]));

        // Extract binary network data (IPs and ports in network byte order)
        strings.extend(scan_binary_ips(
            scan_data,
            min_length,
            elf.header.e_machine,
            Some(elf),
            None,
        ));

        // Stack strings live in code: scan only executable sections.
        let code = crate::binary::merge_overlapping(
            elf.section_headers
                .iter()
                .filter(|sh| {
                    sh.sh_flags & u64::from(goblin::elf::section_header::SHF_EXECINSTR) != 0
                })
                .filter_map(|sh| {
                    let start = usize::try_from(sh.sh_offset).ok()?;
                    let end = start.checked_add(usize::try_from(sh.sh_size).ok()?)?;
                    (end <= scan_data.len()).then_some(start..end)
                })
                .collect(),
        );
        strings.extend(super::extract_stack_strings_from_ranges(
            scan_data,
            min_length,
            &code,
            crate::x86::bits_elf(elf.header.e_machine),
        ));
        if opts.xor_scans() && !opts.is_cancelled() {
            strings.extend(crate::xor::routine::extract_elf(elf, scan_data, min_length));
            strings.extend(crate::xor::replay::extract_elf(elf, scan_data, min_length));
        }
    }

    if !opts.caller_provides_symbols {
        let imports = layouts.with(0, data, |layout| extract_layout_imports(layout, min_length));
        merge_imports(&mut strings, imports);
    }

    // Filter out any strings that fall within the overlay region
    // (they'll be re-extracted with proper section="overlay" marking)
    if let Some(ref overlay) = overlay_info {
        strings.retain(|s| s.data_offset < overlay.start_offset);
    }

    // Extract overlay/appended data (common malware technique)
    if let Some(ref overlay) = overlay_info {
        strings.extend(overlay::overlay_strings(data, overlay, min_length));
    }
    Scan {
        strings,
        sections: section_info,
        is_go: is_go_binary,
    }
}

/// The Go passes over an ELF with Go section names, appended to `strings`.
/// Whether it is Go after all: without Go string structures behind the
/// names, it is also scanned as an unknown ELF.
fn scan_go(
    elf: &Elf<'_>,
    scan_data: &[u8],
    opts: &ExtractOptions,
    segments: &[String],
    strings: &mut Vec<ExtractedString>,
) -> bool {
    let min_length = opts.min_length;
    // Go ELF extraction is six independent passes over `scan_data`:
    //   1. structure-based Go string extraction (.rodata)
    //   2. pclntab symbol recovery (funcnametab/pkgnamestab in
    //      .gopclntab) — names the structure and raw passes can't
    //      reach because the section is skip-scanned below.
    //   3. raw-string fallback for cgo strings the structure pass
    //      misses (.noptrdata, .strtab, .symtab, …). Skip-scanning
    //      .rodata/.gopclntab avoids emitting Go's null-less packed
    //      blobs as one giant garbage string.
    //   4. UTF-16 wide-string scan
    //   5. network-IP scan
    //   6. .text XOR-pair extraction
    // None of them depend on another's output, so run all six
    // concurrently. The raw fallback is pruned of strings the
    // structure pass found after the join, by value, so it need not
    // wait for that pass. Results are appended in a fixed order, so
    // deduplication downstream is deterministic.
    let skip = elf_go_skip_ranges(elf, scan_data.len());
    let split = crate::par::splits(scan_data.len());
    let [
        go_strings,
        pcln_res,
        raw_all,
        wide_res,
        ip_res,
        stack_res,
        garble_res,
    ] = parallel(
        split,
        [
            &|| GoStringExtractor::new(min_length).extract_elf(elf, scan_data),
            &|| extract_elf_pclntab_strings(elf, scan_data, min_length),
            &|| extract_raw_strings(scan_data, min_length, segments, &skip),
            &|| extract_wide_strings(scan_data, min_length, segments, &skip),
            &|| scan_binary_ips(scan_data, min_length, elf.header.e_machine, Some(elf), None),
            &|| extract_go_text_xor_strings(elf, scan_data, min_length),
            &|| extract_garble_literals(elf, scan_data, min_length),
        ],
    );
    // A section name is only the file's claim. Without Go structures
    // behind it, scan as an unknown ELF below: the skipped `.rodata` and
    // the XOR and IP passes Go turns off would otherwise hide a non-Go
    // binary's strings behind one Go-named section.
    let is_go = !go_strings.is_empty();
    if !is_go {
        tracing::debug!("ELF has Go section names but no Go string structures; scanning as non-Go");
        strings.extend(extract_raw_strings(scan_data, min_length, segments, &[]));
    }
    let known: HashSet<&str> = go_strings.iter().map(|s| s.value.as_str()).collect();
    let fresh: Vec<ExtractedString> = raw_all
        .into_iter()
        .filter(|s| !known.contains(s.value.as_str()))
        .collect();
    drop(known);
    strings.extend(go_strings);
    strings.extend(pcln_res);
    strings.extend(fresh);
    strings.extend(wide_res);
    strings.extend(ip_res);
    strings.extend(stack_res);
    strings.extend(garble_res);
    is_go
}

/// Strings decoded from garble `-literals` decoders in an x86-64 or arm64 Go
/// ELF. Falls back to PT_LOAD + pclntab header scanning when section headers
/// are stripped or `.gopclntab` is renamed.
fn extract_garble_literals(
    elf: &goblin::elf::Elf<'_>,
    scan_data: &[u8],
    min_length: usize,
) -> Vec<ExtractedString> {
    use crate::go::garble::{Amd64, Arm64, Image, Segment, Text, has_pclntab, literals};
    use goblin::elf::header::{EM_AARCH64, EM_X86_64};
    use goblin::elf::program_header::{PF_X, PT_LOAD};

    let quantum = match elf.header.e_machine {
        EM_X86_64 => 1u8,
        EM_AARCH64 => 4u8,
        _ => return Vec::new(),
    };
    let section = |name: &str| {
        let sh = elf
            .section_headers
            .iter()
            .find(|sh| elf.shdr_strtab.get_at(sh.sh_name) == Some(name))?;
        Some((sh, binary::file_range(scan_data, sh.sh_offset, sh.sh_size)?))
    };
    let segments: Vec<Segment> = elf
        .program_headers
        .iter()
        .filter(|ph| ph.p_type == PT_LOAD)
        .map(|ph| Segment {
            va: ph.p_vaddr,
            size: ph.p_memsz,
            offset: ph.p_offset,
            file_size: ph.p_filesz,
        })
        .collect();

    let text = if let (Some((sh, text_bytes)), Some(_)) = (section(".text"), section(".gopclntab"))
    {
        Text {
            bytes: text_bytes,
            va: sh.sh_addr,
            offset: sh.sh_offset,
        }
    } else {
        // Stripped section table or renamed `.gopclntab`: locate the executable
        // PT_LOAD and verify Go's pclntab header in a readable load segment.
        let Some(exec_ph) = elf
            .program_headers
            .iter()
            .find(|ph| ph.p_type == PT_LOAD && ph.p_flags & PF_X != 0)
        else {
            return Vec::new();
        };
        let Some(text_bytes) = binary::file_range(scan_data, exec_ph.p_offset, exec_ph.p_filesz)
        else {
            return Vec::new();
        };
        let text = Text {
            bytes: text_bytes,
            va: exec_ph.p_vaddr,
            offset: exec_ph.p_offset,
        };
        let go = elf
            .program_headers
            .iter()
            .filter(|ph| ph.p_type == PT_LOAD && ph.p_flags & PF_X == 0)
            .filter_map(|ph| binary::file_range(scan_data, ph.p_offset, ph.p_filesz))
            .any(|seg| has_pclntab(seg, &text, quantum));
        if !go {
            return Vec::new();
        }
        text
    };

    let image = Image {
        data: scan_data,
        segments,
    };
    match elf.header.e_machine {
        EM_X86_64 => literals::<Amd64>(&image, text, min_length),
        EM_AARCH64 => literals::<Arm64>(&image, text, min_length),
        _ => Vec::new(),
    }
}

/// Extract XOR-obfuscated stack-pair strings from a Go ELF binary's `.text`
/// section, returning only `XorStackPair` matches with file-relative offsets.
///
/// Pulled out of the Go ELF branch so it can run as one lane of the parallel
/// scan join alongside the raw-string, wide-string, and network-IP passes.
fn extract_go_text_xor_strings(
    elf: &goblin::elf::Elf<'_>,
    scan_data: &[u8],
    min_length: usize,
) -> Vec<ExtractedString> {
    // Compute image base from the first PT_LOAD segment for VA translation.
    let image_base = elf
        .program_headers
        .iter()
        .find(|ph| ph.p_type == goblin::elf::program_header::PT_LOAD)
        .map(|ph| ph.p_vaddr.saturating_sub(ph.p_offset))
        .unwrap_or(0);

    let Some((text_start, text_vma, text)) = elf
        .section_headers
        .iter()
        .find(|sh| elf.shdr_strtab.get_at(sh.sh_name) == Some(".text"))
        .and_then(|sh| {
            let text = binary::file_range(scan_data, sh.sh_offset, sh.sh_size)?;
            Some((usize::try_from(sh.sh_offset).ok()?, sh.sh_addr, text))
        })
    else {
        return Vec::new();
    };

    let Some(bits) = crate::x86::bits_elf(elf.header.e_machine) else {
        return Vec::new();
    };
    // Use the context-aware version to resolve RIP-relative XMM loads.
    let mut xor_results =
        extract_stack_strings_with_context(text, min_length, scan_data, text_vma, image_base, bits);
    // Adjust data_offset to file-relative position.
    for r in &mut xor_results {
        r.rebase(text_start as u64);
    }
    xor_results
        .into_iter()
        .filter(|s| s.method == StringMethod::XorStackPair)
        .collect()
}

/// Recover Go symbol names from an ELF `.gopclntab` section.
///
/// `.gopclntab` holds the funcnametab (NUL-separated function names like
/// `main.Size2Bytes`) and pkgnamestab (varint-length-prefixed package paths).
/// Those entries are referenced by 4-byte offsets, not `{ptr,len}` headers, so
/// the structure scanner can't reach them, and [`elf_go_skip_ranges`] keeps the
/// raw scanner out of the section to avoid emitting its packed pcdata/funcdata
/// tables as garbage runs. This targeted pass (3+ consecutive valid entries)
/// recovers the names without the noise — mirroring the Go PE path.
fn extract_elf_pclntab_strings(
    elf: &goblin::elf::Elf<'_>,
    scan_data: &[u8],
    min_length: usize,
) -> Vec<ExtractedString> {
    let Some(sh) = elf
        .section_headers
        .iter()
        .find(|sh| elf.shdr_strtab.get_at(sh.sh_name) == Some(".gopclntab"))
    else {
        return Vec::new();
    };

    let Some(section_bytes) = binary::file_range_clamped(scan_data, sh.sh_offset, sh.sh_size)
    else {
        return Vec::new();
    };
    let Ok(start) = usize::try_from(sh.sh_offset) else {
        return Vec::new();
    };

    let t_pcln = std::time::Instant::now();
    // funcnametab is NUL-separated; pkgnamestab is varint-length-prefixed.
    // Scan for both concurrently — the varint pass is fully hidden behind the
    // larger funcname pass and recovers package paths the latter can't.
    let (mut nulls, varints) = pclntab_strings(section_bytes, start as u64, min_length);
    nulls.extend(varints);
    tracing::debug!(elapsed = ?t_pcln.elapsed(), symbols = nulls.len(), "Go ELF .gopclntab scan finished");
    nulls
}
