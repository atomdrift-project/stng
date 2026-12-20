//! UTF-16 literals in a Mach-O, thin and universal.

use flate2::read::GzDecoder;
use std::io::Read;
use stng::{ExtractOptions, StringMethod, extract_strings_with_options};

const EXPECTED: [&str; 3] = [
    "https://wide.example.com/aligned",
    "/opt/wide",
    "/bin/native",
];

fn fixture() -> Vec<u8> {
    let gz = include_bytes!("../../testdata/macho/wide_strings_arm64.macho.gz");
    let mut data = Vec::new();
    GzDecoder::new(&gz[..]).read_to_end(&mut data).unwrap();
    data
}

/// Every expected literal is found once, where its bytes are.
fn assert_wide_strings(data: &[u8]) {
    let strings = extract_strings_with_options(data, &ExtractOptions::default());
    for value in EXPECTED {
        let found: Vec<_> = strings
            .iter()
            .filter(|s| s.method == StringMethod::WideString && s.value == value)
            .collect();
        assert_eq!(found.len(), 1, "{value}: {found:?}");
        let at = usize::try_from(found[0].data_offset).unwrap();
        assert_eq!(data[at], value.as_bytes()[0], "{value} offset");
    }
}

#[test]
fn thin_macho_wide_strings_are_extracted() {
    assert_wide_strings(&fixture());
}

/// The same image as the only slice of a universal file.
#[test]
fn universal_macho_wide_strings_are_extracted() {
    const SLICE_AT: u32 = 0x4000;
    let thin = fixture();
    let size = u32::try_from(thin.len()).unwrap();
    let mut fat = Vec::new();
    // fat_header, then one fat_arch: cputype, cpusubtype, offset, size, align.
    for word in [0xCAFE_BABE, 1, 0x0100_000C, 0, SLICE_AT, size, 14] {
        fat.extend(u32::to_be_bytes(word));
    }
    fat.resize(SLICE_AT as usize, 0);
    fat.extend(thin);
    assert_wide_strings(&fat);
}
