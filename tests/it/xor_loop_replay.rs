//! Strings that x86 code decodes with an XOR loop whose key no search finds:
//! a keystream mixed from the byte index, a key in another buffer, a key used
//! cyclically by a decoder routine or through a mask. The real samples are described beside
//! them in the corpus (`pe/*.md`).

use stng::{ExtractOptions, StringMethod, XorMode, extract_strings_with_options};

/// Every `(offset, value)` stng XOR-decodes from `data`, with the options
/// filefacts uses.
fn decoded(data: &[u8]) -> Vec<(u64, String)> {
    let opts = ExtractOptions::new(4)
        .with_garbage_filter(true)
        .with_xor(XorMode::Auto);
    extract_strings_with_options(data, &opts)
        .into_iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .map(|s| (s.data_offset, s.value))
        .collect()
}

#[track_caller]
fn assert_decoded(found: &[(u64, String)], want: &[(u64, &str)]) {
    for &(offset, value) in want {
        assert!(
            found.iter().any(|(o, v)| *o == offset && v == value),
            "{value:?} at {offset:#x}; decoded: {found:?}"
        );
    }
}

#[test]
fn decodes_an_index_mixed_keystream() {
    let Some(data) = crate::common::sample("pe/index_mixed_keystream.exe") else {
        return;
    };
    let found = decoded(&data);
    assert_decoded(
        &found,
        &[
            (0x17062, "AmsiScanBuffer"),
            (0x1726c, "EtwEventWrite"),
            (0x16d44, "cuckoomon.dll"),
            // Its index register is zeroed where the pass does not look.
            (0x1f75, "KnownDlls"),
        ],
    );
}

#[test]
fn decodes_vector_xor_against_a_shared_key() {
    let Some(data) = crate::common::sample("pe/sse_movabs_xor.exe") else {
        return;
    };
    let found = decoded(&data);
    assert_decoded(
        &found,
        &[
            (0x530a, "NtManageHotPatch"),
            (0x7c7f, "https://dns.google/resolve?name="),
        ],
    );
    // Each string is reported at its ciphertext, not at the key they share.
    assert!(!found.iter().any(|(o, _)| *o == 0x117f8), "{found:?}");
}

#[test]
fn decodes_an_image_through_a_decoder_routine() {
    let Some(data) = crate::common::sample("pe/cyclic_key_embedded_pe.exe") else {
        return;
    };
    let found = decoded(&data);
    assert_decoded(
        &found,
        &[(0xc7e, "!This program cannot be run in DOS mode.")],
    );
    // Zero bytes run through the routine come out as the key: not a decode.
    let key = "^ccc0u7qwr96t";
    assert!(!found.iter().any(|(_, v)| v.contains(key)), "{found:?}");
}

#[test]
fn decodes_a_position_keyed_url_in_a_packer_stub() {
    let Some(data) = crate::common::sample("pe/fsg_position_keyed_url.exe") else {
        return;
    };
    assert_decoded(
        &decoded(&data),
        &[(0x18b9, "http://198.51.100.7/files/update.exe")],
    );
}

#[test]
fn decodes_every_list_under_a_masked_key() {
    let Some(data) = crate::common::sample("pe/masked_key_clipper.exe") else {
        return;
    };
    let found = decoded(&data);
    // The first line of each list: Bitcoin, Ethereum and Tron.
    for (offset, line) in [
        (0x193c0, "1Q1FKrCmmtsVp7ZsvoD98z8eeMgS5xgABd"),
        (0x19570, "0x84886ea83d95dd527bf19f1d8ca2d3df5838c6e4"),
        (0x198b0, "TMz2959XU7QmzkMPaBtGUKG5nqPV7XmiSN"),
    ] {
        assert!(
            found
                .iter()
                .any(|(o, v)| *o == offset && v.lines().next() == Some(line)),
            "{line:?} at {offset:#x}; decoded: {found:?}"
        );
    }
}
