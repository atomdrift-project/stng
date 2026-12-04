//! Single-byte XOR under a key below 0x40, where the ciphertext is printable
//! too and only the words tell the two readings apart. The real sample is
//! described in `pe/pstore_drive_worm.md` in the corpus.

use stng::{ExtractOptions, StringMethod, XorMode, extract_strings_with_options};

/// Every `(offset, key, value)` stng XOR-decodes from `data`.
fn decoded(data: &[u8]) -> Vec<(u64, u8, String)> {
    let opts = ExtractOptions::new(4)
        .with_garbage_filter(true)
        .with_xor(XorMode::Auto);
    extract_strings_with_options(data, &opts)
        .into_iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .filter_map(|s| {
            let at = usize::try_from(s.data_offset).unwrap();
            let key = data[at] ^ s.value.as_bytes().first()?;
            Some((s.data_offset, key, s.value))
        })
        .collect()
}

/// `text` XOR'd with `key` at `at`, in a binary of NUL padding.
fn hidden(entries: &[(usize, &str)], key: u8) -> Vec<u8> {
    let mut data = vec![0; 0x1000];
    data[..4].copy_from_slice(b"\x7fELF");
    for &(at, text) in entries {
        for (to, b) in data[at..].iter_mut().zip(text.bytes()) {
            *to = b ^ key;
        }
    }
    data
}

#[track_caller]
fn assert_decoded(found: &[(u64, u8, String)], offset: u64, key: u8, value: &str) {
    assert!(
        found
            .iter()
            .any(|(o, k, v)| (*o, *k, v.as_str()) == (offset, key, value)),
        "{value:?} at {offset:#x} under {key:#x}; decoded: {found:?}"
    );
}

/// An API name with no DLL, path or URL beside it still yields its key.
#[test]
fn finds_the_key_of_a_lone_api_name() {
    let found = decoded(&hidden(&[(0x400, "RegSetValueExA")], 0x02));
    assert_decoded(&found, 0x400, 0x02, "RegSetValueExA");
}

/// An encoded DOS stub proves its key for the whole image, so entries with no
/// anchor of their own, far from it, are decoded too.
#[test]
fn decodes_the_image_behind_an_encoded_dos_stub() {
    let data = hidden(
        &[
            (0x100, "This program cannot be run in DOS mode."),
            (0xe00, "CreateMutexInternal"),
        ],
        0x05,
    );
    let found = decoded(&data);
    assert_decoded(
        &found,
        0x100,
        0x05,
        "This program cannot be run in DOS mode.",
    );
    assert_decoded(&found, 0xe00, 0x05, "CreateMutexInternal");
}

/// A real stub follows its `int 21h` (CD 21) opcodes, and 0xCD passes for a
/// UTF-8 lead byte. The stub alone, with nothing else under its key, must still
/// decode and prove the key.
#[test]
fn decodes_a_lone_dos_stub_after_its_code() {
    let mut data = vec![0; 0x1000];
    data[..4].copy_from_slice(b"\x7fELF");
    let stub = b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21\
        This program cannot be run in DOS mode.\r\r\n$";
    for key in [0x02, 0x41] {
        for (to, b) in data[0x800..].iter_mut().zip(stub) {
            *to = b ^ key;
        }
        let found = decoded(&data);
        assert_decoded(
            &found,
            0x80d,
            key,
            "!This program cannot be run in DOS mode.",
        );
    }
}

#[test]
fn decodes_low_key_tables_without_re_encoding_plaintext() {
    let Some(data) = crate::common::sample("pe/pstore_drive_worm.exe") else {
        return;
    };
    let found = decoded(&data);
    for (offset, key, value) in [
        (0x26249, 0x05, "!This program cannot be run in DOS mode."),
        (0x26f3e, 0x05, "_GetTempPath"),
        (0x274ec, 0x05, "CallNextHookEx"),
        (
            0x27874,
            0x02,
            "SYSTEM\\CurrentControlSet\\Services\\Schedule",
        ),
        (0x27afc, 0x02, "autorun.inf"),
    ] {
        assert_decoded(&found, offset, key, value);
    }
    // The outer image's import names are plaintext.
    let re_encoded: Vec<_> = found.iter().filter(|(o, ..)| *o >= 0x2d000).collect();
    assert!(re_encoded.is_empty(), "{re_encoded:?}");
}
