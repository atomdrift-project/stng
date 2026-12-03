//! Short entries of single-byte XOR string tables, on two real samples (see
//! `pe/winsock_xor_table.md` and `elf/kaizen_arm.md` in the corpus).
//!
//! Both keep a table of NUL-terminated strings under one key. The long
//! entries prove the key, and the short ones carry the signal: a DLL's
//! Winsock imports (`send`, `recv`), a bot's telnet prompts and the rival
//! bots it kills (`moobot`, `gafgyt`). stng used to report only the entries
//! of ten bytes or more, and trimmed `ws2_32.dll` to `ws2_32.d`.

use stng::{ExtractOptions, StringMethod, extract_strings_with_options};

/// Every `(offset, value)` stng decodes from `data` under `key`, with the
/// options filefacts uses.
fn decoded(data: &[u8], key: u8) -> Vec<(u64, String)> {
    let opts = ExtractOptions::new(4)
        .with_garbage_filter(true)
        .with_xor(stng::XorMode::Auto);
    let mut found: Vec<(u64, String)> = extract_strings_with_options(data, &opts)
        .into_iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .filter(|s| {
            let at = usize::try_from(s.data_offset).unwrap();
            s.value.as_bytes().first().map(|b| data[at] ^ b) == Some(key)
        })
        .map(|s| (s.data_offset, s.value))
        .collect();
    found.sort();
    found
}

/// Each `(offset, value)` of `want` is among `found`.
fn assert_decoded(found: &[(u64, String)], want: &[(u64, &str)]) {
    for &(offset, value) in want {
        let at = found.iter().find(|(o, _)| *o == offset);
        assert_eq!(
            at.map(|(_, v)| v.as_str()),
            Some(value),
            "{value:?} at {offset:#x}; decoded: {found:?}"
        );
    }
}

/// The DLL's whole import table under `0xa5`, from the DLL name to `htons`.
#[test]
fn decodes_a_hidden_winsock_import_table() {
    let Some(data) = crate::common::sample("pe/winsock_xor_table.dll") else {
        return;
    };
    let found = decoded(&data, 0xa5);
    let table: Vec<(u64, &str)> = found
        .iter()
        .filter(|(o, _)| (0x508c..=0x5100).contains(o))
        .map(|(o, v)| (*o, v.as_str()))
        .collect();
    assert_eq!(
        table,
        [
            (0x508c, "ws2_32.dll"),
            (0x5098, "ztfast_32.dll"),
            (0x50a8, "closesocket"),
            (0x50b4, "socket"),
            (0x50bc, "connect"),
            (0x50c4, "send"),
            (0x50cc, "WSASend"),
            (0x50d4, "recv"),
            (0x50dc, "WSARecv"),
            (0x50e4, "WSAStartup"),
            (0x50f0, "gethostbyname"),
            (0x5100, "htons"),
        ]
    );
}

/// Mirai-style entries end in the key byte, then pad with raw NULs. The
/// short ones are the telnet prompts, matched without their first letter,
/// and the kill list.
#[test]
fn decodes_short_entries_of_a_mirai_configuration_table() {
    let Some(data) = crate::common::sample("elf/kaizen_arm") else {
        return;
    };
    let found = decoded(&data, 0xea);
    assert_decoded(
        &found,
        &[
            (0x33744, "shell"),
            (0x3374c, "enable"),
            (0x33754, "system"),
            (0x337a8, "ncorrect"),
            (0x337e0, "ogin"),
            (0x337f0, "assword"),
            (0x3383c, "dvrHelper"),
            (0x33854, "1337SoraLOADER"),
            (0x3389c, "moobot"),
            (0x338a4, "condi"),
            (0x338ac, "rapperbot"),
            (0x338b8, "okiru"),
            (0x338d4, "satori"),
            (0x338dc, "gafgyt"),
            (0x338e4, "miori"),
            (0x338ec, "hajime"),
            (0x338f4, "/dev/watchdog"),
        ],
    );
}

/// What the table walk adds is only ever whole entries: each sits between
/// two terminators (a raw NUL or the key byte), and no two overlap.
#[test]
fn table_entries_sit_between_terminators() {
    for (rel, key) in [("pe/winsock_xor_table.dll", 0xa5), ("elf/kaizen_arm", 0xea)] {
        let Some(data) = crate::common::sample(rel) else {
            return;
        };
        let found = decoded(&data, key);
        let ends = |at: usize| data[at] == 0 || data[at] == key;
        for (offset, value) in found.iter().filter(|(_, v)| v.len() < 10) {
            let at = usize::try_from(*offset).unwrap();
            assert!(
                ends(at - 1) && ends(at + value.len()),
                "{rel}: {value:?} at {offset:#x} is not a whole entry"
            );
        }
        for pair in found.windows(2) {
            let ((a, va), (b, _)) = (&pair[0], &pair[1]);
            assert!(
                a + va.len() as u64 <= *b,
                "{rel}: {va:?} at {a:#x} overlaps {b:#x}"
            );
        }
    }
}
