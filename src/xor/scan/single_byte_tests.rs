use super::*;

#[test]
fn single_byte_keys_merge_hints_and_honor_exclusions() {
    let key = 0x5a;
    let mut data = vec![0u8; 600];
    for (at, text) in [
        (100, &b"http://evil.example.com/payload.sh"[..]),
        (300, &b"C:\\Windows\\System32\\cmd.exe /c whoami"[..]),
    ] {
        for (i, &b) in text.iter().enumerate() {
            data[at + i] = b ^ key;
        }
    }
    let hint = ExtractedString {
        value: "pre-decoded".to_owned(),
        data_offset: 500,
        method: StringMethod::XorDecode,
        ..Default::default()
    };
    let found = extract_custom_xor_strings_filtered_with_exclusions(
        &data,
        &[key],
        8,
        true,
        std::slice::from_ref(&(300..340)),
        vec![hint],
        false,
    );
    let values: Vec<&str> = found.iter().map(|s| s.value.as_str()).collect();
    assert!(
        values.contains(&"http://evil.example.com/payload.sh"),
        "{values:?}"
    );
    assert!(values.contains(&"pre-decoded"), "hint dropped: {values:?}");
    assert!(
        !values.iter().any(|v| v.contains("cmd.exe")),
        "excluded: {values:?}"
    );
}

#[test]
fn key_showing_through_at_any_phase_is_an_artifact() {
    let key = b"k3yPhrase";
    // Zeros XOR'd from phase 3: the key rotated by three, repeated.
    let rotated: String = (0..20)
        .map(|i| char::from(key[(i + 3) % key.len()]))
        .collect();
    assert!(super::is_xor_key_artifact(&rotated, key), "{rotated}");
    assert!(!super::is_xor_key_artifact(
        "http://c2.example/gate.php",
        key
    ));
}

/// Bytes that end no entry and decode to nothing printable under [`KEY`].
const NOISE: u8 = 0xa0;

/// A key that is no word character, so a raw NUL can only be a terminator.
const KEY: u8 = 0xa5;

fn under(key: u8, text: &[u8]) -> Vec<u8> {
    text.iter().map(|b| b ^ key).collect()
}

/// A table as an import-hiding loader keeps one: `entries` under [`KEY`],
/// each followed by `terminator`, between [`NOISE`]. Returns the table and
/// each entry's offset.
fn table(entries: &[&[u8]], terminator: &[u8]) -> (Vec<u8>, Vec<u64>) {
    let mut data = vec![NOISE; 64];
    data.extend(terminator);
    let mut offsets = Vec::new();
    for entry in entries {
        offsets.push(data.len() as u64);
        data.extend(under(KEY, entry));
        data.extend(terminator);
    }
    data.extend([NOISE; 64]);
    (data, offsets)
}

/// `(offset, value)` of every string decoded from `data` under `key`, with
/// the default 10-byte floor, in offset order.
fn decoded(data: &[u8], key: u8) -> Vec<(u64, String)> {
    let mut found: Vec<(u64, String)> =
        single_byte_xor_strings(data, key, 10, &Excluded::new(std::iter::empty()))
            .into_iter()
            .map(|s| {
                assert_eq!(s.method, StringMethod::XorDecode, "{s:?}");
                (s.data_offset, s.value)
            })
            .collect();
    found.sort();
    found
}

fn values(data: &[u8], key: u8) -> Vec<String> {
    decoded(data, key).into_iter().map(|(_, v)| v).collect()
}

/// Only `closesocket` reaches the length floor; the names around it are
/// reported for standing in its table, each at its own offset.
#[test]
fn short_entries_beside_a_decoded_string_are_kept() {
    let names: [&[u8]; 5] = [b"recv", b"WSASend", b"closesocket", b"send", b"?k=1&a1="];
    let (data, offsets) = table(&names, &[0, 0]);
    let want: Vec<(u64, String)> = offsets
        .iter()
        .zip(names)
        .map(|(&at, name)| (at, String::from_utf8_lossy(name).into_owned()))
        .collect();
    assert_eq!(decoded(&data, KEY), want);
}

/// Mirai-family tables encode the terminator with the string, so each entry
/// ends in the key byte itself, then raw NULs up to the next word.
#[test]
fn entries_ended_by_an_encoded_nul_are_kept() {
    let (data, _) = table(
        &[b"1337SoraLOADER", b"moobot", b"condi", b"rapperbot"],
        &[KEY, 0, 0],
    );
    assert_eq!(
        values(&data, KEY),
        ["1337SoraLOADER", "moobot", "condi", "rapperbot"]
    );
}

/// Nothing decoded proves the key there, so nothing short is kept.
#[test]
fn short_entries_alone_are_not_kept() {
    let (data, _) = table(&[b"recv", b"WSASend", b"send"], &[0, 0]);
    assert!(decoded(&data, KEY).is_empty());
}

/// An entry between two decoded strings is reached from both; it is reported
/// once.
#[test]
fn an_entry_between_two_decoded_strings_is_reported_once() {
    let (data, _) = table(&[b"closesocket", b"send", b"gethostbyname"], &[0]);
    assert_eq!(values(&data, KEY), ["closesocket", "send", "gethostbyname"]);
}

/// [`MAX_ENTRY_GAP`] terminators still join two entries; one more is the end
/// of the table, on either side of the decoded string.
#[test]
fn a_gap_wider_than_the_limit_ends_the_table() {
    let build = |gap: usize| {
        let mut data = vec![NOISE, 0];
        data.extend(under(KEY, b"recv"));
        data.extend(vec![0; gap]);
        data.extend(under(KEY, b"closesocket"));
        data.extend(vec![0; gap]);
        data.extend(under(KEY, b"send"));
        data.extend([0, NOISE]);
        data
    };
    assert_eq!(
        values(&build(MAX_ENTRY_GAP), KEY),
        ["recv", "closesocket", "send"]
    );
    assert_eq!(values(&build(MAX_ENTRY_GAP + 1), KEY), ["closesocket"]);
}

/// An entry is whole only between two terminators: `bind` runs into bytes
/// that are neither text nor terminator, and `recv` starts after such bytes.
#[test]
fn an_entry_without_a_terminator_on_each_side_is_not_kept() {
    let mut data = vec![NOISE; 8];
    data.extend(under(KEY, b"recv"));
    data.push(0);
    data.extend(under(KEY, b"closesocket"));
    data.push(0);
    data.extend(under(KEY, b"bind"));
    data.extend([NOISE; 8]);
    assert_eq!(values(&data, KEY), ["closesocket"]);
}

/// Three bytes are below [`MIN_TABLE_ENTRY`], and `<=>?` is not half
/// alphanumeric; the walk passes over both and goes on.
#[test]
fn entries_too_short_or_mostly_punctuation_are_passed_over() {
    let (data, _) = table(&[b"closesocket", b"abc", b"<=>?", b"send"], &[0]);
    assert_eq!(values(&data, KEY), ["closesocket", "send"]);
}

#[test]
fn excluded_ranges_hold_for_entries() {
    let (data, offsets) = table(&[b"closesocket", b"send", b"recv"], &[0]);
    let send = usize::try_from(offsets[1]).unwrap();
    let found = single_byte_xor_strings(
        &data,
        KEY,
        10,
        &Excluded::new(std::iter::once(send..send + 4)),
    );
    let values: Vec<&str> = found.iter().map(|s| s.value.as_str()).collect();
    assert_eq!(values, ["closesocket", "recv"]);
}

/// Under a key that a word can hold, a raw NUL may be that character:
/// "pass\0ord" under `w` is one word, not two entries. The same holds for a
/// joiner such as `.`.
#[test]
fn a_word_character_key_adds_no_entries() {
    for key in *b"w." {
        let mut data = vec![0xffu8; 16];
        data.push(0);
        for text in [&b"/etc/shadow.bak"[..], b"pass", b"ord", b"send"] {
            data.extend(text.iter().filter(|&&b| b != key).map(|b| b ^ key));
            data.push(0);
        }
        data.extend([0xff; 16]);
        let values = values(&data, key);
        assert!(
            !values
                .iter()
                .any(|v| ["pass", "ord", "send"].contains(&v.as_str())),
            "key {key:#x}: {values:?}"
        );
    }
}

/// A plain string beside an encoded one stays plain: under 0x02 it decodes to
/// more text ("cftcrk10,fnn"), which is no evidence that it was encoded, and
/// reporting it would put that text in place of the string itself.
#[test]
fn plain_text_beside_a_decoded_string_is_not_decoded() {
    let mut data = vec![0x90u8, 0];
    data.extend(under(0x02, b"/etc/rc.d/rc.local"));
    data.extend([0, 0]);
    data.extend(b"advapi32.dll");
    data.extend([0, 0, 0x90]);
    assert_eq!(values(&data, 0x02), ["/etc/rc.d/rc.local"]);
}

/// A key proven by a single string decodes only the region around it; the
/// entries found there carry offsets in the file, not in the region.
#[test]
fn a_regional_decode_reports_entries_at_file_offsets() {
    let (table, offsets) = table(&[b"closesocket", b"send"], &[0]);
    let lead = 3 * REGION_RADIUS;
    let mut data = vec![NOISE; lead];
    data.extend(table);
    let at = |i: usize| offsets[i] + lead as u64;
    let found = single_byte_region_strings(&data, KEY, 10, lead + 80);
    let mut found: Vec<(u64, &str)> = found
        .iter()
        .map(|s| (s.data_offset, s.value.as_str()))
        .collect();
    found.sort_unstable();
    assert_eq!(found, [(at(0), "closesocket"), (at(1), "send")]);
}
