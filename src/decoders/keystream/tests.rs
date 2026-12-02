use super::*;
use base64::Engine as _;

/// Strings of the kind such tables hide: paths, SQL, errors, URLs.
const PLAINTEXTS: &[&str] = &[
    "/Library/Application Support/Google/Chrome/",
    "Failed to open database at path",
    "SELECT COUNT(*) FROM keywords WHERE short_name = ?",
    "INSERT INTO keywords (short_name, keyword, url) VALUES (?, ?, ?)",
    "Database file not found at path: ",
    "Failed to read or parse secure preferences.",
    "default_search_provider_data",
    "template_url_data",
    "short_name not found in template_url_data.",
    "Invalid JSON structure: Missing keys.",
    "homepage_is_newtabpage",
    "browser.show_home_button",
    "https://example.com/track?q=",
    "Failed to write preferences: ",
    "Preferences updated successfully.",
    "Failed to load preferences: ",
    "This Mac is running inside a virtual machine.",
    "/Library/Preferences/VMware Tools",
    "/usr/lib/parallels",
    "machdep.cpu.features",
    "Failed to get own path.",
    "Failed to write delete script: ",
    " did not quit in time. Forcing quit...",
    "com.google.Chrome",
    "Decryption failed with status: ",
    "Decrypted data is empty or invalid",
    "Error emptying folder: ",
    "Folder successfully emptied.",
    "Failed to decode base64 cipher text",
    "Browser Status: ",
    "%@/Library/Application Support/Google/Chrome/Default",
    "Opened app: ",
];

/// The alphanumeric key a builder embeds; the hijacker used its high nibbles.
const KEY: &[u8] = b"wbFSI2l2P2d1pANsMU9uSKa3fACp4Xvx1zTINpkSU8nyekDCXIlaTd1MiYqA3BI66JGEsh3Wlxdd";

fn token(s: &str, keystream: impl Fn(usize) -> u8) -> String {
    let bytes: Vec<u8> = s
        .bytes()
        .enumerate()
        .map(|(i, b)| b ^ keystream(i))
        .collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn extracted(values: impl IntoIterator<Item = String>) -> Vec<ExtractedString> {
    values
        .into_iter()
        .enumerate()
        .map(|(i, value)| ExtractedString {
            value,
            data_offset: 0x1000 + 0x100 * i as u64,
            method: StringMethod::Structure,
            ..Default::default()
        })
        .collect()
}

/// Whether `value` is a plaintext prefix up to a few mis-solved columns:
/// without an embedded key, a small table can solve a low-support column
/// (often the capital-heavy first one) to a neighbouring letter.
fn near_plaintext(value: &str) -> bool {
    PLAINTEXTS.iter().any(|p| {
        p.len() >= value.len()
            && p.bytes().zip(value.bytes()).filter(|(a, b)| a == b).count() * 10 >= value.len() * 9
    })
}

/// Deterministic noise for keys and decoy tokens.
fn lcg(seed: u32) -> impl Iterator<Item = u8> {
    std::iter::successors(Some(seed), |s| {
        Some(s.wrapping_mul(1_103_515_245).wrapping_add(12_345))
    })
    .map(|s| (s >> 16) as u8)
}

#[test]
fn nibble_keystream_with_embedded_key_decodes_every_entry_in_full() {
    let mut values: Vec<String> = PLAINTEXTS
        .iter()
        .map(|p| token(p, |i| KEY[i % KEY.len()] >> 4))
        .collect();
    values.push(String::from_utf8(KEY.to_vec()).unwrap());
    let decoded = decode_keystream_strings(&extracted(values));
    for p in PLAINTEXTS {
        assert!(
            decoded.iter().any(|d| d.value == *p),
            "missing {p:?} in {decoded:#?}"
        );
    }
    assert!(
        decoded
            .iter()
            .all(|d| d.method == StringMethod::Base64KeystreamDecode)
    );
}

#[test]
fn raw_byte_keystream_without_key_literal_decodes_solved_columns() {
    let key: Vec<u8> = lcg(7).take(256).collect();
    let values = PLAINTEXTS.iter().map(|p| token(p, |i| key[i]));
    let decoded = decode_keystream_strings(&extracted(values));
    // Without the key, output covers the columns enough entries reach.
    assert!(decoded.len() >= PLAINTEXTS.len() * 3 / 4, "{decoded:#?}");
    for d in &decoded {
        assert!(near_plaintext(&d.value), "{:?}", d.value);
    }
}

#[test]
fn table_mixed_with_random_tokens_keeps_only_table_entries() {
    let mut values: Vec<String> = PLAINTEXTS
        .iter()
        .map(|p| token(p, |i| KEY[i % KEY.len()] >> 4))
        .collect();
    let mut noise = lcg(99);
    for n in 0..60 {
        let len = 8 + n % 23;
        values.push(
            base64::engine::general_purpose::STANDARD
                .encode((&mut noise).take(len).collect::<Vec<u8>>()),
        );
    }
    let decoded = decode_keystream_strings(&extracted(values));
    assert!(decoded.len() >= PLAINTEXTS.len() * 3 / 4, "{decoded:#?}");
    for d in &decoded {
        assert!(near_plaintext(&d.value), "noise decoded: {:?}", d.value);
    }
}

#[test]
fn random_padded_tokens_decode_to_nothing() {
    let mut noise = lcg(3);
    let values = (0..200).map(|n| {
        let len = 4 + n % 41;
        base64::engine::general_purpose::STANDARD
            .encode((&mut noise).take(len).collect::<Vec<u8>>())
    });
    assert!(decode_keystream_strings(&extracted(values)).is_empty());
}

#[test]
fn plain_base64_is_left_to_the_base64_decoder() {
    let values = PLAINTEXTS
        .iter()
        .map(|p| base64::engine::general_purpose::STANDARD.encode(p));
    assert!(decode_keystream_strings(&extracted(values)).is_empty());
}

#[test]
fn shared_prefix_tokens_are_not_read_as_spaces() {
    // Near-constant columns: the tokens differ only in their last bytes.
    let values = (0..64u8).map(|n| {
        let mut bytes = vec![0x80; 12];
        bytes.push(n);
        bytes.push(n.wrapping_mul(7));
        base64::engine::general_purpose::STANDARD.encode(bytes)
    });
    assert!(decode_keystream_strings(&extracted(values)).is_empty());
}

#[test]
fn too_few_padded_tokens_skip_the_pass() {
    let values = PLAINTEXTS[..10]
        .iter()
        .map(|p| token(p, |i| KEY[i % KEY.len()] >> 4));
    assert!(decode_keystream_strings(&extracted(values)).is_empty());
}

#[test]
fn swift_hijacker_table_decodes_through_the_pipeline() {
    let Some(data) = crate::test_sample("macho/swift_keystream_hijacker_universal.macho") else {
        return;
    };
    let strings = crate::extract_strings_with_options(data, &crate::ExtractOptions::new(4));
    let decoded: Vec<&str> = strings
        .iter()
        .filter(|s| s.method == StringMethod::Base64KeystreamDecode)
        .map(|s| s.value.as_str())
        .collect();
    for want in [
        "https://cf.mactrk.com/qptrk?q=",
        "%@/Library/Application Support/Google/Chrome/",
        "/Library/Preferences/VMware Tools",
        "machdep.cpu.features",
        "delself.sh",
        // Chromium's preference-MAC seed, longer than the solved columns:
        // only the embedded key (read by its high nibbles) decodes it whole.
        "e748f336d85ea5f9dcdf25d8f347a65b4cdf667600f02df6724a2af18a212d26b788a25086910cf3a90313696871f3dc05823730c91df8ba5c4fd9c884b505a8",
    ] {
        assert!(
            decoded.contains(&want),
            "missing {want:?} among {} decoded: {decoded:#?}",
            decoded.len()
        );
    }
    assert!(
        decoded
            .iter()
            .any(|d| d.starts_with("INSERT INTO keywords (") && d.ends_with(");"))
    );
}
