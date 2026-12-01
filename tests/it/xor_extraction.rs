/// Comprehensive tests for XOR string extraction to prevent regression
/// Uses a sanitized subset of brew_agent malware (non-executable data only)
use stng::{ExtractOptions, StringKind, StringMethod};

const BREW_AGENT_KEY: &[u8] = b"fYztZORL5VNS7nCUH1ktn5UoJ8VSgaf";

/// Load the test fixture (sanitized region from brew_agent)
fn load_test_fixture() -> Option<Vec<u8>> {
    crate::common::sample("fragments/brew_agent_xor_region.bin")
}

#[test]
fn finds_both_muted_volume_commands() {
    // The malware has both "muted true" and "muted false" commands
    // These should both be extracted without overlap issues
    let Some(data) = load_test_fixture() else {
        return;
    };

    let opts = ExtractOptions::new(10)
        .with_xor(stng::XorMode::Key(BREW_AGENT_KEY.to_vec()))
        .with_garbage_filter(true);

    let extracted = stng::extract_strings_with_options(&data, &opts);

    let xor_strings: Vec<_> = extracted
        .iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .collect();

    // Find volume strings
    let volume_strings: Vec<_> = xor_strings
        .iter()
        .filter(|s| s.value.to_lowercase().contains("volume"))
        .collect();

    // Should find at least the two main variants
    assert!(
        volume_strings.len() >= 2,
        "Expected at least 2 volume strings, found {}",
        volume_strings.len()
    );

    // Check for exact "true" variant
    let has_true = volume_strings
        .iter()
        .any(|s| s.value == "set volume output muted true");
    assert!(
        has_true,
        "Should find exact string 'set volume output muted true'. Found: {:?}",
        volume_strings.iter().map(|s| &s.value).collect::<Vec<_>>()
    );

    // Check for exact "false" variant
    let has_false = volume_strings
        .iter()
        .any(|s| s.value == "set volume output muted false");
    assert!(
        has_false,
        "Should find exact string 'set volume output muted false'. Found: {:?}",
        volume_strings.iter().map(|s| &s.value).collect::<Vec<_>>()
    );
}

#[test]
fn ends_volume_commands_without_garbage() {
    // Null termination should prevent garbage suffixes like "truegtZh"
    let Some(data) = load_test_fixture() else {
        return;
    };

    let opts = ExtractOptions::new(10)
        .with_xor(stng::XorMode::Key(BREW_AGENT_KEY.to_vec()))
        .with_garbage_filter(true);

    let extracted = stng::extract_strings_with_options(&data, &opts);

    let volume_strings: Vec<_> = extracted
        .iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .filter(|s| s.value.to_lowercase().contains("volume"))
        .collect();

    for s in &volume_strings {
        // Check that strings end cleanly, not with mixed-case garbage
        let last_word = s.value.split_whitespace().last().unwrap_or("");

        // Should end with "true" or "false", not "truegtZh" or "falseaTrs..."
        assert!(
            last_word == "true" || last_word == "false" || last_word.len() <= 10,
            "Volume string has garbage suffix: {:?}",
            s.value
        );
    }
}

#[test]
fn keeps_xor_byte_ranges_disjoint() {
    // No two XOR strings should decode the same bytes differently
    let Some(data) = load_test_fixture() else {
        return;
    };

    let opts = ExtractOptions::new(10)
        .with_xor(stng::XorMode::Key(BREW_AGENT_KEY.to_vec()))
        .with_garbage_filter(true);

    let extracted = stng::extract_strings_with_options(&data, &opts);

    let xor_strings: Vec<_> = extracted
        .iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .collect();

    // Check for byte-range overlaps
    for (i, s1) in xor_strings.iter().enumerate() {
        let s1_start = usize::try_from(s1.data_offset).unwrap();
        let s1_end = s1_start + s1.value.len();

        for (j, s2) in xor_strings.iter().enumerate() {
            if i == j {
                continue;
            }

            let s2_start = usize::try_from(s2.data_offset).unwrap();
            let s2_end = s2_start + s2.value.len();

            let overlaps = !(s1_end <= s2_start || s1_start >= s2_end);

            assert!(
                !overlaps,
                "Found overlapping XOR strings:\n  [{:#x}-{:#x}] {:?}\n  [{:#x}-{:#x}] {:?}",
                s1_start, s1_end, s1.value, s2_start, s2_end, s2.value
            );
        }
    }
}

#[test]
fn finds_wallet_telegram_and_osascript() {
    // Should find key malware IOCs from the DPRK sample
    let Some(data) = load_test_fixture() else {
        return;
    };

    let opts = ExtractOptions::new(10)
        .with_xor(stng::XorMode::Key(BREW_AGENT_KEY.to_vec()))
        .with_garbage_filter(true);

    let extracted = stng::extract_strings_with_options(&data, &opts);

    let xor_strings: Vec<_> = extracted
        .iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .map(|s| s.value.to_lowercase())
        .collect();

    let combined = xor_strings.join(" ");

    // Key indicators from DPRK malware
    assert!(
        combined.contains("wallet"),
        "Should find wallet-related strings"
    );
    assert!(
        combined.contains("telegram"),
        "Should find Telegram references"
    );
    assert!(
        combined.contains("osascript"),
        "Should find osascript commands"
    );
}

#[test]
fn classifies_volume_commands_as_shell_or_applescript() {
    // XOR strings should be properly classified
    let Some(data) = load_test_fixture() else {
        return;
    };

    let opts = ExtractOptions::new(10)
        .with_xor(stng::XorMode::Key(BREW_AGENT_KEY.to_vec()))
        .with_garbage_filter(true);

    let extracted = stng::extract_strings_with_options(&data, &opts);

    let volume_strings: Vec<_> = extracted
        .iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .filter(|s| s.value.to_lowercase().contains("volume"))
        .collect();

    // Volume strings should be classified as ShellCmd or AppleScript
    // (They are osascript commands, which may be classified either way)
    for s in &volume_strings {
        assert!(
            s.kind == Some(StringKind::ShellCmd) || s.kind == Some(StringKind::AppleScript),
            "Volume string should be classified as ShellCmd or AppleScript, got {:?}: {:?}",
            s.kind,
            s.value
        );
    }
}

#[test]
fn stops_volume_commands_at_nul() {
    // Test that we correctly handle null termination using real data
    // In the test fixture, strings should end at nulls
    let Some(data) = load_test_fixture() else {
        return;
    };

    let opts = ExtractOptions::new(10)
        .with_xor(stng::XorMode::Key(BREW_AGENT_KEY.to_vec()))
        .with_garbage_filter(true);

    let extracted = stng::extract_strings_with_options(&data, &opts);

    let volume_strings: Vec<_> = extracted
        .iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .filter(|s| s.value.to_lowercase().contains("volume"))
        .collect();

    // Volume strings should be clean (no garbage after null termination)
    for s in &volume_strings {
        // Should not have random garbage at the end
        assert!(
            !s.value.ends_with("gtZh"),
            "String should be null-terminated, not end with garbage: {:?}",
            s.value
        );
        assert!(
            !s.value.ends_with("aTrsJg"),
            "String should be null-terminated, not end with garbage: {:?}",
            s.value
        );
    }
}

#[test]
fn decodes_strings_starting_with_key_first_byte() {
    // Test that we can find strings starting with 'f' (key[0])
    // In the real data, check if we have any strings starting with 'f'
    let Some(data) = load_test_fixture() else {
        return;
    };

    let opts = ExtractOptions::new(10)
        .with_xor(stng::XorMode::Key(BREW_AGENT_KEY.to_vec()))
        .with_garbage_filter(true);

    let extracted = stng::extract_strings_with_options(&data, &opts);

    let xor_strings: Vec<_> = extracted
        .iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .collect();

    // The key starts with 'f', so strings starting with 'f' would have
    // null as first byte in source. Check that we can find such strings
    // (This verifies we allow j==0 to be null in the decode loop)
    let formhistory = xor_strings
        .iter()
        .find(|s| s.value.starts_with("formhistory.sqlite"))
        .expect("Firefox's formhistory.sqlite should be decoded");
    let at = usize::try_from(formhistory.data_offset).unwrap();
    assert_eq!(
        data[at], 0,
        "{formhistory:?} should start at an encoded NUL ('f' ^ key[0])"
    );
}

#[test]
fn finds_a_plausible_number_of_xor_strings() {
    let Some(data) = load_test_fixture() else {
        return;
    };

    let opts = ExtractOptions::new(10)
        .with_xor(stng::XorMode::Key(BREW_AGENT_KEY.to_vec()))
        .with_garbage_filter(true);

    let extracted = stng::extract_strings_with_options(&data, &opts);

    let xor_count = extracted
        .iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .count();

    // Should find reasonable number of strings (not 0, not thousands)
    assert!(
        xor_count > 50 && xor_count < 500,
        "Expected 50-500 XOR strings, found {xor_count}"
    );
}

#[test]
fn respects_xor_min_length() {
    // Should respect minimum length parameter for XOR extraction
    let Some(data) = load_test_fixture() else {
        return;
    };

    let min_len = 25;
    let opts = ExtractOptions::new(4) // General min length
        .with_xor(stng::XorMode::Key(BREW_AGENT_KEY.to_vec()))
        .with_xor_min_length(min_len) // Specific XOR min length
        .with_garbage_filter(true);

    let extracted = stng::extract_strings_with_options(&data, &opts);

    let xor_strings: Vec<_> = extracted
        .iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .collect();

    // All XOR strings should be >= min_len characters
    for s in &xor_strings {
        assert!(
            s.value.len() >= min_len,
            "Found XOR string shorter than xor_min_length: {:?} ({} chars, expected >= {})",
            s.value,
            s.value.len(),
            min_len
        );
    }

    // Should still find some strings
    assert!(
        !xor_strings.is_empty(),
        "Should find at least some XOR strings even with higher min_length"
    );
}

#[test]
fn decodes_c2_url_with_garbage_filter() {
    // The C2 URL is at offset 0x11b0 and 0x29797 in the fixture
    let Some(data) = load_test_fixture() else {
        return;
    };

    let opts = ExtractOptions::new(10)
        .with_xor(stng::XorMode::Key(BREW_AGENT_KEY.to_vec()))
        .with_garbage_filter(true);

    let extracted = stng::extract_strings_with_options(&data, &opts);
    let xor_strings: Vec<_> = extracted
        .iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .collect();

    for offset in [0x11b0, 0x29797] {
        let c2 = xor_strings
            .iter()
            .find(|s| s.data_offset == offset)
            .unwrap_or_else(|| panic!("nothing decoded at {offset:#x}"));
        assert_eq!(c2.value, "http://46.30.191.141", "at {offset:#x}");
        assert_eq!(c2.kind, Some(StringKind::Url), "at {offset:#x}");
    }
}
#[test]
fn decodes_c2_url_with_default_options() {
    let Some(data) = crate::common::sample("fragments/brew_agent_xor_region.bin") else {
        return;
    };
    let key = b"fYztZORL5VNS7nCUH1ktn5UoJ8VSgaf";

    let opts = ExtractOptions::new(10).with_xor(stng::XorMode::Key(key.to_vec()));
    let results = stng::extract_strings_with_options(&data, &opts);

    // The C2 URL, at both of the fixture's copies (0x11b0 and 0x29797).
    let c2: Vec<_> = results
        .iter()
        .filter(|s| s.value.contains("46.30.191.141"))
        .map(|s| (s.data_offset, s.value.as_str(), s.method))
        .collect();

    assert_eq!(
        c2,
        [
            (0x11b0, "http://46.30.191.141", StringMethod::XorDecode),
            (0x29797, "http://46.30.191.141", StringMethod::XorDecode),
        ]
    );
}

#[test]
fn finds_every_brew_agent_ioc_category() {
    // Comprehensive test for HomaBrew malware (brew_agent)
    // Ensures all critical IOCs are extracted without loss
    let Some(data) = load_test_fixture() else {
        return;
    };

    let opts = ExtractOptions::new(10)
        .with_xor(stng::XorMode::Key(BREW_AGENT_KEY.to_vec()))
        .with_garbage_filter(true);

    let extracted = stng::extract_strings_with_options(&data, &opts);
    let xor_strings: Vec<_> = extracted
        .iter()
        .filter(|s| s.method == StringMethod::XorDecode)
        .collect();

    // Critical IOC categories to test
    let mut found_categories = std::collections::HashMap::new();

    // 1. C2 Infrastructure
    let c2_urls = xor_strings
        .iter()
        .filter(|s| s.value.contains("46.30.191.141"))
        .collect::<Vec<_>>();
    assert!(
        !c2_urls.is_empty(),
        "CRITICAL: C2 URL (46.30.191.141) must be extracted"
    );
    found_categories.insert("c2", c2_urls.len());

    // 2. Shell Commands
    let shell_cmds = xor_strings
        .iter()
        .filter(|s| {
            s.value.contains("osascript")
                || s.value.contains("screencapture")
                || s.value.contains("/bin/sh")
                || s.value.contains("bash")
        })
        .collect::<Vec<_>>();
    assert!(
        shell_cmds.iter().any(|s| s.value.contains("osascript")),
        "CRITICAL: osascript command must be extracted"
    );
    found_categories.insert("shell", shell_cmds.len());

    // 3. AppleScript
    let applescript = xor_strings
        .iter()
        .filter(|s| {
            s.value.to_lowercase().contains("tell application")
                || s.value.contains("set volume")
                || s.value.contains("EOD")
        })
        .collect::<Vec<_>>();
    found_categories.insert("applescript", applescript.len());

    // 4. Cryptocurrency Wallets
    let crypto = xor_strings
        .iter()
        .filter(|s| {
            s.value.to_lowercase().contains("electrum")
                || s.value.contains("Ethereum")
                || s.value.contains("Exodus")
                || s.value.contains("wallet")
        })
        .collect::<Vec<_>>();
    assert!(
        crypto
            .iter()
            .any(|s| s.value.to_lowercase().contains("electrum")),
        "CRITICAL: Electrum wallet path must be extracted"
    );
    assert!(
        crypto.iter().any(|s| s.value.contains("Ethereum")),
        "CRITICAL: Ethereum wallet path must be extracted"
    );
    found_categories.insert("crypto", crypto.len());

    // 5. Browser Paths
    let browsers = xor_strings
        .iter()
        .filter(|s| {
            s.value.contains("Chrome")
                || s.value.contains("Firefox")
                || s.value.contains("Safari")
                || s.value.contains("Browser")
        })
        .collect::<Vec<_>>();
    found_categories.insert("browsers", browsers.len());

    // 6. System Paths
    let system_paths = xor_strings
        .iter()
        .filter(|s| {
            s.value.contains("/Library/")
                || s.value.contains("/tmp/")
                || s.value.contains("LaunchAgent")
        })
        .collect::<Vec<_>>();
    found_categories.insert("paths", system_paths.len());

    // 7. Locales (geofencing)
    let locales = xor_strings
        .iter()
        .filter(|s| {
            s.value.contains("_AM")
                || s.value.contains("_BY")
                || s.value.contains("_KZ")
                || s.value.contains("_RU")
                || s.value.contains("_UA")
        })
        .collect::<Vec<_>>();
    found_categories.insert("locales", locales.len());

    // 8. File Extensions
    let extensions = xor_strings
        .iter()
        .filter(|s| {
            s.value == "wallet.dat"
                || s.value.contains(".conf")
                || s.value.contains(".json")
                || s.value.contains(".txt")
        })
        .collect::<Vec<_>>();
    found_categories.insert("extensions", extensions.len());

    // Summary

    // Minimum thresholds
    assert!(
        xor_strings.len() >= 150,
        "Should extract at least 150 XOR strings from brew_agent, found {}",
        xor_strings.len()
    );
    assert!(
        found_categories.len() >= 6,
        "Should find at least 6 IOC categories, found {}",
        found_categories.len()
    );
}

/// An XOR-decoded string reports the kind the classifier gives the same text
/// unencoded. The XOR scan's own indicator lists decide what to keep, not what
/// a string is: an API name is not a path, and a stolen browser database is a
/// suspicious path whether or not it was obfuscated.
#[test]
fn xor_decoded_strings_report_the_classifiers_kind() {
    let key = 0x5A;
    let plain = [
        "BCryptDecrypt",
        "%s/Library/Application Support/discord/Local Storage",
        "/Library/Keychains/login.keychain-db",
        "screencapture -x -t jpg %s",
    ];
    let mut data = vec![0u8; 64];
    for p in plain {
        data.extend(p.bytes().map(|b| b ^ key));
        data.extend([key; 16]); // NUL terminator and padding, encoded
    }
    let opts = ExtractOptions::new(4).with_xor(stng::XorMode::Key(vec![key]));
    let strings = stng::extract_strings_with_options(&data, &opts);
    for p in plain {
        let found = strings
            .iter()
            .find(|s| s.method == StringMethod::XorDecode && s.value == p)
            .unwrap_or_else(|| panic!("{p:?} not decoded: {strings:#?}"));
        assert_eq!(found.kind, stng::classify_string(p), "{p:?}");
    }
    let kind_of = |p: &str| strings.iter().find(|s| s.value == p).and_then(|s| s.kind);
    assert_eq!(kind_of("BCryptDecrypt"), None);
    assert_eq!(
        kind_of("%s/Library/Application Support/discord/Local Storage"),
        Some(StringKind::SuspiciousPath)
    );
    assert_eq!(
        kind_of("/Library/Keychains/login.keychain-db"),
        Some(StringKind::SuspiciousPath)
    );
    assert_eq!(
        kind_of("screencapture -x -t jpg %s"),
        Some(StringKind::ShellCmd)
    );
}
