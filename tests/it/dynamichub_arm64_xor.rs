use stng::{ExtractOptions, StringKind, StringMethod};

#[test]
fn decodes_arm64_stack_xor_strings_and_key() {
    let Some(sample_path) = crate::common::sample_path("macho/DynamicHub") else {
        return;
    };

    let data = std::fs::read(sample_path).expect("failed to read DynamicHub sample");
    let opts = ExtractOptions::new(4);
    let results = stng::extract_strings_with_options(&data, &opts);

    let decoded = results
        .iter()
        .find(|s| s.value == "killall Terminal")
        .expect("missing ARM64 stack-XOR decoded system() argument");

    assert_eq!(decoded.method, StringMethod::XorStackPair);

    // The pad that decodes `killall Terminal`, one of the sample's four keys.
    let xor_key = results
        .iter()
        .find(|s| {
            s.kind == Some(StringKind::XorKey)
                && s.value == "0xff19765d94e37e6e85ec4f5b1a3ad577734d3269b8c8ab49b9e771fc8e769ee4"
        })
        .expect("missing recovered ARM64 stack-XOR key entry");
    assert_eq!(xor_key.method, StringMethod::XorStackPair);
    // Located at the store that wrote the pad, which precedes the call.
    assert_eq!(xor_key.data_offset % 4, 0);
    assert!(xor_key.data_offset < decoded.data_offset);

    for expected in [
        // dscl's flag is `-authonly`; the user name follows at run time.
        "dscl . -authonly '",
        "Library/Keychains/login.keychain",
        "BraveSoftware/Brave-Browser",
        "Cookies",
        "Login Data",
        ".electrum/wallets",
        "Exodus",
        "Atomic",
        "Monero/wallets",
        "wallet.dat",
        "Ledger Live",
        "ledger-wallet",
        "osascript -e 'display dialog \"",
    ] {
        assert!(
            results
                .iter()
                .any(|s| s.value == expected && s.method == StringMethod::XorStackPair),
            "missing broadened ARM64 stack-XOR decoded string: {expected}"
        );
    }
}
