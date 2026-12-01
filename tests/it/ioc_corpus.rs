use stng::{
    ExtractOptions, Ioc, IocKind, KeyAlgorithm, StringMethod, extract_iocs,
    extract_strings_with_options,
};

const BREW_AGENT_KEY: &[u8] = b"fYztZORL5VNS7nCUH1ktn5UoJ8VSgaf";

#[derive(Debug)]
struct ExpectedIoc {
    kind: IocKind,
    value: &'static str,
    ports: Vec<u16>,
    count: u32,
    methods: Vec<StringMethod>,
    xor_key_bytes: Option<u32>,
}

fn expected(
    kind: IocKind,
    value: &'static str,
    ports: &[u16],
    count: u32,
    methods: &[StringMethod],
) -> ExpectedIoc {
    ExpectedIoc {
        kind,
        value,
        ports: ports.to_vec(),
        count,
        methods: methods.to_vec(),
        xor_key_bytes: None,
    }
}

fn xor_key(value: &'static str, bytes: u32, method: StringMethod) -> ExpectedIoc {
    ExpectedIoc {
        kind: IocKind::Key,
        value,
        ports: Vec::new(),
        count: 1,
        methods: vec![method],
        xor_key_bytes: Some(bytes),
    }
}

fn extract(path: &str, options: &ExtractOptions) -> Vec<Ioc> {
    let data = std::fs::read(path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let strings = extract_strings_with_options(&data, options);
    extract_iocs(&strings)
}

/// Checks the IOCs of the sample at `path`; `None` is a corpus sample that is
/// not checked out, already reported, and is skipped.
fn assert_exact(
    label: &str,
    path: Option<&str>,
    options: &ExtractOptions,
    expected_iocs: &[ExpectedIoc],
) {
    let Some(path) = path else { return };
    let actual = extract(path, options);
    assert_eq!(
        actual.len(),
        expected_iocs.len(),
        "{label} IOC inventory changed:\n{actual:#?}"
    );

    for (actual, expected) in actual.iter().zip(expected_iocs) {
        assert_eq!(actual.kind, expected.kind, "{label}: {actual:#?}");
        assert_eq!(actual.value, expected.value, "{label}: {actual:#?}");
        assert_eq!(actual.ports, expected.ports, "{label}: {actual:#?}");
        assert_eq!(actual.count, expected.count, "{label}: {actual:#?}");
        assert_eq!(
            actual
                .occurrences
                .iter()
                .map(|occurrence| occurrence.method)
                .collect::<Vec<_>>(),
            expected.methods,
            "{label}: {actual:#?}"
        );

        let key = actual.key.as_ref().map(|k| (k.algorithms.clone(), k.bytes));
        let expected_key = expected
            .xor_key_bytes
            .map(|bytes| (vec![KeyAlgorithm::Xor], bytes));
        assert_eq!(key, expected_key, "{label}: {actual:#?}");

        for occurrence in &actual.occurrences {
            assert!(
                !occurrence.source_spans.is_empty()
                    && occurrence.source_spans.iter().all(|span| span[1] > 0),
                "{label}: IOC lost source provenance: {actual:#?}"
            );
            assert!(
                occurrence.value_span[1] > 0,
                "{label}: IOC has an empty decoded-value span: {actual:#?}"
            );
        }
    }
}

/// Checks that the sample at `path` has no IOCs; `None` is skipped as in
/// [`assert_exact`].
fn assert_empty(label: &str, path: Option<&str>, options: &ExtractOptions) {
    let Some(path) = path else { return };
    let actual = extract(path, options);
    assert!(
        actual.is_empty(),
        "{label} produced false-positive IOCs:\n{actual:#?}"
    );
}

/// Exact manifests are intentional here. A contains-only assertion would prove
/// recall while silently allowing new false positives into a corpus-wide index.
#[test]
fn existing_testdata_ioc_manifest_is_exact() {
    let brew = [
        expected(
            IocKind::Ip,
            "46.30.191.141",
            &[],
            2,
            &[StringMethod::XorDecode, StringMethod::XorDecode],
        ),
        xor_key(
            "base64url:Zll6dFpPUkw1Vk5TN25DVUgxa3RuNVVvSjhWU2dhZg",
            31,
            StringMethod::RawScan,
        ),
    ];
    let brew_options = || {
        ExtractOptions::new(10)
            .with_xor(stng::XorMode::Key(BREW_AGENT_KEY.to_vec()))
            .with_garbage_filter(true)
    };
    assert_exact(
        "sanitized Brew XOR region",
        crate::common::sample_path("fragments/brew_agent_xor_region.bin"),
        &brew_options(),
        &brew,
    );
    assert_exact(
        "Brew full sample",
        crate::common::sample_path("macho/brew_agent"),
        &brew_options(),
        &brew,
    );

    assert_exact(
        "DynamicHub ARM64 stack XOR",
        crate::common::sample_path("macho/DynamicHub"),
        &ExtractOptions::new(4),
        &[
            xor_key(
                "base64url:_xl2XZTjfm6F7E9bGjrVd3NNMmm4yKtJuedx_I52nuQ",
                32,
                StringMethod::XorStackPair,
            ),
            // The same pad, extended to a 48-byte string.
            xor_key(
                "base64url:_xl2XZTjfm6F7E9bGjrVd3NNMmm4yKtJuedx_I52nuSX9U4SDNPrQH3qKZ_yuWmk",
                48,
                StringMethod::XorStackPair,
            ),
            // From `defaults -currentHost write ~/Library/Preference…`, cut
            // where its 48-byte pad ends.
            expected(
                IocKind::Path,
                "/Library/Preference",
                &[],
                1,
                &[StringMethod::XorStackPair],
            ),
        ],
    );

    assert_exact(
        "PoolRat",
        crate::common::sample_path("elf/poolrat"),
        &ExtractOptions::new(4),
        &[
            expected(
                IocKind::Hostname,
                "paxosfuture.com",
                &[],
                1,
                &[StringMethod::StackString],
            ),
            expected(
                IocKind::Path,
                "/tmp/xweb_log.md",
                &[],
                1,
                &[StringMethod::RawScan],
            ),
        ],
    );
    assert_exact(
        "ThemeForest RAT",
        crate::common::sample_path("elf/themeforestrat"),
        &ExtractOptions::new(4),
        &[expected(
            IocKind::Hostname,
            "paxosfuture.com",
            &[],
            1,
            &[StringMethod::StackString],
        )],
    );

    assert_exact(
        "WizardNet/QQ downloader",
        crate::common::sample_path("pe/wizardnet_downloader.dll"),
        &ExtractOptions::new(10),
        &[
            expected(
                IocKind::Hostname,
                "1.com",
                &[],
                1,
                &[StringMethod::WideString],
            ),
            expected(
                IocKind::Hostname,
                "c.pc.qq.com",
                &[],
                1,
                &[StringMethod::WideString],
            ),
            expected(
                IocKind::Hostname,
                "qbwupacc.imtt.qq.com",
                &[8080],
                1,
                &[StringMethod::WideString],
            ),
            expected(
                IocKind::Hostname,
                "s.pc.qq.com",
                &[],
                1,
                &[StringMethod::WideString],
            ),
            expected(
                IocKind::Hostname,
                "sc.qq.com",
                &[],
                1,
                &[StringMethod::WideString],
            ),
            expected(
                IocKind::Hostname,
                "wup.browser.qq.com",
                &[443],
                1,
                &[StringMethod::WideString],
            ),
            expected(
                IocKind::Hostname,
                "www.weiyun.com",
                &[],
                1,
                &[StringMethod::WideString],
            ),
        ],
    );

    // Kimwolf's sockaddr C2 is built in registers at a connect() call site,
    // which string extraction does not model.
    assert_exact(
        "vget",
        crate::common::sample_path("elf/vget_sample"),
        &ExtractOptions::new(4),
        &[expected(
            IocKind::Hostname,
            "fixupcount.s3.dualstack.ap-northeast-1.amazonaws.com",
            &[],
            1,
            &[StringMethod::RawScan],
        )],
    );
    assert_exact(
        "wallet report",
        crate::common::sample_path("macho/wallet_report_objc"),
        &ExtractOptions::new(4),
        &[expected(
            IocKind::Hostname,
            "api.telegram.org",
            &[],
            1,
            &[StringMethod::RawScan],
        )],
    );
    assert_exact(
        "BrickStorm",
        crate::common::sample_path("elf/brickstorm_linux_amd64"),
        &ExtractOptions::new(4),
        &[
            expected(
                IocKind::Ip,
                "1.1.1.1",
                &[],
                1,
                &[StringMethod::XorStackPair],
            ),
            expected(
                IocKind::Ip,
                "149.112.112.11",
                &[],
                1,
                &[StringMethod::XorStackPair],
            ),
            expected(
                IocKind::Ip,
                "149.112.112.112",
                &[],
                1,
                &[StringMethod::XorStackPair],
            ),
            expected(
                IocKind::Ip,
                "8.8.4.4",
                &[],
                1,
                &[StringMethod::XorStackPair],
            ),
            expected(
                IocKind::Ip,
                "8.8.8.8",
                &[],
                1,
                &[StringMethod::XorStackPair],
            ),
            expected(
                IocKind::Ip,
                "9.9.9.11",
                &[],
                1,
                &[StringMethod::XorStackPair],
            ),
            expected(
                IocKind::Ip,
                "9.9.9.9",
                &[],
                1,
                &[StringMethod::XorStackPair],
            ),
            expected(
                IocKind::Hostname,
                "service.systemsvcs.com",
                &[],
                1,
                &[StringMethod::XorStackPair],
            ),
        ],
    );

    // A Rust PE's hardcoded IP URL, named only from code; it went unseen
    // while Rust `.rdata` was excluded from the raw scan.
    assert_exact(
        "sorry ransomware",
        crate::common::sample_path("pe/sorry_ransomware.exe"),
        &ExtractOptions::new(4),
        &[expected(
            IocKind::Ip,
            "149.248.77.59",
            &[],
            1,
            &[StringMethod::RawScan],
        )],
    );

    // These fixtures contain versions, code-signature hosts, compiler/runtime
    // metadata, common system paths, malformed URLs, or bare filenames, but no
    // high-confidence IOC under the conservative contract.
    for (label, path, options) in [
        (
            "clean Linux",
            Some(crate::common::path("testdata/elf/hello_linux_amd64")),
            ExtractOptions::new(10),
        ),
        (
            "clean Windows",
            Some(crate::common::path(
                "testdata/pe/does-nothing-windows-amd64.exe",
            )),
            ExtractOptions::new(10)
                .with_xor(stng::XorMode::Auto)
                .with_xor_min_length(10),
        ),
        (
            "hello Windows",
            Some(crate::common::path("testdata/pe/hello_windows.exe")),
            ExtractOptions::new(4),
        ),
        (
            "goodboy certificate metadata",
            crate::common::sample_path("pe/goodboy-stage-01.exe"),
            ExtractOptions::new(4),
        ),
        (
            "sample stealer runtime paths",
            crate::common::sample_path("elf/sample-stealer"),
            ExtractOptions::new(4),
        ),
        (
            "ZyraVPN runtime paths",
            crate::common::sample_path("pe/zyravpn_tun2socks.exe"),
            ExtractOptions::new(4),
        ),
        (
            "KWorker malformed URL",
            crate::common::sample_path("elf/kworker_obfuscated_1"),
            ExtractOptions::new(4),
        ),
        (
            "ThreadRacer version and certificate metadata",
            crate::common::sample_path("pe/threadracer.exe"),
            ExtractOptions::new(4),
        ),
        (
            "RTC clean DLL",
            Some(crate::common::path("testdata/pe/rtc.dll")),
            ExtractOptions::new(4),
        ),
        (
            "Go PE compiler metadata",
            Some(crate::common::path("testdata/pe/gobump_windows_amd64.exe")),
            ExtractOptions::new(4),
        ),
    ] {
        assert_empty(label, path, &options);
    }

    for entry in std::fs::read_dir("testdata/garble").expect("read garble corpus") {
        let entry = entry.expect("read garble entry");
        let name = entry.file_name();
        let Some(sample) = name.to_str().and_then(|n| n.strip_suffix(".gz")) else {
            continue; // Go sources and notes sit beside the compressed samples.
        };
        let path = crate::common::path(&format!("testdata/garble/{sample}"));
        assert_empty(path, Some(path), &ExtractOptions::new(4));
    }
}
