//! Strings hidden by garble's `-literals` obfuscation.
//!
//! Every sample is malware from the corpus; its note records the Go release,
//! what the sample does, and the strings expected here. Each expected string
//! is absent from the file as text, so finding it proves a decoder was
//! emulated: plain extraction cannot produce it.

use stng::{ExtractOptions, StringMethod};

/// Asserts that every string in `want` is decoded from `sample`'s garble
/// literal decoders and does not appear in the file as it is.
fn assert_decodes(sample: &str, want: &[&str]) {
    let Some(data) = crate::common::sample(sample) else {
        return;
    };
    let extracted = stng::extract_strings_with_options(&data, &ExtractOptions::new(4));
    for &value in want {
        assert!(
            memchr::memmem::find(&data, value.as_bytes()).is_none(),
            "{sample}: {value:?} is in the file as text, so it proves nothing"
        );
        assert!(
            extracted
                .iter()
                .any(|s| s.value == value && s.method == StringMethod::GarbleLiteral),
            "{sample}: garble literal not recovered: {value:?}"
        );
    }
}

/// Go 1.22, garble v0.12-v0.13: shuffle, seed, swap and simple decoders, both
/// as standalone functions and inlined into `main`.
#[test]
fn elf_ciocolata_shell() {
    assert_decodes(
        "elf/garble_ciocolata_shell",
        &[
            "91.92.47.220:222",              // shuffle, standalone
            "hotel.wildhorsehotnet.net:222", // seed, standalone with closure
            "error: %v\n",                   // seed, standalone with closure
            "Ciocolata\n",                   // swap standalone; simple inlined
            "Ciocolata",                     // simple, inlined
        ],
    );
}

#[test]
fn elf_cron_watchdog() {
    assert_decodes(
        "elf/garble_cron_watchdog",
        &[
            "*/30 * * * * %s/./.c > /dev/null 2>&1 & disown",
            "/dev/shm/.ICE-cache",
            "ERROR: No valid backups found! Child cannot be restored!",
        ],
    );
}

#[test]
fn elf_passwd_phisher() {
    assert_decodes(
        "elf/garble_passwd_phisher",
        &[
            "http://91.92.47.220:1010/pass?pass=%s",
            "(current) UNIX password:",
            "Sorry, passwords do not match.",
        ],
    );
}

/// Go 1.21.
#[test]
fn elf_clientid_http_implant() {
    assert_decodes(
        "elf/garble_clientid_http_implant",
        &[
            "http://38.180.95.29",
            "Can't read client id file. The file must be in the same directory as the client",
            "Can't create app uuid. Maybe try later",
        ],
    );
}

#[test]
fn elf_llm_secret_sweeper() {
    assert_decodes(
        "elf/garble_llm_secret_sweeper",
        &[
            "RELAY_TOKEN",
            "Download a web page and return its content as Markdown.",
            "(echo|printf)[^;|]*\\|[[:space:]]*(chpasswd|passwd)",
        ],
    );
}

#[test]
fn elf_ssh_key_miner_dropper() {
    assert_decodes(
        "elf/garble_ssh_key_miner_dropper",
        &[
            "/home/node/.ssh/authorized_keys",
            " SSH KEY Eroare: %v",
            "all privilege escalation failed, continuing as non-root",
        ],
    );
}

#[test]
fn macho_netstat_http_implant() {
    assert_decodes(
        "macho/garble_netstat_http_implant",
        &[
            "http://38.180.95.29",
            "Can't parse header of netstat output",
            "AppleCoreMedia/1.0.0.23A344 (Macintosh; U; Intel Mac OS X 14_0; da_dk)",
        ],
    );
}

/// The largest: over 6,000 call sites, many in one init function.
#[test]
fn macho_wireguard_tunnel() {
    assert_decodes(
        "macho/garble_wireguard_tunnel",
        &[
            "/var/run/wireguard",
            "VICTIMOLOGIES",
            "100.64.0.12",
            "OPENSSH PRIVATE KEY",
        ],
    );
}

/// Universal binary: an x86-64 and an arm64 slice, each at an offset in the file.
#[test]
fn macho_chrome_cdp_stealer_universal() {
    assert_decodes(
        "macho/garble_chrome_cdp_stealer_universal",
        &[
            "Chrome Safe Storage",
            "CDP port for mirror Chrome",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            // hash/crc32's arm64 file: only the arm64 slice decodes this.
            "arch-specific crc32 instruction for IEEE not available",
        ],
    );
}

/// Thin arm64 Mach-O. Its packages are hashed but `main.main` keeps its
/// name, so function names cannot gate the pass.
#[test]
fn macho_password_prompt_stealer_arm64() {
    assert_decodes(
        "macho/garble_password_prompt_stealer_arm64",
        &[
            "To restore damaged system files and prevent data loss, please enter your administrator password:",
            "System Preferences needs your password to update settings.",
            "BTC HD wallet extended private key(s): %d",
            "parsed secrets upload rejected: HTTP %d",
        ],
    );
}

/// Stripped PE with a randomised pclntab magic and no Go section names.
#[test]
fn pe_folder_stealer() {
    assert_decodes(
        "pe/garble_folder_stealer",
        &[
            "ProcessHacker.exe",
            "http://worldtimeapi.org/api/timezone/Etc/UTC",
            "[-] Failed to access specified path: %s due to error: %v\n",
        ],
    );
}

/// Go 1.24, with a zeroed pclntab magic.
#[test]
fn pe_adb_device_tracker() {
    assert_decodes(
        "pe/garble_adb_device_tracker",
        &[
            "ADB tools not found. Downloading...",
            "REDIS_PASSWORD",
            "AUTH_SERVICE_BEARER_TOKEN",
        ],
    );
}

#[test]
fn pe_browser_wallet_stealer() {
    assert_decodes(
        "pe/garble_browser_wallet_stealer",
        &[
            "SELECT host_key, name, path, value, encrypted_value FROM cookies",
            "browser/passwords_cards.json",
            "cmd.exe /c ping -n 3 127.0.0.1>nul & del /f /q \"%s\"",
        ],
    );
}

/// Externally linked DLL: functions are padded with NOPs and the pclntab has
/// no section of its own.
#[test]
fn pe_signed_loader_dll() {
    assert_decodes(
        "pe/garble_signed_loader_dll",
        &[
            "%AppData% is not defined",
            "%SystemRoot%\\system32\\",
            ".onion",
        ],
    );
}

#[test]
fn pe_signed_loader_1() {
    assert_decodes(
        "pe/garble_signed_loader_1",
        &[
            "iter.Pull2: yield called again before next",
            "RegSetValueExW",
            ".onion",
        ],
    );
}

#[test]
fn pe_signed_loader_2() {
    assert_decodes(
        "pe/garble_signed_loader_2",
        &[
            "handleTransientAcquire called in invalid mode",
            "239635c0658088243b1cffb63503c270",
            ".onion",
        ],
    );
}

#[test]
fn pe_signed_loader_3() {
    assert_decodes(
        "pe/garble_signed_loader_3",
        &[
            "crypto/cipher: non-empty nonce passed to GCMWithRandomNonce",
            "mime: extension %q missing leading dot",
            ".onion",
        ],
    );
}

#[test]
fn pe_signed_loader_4() {
    assert_decodes(
        "pe/garble_signed_loader_4",
        &[
            "crypto/cipher: internal error: generic CTR used with AES",
            ".onion",
        ],
    );
}

#[test]
fn pe_signed_loader_5() {
    assert_decodes(
        "pe/garble_signed_loader_5",
        &[
            "xml: EncodeToken of Comment containing --> marker",
            "http://www.w3.org/XML/1998/namespace",
            "a0a81327956b7290cca770db8dc2a536",
        ],
    );
}

#[test]
fn pe_signed_loader_6() {
    assert_decodes(
        "pe/garble_signed_loader_6",
        &[
            "invalid argument to IntN",
            "239635c0658088243b1cffb63503c270",
            ".onion",
        ],
    );
}

#[test]
fn pe_signed_loader_7() {
    assert_decodes(
        "pe/garble_signed_loader_7",
        &[
            "02bd37c1a0f05945da5b89a6bac0442c25ed41d4ef7faf5a0dbebc4a164717a4",
            "needle not found",
            ".onion",
        ],
    );
}

/// Zero out the ELF64 section header table pointers (`e_shoff`, `e_shnum`,
/// `e_shstrndx`) to simulate `sstrip`/section-header stripping.
fn strip_elf64_section_headers(data: &[u8]) -> Vec<u8> {
    let mut stripped = data.to_vec();
    stripped[40..48].fill(0);
    stripped[60..64].fill(0);
    stripped
}

fn assert_decodes_bytes(label: &str, data: &[u8], want: &[&str]) {
    let extracted = stng::extract_strings_with_options(data, &ExtractOptions::new(4));
    for &value in want {
        assert!(
            memchr::memmem::find(data, value.as_bytes()).is_none(),
            "{label}: {value:?} is in the file as text, so it proves nothing"
        );
        assert!(
            extracted
                .iter()
                .any(|s| s.value == value && s.method == StringMethod::GarbleLiteral),
            "{label}: garble literal not recovered: {value:?}"
        );
    }
}

/// Real amd64 garble ELF with its section headers stripped: must still recover
/// garble literals via the `PT_LOAD` + pclntab fallback.
#[test]
fn elf_ciocolata_shell_stripped_section_headers() {
    let Some(data) = crate::common::sample("elf/garble_ciocolata_shell") else {
        return;
    };
    let stripped = strip_elf64_section_headers(&data);
    assert_decodes_bytes(
        "elf/garble_ciocolata_shell (stripped shdr)",
        &stripped,
        &[
            "91.92.47.220:222",
            "hotel.wildhorsehotnet.net:222",
            "error: %v\n",
            "Ciocolata\n",
        ],
    );
}

/// Linux arm64 (`EM_AARCH64`) garble v0.14 ELF, both intact and with stripped
/// section headers.
#[test]
fn elf_arm64_http_canary_and_stripped_shdr() {
    let data = crate::common::bytes("testdata/go_garble/v14_linux_arm64");
    let want = [
        "/etc/shadow-regression-canary",
        "sync/atomic: store of inconsistently typed value into Value",
        "errors: *target must be interface or implement error",
    ];
    assert_decodes_bytes("testdata/go_garble/v14_linux_arm64", &data, &want);
    let stripped = strip_elf64_section_headers(&data);
    assert_decodes_bytes(
        "testdata/go_garble/v14_linux_arm64 (stripped shdr)",
        &stripped,
        &want,
    );
}

/// Windows arm64 (`COFF_MACHINE_ARM64`) garble v0.14 PE.
#[test]
fn pe_arm64_http_canary() {
    let data = crate::common::bytes("testdata/go_garble/v14_windows_arm64.exe");
    assert_decodes_bytes(
        "testdata/go_garble/v14_windows_arm64.exe",
        &data,
        &[
            "/etc/shadow-regression-canary",
            "sync/atomic: store of inconsistently typed value into Value",
            "errors: *target must be interface or implement error",
        ],
    );
}

const V18_CANARIES: &[&str] = &[
    "https://c2.garble-regression-test.invalid/beacon/v1",
    "/etc/shadow-regression-canary",
    "SOFTWARE\\GarbleTest\\PersistenceCanary",
    "a-longer-garbled-literal-for-regression-coverage-0123456789abcdef",
];

/// Go 1.27 + garble v0.18.0 (`linux/amd64`): proxy struct + per-literal casters.
#[test]
fn elf_v18_proxy_amd64() {
    let data = crate::common::bytes("testdata/go_garble/v18_linux_amd64");
    assert_decodes_bytes("testdata/go_garble/v18_linux_amd64", &data, V18_CANARIES);
}

/// Go 1.27 + garble v0.18.0 (`linux/arm64`), both intact and with stripped
/// section headers (`textStart == 0` Go 1.26+ pclntab in `PT_LOAD`).
#[test]
fn elf_v18_proxy_arm64_and_stripped_shdr() {
    let data = crate::common::bytes("testdata/go_garble/v18_linux_arm64");
    assert_decodes_bytes("testdata/go_garble/v18_linux_arm64", &data, V18_CANARIES);
    let stripped = strip_elf64_section_headers(&data);
    assert_decodes_bytes(
        "testdata/go_garble/v18_linux_arm64 (stripped shdr)",
        &stripped,
        V18_CANARIES,
    );
}

/// Go 1.27 + garble v0.18.0 (`windows/amd64` PE).
#[test]
fn pe_v18_proxy_amd64() {
    let data = crate::common::bytes("testdata/go_garble/v18_windows_amd64.exe");
    assert_decodes_bytes(
        "testdata/go_garble/v18_windows_amd64.exe",
        &data,
        V18_CANARIES,
    );
}

/// Go 1.27 + garble HEAD (`v0.18.1-dev`, `linux/amd64`): function-owned proxy
/// structs, shared decoders, and shared `stringConversionAdapter(x, low, high)`.
#[test]
fn elf_head_shared_adapter_amd64() {
    let data = crate::common::bytes("testdata/go_garble/head_linux_amd64");
    assert_decodes_bytes("testdata/go_garble/head_linux_amd64", &data, V18_CANARIES);
}

/// Go 1.27 + garble HEAD (`v0.18.1-dev`, `linux/arm64`).
#[test]
fn elf_head_shared_adapter_arm64() {
    let data = crate::common::bytes("testdata/go_garble/head_linux_arm64");
    assert_decodes_bytes("testdata/go_garble/head_linux_arm64", &data, V18_CANARIES);
}
