use super::*;
use goblin::{Object, mach::Mach};
fn specimen() -> Option<&'static [u8]> {
    crate::test_sample("macho/rust_heap_xor_installer_universal.macho")
}
fn thin(file: &'static [u8]) -> &'static [u8] {
    &file[8192..8192 + 4143304]
}
fn macho(bytes: &[u8]) -> MachO<'_> {
    let Object::Mach(Mach::Binary(m)) = Object::parse(bytes).unwrap() else {
        panic!("thin")
    };
    m
}
fn code(file: &'static [u8]) -> Region<'static> {
    let m = macho(thin(file));
    for seg in &m.segments {
        for (s, b) in seg.sections().unwrap() {
            if s.name().ok() == Some("__text") {
                return Region {
                    addr: s.addr,
                    offset: s.offset.into(),
                    bytes: b,
                };
            }
        }
    }
    panic!("code")
}
fn num(row: &serde_json::Value, key: &str) -> u64 {
    u64::from_str_radix(row[key].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}
#[test]
fn every_reviewed_extension_id_and_key_helper_matches_independent_reconstruction() {
    let Some(file) = specimen() else { return };
    let rows: Vec<serde_json::Value> = serde_json::from_slice(crate::test_fixture(
        "testdata/macho/rust_pointer_xor_expected.json",
    ))
    .unwrap();
    assert_eq!(rows.len(), 298);
    let code = code(file);
    let out = extract_macho(&macho(thin(file)), 8192, 4);
    for row in rows {
        assert_eq!(
            fold_helper(
                &code,
                num(&row, "helper"),
                num(&row, "base"),
                num(&row, "seed")
            ),
            Some(num(&row, "key"))
        );
        let offset = num(&row, "ciphertext") - 0x100000000 + 8192;
        assert!(
            out.iter().any(|s| s.value == row["text"].as_str().unwrap()
                && s.data_offset == offset
                && s.data_len == 32
                && s.method == StringMethod::XorDecode),
            "missing {row}"
        );
    }
}
#[test]
fn all_three_padded_endpoints_and_fat_offsets_are_preserved() {
    let Some(file) = specimen() else { return };
    let m = macho(thin(file));
    let out = extract_macho(&m, 8192, 4);
    for (value, offset) in [
        ("https://cloudproxy.link/m/opened", 2853402),
        ("https://cloudproxy.link/m/decode", 2853509),
        ("https://cloudproxy.link/db/debug", 2853589),
    ] {
        assert!(
            out.iter().any(|s| s.value.trim_end() == value
                && s.data_offset == offset
                && s.data_len == 32)
        );
    }
    let plain = extract_macho(&m, 0, 4);
    assert_eq!(plain.len(), out.len());
    for (a, b) in plain.iter().zip(out) {
        assert_eq!(a.value, b.value);
        assert_eq!(a.data_offset + 8192, b.data_offset);
    }
    assert!(extract_macho(&m, u64::MAX, 4).is_empty());
    assert!(extract_macho(&m, 0, 513).is_empty());
}
fn setups(code: &Region<'_>) -> Vec<(u64, Setup)> {
    memchr::memmem::find_iter(code.bytes, SETUP)
        .filter_map(|hit| {
            [11, 12, 14, 15].into_iter().find_map(|back| {
                let addr = code.addr + hit.checked_sub(back)? as u64;
                read_setup(code, addr).map(|s| (addr, s))
            })
        })
        .collect()
}
#[test]
fn required_setup_and_loop_instructions_reject_mutation_and_truncation() {
    let Some(file) = specimen() else { return };
    let original = code(file);
    for (_, setup) in setups(&original)
        .into_iter()
        .filter(|(_, s)| read_loop(&original, s).is_some())
        .take(3)
    {
        let begin = setup.after as usize - original.addr as usize;
        let mut d = original.decoder(setup.after, 192).unwrap();
        loop {
            let i = d.decode();
            if i.mnemonic() == Mnemonic::Call {
                break;
            }
            let p = (i.ip() - original.addr) as usize;
            let mut b = original.bytes.to_vec();
            b[p] = 0xcc;
            let code = Region {
                bytes: &b,
                addr: original.addr,
                offset: original.offset,
            };
            assert!(read_loop(&code, &setup).is_none(), "loop {:x}", i.ip());
            if d.position() >= 192 {
                panic!("expected consumer call")
            }
        }
        for end in begin..begin + 4 {
            let truncated = Region {
                bytes: &original.bytes[..end],
                addr: original.addr,
                offset: original.offset,
            };
            assert!(read_loop(&truncated, &setup).is_none());
        }
    }
    let (addr, _) = setups(&original).remove(0);
    let mut d = original.decoder(addr, 64).unwrap();
    for _ in 0..8 {
        let i = d.decode();
        let p = (i.ip() - original.addr) as usize;
        let mut b = original.bytes.to_vec();
        b[p] = 0xcc;
        let code = Region {
            bytes: &b,
            addr: original.addr,
            offset: original.offset,
        };
        assert!(read_setup(&code, addr).is_none());
    }
}
#[test]
fn helper_grammar_rejects_memory_unknown_calls_truncation_and_work_overflow() {
    let prefix = [0x55, 0x48, 0x89, 0xe5];
    for middle in [
        vec![0x48, 0x8b, 0x07],
        vec![0xe8, 0, 0, 0, 0],
        vec![0x0f, 0x0b],
        [0x48, 0x89, 0xf8].repeat(25),
    ] {
        let mut b = prefix.to_vec();
        b.extend(middle);
        b.extend([0x5d, 0xc3]);
        let code = Region {
            addr: 0,
            offset: 0,
            bytes: &b,
        };
        assert!(fold_helper(&code, 0, 0x1000, 1).is_none());
    }
    let good = [
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0xf8, 0x48, 0x83, 0xc0, 0x10, 0x5d, 0xc3,
    ];
    let code = Region {
        addr: 0,
        offset: 0,
        bytes: &good,
    };
    assert_eq!(fold_helper(&code, 0, 0x1000, 1), Some(0x1010));
    for end in 0..good.len() {
        let code = Region {
            addr: 0,
            offset: 0,
            bytes: &good[..end],
        };
        assert!(fold_helper(&code, 0, 0x1000, 1).is_none());
    }
}
#[test]
fn matching_consumer_length_requires_exact_argument_and_no_intervening_branch() {
    for (b, want) in [
        (&[0x6a, 0x20, 0x5a, 0xe8, 0, 0, 0, 0][..], true),
        (&[0x6a, 0x1f, 0x5a, 0xe8, 0, 0, 0, 0], false),
        (&[0x6a, 0x20, 0x58, 0xe8, 0, 0, 0, 0], false),
        (&[0x6a, 0x20, 0x5a, 0xeb, 0, 0xe8, 0, 0, 0, 0], false),
    ] {
        let code = Region {
            addr: 0,
            offset: 0,
            bytes: b,
        };
        assert_eq!(matching_call_length(&code, 0, 32), want);
    }
}
#[test]
fn region_bounds_and_unsupported_cpu_reject() {
    let Some(file) = specimen() else { return };
    let region = Region {
        addr: 100,
        offset: 0,
        bytes: &[1, 2, 3, 4],
    };
    assert_eq!(region.at(100, 4), Some(&[1, 2, 3, 4][..]));
    assert!(region.at(99, 1).is_none());
    assert!(region.at(103, 2).is_none());
    assert!(region.at(100, usize::MAX).is_none());
    assert!(region.decoder(99, 4).is_none());
    let mut b = thin(file).to_vec();
    b[4..8].copy_from_slice(&0x0100000cu32.to_le_bytes());
    assert!(extract_macho(&macho(&b), 0, 4).is_empty());
}

fn replace_code(file: &'static [u8], new_code: &[u8], addr: u64) -> Vec<u8> {
    let mut b = thin(file).to_vec();
    let word = |b: &[u8], p| u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize;
    let mut command = 32;
    for _ in 0..word(&b, 16) {
        if word(&b, command) == 0x19 {
            for i in 0..word(&b, command + 64) {
                let p = command + 72 + i * 80;
                if b[p..p + 16].split(|c| *c == 0).next().unwrap() == b"__text" {
                    let offset = b.len() as u32;
                    b[p + 32..p + 40].copy_from_slice(&addr.to_le_bytes());
                    b[p + 40..p + 48].copy_from_slice(&(new_code.len() as u64).to_le_bytes());
                    b[p + 48..p + 52].copy_from_slice(&offset.to_le_bytes());
                    b.extend_from_slice(new_code);
                    return b;
                }
            }
        }
        command += word(&b, command + 4);
    }
    panic!("text section")
}
#[test]
fn code_and_candidate_limits_are_enforced_with_valid_later_candidates() {
    let Some(file) = specimen() else { return };
    let original = code(file);
    assert!(
        !extract_macho(
            &macho(&replace_code(file, original.bytes, original.addr)),
            0,
            4
        )
        .is_empty()
    );
    let mut oversized = original.bytes.to_vec();
    oversized.resize(MAX_CODE + 1, 0);
    assert!(extract_macho(&macho(&replace_code(file, &oversized, original.addr)), 0, 4).is_empty());
    let mut crowded = SETUP.repeat(MAX_CANDIDATES);
    let prefix = crowded.len();
    crowded.extend_from_slice(original.bytes);
    let addr = original.addr - prefix as u64;
    let relocated = Region {
        addr,
        offset: 0,
        bytes: &crowded,
    };
    // Existing instruction VAs remain unchanged; an original candidate is still valid.
    let (at, old) = setups(&original)
        .into_iter()
        .find(|(_, s)| read_loop(&original, s).is_some())
        .unwrap();
    let new = read_setup(&relocated, at).unwrap();
    assert_eq!(read_loop(&original, &old), read_loop(&relocated, &new));
    assert!(fold_helper(&relocated, new.helper, new.base, new.seed).is_some());
    assert!(extract_macho(&macho(&replace_code(file, &crowded, addr)), 0, 4).is_empty());
}
#[test]
fn invalid_endpoint_bytes_do_not_suppress_other_valid_literals() {
    let Some(file) = specimen() else { return };
    let original = extract_macho(&macho(thin(file)), 0, 4);
    let offset = 2853509 - 8192;
    for new_plain in [0, 1, 0xff] {
        let mut b = thin(file).to_vec();
        b[offset] ^= b'h' ^ new_plain;
        let out = extract_macho(&macho(&b), 0, 4);
        assert!(!out.iter().any(|s| s.data_offset == offset as u64));
        assert_eq!(out.len() + 1, original.len());
    }
}

/// The setup is one build's template with a few free fields. The scratch
/// register that re-reads the seed slot is one (renaming `rax` to `rdx` in
/// every setup changes nothing); the `rcx` slot pointer is fixed, and
/// renaming it leaves nothing to match.
#[test]
fn setup_scratch_register_is_free_and_slot_pointer_is_fixed() {
    let Some(file) = specimen() else { return };
    let original = code(file);
    let values = |bytes: &[u8]| -> Vec<String> {
        let mut v: Vec<_> = extract_macho(&macho(&replace_code(file, bytes, original.addr)), 0, 4)
            .into_iter()
            .map(|s| s.value)
            .collect();
        v.sort();
        v
    };
    let baseline = values(original.bytes);
    assert!(!baseline.is_empty());

    let at = |addr: u64| (addr - original.addr) as usize;
    let mut scratch = original.bytes.to_vec();
    let mut slot = original.bytes.to_vec();
    let mut renamed = 0;
    for (addr, _) in setups(&original) {
        let mut d = original.decoder(addr, 64).unwrap();
        let s: Vec<Instruction> = (0..8).map(|_| d.decode()).collect();
        // lea rax,[rbp+d8] (48 8d 45 d8); mov esi,[rax] (8b 30)
        let (lea, mov) = (at(s[5].ip()), at(s[6].ip()));
        if s[5].op0_register() == Register::RAX && s[5].len() == 4 && s[6].len() == 2 {
            scratch[lea + 2] = (scratch[lea + 2] & !0x38) | (2 << 3); // reg: rdx
            scratch[mov + 1] = (scratch[mov + 1] & !0x07) | 2; // rm: [rdx]
            renamed += 1;
        }
        // rcx -> rdx throughout: lea rcx,[rbp+disp] (ModRM after 48 8d);
        // mov [rcx],rax;
        // mov rdi,[rcx]; mov dword [rcx],imm32.
        assert_eq!([s[2].len(), s[3].len(), s[4].len()], [3, 3, 6]);
        let lea_rcx = at(s[1].ip());
        slot[lea_rcx + 2] = (slot[lea_rcx + 2] & !0x38) | (2 << 3);
        for modrm in [at(s[2].ip()) + 2, at(s[3].ip()) + 2, at(s[4].ip()) + 1] {
            slot[modrm] = (slot[modrm] & !0x07) | 2;
        }
    }
    assert!(renamed > 0);
    assert_eq!(values(&scratch), baseline);
    assert!(values(&slot).is_empty());
}
