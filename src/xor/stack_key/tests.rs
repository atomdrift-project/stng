use super::*;

const BASE: u64 = 0x1_4000_0000;
const TEXT: usize = 0x1000;
const DECODER: usize = 0x1800;
const RDATA: usize = 0x2000;
const CIPHER: usize = 0x2800;
const UNWIND: usize = 0x2f00;
const PDATA: usize = 0x3000;

/// `mov al,[r8]; xor [rcx],al; inc rcx; dec edx; jnz loop; ret`
const XOR_LOOP: &[u8] = &[
    0x41, 0x8a, 0x00, 0x30, 0x01, 0x48, 0xff, 0xc1, 0xff, 0xca, 0x75, 0xf4, 0xc3,
];

/// The unoptimized form: `movzx eax,byte [r8]; movzx r9d,byte [rcx];
/// xor eax,r9d; mov [rcx],al; inc rcx; dec rdx; jnz loop; ret`
const WIDE_XOR_LOOP: &[u8] = &[
    0x41, 0x0f, 0xb6, 0x00, 0x44, 0x0f, 0xb6, 0x09, 0x44, 0x31, 0xc8, 0x88, 0x01, 0x48, 0xff, 0xc1,
    0x48, 0xff, 0xca, 0x75, 0xeb, 0xc3,
];

/// How the fixture passes the arguments.
#[derive(Clone, Copy, Default)]
struct Shape {
    /// Key in RDX and length in R8D, rather than the reverse.
    swap: bool,
    /// As `-O0` code: spill the length and reload it, and pass the buffer
    /// through RAX.
    spill: bool,
}

#[derive(Clone, Copy)]
struct Site {
    plain: &'static [u8],
    key: &'static [u8],
    /// Load the ciphertext from .rdata through XMM0 rather than immediates.
    xmm: bool,
    /// Bytes the call claims, when not `plain.len()`.
    len: Option<u32>,
    /// Store through `[rsp+rax+0x20]` before the call.
    clobber: bool,
}

const fn site(plain: &'static [u8], key: &'static [u8]) -> Site {
    Site {
        plain,
        key,
        xmm: false,
        len: None,
        clobber: false,
    }
}

const SITES: [Site; 4] = [
    site(b"GetAsyncKeyState", b"1123"),
    site(b"edge_diagnostics", b"e71543873406"),
    Site {
        xmm: true,
        ..site(b"WinHttpOpen", b"119")
    },
    site(b"Winhttp.dll", b"8d846e"),
];

fn put(b: &mut [u8], at: usize, bytes: &[u8]) {
    b[at..at + bytes.len()].copy_from_slice(bytes);
}

fn put32(b: &mut [u8], at: usize, n: u32) {
    put(b, at, &n.to_le_bytes());
}

fn rel(from_next: usize, to: usize) -> [u8; 4] {
    (to as i64 - from_next as i64).to_le_bytes()[..4]
        .try_into()
        .unwrap()
}

/// Ciphertext of `s`, padded with bytes that are not part of the string.
fn cipher(s: &Site) -> [u8; 16] {
    let mut c = [0xa5; 16];
    for (i, &p) in s.plain.iter().enumerate() {
        c[i] = p ^ s.key[i % s.key.len()];
    }
    c
}

/// Call-site file offsets (equal to RVAs) and the image.
fn image(sites: &[Site], shape: Shape, decoder: &[u8]) -> (Vec<usize>, Vec<u8>) {
    let mut b = vec![0; 0x4000];
    put(&mut b, 0, b"MZ");
    put32(&mut b, 0x3c, 0x80);
    put(&mut b, 0x80, b"PE\0\0");
    put(&mut b, 0x84, &0x8664u16.to_le_bytes());
    put(&mut b, 0x86, &3u16.to_le_bytes());
    put(&mut b, 0x94, &240u16.to_le_bytes());
    put(&mut b, 0x96, &0x22u16.to_le_bytes());
    let opt = 0x98;
    put(&mut b, opt, &0x20bu16.to_le_bytes());
    put32(&mut b, opt + 16, TEXT as u32);
    put32(&mut b, opt + 20, TEXT as u32);
    put(&mut b, opt + 24, &BASE.to_le_bytes());
    put32(&mut b, opt + 32, 0x1000);
    put32(&mut b, opt + 36, 0x200);
    put32(&mut b, opt + 56, 0x4000);
    put32(&mut b, opt + 60, 0x400);
    put(&mut b, opt + 68, &2u16.to_le_bytes());
    put32(&mut b, opt + 108, 16);
    put32(&mut b, opt + 112 + 3 * 8, PDATA as u32);
    put32(&mut b, opt + 112 + 3 * 8 + 4, 24);
    for (i, (name, va, flags)) in [
        (b".text\0\0\0", TEXT, 0x6000_0020u32),
        (b".rdata\0\0", RDATA, 0x4000_0040),
        (b".pdata\0\0", PDATA, 0x4000_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let h = 0x188 + i * 40;
        put(&mut b, h, name);
        put32(&mut b, h + 8, 0x1000);
        put32(&mut b, h + 12, va as u32);
        put32(&mut b, h + 16, 0x1000);
        put32(&mut b, h + 20, va as u32);
        put32(&mut b, h + 36, flags);
    }

    let mut code = vec![0x48, 0x83, 0xec, 0x48]; // sub rsp, 0x48
    let mut calls = Vec::new();
    for (i, s) in sites.iter().enumerate() {
        let key = RDATA + 0x40 * i;
        put(&mut b, key, s.key);
        let c = cipher(s);
        let lea_key = |code: &mut Vec<u8>| {
            code.extend(if shape.swap {
                [0x48, 0x8d, 0x15]
            } else {
                [0x4c, 0x8d, 0x05]
            });
            code.extend(rel(TEXT + code.len() + 4, key));
        };
        if !shape.spill {
            lea_key(&mut code);
        }
        if s.xmm {
            let at = CIPHER + 0x10 * i;
            put(&mut b, at, &c);
            code.extend([0xf3, 0x0f, 0x6f, 0x05]); // movdqu xmm0, [rip+at]
            code.extend(rel(TEXT + code.len() + 4, at));
            code.extend([0xf3, 0x0f, 0x7f, 0x44, 0x24, 0x20]); // movdqu [rsp+0x20], xmm0
        } else {
            for (half, slot) in [(0, 0x20), (8, 0x28)] {
                code.extend([0x48, 0xb8]); // mov rax, imm64
                code.extend(&c[half..half + 8]);
                code.extend([0x48, 0x89, 0x44, 0x24, slot]); // mov [rsp+slot], rax
            }
        }
        let len = s.len.unwrap_or(s.plain.len() as u32);
        if shape.spill {
            code.extend([0x48, 0xc7, 0x44, 0x24, 0x18]); // mov qword [rsp+0x18], len
            code.extend(len.to_le_bytes());
            code.extend(if shape.swap {
                [0x4c, 0x8b, 0x44]
            } else {
                [0x48, 0x8b, 0x54]
            }); // mov r8|rdx, [rsp+0x18]
            code.extend([0x24, 0x18]);
            code.extend([0x48, 0x8d, 0x44, 0x24, 0x20]); // lea rax, [rsp+0x20]
            lea_key(&mut code);
            code.extend([0x48, 0x89, 0xc1]); // mov rcx, rax
        } else {
            code.extend(if shape.swap {
                vec![0x41, 0xb8]
            } else {
                vec![0xba]
            }); // mov r8d|edx, len
            code.extend(len.to_le_bytes());
            code.extend([0x48, 0x8d, 0x4c, 0x24, 0x20]); // lea rcx, [rsp+0x20]
        }
        if s.clobber {
            code.extend([0xc6, 0x44, 0x04, 0x20, 0x00]); // mov byte [rsp+rax+0x20], 0
        }
        calls.push(TEXT + code.len());
        code.push(0xe8);
        code.extend(rel(TEXT + code.len() + 4, DECODER));
    }
    code.extend([0x48, 0x83, 0xc4, 0x48, 0xc3]);
    assert!(TEXT + code.len() < DECODER);
    put(&mut b, TEXT, &code);
    put(&mut b, DECODER, decoder);
    put(&mut b, UNWIND, &[1, 0, 0, 0]);
    for (i, (begin, end)) in [
        (TEXT, TEXT + code.len()),
        (DECODER, DECODER + decoder.len()),
    ]
    .into_iter()
    .enumerate()
    {
        put32(&mut b, PDATA + i * 12, begin as u32);
        put32(&mut b, PDATA + i * 12 + 4, end as u32);
        put32(&mut b, PDATA + i * 12 + 8, UNWIND as u32);
    }
    (calls, b)
}

fn strings(b: &[u8]) -> Vec<ExtractedString> {
    extract(&PE::parse(b).unwrap(), b, 4)
}

fn values(b: &[u8]) -> Vec<String> {
    strings(b).into_iter().map(|s| s.value).collect()
}

#[test]
fn decodes_immediate_and_xmm_stack_buffers() {
    let (calls, b) = image(&SITES, Shape::default(), XOR_LOOP);
    let found = strings(&b);
    let want: Vec<_> = SITES
        .iter()
        .map(|s| std::str::from_utf8(s.plain).unwrap())
        .collect();
    assert_eq!(
        found.iter().map(|s| s.value.as_str()).collect::<Vec<_>>(),
        want
    );
    for (s, &call) in found.iter().zip(&calls) {
        assert_eq!(s.method, StringMethod::XorDecode);
        assert_eq!(s.data_offset, call as u64, "located at the call");
    }
    // Immediates: two movabs payloads, then the key.
    let spans: Vec<_> = found[0].source_spans().collect();
    assert_eq!(spans.len(), 3, "{spans:?}");
    assert_eq!(spans[0].1 + spans[1].1, 16);
    assert_eq!(spans[2], (RDATA as u64, 4));
    // XMM: the ciphertext in .rdata, then the key.
    let spans: Vec<_> = found[2].source_spans().collect();
    assert_eq!(
        spans,
        vec![((CIPHER + 0x20) as u64, 11), ((RDATA + 0x80) as u64, 3)]
    );
}

#[test]
fn accepts_key_and_length_in_either_register() {
    let (_, b) = image(
        &SITES,
        Shape {
            swap: true,
            ..Shape::default()
        },
        XOR_LOOP,
    );
    assert_eq!(values(&b).len(), SITES.len());
}

#[test]
fn follows_unoptimized_spills_and_widened_xor() {
    for swap in [false, true] {
        let (calls, b) = image(&SITES, Shape { swap, spill: true }, WIDE_XOR_LOOP);
        let found = strings(&b);
        assert_eq!(found.len(), SITES.len(), "swap {swap}");
        assert_eq!(found[0].value, "GetAsyncKeyState");
        assert_eq!(found[0].data_offset, calls[0] as u64);
    }
}

#[test]
fn indexed_store_spoils_the_frame() {
    let mut sites = SITES;
    sites[1].clobber = true;
    let (_, b) = image(&sites, Shape::default(), XOR_LOOP);
    let got = values(&b);
    assert!(!got.iter().any(|v| v.starts_with("edge")), "{got:?}");
    assert_eq!(got.len(), 3);
}

#[test]
fn needs_enough_sites_and_more_than_one_key() {
    let (_, b) = image(&SITES[..2], Shape::default(), XOR_LOOP);
    assert!(strings(&b).is_empty(), "two sites");
    let same = SITES.map(|s| Site { key: b"1123", ..s });
    let (_, b) = image(&same, Shape::default(), XOR_LOOP);
    assert!(strings(&b).is_empty(), "one key");
}

#[test]
fn needs_a_byte_xor_loop_in_the_callee() {
    for body in [
        &[0xc3][..],                                 // ret
        &[0x31, 0x01, 0xff, 0xca, 0x75, 0xfa, 0xc3], // dword xor
        &[0x41, 0x8a, 0x00, 0x30, 0x01, 0xc3],       // no loop
    ] {
        let (_, b) = image(&SITES, Shape::default(), body);
        assert!(strings(&b).is_empty(), "{body:x?}");
    }
}

#[test]
fn drops_unknown_bytes_and_unprintable_text() {
    let mut sites = SITES;
    sites[1].len = Some(24); // Past the 16 bytes written.
    let (_, b) = image(&sites, Shape::default(), XOR_LOOP);
    let got = values(&b);
    assert!(!got.iter().any(|v| v.starts_with("edge")), "{got:?}");
    assert_eq!(got.len(), 3);

    let mut sites = SITES;
    sites[0].plain = b"\x01\x02\x03\x04\x05\x06\x07\x08";
    let (_, b) = image(&sites, Shape::default(), XOR_LOOP);
    assert_eq!(values(&b).len(), 3);
}

#[test]
fn believes_a_decoder_only_after_two_decodes() {
    let mut sites = SITES;
    for s in &mut sites[1..] {
        s.len = Some(64);
    }
    let (_, b) = image(&sites, Shape::default(), XOR_LOOP);
    assert!(strings(&b).is_empty());
}

#[test]
fn skips_other_machines_and_missing_unwind_data() {
    let (_, good) = image(&SITES, Shape::default(), XOR_LOOP);
    let mut b = good.clone();
    put32(&mut b, 0x98 + 112 + 3 * 8, 0);
    put32(&mut b, 0x98 + 112 + 3 * 8 + 4, 0);
    assert!(strings(&b).is_empty(), "no .pdata");
    let mut b = good;
    put(&mut b, 0x84, &0xaa64u16.to_le_bytes()); // ARM64
    assert!(strings(&b).is_empty(), "not x86-64");
}

#[test]
fn register_slots() {
    assert_eq!(gpr(Register::RAX), Some((0, 8)));
    assert_eq!(gpr(Register::R15D), Some((15, 4)));
    assert_eq!(gpr(Register::R8W), Some((8, 2)));
    assert_eq!(gpr(Register::SPL), Some((4, 1)));
    assert_eq!(gpr(Register::R8L), Some((8, 1)));
    assert_eq!(gpr(Register::AH), Some((0, 0)));
    assert_eq!(gpr(Register::BH), Some((3, 0)));
    assert_eq!(gpr(Register::XMM0), None);
}

/// Asserts that the corpus sample `path` decodes to at least `want`.
fn corpus(path: &str, want: &[&str]) {
    let Some(data) = crate::test_sample(path) else {
        return;
    };
    let pe = PE::parse(data).unwrap();
    let got: Vec<_> = extract(&pe, data, 4).into_iter().map(|s| s.value).collect();
    for want in want {
        assert!(got.iter().any(|v| v == want), "{want} missing from {got:?}");
    }
}

// Citizen Lab "Protopterus" (December 2026): the same strings and keys built
// optimized (2026) and at -O0 (2024).
#[test]
fn decodes_protopterus_2026() {
    corpus(
        "pe/protopterus_2026.exe",
        &[
            "GetAsyncKeyState",
            "m.needtowatchthelist.com",
            "/abouttaskcurrent",
            "WinHttpOpenRequest",
            "OpenClipboard",
            "waveInAddBuffer",
            "edge_diagnostics",
            "RegSetValueExW",
        ],
    );
}

#[test]
fn decodes_protopterus_2024() {
    corpus(
        "pe/protopterus_2024.exe",
        &[
            "GetAsyncKeyState",
            "/abouttaskcurrent",
            "WinHttpSendRequest",
            "GetClipboardData",
            "pcalua.exe -a",
            "cmd.exe /c ping 127.0.0.1 -n 5 > nul & rmdir /s /q",
            "Content-Type: multipart/form-data; boundary=",
        ],
    );
}
