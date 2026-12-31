use super::*;

const BASE: u32 = 0x40_0000;
const TEXT: usize = 0x400;
const DATA: usize = 0x1400;
const TEXT_RVA: u32 = 0x1000;
const DATA_RVA: u32 = 0x3000;

/// A PE with `code` in `.text` and `data` in `.rdata`.
fn pe(machine: u16, code: &[u8], data: &[u8]) -> Vec<u8> {
    let mut b = vec![0_u8; DATA + 0x400];
    let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    let wide = machine == 0x8664;
    put(0, b"MZ");
    put(0x3c, &0x80_u32.to_le_bytes());
    put(0x80, b"PE\0\0");
    put(0x84, &machine.to_le_bytes());
    put(0x86, &2_u16.to_le_bytes());
    let optional: u16 = if wide { 240 } else { 224 };
    put(0x94, &optional.to_le_bytes());
    put(0x96, &0x22_u16.to_le_bytes());
    let opt = 0x98;
    put(opt, &(if wide { 0x20b_u16 } else { 0x10b }).to_le_bytes());
    put(opt + 16, &TEXT_RVA.to_le_bytes());
    if wide {
        put(opt + 24, &u64::from(BASE).to_le_bytes());
    } else {
        put(opt + 28, &BASE.to_le_bytes());
    }
    put(opt + 32, &0x1000_u32.to_le_bytes());
    put(opt + 36, &0x200_u32.to_le_bytes());
    put(opt + 56, &0x4000_u32.to_le_bytes());
    put(opt + 60, &0x400_u32.to_le_bytes());
    put(opt + 68, &2_u16.to_le_bytes());
    put(opt + if wide { 108 } else { 92 }, &16_u32.to_le_bytes());
    for (i, (name, rva, at, flags)) in [
        (b".text\0\0\0", TEXT_RVA, TEXT, 0x6000_0020_u32),
        (b".rdata\0\0", DATA_RVA, DATA, 0x4000_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let h = opt + usize::from(optional) + 40 * i;
        let size = if i == 0 { 0x1000_u32 } else { 0x400 };
        put(h, name);
        put(h + 8, &size.to_le_bytes());
        put(h + 12, &rva.to_le_bytes());
        put(h + 16, &size.to_le_bytes());
        put(h + 20, &u32::try_from(at).unwrap().to_le_bytes());
        put(h + 36, &flags.to_le_bytes());
    }
    put(TEXT, code);
    put(DATA, data);
    b
}

fn strings(data: &[u8]) -> Vec<(u64, String)> {
    let found = match goblin::Object::parse(data).unwrap() {
        goblin::Object::PE(pe) => extract_pe(&pe, data, 4),
        goblin::Object::Elf(elf) => extract_elf(&elf, data, 4),
        _ => panic!("not an image"),
    };
    found
        .into_iter()
        .map(|s| (s.data_offset, s.value))
        .collect()
}

fn values(data: &[u8]) -> Vec<String> {
    strings(data).into_iter().map(|(_, value)| value).collect()
}

mod rotated {
    use super::*;

    fn encode(text: &str, mul: u8, add: u8, wide: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, byte) in text.bytes().chain([0]).enumerate() {
            let step = (i as u8).wrapping_mul(mul).wrapping_add(add);
            out.push((byte ^ step).rotate_left((i % 7 + 1) as u32));
            if wide {
                out.push(0);
            }
        }
        out
    }

    /// One wrapper and one call for each string, and the shared key step.
    fn image(texts: &[(&str, bool)], mul: u8, add: u8) -> Vec<u8> {
        const WRAPPERS: usize = 0x400;
        let (mut code, mut data) = (vec![0x90; 0xe00], Vec::new());
        for (i, &(text, wide)) in texts.iter().enumerate() {
            let (site, wrapper) = (i * 0x20, WRAPPERS + i * 0x40);
            let buffer = DATA_RVA as usize + data.len();
            data.extend(encode(text, mul, add, wide));
            let lea = buffer as i32 - (TEXT_RVA as usize + site + 7) as i32;
            let call = wrapper as i32 - (site + 12) as i32;
            code[site..site + 3].copy_from_slice(LEA);
            code[site + 3..site + 7].copy_from_slice(&lea.to_le_bytes());
            code[site + 7] = 0xe8;
            code[site + 8..site + 12].copy_from_slice(&call.to_le_bytes());
            code[wrapper..wrapper + 5].copy_from_slice(&[0x56, 0x48, 0x83, 0xec, 0x40]);
            code[wrapper + 34] = text.len() as u8 + 1;
        }
        let step = [
            0x0f, 0xb6, 0xc0, 0x6b, 0xc0, mul, 0x05, add, 0, 0, 0, 0x25, 0xff, 0, 0, 0,
        ];
        code[0xd00..0xd00 + step.len()].copy_from_slice(&step);
        pe(0x8664, &code, &data)
    }

    const LEA: &[u8] = &[0x48, 0x8d, 0x0d];
    const TEXTS: [(&str, bool); 5] = [
        ("recv", false),
        ("RtlSetProcessIsCritical", false),
        ("BootTrigger", true),
        ("Upgrade: websocket\r\nSec-WebSocket-Key: ", false),
        ("C:\\Windows\\System32\\RuntimeBroker.exe", true),
    ];

    #[test]
    fn every_wrapper_is_decoded_under_the_key_in_the_code() {
        for (mul, add) in [(13, 0xb1), (17, 0x5a), (1, 0), (0x7f, 0xff)] {
            let found = values(&image(&TEXTS, mul, add));
            assert_eq!(found, TEXTS.map(|(text, _)| text), "{mul} {add}");
        }
    }

    #[test]
    fn a_missing_key_step_or_a_short_wrapper_yields_nothing() {
        let good = image(&TEXTS[..2], 13, 0xb1);
        let mut other = good.clone();
        other[TEXT + 0xd00] = 0x90;
        assert!(values(&other).is_empty());
        let mut short = good;
        short[TEXT + 0x400 + 34] = 4;
        assert_eq!(values(&short), ["RtlSetProcessIsCritical"]);
    }
}

mod stacked {
    use super::*;

    /// Where the ciphertext is, and how it is addressed.
    #[derive(Clone, Copy, Debug)]
    enum Frame {
        Ebp(i32),
        Esp(u8),
    }

    fn state(seed: u64, i: usize) -> u8 {
        let mut s = seed.wrapping_add((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s as u8
    }

    fn caller(text: &str, seed: u64, frame: Frame) -> Vec<u8> {
        let mut cipher: Vec<u8> = text.bytes().chain([0]).collect();
        cipher.resize(cipher.len().next_multiple_of(4), 0);
        for (i, byte) in cipher.iter_mut().enumerate() {
            *byte ^= state(seed, i);
        }
        let mut code = Vec::new();
        for (i, chunk) in cipher.chunks(4).enumerate() {
            match frame {
                Frame::Ebp(first) => {
                    let slot = first + 4 * i as i32;
                    if let Ok(near) = i8::try_from(slot) {
                        code.extend([0xc7, 0x45, near.cast_unsigned()]);
                    } else {
                        code.extend([0xc7, 0x85]);
                        code.extend(slot.to_le_bytes());
                    }
                }
                Frame::Esp(first) => code.extend([0xc7, 0x44, 0x24, first + 4 * i as u8]),
            }
            code.extend(chunk);
        }
        code.push(0x68);
        code.extend((text.len() as u32).to_le_bytes());
        match frame {
            Frame::Ebp(first) if i8::try_from(first).is_ok() => {
                code.extend([0x8d, 0x4d, first.to_le_bytes()[0]]);
            }
            Frame::Ebp(first) => {
                code.extend([0x8d, 0x8d]);
                code.extend(first.to_le_bytes());
            }
            Frame::Esp(first) => code.extend([0x8d, 0x4c, 0x24, first + 4]),
        }
        // The decoder follows the call.
        code.extend([0xe8, 4, 0, 0, 0, 0xcc, 0xcc, 0xcc, 0xcc]);
        code.extend([0x55, 0x8b, 0xec, 0x90]);
        code.extend([0xb8, 0xb9, 0x79, 0x37, 0x9e, 0xf7, 0xe6, 0x8b, 0xd8]);
        code.extend([
            0xb8, 0x15, 0x7c, 0x4a, 0x7f, 0xf7, 0xe6, 0x03, 0xda, 0x8b, 0xf8,
        ]);
        code.extend([0x81, 0xc7]);
        code.extend((seed as u32).to_le_bytes());
        code.extend([0x8b, 0xcf, 0x81, 0xd3]);
        code.extend(((seed >> 32) as u32).to_le_bytes());
        code.extend([0xc3; 16]);
        code
    }

    const TEXTS: [&str; 4] = [
        "WinHttpSendRequest",
        "api.telegram.org",
        "SELECT origin_url, username_value, password_value FROM logins",
        "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    ];

    #[test]
    fn each_caller_is_decoded_under_its_own_seed() {
        for frame in [
            Frame::Ebp(-112),
            Frame::Ebp(-512),
            Frame::Ebp(100),
            Frame::Esp(16),
        ] {
            let mut code = Vec::new();
            for (i, text) in (0_u64..).zip(TEXTS) {
                let seed = 0x0123_4567_89ab_cdef_u64.wrapping_mul(2 * i + 1);
                code.extend(caller(text, seed, frame));
            }
            assert_eq!(values(&pe(0x14c, &code, &[])), TEXTS, "{frame:?}");
        }
    }

    #[test]
    fn another_buffer_or_another_callee_yields_nothing() {
        let good = caller(TEXTS[0], 99, Frame::Ebp(-112));
        let lea = good.windows(2).position(|w| w == [0x8d, 0x4d]).unwrap();
        let mut buffer = good.clone();
        buffer[lea + 2] = buffer[lea + 2].wrapping_add(4);
        assert!(values(&pe(0x14c, &buffer, &[])).is_empty());
        let mut callee = good;
        callee[lea + 5] = 4;
        assert!(values(&pe(0x14c, &callee, &[])).is_empty());
    }
}

mod slots {
    use super::*;

    const TEXTS: [&str; 5] = [
        "!ATK ",
        "*/5 * * * * root %s %s >/dev/null 2>&1",
        "[Unit]\nDescription=%s\nAfter=network-online.target\n",
        "/usr/bin/chkrootkit",
        "udpboom",
    ];
    const LOAD: u32 = 0x0900_0000;
    const CODE: usize = 0x200;
    const LENGTHS: usize = 0x400;

    /// A 32-bit ELF whose table holds `texts` under `key`.
    fn image(texts: &[&str], key: &[u8], stride: usize) -> Vec<u8> {
        let key_at = LENGTHS + texts.len() + 19;
        let first = key_at + key.len() + 23;
        let mut b = vec![0_u8; first + stride * texts.len()];
        let end = u32::try_from(b.len()).unwrap();
        let address = |at: usize| (LOAD + u32::try_from(at).unwrap()).to_le_bytes();
        let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
        put(0, b"\x7fELF\x01\x01\x01");
        put(16, &[2, 0, 3, 0, 1, 0, 0, 0]);
        put(24, &address(CODE));
        put(28, &52_u32.to_le_bytes());
        put(40, &[52, 0, 32, 0, 1, 0, 40, 0]);
        for (i, word) in [1, 0, LOAD, LOAD, end, end, 5, 0x1000]
            .into_iter()
            .enumerate()
        {
            put(52 + 4 * i, &word.to_le_bytes());
        }
        let last = u32::try_from(texts.len() - 1).unwrap();
        put(CODE, &[0x81, 0xfe]);
        put(CODE + 2, &last.to_le_bytes());
        put(
            CODE + 6,
            &[0x77, 0x6b, 0x80, 0xbe, 0, 0, 0, 0, 0, 0x75, 0x57],
        );
        put(CODE + 17, &[0x0f, 0xb6, 0xbe]);
        put(CODE + 20, &address(LENGTHS));
        put(CODE + 24, &[0x31, 0xd2, 0xeb, 0, 0x69, 0xc6]);
        put(CODE + 30, &u32::try_from(stride).unwrap().to_le_bytes());
        put(CODE + 34, &[0xb9]);
        put(CODE + 35, &u32::try_from(key.len()).unwrap().to_le_bytes());
        put(
            CODE + 39,
            &[
                0x89, 0x45, 0xec, 0x89, 0xd0, 0x31, 0xd2, 0xf7, 0xf1, 0x8a, 0x82,
            ],
        );
        put(CODE + 50, &address(key_at));
        put(CODE + 54, &[0x8b, 0x55, 0xec, 0x32, 0x84, 0x13]);
        put(CODE + 60, &address(first - 1));
        put(key_at, key);
        for (i, text) in texts.iter().enumerate() {
            put(LENGTHS + i, &[u8::try_from(text.len()).unwrap()]);
            let cipher: Vec<u8> = text
                .bytes()
                .zip(key.iter().cycle())
                .map(|(t, k)| t ^ k)
                .collect();
            put(first + i * stride, &cipher);
        }
        b
    }

    #[test]
    fn every_slot_is_decoded_whatever_the_key_and_stride() {
        for (key, stride) in [
            (&b"ordinary-key-24-bytes!!!"[..], 128),
            (b"key-two", 64),
            (b"\x80", 97),
        ] {
            assert_eq!(
                values(&image(&TEXTS, key, stride)),
                TEXTS,
                "stride {stride}"
            );
        }
    }

    #[test]
    fn a_table_outside_the_file_is_dropped() {
        for operand in [2, 20, 30, 35, 50, 60] {
            let mut data = image(&TEXTS, b"key-two", 64);
            data[CODE + operand..CODE + operand + 4].copy_from_slice(&[0xff; 4]);
            assert!(values(&data).is_empty(), "operand {operand}");
        }
    }
}

mod bytes_stored {
    use super::*;

    fn stores(bytes: &[u8], far: bool, step: i32) -> Vec<u8> {
        let mut code = Vec::new();
        for (i, &byte) in (0..).zip(bytes) {
            if far {
                code.extend([0xc6, 0x85]);
                code.extend((-0x114 + step * i).to_le_bytes());
            } else {
                code.extend([0xc6, 0x45, (-0x40 + step * i).to_le_bytes()[0]]);
            }
            code.push(byte);
        }
        code.extend([0x8d, 0x4d, 0xfc]);
        code
    }

    fn masked(text: &str, key: u8) -> Vec<u8> {
        text.bytes().chain([0]).map(|b| b ^ key).collect()
    }

    #[test]
    fn the_masked_terminator_is_the_key() {
        for text in ["AppInit_DLLs", "SFCDisable", "WinVerifyTrust"] {
            for key in [0x35, 0x62, 0x07, 0x99, 0xff] {
                for far in [false, true] {
                    let image = pe(0x14c, &stores(&masked(text, key), far, 1), &[]);
                    let first = TEXT + if far { 6 } else { 3 };
                    assert_eq!(
                        strings(&image),
                        [(first as u64, text.to_owned())],
                        "{key:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn plain_text_and_scattered_stores_are_left_alone() {
        let plain = |bytes: &[u8], step| values(&pe(0x14c, &stores(bytes, true, step), &[]));
        assert!(plain(b"AppInit_DLLs\0", 1).is_empty());
        assert!(plain(b"AppInit_DLLs", 1).is_empty());
        assert!(plain(b"WinVerifyTrust", 1).is_empty());
        assert!(plain(b"schedule1", 1).is_empty());
        assert!(plain(&masked("AppInit_DLLs", 0x35), 2).is_empty());
        assert!(plain(&[1; 16], 1).is_empty());
    }
}

mod unrolled_steps {
    use super::*;

    /// Decodes `text` from `.rdata` to an address past it, a key a byte.
    fn image(text: &str, order: impl Iterator<Item = usize>) -> Vec<u8> {
        let plain: Vec<u8> = text.bytes().chain([0]).collect();
        let key = |i: usize| 0x53_u8.wrapping_add((i * 0x22) as u8);
        let cipher: Vec<u8> = plain.iter().enumerate().map(|(i, b)| b ^ key(i)).collect();
        let mut code = Vec::new();
        for i in order.filter(|&i| i < plain.len()) {
            let end = TEXT_RVA as usize + code.len();
            code.extend([0x0f, 0xb6, 0x05]);
            code.extend(((DATA_RVA as usize + i - end - 7) as u32).to_le_bytes());
            code.extend([0x34, key(i), 0x88, 0x05]);
            code.extend(((DATA_RVA as usize + 0x200 + i - end - 15) as u32).to_le_bytes());
        }
        pe(0x8664, &code, &cipher)
    }

    #[test]
    fn every_byte_has_its_own_key() {
        for text in ["/bin/sh", "/usr/bin/curl -s"] {
            assert_eq!(
                strings(&image(text, 0..64)),
                [(DATA as u64, text.to_owned())]
            );
            assert_eq!(
                strings(&image(text, (0..64).rev())),
                [(DATA as u64, text.to_owned())]
            );
        }
    }

    #[test]
    fn a_few_bytes_or_a_gap_are_no_string() {
        assert!(values(&image("/bin", 0..64)).is_empty());
        assert!(values(&image("/bin/sh", (0..64).filter(|&i| i != 3))).is_empty());
    }
}

mod positioned {
    use super::*;

    fn encode(text: &str, key: u16) -> Vec<u8> {
        (1_u16..)
            .zip(text.encode_utf16().chain([0]))
            .flat_map(|(i, unit)| (unit ^ key.wrapping_mul(i)).to_le_bytes())
            .collect()
    }

    const TEXTS: [&str; 4] = [
        "Cookie: __cf_mw_byp=",
        "Login Data",
        "Login Data For Account",
        "Web Data",
    ];

    #[test]
    fn every_text_is_read_under_its_own_key() {
        for keys in [
            [0x8071, 0xe610, 0x9c2f, 0x524e],
            [0x0100, 0xffff, 0x7fff, 0x8000],
        ] {
            let mut data = vec![0xff, 0xff];
            for (text, key) in TEXTS.iter().zip(keys) {
                data.extend(encode(text, key));
            }
            assert_eq!(values(&pe(0x8664, &[0x90; 64], &data)), TEXTS, "{keys:x?}");
        }
    }

    #[test]
    fn plain_text_and_number_tables_are_left_alone() {
        let mut data: Vec<u8> = TEXTS
            .iter()
            .flat_map(|text| text.encode_utf16().chain([0]))
            .flat_map(u16::to_le_bytes)
            .collect();
        data.extend((1_u16..200).flat_map(|i| (i * 0x123).to_le_bytes()));
        data.extend((1_u16..60).flat_map(|i| (0x41 ^ (i * 0x201)).to_le_bytes()));
        let found = strings(&pe(0x8664, &[0x90; 64], &data));
        assert!(found.is_empty(), "{found:?}");
    }
}

mod index_keyed {
    use super::*;

    const KEY: [u8; 16] = *b"\x9d\x03\x5a\xe1\x77\x20\xc4\x18\xbb\x6f\x02\xd5\x4e\x91\x33\x8a";
    const PATH: &str = "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Extensions";

    fn encode(text: &str, key: [u8; 16]) -> Vec<u8> {
        let plain = text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes);
        plain
            .enumerate()
            .map(|(i, byte)| byte ^ key[i % 16] ^ i as u8)
            .collect()
    }

    #[test]
    fn a_registry_path_gives_its_key_wherever_it_starts() {
        for lead in 0..17 {
            let mut data = vec![0xcc; lead];
            data.extend(encode(PATH, KEY));
            data.extend([0xcc; 32]);
            assert_eq!(values(&pe(0x8664, &[0x90; 64], &data)), [PATH], "{lead}");
        }
    }

    #[test]
    fn plain_paths_and_other_texts_are_left_alone() {
        let mut data = encode(PATH, [0; 16]);
        data.extend(PATH.encode_utf16().flat_map(u16::to_le_bytes));
        data.extend(encode("HARDWARE\\Policies\\Microsoft\\Windows", KEY));
        let found = values(&pe(0x8664, &[0x90; 64], &data));
        assert!(found.is_empty(), "{found:?}");
    }
}

mod affine_keyed {
    use super::*;

    fn encode(text: &str, key: impl Fn(u8) -> u8) -> Vec<u8> {
        let plain = text.bytes().chain([0]);
        (0_u8..).zip(plain).map(|(i, byte)| byte ^ key(i)).collect()
    }

    /// `decode(cipher)` with its key on the stack, and the loop it runs.
    fn host(text: &str, (key, mul, add): (u8, u8, u8), other_form: bool) -> Vec<u8> {
        const CALLEE: usize = 0x200;
        let mut code = vec![0x90; 0x300];
        let mut call = vec![0xb9];
        call.extend((text.len() as u32).to_le_bytes());
        call.push(0xba);
        call.extend((BASE + DATA_RVA).to_le_bytes());
        call.extend([0xb8, 1, 0, 0, 0, 0xc7, 0x04, 0x24, key, 0, 0, 0, 0xe8]);
        call.extend((CALLEE as u32 - 27).to_le_bytes());
        code[..27].copy_from_slice(&call);
        let step = if other_form {
            [
                0xb1, mul, 0x8a, 0x55, 8, 0x32, 0x14, 0x18, 0x88, 0xc8, 0x0f, 0xaf, 0xc3, 0x8d,
                0x48, add,
            ]
        } else {
            [
                0xb0, mul, 0x8a, 0x55, 8, 0x32, 0x14, 0x0f, 0x0f, 0xaf, 0xc1, 0x83, 0xc0, add,
                0x31, 0xc2,
            ]
        };
        code[CALLEE + 50..CALLEE + 66].copy_from_slice(&step);
        let data = encode(text, |i| key ^ i.wrapping_mul(mul).wrapping_add(add));
        pe(0x14c, &code, &data)
    }

    /// A length and a pointer pushed after the key's start and step are set.
    fn command(text: &str, (mul, n): (u8, u8)) -> Vec<u8> {
        let mut code = vec![
            0xbb, mul, 0, 0, 0, 0x8d, 0x85, 0, 0xff, 0xff, 0xff, 0x8d, 0x7b, n, 0xbe, 0, 0, 0, 0,
        ];
        code.extend([0x90; 40]);
        code.extend([0x53, 0x57, 0x68]);
        code.extend((text.len() as u32 + 1).to_le_bytes());
        code.push(0x68);
        code.extend((BASE + DATA_RVA).to_le_bytes());
        code.extend([0x56, 0xe8, 0, 0, 0, 0, 0x83, 0xc4, 0x14]);
        let add = mul.wrapping_add(n);
        let data = encode(text, |i| {
            i.wrapping_mul(mul).wrapping_add(add).wrapping_add(i % 2)
        });
        pe(0x14c, &code, &data)
    }

    const RULE: &str =
        "netsh advfirewall firewall add rule name=\"x\" dir=in action=allow program=\"%s\"";

    #[test]
    fn a_key_argument_and_the_loop_give_the_host() {
        for key in [(0x5c, 0x1d, 0x33), (0, 1, 0), (0xff, 0xfb, 0x80)] {
            for other_form in [false, true] {
                let found = values(&host("panel.example.top", key, other_form));
                assert_eq!(found, ["panel.example.top"], "{key:x?} {other_form}");
            }
        }
    }

    #[test]
    fn a_start_and_a_step_before_the_call_give_the_command() {
        for key in [(0xc8, 0x1c), (3, 0xf0)] {
            assert_eq!(values(&command(RULE, key)), [RULE], "{key:x?}");
        }
    }

    #[test]
    fn a_missing_loop_or_setup_yields_nothing() {
        let mut no_loop = host("panel.example.top", (0x5c, 0x1d, 0x33), false);
        no_loop[TEXT + 0x200 + 50] = 0x90;
        assert!(values(&no_loop).is_empty());
        let mut no_setup = command(RULE, (0xc8, 0x1c));
        no_setup[TEXT] = 0x90;
        assert!(values(&no_setup).is_empty());
    }
}

mod masked_key {
    use super::*;

    const KEY: [u8; 32] = *b"\x9a\x13\xc7\x5e\x02\xb8\x71\xe4\x3d\xaf\x66\x90\x0b\xd5\x48\xfc\
        \x27\x81\xea\x39\x74\xcd\x16\xb3\x5f\xa8\x0e\xd1\x62\x9d\x44\xf7";
    const FIRST: &str = "first line of a hidden list\nsecond line of a hidden list\n";
    const SECOND: &str = "another list, kept elsewhere";

    /// A loop over `key` at the start of `.rdata`, then `texts` 16 bytes apart
    /// or more, as a compiler aligns them.
    fn data(key: &[u8], texts: &[&str]) -> Vec<u8> {
        let mut data = key.to_vec();
        for text in texts {
            data.resize(data.len().next_multiple_of(16) + 16, 0);
            data.extend(text.bytes().zip(key.iter().cycle()).map(|(b, k)| b ^ k));
        }
        data
    }

    /// `lea r14, [key]; and eax, mask; movzx r9d, [rax+r14]; xor r9b, [rdi+rbp]`
    fn by_address(mask: u8) -> Vec<u8> {
        let mut code = vec![0x4c, 0x8d, 0x35];
        code.extend((DATA_RVA - TEXT_RVA - 7).to_le_bytes());
        code.extend([0x48, 0x8b, 0xc7, 0x83, 0xe0, mask]);
        code.extend([0x46, 0x0f, 0xb6, 0x0c, 0x30, 0x44, 0x32, 0x0c, 0x2f]);
        code
    }

    /// The same with the image base in a register: `movzx r9d, [rax+rsi+key]`
    fn by_displacement(mask: u8) -> Vec<u8> {
        let mut code = vec![
            0x48, 0x8b, 0xc3, 0x83, 0xe0, mask, 0x44, 0x0f, 0xb6, 0x8c, 0x30,
        ];
        code.extend(DATA_RVA.to_le_bytes());
        code.extend([0x44, 0x32, 0x8c, 0x33, 0, 0, 0, 0]);
        code
    }

    #[test]
    fn every_text_is_decoded_however_the_key_is_addressed() {
        for code in [by_address(31), by_displacement(31)] {
            let found = strings(&pe(0x8664, &code, &data(&KEY, &[FIRST, SECOND])));
            let at = |n: usize| u64::try_from(DATA + n).unwrap();
            assert_eq!(
                found,
                [(at(48), FIRST.to_string()), (at(128), SECOND.to_string())]
            );
        }
    }

    #[test]
    fn the_mask_gives_the_length_of_the_key() {
        for len in [8, 16, 32] {
            let code = by_address(u8::try_from(len - 1).unwrap());
            let found = values(&pe(0x8664, &code, &data(&KEY[..len], &[FIRST])));
            assert_eq!(found, [FIRST]);
        }
    }

    #[test]
    fn texts_with_no_gap_between_them_stay_apart() {
        let mut data = data(&KEY, &[FIRST]);
        data.extend(SECOND.bytes().zip(KEY).map(|(b, k)| b ^ k));
        assert_eq!(values(&pe(0x8664, &by_address(31), &data)), [FIRST, SECOND]);
    }

    #[test]
    fn the_registers_of_a_key_step_must_agree() {
        let hidden = data(&KEY, &[FIRST]);
        let none = Vec::<String>::new();
        let step = by_address(31);
        assert_eq!(values(&pe(0x8664, &step, &hidden)), [FIRST]);
        // The mask is of ebx; the byte is loaded into r10; the address into r15.
        for (at, byte) in [(11, 0xe3), (16, 0x14), (2, 0x3d)] {
            let mut code = step.clone();
            code[at] = byte;
            assert_eq!(values(&pe(0x8664, &code, &hidden)), none, "{at}");
        }
    }

    #[test]
    fn plain_text_short_text_and_other_code_yield_nothing() {
        let hidden = data(&KEY, &[FIRST]);
        let none = Vec::<String>::new();
        // No key step; a mask that is no key length; a key of zeros.
        assert_eq!(values(&pe(0x8664, &[0x90; 32], &hidden)), none);
        assert_eq!(values(&pe(0x8664, &by_address(30), &hidden)), none);
        assert_eq!(values(&pe(0x8664, &by_address(31), &[0; 256])), none);
        let short = data(&KEY, &["too short"]);
        assert_eq!(values(&pe(0x8664, &by_address(31), &short)), none);
        // A lookup table beside an ascending one, as in a C runtime.
        let mut tables = [0x19, 0x12, 0x19, 0x0b, 0x19, 0x12, 0x19, 0x04].repeat(4);
        tables.extend(0x40..0x80);
        assert_eq!(values(&pe(0x8664, &by_address(31), &tables)), none);
        // The alphabet of a hex encoder, beside zeros and small numbers.
        let mut digits = b"0123456789abcdef".to_vec();
        digits.extend([1, 0, 0, 2, 0, 9].repeat(64));
        assert_eq!(values(&pe(0x8664, &by_address(15), &digits)), none);
        let mut plain = b"0123456789abcdefghijklmnopqrstuv".to_vec();
        plain.extend([0; 16]);
        plain.extend(FIRST.bytes());
        assert_eq!(values(&pe(0x8664, &by_address(31), &plain)), none);
    }
}
