use super::*;

const BASE: u64 = 0x1_4000_0000;
const TEXT: usize = 0x1000;
const MULT: u32 = 0x7a14_3595;
const SEED: u32 = 0xcfd9_d1e0;

/// How a test decoder is laid out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// Ciphertext decoded where the immediates put it.
    Plain,
    /// The keystream byte-swaps its state each step.
    Swapped,
    /// A byte-copy loop moves the ciphertext before it is decoded.
    Copied,
}

/// The keystream byte of index `j`.
fn key(j: u32, shape: Shape) -> u8 {
    let s = SEED.wrapping_sub(j.wrapping_mul(MULT));
    let s = if shape == Shape::Swapped {
        s.swap_bytes()
    } else {
        s
    };
    (s ^ (s >> 15)) as u8
}

/// A one-section x86-64 PE whose `.text` at RVA (and file offset) `TEXT`
/// holds `code`.
fn image(code: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; TEXT + 0x200];
    let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, b"MZ");
    put(0x3c, &0x80u32.to_le_bytes());
    put(0x80, b"PE\0\0");
    put(0x84, &0x8664u16.to_le_bytes());
    put(0x86, &1u16.to_le_bytes());
    put(0x94, &240u16.to_le_bytes());
    put(0x96, &0x22u16.to_le_bytes());
    let opt = 0x98;
    put(opt, &0x20bu16.to_le_bytes());
    put(opt + 16, &(TEXT as u32).to_le_bytes());
    put(opt + 24, &BASE.to_le_bytes());
    put(opt + 32, &0x1000u32.to_le_bytes());
    put(opt + 36, &0x200u32.to_le_bytes());
    put(opt + 56, &0x2000u32.to_le_bytes());
    put(opt + 60, &0x400u32.to_le_bytes());
    put(opt + 68, &2u16.to_le_bytes());
    put(opt + 108, &16u32.to_le_bytes());
    let h = 0x188;
    put(h, b".text\0\0\0");
    put(h + 8, &0x200u32.to_le_bytes());
    put(h + 12, &(TEXT as u32).to_le_bytes());
    put(h + 16, &0x200u32.to_le_bytes());
    put(h + 20, &(TEXT as u32).to_le_bytes());
    put(h + 36, &0x6000_0020u32.to_le_bytes());
    put(TEXT, code);
    b
}

/// A function that stores the ciphertext of `plain` (12 bytes) on the stack
/// as immediates and decodes it with the index-mixed keystream, reading its
/// ciphertext through `source` (a ModRM/SIB/disp8 tail of `xor al, [..]`).
fn decoder(plain: &[u8; 12], source: [u8; 3]) -> Vec<u8> {
    shaped(plain, source, Shape::Plain)
}

fn shaped(plain: &[u8; 12], source: [u8; 3], shape: Shape) -> Vec<u8> {
    let cipher: Vec<u8> = (0..12u32)
        .map(|j| plain[j as usize] ^ key(j, shape))
        .collect();
    // A copied ciphertext is stored at `[rsp+0x60]` and copied down to where
    // the decoder reads it.
    let stash = if shape == Shape::Copied { 0x60 } else { 0x20 };
    let mut code = vec![0x48, 0x83, 0xec, 0x78]; // sub rsp, 0x78
    for (i, dword) in cipher.chunks(4).enumerate() {
        code.extend([0xc7, 0x44, 0x24, stash + 4 * i as u8]); // mov dword [rsp+n], imm32
        code.extend(dword);
    }
    if shape == Shape::Copied {
        code.extend([0x45, 0x31, 0xc9]); // xor r9d, r9d
        let copy = code.len();
        code.extend([0x42, 0x8a, 0x44, 0x0c, 0x60]); // mov al, [rsp+r9+0x60]
        code.extend([0x42, 0x88, 0x44, 0x0c, 0x20]); // mov [rsp+r9+0x20], al
        code.extend([0x49, 0xff, 0xc1, 0x49, 0x83, 0xf9, 0x0c]); // inc r9; cmp r9, 12
        let back = u8::try_from(code.len() + 2 - copy).unwrap();
        code.extend([0x72, back.wrapping_neg()]); // jb copy
    }
    code.extend([0x45, 0x31, 0xc0]); // xor r8d, r8d
    let head = code.len();
    code.extend([0x41, 0x69, 0xc0]); // imul eax, r8d, MULT
    code.extend(MULT.to_le_bytes());
    code.push(0xb9); // mov ecx, SEED
    code.extend(SEED.to_le_bytes());
    code.extend([0x29, 0xc1]); // sub ecx, eax
    if shape == Shape::Swapped {
        code.extend([0x0f, 0xc9]); // bswap ecx
    }
    code.extend([0x89, 0xc8]); // mov eax, ecx
    code.extend([0xc1, 0xe8, 0x0f, 0x31, 0xc8]); // shr eax, 15; xor eax, ecx
    code.extend([0x42, 0x32]); // xor al, [..]
    code.extend(source);
    code.extend([0x42, 0x88, 0x44, 0x04, 0x40]); // mov [rsp+r8+0x40], al
    code.extend([0x49, 0xff, 0xc0, 0x49, 0x83, 0xf8, 0x0c]); // inc r8; cmp r8, 12
    let back = u8::try_from(code.len() + 2 - head).unwrap();
    code.extend([0x72, back.wrapping_neg()]); // jb head
    code.extend([0x48, 0x83, 0xc4, 0x78, 0xc3]); // add rsp, 0x78; ret
    code
}

fn run(data: &[u8]) -> Vec<ExtractedString> {
    let pe = PE::parse(data).unwrap();
    extract(&pe, data, 4)
}

/// `[rsp+r8+0x20]`: the stack buffer the immediates were stored to.
const STACK: [u8; 3] = [0x44, 0x04, 0x20];
/// `[rcx+r8]`: a buffer the function was handed.
const ARGUMENT: [u8; 3] = [0x04, 0x01, 0x90];

#[test]
fn decodes_an_index_mixed_keystream_loop() {
    let data = image(&decoder(b"VirtualAlloc", STACK));
    let found = run(&data);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].value, "VirtualAlloc");
    // Reported at the first immediate, after `sub rsp` and `c7 44 24 20`.
    assert_eq!(found[0].data_offset, (TEXT + 8) as u64);
}

#[test]
fn leaves_loops_over_unknown_input() {
    // `xor al, [rcx+r8]` then a NOP: the same loop over a caller's buffer.
    let data = image(&decoder(b"VirtualAlloc", ARGUMENT));
    assert!(run(&data).is_empty());
}

#[test]
fn ignores_code_without_xor_loops() {
    let data = image(&[0x48, 0x31, 0xc0, 0xc3]); // xor rax, rax; ret
    assert!(run(&data).is_empty());
}

#[test]
fn follows_a_byte_swapped_keystream() {
    let data = image(&shaped(b"VirtualAlloc", STACK, Shape::Swapped));
    let found = run(&data);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].value, "VirtualAlloc");
}

#[test]
fn runs_the_copy_loop_ahead_of_a_decoder() {
    let data = image(&shaped(b"VirtualAlloc", STACK, Shape::Copied));
    let found = run(&data);
    // The copy itself stores no text worth reporting: only the decode is.
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].value, "VirtualAlloc");
}

/// A thin x86-64 Mach-O whose `__TEXT,__text` at file offset `TEXT` holds
/// `code`.
fn macho_image(code: &[u8]) -> Vec<u8> {
    const VMADDR: u64 = 0x1_0000_0000;
    let mut b = vec![0u8; TEXT + 0x200];
    let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, &0xfeed_facfu32.to_le_bytes());
    put(4, &0x0100_0007u32.to_le_bytes()); // CPU_TYPE_X86_64
    put(8, &3u32.to_le_bytes());
    put(12, &2u32.to_le_bytes()); // MH_EXECUTE
    put(16, &1u32.to_le_bytes());
    put(20, &152u32.to_le_bytes());
    let seg = 32;
    put(seg, &0x19u32.to_le_bytes()); // LC_SEGMENT_64
    put(seg + 4, &152u32.to_le_bytes());
    put(seg + 8, b"__TEXT");
    put(seg + 24, &VMADDR.to_le_bytes());
    put(seg + 32, &0x2000u64.to_le_bytes());
    put(seg + 48, &((TEXT + 0x200) as u64).to_le_bytes());
    put(seg + 56, &5u32.to_le_bytes());
    put(seg + 60, &5u32.to_le_bytes());
    put(seg + 64, &1u32.to_le_bytes());
    let sect = seg + 72;
    put(sect, b"__text");
    put(sect + 16, b"__TEXT");
    put(sect + 32, &(VMADDR + TEXT as u64).to_le_bytes());
    put(sect + 40, &0x200u64.to_le_bytes());
    put(sect + 48, &(TEXT as u32).to_le_bytes());
    put(sect + 52, &4u32.to_le_bytes());
    put(sect + 64, &0x8000_0400u32.to_le_bytes()); // pure and some instructions
    put(TEXT, code);
    b
}

#[test]
fn decodes_a_macho_slice_at_its_file_offset() {
    const SLICE: usize = 0x4000;
    let mut data = vec![0u8; SLICE];
    data.extend(macho_image(&decoder(b"VirtualAlloc", STACK)));
    let macho = MachO::parse(&data[SLICE..], 0).unwrap();
    let found = extract_macho(&macho, &data, SLICE as u64, 4);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].value, "VirtualAlloc");
    assert_eq!(found[0].data_offset, (SLICE + TEXT + 8) as u64);
}

#[test]
fn counter_tables_are_not_text() {
    let units = |text: &[u8]| -> Vec<(machine::Byte, bool)> {
        text.iter()
            .map(|&value| {
                let b = machine::Byte {
                    value,
                    known: true,
                    xored: true,
                    source: NO_SOURCE,
                    other: NO_SOURCE,
                };
                (b, true)
            })
            .collect()
    };
    assert!(counted(&units(b"CBA@GFEDKJIHONML")));
    assert!(counted(&units(b"XYZ[\\]^_PQRSTUV")));
    assert!(!counted(&units(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ")));
    assert!(!counted(&units(b"loginusers.vdf")));
    assert!(!counted(&units(b"VirtualAlloc")));
}
