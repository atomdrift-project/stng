//! Hostile input. stng parses attacker-controlled files, so a panic is a
//! denial of service. Every fixture is mutated deterministically (byte flips,
//! boundary values written over header fields, truncation) and run through
//! extraction with every pass enabled; no mutant may panic. The test profile
//! keeps overflow checks on, so unchecked offset arithmetic panics here too.
//!
//! ```text
//! STNG_MUTANTS=200 cargo test --test hostile_input        # soak: more mutants per fixture
//! STNG_MUTANT_FILTER=garble cargo test --test hostile_input  # only matching fixtures
//! ```
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use rayon::prelude::*;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Mutex;

const DEFAULT_MUTANTS: u64 = 4;

/// xorshift64*: a deterministic stream, so a failing (fixture, seed) pair
/// reproduces exactly on every run.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n.max(1) as u64).unwrap()
    }
}

/// A position biased toward the places parsers trust most: the first and last
/// 64 KiB hold the ELF/PE/Mach-O headers, load commands and section tables.
fn position(rng: &mut Rng, len: usize) -> usize {
    const EDGE: usize = 64 * 1024;
    match rng.below(4) {
        0 | 1 => rng.below(len.min(EDGE)),
        2 => len.saturating_sub(EDGE) + rng.below(len.min(EDGE)),
        _ => rng.below(len),
    }
}

fn mutate(data: &[u8], seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut out = data.to_vec();
    if out.is_empty() {
        return out;
    }
    if seed % 4 == 3 {
        out.truncate(position(&mut rng, data.len()));
        return out;
    }
    let len = out.len() as u64;
    let interesting: [u64; 10] = [
        0,
        1,
        0x7f,
        0x80,
        0xffff,
        0x7fff_ffff,
        0xffff_ffff,
        u64::MAX,
        len,
        len.wrapping_sub(1),
    ];
    for _ in 0..1 + rng.below(8) {
        let at = position(&mut rng, out.len());
        if rng.below(2) == 0 {
            out[at] ^= 1 << rng.below(8);
        } else {
            let value = interesting[rng.below(interesting.len())].to_le_bytes();
            let width = [2, 4, 8][rng.below(3)];
            let end = (at + width).min(out.len());
            out[at..end].copy_from_slice(&value[..end - at]);
        }
    }
    out
}

#[test]
fn mutated_fixtures_never_panic() {
    let mutants: u64 = std::env::var("STNG_MUTANTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_MUTANTS);
    let filter = std::env::var("STNG_MUTANT_FILTER").unwrap_or_default();
    // Every pass on: XOR scanning, symbol tables, no garbage filter.
    let opts = stng::ExtractOptions::new(4).with_xor(stng::XorMode::Auto);

    // Panics inside rayon workers lose their location by the time they reach
    // catch_unwind, so record it from the hook.
    static WHERE: Mutex<Vec<String>> = Mutex::new(Vec::new());
    panic::set_hook(Box::new(|info| {
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_default();
        let at = info.location().map(ToString::to_string).unwrap_or_default();
        WHERE.lock().unwrap().push(format!("{at}: {msg}"));
    }));

    let jobs: Vec<(String, u64)> = common::fixtures()
        .into_iter()
        .filter(|rel| rel.contains(&filter))
        .flat_map(|rel| (0..mutants).map(move |seed| (rel.clone(), seed)))
        .collect();
    let failures: Vec<String> = jobs
        .par_iter()
        .filter_map(|(rel, seed)| {
            let data = mutate(&common::bytes(rel), *seed);
            panic::catch_unwind(AssertUnwindSafe(|| {
                std::hint::black_box(stng::extract_strings_with_options(&data, &opts));
            }))
            .err()
            .map(|_| format!("{rel} seed {seed}"))
        })
        .collect();
    let _ = panic::take_hook();

    let mut sites = WHERE.lock().unwrap().clone();
    sites.sort();
    sites.dedup();
    assert!(
        failures.is_empty(),
        "{} of {} mutants panicked.\nMutants:\n  {}\nPanic sites:\n  {}",
        failures.len(),
        jobs.len(),
        failures.join("\n  "),
        sites.join("\n  ")
    );
}

/// A minimal 64-bit ARM64 Mach-O: one `__DATA` segment, one dylib, and a
/// `LC_DYLD_INFO_ONLY` whose bind stream is `bind`.
fn arm64_macho_with_bind_stream(bind: &[u8]) -> Vec<u8> {
    const SEGMENT: u32 = 72;
    const DYLIB: u32 = 40;
    const DYLD_INFO: u32 = 48;
    let bind_off = 32 + SEGMENT + DYLIB + DYLD_INFO;
    let mut file = Vec::new();
    let words = |file: &mut Vec<u8>, ws: &[u32]| {
        for w in ws {
            file.extend_from_slice(&w.to_le_bytes());
        }
    };
    // MH_MAGIC_64, CPU_TYPE_ARM64, subtype, MH_EXECUTE, 3 commands.
    words(
        &mut file,
        &[
            0xfeed_facf,
            0x0100_000c,
            0,
            2,
            3,
            SEGMENT + DYLIB + DYLD_INFO,
            0,
            0,
        ],
    );
    words(&mut file, &[0x19, SEGMENT]);
    file.extend_from_slice(b"__DATA\0\0\0\0\0\0\0\0\0\0");
    for q in [0x1000_u64, 0x1000, 0, 0] {
        file.extend_from_slice(&q.to_le_bytes());
    }
    words(&mut file, &[3, 3, 0, 0]);
    words(&mut file, &[0x0c, DYLIB, 24, 0, 0, 0]);
    file.extend_from_slice(b"libx.dylib\0\0\0\0\0\0");
    let bind_len = u32::try_from(bind.len()).unwrap();
    words(
        &mut file,
        &[
            0x8000_0022,
            DYLD_INFO,
            0,
            0,
            bind_off,
            bind_len,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
    );
    file.extend_from_slice(bind);
    file
}

/// A bind stream repeating one import 2^32 - 1 times. goblin's `imports()`
/// replays it into a multi-gigabyte list, which no panic guard stops, so
/// neither the ARM64 stack-XOR scan nor the import pass may call it on
/// unchecked input.
#[test]
fn forged_bind_repeat_count_is_not_replayed() {
    // Symbol `_a`, ordinal 1, segment 0, then
    // DO_BIND_ULEB_TIMES_SKIPPING_ULEB with count 2^32 - 1, skip 0.
    let bind = [
        0x11, 0x40, b'_', b'a', 0x00, 0x70, 0x00, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0x00, 0x00,
    ];
    let data = arm64_macho_with_bind_stream(&bind);
    let started = std::time::Instant::now();
    std::hint::black_box(stng::extract_strings_with_options(
        &data,
        &stng::ExtractOptions::new(4),
    ));
    // Normally instant. The replay it guards against allocates gigabytes over
    // minutes, so a generous bound stays reliable on a loaded machine.
    assert!(
        started.elapsed() < std::time::Duration::from_secs(60),
        "took {:?}",
        started.elapsed()
    );
}

/// One section header: name, segment, offset into the body, size, flags.
type Section<'a> = (&'a str, &'a str, u32, u32, u32);

/// A 64-bit Mach-O of one segment holding `sections` over `body`, importing
/// `_system` as the ARM64 stack-XOR pass requires.
fn macho_with_sections(cpu: u32, sections: &[Section<'_>], body: &[u8]) -> Vec<u8> {
    const BASE: u64 = 0x1_0000_0000;
    let words = |file: &mut Vec<u8>, ws: &[u32]| {
        for w in ws {
            file.extend_from_slice(&w.to_le_bytes());
        }
    };
    let name = |file: &mut Vec<u8>, name: &str| {
        let mut field = [0u8; 16];
        field[..name.len()].copy_from_slice(name.as_bytes());
        file.extend_from_slice(&field);
    };
    let segment = 72 + 80 * u32::try_from(sections.len()).unwrap();
    let start = 32 + segment + 24;
    let symbols = start + u32::try_from(body.len()).unwrap();
    let mut file = Vec::new();
    words(
        &mut file,
        &[0xfeed_facf, cpu, 0, 2, 2, segment + 24, 0, 0, 0x19, segment],
    );
    name(&mut file, "__TEXT");
    for q in [BASE, u64::from(symbols), 0, u64::from(symbols)] {
        file.extend_from_slice(&q.to_le_bytes());
    }
    words(
        &mut file,
        &[7, 5, u32::try_from(sections.len()).unwrap(), 0],
    );
    for &(section, in_segment, offset, size, flags) in sections {
        name(&mut file, section);
        name(&mut file, in_segment);
        let offset = start + offset;
        for q in [BASE + u64::from(offset), u64::from(size)] {
            file.extend_from_slice(&q.to_le_bytes());
        }
        words(&mut file, &[offset, 0, 0, 0, flags, 0, 0, 0]);
    }
    // LC_SYMTAB: one undefined external, `_system`.
    words(&mut file, &[2, 24, symbols, 1, symbols + 16, 9]);
    file.extend_from_slice(body);
    file.extend_from_slice(&[1, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    file.extend_from_slice(b"\0_system\0");
    file
}

/// Thousands of section headers naming the same bytes. Each pass that walked
/// the sections read those bytes once per header, so a file of about 1 MB
/// cost minutes to hours.
#[test]
fn overlapping_macho_sections_are_not_rescanned() {
    const SECTIONS: usize = 6000;
    const CODE: u32 = 0x8000_0400;
    const ARM64: u32 = 0x0100_000c;
    const X86_64: u32 = 0x0100_0007;
    // sub sp, sp, #16; mov w8, #65; strb w8, [sp]; bl .
    let code: Vec<u8> = [0xd100_43ff_u32, 0x5280_0828, 0x3900_03e8, 0x9400_0000]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .cycle()
        .take(1 << 20)
        .collect();
    let text: Vec<u8> = (0..1 << 16)
        .flat_map(|i| format!("example-{i:06}\0").into_bytes())
        .collect();
    let cases = [
        ("arm64 code", ARM64, "__text", "__TEXT", CODE, &code),
        ("constants", X86_64, "__const", "__TEXT", 0, &text),
        ("names", ARM64, "__objc_methname", "__TEXT", 0, &text),
    ];
    for (case, cpu, name, segment, flags, body) in cases {
        let size = u32::try_from(body.len() - SECTIONS * 4).unwrap();
        // Staggered, so no two headers are equal.
        let sections: Vec<Section<'_>> = (0..SECTIONS)
            .map(|i| (name, segment, u32::try_from(i * 4).unwrap(), size, flags))
            .collect();
        let data = macho_with_sections(cpu, &sections, body);
        let started = std::time::Instant::now();
        std::hint::black_box(stng::extract_strings_with_options(
            &data,
            &stng::ExtractOptions::new(4),
        ));
        // About a second at most; generous for a loaded machine.
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "{case}: took {:?}",
            started.elapsed()
        );
    }
}

/// Overlapping sections are searched once, but a Rust marker that only the
/// later one holds whole must still be seen.
#[test]
fn rust_marker_across_overlapping_sections_is_found() {
    let marker = b"library/core/src/";
    let mut body = vec![b'.'; 256];
    body[100..100 + marker.len()].copy_from_slice(marker);
    let split = u32::try_from(100 + marker.len() - 1).unwrap();
    let first = ("__const", "__TEXT", 0, split, 0);
    let second = ("__cstring", "__TEXT", 50, 200, 0);
    let is_rust = |sections: &[Section<'_>]| {
        stng::is_rust_binary(&macho_with_sections(0x0100_000c, sections, &body))
    };
    assert!(!is_rust(&[first]));
    assert!(is_rust(&[first, second]));
}
