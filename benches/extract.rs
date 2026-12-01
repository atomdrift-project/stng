//! End-to-end extraction benchmarks using real testdata samples.
//!
//! These benchmarks exercise the full extraction pipeline on representative
//! binaries so that profiling tools (perf, samply, flamegraph) can identify
//! real-world hotspots.
//!
//! Run all:        cargo bench --bench extract
//! Profile one:    cargo bench --bench extract -- "go_garble_3mb"
//! Profile ARM64:  cargo bench --bench extract -- "dynamichub_arm64_stack_xor"
//! With flamegraph: cargo flamegraph --bench extract -- --bench "go_garble_3mb"
#![allow(
    missing_docs,
    reason = "criterion_group! generates an undocumented pub fn"
)]
#![allow(
    clippy::expect_used,
    reason = "an unreadable sample is a broken benchmark"
)]

#[path = "../tests/common/mod.rs"]
mod common;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use std::time::Duration;
use stng::ExtractOptions;

// ---------------------------------------------------------------------------
// Full extraction pipeline
// ---------------------------------------------------------------------------

fn bench_extract(c: &mut Criterion) {
    let mut g = c.benchmark_group("extract");
    g.sample_size(10);
    g.measurement_time(Duration::from_secs(15));

    let samples: &[(&str, Option<&str>)] = &[
        (
            "go_garble_3mb",
            Some(crate::common::path("testdata/garble/garble_linux_amd64_1")),
        ),
        (
            "go_poolrat_2.7mb",
            crate::common::sample_path("elf/poolrat"),
        ),
        (
            "pe_wizardnet_1.2mb",
            crate::common::sample_path("pe/wizardnet_downloader.dll"),
        ),
        (
            "go_vget_1.7mb",
            crate::common::sample_path("elf/vget_sample"),
        ),
        (
            "dynamichub_arm64_stack_xor",
            crate::common::sample_path("macho/DynamicHub"),
        ),
        (
            "elf_stealer_8.5mb",
            crate::common::sample_path("elf/sample-stealer"),
        ),
        (
            "script_kworker_23kb",
            crate::common::sample_path("elf/kworker_obfuscated_1"),
        ),
        // Stripped Go PE — exercises the pkgnamestab varint scanner,
        // null-separated funcnametab scanner, and stack-string extractor
        // added for the ZyraPrivateVPN tun2socks payload recovery.
        (
            "go_pe_zyravpn_8.4mb",
            crate::common::sample_path("pe/zyravpn_tun2socks.exe"),
        ),
    ];

    for &(name, path) in samples {
        // A corpus sample that is not checked out was reported and is skipped.
        let Some(path) = path else { continue };
        let data = std::fs::read(path).expect("read sample");
        let len = data.len() as u64;

        g.throughput(Throughput::Bytes(len));
        g.bench_with_input(BenchmarkId::new("default", name), &data, |b, data| {
            b.iter(|| stng::extract_strings(black_box(data), 4));
        });
    }

    g.finish();
}

// ---------------------------------------------------------------------------
// Extraction with garbage filtering (mirrors CLI default)
// ---------------------------------------------------------------------------

fn bench_extract_filtered(c: &mut Criterion) {
    let mut g = c.benchmark_group("extract_filtered");
    g.sample_size(10);
    g.measurement_time(Duration::from_secs(15));

    let samples: &[(&str, Option<&str>)] = &[
        (
            "go_garble_3mb",
            Some(crate::common::path("testdata/garble/garble_linux_amd64_1")),
        ),
        (
            "go_poolrat_2.7mb",
            crate::common::sample_path("elf/poolrat"),
        ),
        (
            "elf_stealer_8.5mb",
            crate::common::sample_path("elf/sample-stealer"),
        ),
    ];

    for &(name, path) in samples {
        // A corpus sample that is not checked out was reported and is skipped.
        let Some(path) = path else { continue };
        let data = std::fs::read(path).expect("read sample");
        let len = data.len() as u64;
        let opts = ExtractOptions::new(4).with_garbage_filter(true);

        g.throughput(Throughput::Bytes(len));
        g.bench_with_input(
            BenchmarkId::new("garbage_filter", name),
            &data,
            |b, data| {
                let opts = opts.clone();
                b.iter(|| stng::extract_strings_with_options(black_box(data), &opts));
            },
        );
    }

    g.finish();
}

// ---------------------------------------------------------------------------
// Extraction with XOR scanning enabled
// ---------------------------------------------------------------------------

fn bench_extract_xor(c: &mut Criterion) {
    let mut g = c.benchmark_group("extract_xor");
    g.sample_size(10);
    g.measurement_time(Duration::from_secs(20));

    let samples: &[(&str, Option<&str>)] = &[(
        "brew_agent_363kb",
        crate::common::sample_path("macho/brew_agent"),
    )];

    for &(name, path) in samples {
        // A corpus sample that is not checked out was reported and is skipped.
        let Some(path) = path else { continue };
        let data = std::fs::read(path).expect("read sample");
        let len = data.len() as u64;
        let opts = ExtractOptions::new(4)
            .with_xor(stng::XorMode::Auto)
            .with_garbage_filter(true);

        g.throughput(Throughput::Bytes(len));
        g.bench_with_input(BenchmarkId::new("xor_scan", name), &data, |b, data| {
            let opts = opts.clone();
            b.iter(|| stng::extract_strings_with_options(black_box(data), &opts));
        });
    }

    g.finish();
}

// ---------------------------------------------------------------------------
// Validation / garbage detection in isolation
// ---------------------------------------------------------------------------

fn bench_validation(c: &mut Criterion) {
    // Extract strings from a sample first, then benchmark is_garbage on them
    let Some(data) = crate::common::sample("elf/poolrat") else {
        return;
    };
    let mut g = c.benchmark_group("validation");
    let strings = stng::extract_strings(&data, 4);

    // Collect a representative batch of extracted string values
    let values: Vec<&str> = strings.iter().map(|s| s.value.as_str()).collect();

    g.throughput(Throughput::Elements(values.len() as u64));
    g.bench_function("is_garbage_batch", |b| {
        b.iter(|| {
            for s in &values {
                black_box(stng::is_garbage(black_box(s)));
            }
        });
    });

    g.bench_function("classify_batch", |b| {
        b.iter(|| {
            for s in &values {
                black_box(stng::classify_string(black_box(s)));
            }
        });
    });

    g.finish();
}

criterion_group!(
    benches,
    bench_extract,
    bench_extract_filtered,
    bench_extract_xor,
    bench_validation
);
criterion_main!(benches);
