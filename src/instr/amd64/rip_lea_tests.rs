use super::next_rip_lea;

/// The LEA as the scan read it: every byte from `from` tried in turn.
fn byte_by_byte(text: &[u8], from: usize, end: usize) -> Option<usize> {
    (from..text.len())
        .take_while(|pos| pos + 7 <= end)
        .find(|&pos| {
            matches!(text[pos], 0x48 | 0x4C)
                && text[pos + 1] == 0x8D
                && text[pos + 2] & 0xC7 == 0x05
        })
}

#[test]
fn the_next_lea_is_the_one_trying_every_byte_finds() {
    let alphabet = [0x48, 0x4C, 0x8D, 0x8D, 0x05, 0x0D, 0x3D, 0x45, 0x00, 0x90];
    let mut seed = 11_u64;
    let mut found = 0;
    for len in [0, 1, 6, 7, 8, 40, 300] {
        let text: Vec<u8> = (0..len)
            .map(|_| {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                alphabet[(seed >> 33) as usize % alphabet.len()]
            })
            .collect();
        for end in 0..=len {
            for from in 0..=len {
                let want = byte_by_byte(&text, from, end);
                assert_eq!(
                    next_rip_lea(&text, from, end),
                    want,
                    "{from}..{end} of {text:x?}"
                );
                found += usize::from(want.is_some());
            }
        }
    }
    assert!(found > 10_000, "only {found} found");
}
