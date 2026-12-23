//! A table of fixed-size slots under a repeating key.
//!
//! The routine takes the number of a string, bounds it, reads its length from
//! a table of bytes and XORs its slot with the key, so the key, the table and
//! its shape are all operands of one stretch of 32-bit code.

use super::{Image, MAX_LEN, decoded, is_text, word};
use crate::ExtractedString;
use memchr::memmem;

/// `cmp esi, last; ja`, less its operands: how the routine starts.
const BOUND: &[u8] = &[0x81, 0xfe];
/// Most slots a table may have.
const MAX_SLOTS: u32 = 1024;
/// Longest key.
const MAX_KEY: usize = 256;

/// The operands of a table routine.
struct Table {
    slots: u32,
    stride: u32,
    key_len: u32,
    /// Addresses of the lengths, the key and the first slot.
    lengths: u32,
    key: u32,
    first: u32,
}

impl Table {
    /// The routine at the start of `code`, if one is there. Between the
    /// opcodes checked are only operands and jumps.
    fn read(code: &[u8]) -> Option<Self> {
        let opcodes: [(usize, &[u8]); 6] = [
            (6, &[0x77]),              // ja
            (17, &[0x0f, 0xb6, 0xbe]), // movzx edi, byte [esi+lengths]
            (28, &[0x69, 0xc6]),       // imul eax, esi, stride
            (34, &[0xb9]),             // mov ecx, key_len
            (48, &[0x8a, 0x82]),       // mov al, [edx+key]
            (57, &[0x32, 0x84, 0x13]), // xor al, [ebx+edx+first-1]
        ];
        if !opcodes
            .iter()
            .all(|(at, op)| code.get(*at..).is_some_and(|c| c.starts_with(op)))
        {
            return None;
        }
        Some(Self {
            slots: word(code, 2)?.checked_add(1)?,
            stride: word(code, 30)?,
            key_len: word(code, 35)?,
            lengths: word(code, 20)?,
            key: word(code, 50)?,
            first: word(code, 60)?.checked_add(1)?,
        })
    }

    /// The text of every slot that holds any.
    fn decode(&self, image: &Image<'_>, found: &mut Vec<ExtractedString>) -> Option<()> {
        let stride = usize::try_from(self.stride).ok()?;
        let key_len = usize::try_from(self.key_len).ok()?;
        if self.slots > MAX_SLOTS
            || !(1..=MAX_LEN).contains(&stride)
            || !(1..=MAX_KEY).contains(&key_len)
        {
            return None;
        }
        let key = image.at(self.key.into())?.1.get(..key_len)?;
        let lengths = image.at(self.lengths.into())?.1;
        let (offset, slots) = image.at(self.first.into())?;
        let slots = slots.chunks_exact(stride).zip(lengths);
        for (i, (slot, &length)) in slots.take(self.slots as usize).enumerate() {
            let plain: Vec<u8> = slot
                .iter()
                .zip(key.iter().cycle())
                .take(length.into())
                .map(|(byte, key)| byte ^ key)
                .collect();
            let text = plain.strip_suffix(&[0]).unwrap_or(&plain);
            if !text.is_empty() && text.iter().copied().all(is_text) {
                let text = text.iter().copied().map(char::from).collect();
                found.push(decoded(text, offset + i * stride));
            }
        }
        Some(())
    }
}

pub(super) fn extract(image: &Image<'_>) -> Vec<ExtractedString> {
    let mut found = Vec::new();
    for (_, code) in image.code() {
        for at in memmem::find_iter(code, BOUND) {
            if let Some(table) = Table::read(&code[at..]) {
                table.decode(image, &mut found);
            }
        }
    }
    found
}
