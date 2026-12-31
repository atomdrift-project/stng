//! Strings whose decoder is recognised by the instructions of its key step.
//!
//! [`replay`](super::replay) interprets a decoding loop, but it needs the
//! loop, its buffer and its length in reach. These routines keep one of them
//! elsewhere: a wrapper per string that caches the result, a table indexed by
//! an argument, a keystream seeded inside the callee. What each one does have
//! is a key step whose constants are its key, so the constants are read from
//! the code and the few bytes the code names are decoded:
//!
//! - [`rotate`]: x86-64 PE, bytes rotated by their index, then XORed with an
//!   affine function of it.
//! - [`weyl`]: 32-bit PE, stack-built ciphertext under a seeded xorshift
//!   keystream.
//! - [`table`]: 32-bit ELF, a table of fixed-size slots under a repeating
//!   key.
//! - [`unrolled`]: x86-64, a global string with a load, a XOR and a store for
//!   each byte.
//! - [`byte_stores`]: x86 PE, a string stored byte by byte under a single key
//!   that its masked terminator gives away.
//! - [`affine`]: 32-bit PE, a key that grows by a constant with each byte.
//! - [`masked_key`]: x86-64, a key in the data, indexed through a mask.
//!
//! Two pass a key the code does not show beside the text, but one whose
//! pattern in the data gives it away:
//!
//! - [`position`]: UTF-16 text under the multiples of a 16-bit key.
//! - [`indexed_key`]: UTF-16 registry paths under a 16-byte key mixed with the
//!   index.
//!
//! Each begins with a search for the key step, or for that pattern, so a file
//! without one costs a pass over its code or its data. Nothing is executed.

mod affine;
mod byte_stores;
mod indexed_key;
mod masked_key;
mod position;
mod rotate;
mod table;
mod unrolled;
mod weyl;

use crate::{ExtractedString, StringMethod};
use goblin::elf::Elf;
use goblin::elf::program_header::PT_LOAD;
use goblin::pe::PE;
use goblin::pe::section_table::IMAGE_SCN_MEM_EXECUTE;

/// Code bytes read in one file.
const MAX_SCAN: usize = 16 << 20;
/// Longest string decoded.
const MAX_LEN: usize = 4096;

/// A stretch of a file and where it is mapped.
#[derive(Clone, Copy)]
struct Span {
    /// Relative to the image base in a PE, absolute in an ELF.
    address: u64,
    offset: usize,
    len: usize,
    code: bool,
}

struct Image<'a> {
    data: &'a [u8],
    spans: Vec<Span>,
}

impl<'a> Image<'a> {
    fn from_pe(pe: &PE<'_>, data: &'a [u8]) -> Self {
        let spans = pe.sections.iter().filter_map(|s| {
            Some(Span {
                address: u64::from(s.virtual_address),
                offset: usize::try_from(s.pointer_to_raw_data).ok()?,
                len: usize::try_from(s.size_of_raw_data).ok()?,
                code: s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
            })
        });
        Self::new(data, spans)
    }

    fn from_elf(elf: &Elf<'_>, data: &'a [u8]) -> Self {
        let spans = elf
            .program_headers
            .iter()
            .filter(|h| h.p_type == PT_LOAD)
            .filter_map(|h| {
                Some(Span {
                    address: h.p_vaddr,
                    offset: usize::try_from(h.p_offset).ok()?,
                    len: usize::try_from(h.p_filesz).ok()?,
                    code: h.is_executable(),
                })
            });
        Self::new(data, spans)
    }

    /// Keeps the part of each span the file holds.
    fn new(data: &'a [u8], spans: impl Iterator<Item = Span>) -> Self {
        let spans = spans
            .filter_map(|s| {
                let len = data.len().checked_sub(s.offset)?.min(s.len);
                (len > 0).then_some(Span { len, ..s })
            })
            .collect();
        Self { data, spans }
    }

    /// The bytes from `address` to the end of its span, and their offset.
    fn at(&self, address: u64) -> Option<(usize, &'a [u8])> {
        self.spans.iter().find_map(|s| {
            let into = usize::try_from(address.checked_sub(s.address)?).ok()?;
            (into < s.len).then(|| {
                let offset = s.offset + into;
                (offset, &self.data[offset..s.offset + s.len])
            })
        })
    }

    /// The executable spans and their bytes, up to [`MAX_SCAN`] in all.
    fn code(&self) -> impl Iterator<Item = (Span, &'a [u8])> {
        let data = self.data;
        let mut left = MAX_SCAN;
        self.spans.iter().filter(|s| s.code).map_while(move |s| {
            let len = s.len.min(left);
            left -= len;
            (len > 0).then(|| (*s, &data[s.offset..s.offset + len]))
        })
    }
}

/// The strings of a PE.
pub(crate) fn extract_pe(pe: &PE<'_>, data: &[u8], min_length: usize) -> Vec<ExtractedString> {
    use goblin::pe::header::{COFF_MACHINE_X86, COFF_MACHINE_X86_64};
    let image = Image::from_pe(pe, data);
    let mut found = byte_stores::extract(&image);
    found.extend(position::extract(&image));
    found.extend(indexed_key::extract(&image));
    match pe.header.coff_header.machine {
        COFF_MACHINE_X86 => {
            found.extend(weyl::extract(&image));
            found.extend(affine::extract(&image, pe.image_base));
        }
        COFF_MACHINE_X86_64 => {
            found.extend(rotate::extract(&image));
            found.extend(unrolled::extract(&image));
            found.extend(masked_key::extract(&image));
        }
        _ => return Vec::new(),
    }
    distinct(found, min_length)
}

/// The strings of an ELF.
pub(crate) fn extract_elf(elf: &Elf<'_>, data: &[u8], min_length: usize) -> Vec<ExtractedString> {
    use goblin::elf::header::{EM_386, EM_X86_64};
    let image = Image::from_elf(elf, data);
    let found = match elf.header.e_machine {
        EM_386 => table::extract(&image),
        EM_X86_64 => {
            let mut found = unrolled::extract(&image);
            found.extend(masked_key::extract(&image));
            found
        }
        _ => return Vec::new(),
    };
    distinct(found, min_length)
}

/// `found` in file order, without repeats: a string is decoded once for each
/// place that uses it.
fn distinct(mut found: Vec<ExtractedString>, min_length: usize) -> Vec<ExtractedString> {
    found.retain(|s| s.value.len() >= min_length);
    found.sort_unstable_by(|a, b| (a.data_offset, &a.value).cmp(&(b.data_offset, &b.value)));
    found.dedup_by(|a, b| a.data_offset == b.data_offset && a.value == b.value);
    found
}

/// The text `value`, whose ciphertext starts at `offset`.
fn decoded(value: String, offset: usize) -> ExtractedString {
    ExtractedString {
        kind: crate::classifier::classify_string(&value),
        value,
        data_offset: offset as u64,
        data_len: 0,
        method: StringMethod::XorDecode,
        fragments: None,
    }
}

/// Whether `byte` may stand in a decoded string: printable ASCII, or the
/// whitespace of a request or a unit file.
fn is_text(byte: u8) -> bool {
    matches!(byte, b' '..=b'~' | b'\t' | b'\r' | b'\n')
}

/// The little-endian word of `code` at `at`.
fn word(code: &[u8], at: usize) -> Option<u32> {
    let bytes = code.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// The address `rel32` bytes past `next`, the end of its instruction.
fn relative(next: u64, rel32: u32) -> Option<u64> {
    next.checked_add_signed(i64::from(rel32.cast_signed()))
}

#[cfg(test)]
mod tests;
