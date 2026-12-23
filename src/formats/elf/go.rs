//! Where a Go binary's text starts.

use std::ops::Range;

use goblin::elf::Elf;
use goblin::elf::program_header::{PF_W, PT_LOAD};

use crate::bytes;

/// Words of a Go moduledata before its `text`: the pclntab header's
/// address, six slices, `findfunctab`, `minpc` and `maxpc`. The same since
/// Go 1.16.
const TEXT_WORD: u64 = 22;

/// The address in `code` the Go text of `elf` starts at, by its moduledata:
/// the record whose first word is the address of the pclntab, `pclntab`. A
/// pclntab since Go 1.18 counts its functions from there, and a link that
/// puts C code first (cgo, a shared library) starts the `.text` section
/// before it. `None` when no moduledata names the table.
pub(super) fn text(elf: &Elf<'_>, bytes: &[u8], pclntab: u64, code: Range<u64>) -> Option<u64> {
    let width: u64 = if elf.is_64 { 8 } else { 4 };
    // What the loader writes where it rebases an address: a RELA relocation
    // holds it, and the file a zero; any other kind leaves it in the file.
    let rebased = |reloc: &goblin::elf::Reloc| {
        (reloc.r_sym == 0)
            .then_some(reloc.r_addend)
            .flatten()
            .and_then(|addend| u64::try_from(addend).ok())
    };
    let text = |record: u64| {
        let at = record.checked_add(TEXT_WORD * width)?;
        let written = elf.dynrelas.iter().find(|reloc| reloc.r_offset == at);
        written
            .as_ref()
            .and_then(rebased)
            .or_else(|| word(elf, bytes, at))
            .filter(|text| code.contains(text))
    };
    let relocated = elf
        .dynrelas
        .iter()
        .find(|reloc| rebased(reloc) == Some(pclntab))
        .and_then(|reloc| text(reloc.r_offset));
    relocated.or_else(|| holders(elf, bytes, pclntab).into_iter().find_map(text))
}

/// The address-sized word the file holds for `addr`.
fn word(elf: &Elf<'_>, bytes: &[u8], addr: u64) -> Option<u64> {
    let at = elf.program_headers.iter().find_map(|ph| {
        let within = addr
            .checked_sub(ph.p_vaddr)
            .filter(|&within| within < ph.p_filesz)?;
        (ph.p_type == PT_LOAD).then(|| ph.p_offset.checked_add(within))?
    })?;
    let at = usize::try_from(at).ok()?;
    match (elf.is_64, elf.little_endian) {
        (true, true) => bytes::u64_le(bytes, at),
        (true, false) => bytes::u64_be(bytes, at),
        (false, true) => bytes::u32_le(bytes, at).map(u64::from),
        (false, false) => bytes::u32_be(bytes, at).map(u64::from),
    }
}

/// The addresses of the aligned words in `elf`'s writable data that hold
/// `value`.
fn holders(elf: &Elf<'_>, bytes: &[u8], value: u64) -> Vec<u64> {
    let (wide, narrow) = (value.to_le_bytes(), value.to_be_bytes());
    // The low bytes of a 32-bit word; none holds a larger value.
    let needle = match (elf.is_64, elf.little_endian) {
        (true, true) => wide.get(..),
        (true, false) => narrow.get(..),
        (false, _) if value > u64::from(u32::MAX) => None,
        (false, true) => wide.get(..4),
        (false, false) => narrow.get(4..),
    };
    let Some(needle) = needle else {
        return Vec::new();
    };
    let width = needle.len() as u64;
    elf.program_headers
        .iter()
        .filter(|ph| ph.p_type == PT_LOAD && ph.p_flags & PF_W != 0)
        .flat_map(|ph| {
            let data = usize::try_from(ph.p_offset)
                .ok()
                .zip(usize::try_from(ph.p_filesz).ok())
                .and_then(|(start, len)| bytes.get(start..start.checked_add(len)?))
                .unwrap_or_default();
            memchr::memmem::find_iter(data, needle)
                .filter_map(|at| ph.p_vaddr.checked_add(at as u64))
                .filter(move |addr| addr.is_multiple_of(width))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    // A test fails by panicking.
    #![allow(clippy::panic, clippy::indexing_slicing)]

    use goblin::elf::Elf;

    /// Where the image keeps its moduledata.
    const RECORD: usize = 0x200;
    /// The addresses of the pclntab and of the Go text, which it names.
    const PCLNTAB: u64 = 0x5000;
    const TEXT: u64 = 0x2080;

    fn put(image: &mut [u8], at: usize, words: &[u64]) {
        for (i, word) in words.iter().enumerate() {
            image[at + i * 8..at + i * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
    }

    /// A 64-bit little-endian image, mapped where it lies in the file, with
    /// a moduledata at [`RECORD`]: its words held by the file, or left zero
    /// there and written by `RELATIVE` relocations.
    fn image(relocated: bool) -> Vec<u8> {
        let mut image = vec![0_u8; 0x300];
        image[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        image[16..18].copy_from_slice(&3_u16.to_le_bytes()); // ET_DYN
        image[18..20].copy_from_slice(&62_u16.to_le_bytes()); // EM_X86_64
        image[20..24].copy_from_slice(&1_u32.to_le_bytes());
        put(&mut image, 32, &[0x40]); // e_phoff
        for (at, value) in [(52, 64_u16), (54, 56), (56, 2)] {
            image[at..at + 2].copy_from_slice(&value.to_le_bytes()); // sizes, e_phnum
        }
        // PT_LOAD and PT_DYNAMIC, both readable and writable.
        put(
            &mut image,
            0x40,
            &[1 | 6 << 32, 0, 0, 0, 0x300, 0x300, 0x1000],
        );
        put(
            &mut image,
            0x78,
            &[2 | 6 << 32, 0x100, 0x100, 0x100, 0x40, 0x40, 8],
        );
        let text = RECORD + 22 * 8;
        if relocated {
            // DT_RELA, DT_RELASZ, DT_RELAENT, DT_NULL.
            put(&mut image, 0x100, &[7, 0x180, 8, 48, 9, 24, 0, 0]);
            // Two R_X86_64_RELATIVE entries: offset, info, addend.
            put(&mut image, 0x180, &[RECORD as u64, 8, PCLNTAB]);
            put(&mut image, 0x198, &[text as u64, 8, TEXT]);
        } else {
            put(&mut image, RECORD, &[PCLNTAB]);
            put(&mut image, text, &[TEXT]);
        }
        image
    }

    fn text(image: &[u8]) -> Option<u64> {
        let elf = Elf::parse(image).unwrap_or_else(|e| panic!("no ELF: {e}"));
        super::text(&elf, image, PCLNTAB, 0x2000..0x3000)
    }

    #[test]
    fn the_text_start_is_read_from_the_moduledata_the_file_holds() {
        assert_eq!(text(&image(false)), Some(TEXT));
    }

    #[test]
    fn the_text_start_is_read_from_the_relocations_of_a_shared_object() {
        assert_eq!(text(&image(true)), Some(TEXT));
    }

    /// A word that only happens to hold the table's address names no text
    /// in the code, and one off the word grid is no pointer.
    #[test]
    fn a_word_that_is_no_moduledata_is_passed_over() {
        let mut image = image(false);
        put(&mut image, 0x1c0, &[PCLNTAB]);
        image[0x1f1..0x1f9].copy_from_slice(&PCLNTAB.to_le_bytes());
        assert_eq!(text(&image), Some(TEXT));
        put(&mut image, RECORD + 22 * 8, &[0x9000]);
        assert_eq!(text(&image), None);
    }
}
