//! ActiveMime: the container Word writes for `editdata.mso`, the part of a
//! Word 2003 XML (WordprocessingML) or MHT document that holds its VBA
//! project. The part is base64 text (a `w:binData` element, or a MIME body);
//! decoded, it is `ActiveMime` and a short header, then a zlib stream whose
//! content is an OLE compound file with the project's `VBA` storage.
//!
//! This finds such parts and inflates them. It reads no element tree: the
//! base64 of `ActiveMime` (`QWN0aXZlTWltZQ`) at the start of a base64 run is
//! the anchor, so a document without one costs a single substring search.

use base64::Engine as _;

use super::bounded::{OnError, inflate_capped};

/// `ActiveMime` encoded: the first 14 characters of every part.
const ANCHOR: &[u8] = b"QWN0aXZlTWltZQ";
const MAGIC: &[u8] = b"ActiveMime";
const CFB_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
/// Longest part decoded, in base64 characters.
const MAX_ENCODED: usize = 32 * 1024 * 1024;
/// Most parts decoded per document.
const MAX_PARTS: usize = 4;
/// How far into a container a zlib stream is looked for when the header's
/// offset and the two offsets Word and Excel use all fail.
const SCAN_WINDOW: usize = 1024;
/// Most zlib streams inflated per container, so a header full of them
/// cannot multiply the inflation cap.
const MAX_ATTEMPTS: usize = 8;

fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

/// Each base64 ActiveMime part in `bytes`, decoded, with the offset its
/// text starts at.
pub(super) fn parts(bytes: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let mut out = Vec::new();
    // The end of the last run read. A run holds one part, and a run that did
    // not decode is not read again from each anchor inside it.
    let mut read_to = 0;
    for start in memchr::memmem::find_iter(bytes, ANCHOR) {
        if start < read_to {
            continue;
        }
        // The anchor must open its run, or it is not the container's start.
        if start > 0 && bytes.get(start - 1).copied().is_some_and(is_base64) {
            continue;
        }
        let run = bytes.get(start..).unwrap_or_default();
        let len = run
            .iter()
            .take(MAX_ENCODED.saturating_add(1))
            .take_while(|&&b| is_base64(b) || b.is_ascii_whitespace())
            .count();
        read_to = start + len;
        if len > MAX_ENCODED {
            continue;
        }
        let squeezed: Vec<u8> = run
            .iter()
            .take(len)
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&squeezed)
            && decoded.starts_with(MAGIC)
        {
            out.push((start, decoded));
            if out.len() == MAX_PARTS {
                break;
            }
        }
    }
    out
}

/// Whether `data` opens with a zlib header: deflate, a window of at most
/// 32 KiB, and a check value that holds.
fn zlib_header(data: &[u8]) -> bool {
    match data {
        [cmf, flg, ..] => {
            cmf & 0x0f == 8
                && cmf >> 4 <= 7
                && (u16::from(*cmf) << 8 | u16::from(*flg)).is_multiple_of(31)
        }
        _ => false,
    }
}

/// The compound file an ActiveMime container's zlib stream holds, inflated
/// to at most `cap` bytes; `None` when no stream inflates to one.
pub(super) fn compound_file(container: &[u8], cap: u64) -> Option<Vec<u8>> {
    if !container.starts_with(MAGIC) {
        return None;
    }
    // oletools' reading: a u16 at 0x1E, plus 46, is the stream's offset;
    // Word writes it at 0x32 and Excel at 0x22A.
    let declared = crate::bytes::u16_le(container, 0x1e).map(|v| usize::from(v) + 46);
    let mut fixed: Vec<usize> = declared.into_iter().chain([0x32, 0x22a]).collect();
    fixed.dedup();
    let scanned = (0..container.len().min(SCAN_WINDOW))
        .filter(|at| !fixed.contains(at))
        .filter(|&at| container.get(at..).is_some_and(zlib_header));
    let candidates: Vec<usize> = fixed.iter().copied().chain(scanned).collect();
    let streams = candidates
        .into_iter()
        .filter_map(|at| container.get(at..).filter(|s| zlib_header(s)))
        .take(MAX_ATTEMPTS);
    for stream in streams {
        if let Ok(inflated) = inflate_capped(
            flate2::read::ZlibDecoder::new(stream),
            cap,
            OnError::Discard,
        ) && !inflated.truncated
            && inflated.bytes.starts_with(CFB_MAGIC)
        {
            return Some(inflated.bytes);
        }
    }
    None
}

#[cfg(test)]
mod tests;
