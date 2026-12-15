//! Raw deflate (RFC 1951) and zlib (RFC 1950) single-stream payloads.
//!
//! .NET's `DeflateStream`, Node's `zlib.deflateRawSync` / `zlib.deflateSync`,
//! Python's `zlib.compress` and PHP's `gzdeflate` / `gzcompress` all write
//! these streams. Raw deflate has no magic, length or checksum, and zlib's
//! 2-byte header is weak on its own, so a stream is recognized only when its
//! output opens with a program (a PE, ELF or Mach-O image, or a `#!` script)
//! or inflates cleanly to a recognized script/source language. Droppers and
//! in-memory RPC backdoors ship payloads this way. A consumer inflates the
//! stream as it does any other compressed file.

use std::path::Path;

use flate2::{Decompress, FlushDecompress, Status};

use super::{Group, Sniff, detect_known};

/// Inflated bytes that decide whether a stream holds a program or script.
const HEAD: usize = 4096;

/// Minimum inflated script length for full language scoring.
const MIN_SCRIPT_LEN: usize = 32;

/// Minimum inflated length for a complete (`StreamEnd`) one-liner RPC script.
const MIN_ONELINER_LEN: usize = 16;

/// Runtime execution or environment tokens that unambiguously identify a short
/// one-line script payload when an entire deflate/zlib stream inflates cleanly.
const SHORT_SCRIPT_MARKERS: &[&[u8]] = &[
    b"getBuiltinModule",
    b"process.env",
    b"child_process",
    b"execSync(",
    b"spawnSync(",
    b"os.environ",
    b"subprocess.",
    b"Invoke-Expression",
];

/// Whether `data` begins with a valid RFC 1950 zlib header (deflate method 8,
/// window size at most 32 KiB, no preset dictionary, valid mod-31 check).
fn has_zlib_header(data: &[u8]) -> bool {
    let Some(&[cmf, flg, ..]) = data.get(..6) else {
        return false;
    };
    (cmf & 0x0f) == 8
        && (cmf >> 4) <= 7
        && (flg & 0x20) == 0
        && (u16::from(cmf) * 256 + u16::from(flg)).is_multiple_of(31)
}

/// Whether `data` is a raw deflate stream whose output opens with a program
/// or a recognized script/source language. At most [`HEAD`] bytes are
/// inflated; most other bytes fail on the first block header.
pub(super) fn holds_program(data: &[u8]) -> bool {
    // Block type 3 is reserved: a quarter of arbitrary bytes end here.
    if data.first().is_none_or(|b| (b >> 1) & 3 == 3) {
        return false;
    }
    inflates_to_program_or_script(data, false)
}

/// Whether `data` is an RFC 1950 zlib stream whose output opens with a program
/// or a recognized script/source language.
pub(super) fn holds_zlib_program(data: &[u8]) -> bool {
    if !has_zlib_header(data) {
        return false;
    }
    inflates_to_program_or_script(data, true)
}

/// Whether `data` is an RFC 1950 zlib stream whose output is a Python pickle
/// or NumPy object-array pickle (such as `joblib.dump(..., compress=3)`).
pub(super) fn holds_zlib_pickle(data: &[u8]) -> bool {
    if !has_zlib_header(data) {
        return false;
    }
    let mut head = Vec::with_capacity(HEAD);
    let mut dec = Decompress::new(true);
    let Ok(status) = dec.decompress_vec(data, &mut head, FlushDecompress::Finish) else {
        return false;
    };
    let truncated = status != Status::StreamEnd;
    super::magic::is_pickle_stream(&head, truncated)
}

/// Shared bounded inflation check for raw deflate (`zlib_header = false`) and
/// RFC 1950 zlib (`zlib_header = true`).
fn inflates_to_program_or_script(data: &[u8], zlib_header: bool) -> bool {
    let mut head = Vec::with_capacity(HEAD);
    let mut dec = Decompress::new(zlib_header);
    let Ok(status) = dec.decompress_vec(data, &mut head, FlushDecompress::Finish) else {
        return false;
    };
    let stream_end = status == Status::StreamEnd;
    if super::is_program(&head) || super::magic::is_pickle_stream(&head, !stream_end) {
        return true;
    }
    // Headerless scripts (e.g. deflated/zlib JS/Python/PHP/PowerShell sent to
    // in-memory RPC handlers) carry no magic or shebang. Require either a
    // complete stream (`StreamEnd`) or a full `HEAD` window of clean UTF-8
    // text that `detect_known` identifies as a script or source file.
    (stream_end || head.len() == HEAD) && looks_like_script(&head, stream_end)
}

/// Whether inflated bytes `head` are clean UTF-8 text that `fileid` recognizes
/// as a concrete scripting or source language (never generic `Text` or markup),
/// or—for a complete stream—a short one-line runtime script.
fn looks_like_script(head: &[u8], stream_end: bool) -> bool {
    let min_len = if stream_end {
        MIN_ONELINER_LEN
    } else {
        MIN_SCRIPT_LEN
    };
    if head.len() < min_len || head.contains(&0) {
        return false;
    }
    let printable = head
        .iter()
        .filter(|&&b| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7e) || b >= 0x80)
        .count();
    if printable * 100 < head.len() * 97 {
        return false;
    }
    let valid_utf8 = (0..=3.min(head.len())).any(|trim| {
        head.get(..head.len() - trim)
            .is_some_and(|s| std::str::from_utf8(s).is_ok())
    });
    if !valid_utf8 {
        return false;
    }
    let sniff = Sniff::new(Path::new(""), head);
    if detect_known(&sniff)
        .is_some_and(|det| matches!(det.file_type.group(), Group::Scripts | Group::Source))
    {
        return true;
    }
    stream_end
        && SHORT_SCRIPT_MARKERS
            .iter()
            .any(|marker| memchr::memmem::find(head, marker).is_some())
}

#[cfg(test)]
mod tests;
