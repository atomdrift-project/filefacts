//! The archive a self-extracting shell script carries past its own text.
//!
//! A Makeself `.run` installer, or a hand-rolled `tail -n +N "$0" | tar xz`
//! dropper, is a shell header followed by an archive: the script finds its
//! payload by line count or byte offset and pipes it to an extractor. The
//! payload therefore starts on a line boundary, where the text ends.
//!
//! - `shell.payload_archive` -- `gz`, `bz2`, `xz`, `zst`, `zip`, `7z` or `tar`
//! - `shell.payload_offset`, `shell.payload_size` -- its extent in the file
//! - `shell.limits` -- the search gave up before the end of the file
//! - `shell.installer` -- `{kind: "makeself", version, label, script,
//!   target_dir, encrypted}` from a Makeself header, written even when an
//!   encrypted payload cannot be named
//!
//! A magic number alone is two or three bytes, so a candidate must prove
//! itself: a gzip stream must inflate, a bzip2 stream must open with a block
//! header, a tar header must carry a valid checksum. Only line starts are
//! tried, and the first that qualifies ends the search.

use std::io::Read;

use serde_json::{Map, Value as JsonValue};

use super::archive_magic::archive_magic;
use super::bounded::Limits;
use crate::output::Values;
use crate::value_key;

/// Gzip headers whose stream is inflated to check it, so a binary blob typed
/// as shell cannot make every newline cost an inflate. The other formats are
/// checked by their first bytes, and are not counted.
const MAX_INFLATES: usize = 64;

/// Inflated bytes a gzip candidate must produce, unless its stream ends first.
const GZIP_PROBE: usize = 4096;

/// A Makeself header names itself on its second line.
const MAKESELF_MARKER: &[u8] = b"# This script was generated using Makeself ";

/// Makeself's header is under 1,000 lines; its variables are read from here.
const HEADER_LIMIT: usize = 128 * 1024;

pub(crate) fn extract(bytes: &[u8], values: &mut Values) {
    let mut limits = Limits::default();
    let payload = locate(bytes, &mut limits);
    limits.emit(values, value_key!("shell.limits"));
    if let Some((kind, offset)) = payload {
        values.insert_key(value_key!("shell.payload_archive"), kind.into());
        values.insert_key(value_key!("shell.payload_offset"), offset.into());
        values.insert_key(
            value_key!("shell.payload_size"),
            (bytes.len() - offset).into(),
        );
    }
    let header_end = payload.map_or(bytes.len(), |(_, offset)| offset);
    let header = bytes.get(..header_end.min(HEADER_LIMIT)).unwrap_or(bytes);
    if let Some(installer) = makeself(header) {
        values.insert_key(value_key!("shell.installer"), installer);
    }
}

/// The first line start where a validated archive begins: its kind and offset.
fn locate(bytes: &[u8], limits: &mut Limits) -> Option<(&'static str, usize)> {
    let mut inflates = 0;
    for start in memchr::memchr_iter(b'\n', bytes).map(|newline| newline + 1) {
        let tail = bytes.get(start..).unwrap_or_default();
        let Some(kind) = candidate(tail) else {
            continue;
        };
        if kind == "gz" {
            if inflates == MAX_INFLATES {
                limits.push(
                    "payload",
                    format!("gzip candidates past the first {MAX_INFLATES} not checked"),
                );
                return None;
            }
            inflates += 1;
        }
        if validate(kind, tail) {
            return Some((kind, start));
        }
    }
    None
}

/// The archive kind `tail` claims by its magic, before validation.
fn candidate(tail: &[u8]) -> Option<&'static str> {
    if tail.get(257..262) == Some(b"ustar") {
        return Some("tar");
    }
    match archive_magic(tail)? {
        "gz" => gzip_header(tail).then_some("gz"),
        kind @ ("bz2" | "xz" | "zst" | "zip" | "7z") => Some(kind),
        _ => None,
    }
}

fn validate(kind: &str, tail: &[u8]) -> bool {
    match kind {
        "tar" => tar_checksum_valid(tail),
        "gz" => gzip_valid(tail),
        // `BZh`, a block size digit, then the block magic (pi in BCD).
        "bz2" => {
            tail.get(3).is_some_and(u8::is_ascii_digit)
                && tail.get(4..10) == Some(&[0x31, 0x41, 0x59, 0x26, 0x53, 0x59])
        }
        // Magic of four or more bytes that text cannot contain.
        _ => true,
    }
}

/// A gzip header as writers emit it: deflate, no reserved flags, an XFL of
/// 0, 2 or 4 and a known OS byte.
fn gzip_header(tail: &[u8]) -> bool {
    matches!(
        tail.get(2..10),
        Some(&[8, flags, _, _, _, _, 0 | 2 | 4, os]) if flags & 0xE0 == 0 && (os <= 13 || os == 255)
    )
}

/// Whether the gzip stream inflates. Text bytes can pass for a fixed-Huffman
/// block, so it must either yield [`GZIP_PROBE`] bytes or end before that
/// with a matching CRC.
fn gzip_valid(tail: &[u8]) -> bool {
    let mut out = Vec::with_capacity(GZIP_PROBE);
    flate2::read::GzDecoder::new(tail)
        .take(GZIP_PROBE as u64)
        .read_to_end(&mut out)
        .is_ok_and(|n| n > 0)
}

/// A tar header's checksum: the byte sum of its 512 bytes with the checksum
/// field itself counted as spaces, stored as octal at offset 148.
fn tar_checksum_valid(tail: &[u8]) -> bool {
    let Some(header) = tail.get(..512) else {
        return false;
    };
    let Some(field) = header.get(148..156) else {
        return false;
    };
    let digits = field
        .iter()
        .copied()
        .skip_while(|b| *b == b' ')
        .take_while(u8::is_ascii_digit)
        .map(char::from)
        .collect::<String>();
    let Ok(stored) = u32::from_str_radix(&digits, 8) else {
        return false;
    };
    let sum: u32 = header
        .iter()
        .enumerate()
        .map(|(i, &b)| u32::from(if (148..156).contains(&i) { b' ' } else { b }))
        .sum();
    sum == stored
}

/// The installer a Makeself header describes, from its version comment and
/// the variables it assigns at column 0.
fn makeself(header: &[u8]) -> Option<JsonValue> {
    let head = header.get(..512).unwrap_or(header);
    let marker = memchr::memmem::find(head, MAKESELF_MARKER)?;
    let mut installer = Map::new();
    installer.insert("kind".into(), "makeself".into());
    let version = header
        .get(marker + MAKESELF_MARKER.len()..)
        .unwrap_or_default()
        .split(|&b| b == b'\n')
        .next()
        .and_then(|line| std::str::from_utf8(line).ok())
        .map(str::trim)
        .filter(|v| !v.is_empty());
    if let Some(version) = version {
        installer.insert("version".into(), version.into());
    }
    let text = String::from_utf8_lossy(header);
    for (variable, key) in [
        ("label", "label"),
        ("script", "script"),
        ("targetdir", "target_dir"),
    ] {
        if let Some(value) = assignment(&text, variable) {
            installer.insert(key.into(), value.into());
        }
    }
    if let Some(command) = assignment(&text, "decrypt_cmd") {
        installer.insert("encrypted".into(), (!command.is_empty()).into());
    }
    Some(JsonValue::Object(installer))
}

/// The double-quoted value of the first `name="value"` line.
fn assignment<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        line.strip_prefix(name)?
            .strip_prefix("=\"")?
            .strip_suffix('"')
    })
}

#[cfg(test)]
mod tests;
