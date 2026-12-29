//! Encoded data stored inside text documents: SVG and JSON.
//!
//! These formats are text, so a payload has to be written as text: Base64, hex
//! or Base85 in an element, a CDATA section, a comment, an attribute or a
//! string. A renderer ignores it, and a reviewer sees a picture or a table.
//! Editors store private data the same way, so size alone says little. What
//! separates the two is whether the block is something a known program writes:
//!
//! - `encoded.blocks[]`: the largest blocks. `where`, `element`, `encoding`,
//!   `bytes` and `offset` place each one; `content_kind` says what its first
//!   bytes decode to; `producer` names the program, media or data URI that
//!   accounts for it, and is absent when nothing does
//! - `encoded.block_count` / `encoded.bytes`: every block
//! - `encoded.unrecognized_bytes` / `encoded.unrecognized_ratio`: the blocks
//!   with no producer, in bytes and as a share of the file
//!
//! `producer` needs the content to bear out the label, since a label or a magic
//! number alone is free to copy. Totals cover the whole file, so a decoy block
//! cannot hide another one. Only the head of a block is decoded, to name it;
//! decoding the rest is the caller's step, as it is for `media.*`.

use std::io::Read as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use memchr::{memchr, memchr3, memmem};
use serde_json::{Map, Value as JsonValue};

use super::bounded::zstd_decoder;
use super::carrier::classify_region;
use crate::metric;
use crate::output::{Metrics, Values};
use crate::scan::entropy;
use crate::value_key;

/// Encoded characters below this are ids, digests and keys, not payloads.
const MIN_BLOCK: usize = 256;
/// Encoded text wraps in long lines; words average far less than this.
const MIN_MEAN_TOKEN: usize = 16;
/// A token this long starts a block of its own when only words precede it.
const LINE_TOKEN: usize = 40;
/// Distinct characters any real Base64 of [`MIN_BLOCK`] uses. Path data and
/// long numbers draw on fewer than 35.
const MIN_BASE64_ALPHABET: u32 = 40;
/// Distinct characters of real hex, which decimal digits cannot reach.
const MIN_HEX_ALPHABET: u32 = 12;
/// Base85 is recognised by entropy alone, which needs a longer sample.
const MIN_BASE85: usize = 1024;
/// Base64 cannot exceed 6 bits per byte, and markup or script stays below it.
const MIN_BASE85_ENTROPY: f64 = 6.2;
/// Encoded characters kept to identify a block.
const HEAD: usize = 4096;
/// The same for Illustrator data, which is verified by decompressing it. A
/// zstd decoder yields nothing before a whole block, up to 128 KiB, is read.
const COMPRESSED_HEAD: usize = 256 * 1024;
/// Blocks listed; the metrics count the rest.
const MAX_LISTED: usize = 32;
/// Bytes kept of an element name, and searched for a data URI's MIME type.
const MAX_NAME: usize = 64;

/// Bytes decompressed to check that data is what it claims to be.
const PROBE: usize = 64;

/// `where` for a document that is not markup.
const STRING: &str = "string";

struct Block<'a> {
    place: &'static str,
    element: &'a [u8],
    encoding: &'static str,
    offset: usize,
    bytes: usize,
    content_kind: Option<&'static str>,
    producer: Option<&'static str>,
}

/// Consecutive encoded tokens, separated only by whitespace or markup.
#[derive(Default)]
struct Run<'a> {
    place: &'static str,
    element: &'a [u8],
    /// The comment before the run, which labels an Excalidraw scene.
    label: &'a [u8],
    offset: usize,
    chars: usize,
    /// Characters since the last opening tag.
    piece: usize,
    tokens: usize,
    alphabet: u128,
    head: Vec<u8>,
}

impl Run<'_> {
    fn encoding(&self) -> Option<&'static str> {
        const HEX: u128 = 0x7e_0000_007e_03ff_0000_0000_0000;
        if self.chars < MIN_BLOCK || self.chars / self.tokens.max(1) < MIN_MEAN_TOKEN {
            return None;
        }
        let distinct = self.alphabet.count_ones();
        if self.alphabet & !HEX == 0 {
            (distinct >= MIN_HEX_ALPHABET).then_some("hex")
        } else {
            (distinct >= MIN_BASE64_ALPHABET).then_some("base64")
        }
    }
}

struct Scanner<'a> {
    bytes: &'a [u8],
    run: Run<'a>,
    blocks: Vec<Block<'a>>,
    /// The comment most recently closed.
    comment: &'a [u8],
}

/// Facts for a document made of elements, attributes and comments.
pub(super) fn extract_markup(bytes: &[u8], values: &mut Values, metrics: &mut Metrics) {
    let mut scanner = Scanner::new(bytes);
    scanner.document();
    emit(scanner, values, metrics);
}

/// Facts for a document made of quoted strings.
pub(super) fn extract_strings(bytes: &[u8], values: &mut Values, metrics: &mut Metrics) {
    let mut scanner = Scanner::new(bytes);
    for range in super::common::nonzero_ranges(bytes) {
        scanner.feed(STRING, b"", range.start, range.end);
    }
    scanner.finish();
    emit(scanner, values, metrics);
}

fn emit(scanner: Scanner<'_>, values: &mut Values, metrics: &mut Metrics) {
    let Scanner {
        bytes, mut blocks, ..
    } = scanner;
    let total: usize = blocks.iter().map(|b| b.bytes).sum();
    let unrecognized: usize = blocks
        .iter()
        .filter(|b| b.producer.is_none())
        .map(|b| b.bytes)
        .sum();
    metrics.insert(metric!("encoded.block_count"), blocks.len() as f64);
    metrics.insert(metric!("encoded.bytes"), total as f64);
    metrics.insert(metric!("encoded.unrecognized_bytes"), unrecognized as f64);
    metrics.insert(
        metric!("encoded.unrecognized_ratio"),
        unrecognized as f64 / bytes.len().max(1) as f64,
    );
    if blocks.is_empty() {
        return;
    }
    // Unexplained blocks first, so decoys cannot push one off the list.
    blocks.sort_by_key(|b| (b.producer.is_some(), std::cmp::Reverse(b.bytes)));
    blocks.truncate(MAX_LISTED);
    values.insert_key(
        value_key!("encoded.blocks"),
        JsonValue::Array(blocks.iter().map(Block::to_json).collect()),
    );
}

impl Block<'_> {
    fn to_json(&self) -> JsonValue {
        let mut out = Map::new();
        out.insert("where".into(), self.place.into());
        if !self.element.is_empty() {
            let name = self.element.get(..MAX_NAME).unwrap_or(self.element);
            out.insert("element".into(), String::from_utf8_lossy(name).into());
        }
        out.insert("encoding".into(), self.encoding.into());
        out.insert("bytes".into(), self.bytes.into());
        out.insert("offset".into(), self.offset.into());
        if let Some(kind) = self.content_kind {
            out.insert("content_kind".into(), kind.into());
        }
        if let Some(producer) = self.producer {
            out.insert("producer".into(), producer.into());
        }
        JsonValue::Object(out)
    }
}

impl<'a> Scanner<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            run: Run::default(),
            blocks: Vec::new(),
            comment: b"",
        }
    }

    /// Walk the markup once. Malformed markup runs to the end of the file
    /// instead of failing: a payload need not be in a well-formed document.
    fn document(&mut self) {
        let bytes = self.bytes;
        let mut element: &[u8] = b"";
        let mut at = 0;
        while at < bytes.len() {
            let lt = find(bytes, at, |rest| memchr(b'<', rest));
            self.feed("text", element, at, lt);
            let rest = bytes.get(lt..).unwrap_or_default();
            if rest.starts_with(b"<![CDATA[") {
                let end = find(bytes, lt + 9, |rest| memmem::find(rest, b"]]>"));
                self.feed("cdata", element, lt + 9, end);
                at = end + 3;
            } else if rest.starts_with(b"<!--") {
                let end = find(bytes, lt + 4, |rest| memmem::find(rest, b"-->"));
                self.isolated("comment", b"", lt + 4, end);
                self.comment = bytes.get(lt + 4..end).unwrap_or_default();
                at = end + 3;
            } else if rest.starts_with(b"<?") {
                let end = find(bytes, lt + 2, |rest| memmem::find(rest, b"?>"));
                self.isolated("instruction", b"", lt + 2, end);
                at = end + 2;
            } else if rest.starts_with(b"</") {
                at = find(bytes, lt, |rest| memchr(b'>', rest)) + 1;
            } else {
                // Text long enough to stand alone is a block of its own.
                // Shorter pieces keep adding up across sibling elements.
                if self.run.piece >= MIN_BLOCK {
                    self.finish();
                }
                self.run.piece = 0;
                let name = rest.get(1..).unwrap_or_default();
                let len = name
                    .iter()
                    .position(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
                    .unwrap_or(name.len());
                element = name.get(..len).unwrap_or_default();
                at = self.attributes(element, lt + 1 + len);
            }
        }
        self.finish();
    }

    /// Scan a tag's quoted values, returning the offset after its `>`. A
    /// doctype's entity values are quoted too, and are scanned as attributes.
    fn attributes(&mut self, element: &'a [u8], mut at: usize) -> usize {
        loop {
            let stop = find(self.bytes, at, |rest| memchr3(b'>', b'"', b'\'', rest));
            let Some(&quote) = self.bytes.get(stop) else {
                return self.bytes.len();
            };
            if quote == b'>' {
                return stop + 1;
            }
            let end = find(self.bytes, stop + 1, |rest| memchr(quote, rest));
            if end - stop > MIN_BLOCK {
                self.isolated("attribute", element, stop + 1, end);
            }
            at = end + 1;
        }
    }

    /// Scan a value that no neighbouring text continues.
    fn isolated(&mut self, place: &'static str, element: &'a [u8], start: usize, end: usize) {
        if end.saturating_sub(start) < MIN_BLOCK {
            return;
        }
        let text = std::mem::take(&mut self.run);
        self.feed(place, element, start, end);
        self.finish();
        self.run = text;
    }

    /// Add `start..end` to the current run, closing it at any byte that is
    /// neither encoded data nor whitespace.
    fn feed(&mut self, place: &'static str, element: &'a [u8], start: usize, end: usize) {
        let segment = self.bytes.get(start..end).unwrap_or_default();
        let known = self.blocks.len();
        let mut joined = false;
        let mut at = 0;
        while let Some(rest) = segment.get(at..).filter(|rest| !rest.is_empty()) {
            let space = whitespace(rest);
            if space > 0 {
                at += space;
                // An escaped slash is part of the token around it.
                joined = rest.starts_with(b"\\/");
                continue;
            }
            let len = rest.iter().take_while(|&&b| is_encoded(b)).count();
            let Some(token) = rest.get(..len).filter(|token| !token.is_empty()) else {
                self.finish();
                at += 1;
                continue;
            };
            let words = self.run.tokens > 0 && self.run.chars / self.run.tokens < MIN_MEAN_TOKEN;
            // The same slice needs no comparing: an element's name can be
            // megabytes long, and this runs for every token in it.
            let same_element =
                std::ptr::eq(self.run.element, element) || self.run.element == element;
            if !same_element || (words && !joined && len >= LINE_TOKEN) {
                self.finish();
            }
            let run = &mut self.run;
            run.element = element;
            if run.tokens == 0 {
                run.place = place;
                run.label = self.comment;
                run.offset = start + at;
            }
            if !joined || run.tokens == 0 {
                run.tokens += 1;
            }
            joined = false;
            for &b in token {
                if b != b'=' {
                    run.chars += 1;
                    run.piece += 1;
                    run.alphabet |= 1 << (b & 0x7f);
                }
            }
            let head = if element.ends_with(b"pgf") {
                COMPRESSED_HEAD
            } else {
                HEAD
            };
            let room = head.saturating_sub(run.head.len());
            run.head.extend(token.iter().take(room));
            at += len;
        }
        if place != STRING
            && self.blocks.len() == known
            && self.run.encoding().is_none()
            && segment.len() >= MIN_BASE85
            && is_base85(segment)
        {
            self.blocks.push(Block {
                place,
                element,
                encoding: "base85",
                offset: start,
                bytes: segment.len(),
                content_kind: None,
                producer: None,
            });
        }
    }

    /// Close the current run, keeping it when it is an encoded block.
    fn finish(&mut self) {
        if let Some(encoding) = self.run.encoding() {
            let head = decode_head(&self.run.head, encoding);
            let content_kind = identify(&head);
            self.blocks.push(Block {
                place: self.run.place,
                element: self.run.element,
                encoding,
                offset: self.run.offset,
                bytes: self.run.chars,
                content_kind,
                producer: self.producer(&head, content_kind),
            });
        }
        self.run.element = b"";
        self.run.chars = 0;
        self.run.piece = 0;
        self.run.tokens = 0;
        self.run.alphabet = 0;
        self.run.head.clear();
    }

    /// What accounts for the current run, if its label and content agree.
    fn producer(&self, head: &[u8], kind: Option<&str>) -> Option<&'static str> {
        let before = self.bytes.get(..self.run.offset).unwrap_or_default();
        if let Some(uri) = before.trim_ascii_end().strip_suffix(b";base64,") {
            let near = uri
                .get(uri.len().saturating_sub(MAX_NAME)..)
                .unwrap_or_default();
            let mime = near.get(memmem::rfind(near, b"data:")? + 5..)?;
            return data_uri_agrees(mime, kind).then_some("data_uri");
        }
        if [&b"plantuml-src "[..], b"SRC=["]
            .iter()
            .any(|label| before.ends_with(label))
            && is_plantuml(&self.run.head)
        {
            return Some("plantuml");
        }
        let name = self.run.element;
        if name.ends_with(b"pgf") && is_postscript(head, kind) {
            Some("illustrator")
        } else if kind == Some("mxgraph") {
            Some("drawio")
        } else if name == b"xmpGImg:image" && kind == Some("jpeg") {
            Some("xmp_thumbnail")
        } else if name == b"c2pa:manifest" && kind == Some("jumbf") {
            Some("c2pa")
        } else if self.run.label.trim_ascii() == b"payload-start" && kind == Some("json") {
            Some("excalidraw")
        } else if self.run.place == STRING && (is_raster(kind) || is_font(kind)) {
            Some("media")
        } else {
            None
        }
    }
}

/// The offset `search` finds in `bytes` from `at` on, or the end of `bytes`.
fn find(bytes: &[u8], at: usize, search: impl Fn(&[u8]) -> Option<usize>) -> usize {
    bytes
        .get(at..)
        .and_then(search)
        .map_or(bytes.len(), |found| at + found)
}

/// Standard and URL-safe Base64, which contain the hex digits.
fn is_encoded(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'=')
}

/// Length of the filler `rest` starts with: whitespace, a character reference
/// to it, as XMP writes line breaks (`&#xA;`), or a JSON escape of it. JSON may
/// also escape a slash (`\/`), where only the backslash is filler.
fn whitespace(rest: &[u8]) -> usize {
    match rest {
        [first, ..] if first.is_ascii_whitespace() => 1,
        [b'\\', b'/', ..] => 1,
        [b'\\', b'n' | b'r' | b't', ..] => 2,
        [b'&', b'#', ..] => [
            &b"&#xA;"[..],
            b"&#xa;",
            b"&#10;",
            b"&#xD;",
            b"&#xd;",
            b"&#13;",
        ]
        .iter()
        .find(|reference| rest.starts_with(reference))
        .map_or(0, |reference| reference.len()),
        _ => 0,
    }
}

/// Printable ASCII too dense to be markup, script or Base64.
fn is_base85(segment: &[u8]) -> bool {
    segment
        .iter()
        .all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        && entropy::shannon(segment) >= MIN_BASE85_ENTROPY
}

fn decode_head(head: &[u8], encoding: &str) -> Vec<u8> {
    if encoding == "hex" {
        let digit = |b: u8| {
            char::from(b)
                .to_digit(16)
                .and_then(|d| u8::try_from(d).ok())
        };
        return head
            .as_chunks::<2>()
            .0
            .iter()
            .map_while(|&[high, low]| Some(digit(high)? << 4 | digit(low)?))
            .collect();
    }
    let mut standard = head.to_vec();
    for b in &mut standard {
        match b {
            b'-' => *b = b'+',
            b'_' => *b = b'/',
            _ => {}
        }
    }
    // Illustrator writes pieces that are padded one by one, so padding ends a
    // piece, not the data. The last piece may be cut short: keep whole groups.
    let mut out = Vec::with_capacity(standard.len() / 4 * 3);
    let mut pieces = standard.split(|&b| b == b'=').peekable();
    while let Some(piece) = pieces.next() {
        let whole = if pieces.peek().is_some() {
            piece
        } else {
            piece.get(..piece.len() & !3).unwrap_or_default()
        };
        if STANDARD_NO_PAD.decode_vec(whole, &mut out).is_err() {
            break;
        }
    }
    out
}

/// Name decoded data by its first bytes, then by any payload within them.
///
/// A magic number is free to write in front of a payload, so each format has to
/// show the structure that follows its own.
fn identify(head: &[u8]) -> Option<&'static str> {
    let at = |offset: usize, magic: &[u8]| {
        head.get(offset..)
            .is_some_and(|rest| rest.starts_with(magic))
    };
    if at(4, b"jumb") {
        return Some("jumbf");
    }
    if at(4, b"ftyp") && head.get(8..12).is_some_and(is_tag) {
        return Some("heif");
    }
    if at(0, b"RIFF") && at(8, b"WEBPVP8") {
        return Some("webp");
    }
    if is_jpeg(head) {
        return Some("jpeg");
    }
    if is_sfnt(head) {
        return Some("sfnt");
    }
    if at(0, b"\x78") && inflates(head) {
        return Some("zlib");
    }
    if inflated(head).starts_with(b"%3CmxGraphModel") {
        return Some("mxgraph");
    }
    // The bitmap header's size, the icon count and the embedded font's magic
    // are the fields a decoder needs first.
    if at(0, b"BM") && at(6, &[0; 4]) && at(15, &[0; 3]) {
        return Some("bmp");
    }
    if at(0, b"\0\0\x01\0") && at(5, b"\0") && at(9, b"\0") {
        return Some("ico");
    }
    if at(34, b"LP") {
        return Some("eot");
    }
    for (magic, label) in [
        (&b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"[..], "png"),
        (b"GIF87a", "gif"),
        (b"GIF89a", "gif"),
        (b"wOFF\0\x01\0\0", "woff"),
        (b"wOFFOTTO", "woff"),
        (b"wOFFtrue", "woff"),
        (b"wOF2\0\x01\0\0", "woff2"),
        (b"wOF2OTTO", "woff2"),
        (b"wOF2true", "woff2"),
        (b"\0\0\0\x0cjP  \r\n\x87\n", "jp2"),
        (b"II*\0\x08\0\0\0", "tiff"),
        (b"MM\0*\0\0\0\x08", "tiff"),
        (b"\x28\xb5\x2f\xfd", "zstd"),
        (b"{\"", "json"),
        (b"%PDF-", "pdf"),
        (b"\0asm\x01\0\0\0", "wasm"),
    ] {
        if head.starts_with(magic) {
            return Some(label);
        }
    }
    classify_region(head)
}

/// A four-character code, as font tables and media brands use.
fn is_tag(tag: &[u8]) -> bool {
    tag.iter().all(|&b| b == b' ' || b.is_ascii_graphic())
}

/// A TrueType or OpenType font: a version, then a table directory.
fn is_sfnt(head: &[u8]) -> bool {
    [&b"\0\x01\0\0"[..], b"OTTO", b"true"]
        .iter()
        .any(|version| head.starts_with(version))
        && [12, 28]
            .iter()
            .all(|&at| head.get(at..at + 4).is_some_and(is_tag))
}

/// Whether zlib data decompresses beyond what chance allows.
fn inflates(head: &[u8]) -> bool {
    decompressed(flate2::read::ZlibDecoder::new(head)).len() == PROBE
}

/// The start of raw deflate data, empty when it is something else.
fn inflated(head: &[u8]) -> Vec<u8> {
    decompressed(flate2::read::DeflateDecoder::new(head))
}

/// Up to [`PROBE`] bytes of a stream, stopping where it turns out invalid.
fn decompressed(stream: impl std::io::Read) -> Vec<u8> {
    let mut start = Vec::with_capacity(PROBE);
    // An error is the answer here: what came before it is all there is.
    let _ = stream.take(PROBE as u64).read_to_end(&mut start);
    start
}

/// Diagram source in PlantUML's own Base64 alphabet, as raw deflate text.
fn is_plantuml(head: &[u8]) -> bool {
    let standard: Vec<u8> = head
        .iter()
        .map(|&b| match b {
            b'0'..=b'9' => b - b'0' + b'A',
            b'A'..=b'P' => b + 10,
            b'Q'..=b'Z' => b - b'Q' + b'a',
            b'a'..=b'p' => b + 10,
            b'q'..=b'z' => b - b'q' + b'0',
            other => other,
        })
        .collect();
    let source = inflated(&decode_head(&standard, "base64"));
    source.len() == PROBE
        && !source
            .iter()
            .any(|b| b.is_ascii_control() && !b.is_ascii_whitespace())
}

/// A JPEG whose first segment is followed by another. Three magic bytes are
/// easily put in front of anything; a length that lands on a marker is not.
fn is_jpeg(head: &[u8]) -> bool {
    let Some([0xff, 0xd8, 0xff, _, high, low]) = head.first_chunk::<6>() else {
        return false;
    };
    let next = 4 + usize::from(u16::from_be_bytes([*high, *low]));
    head.get(next).is_none_or(|&b| b == 0xff)
}

/// Illustrator's private data is compressed PostScript.
fn is_postscript(head: &[u8], kind: Option<&str>) -> bool {
    let mut start = [0; 4];
    let read = match kind {
        Some("zlib") => flate2::read::ZlibDecoder::new(head).read_exact(&mut start),
        Some("zstd") => zstd_decoder(head).and_then(|mut data| data.read_exact(&mut start)),
        _ => return false,
    };
    read.is_ok() && &start == b"%!PS"
}

fn is_raster(kind: Option<&str>) -> bool {
    matches!(
        kind,
        Some("png" | "jpeg" | "gif" | "webp" | "bmp" | "ico" | "tiff" | "jp2" | "heif")
    )
}

fn is_font(kind: Option<&str>) -> bool {
    matches!(kind, Some("woff" | "woff2" | "sfnt" | "eot"))
}

/// Whether a data URI holds media, or the text its MIME type declares. Browsers
/// go by the content of a raster or font, and so does this.
fn data_uri_agrees(mime: &[u8], kind: Option<&str>) -> bool {
    let is_text = mime.starts_with(b"image/svg+xml") || mime.starts_with(b"text/css");
    is_raster(kind) || is_font(kind) || (is_text && kind == Some("text"))
}

#[cfg(test)]
mod tests;
