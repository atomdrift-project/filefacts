//! Page text: `pdf.text`, and one literal per content stream.
//!
//! A page's words are glyph codes in its content streams, and what a code
//! means depends on the font selected with `Tf`. A simple font's codes are
//! (near enough) Windows-1252; a composite (`Type0`) font's codes are glyph
//! ids that mean nothing without the font's `/ToUnicode` CMap. Generators
//! that embed subset TrueType fonts (wkhtmltopdf, browsers' print-to-PDF,
//! most office suites' exports) write every glyph that way, so a byte scan
//! of such a document finds no text at all, compressed or not.
//!
//! This reads the page tree leniently, like the rest of the extractor: the
//! objects as written plus those packed into object streams, with no xref.
//! Each page's `/Contents` is decoded and interpreted for the text-showing
//! operators only (`Tj`, `TJ`, `'`, `"`) with line breaks at `T*`, `ET`
//! and vertical moves; geometry, widths and clipping are not modelled, so
//! text drawn invisible or off-page reads like any other (other `pdf.*`
//! facts describe how it was drawn). Form XObjects are read after the
//! pages, with their own resources.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use super::MAX_INFLATED;
use super::filters::{StageBudget, decode_stream, find_filters};
use super::lex::{has_name, is_white, name_at, skip_white_and_comments};
use super::objects::{DictRegion, ObjectStreams};
use crate::formats::bounded::Limits;
use crate::output::{Literal, LiteralMethod, Strings, Values};
use crate::value_key;

/// Bytes kept of `pdf.text`.
const MAX_TEXT: usize = 64 << 10;
/// Bytes of text kept across the literals.
const MAX_LITERAL_TEXT: usize = 256 << 10;
/// Decoded content-stream bytes read across the document.
const MAX_CONTENT_TOTAL: usize = 32 << 20;
/// Content streams interpreted.
const MAX_STREAMS: usize = 4096;
/// Fonts resolved (each may decode one CMap).
const MAX_FONTS: usize = 512;
/// Mappings kept per CMap: each `bfchar`, `bfrange` and listed destination.
const MAX_CMAP_ENTRIES: usize = 65_536;
/// Codespace ranges kept per CMap. Each is tried for every code shown; the
/// CMap specification allows 100 to a block and fonts use a handful.
const MAX_CODESPACES: usize = 256;
/// Bytes of UTF-16 one code may map to (§9.10.3 allows 512).
const MAX_CMAP_DST: usize = 512;
/// Decoded CMap bytes read across the document.
const MAX_CMAP_TOTAL: usize = 32 << 20;
/// Bytes of `/Contents` array objects read across the pages, which may all
/// name one array.
const MAX_CONTENT_ARRAYS: usize = 16 << 20;
/// Content streams read again for a page with other fonts.
const MAX_REREADS: usize = 256;
/// How many times over the bodies of an object stream may cover it. Bodies
/// that do not overlap cover it once.
const MAX_BODY_OVERLAP: usize = 4;
/// `/Parent` links followed looking for inherited resources.
const MAX_PARENT_DEPTH: usize = 32;
/// Operands kept on the content-stream stack.
const MAX_OPERANDS: usize = 4096;

/// One object's bytes: its body, and its stream when it has one.
#[derive(Clone, Copy)]
struct Obj<'a> {
    body: &'a [u8],
    stream: Option<&'a [u8]>,
    offset: usize,
}

struct Objects<'a> {
    map: HashMap<u32, Obj<'a>>,
    /// An object stream's bodies overlapped past [`MAX_BODY_OVERLAP`]; the
    /// rest of them were left out.
    overlapping: bool,
}

impl<'a> Objects<'a> {
    fn new(bytes: &'a [u8], regions: &'a [DictRegion], streams: &'a ObjectStreams) -> Self {
        let mut map = HashMap::new();
        let mut overlapping = false;
        // Objects packed into object streams first: an object written
        // plainly in a later incremental update replaces them.
        for (carrier, decoded) in &streams.decoded {
            let Some(dict) = carrier
                .and_then(|id| regions.iter().rev().find(|r| r.obj_id == Some(id)))
                .map(|r| r.dict(bytes))
            else {
                continue;
            };
            let int = |key| match value_at(dict, key)? {
                Val::Inline(v) => Ints(v).next(),
                Val::Ref(_) => None,
            };
            let (Some(n), Some(first)) = (int(b"N"), int(b"First")) else {
                continue;
            };
            let header = decoded.get(..first.min(decoded.len())).unwrap_or_default();
            let ints: Vec<usize> = Ints(header).take(n.saturating_mul(2)).collect();
            let entries: Vec<(usize, usize)> = ints
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&[a, b]| (a, b))
                .collect();
            // A body ends where the next one starts, in whatever order the
            // header lists them. Entries can repeat an offset, and every body
            // is searched, so what they cover together is bounded.
            let starts: BTreeSet<usize> = entries.iter().map(|&(_, off)| off).collect();
            let mut covered = 0usize;
            for (num, off) in entries {
                let end = starts
                    .range(off.saturating_add(1)..)
                    .next()
                    .map_or(decoded.len(), |&next| {
                        first.saturating_add(next).min(decoded.len())
                    });
                if let (Ok(num), Some(body)) = (
                    u32::try_from(num),
                    decoded.get(first.saturating_add(off)..end),
                ) {
                    covered = covered.saturating_add(body.len());
                    if covered > decoded.len().saturating_mul(MAX_BODY_OVERLAP) {
                        overlapping = true;
                        break;
                    }
                    map.insert(
                        num,
                        Obj {
                            body,
                            stream: None,
                            offset: 0,
                        },
                    );
                }
            }
        }
        for region in regions {
            let Some(id) = region.obj_id else { continue };
            map.insert(
                id,
                Obj {
                    body: region.dict(bytes),
                    stream: region.stream_range.and_then(|(s, e)| bytes.get(s..e)),
                    offset: region.stream_range.map_or(region.start, |(s, _)| s),
                },
            );
        }
        Self { map, overlapping }
    }

    fn get(&self, id: u32) -> Option<Obj<'a>> {
        self.map.get(&id).copied()
    }
}

/// A decimal integer run iterator over whitespace-separated tokens.
struct Ints<'a>(&'a [u8]);

impl Iterator for Ints<'_> {
    type Item = usize;
    fn next(&mut self) -> Option<usize> {
        let start = self.0.iter().position(u8::is_ascii_digit)?;
        let rest = self.0.get(start..)?;
        let len = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        self.0 = rest.get(len..).unwrap_or_default();
        std::str::from_utf8(rest.get(..len)?).ok()?.parse().ok()
    }
}

enum Val<'a> {
    Ref(u32),
    Inline(&'a [u8]),
}

/// The value of the first `key` entry of `dict` itself, not of a dictionary
/// nested in it: an `N G R` reference, or the inline value's bytes.
fn value_at<'a>(dict: &'a [u8], key: &[u8]) -> Option<Val<'a>> {
    let mut at = skip_white_and_comments(dict, 0);
    if dict.get(at..)?.starts_with(b"<<") {
        at += 2;
    }
    loop {
        at = skip_white_and_comments(dict, at);
        let rest = dict.get(at..)?;
        if rest.first()? != &b'/' {
            if rest.starts_with(b">>") {
                return None;
            }
            // Not a key: step over whatever stands in its place.
            at += value_len(rest);
            continue;
        }
        let (name, end) = name_at(dict, at)?;
        at = skip_white_and_comments(dict, end);
        let value = dict.get(at..)?;
        let reference = parse_ref(value);
        let len = reference.map_or_else(|| value_len(value), |(_, len)| len);
        if *name == *key {
            return Some(match reference {
                Some((id, _)) => Val::Ref(id),
                None => Val::Inline(value.get(..len)?),
            });
        }
        // A key with no value leaves the dictionary's end to be read next.
        if !value.starts_with(b">>") {
            at += len;
        }
    }
}

/// The length of the object at the start of `v`, at least one byte: a
/// balanced `<<…>>` or `[…]`, a string, or the bytes to the next delimiter.
fn value_len(v: &[u8]) -> usize {
    match v {
        [b'<', b'<', ..] | [b'[', ..] => {
            let mut depth = 0usize;
            let mut i = 0usize;
            while let Some(rest) = v.get(i..).filter(|r| !r.is_empty()) {
                match rest {
                    [b'<', b'<', ..] => {
                        depth += 1;
                        i += 2;
                    }
                    [b'>', b'>', ..] => {
                        depth = depth.saturating_sub(1);
                        i += 2;
                    }
                    [b'[', ..] => {
                        depth += 1;
                        i += 1;
                    }
                    [b']', ..] => {
                        depth = depth.saturating_sub(1);
                        i += 1;
                    }
                    [b'(' | b'<', ..] => i += value_len(rest),
                    [b'%', ..] => i = skip_white_and_comments(v, i),
                    _ => i += 1,
                }
                if depth == 0 {
                    return i;
                }
            }
            v.len()
        }
        [b'<', ..] => memchr::memchr(b'>', v).map_or(v.len(), |end| end + 1),
        [b'(', ..] => string_len(v),
        _ => {
            1 + v
                .iter()
                .skip(1)
                .take_while(|b| !is_white(**b) && !b"/<>[]()%".contains(b))
                .count()
        }
    }
}

/// `N G R` at the start of `v`: the object number and the reference's length.
/// Reads no further than the reference, since every name in a dictionary is
/// asked what follows it.
fn parse_ref(v: &[u8]) -> Option<(u32, usize)> {
    /// Ten digits hold any object number; leading zeros are tolerated.
    const MAX_DIGITS: usize = 20;
    let int = |at: usize| {
        let digits = v
            .get(at..)?
            .iter()
            .take(MAX_DIGITS)
            .take_while(|b| b.is_ascii_digit())
            .count();
        let end = at + digits;
        let next = end + v.get(end..)?.iter().take_while(|b| is_white(**b)).count();
        (digits > 0 && next > end).then_some((end, next))
    };
    let (id_end, generation) = int(0)?;
    let (_, r) = int(generation)?;
    if v.get(r) != Some(&b'R') || v.get(r + 1).is_some_and(u8::is_ascii_alphanumeric) {
        return None;
    }
    let id = std::str::from_utf8(v.get(..id_end)?).ok()?.parse().ok()?;
    Some((id, r + 1))
}

/// Every `N G R` reference in `v`, in order.
fn refs(v: &[u8]) -> Vec<u32> {
    let toks: Vec<&[u8]> = v
        .split(|b| is_white(*b) || b"[]<>/".contains(b))
        .filter(|p| !p.is_empty())
        .collect();
    toks.windows(3)
        .filter_map(|w| match *w {
            [id, generation, b"R"]
                if id.iter().all(u8::is_ascii_digit)
                    && generation.iter().all(u8::is_ascii_digit) =>
            {
                std::str::from_utf8(id).ok()?.parse().ok()
            }
            _ => None,
        })
        .collect()
}

/// `/Name N G R` entries of a font resource dictionary.
fn font_entries(dict: &[u8]) -> Vec<(Vec<u8>, u32)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(rel) = dict.get(i..).and_then(|r| memchr::memchr(b'/', r)) {
        let start = i + rel + 1;
        let len = dict
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take_while(|b| !is_white(**b) && !b"/<>[]()".contains(b))
            .count();
        let name = dict.get(start..start + len).unwrap_or_default();
        i = start + len;
        if let Some(id) = dict.get(i..).and_then(|r| {
            let at = r.iter().position(|b| !is_white(*b))?;
            parse_ref(r.get(at..)?).map(|(id, _)| id)
        }) {
            out.push((name.to_vec(), id));
        }
    }
    out
}

/// Font resource name → font object id.
type FontMap = HashMap<Vec<u8>, u32>;

/// A font's code → text mapping.
#[derive(Default)]
struct Font {
    /// Composite fonts read two-byte codes when the CMap says nothing.
    two_byte: bool,
    /// A predefined UCS-2 / UTF-16 encoding: the codes are the text.
    utf16: bool,
    cmap: Option<CMap>,
}

#[derive(Default)]
struct CMap {
    /// (code length, low, high).
    codespace: Vec<(usize, u32, u32)>,
    chars: HashMap<(usize, u32), String>,
    ranges: Vec<(usize, u32, u32, RangeDst)>,
}

enum RangeDst {
    /// UTF-16BE units; the last one advances with the code.
    Base(Vec<u16>),
    List(Vec<String>),
}

fn code_value(raw: &[u8]) -> u32 {
    raw.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b))
}

/// Big-endian UTF-16 units; an odd last byte is the high half of a unit.
fn be_units(raw: &[u8]) -> Vec<u16> {
    raw.chunks(2)
        .map(|c| match *c {
            [hi, lo] => u16::from_be_bytes([hi, lo]),
            [hi] => u16::from_be_bytes([hi, 0]),
            _ => 0,
        })
        .collect()
}

fn utf16_hex(raw: &[u8]) -> String {
    String::from_utf16_lossy(&be_units(raw))
}

/// The bytes of a CMap destination that are kept.
fn cmap_dst(raw: &[u8]) -> &[u8] {
    raw.get(..MAX_CMAP_DST).unwrap_or(raw)
}

/// Hex digits paired into bytes; an odd last digit is a high nibble.
fn hex_pairs(digits: &[u8]) -> Vec<u8> {
    digits
        .chunks(2)
        .map(|c| match *c {
            [hi, lo] => (hex(hi) << 4) | hex(lo),
            [hi] => hex(hi) << 4,
            _ => 0,
        })
        .collect()
}

impl CMap {
    fn parse(data: &[u8]) -> Self {
        let mut cmap = Self::default();
        let toks = cmap_tokens(data);
        let mut i = 0usize;
        let mut entries = 0usize;
        while i < toks.len() && entries < MAX_CMAP_ENTRIES {
            match toks.get(i) {
                Some(CTok::Word(b"begincodespacerange")) => {
                    i += 1;
                    while let (Some(CTok::Hex(lo)), Some(CTok::Hex(hi))) =
                        (toks.get(i), toks.get(i + 1))
                    {
                        if (1..=4).contains(&lo.len())
                            && lo.len() == hi.len()
                            && cmap.codespace.len() < MAX_CODESPACES
                        {
                            cmap.codespace
                                .push((lo.len(), code_value(lo), code_value(hi)));
                        }
                        i += 2;
                    }
                }
                Some(CTok::Word(b"beginbfchar")) => {
                    i += 1;
                    while let (Some(CTok::Hex(src)), Some(CTok::Hex(dst))) =
                        (toks.get(i), toks.get(i + 1))
                    {
                        if entries >= MAX_CMAP_ENTRIES {
                            break;
                        }
                        if (1..=4).contains(&src.len()) {
                            cmap.chars
                                .insert((src.len(), code_value(src)), utf16_hex(cmap_dst(dst)));
                            entries += 1;
                        }
                        i += 2;
                    }
                }
                Some(CTok::Word(b"beginbfrange")) => {
                    i += 1;
                    while let (Some(CTok::Hex(lo)), Some(CTok::Hex(hi))) =
                        (toks.get(i), toks.get(i + 1))
                    {
                        if entries >= MAX_CMAP_ENTRIES {
                            break;
                        }
                        i += 2;
                        let dst = match toks.get(i) {
                            Some(CTok::Hex(d)) => {
                                i += 1;
                                let units = be_units(cmap_dst(d));
                                (!units.is_empty()).then_some(RangeDst::Base(units))
                            }
                            Some(CTok::ArrOpen) => {
                                i += 1;
                                let mut list = Vec::new();
                                while let Some(CTok::Hex(d)) = toks.get(i) {
                                    if entries < MAX_CMAP_ENTRIES {
                                        list.push(utf16_hex(cmap_dst(d)));
                                        entries += 1;
                                    }
                                    i += 1;
                                }
                                if matches!(toks.get(i), Some(CTok::ArrClose)) {
                                    i += 1;
                                }
                                Some(RangeDst::List(list))
                            }
                            _ => None,
                        };
                        let (lo_v, hi_v) = (code_value(lo), code_value(hi));
                        if let Some(dst) = dst
                            && (1..=4).contains(&lo.len())
                            && lo_v <= hi_v
                        {
                            cmap.ranges.push((lo.len(), lo_v, hi_v, dst));
                            entries += 1;
                        }
                    }
                }
                _ => i += 1,
            }
        }
        cmap.ranges.sort_by_key(|(l, lo, ..)| (*l, *lo));
        cmap
    }

    fn lookup(&self, len: usize, code: u32) -> Option<String> {
        if let Some(s) = self.chars.get(&(len, code)) {
            return Some(s.clone());
        }
        // Sorted by (length, low) in `parse`: the candidate is the last
        // range starting at or below the code.
        let at = self
            .ranges
            .partition_point(|(l, lo, ..)| (*l, *lo) <= (len, code));
        at.checked_sub(1)
            .and_then(|i| self.ranges.get(i))
            .filter(|(l, _, hi, _)| *l == len && code <= *hi)
            .and_then(|(_, lo, _, dst)| {
                let delta = code - lo;
                match dst {
                    RangeDst::Base(units) => {
                        let mut units = units.clone();
                        if let Some(last) = units.last_mut() {
                            *last = last.wrapping_add(u16::try_from(delta).unwrap_or(0));
                        }
                        Some(String::from_utf16_lossy(&units))
                    }
                    RangeDst::List(list) => list.get(delta as usize).cloned(),
                }
            })
    }

    /// The code length at the start of `s` per the codespace ranges.
    fn code_len(&self, s: &[u8]) -> Option<usize> {
        self.codespace
            .iter()
            .filter(|(len, lo, hi, ..)| {
                s.get(..*len)
                    .is_some_and(|raw| (*lo..=*hi).contains(&code_value(raw)))
            })
            .map(|(len, ..)| *len)
            .min()
    }
}

enum CTok<'a> {
    Hex(Vec<u8>),
    Word(&'a [u8]),
    ArrOpen,
    ArrClose,
}

fn cmap_tokens(data: &[u8]) -> Vec<CTok<'_>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(&b) = data.get(i) {
        match b {
            b'<' if data.get(i + 1) == Some(&b'<') => i += 2,
            b'<' => {
                let end = data
                    .get(i + 1..)
                    .and_then(|r| memchr::memchr(b'>', r))
                    .map_or(data.len(), |e| i + 1 + e);
                let digits: Vec<u8> = data
                    .get(i + 1..end)
                    .unwrap_or_default()
                    .iter()
                    .copied()
                    .filter(u8::is_ascii_hexdigit)
                    .collect();
                out.push(CTok::Hex(hex_pairs(&digits)));
                i = end + 1;
            }
            b'[' => {
                out.push(CTok::ArrOpen);
                i += 1;
            }
            b']' => {
                out.push(CTok::ArrClose);
                i += 1;
            }
            b'%' => {
                i += data
                    .get(i..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|&&c| c != b'\n' && c != b'\r')
                    .count();
            }
            b'(' => {
                // CMap names and registry strings: skip to the close.
                i += string_len(data.get(i..).unwrap_or_default());
            }
            _ if is_white(b) || b == b'>' => i += 1,
            _ => {
                let len = data
                    .get(i..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|c| !is_white(**c) && !b"<>[]()%".contains(c))
                    .count()
                    .max(1);
                out.push(CTok::Word(data.get(i..i + len).unwrap_or_default()));
                i += len;
            }
        }
    }
    out
}

fn hex(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// The length of the literal string at the start of `s`, `(` through the
/// matching `)`, escapes honoured.
fn string_len(s: &[u8]) -> usize {
    let mut depth = 0usize;
    let mut i = 0usize;
    while let Some(&b) = s.get(i) {
        match b {
            b'\\' => i += 1,
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    s.len()
}

/// The bytes a literal string stands for (§7.3.4.2).
fn literal_bytes(s: &[u8]) -> Vec<u8> {
    let inner = s.get(1..s.len().saturating_sub(1)).unwrap_or_default();
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0usize;
    while let Some(&b) = inner.get(i) {
        i += 1;
        if b != b'\\' {
            out.push(b);
            continue;
        }
        let Some(&esc) = inner.get(i) else { break };
        i += 1;
        match esc {
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'\r' => {
                if inner.get(i) == Some(&b'\n') {
                    i += 1;
                }
            }
            b'\n' => {}
            b'0'..=b'7' => {
                let mut v = u32::from(esc - b'0');
                for _ in 0..2 {
                    match inner.get(i) {
                        Some(&d @ b'0'..=b'7') => {
                            v = v * 8 + u32::from(d - b'0');
                            i += 1;
                        }
                        _ => break,
                    }
                }
                out.push((v & 0xFF) as u8);
            }
            other => out.push(other),
        }
    }
    out
}

/// One Windows-1252 byte as a char; controls read as nothing.
fn cp1252(b: u8) -> Option<char> {
    const HIGH: &str = "€\u{81}‚ƒ„…†‡ˆ‰Š‹Œ\u{8d}Ž\u{8f}\u{90}‘’“”•–—˜™š›œ\u{9d}žŸ";
    match b {
        0x80..=0x9F => HIGH.chars().nth(usize::from(b - 0x80)),
        0x20..=0x7E | 0xA0..=0xFF => Some(char::from(b)),
        b'\t' | b'\n' | b'\r' => Some(' '),
        _ => None,
    }
}

/// Text collected up to a cap. A space or line break after another says
/// nothing [`tidy`] keeps, so it is not collected: a run of them cannot fill
/// the cap ahead of the words.
struct Shown {
    text: String,
    cap: usize,
}

impl Shown {
    fn is_full(&self) -> bool {
        self.text.len() >= self.cap
    }

    fn push(&mut self, c: char) {
        let redundant = match c {
            ' ' => self.text.is_empty() || self.text.ends_with([' ', '\n']),
            '\n' => self.text.is_empty() || self.text.ends_with('\n'),
            _ => false,
        };
        if !redundant && !self.is_full() {
            self.text.push(c);
        }
    }

    fn extend(&mut self, chars: impl Iterator<Item = char>) {
        chars.for_each(|c| self.push(c));
    }
}

impl Font {
    fn decode(&self, s: &[u8], out: &mut Shown) {
        if self.cmap.is_none() && self.utf16 {
            out.extend(utf16_hex(s).chars());
            return;
        }
        let mut i = 0usize;
        while i < s.len() && !out.is_full() {
            let rest = s.get(i..).unwrap_or_default();
            let default_len = if self.two_byte { 2 } else { 1 };
            let len = self
                .cmap
                .as_ref()
                .and_then(|c| c.code_len(rest))
                .unwrap_or(default_len)
                .min(rest.len());
            let raw = rest.get(..len).unwrap_or_default();
            let mapped = self
                .cmap
                .as_ref()
                .and_then(|c| c.lookup(len, code_value(raw)));
            match mapped {
                Some(text) => out.extend(text.chars().filter(|c| !c.is_control() || *c == ' ')),
                None if !self.two_byte => out.extend(raw.iter().filter_map(|&b| cp1252(b))),
                None => {}
            }
            i += len.max(1);
        }
    }
}

/// Collapse runs of spaces, trim each line, and drop empty lines.
fn tidy(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.split('\n') {
        let words: Vec<&str> = line
            .split([' ', '\t', '\r'])
            .filter(|w| !w.is_empty())
            .collect();
        if words.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&words.join(" "));
    }
    out
}

enum Operand<'a> {
    Num(f64),
    Name(&'a [u8]),
    Str(Vec<u8>),
    ArrStart,
    Array(Vec<Operand<'a>>),
    Other,
}

/// Interpret one decoded content stream, appending its text to `out`. A font
/// name `fonts` lacks is looked up in `global`.
fn interpret(
    content: &[u8],
    fonts: &FontMap,
    global: &FontMap,
    resolved: &mut FontCache<'_, '_>,
    out: &mut Shown,
) {
    let mut stack: Vec<Operand<'_>> = Vec::new();
    // `[` operands on the stack.
    let mut open_arrays = 0usize;
    let mut font: Option<u32> = None;
    let mut i = 0usize;
    while let Some(&b) = content.get(i) {
        if out.is_full() {
            return;
        }
        if stack.len() > MAX_OPERANDS {
            stack.clear();
            open_arrays = 0;
        }
        match b {
            _ if is_white(b) => i += 1,
            b'%' => {
                i += content
                    .get(i..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|&&c| c != b'\n' && c != b'\r')
                    .count();
            }
            b'(' => {
                let len = string_len(content.get(i..).unwrap_or_default());
                stack.push(Operand::Str(literal_bytes(
                    content.get(i..i + len).unwrap_or_default(),
                )));
                i += len;
            }
            b'<' if content.get(i + 1) == Some(&b'<') => {
                i += value_len(content.get(i..).unwrap_or_default());
                stack.push(Operand::Other);
            }
            b'<' => {
                let end = content
                    .get(i + 1..)
                    .and_then(|r| memchr::memchr(b'>', r))
                    .map_or(content.len(), |e| i + 1 + e);
                let digits: Vec<u8> = content
                    .get(i + 1..end)
                    .unwrap_or_default()
                    .iter()
                    .copied()
                    .filter(u8::is_ascii_hexdigit)
                    .collect();
                stack.push(Operand::Str(hex_pairs(&digits)));
                i = end + 1;
            }
            b'[' => {
                stack.push(Operand::ArrStart);
                open_arrays += 1;
                i += 1;
            }
            b']' => {
                // Only a `]` with a `[` to match searches the stack for it.
                if open_arrays > 0
                    && let Some(start) = stack.iter().rposition(|o| matches!(o, Operand::ArrStart))
                {
                    let items = stack.split_off(start + 1);
                    stack.pop();
                    open_arrays -= 1;
                    stack.push(Operand::Array(items));
                }
                i += 1;
            }
            b'/' => {
                let len = 1 + content
                    .get(i + 1..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|c| !is_white(**c) && !b"/<>[](){}%".contains(c))
                    .count();
                stack.push(Operand::Name(
                    content.get(i + 1..i + len).unwrap_or_default(),
                ));
                i += len;
            }
            b'0'..=b'9' | b'+' | b'-' | b'.' => {
                let len = content
                    .get(i..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|c| c.is_ascii_digit() || b"+-.".contains(c))
                    .count();
                let v = std::str::from_utf8(content.get(i..i + len).unwrap_or_default())
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0.0);
                stack.push(Operand::Num(v));
                i += len;
            }
            _ => {
                let len = content
                    .get(i..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|c| !is_white(**c) && !b"/<>[](){}%".contains(c))
                    .count()
                    .max(1);
                let op = content.get(i..i + len).unwrap_or_default();
                i += len;
                let font_ref = font.and_then(|id| resolved.get(id));
                let show = |s: &[u8], out: &mut Shown| match font_ref {
                    Some(f) => f.decode(s, out),
                    None => out.extend(s.iter().filter_map(|&b| cp1252(b))),
                };
                match op {
                    b"Tf" => {
                        font = stack.iter().rev().find_map(|o| match o {
                            Operand::Name(n) => fonts.get(*n).or_else(|| global.get(*n)).copied(),
                            _ => None,
                        });
                    }
                    b"Tj" => {
                        if let Some(Operand::Str(s)) = stack.last() {
                            show(s, out);
                        }
                    }
                    b"'" | b"\"" => {
                        out.push('\n');
                        if let Some(Operand::Str(s)) = stack.last() {
                            show(s, out);
                        }
                    }
                    b"TJ" => {
                        if let Some(Operand::Array(items)) = stack.last() {
                            for item in items {
                                match item {
                                    Operand::Str(s) => show(s, out),
                                    Operand::Num(n) if *n < -200.0 => out.push(' '),
                                    _ => {}
                                }
                            }
                        }
                    }
                    b"T*" | b"ET" => out.push('\n'),
                    b"Td" | b"TD" => {
                        if let Some(Operand::Num(ty)) = stack.last()
                            && ty.abs() > f64::EPSILON
                        {
                            out.push('\n');
                        }
                    }
                    b"Tm" => out.push(' '),
                    b"BI" => {
                        // Inline image: skip its data, `ID` … `EI`.
                        let rest = content.get(i..).unwrap_or_default();
                        let data = memchr::memmem::find(rest, b"ID").map_or(rest.len(), |p| p + 2);
                        let tail = rest.get(data..).unwrap_or_default();
                        let ei = memchr::memmem::find_iter(tail, b"EI")
                            .find(|&p| {
                                p > 0
                                    && tail.get(p - 1).is_some_and(|b| is_white(*b))
                                    && tail.get(p + 2).is_none_or(|b| is_white(*b))
                            })
                            .map_or(tail.len(), |p| p + 2);
                        i += data + ei;
                    }
                    _ => {}
                }
                stack.clear();
                open_arrays = 0;
            }
        }
    }
}

/// Fonts resolved by object id, each read once.
struct FontCache<'o, 'a> {
    objects: &'o Objects<'a>,
    fonts: HashMap<u32, Font>,
    stages: StageBudget,
    /// Decoded CMap bytes still to be read.
    cmap_left: usize,
    /// A font or its CMap was past [`MAX_FONTS`] or [`MAX_CMAP_TOTAL`].
    capped: bool,
}

impl FontCache<'_, '_> {
    fn get(&mut self, id: u32) -> Option<&Font> {
        if !self.fonts.contains_key(&id) {
            if self.fonts.len() >= MAX_FONTS {
                self.capped = true;
                return None;
            }
            let font = self.load(id);
            self.fonts.insert(id, font);
        }
        self.fonts.get(&id)
    }

    fn load(&mut self, id: u32) -> Font {
        let Some(obj) = self.objects.get(id) else {
            return Font::default();
        };
        let dict = obj.body;
        let two_byte = has_name(dict, b"Subtype", b"Type0");
        let utf16 = two_byte
            && super::lex::dict_names(dict, b"Encoding")
                .any(|n| n.windows(4).any(|w| w == b"UCS2" || w == b"UTF1"));
        let cmap = match value_at(dict, b"ToUnicode") {
            Some(Val::Ref(cid)) => self.objects.get(cid).and_then(|o| {
                let raw = o.stream?;
                if self.cmap_left == 0 {
                    self.capped = true;
                    return None;
                }
                let filters = find_filters(o.body).unwrap_or_default();
                let cap = MAX_INFLATED.min(self.cmap_left);
                let data = decode_stream(raw, &filters, cap, &mut self.stages).ok()?;
                self.cmap_left -= data.len().min(self.cmap_left);
                Some(data)
            }),
            _ => None,
        }
        .map(|data| CMap::parse(&data));
        Font {
            two_byte,
            utf16,
            cmap,
        }
    }
}

/// What an object id stands for in [`FontMaps`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Holder {
    /// A page, a form or an ancestor of one.
    Node,
    /// A resource dictionary.
    Resources,
    /// A font resource dictionary.
    Fonts,
}

/// The font resource maps of pages and forms. Thousands of pages may share a
/// parent or a dictionary, so each object is read once.
struct FontMaps<'o, 'a> {
    objects: &'o Objects<'a>,
    known: HashMap<(Holder, u32), Option<Rc<FontMap>>>,
}

impl<'a> FontMaps<'_, 'a> {
    /// The map of page or form `id`: its `/Resources /Font`, or the nearest
    /// ancestor's.
    fn of(&mut self, id: u32) -> Rc<FontMap> {
        let mut visited = Vec::new();
        let mut current = id;
        let mut found = None;
        while visited.len() < MAX_PARENT_DEPTH {
            if let Some(known) = self.known.get(&(Holder::Node, current)) {
                found.clone_from(known);
                break;
            }
            let Some(node) = self.objects.get(current) else {
                break;
            };
            visited.push(current);
            found = self.entry(node.body, b"Resources", Holder::Resources);
            if found.is_some() {
                break;
            }
            match value_at(node.body, b"Parent") {
                Some(Val::Ref(parent)) => current = parent,
                _ => break,
            }
        }
        for node in visited {
            self.known.insert((Holder::Node, node), found.clone());
        }
        found.unwrap_or_default()
    }

    /// The fonts under `key` of `dict`, whose value is a `holder`.
    fn entry(&mut self, dict: &'a [u8], key: &[u8], holder: Holder) -> Option<Rc<FontMap>> {
        match value_at(dict, key)? {
            Val::Inline(value) => self.read(value, holder),
            Val::Ref(id) => {
                if let Some(known) = self.known.get(&(holder, id)) {
                    return known.clone();
                }
                let read = self
                    .objects
                    .get(id)
                    .and_then(|object| self.read(object.body, holder));
                self.known.insert((holder, id), read.clone());
                read
            }
        }
    }

    fn read(&mut self, dict: &'a [u8], holder: Holder) -> Option<Rc<FontMap>> {
        match holder {
            Holder::Fonts => Some(Rc::new(font_entries(dict).into_iter().collect())),
            Holder::Node | Holder::Resources => self.entry(dict, b"Font", Holder::Fonts),
        }
    }
}

/// Read the document's page text into `pdf.text` and `strings`.
pub(super) fn extract(
    bytes: &[u8],
    regions: &[DictRegion],
    object_streams: &ObjectStreams,
    limits: &mut Limits,
    values: &mut Values,
    strings: &mut Strings,
) {
    let objects = Objects::new(bytes, regions, object_streams);
    // Pages in id order, then Form XObjects; each carries its fonts.
    let mut ids: Vec<u32> = objects.map.keys().copied().collect();
    ids.sort_unstable();
    let mut maps = FontMaps {
        objects: &objects,
        known: HashMap::new(),
    };
    let mut capped = objects.overlapping;
    let mut arrays_left = MAX_CONTENT_ARRAYS;
    let mut jobs: Vec<(Vec<u32>, Rc<FontMap>)> = Vec::new();
    for &id in &ids {
        let Some(obj) = objects.get(id) else { continue };
        if has_name(obj.body, b"Type", b"Page") {
            let contents = match value_at(obj.body, b"Contents") {
                Some(Val::Ref(c)) => match objects.get(c) {
                    // A `/Contents` reference to an array object.
                    Some(o) if o.stream.is_none() => {
                        if o.body.len() > arrays_left {
                            capped = true;
                            continue;
                        }
                        arrays_left -= o.body.len();
                        refs(o.body)
                    }
                    _ => vec![c],
                },
                Some(Val::Inline(v)) => refs(v),
                None => Vec::new(),
            };
            jobs.push((contents, maps.of(id)));
        }
    }
    for &id in &ids {
        let Some(obj) = objects.get(id) else { continue };
        if obj.stream.is_some() && has_name(obj.body, b"Subtype", b"Form") {
            jobs.push((vec![id], maps.of(id)));
        }
    }
    let mut global = FontMap::new();
    let mut merged = HashSet::new();
    for (_, fonts) in &jobs {
        if merged.insert(Rc::as_ptr(fonts)) {
            for (name, id) in fonts.iter() {
                global.entry(name.clone()).or_insert(*id);
            }
        }
    }

    let mut cache = FontCache {
        objects: &objects,
        fonts: HashMap::new(),
        stages: StageBudget::default(),
        cmap_left: MAX_CMAP_TOTAL,
        capped: false,
    };
    let mut stages = StageBudget::default();
    let mut seen = HashSet::new();
    let mut read_with = HashSet::new();
    let mut rereads = 0usize;
    let mut undecoded = 0usize;
    let mut decoded_total = 0usize;
    let mut streams_read = 0usize;
    let mut pieces: Vec<(usize, String)> = Vec::new();
    let mut kept = 0usize;
    'jobs: for (contents, fonts) in jobs {
        // A page's content streams concatenate into one program.
        let mut program = Vec::new();
        // Where the text is: the page's own stream, or failing that one
        // it shares with a page already read.
        let mut offset = None;
        let mut shared_offset = None;
        for id in contents {
            // The same codes are other words in other fonts, so a stream is
            // read again for a page that has its own: a stray page naming
            // the stream first must not decide what it says.
            if !read_with.insert((id, Rc::as_ptr(&fonts))) {
                continue;
            }
            let fresh = seen.insert(id);
            if !fresh {
                if rereads >= MAX_REREADS {
                    continue;
                }
                rereads += 1;
            }
            if streams_read >= MAX_STREAMS || decoded_total >= MAX_CONTENT_TOTAL {
                capped = true;
                break 'jobs;
            }
            let Some(obj) = objects.get(id) else { continue };
            let Some(raw) = obj.stream else { continue };
            let filters = find_filters(obj.body).unwrap_or_default();
            let cap = MAX_INFLATED.min(MAX_CONTENT_TOTAL - decoded_total);
            let Ok(data) = decode_stream(raw, &filters, cap, &mut stages) else {
                undecoded += 1;
                continue;
            };
            streams_read += 1;
            decoded_total += data.len();
            capped |= data.len() >= cap;
            if fresh {
                offset.get_or_insert(obj.offset);
            } else {
                shared_offset.get_or_insert(obj.offset);
            }
            program.extend_from_slice(&data);
            program.push(b'\n');
        }
        if program.is_empty() {
            continue;
        }
        let mut shown = Shown {
            text: String::new(),
            cap: MAX_LITERAL_TEXT,
        };
        interpret(&program, &fonts, &global, &mut cache, &mut shown);
        capped |= shown.is_full();
        let text = tidy(&shown.text);
        if text.is_empty() || (offset.is_none() && pieces.iter().any(|(_, known)| *known == text)) {
            continue;
        }
        kept += text.len();
        pieces.push((offset.or(shared_offset).unwrap_or(0), text));
        if kept >= MAX_LITERAL_TEXT {
            capped = true;
            break;
        }
    }
    if undecoded > 0 {
        limits.push(
            "text-filter",
            format!("{undecoded} page content streams could not be decoded"),
        );
    }
    if capped || cache.capped {
        limits.push(
            "text-budget",
            format!(
                "page text past {MAX_STREAMS} content streams, {MAX_CONTENT_TOTAL} decoded bytes \
                 ({MAX_INFLATED} in one stream), \
                 {MAX_LITERAL_TEXT} text bytes, {MAX_FONTS} fonts or {MAX_CMAP_TOTAL} CMap bytes \
                 not read"
            ),
        );
    }
    if pieces.is_empty() {
        return;
    }
    let mut joined = String::new();
    for (_, text) in &pieces {
        if joined.len() >= MAX_TEXT {
            break;
        }
        if !joined.is_empty() {
            joined.push('\n');
        }
        joined.push_str(text);
    }
    values.insert_key(
        value_key!("pdf.text"),
        serde_json::Value::String(super::lex::truncate(&joined, MAX_TEXT)),
    );
    for (offset, text) in pieces {
        strings
            .literals
            .push(Literal::new(text, offset as u64).with_method(LiteralMethod::DocumentText));
    }
}

#[cfg(test)]
mod tests;
