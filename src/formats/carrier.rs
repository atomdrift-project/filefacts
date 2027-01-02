//! Shared analysis for media containers used as payload carriers.
//!
//! Fonts, images, audio and video files share a structure: a header, a
//! sequence of self-describing regions (chunks, boxes, tables, segments), and
//! a defined end. Every consumer reads only what that structure declares, so
//! any byte outside it is invisible — which is exactly what makes these
//! formats durable hiding places. A PNG with a payload past `IEND`, a WAV with
//! data past the `RIFF` length, an ICO whose directory leaves a hole: all three
//! render or play correctly and none of them is a font-specific problem.
//!
//! Rather than reimplement that reasoning per format, each container walker
//! reports which byte ranges its own structure accounts for, and this module
//! turns that into one shared `media.*` fact set:
//!
//! - `media.container` — `png`, `wav`, `gif`, `sfnt`, … which format claimed it
//! - `media.valid` — the structure parsed and fits inside the file
//! - `media.hidden_content_kinds[]` — what the unaccounted-for bytes turn out to be
//! - `media.content_kind` — for a file with no valid container at all, what
//!   its bytes actually are
//! - `media.cache_metadata` — the browser whose cache record follows the image
//! - `media.trailing_bytes` — what follows the container's end, less the
//!   slack alignment may take; 0 when that is too little to hide anything
//! - `media.gap_bytes` — holes between the container's regions
//! - `media.hidden_bytes` — gaps and trailer together, which no viewer shows,
//!   padding included; `media.hidden_entropy` is that of the most random one
//! - `media.trailing_longest_text_run_bytes` /
//!   `media.metadata_longest_text_run_bytes` — the longest stretch without
//!   whitespace after the end, and in metadata. Encoded data runs on; prose
//!   does not
//! - `media.trailing_padding_bytes` — the trailer's length when it is a single
//!   byte value repeated, as servers and writers pad, and 0 otherwise
//!
//! One namespace means one set of rules covers every carrier, and a format
//! added later inherits the detections rather than needing its own copies.
//!
//! Deliberately *not* here: finding and decoding encoded content (base64
//! blobs, URLs, nested encodings). Every container's strings are extracted,
//! and decoding them and re-analysing what they hold is the caller's step;
//! duplicating it here would fork that capability for no gain.

use serde_json::Value as JsonValue;
use std::io::{Read, sink};

use memchr::memmem;

use crate::bytes::{u32_be, u32_le};
use crate::metric;
use crate::output::{Metrics, Values};
use crate::scan::{classify, entropy};
use crate::value_key;

/// Bytes of alignment padding tolerated between two adjacent regions before
/// the space between them counts as a hole. Chunked formats pad to 2- or
/// 4-byte boundaries; nothing legitimate leaves more.
const ALIGNMENT_SLACK: u64 = 3;

/// Unaccounted-for bytes below this are not treated as concealment.
///
/// Formats keep gaining chunk and box types, and a walker will always be a
/// little behind: a newly standardised chunk (PNG's 16-byte `cICP`) that a
/// walker does not know would otherwise mark ordinary files invalid. Nothing
/// is hidden in a few dozen bytes, so a floor here buys resilience to that
/// drift at no detection cost — every rule that consumes these facts sets its
/// own threshold far above it.
const CONCEALMENT_FLOOR: u64 = 64;

/// Inflate work, compressed bytes read plus bytes produced, the gzip check
/// may spend per byte classified. A candidate costs up to its 64 KiB output
/// cap however few bytes back it, and stored deflate blocks let every
/// header in a region inflate up to the same far-off error, so per-candidate
/// caps alone would leave the work quadratic in the region and a thousand
/// times its size. Real media hold no gzip headers outside a gzip member.
const GZIP_PROBE_PASSES: u64 = 2;

/// Inflate work the gzip check may spend however short the input: enough
/// for several whole candidates.
const GZIP_PROBE_FLOOR: u64 = 1 << 20;

/// The inflate work [`classify_region_within`] may spend on `len` bytes of
/// regions.
pub(crate) fn gzip_probe_budget(len: usize) -> u64 {
    (len as u64)
        .saturating_mul(GZIP_PROBE_PASSES)
        .saturating_add(GZIP_PROBE_FLOOR)
}

/// A region the container's own structure accounts for.
pub(crate) struct Claim {
    pub(crate) start: u64,
    pub(crate) end: u64,
    /// True when the region legitimately holds free-form text or arbitrary
    /// author-supplied data (an ID3 comment, a PNG `tEXt`, an sfnt `name`).
    /// Such a region is still searched for executable and archive
    /// signatures, but its size is not counted as concealed and readable
    /// text in it is expected rather than reported.
    pub(crate) freeform: bool,
}

/// What a container walker found: which format, whether it parsed, and the
/// byte ranges it accounts for.
pub(crate) struct Coverage {
    /// Format label, or `None` when no known container signature was present.
    pub(crate) container: Option<&'static str>,
    /// Byte offset where the structure begins (everything before it is header).
    pub(crate) header_end: u64,
    pub(crate) claims: Vec<Claim>,
    pub(crate) problems: Vec<String>,
    /// A total size the header declares, when the format carries one.
    pub(crate) declared_len: Option<u64>,
}

impl Coverage {
    pub(crate) fn new(container: &'static str, header_end: u64) -> Self {
        Self {
            container: Some(container),
            header_end,
            claims: Vec::new(),
            problems: Vec::new(),
            declared_len: None,
        }
    }

    /// No recognised container signature: the file is not what its name says.
    pub(crate) fn unrecognized() -> Self {
        Self {
            container: None,
            header_end: 0,
            claims: Vec::new(),
            problems: vec!["no container signature".to_string()],
            declared_len: None,
        }
    }

    pub(crate) fn claim(&mut self, start: u64, end: u64) {
        self.claims.push(Claim {
            start,
            end,
            freeform: false,
        });
    }

    pub(crate) fn claim_freeform(&mut self, start: u64, end: u64) {
        self.claims.push(Claim {
            start,
            end,
            freeform: true,
        });
    }

    pub(crate) fn problem(&mut self, what: impl Into<String>) {
        let what = what.into();
        if !self.problems.contains(&what) {
            self.problems.push(what);
        }
    }
}

/// The image in a Firefox `cache2` entry, without the metadata Firefox
/// appends: the origin key, the TLS session and the response headers. Those
/// kilobytes of Base64 describe the download, so measuring them as part of
/// the image reports a smuggled payload in every cached picture. Any other
/// file is returned whole.
///
/// The metadata has to parse exactly: a version, the length of a key that
/// ends in NUL, NUL-terminated text, the version again in current releases,
/// and a final word holding the image's own length. Bytes hidden between the
/// image and the metadata still count as trailing.
///
/// Anyone can forge that framing around a payload, so a block that carries a
/// program, an archive, PHP code or mostly non-ASCII bytes stays part of the
/// image and is measured as appended data. What passes is still only claimed
/// to be metadata: `media.cache_metadata` reports it, and callers read the
/// strings of the whole file.
/// <https://searchfox.org/mozilla-central/source/netwerk/cache2/CacheFileMetadata.h>
pub(crate) fn without_firefox_cache_metadata<'a>(bytes: &'a [u8], values: &mut Values) -> &'a [u8] {
    let Some(content) = firefox_cache_content(bytes) else {
        return bytes;
    };
    values.insert_key(
        value_key!("media.cache_metadata"),
        JsonValue::from("firefox"),
    );
    content
}

fn firefox_cache_content(bytes: &[u8]) -> Option<&[u8]> {
    /// Content bytes covered by each 16-bit checksum.
    const CHUNK: usize = 256 * 1024;
    /// Eight big-endian words, `keySize` the seventh.
    const HEADER: usize = 32;
    /// Room for a long certificate chain; observed entries stay under 40 KiB.
    const MAX_METADATA: usize = 128 * 1024;

    let end = bytes.len().checked_sub(4)?;
    let content_len = usize::try_from(u32_be(bytes, end)?).ok()?;
    let metadata = bytes.get(content_len..end)?;
    if content_len == 0 || metadata.len() > MAX_METADATA {
        return None;
    }
    let header = 4 + 2 * content_len.div_ceil(CHUNK);
    let version = u32_be(metadata, header)?;
    let key_len = usize::try_from(u32_be(metadata, header + 24)?).ok()?;
    let text = metadata.get(header + HEADER..)?;
    // Current releases repeat the version after the text.
    let text = text.strip_suffix(&version.to_be_bytes()).unwrap_or(text);
    let well_formed = (1..=4).contains(&version)
        && key_len > 0
        && text.get(key_len) == Some(&0)
        && text.last() == Some(&0)
        && text
            .iter()
            .all(|&b| b >= 0x20 || matches!(b, 0 | b'\t' | b'\r' | b'\n'))
        // A header value may hold a few UTF-8 names, never a body of them.
        && text.iter().filter(|b| !b.is_ascii()).count() <= text.len() / 10;
    if !well_formed {
        return None;
    }
    let payload = super::embedded_php::has_open_tag(text)
        || !matches!(
            classify_region(text),
            None | Some("text" | "base64" | "encoded_text")
        );
    if payload {
        tracing::debug!(
            target: "filefacts::carrier",
            offset = content_len,
            len = metadata.len(),
            "payload inside Firefox cache metadata; measured as appended data"
        );
        return None;
    }
    bytes.get(..content_len)
}

/// Fold a walker's coverage into the shared `media.*` facts.
pub(crate) fn emit(bytes: &[u8], coverage: &Coverage, values: &mut Values, metrics: &mut Metrics) {
    super::embedded_php::extract(bytes, values);
    let file_len = bytes.len() as u64;
    let mut hidden_kinds: Vec<&'static str> = Vec::new();
    let mut hidden_bytes: u64 = 0;
    let mut hidden_entropy: f64 = 0.0;
    let mut trailing_content_kind = None;
    let mut trailing_max_token_bytes: usize = 0;
    let mut freeform_max_token_bytes: usize = 0;
    let mut freeform_token_budget: usize = 256 * 1024;
    let mut problems = coverage.problems.clone();
    // One budget across every region: freeform claims can number one per
    // few bytes of the file.
    let mut gzip_budget = gzip_probe_budget(bytes.len());

    let mut note = |region: &[u8], counted: bool, allow_text: bool| {
        if region.is_empty() {
            return None;
        }
        if counted {
            hidden_bytes = hidden_bytes.saturating_add(region.len() as u64);
            hidden_entropy = hidden_entropy.max(entropy::shannon(region));
        }
        let kind = classify_region_within(region, &mut gzip_budget);
        if let Some(kind) = kind {
            let expected_text =
                !allow_text && matches!(kind, "text" | "base64" | "encoded_text" | "high_entropy");
            if !expected_text && !hidden_kinds.contains(&kind) {
                hidden_kinds.push(kind);
            }
        }
        kind
    };

    // Freeform regions are legitimately claimed content, so they are searched
    // for payload signatures but never counted as concealed bytes.
    for claim in &coverage.claims {
        if !claim.freeform {
            continue;
        }
        let (Ok(a), Ok(b)) = (usize::try_from(claim.start), usize::try_from(claim.end)) else {
            continue;
        };
        if let Some(region) = bytes.get(a..b.min(bytes.len())) {
            note(region, false, false);
            if region.len() >= 4096 && freeform_token_budget > 0 {
                let cap = region.len().min(freeform_token_budget).min(65_536);
                let slice = region.get(..cap).unwrap_or(region);
                let tok = if coverage.container == Some("gif") {
                    max_gif_subblock_printable_token_len(slice)
                } else {
                    max_printable_token_len(slice)
                };
                freeform_max_token_bytes = freeform_max_token_bytes.max(tok);
                freeform_token_budget = freeform_token_budget.saturating_sub(slice.len());
            }
        }
    }

    // Holes between claimed regions, and everything past the last one.
    // Freeform regions count as covering: an EXIF segment or a `tEXt` chunk is
    // part of the file even though its contents are author-supplied. They are
    // excluded from the overlap check instead, because a walker may report one
    // as a window *inside* a larger structural claim (a JPEG's APP1 sits
    // within the SOI..EOI span), and that nesting is not a malformed file.
    let mut extents: Vec<(u64, u64, bool)> = coverage
        .claims
        .iter()
        .filter_map(|c| (c.end > c.start).then_some((c.start, c.end, c.freeform)))
        .collect();
    extents.sort_unstable();

    let mut covered_to = coverage.header_end;
    let mut gap_bytes: u64 = 0;
    let mut overlapping = false;
    let mut structural_to = coverage.header_end;
    for &(start, end, freeform) in &extents {
        if !freeform {
            if start < structural_to {
                overlapping = true;
            }
            structural_to = structural_to.max(end);
        }
        if start < covered_to {
            // Already inside covered ground; nothing between it and the last
            // region to account for.
        } else if start - covered_to > ALIGNMENT_SLACK {
            let (Ok(a), Ok(b)) = (usize::try_from(covered_to), usize::try_from(start)) else {
                continue;
            };
            if let Some(region) = bytes.get(a..b.min(bytes.len())) {
                gap_bytes = gap_bytes.saturating_add(region.len() as u64);
                note(region, true, true);
            }
        }
        covered_to = covered_to.max(end);
    }

    // A header-declared length the file overruns hides bytes just as
    // effectively as running past the last chunk: the decoder stops early.
    let logical_end = coverage
        .declared_len
        .map_or(covered_to, |d| covered_to.max(d));
    let mut trailing_bytes = file_len.saturating_sub(logical_end);
    let trailing_padding_bytes = usize::try_from(logical_end)
        .ok()
        .and_then(|start| bytes.get(start..))
        .filter(|trailer| coverage.container.is_some() && is_padding(trailer))
        .map_or(0, <[u8]>::len);
    if coverage.container.is_some() && trailing_bytes > CONCEALMENT_FLOOR {
        trailing_bytes -= ALIGNMENT_SLACK;
        let (Ok(a), Ok(b)) = (usize::try_from(logical_end), usize::try_from(file_len)) else {
            return;
        };
        if let Some(region) = bytes.get(a..b.min(bytes.len())) {
            trailing_content_kind = note(region, true, true);
            trailing_max_token_bytes = max_printable_token_len(region);
        }
        // `logical_end` is the extent accounted for by the parser. A
        // failed walk does not establish that a real trailer was reached.
        problems.push("data beyond parsed container regions".to_string());
    } else {
        trailing_bytes = 0;
    }

    if gap_bytes > CONCEALMENT_FLOOR {
        problems.push("bytes not claimed by the container".to_string());
    }
    if overlapping {
        problems.push("container regions overlap".to_string());
    }

    let valid = coverage.container.is_some() && problems.is_empty();
    if let Some(label) = coverage.container {
        values.insert_key(
            value_key!("media.container"),
            JsonValue::String(label.to_string()),
        );
    } else {
        // Nothing here is the format the name claims. Say what it is instead:
        // this is the residue case, reached when the bytes carry no magic of
        // their own so no other analyzer claimed them.
        let kind = classify_region(bytes).unwrap_or("unknown");
        values.insert_key(
            value_key!("media.content_kind"),
            JsonValue::String(kind.to_string()),
        );
    }
    if let Some(kind) = trailing_content_kind {
        values.insert_key(
            value_key!("media.trailing_content_kind"),
            JsonValue::String(kind.to_string()),
        );
    }
    values.insert_key(value_key!("media.valid"), JsonValue::Bool(valid));
    if !hidden_kinds.is_empty() {
        values.insert_key(
            value_key!("media.hidden_content_kinds"),
            JsonValue::Array(hidden_kinds.iter().map(|&s| JsonValue::from(s)).collect()),
        );
    }
    if !problems.is_empty() {
        values.insert_key(
            value_key!("media.problems"),
            JsonValue::Array(problems.into_iter().map(JsonValue::String).collect()),
        );
    }
    metrics.insert(metric!("media.trailing_bytes"), trailing_bytes as f64);
    metrics.insert(
        metric!("media.trailing_padding_bytes"),
        trailing_padding_bytes as f64,
    );
    metrics.insert(
        metric!("media.trailing_longest_text_run_bytes"),
        trailing_max_token_bytes as f64,
    );
    metrics.insert(
        metric!("media.metadata_longest_text_run_bytes"),
        freeform_max_token_bytes as f64,
    );
    metrics.insert(metric!("media.gap_bytes"), gap_bytes as f64);
    metrics.insert(metric!("media.hidden_bytes"), hidden_bytes as f64);
    metrics.insert(metric!("media.hidden_entropy"), hidden_entropy);
}

/// Whether a region is one byte value repeated. Writers and servers pad files
/// with zeros, 0xFF or spaces; such a run has a length and nothing else.
fn is_padding(region: &[u8]) -> bool {
    region
        .split_first()
        .is_some_and(|(first, rest)| rest.iter().all(|b| b == first))
}

/// Identify what a run of bytes is, for regions a container does not account
/// for. Returns the most specific label that fits, or `None` for bytes with no
/// recognisable structure, padding included.
pub(crate) fn classify_region(region: &[u8]) -> Option<&'static str> {
    classify_region_within(region, &mut gzip_probe_budget(region.len()))
}

/// [`classify_region`], its gzip check spending `gzip_budget`: a caller
/// classifying many regions of one file shares one budget between them, so
/// the file's regions together cost what [`gzip_probe_budget`] allows for
/// the file.
///
/// Signatures are matched anywhere in the region, not only at its start: a
/// payload is written at whatever offset the appender happened to be at, and
/// an author who knows the first bytes are checked will simply add a few. Each
/// check is anchored enough not to fire on compressed pixel or sample data —
/// `MZ` alone is two bytes and appears constantly in binary noise, so the DOS
/// header must also resolve to a real `PE\0\0`, exactly as a loader does.
pub(crate) fn classify_region_within(region: &[u8], gzip_budget: &mut u64) -> Option<&'static str> {
    if region.len() < 4 || is_padding(region) {
        return None;
    }
    if find_pe(region) {
        return Some("pe");
    }
    // bzip2's `BZh` is three bytes and occurs freely in base64 text. Require
    // the full stream header: `BZh`, the block-size digit, and the
    // compressed-block magic.
    if find_bzip2(region) {
        return Some("bzip2");
    }
    if find_gzip(region, gzip_budget) {
        return Some("gzip");
    }
    if find_cab(region) {
        return Some("cab");
    }
    // `#!/` is likewise short. A shebang only means anything at the start of a
    // line, which is also the only place an interpreter honours it.
    if memmem::find_iter(region, b"#!/")
        .any(|at| at == 0 || matches!(region.get(at - 1), Some(b'\n' | b'\r')))
    {
        return Some("shebang");
    }
    for (magic, label) in [
        (&b"\x7fELF"[..], "elf"),
        (&b"\xcf\xfa\xed\xfe"[..], "macho"),
        (&b"\xce\xfa\xed\xfe"[..], "macho"),
        (&b"\xca\xfe\xba\xbe"[..], "macho"),
        (&b"PK\x03\x04"[..], "zip"),
        (&b"\xfd7zXZ\x00"[..], "xz"),
        (&b"7z\xbc\xaf\x27\x1c"[..], "sevenz"),
        (&b"Rar!\x1a\x07"[..], "rar"),
        (&b"\x28\xb5\x2f\xfd"[..], "zstd"),
    ] {
        if memmem::find(region, magic).is_some() {
            return Some(label);
        }
    }
    // No signature: fall back to what the byte distribution says. A container
    // never parks readable text or a compressed blob outside its structure.
    if printable_ratio(region) > 0.90 {
        return Some(if classify::is_base64_region(region) {
            "base64"
        } else if max_printable_token_len(region) >= 4096 {
            "encoded_text"
        } else {
            "text"
        });
    }
    if region.len() >= 512 && entropy::shannon(region) > 7.2 {
        return Some("high_entropy");
    }
    None
}

/// Cabinet magic is ASCII and can occur inside Base64 or diagram metadata.
/// Require a fixed header with supported version and bounded container/file
/// offsets; this identifies a candidate, without claiming full CAB validity.
fn find_cab(region: &[u8]) -> bool {
    memmem::find_iter(region, b"MSCF").any(|at| {
        let Some(rest) = region.get(at..) else {
            return false;
        };
        let Some(header) = rest.first_chunk::<36>() else {
            return false;
        };
        let (Some(size), Some(files)) = (u32_le(header, 8), u32_le(header, 16)) else {
            return false;
        };
        header[24..26] == [3, 1]
            && size >= 36
            && crate::bytes::sat_usize(size) <= rest.len()
            && files >= 36
            && files <= size
    })
}

/// A DOS header whose `e_lfanew` resolves to the `PE\0\0` signature. This is
/// the same two-step a Windows loader performs, and it is what separates a
/// real embedded image from the `MZ` byte pair occurring in media data.
fn find_pe(region: &[u8]) -> bool {
    memmem::find_iter(region, b"MZ").any(|mz| {
        u32_le(region, mz + 0x3c)
            .and_then(|off| mz.checked_add(crate::bytes::sat_usize(off)))
            .and_then(|at| region.get(at..)?.first_chunk::<4>())
            == Some(b"PE\0\0")
    })
}

/// A complete bzip2 stream header: `BZh` + block size 1-9 + the
/// `1AY&SY` compressed-block magic that follows it.
fn find_bzip2(region: &[u8]) -> bool {
    memmem::find_iter(region, b"BZh").any(|at| {
        matches!(
            region.get(at + 3..).and_then(<[u8]>::first_chunk::<7>),
            Some([b'1'..=b'9', magic @ ..]) if magic == b"\x31\x41\x59\x26\x53\x59"
        )
    })
}

/// Validate a gzip member rather than treating its three magic bytes as an
/// archive. Compressed PNG metadata can contain that triplet by chance. Both
/// compressed input and produced output are bounded; reaching the output cap
/// proves a coherent deflate prefix, not a complete member/checksum. Each
/// candidate's input read and output produced are charged to `budget`; once
/// it is spent, the remaining candidates are not inflated.
fn find_gzip(region: &[u8], budget: &mut u64) -> bool {
    const INPUT_CAP: usize = 256 * 1024;
    const OUTPUT_CAP: u64 = 64 * 1024;
    memmem::find_iter(region, b"\x1f\x8b\x08").any(|at| {
        let Some(rest) = region.get(at..) else {
            return false;
        };
        let Some([_, _, _, flags, ..]) = rest.first_chunk::<10>() else {
            return false;
        };
        if flags & 0xe0 != 0 {
            return false;
        }
        if *budget == 0 {
            return false;
        }
        let probe = rest.get(..rest.len().min(INPUT_CAP)).unwrap_or_default();
        let mut input = probe;
        let mut decoded = flate2::read::GzDecoder::new(&mut input).take(OUTPUT_CAP);
        let valid = std::io::copy(&mut decoded, &mut sink()).is_ok();
        let produced = OUTPUT_CAP - decoded.limit();
        let read = (probe.len() - input.len()) as u64;
        *budget = budget.saturating_sub(read.saturating_add(produced));
        if *budget == 0 {
            tracing::debug!(target: "filefacts::carrier", stage = "gzip-probe", offset = at, "gzip probe budget spent; later candidates not inflated");
        }
        valid
    })
}

/// Fraction of bytes that are printable ASCII or ordinary whitespace.
/// Near 1.0 means the region is text.
pub(crate) fn printable_ratio(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let n = bytes
        .iter()
        .filter(|&&b| (0x20..0x7f).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'))
        .count();
    n as f64 / bytes.len() as f64
}

/// Longest unbroken run of printable non-whitespace ASCII (`0x21..=0x7E`)
/// within the first 64 KiB of `bytes`. Single linear pass, O(1) memory:
/// ordinary prose and XML break every few dozen bytes, whereas Base64,
/// substituted Base64, hex, or ASCII-encoded payloads run for kilobytes.
pub(crate) fn max_printable_token_len(bytes: &[u8]) -> usize {
    const SAMPLE_CAP: usize = 65_536;
    let mut best = 0usize;
    let mut cur = 0usize;
    for &b in bytes.get(..bytes.len().min(SAMPLE_CAP)).unwrap_or(bytes) {
        if (0x21..=0x7e).contains(&b) {
            cur += 1;
            if cur > best {
                best = cur;
            }
        } else {
            cur = 0;
        }
    }
    best
}

/// Like [`max_printable_token_len`], but walks GIF extension sub-blocks
/// (`[len][len bytes]... [0x00]`) so a payload split across 255-byte
/// sub-blocks is measured as one continuous token without allocating.
pub(crate) fn max_gif_subblock_printable_token_len(region: &[u8]) -> usize {
    const SAMPLE_CAP: usize = 65_536;
    let mut best = 0usize;
    let mut cur = 0usize;
    let mut pos = 0usize;
    let mut scanned = 0usize;
    while let Some(&len_byte) = region.get(pos) {
        if len_byte == 0 {
            break;
        }
        let len = usize::from(len_byte);
        let start = pos + 1;
        let end = start.saturating_add(len).min(region.len());
        let block = region.get(start..end).unwrap_or_default();
        for &b in block {
            if scanned >= SAMPLE_CAP {
                return best;
            }
            scanned += 1;
            if (0x21..=0x7e).contains(&b) {
                cur += 1;
                if cur > best {
                    best = cur;
                }
            } else {
                cur = 0;
            }
        }
        pos = end;
        if pos >= region.len() {
            break;
        }
    }
    best
}

/// Leading ASCII whitespace. A container begins with its signature; a payload
/// padded off the left margin to defeat a reviewer — or a size-limited content
/// sniffer — begins with hundreds of spaces.
pub(crate) fn leading_whitespace(bytes: &[u8]) -> usize {
    bytes.iter().take_while(|b| b.is_ascii_whitespace()).count()
}

#[cfg(test)]
mod tests;
