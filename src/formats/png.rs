//! PNG image extractor.
//!
//! One pass over the chunk table, a bounded inflation of the IDAT stream that
//! tells rendered image data from bytes hidden behind it, and a decode
//! (within a cap) for the `image.*` statistics shared with JPEG. Presence is
//! signalled through the `png.features[]` array, never a `has_*` bool.
//!
//! Values:
//!
//! - `png.dimensions.{width, height, bit_depth, color_type, interlace,
//!   filter, compression}` from `IHDR`.
//! - `png.text.<keyword>` for every `tEXt`, `zTXt` and `iTXt`, inflated where
//!   compressed. Text that is not UTF-8 is read as Latin-1. A repeated
//!   keyword keeps its last text here and lists all of them, in order, under
//!   `png.repeated_text.<keyword>`.
//! - `png.exif.{make, model, software, datetime, datetime_original, artist,
//!   copyright, description, user_comment}` from `eXIf`, or from the
//!   hexadecimal "Raw profile type" text that image servers write instead.
//! - `png.last_modified`, the `tIME` timestamp as ISO-8601, when it is a
//!   possible one.
//! - `png.icc_profile_name` from `iCCP`.
//! - `png.cicp.{color_primaries, transfer_function, matrix_coefficients,
//!   full_range}` from `cICP`, the code points of ITU-T H.273. HDR images
//!   name their color space this way.
//! - `png.chunks[]`, every chunk type in document order, and
//!   `png.unknown_chunks[]`, the types outside the PNG and APNG standards.
//! - `png.features[]`: `apng`, `c2pa` (a manifest store saying where the
//!   image came from, not verified), `cgbi` (Apple's iOS variant), `exif`, `icc`,
//!   `icc_invalid` (not a profile, or not the size it declares),
//!   `malformed_chunk` (a standard chunk that does not fit its definition),
//!   `crc_mismatch`, `missing_iend`, `truncated_chunk`, `trailing_data`,
//!   `post_iend_chunks`, `trailer_ends_with_iend`, `idat_trailing_data`,
//!   `idat_excess_data`, `idat_incomplete` (too little data for the
//!   image), `idat_invalid` (not a zlib stream), `encoded_text_chunk`.
//! - `png.limits[]`: what was not measured, and why.
//!
//! Metrics, sizes being chunk bodies without length, type and CRC:
//!
//! - `png.trailing_bytes` follow the last complete chunk, whichever it is;
//!   `png.bytes_after_iend` follow the image itself, in chunks or not.
//! - `png.idat_zlib_bytes` are the IDAT bytes the image's zlib stream uses
//!   and `png.idat_unused_bytes` the rest. `png.idat_inflated_excess_bytes` are
//!   inflated past what the image's dimensions need. All three are absent
//!   when the stream could not be read to its end.
//! - `png.compression_ratio` is the IDAT size over the size it inflates to
//!   for these dimensions.
//! - `png.longest_text_run_bytes` is the longest stretch without whitespace
//!   in any text. Prose breaks every few bytes; encoded data does not.
//! - `png.text_chunk_bytes` are as stored, `png.text_inflated_bytes` what the
//!   compressed ones inflate to.
//! - `png.pixel_payload_count` is how many scripts, programs and the like were
//!   found hidden in the pixel values; `png.pixel_payloads[]` lists them.
//! - `png.alpha_entropy` and `png.transparent_ratio`, the share of fully
//!   transparent pixels, describe the alpha channel. Both are 0 without one.
//! - Statistics of an animated PNG are those of its default image;
//!   `png.apng_frame_count` and `png.fdat_bytes` measure the others.

use crate::metric;
use serde_json::{Value as JsonValue, json};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::io::{Read, sink};

use crate::bytes::sat_usize;
use crate::formats::bounded::Limits;
use crate::formats::carrier::{self, Coverage};
use crate::formats::common::{
    XorScan, append_decoded_strings, extract_binary_strings, hex_nibble, is_c2pa_store,
    utf8_or_latin1,
};
use crate::formats::exif::Exif;
use crate::formats::image_stats;
use crate::output::{Metrics, Strings, Values};
use crate::value_key;

const SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Keep the extra IDAT copy and inflation work bounded. Inflated bytes are
/// counted, not kept, so this admits images far larger than the pixel pass
/// does; past it images still receive the other structural facts.
const MAX_IDAT_ANALYSIS_BYTES: usize = 64 * 1024 * 1024;
const MAX_IDAT_INFLATE_BYTES: u64 = 256 * 1024 * 1024;
/// Bytes kept of what the IDAT stream holds past the image, for its strings.
const MAX_EXCESS_KEPT: u64 = 1024 * 1024;
/// Bytes one file's compressed text and ICC profile may inflate to together.
/// The largest profiles in use are a few megabytes.
const MAX_METADATA_INFLATE: u64 = 8 * 1024 * 1024;

/// Chunks walked before the walk stops. A chunk is 12 bytes at least, so a
/// file of tiny chunks would otherwise grow the coverage claims (and
/// everything listed per chunk) with its size. Real images run to the tens
/// of thousands, mostly IDAT.
const MAX_CHUNKS: usize = 1 << 20;
/// Chunk types listed in `png.chunks`; past this they are still counted.
const MAX_LISTED_CHUNKS: usize = 4096;
/// Distinct non-standard chunk types listed in `png.unknown_chunks`.
const MAX_LISTED_UNKNOWN: usize = 256;

#[derive(Clone, Copy)]
struct IdatExtent {
    chunk_start: usize,
    body_start: usize,
    body_end: usize,
    chunk_end: usize,
}

/// The `IHDR` fields.
#[derive(Clone, Copy)]
struct Header {
    width: u32,
    height: u32,
    bit_depth: u8,
    color_type: u8,
    compression: u8,
    filter: u8,
    interlace: u8,
}

impl Header {
    fn parse(body: &[u8]) -> Option<Self> {
        let &[
            w0,
            w1,
            w2,
            w3,
            h0,
            h1,
            h2,
            h3,
            bit_depth,
            color_type,
            compression,
            filter,
            interlace,
        ] = body.first_chunk::<13>()?;
        Some(Self {
            width: u32::from_be_bytes([w0, w1, w2, w3]),
            height: u32::from_be_bytes([h0, h1, h2, h3]),
            bit_depth,
            color_type,
            compression,
            filter,
            interlace,
        })
    }

    /// The size the IDAT stream inflates to: packed rows, each behind its
    /// filter byte, in one pass or Adam7's seven. `None` for a color type or
    /// interlace method the standard does not define.
    fn inflated_len(&self) -> Option<u64> {
        // First column, first row, column step and row step of each pass.
        const ADAM7: [[u64; 4]; 7] = [
            [0, 0, 8, 8],
            [4, 0, 8, 8],
            [0, 4, 4, 8],
            [2, 0, 4, 4],
            [0, 2, 2, 4],
            [1, 0, 2, 2],
            [0, 1, 1, 2],
        ];
        let samples = match self.color_type {
            0 | 3 => 1,
            2 => 3,
            4 => 2,
            6 => 4,
            _ => return None,
        };
        let bits = samples * u64::from(self.bit_depth);
        let (width, height) = (u64::from(self.width), u64::from(self.height));
        let passes: &[[u64; 4]] = match self.interlace {
            0 => &[[0, 0, 1, 1]],
            1 => &ADAM7,
            _ => return None,
        };
        passes.iter().try_fold(0u64, |total, &[x, y, dx, dy]| {
            let columns = width.saturating_sub(x).div_ceil(dx);
            let rows = height.saturating_sub(y).div_ceil(dy);
            // A pass without pixels has no filter bytes either.
            let row = if columns == 0 {
                0
            } else {
                1 + columns.checked_mul(bits)?.div_ceil(8)
            };
            total.checked_add(rows.checked_mul(row)?)
        })
    }
}

pub(super) fn extract(
    bytes: &[u8],
    values: &mut Values,
    strings: &mut Strings,
    metrics: &mut Metrics,
) {
    extract_binary_strings(bytes, strings, XorScan::No);
    let bytes = carrier::without_firefox_cache_metadata(bytes, values);

    if bytes.first_chunk::<8>() != Some(SIGNATURE) {
        // Named `.png` but not a PNG. Report what the bytes actually are so
        // the masquerade is visible even though no chunk walk is possible.
        carrier::emit(bytes, &Coverage::unrecognized(), values, metrics);
        return;
    }
    // Shared carrier coverage, accumulated alongside the PNG-specific facts:
    // an appended payload or a stowaway chunk is the same finding here as in
    // a font or a WAV, and should read the same way.
    let mut coverage = Coverage::new("png", 8);

    let mut chunks_total: usize = 0;
    let mut chunks_after_iend: usize = 0;
    let mut crc_errors: usize = 0;
    let mut text_chunks: usize = 0;
    let mut text_chunk_bytes: usize = 0;
    let mut text_inflated_bytes: usize = 0;
    let mut max_text_chunk_bytes: usize = 0;
    let mut text_max_token_bytes: usize = 0;
    let mut unknown_count: usize = 0;
    let mut unknown_bytes: usize = 0;
    let mut exif_bytes: usize = 0;
    let mut c2pa_bytes: usize = 0;
    let mut icc_profile_bytes: usize = 0;
    let mut palette_entries: usize = 0;
    let mut apng_frames: usize = 0;
    let mut fdat_bytes: usize = 0;
    let mut inflate_budget = MAX_METADATA_INFLATE;
    let mut metadata_capped = false;
    // What compression hides from the strings of the raw bytes: inflated
    // text, a profile that is not one, and data behind the pixels.
    let mut decoded: Vec<u8> = Vec::new();
    let mut idat_extents: Vec<IdatExtent> = Vec::new();
    let mut iend_end: Option<usize> = None;
    let mut last_chunk_end: usize = 8;

    let mut chunks: Vec<JsonValue> = Vec::new();
    let mut unknown_chunks: Vec<String> = Vec::new();
    // Every distinct unknown type, for the dedup: a `Vec` scan per chunk
    // made a file of distinct types quadratic.
    let mut unknown_seen: HashSet<[u8; 4]> = HashSet::new();
    let mut limits = Limits::default();
    let mut text_kv: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut features = Features::default();
    let mut header: Option<Header> = None;
    let mut cgbi = false;
    let mut exif: Option<Exif> = None;
    let mut time_value: Option<String> = None;
    let mut icc_name: Option<String> = None;
    let mut cicp: Option<[u8; 4]> = None;

    let mut i = 8usize;
    while let Some(head) = bytes.get(i..).and_then(<[u8]>::first_chunk::<8>) {
        if chunks_total >= MAX_CHUNKS {
            limits.push(
                "chunk-cap",
                format!("chunk walk stopped after {MAX_CHUNKS} chunks"),
            );
            coverage.problem("chunk walk stopped at its cap");
            break;
        }
        let [l0, l1, l2, l3, ctype_raw @ ..] = *head;
        // A chunk type is four ASCII letters. Anything else is not a chunk,
        // and decoders go no further.
        if !ctype_raw.iter().all(u8::is_ascii_alphabetic) {
            break;
        }
        let length = u32::from_be_bytes([l0, l1, l2, l3]) as usize;
        let body_start = i + 8;
        // Truncated: stop walking; keep counts so far. The chunk fits, so
        // the split into body and 4-byte CRC always succeeds.
        let Some((chunk_end, (body, crc))) = body_start
            .checked_add(length)
            .and_then(|n| n.checked_add(4))
            .and_then(|end| {
                let rest = bytes.get(body_start..end)?;
                Some((end, rest.split_at_checked(length)?))
            })
        else {
            if iend_end.is_none() {
                features.flag("truncated_chunk");
            }
            break;
        };
        last_chunk_end = chunk_end;

        let ctype = std::str::from_utf8(&ctype_raw).unwrap_or("");
        let crc_ok = {
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(&ctype_raw);
            hasher.update(body);
            hasher.finalize().to_be_bytes() == crc
        };
        if !crc_ok {
            crc_errors += 1;
            features.flag("crc_mismatch");
        }
        chunks_total += 1;
        if iend_end.is_some() {
            chunks_after_iend += 1;
        }
        if chunks.len() < MAX_LISTED_CHUNKS {
            chunks.push(JsonValue::String(ctype.to_string()));
        }
        let standard = is_standard_chunk(ctype);
        let well_formed = fits_definition(ctype, length);
        if !well_formed {
            features.flag("malformed_chunk");
        }

        match ctype {
            // A short IHDR records nothing, exactly as the catch-all arm
            // would. The image is described by its first.
            "IHDR" => header = header.or_else(|| Header::parse(body)),
            "IDAT" => {
                idat_extents.push(IdatExtent {
                    chunk_start: i,
                    body_start,
                    body_end: body_start + length,
                    chunk_end,
                });
            }
            "IEND" => {
                iend_end.get_or_insert(chunk_end);
            }
            "PLTE" => palette_entries = length / 3,
            "tEXt" | "zTXt" | "iTXt" => {
                text_chunks += 1;
                text_chunk_bytes += length;
                max_text_chunk_bytes = max_text_chunk_bytes.max(length);
                if let Some(text) = TextChunk::parse(ctype, body) {
                    let value = if text.compressed {
                        let (inflated, problem) = inflate_metadata(text.data, &mut inflate_budget);
                        text_inflated_bytes += inflated.len();
                        decoded.extend_from_slice(&inflated);
                        decoded.push(b'\n');
                        match problem {
                            Some(InflateProblem::Corrupt) => features.flag("malformed_chunk"),
                            Some(InflateProblem::Capped) => metadata_capped = true,
                            None => {}
                        }
                        Cow::Owned(utf8_or_latin1(&inflated).into_owned())
                    } else {
                        utf8_or_latin1(text.data)
                    };
                    let token = carrier::max_printable_token_len(value.as_bytes());
                    text_max_token_bytes = text_max_token_bytes.max(token);
                    if token >= 8192 {
                        features.flag("encoded_text_chunk");
                    }
                    if text.keyword.starts_with("Raw profile type ")
                        && let Some(profile) = raw_profile(&value)
                    {
                        let tiff = profile.strip_prefix(b"Exif\0\0").unwrap_or(&profile);
                        if tiff.starts_with(b"II\x2a\0") || tiff.starts_with(b"MM\0\x2a") {
                            features.flag("exif");
                            exif_bytes += profile.len();
                            exif.get_or_insert_default().read(tiff);
                        }
                        decoded.extend_from_slice(&profile);
                        decoded.push(b'\n');
                    }
                    text_kv
                        .entry(snake_case(&text.keyword))
                        .or_default()
                        .push(value.into_owned());
                }
            }
            // A short tIME records nothing, exactly as the catch-all arm would.
            "tIME" => {
                if let Some(&[y0, y1, month, day, hour, minute, second]) = body.first_chunk::<7>()
                    && (1..=12).contains(&month)
                    && (1..=31).contains(&day)
                    && hour < 24
                    && minute < 60
                    && second <= 60
                {
                    let year = u16::from_be_bytes([y0, y1]);
                    time_value = Some(format!(
                        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
                    ));
                }
            }
            // `name\0`, a compression method byte, then the zlib stream.
            "iCCP" => {
                features.flag("icc");
                let end = memchr::memchr(0, body).unwrap_or(length);
                let name = utf8_or_latin1(body.get(..end).unwrap_or_default());
                if !name.is_empty() {
                    icc_name = Some(name.into_owned());
                }
                let stream = body.get(end + 2..).unwrap_or_default();
                let (profile, problem) = inflate_metadata(stream, &mut inflate_budget);
                icc_profile_bytes += profile.len();
                if matches!(problem, Some(InflateProblem::Capped)) {
                    metadata_capped = true;
                } else if problem.is_some() || !is_icc_profile(&profile) {
                    features.flag("icc_invalid");
                    decoded.extend_from_slice(&profile);
                    decoded.push(b'\n');
                }
            }
            "eXIf" => {
                features.flag("exif");
                exif_bytes += length;
                exif.get_or_insert_default().read(body);
            }
            "caBX" if is_c2pa_store(body) => {
                features.flag("c2pa");
                c2pa_bytes += length;
            }
            "caBX" => features.flag("malformed_chunk"),
            "cICP" if well_formed => cicp = cicp.or_else(|| body.first_chunk().copied()),
            "acTL" | "fcTL" | "fdAT" => {
                features.flag("apng");
                match ctype {
                    "fcTL" => apng_frames += 1,
                    // Frame data follows a four-byte sequence number.
                    "fdAT" => fdat_bytes += length.saturating_sub(4),
                    _ => {}
                }
            }
            _ if !standard => {
                if ctype == "CgBI" && header.is_none() {
                    cgbi = true;
                    features.flag("cgbi");
                }
                if unknown_chunks.len() < MAX_LISTED_UNKNOWN && unknown_seen.insert(ctype_raw) {
                    unknown_chunks.push(ctype.to_string());
                }
                unknown_count += 1;
                unknown_bytes += length;
            }
            _ => {}
        }

        // Text/provenance chunks legitimately hold author metadata, so they are claimed
        // but still searched for payload signatures. A chunk type outside the
        // PNG/APNG standard set is deliberately *not* claimed: it is not part
        // of the format's defined structure, so leaving it unclaimed makes it
        // read as concealed space, which is what a `pWnZ` chunk holding an
        // executable actually is. The same goes for a standard chunk too large
        // for what the standard puts in it: its name is no proof of its body.
        if matches!(
            ctype,
            "tEXt" | "zTXt" | "iTXt" | "eXIf" | "caBX" | "iCCP" | "sPLT"
        ) {
            coverage.claim_freeform(i as u64, chunk_end as u64);
        } else if ctype == "IDAT" {
            // Deferred until all IDAT bodies can be treated as one zlib stream.
        } else if (standard && well_formed) || (crc_ok && is_well_formed_aapt_chunk(ctype, body)) {
            coverage.claim(i as u64, chunk_end as u64);
        }

        i = chunk_end;
    }

    let listed_chunks = chunks.len();
    let trailing_bytes = bytes.len().saturating_sub(last_chunk_end);
    if trailing_bytes > 0 {
        features.flag("trailing_data");
    }
    // An IEND byte record in an unframed trailer is consistent with an old
    // image suffix left by a nontruncating save. It is also trivial to forge:
    // keep it as structural context, never as coverage or a safety verdict.
    let trailer = bytes.get(last_chunk_end..).unwrap_or_default();
    let mut trailing_iend_count = 0usize;
    let mut trailing_iend_offsets = Vec::new();
    if iend_end.is_some() {
        for offset in memchr::memmem::find_iter(trailer, b"\0\0\0\0IEND\xae\x42\x60\x82") {
            trailing_iend_count += 1;
            if trailing_iend_offsets.len() < 64 {
                trailing_iend_offsets.push(JsonValue::from(last_chunk_end + offset));
            }
        }
        if trailing_iend_count > trailing_iend_offsets.len() {
            limits.push(
                "trailer-iend-list",
                "png.trailing_iend_offsets lists the first 64 matches",
            );
        }
        if !trailing_iend_offsets.is_empty() {
            values.insert_key(
                value_key!("png.trailing_iend_offsets"),
                JsonValue::Array(trailing_iend_offsets),
            );
            if trailer.ends_with(b"\0\0\0\0IEND\xae\x42\x60\x82") {
                features.flag("trailer_ends_with_iend");
            }
        }
    }
    metrics.insert(
        metric!("png.trailing_iend_count"),
        trailing_iend_count as f64,
    );
    if chunks_after_iend > 0 {
        features.flag("post_iend_chunks");
    }

    let idat_bytes: usize = idat_extents
        .iter()
        .map(|extent| extent.body_end - extent.body_start)
        .sum();
    let inflated_len = header.and_then(|h| h.inflated_len());
    let stream = claim_idat_stream(bytes, &idat_extents, cgbi, inflated_len, &mut coverage);
    let stream = match stream {
        Ok(stream) => stream,
        Err(StreamError::Capped(reason)) => {
            limits.push("idat-stream", reason);
            None
        }
        Err(StreamError::Invalid(error)) => {
            limits.push(
                "idat-stream",
                format!("IDAT stream did not inflate: {error}"),
            );
            features.flag("idat_invalid");
            None
        }
    };
    if let Some(stream) = &stream {
        let unused = idat_bytes.saturating_sub(stream.consumed);
        if unused > 64 {
            features.flag("idat_trailing_data");
        }
        let excess = inflated_len.map_or(0, |need| stream.inflated.saturating_sub(need));
        if excess > 64 {
            features.flag("idat_excess_data");
            coverage.problem("image data continues past the last pixel");
            decoded.extend_from_slice(&stream.excess);
        }
        if inflated_len.is_some_and(|need| stream.inflated < need) {
            features.flag("idat_incomplete");
        }
        metrics.insert(metric!("png.idat_zlib_bytes"), stream.consumed as f64);
        metrics.insert(metric!("png.idat_unused_bytes"), unused as f64);
        metrics.insert(metric!("png.idat_inflated_excess_bytes"), excess as f64);
    }
    if let Some(need) = inflated_len.filter(|&need| need > 0 && idat_bytes > 0) {
        let used = stream.map_or(idat_bytes, |stream| stream.consumed);
        metrics.insert(metric!("png.compression_ratio"), used as f64 / need as f64);
    }
    if !decoded.is_empty() {
        append_decoded_strings(&decoded, strings, XorScan::No);
    }
    if iend_end.is_none() {
        features.flag("missing_iend");
    }
    if metadata_capped {
        limits.push(
            "metadata-inflate",
            format!("compressed text and ICC profile read up to {MAX_METADATA_INFLATE} bytes"),
        );
    }

    if let Some(header) = header {
        metrics.insert(metric!("image.width"), f64::from(header.width));
        metrics.insert(metric!("image.height"), f64::from(header.height));
        metrics.insert(metric!("image.bit_depth"), f64::from(header.bit_depth));
        values.insert_key(
            value_key!("png.dimensions"),
            json!({
                "width": header.width,
                "height": header.height,
                "bit_depth": header.bit_depth,
                "color_type": color_type_name(header.color_type),
                "compression": header.compression,
                "filter": header.filter,
                "interlace": match header.interlace {
                    0 => "none",
                    1 => "adam7",
                    _ => "unknown",
                },
            }),
        );
    }
    let repeated: serde_json::Map<String, JsonValue> = text_kv
        .iter()
        .filter(|(_, texts)| texts.len() > 1)
        .map(|(key, texts)| (key.clone(), json!(texts)))
        .collect();
    if !repeated.is_empty() {
        values.insert_key(value_key!("png.repeated_text"), JsonValue::Object(repeated));
    }
    let text: serde_json::Map<String, JsonValue> = text_kv
        .into_iter()
        .filter_map(|(key, mut texts)| Some((key, JsonValue::String(texts.pop()?))))
        .collect();
    if !text.is_empty() {
        values.insert_key(value_key!("png.text"), JsonValue::Object(text));
    }
    let exif = exif.map(Exif::into_fields).unwrap_or_default();
    if !exif.is_empty() {
        values.insert_key(value_key!("png.exif"), JsonValue::Object(exif));
    }
    if let Some(t) = time_value {
        // tIME chunk per PNG spec is the "last image modification time"
        // — match the archive/LNK `*_modified` / `mtime_*` convention
        // instead of a vague "time".
        values.insert_key(value_key!("png.last_modified"), JsonValue::String(t));
    }
    if let Some(n) = icc_name {
        values.insert_key(value_key!("png.icc_profile_name"), JsonValue::String(n));
    }
    if let Some([primaries, transfer, matrix, full_range]) = cicp {
        values.insert_key(
            value_key!("png.cicp"),
            json!({
                "color_primaries": primaries,
                "transfer_function": transfer,
                "matrix_coefficients": matrix,
                "full_range": full_range,
            }),
        );
    }
    if !chunks.is_empty() {
        values.insert_key(value_key!("png.chunks"), JsonValue::Array(chunks));
    }
    if !unknown_chunks.is_empty() {
        values.insert_key(
            value_key!("png.unknown_chunks"),
            JsonValue::Array(unknown_chunks.into_iter().map(JsonValue::String).collect()),
        );
    }
    if !features.0.is_empty() {
        values.insert_key(value_key!("png.features"), JsonValue::from(features.0));
    }

    if listed_chunks == MAX_LISTED_CHUNKS && chunks_total > listed_chunks {
        limits.push(
            "chunk-list",
            format!("png.chunks lists the first {MAX_LISTED_CHUNKS} of {chunks_total} chunks"),
        );
    }
    limits.emit(values, value_key!("png.limits"));

    let bytes_after_iend = iend_end.map_or(0, |end| bytes.len().saturating_sub(end));
    for (key, count) in [
        (metric!("png.apng_frame_count"), apng_frames),
        (metric!("png.bytes_after_iend"), bytes_after_iend),
        (metric!("png.c2pa_bytes"), c2pa_bytes),
        (metric!("png.chunk_count"), chunks_total),
        (metric!("png.crc_error_count"), crc_errors),
        (metric!("png.exif_bytes"), exif_bytes),
        (metric!("png.fdat_bytes"), fdat_bytes),
        (metric!("png.icc_profile_bytes"), icc_profile_bytes),
        (metric!("png.idat_bytes"), idat_bytes),
        (metric!("png.idat_chunk_count"), idat_extents.len()),
        (metric!("png.max_text_chunk_bytes"), max_text_chunk_bytes),
        (metric!("png.palette_entries"), palette_entries),
        (metric!("png.text_chunk_bytes"), text_chunk_bytes),
        (metric!("png.text_chunk_count"), text_chunks),
        (metric!("png.text_inflated_bytes"), text_inflated_bytes),
        (metric!("png.longest_text_run_bytes"), text_max_token_bytes),
        (metric!("png.trailing_bytes"), trailing_bytes),
        (metric!("png.trailing_chunk_count"), chunks_after_iend),
        (metric!("png.unknown_chunk_bytes"), unknown_bytes),
        (metric!("png.unknown_chunk_count"), unknown_count),
    ] {
        metrics.insert(key, count as f64);
    }

    carrier::emit(bytes, &coverage, values, metrics);

    // Best-effort pixel-statistic pass. A PNG with a corrupted IDAT chunk or
    // unsupported color depth still gets the structural facts above.
    let decoded = if cgbi {
        cgbi_as_png(bytes, &idat_extents)
            .ok_or_else(|| "CgBI image larger than the decode cap".to_string())
            .and_then(|png| extract_pixel_stats(&png, true, values, metrics))
    } else {
        extract_pixel_stats(bytes, false, values, metrics)
    };
    if let Err(reason) = decoded {
        let mut limits = Limits::default();
        limits.push("pixel-decode", reason);
        limits.emit(values, value_key!("png.limits"));
    }
}

/// The feature list: every flag once, in the order first raised.
#[derive(Default)]
struct Features(Vec<&'static str>);

impl Features {
    fn flag(&mut self, feature: &'static str) {
        if !self.0.contains(&feature) {
            self.0.push(feature);
        }
    }
}

/// Why compressed metadata is incomplete.
enum InflateProblem {
    /// The stream is damaged, or is not one.
    Corrupt,
    /// The file's inflation budget ran out.
    Capped,
}

/// Inflate a metadata stream within what is left of `budget`, returning what
/// decoded and what kept it from being everything.
fn inflate_metadata(stream: &[u8], budget: &mut u64) -> (Vec<u8>, Option<InflateProblem>) {
    let mut inflated = Vec::new();
    // One byte past the budget tells a stream that fits it exactly from one
    // that does not.
    let read = flate2::bufread::ZlibDecoder::new(stream)
        .take(*budget + 1)
        .read_to_end(&mut inflated);
    let problem = if inflated.len() as u64 > *budget {
        inflated.truncate(sat_usize(*budget));
        Some(InflateProblem::Capped)
    } else {
        read.err().map(|_| InflateProblem::Corrupt)
    };
    *budget = budget.saturating_sub(inflated.len() as u64);
    (inflated, problem)
}

/// An ICC profile declares its own size first and carries `acsp` in its
/// header; a stream holding more than the profile does not match.
fn is_icc_profile(profile: &[u8]) -> bool {
    let declared = profile.first_chunk::<4>().map(|&n| u32::from_be_bytes(n));
    declared.map(sat_usize) == Some(profile.len()) && profile.get(36..40) == Some(b"acsp")
}

/// Why the image's zlib stream was not read to its end.
enum StreamError {
    /// It is larger than the analysis bounds.
    Capped(&'static str),
    /// It is not a zlib stream, or is damaged. Decoders reject the image.
    Invalid(std::io::Error),
}

/// What one pass over the image's zlib stream found.
struct IdatStream {
    /// IDAT bytes the stream occupies.
    consumed: usize,
    /// Bytes it inflates to.
    inflated: u64,
    /// The first of those past the end of the image.
    excess: Vec<u8>,
}

/// Claim the portion of concatenated IDAT data consumed by the first zlib
/// stream. PNG decoders stop there; bytes after it are not pixels even when an
/// attacker wraps them in additional, syntactically valid IDAT chunks.
///
/// Returns the stream when the bounded inflation reaches its end, `None` when
/// there is no IDAT data, and otherwise why the stream could not be read, in
/// which case every IDAT is conservatively claimed.
fn claim_idat_stream(
    bytes: &[u8],
    extents: &[IdatExtent],
    raw_deflate: bool,
    inflated_len: Option<u64>,
    coverage: &mut Coverage,
) -> Result<Option<IdatStream>, StreamError> {
    let stream = read_idat_stream(bytes, extents, raw_deflate, inflated_len);
    let Ok(Some(found)) = &stream else {
        for extent in extents {
            coverage.claim(extent.chunk_start as u64, extent.chunk_end as u64);
        }
        return stream;
    };
    let mut logical_start = 0usize;
    for extent in extents {
        let body_len = extent.body_end - extent.body_start;
        let used_here = found.consumed.saturating_sub(logical_start).min(body_len);

        // Chunk length/type and CRC remain valid structure even when some or
        // all of the body is ignored by the image decoder.
        coverage.claim(
            extent.chunk_start as u64,
            (extent.body_start + used_here) as u64,
        );
        coverage.claim(extent.body_end as u64, extent.chunk_end as u64);

        logical_start += body_len;
    }
    stream
}

/// The IDAT bodies as the one stream they are, or `None` past the cap.
fn join_idat(bytes: &[u8], extents: &[IdatExtent]) -> Option<Vec<u8>> {
    let total: usize = extents.iter().map(|e| e.body_end - e.body_start).sum();
    if total > MAX_IDAT_ANALYSIS_BYTES {
        return None;
    }
    let mut joined = Vec::with_capacity(total);
    for extent in extents {
        // Extents come from chunks that fit the file, so the body is present.
        joined.extend_from_slice(bytes.get(extent.body_start..extent.body_end)?);
    }
    Some(joined)
}

/// Inflate the concatenated IDAT bodies: a zlib stream, or bare deflate data
/// in Apple's `CgBI` variant.
fn read_idat_stream(
    bytes: &[u8],
    extents: &[IdatExtent],
    raw_deflate: bool,
    inflated_len: Option<u64>,
) -> Result<Option<IdatStream>, StreamError> {
    let joined = join_idat(bytes, extents).ok_or(StreamError::Capped(
        "IDAT data larger than the analysis cap",
    ))?;
    if joined.is_empty() {
        return Ok(None);
    }
    let input = joined.as_slice();
    let (consumed, inflated, excess) = if raw_deflate {
        let mut decoder = flate2::bufread::DeflateDecoder::new(input);
        let (inflated, excess) = drain(&mut decoder, inflated_len)?;
        (decoder.total_in(), inflated, excess)
    } else {
        let mut decoder = flate2::bufread::ZlibDecoder::new(input);
        let (inflated, excess) = drain(&mut decoder, inflated_len)?;
        (decoder.total_in(), inflated, excess)
    };
    Ok(Some(IdatStream {
        consumed: sat_usize(consumed),
        inflated,
        excess,
    }))
}

/// Read `decoder` to its end, returning how much it produced and the start of
/// what came after the first `image_len` bytes.
fn drain(decoder: &mut impl Read, image_len: Option<u64>) -> Result<(u64, Vec<u8>), StreamError> {
    let image_len = image_len.unwrap_or(u64::MAX).min(MAX_IDAT_INFLATE_BYTES);
    let image =
        std::io::copy(&mut decoder.take(image_len), &mut sink()).map_err(StreamError::Invalid)?;
    let mut excess = Vec::new();
    decoder
        .take(MAX_EXCESS_KEPT)
        .read_to_end(&mut excess)
        .map_err(StreamError::Invalid)?;
    let mut inflated = image + excess.len() as u64;
    let left = (MAX_IDAT_INFLATE_BYTES + 1).saturating_sub(inflated);
    inflated +=
        std::io::copy(&mut decoder.take(left), &mut sink()).map_err(StreamError::Invalid)?;
    if inflated > MAX_IDAT_INFLATE_BYTES {
        return Err(StreamError::Capped(
            "IDAT stream inflates past the analysis cap",
        ));
    }
    Ok((inflated, excess))
}

/// Apple's iOS build of an image as the PNG it was made from. Xcode marks it
/// with a `CgBI` chunk, drops the zlib header and checksum around the IDAT
/// data, and stores pixels as BGR(A) with the color multiplied by alpha; the
/// caller swaps the channels back. `None` when the IDAT data is over the cap.
fn cgbi_as_png(bytes: &[u8], extents: &[IdatExtent]) -> Option<Vec<u8>> {
    let deflate = join_idat(bytes, extents)?;
    let mut out = SIGNATURE.to_vec();
    let mut chunk = |ctype: &[u8; 4], parts: &[&[u8]]| {
        let length: usize = parts.iter().map(|part| part.len()).sum();
        out.extend_from_slice(&crate::bytes::sat_u32(length).to_be_bytes());
        out.extend_from_slice(ctype);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(ctype);
        for part in parts {
            out.extend_from_slice(part);
            hasher.update(part);
        }
        out.extend_from_slice(&hasher.finalize().to_be_bytes());
    };
    // `CgBI` comes first and holds four bytes; IHDR follows it.
    let header = memchr::memmem::find(bytes.get(..64.min(bytes.len()))?, b"IHDR")?;
    chunk(b"IHDR", &[bytes.get(header + 4..header + 17)?]);
    // The decoder does not verify the checksum, but expects its four bytes.
    chunk(b"IDAT", &[&[0x78, 0x01], &deflate, &[0; 4]]);
    chunk(b"IEND", &[]);
    Some(out)
}

/// Decode the PNG (cap-protected) and emit the `image.*` pixel statistics,
/// the alpha statistics and the hidden-payload probes, or say why there are
/// none. `bgr` says that color samples are stored blue first.
/// Whole-file `file.entropy` is not repeated here: the generic pass emits it
/// for every file before this extractor runs.
fn extract_pixel_stats(
    bytes: &[u8],
    bgr: bool,
    values: &mut Values,
    metrics: &mut Metrics,
) -> Result<(), String> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND);
    // Both are read by the chunk walk, and neither bears on the pixels.
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    let mut reader = decoder
        .read_info()
        .map_err(|e| format!("header did not decode: {e}"))?;
    let info = reader.info();
    let (width, height) = (sat_usize(info.width), sat_usize(info.height));
    let sixteen_bit = info.bit_depth == png::BitDepth::Sixteen;
    let channels = reader.output_color_type().0.samples();
    metrics.insert(metric!("image.channels"), channels as f64);

    let size = reader
        .output_buffer_size()
        .filter(|&size| size <= image_stats::MAX_DECODE_BYTES)
        .ok_or("decoded image larger than the decode cap")?;
    let mut pixels = vec![0u8; size];
    let frame = reader
        .next_frame(&mut pixels)
        .map_err(|e| format!("frame did not decode: {e}"))?;
    pixels.truncate(frame.buffer_size());
    if bgr && !sixteen_bit && channels >= 3 {
        for pixel in pixels.chunks_exact_mut(channels) {
            if let [b, _, r, ..] = pixel {
                std::mem::swap(b, r);
            }
        }
    }

    // PNG stores 16-bit samples big endian. Probe both byte lanes; image
    // statistics describe normalized 8-bit samples rather than alternating
    // high/low bytes or palette indices.
    let mut probe = |pixels: &[u8], lane: &str| {
        super::png_stego::extract(pixels, width, height, channels, lane, values, metrics);
    };
    if sixteen_bit {
        let lane = |index: usize| -> Vec<u8> {
            pixels
                .as_chunks::<2>()
                .0
                .iter()
                .filter_map(|pair| pair.get(index).copied())
                .collect()
        };
        let (high, low) = (lane(0), lane(1));
        probe(&low, "u16-low");
        probe(&high, "u16-high");
        pixels = high;
    } else {
        probe(&pixels, "u8");
    }

    let alpha = image_stats::emit(&pixels, width, height, channels, metrics);
    metrics.insert(
        metric!("png.alpha_entropy"),
        image_stats::histogram_entropy(&alpha),
    );
    let [transparent, ..] = alpha;
    let total: u64 = alpha.iter().sum();
    metrics.insert(
        metric!("png.transparent_ratio"),
        transparent as f64 / total.max(1) as f64,
    );
    Ok(())
}

/// PNG-spec color-type byte → analyst-readable name. The canonical
/// strings (`grayscale`, `truecolor`, `palette`, `grayscale_alpha`,
/// `truecolor_alpha`) appear in libpng's own diagnostic output.
fn color_type_name(b: u8) -> &'static str {
    match b {
        0 => "grayscale",
        2 => "truecolor",
        3 => "palette",
        4 => "grayscale_alpha",
        6 => "truecolor_alpha",
        _ => "unknown",
    }
}

/// Standard PNG chunk types (PNG 1.2 spec + APNG + iCCP/eXIf
/// extensions). Anything outside this set surfaces in
/// `png.unknown_chunks` as a steganography / stowaway signal.
fn is_standard_chunk(t: &str) -> bool {
    matches!(
        t,
        "IHDR"
            | "IDAT"
            | "IEND"
            | "PLTE"
            | "tRNS"
            | "cHRM"
            | "gAMA"
            | "iCCP"
            | "sBIT"
            | "sRGB"
            | "tEXt"
            | "zTXt"
            | "iTXt"
            | "bKGD"
            | "hIST"
            | "pHYs"
            | "sPLT"
            | "tIME"
            | "eXIf"
            | "acTL"
            | "fcTL"
            | "fdAT"
            // PNG 3rd edition / HDR additions.
            | "cICP"
            | "mDCv"
            | "cLLi"
            | "mDCV"
            | "cLLI"
            // C2PA Content Credentials, appendix A.2.2: a PNG manifest
            // store lives in caBX. Recognizing its carrier does not verify
            // the manifest or trust its claims; scan it as freeform above.
            | "caBX"
    )
}

/// Whether a chunk of a type the standard gives a fixed or limited size is
/// one the standard allows. True for every other type.
fn fits_definition(ctype: &str, len: usize) -> bool {
    match ctype {
        "IHDR" => len == 13,
        "IEND" => len == 0,
        "PLTE" => (3..=768).contains(&len) && len.is_multiple_of(3),
        "tRNS" => len <= 256,
        "cHRM" => len == 32,
        "gAMA" => len == 4,
        "sBIT" => (1..=4).contains(&len),
        "sRGB" => len == 1,
        "bKGD" => matches!(len, 1 | 2 | 6),
        "hIST" => len <= 512 && len.is_multiple_of(2),
        "pHYs" => len == 9,
        "tIME" => len == 7,
        "acTL" => len == 8,
        "fcTL" => len == 26,
        "cICP" => len == 4,
        "mDCv" | "mDCV" => len == 24,
        "cLLi" | "cLLI" => len == 8,
        _ => true,
    }
}

/// Android's aapt writes three private chunks into every compiled nine-patch
/// (`*.9.png` inside an APK): `npTc` (the stretch/padding divs), `npOl`
/// (optical outline) and `npLb` (layout bounds). They stay in
/// `png.unknown_chunks` because they are outside the PNG standard, but a
/// chunk whose body is exactly the fixed aapt layout is structure rather than
/// concealed space, once the caller has checked its CRC. The length check is what keeps
/// this from being a name-only exemption: a payload renamed `npTc` does not
/// fit `32 + 4 * (xDivs + yDivs + colors)`, and `npOl`/`npLb` are fixed-size
/// records (six and four 32-bit fields).
fn is_well_formed_aapt_chunk(ctype: &str, body: &[u8]) -> bool {
    match ctype {
        "npTc" => body
            .first_chunk::<4>()
            .is_some_and(|&[_, x_divs, y_divs, colors]| {
                body.len() >= 32
                    && body.len()
                        == 32
                            + 4 * (usize::from(x_divs) + usize::from(y_divs) + usize::from(colors))
            }),
        "npOl" => body.len() == 24,
        "npLb" => body.len() == 16,
        _ => false,
    }
}

/// The bytes of a "Raw profile type" text: the way ImageMagick and libwebp put
/// a metadata block where only text fits. A line naming the profile, a line
/// with its length, then the bytes in hexadecimal, wrapped. `None` for text
/// of any other shape.
fn raw_profile(text: &str) -> Option<Vec<u8>> {
    let mut lines = text.trim_start().splitn(3, '\n');
    let (_name, length, hex) = (lines.next()?, lines.next()?, lines.next()?);
    length.trim().parse::<usize>().ok()?;
    let nibbles: Vec<u8> = hex
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(hex_nibble)
        .collect::<Option<_>>()?;
    let pairs = nibbles.as_chunks::<2>().0;
    Some(pairs.iter().map(|[high, low]| high << 4 | low).collect())
}

/// A text chunk taken apart: its keyword, and its text as stored.
struct TextChunk<'a> {
    keyword: Cow<'a, str>,
    data: &'a [u8],
    /// `data` is a zlib stream.
    compressed: bool,
}

impl<'a> TextChunk<'a> {
    /// Split a `tEXt` (`keyword\0 text`), `zTXt` (`keyword\0 method(1)
    /// stream`) or `iTXt` (`keyword\0 compressed(1) method(1) language\0
    /// translated_keyword\0 text`) body.
    fn parse(ctype: &str, body: &'a [u8]) -> Option<Self> {
        let until_nul = |bytes: &'a [u8]| {
            let end = memchr::memchr(0, bytes)?;
            Some((bytes.get(..end)?, bytes.get(end + 1..)?))
        };
        let (keyword, rest) = until_nul(body)?;
        let (data, compressed) = match ctype {
            "tEXt" => (rest, false),
            "zTXt" => (rest.get(1..)?, true),
            "iTXt" => {
                let (&[compressed, _method], rest) = rest.split_first_chunk::<2>()?;
                let (_language, rest) = until_nul(rest)?;
                let (_translated, text) = until_nul(rest)?;
                (text, compressed != 0)
            }
            _ => return None,
        };
        Some(Self {
            keyword: utf8_or_latin1(keyword),
            data,
            compressed,
        })
    }
}

/// Convert a PNG text keyword (free-form, may contain spaces or
/// punctuation) into a snake_case path component. Standard keywords
/// (`Software`, `Author`, `Creation Time`) become `software`,
/// `author`, `creation_time`.
fn snake_case(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    let mut prev_upper = false;
    for ch in key.chars() {
        if ch.is_ascii_uppercase() {
            if !prev_upper && !out.is_empty() && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_upper = true;
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_upper = false;
        } else {
            if !out.is_empty() && !out.ends_with('_') {
                out.push('_');
            }
            prev_upper = false;
        }
    }
    out.trim_matches('_').to_string()
}

#[cfg(test)]
mod tests;
