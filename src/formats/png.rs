//! PNG image extractor.
//!
//! Single linear pass over the PNG chunk table. IDAT bodies are joined only
//! for a bounded zlib-consumption pass, which lets carrier analysis distinguish
//! rendered image data from bytes hidden after the zlib stream. zTXt zlib
//! payloads and iCCP profile contents are skipped. Trait authors get:
//!
//! - `png.dimensions.{width, height, bit_depth, color_type,
//!   interlace, filter, compression}` from `IHDR`.
//! - `png.text.<key>` for every `tEXt`/`iTXt` (uncompressed)
//!   key=value pair. `zTXt` keys land here too; values are blank
//!   pending a zlib pass.
//! - `png.time` — `tIME` timestamp formatted as ISO-8601.
//! - `png.icc_profile_name` from `iCCP`.
//! - `png.chunks[]` — every chunk type in document order (analyst
//!   gets to see the structural signature; valid PNGs follow a
//!   well-known sequence).
//! - `png.unknown_chunks[]` — chunk types outside the PNG/APNG
//!   standard set (steganography signal).
//! - `png.features[]` — Pike-style flag array for high-value
//!   presence signals: `apng`, `exif`, `icc`, `trailing_data`,
//!   `post_iend_chunks`.

use crate::metric;
use serde_json::{Value as JsonValue, json};
use std::collections::HashSet;
use std::io::{Read, sink};

use crate::bytes::sat_usize;
use crate::formats::carrier::{self, Coverage};
use crate::formats::common::{XorScan, extract_binary_strings};
use crate::formats::image_stats;
use crate::output::{Metrics, Strings, Values};
use crate::scan::entropy;
use crate::value_key;

const SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Keep the extra IDAT copy and inflation work bounded. Pixel statistics use
/// the same decoded-size ceiling; larger images still receive all structural
/// facts, but skip this best-effort concealment check.
const MAX_IDAT_ANALYSIS_BYTES: usize = 64 * 1024 * 1024;
const MAX_IDAT_DECODE_BYTES: u64 = image_stats::MAX_DECODE_BYTES as u64;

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
    let mut text_chunk_bytes: usize = 0;
    let mut max_text_chunk_bytes: usize = 0;
    let mut text_max_token_bytes: usize = 0;
    let mut unknown_count: usize = 0;
    let mut idat_extents: Vec<IdatExtent> = Vec::new();
    let mut iend_seen = false;
    let mut last_chunk_end: usize = 8;

    let mut chunks: Vec<JsonValue> = Vec::new();
    let mut unknown_chunks: Vec<String> = Vec::new();
    // Every distinct unknown type, for the dedup: a `Vec` scan per chunk
    // made a file of distinct types quadratic.
    let mut unknown_seen: HashSet<[u8; 4]> = HashSet::new();
    let mut limits = super::bounded::Limits::default();
    let mut text_kv = serde_json::Map::new();
    let mut features: Vec<&'static str> = Vec::new();
    let mut dim_obj = serde_json::Map::new();
    let mut time_value: Option<String> = None;
    let mut icc_name: Option<String> = None;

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
        let length = u32::from_be_bytes([l0, l1, l2, l3]) as usize;
        let body_start = i + 8;
        let Some(chunk_end) = body_start
            .checked_add(length)
            .and_then(|n| n.checked_add(4))
        else {
            break;
        };
        // Truncated — stop walking; keep counts so far. The chunk fits, so
        // the split into body and 4-byte CRC always succeeds.
        let Some((body, crc)) = bytes
            .get(body_start..chunk_end)
            .and_then(|rest| rest.split_at_checked(length))
        else {
            break;
        };
        last_chunk_end = chunk_end;

        let ctype = std::str::from_utf8(&ctype_raw).unwrap_or("");
        chunks_total += 1;
        if iend_seen {
            chunks_after_iend += 1;
        }
        if !ctype.is_empty() && chunks.len() < MAX_LISTED_CHUNKS {
            chunks.push(JsonValue::String(ctype.to_string()));
        }

        match ctype {
            // A short IHDR records nothing, exactly as the catch-all arm would.
            "IHDR" => {
                if let Some(ihdr) = body.first_chunk::<13>() {
                    let width = u32::from_be_bytes([ihdr[0], ihdr[1], ihdr[2], ihdr[3]]);
                    let height = u32::from_be_bytes([ihdr[4], ihdr[5], ihdr[6], ihdr[7]]);
                    dim_obj.insert("width".into(), json!(width));
                    dim_obj.insert("height".into(), json!(height));
                    dim_obj.insert("bit_depth".into(), json!(ihdr[8]));
                    dim_obj.insert(
                        "color_type".into(),
                        JsonValue::String(color_type_name(ihdr[9]).to_string()),
                    );
                    dim_obj.insert("compression".into(), json!(ihdr[10]));
                    dim_obj.insert("filter".into(), json!(ihdr[11]));
                    dim_obj.insert(
                        "interlace".into(),
                        JsonValue::String(if ihdr[12] == 1 { "adam7" } else { "none" }.to_string()),
                    );
                }
            }
            "IDAT" => {
                idat_extents.push(IdatExtent {
                    chunk_start: i,
                    body_start,
                    body_end: body_start + length,
                    chunk_end,
                });
            }
            "IEND" => iend_seen = true,
            "tEXt" | "zTXt" | "iTXt" => {
                text_chunk_bytes += length;
                max_text_chunk_bytes = max_text_chunk_bytes.max(length);
                if let Some((key, value)) = parse_text_chunk(ctype, body) {
                    if value.len() >= 4096 {
                        let tok = carrier::max_printable_token_len(value.as_bytes());
                        text_max_token_bytes = text_max_token_bytes.max(tok);
                        if tok >= 8192 && !features.contains(&"encoded_text_chunk") {
                            features.push("encoded_text_chunk");
                        }
                    }
                    text_kv.insert(snake_case(key), JsonValue::String(value));
                }
            }
            // A short tIME records nothing, exactly as the catch-all arm would.
            "tIME" => {
                if let Some(&[y0, y1, month, day, hour, minute, second]) = body.first_chunk::<7>() {
                    let year = u16::from_be_bytes([y0, y1]);
                    time_value = Some(format!(
                        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                        year, month, day, hour, minute, second
                    ));
                }
            }
            "iCCP" => {
                if let Some(name) = body
                    .iter()
                    .position(|&b| b == 0)
                    .and_then(|end| body.get(..end))
                    && let Ok(name) = std::str::from_utf8(name)
                    && !name.is_empty()
                {
                    icc_name = Some(name.to_string());
                }
                if !features.contains(&"icc") {
                    features.push("icc");
                }
            }
            "eXIf" => {
                if !features.contains(&"exif") {
                    features.push("exif");
                }
            }
            "acTL" | "fcTL" | "fdAT" => {
                if !features.contains(&"apng") {
                    features.push("apng");
                }
            }
            _ if !is_standard_chunk(ctype) => {
                if !ctype.is_empty()
                    && unknown_chunks.len() < MAX_LISTED_UNKNOWN
                    && unknown_seen.insert(ctype_raw)
                {
                    unknown_chunks.push(ctype.to_string());
                }
                unknown_count += 1;
            }
            _ => {}
        }

        // Text/provenance chunks legitimately hold author metadata, so they are claimed
        // but still searched for payload signatures. A chunk type outside the
        // PNG/APNG standard set is deliberately *not* claimed: it is not part
        // of the format's defined structure, so leaving it unclaimed makes it
        // read as concealed space — which is what a `pWnZ` chunk holding an
        // executable actually is. Every decoder skips it either way.
        if matches!(ctype, "tEXt" | "zTXt" | "iTXt" | "eXIf" | "caBX") {
            coverage.claim_freeform(i as u64, chunk_end as u64);
        } else if ctype == "IDAT" {
            // Deferred until all IDAT bodies can be treated as one zlib stream.
        } else if is_standard_chunk(ctype) || is_well_formed_aapt_chunk(ctype, body, crc) {
            coverage.claim(i as u64, chunk_end as u64);
        }

        i = chunk_end;
    }

    let listed_chunks = chunks.len();
    let trailing_bytes = bytes.len().saturating_sub(last_chunk_end);
    if trailing_bytes > 0 {
        features.push("trailing_data");
    }
    // An IEND byte record in an unframed trailer is consistent with an old
    // image suffix left by a nontruncating save. It is also trivial to forge:
    // keep it as structural context, never as coverage or a safety verdict.
    let trailer = bytes.get(last_chunk_end..).unwrap_or_default();
    let mut trailing_iend_count = 0usize;
    let mut trailing_iend_offsets = Vec::new();
    if iend_seen {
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
                features.push("trailer_ends_with_iend");
            }
        }
    }
    metrics.insert(
        metric!("png.trailing_iend_count"),
        trailing_iend_count as f64,
    );
    if chunks_after_iend > 0 {
        features.push("post_iend_chunks");
    }

    let idat_bytes: usize = idat_extents
        .iter()
        .map(|extent| extent.body_end - extent.body_start)
        .sum();
    let idat_zlib_bytes = claim_idat_stream(bytes, &idat_extents, &mut coverage);
    let idat_unused_bytes = idat_zlib_bytes
        .map(|used| idat_bytes.saturating_sub(used))
        .unwrap_or(0);
    if idat_unused_bytes > 64 {
        features.push("idat_trailing_data");
    }

    if !dim_obj.is_empty() {
        values.insert_key(value_key!("png.dimensions"), JsonValue::Object(dim_obj));
    }
    if !text_kv.is_empty() {
        values.insert_key(value_key!("png.text"), JsonValue::Object(text_kv));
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
    if !chunks.is_empty() {
        values.insert_key(value_key!("png.chunks"), JsonValue::Array(chunks));
    }
    if !unknown_chunks.is_empty() {
        values.insert_key(
            value_key!("png.unknown_chunks"),
            JsonValue::Array(unknown_chunks.into_iter().map(JsonValue::String).collect()),
        );
    }
    if !features.is_empty() {
        values.insert_key(
            value_key!("png.features"),
            JsonValue::Array(
                features
                    .into_iter()
                    .map(|s| JsonValue::String(s.into()))
                    .collect(),
            ),
        );
    }

    if listed_chunks == MAX_LISTED_CHUNKS && chunks_total > listed_chunks {
        limits.push(
            "chunk-list",
            format!("png.chunks lists the first {MAX_LISTED_CHUNKS} of {chunks_total} chunks"),
        );
    }
    limits.emit(values, value_key!("png.limits"));

    metrics.insert(metric!("png.chunk_count"), chunks_total as f64);
    metrics.insert(metric!("png.idat_chunk_count"), idat_extents.len() as f64);
    metrics.insert(
        metric!("png.trailing_chunk_count"),
        chunks_after_iend as f64,
    );
    metrics.insert(metric!("png.trailing_bytes"), trailing_bytes as f64);
    metrics.insert(metric!("png.text_chunk_bytes"), text_chunk_bytes as f64);
    metrics.insert(
        metric!("png.max_text_chunk_bytes"),
        max_text_chunk_bytes as f64,
    );
    metrics.insert(
        metric!("png.text_max_token_bytes"),
        text_max_token_bytes as f64,
    );
    metrics.insert(metric!("png.unknown_chunk_count"), unknown_count as f64);
    metrics.insert(metric!("png.idat_bytes"), idat_bytes as f64);
    metrics.insert(
        metric!("png.idat_zlib_bytes"),
        idat_zlib_bytes.unwrap_or(idat_bytes) as f64,
    );
    metrics.insert(metric!("png.idat_unused_bytes"), idat_unused_bytes as f64);

    carrier::emit(bytes, &coverage, values, metrics);

    // Best-effort pixel-statistic pass. Decoder errors are swallowed —
    // a PNG with a corrupted IDAT chunk or unsupported color depth
    // still gets the structural metrics above.
    extract_pixel_stats(bytes, values, metrics);
}

/// Claim the portion of concatenated IDAT data consumed by the first zlib
/// stream. PNG decoders stop there; bytes after it are not pixels even when an
/// attacker wraps them in additional, syntactically valid IDAT chunks.
///
/// Returns the consumed IDAT byte count when the bounded decode reaches the
/// end of a valid zlib stream. On malformed or oversized data every IDAT is
/// conservatively claimed and `None` is returned.
fn claim_idat_stream(
    bytes: &[u8],
    extents: &[IdatExtent],
    coverage: &mut Coverage,
) -> Option<usize> {
    let Some(consumed) = idat_zlib_len(bytes, extents) else {
        for extent in extents {
            coverage.claim(extent.chunk_start as u64, extent.chunk_end as u64);
        }
        return None;
    };
    let mut logical_start = 0usize;
    for extent in extents {
        let body_len = extent.body_end - extent.body_start;
        let used_here = consumed.saturating_sub(logical_start).min(body_len);

        // Chunk length/type and CRC remain valid structure even when some or
        // all of the body is ignored by the image decoder.
        coverage.claim(
            extent.chunk_start as u64,
            (extent.body_start + used_here) as u64,
        );
        coverage.claim(extent.body_end as u64, extent.chunk_end as u64);

        logical_start += body_len;
    }
    Some(consumed)
}

/// The bytes of the concatenated IDAT bodies the first zlib stream consumes,
/// when a bounded decode reaches its end. `None` for no IDAT data, data or a
/// decoded image over the analysis caps, or a stream that does not decode.
fn idat_zlib_len(bytes: &[u8], extents: &[IdatExtent]) -> Option<usize> {
    let total = extents.iter().try_fold(0usize, |sum, extent| {
        sum.checked_add(extent.body_end - extent.body_start)
    })?;
    if total == 0 || total > MAX_IDAT_ANALYSIS_BYTES {
        return None;
    }
    let mut input = Vec::with_capacity(total);
    for extent in extents {
        // Extents come from chunks that fit the file, so the body is present.
        input.extend_from_slice(bytes.get(extent.body_start..extent.body_end)?);
    }
    let mut decoder = flate2::bufread::ZlibDecoder::new(input.as_slice());
    let copied = std::io::copy(
        &mut decoder.by_ref().take(MAX_IDAT_DECODE_BYTES + 1),
        &mut sink(),
    )
    .ok()?;
    if copied > MAX_IDAT_DECODE_BYTES {
        return None;
    }
    let consumed = usize::try_from(decoder.total_in()).ok()?;
    (consumed != 0 && consumed <= total).then_some(consumed)
}

/// Decode the PNG (cap-protected) and emit pixel-statistic metrics:
/// dimensions, per-channel entropy, edge density, histogram flatness,
/// compression ratio, and PNG-specific alpha entropy.
/// Whole-file `file.entropy` is not repeated here: the generic pass emits it
/// for every file before this extractor runs.
fn extract_pixel_stats(bytes: &[u8], values: &mut Values, metrics: &mut Metrics) {
    use png::Decoder;

    let mut skipped = |reason: &str| {
        tracing::debug!(target: "filefacts::png", stage = "pixel-stats", reason, "pixel statistics skipped");
        let mut limits = super::bounded::Limits::default();
        limits.push("pixel-decode", reason);
        limits.emit(values, value_key!("png.limits"));
    };
    let mut decoder = Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND);
    let mut reader = match decoder.read_info() {
        Ok(reader) => reader,
        Err(e) => return skipped(&format!("header did not decode: {e}")),
    };
    let info = reader.info();
    let width = info.width;
    let height = info.height;
    let bit_depth = info.bit_depth as usize;
    let channels: u32 = match reader.output_color_type().0 {
        png::ColorType::Grayscale | png::ColorType::Indexed => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
    };

    metrics.insert(metric!("image.width"), f64::from(width));
    metrics.insert(metric!("image.height"), f64::from(height));
    metrics.insert(metric!("image.channels"), f64::from(channels));

    let Some(buf_size) = reader
        .output_buffer_size()
        .filter(|&size| size <= image_stats::MAX_DECODE_BYTES)
    else {
        return skipped("decoded image larger than the decode cap");
    };
    let mut pixels = vec![0u8; buf_size];
    let output_info = match reader.next_frame(&mut pixels) {
        Ok(info) => info,
        Err(e) => return skipped(&format!("frame did not decode: {e}")),
    };
    let Some(pixels) = pixels.get(..output_info.buffer_size()) else {
        return skipped("frame larger than its buffer");
    };

    let (width, height, channels) = (sat_usize(width), sat_usize(height), sat_usize(channels));
    let raw_size = width
        .saturating_mul(height)
        .saturating_mul(channels)
        .saturating_mul((bit_depth / 8).max(1));
    let compression_ratio = if raw_size > 0 {
        bytes.len() as f64 / raw_size as f64
    } else {
        1.0
    };

    // PNG stores 16-bit samples big endian. Probe both byte lanes; image
    // statistics describe normalized 8-bit samples rather than alternating
    // high/low bytes or palette indices.
    let normalized;
    let pixels = if bit_depth == 16 {
        let low: Vec<u8> = pixels
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[_, low]| *low)
            .collect();
        normalized = pixels
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[high, _]| *high)
            .collect::<Vec<_>>();
        super::png_stego::extract(&low, width, height, channels, "u16-low", values, metrics);
        super::png_stego::extract(
            &normalized,
            width,
            height,
            channels,
            "u16-high",
            values,
            metrics,
        );
        normalized.as_slice()
    } else {
        super::png_stego::extract(pixels, width, height, channels, "u8", values, metrics);
        pixels
    };
    let pixel_entropy = entropy::shannon(pixels);
    metrics.insert(metric!("image.pixel_entropy"), pixel_entropy);
    metrics.insert(metric!("image.histogram_flatness"), pixel_entropy / 8.0);
    let density = image_stats::edge_density(pixels, width, height, channels);
    metrics.insert(metric!("image.edge_density"), f64::from(density));

    if channels >= 3 {
        let (r, g, b, a) = image_stats::channel_entropy(pixels, channels);
        metrics.insert(metric!("image.r_entropy"), r);
        metrics.insert(metric!("image.g_entropy"), g);
        metrics.insert(metric!("image.b_entropy"), b);
        metrics.insert(metric!("png.a_entropy"), a);
    } else {
        // A single-channel image reports its pixel entropy as
        // `r_entropy`, so a rule keyed on the red channel still applies.
        metrics.insert(metric!("image.r_entropy"), pixel_entropy);
        metrics.insert(metric!("image.g_entropy"), 0.0);
        metrics.insert(metric!("image.b_entropy"), 0.0);
        metrics.insert(metric!("png.a_entropy"), 0.0);
    }
    metrics.insert(metric!("png.compression_ratio"), compression_ratio);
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
            // C2PA Content Credentials, appendix A.2.2: a PNG manifest
            // store lives in caBX. Recognizing its carrier does not verify
            // the manifest or trust its claims; scan it as freeform above.
            | "caBX"
    )
}

/// Android's aapt writes three private chunks into every compiled nine-patch
/// (`*.9.png` inside an APK): `npTc` (the stretch/padding divs), `npOl`
/// (optical outline) and `npLb` (layout bounds). They stay in
/// `png.unknown_chunks` because they are outside the PNG standard, but a
/// chunk whose body is exactly the fixed aapt layout, with a valid CRC, is
/// structure rather than concealed space. The length check is what keeps
/// this from being a name-only exemption: a payload renamed `npTc` does not
/// fit `32 + 4 * (xDivs + yDivs + colors)`, and `npOl`/`npLb` are fixed-size
/// records (six and four 32-bit fields).
fn is_well_formed_aapt_chunk(ctype: &str, body: &[u8], crc: &[u8]) -> bool {
    let shape_ok = match ctype {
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
    };
    if !shape_ok {
        return false;
    }
    let Ok(crc) = <[u8; 4]>::try_from(crc) else {
        return false;
    };
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(ctype.as_bytes());
    hasher.update(body);
    hasher.finalize() == u32::from_be_bytes(crc)
}

/// Parse the keyword + value out of any PNG text chunk variant.
/// All three (`tEXt`, `zTXt`, `iTXt`) start with a NUL-terminated
/// keyword; what follows differs. We surface the keyword always,
/// the text value only when it's uncompressed UTF-8.
fn parse_text_chunk<'a>(ctype: &str, body: &'a [u8]) -> Option<(&'a str, String)> {
    let kw_end = body.iter().position(|&b| b == 0)?;
    let key = std::str::from_utf8(body.get(..kw_end)?).ok()?;
    let value = match ctype {
        "tEXt" => std::str::from_utf8(body.get(kw_end + 1..)?)
            .ok()?
            .to_string(),
        "zTXt" => String::new(), // zlib payload — decoded lazily later
        "iTXt" => {
            // `keyword\0 cflag(1) cmethod(1) language\0 translated_kw\0 text`.
            let cflag = *body.get(kw_end + 1)?;
            let after_meta = kw_end + 3;
            let rel_lang = body.get(after_meta..)?.iter().position(|&b| b == 0)?;
            let lang_end = after_meta + rel_lang;
            let trans_start = lang_end + 1;
            let rel_trans = body.get(trans_start..)?.iter().position(|&b| b == 0)?;
            let trans_end = trans_start + rel_trans;
            if cflag == 0 {
                std::str::from_utf8(body.get(trans_end + 1..)?)
                    .ok()?
                    .to_string()
            } else {
                String::new()
            }
        }
        _ => return None,
    };
    Some((key, value))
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
