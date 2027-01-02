//! JPEG extractor.
//!
//! Walks the marker segment stream, then decodes the image (within a cap) for
//! the `image.*` statistics shared with PNG. Presence is signalled through the
//! `jpeg.features[]` array, never a `has_*` bool.
//!
//! Values:
//!
//! - `jpeg.frame.{process, precision, width, height, components,
//!   subsampling}` from the first start-of-frame header.
//! - `jpeg.exif.{make, model, software, datetime, datetime_original, artist,
//!   copyright, description, user_comment}`.
//! - `jpeg.comment`, the last COM segment's text, and `jpeg.comments[]`, all
//!   of them in order when there are several. Text that is not UTF-8 is read
//!   as Latin-1.
//! - `jpeg.adobe.color_transform`, the APP14 color-transform byte.
//! - `jpeg.features[]`: `exif`, `gps`, `icc`, `iptc`, `photoshop_irb`, `xmp`,
//!   `c2pa` (a manifest store saying where the image came from, not verified),
//!   `mpf` (a multi-picture index, as phones write before the pictures they
//!   append), `jfif_thumbnail`, `concatenated_jpegs`, `missing_eoi`,
//!   `custom_quantization`, `short_comment_length`,
//!   `encoded_metadata_segment`.
//! - `jpeg.limits[]`: what was not measured, and why.
//!
//! Metrics, sizes being payload bytes without marker and length:
//!
//! - `jpeg.{segment_count, app_segment_count, com_count, dqt_count,
//!   dht_count, scan_count}` count segments, and `jpeg.soi_count` start-of-image
//!   markers, one for each complete image after the first included.
//! - `jpeg.app_bytes` totals the APPn segments, `jpeg.app1_bytes` the APP1
//!   ones whatever they hold; `jpeg.{exif_bytes, xmp_bytes, icc_bytes,
//!   iptc_bytes, c2pa_bytes}` total each kind of metadata by itself.
//! - `jpeg.{maker_note_bytes, thumbnail_bytes}` are declared inside the EXIF
//!   block.
//! - `jpeg.scan_bytes` is the entropy-coded image data, and
//!   `jpeg.bits_per_pixel` the same per pixel of the frame.
//! - `jpeg.quality` is the libjpeg quality setting whose luminance table is
//!   closest to the file's; `custom_quantization` marks an inexact match.
//! - `jpeg.trailing_bytes` is everything after the first end of image;
//!   `jpeg.{appended_image_count, appended_image_bytes}` is the part of it
//!   that is complete JPEG images.

mod segments;

use crate::formats::carrier::{self, Coverage};
use crate::metric;
use crate::value_key;
use serde_json::{Value as JsonValue, json};
use std::io::{Cursor, Read};

use crate::formats::bounded::Limits;
use crate::formats::common::{
    XorScan, extract_binary_strings, is_c2pa_store, put_str, utf8_or_latin1,
};
use crate::formats::exif::Exif;
use crate::formats::image_stats;
use crate::output::{Metrics, Strings, Values};
use segments::{EOI, Fault, SOS, Segments};

/// Comments listed in `jpeg.comments`; past this they are still counted.
const MAX_LISTED_COMMENTS: usize = 256;

pub(super) fn extract(
    bytes: &[u8],
    values: &mut Values,
    strings: &mut Strings,
    metrics: &mut Metrics,
) {
    extract_binary_strings(bytes, strings, XorScan::No);
    let bytes = carrier::without_firefox_cache_metadata(bytes, values);

    if !bytes.starts_with(&[0xFF, 0xD8]) {
        carrier::emit(bytes, &Coverage::unrecognized(), values, metrics);
        return;
    }

    let mut coverage = Coverage::new("jpeg", 2);
    let mut state = JpegState {
        soi_count: 1,
        ..JpegState::default()
    };
    let mut eoi_pos: Option<usize> = None;
    // The image is claimed in the stretches between gaps: bytes no segment
    // covers are skipped by decoders, which makes them concealed space.
    let mut claimed_to = 2usize;

    for segment in Segments::new(bytes, 2) {
        state.segment_count += 1;
        if !segment.gap.is_empty() {
            coverage.claim(claimed_to as u64, segment.gap.start as u64);
            claimed_to = segment.gap.end;
        }
        match segment.fault {
            Some(Fault::ShortLength) => {
                coverage.problem("JPEG segment length shorter than length field");
                if segment.marker == 0xFE {
                    state.flag("short_comment_length");
                }
                break;
            }
            Some(Fault::Truncated) => break,
            None => {}
        }
        match segment.marker {
            0xD8 => state.soi_count += 1,
            EOI => eoi_pos = Some(segment.end),
            SOS => {
                state.scan_count = state.scan_count.saturating_add(1);
                state.scan_bytes += segment.scan_len as u64;
            }
            marker => {
                state.read_segment(marker, segment.body);
                // The metadata segments are recorded as windows into the
                // image span claimed around them.
                if marker == 0xFE || (0xE0..=0xEF).contains(&marker) {
                    coverage.claim_freeform(segment.start as u64, segment.end as u64);
                }
            }
        }
    }

    // A decoder stops at EOI, so that is where the file logically ends.
    // Without one, where the image stops is unknown. Claim to EOF rather than
    // reporting the remainder as concealed: a boundary that could not be
    // established is not evidence of something hidden past it.
    let image_end = eoi_pos.unwrap_or(bytes.len());
    coverage.claim(claimed_to as u64, image_end as u64);
    carrier::emit(bytes, &coverage, values, metrics);

    let (appended_count, appended_bytes) = appended_images(bytes, image_end);
    state.soi_count = state.soi_count.saturating_add(appended_count);
    if state.soi_count > 1 {
        state.flag("concatenated_jpegs");
    }
    if eoi_pos.is_none() {
        state.flag("missing_eoi");
    }
    metrics.insert(
        metric!("jpeg.appended_image_count"),
        f64::from(appended_count),
    );
    metrics.insert(metric!("jpeg.appended_image_bytes"), appended_bytes as f64);
    metrics.insert(
        metric!("jpeg.trailing_bytes"),
        bytes.len().saturating_sub(image_end) as f64,
    );

    let mut limits = Limits::default();
    let scans = state.scan_count;
    let adobe = state.adobe_color_transform.is_some();
    state.emit(values, metrics, &mut limits);
    // Best-effort pixel-statistic pass. A JPEG with a weird color space or a
    // truncated bitstream still gets the structural facts above.
    if let Err(reason) = extract_pixel_stats(bytes, scans, eoi_pos.is_some(), adobe, metrics) {
        limits.push("pixel-decode", reason);
    }
    limits.emit(values, value_key!("jpeg.limits"));
}

/// The complete JPEG images after offset `from`: how many, and their total
/// length. An image is complete when it holds a scan and ends in an EOI, so
/// stray marker bytes in other data do not count. One pass: the search
/// resumes where the last walk stopped.
fn appended_images(bytes: &[u8], from: usize) -> (u32, u64) {
    let (mut count, mut total) = (0u32, 0u64);
    let mut at = from;
    while let Some(found) = bytes
        .get(at..)
        .and_then(|rest| memchr::memmem::find(rest, b"\xff\xd8\xff"))
    {
        let start = at + found;
        let mut segments = Segments::new(bytes, start + 2);
        let mut scanned = false;
        let end = segments.by_ref().find_map(|segment| {
            scanned |= segment.marker == SOS;
            (segment.marker == EOI).then_some(segment.end)
        });
        if let Some(end) = end.filter(|_| scanned) {
            count = count.saturating_add(1);
            total += (end - start) as u64;
        }
        at = segments.position().max(start + 2);
    }
    (count, total)
}

/// Scans past which the pixel pass is skipped. The decoder walks every
/// block of the image once per scan, and a progressive scan can cover all of
/// them with a few bytes of end-of-band runs, so a small file of thousands of
/// scans over a large image could take minutes. Encoders write about a dozen.
const MAX_DECODE_SCANS: u32 = 100;

/// Decode the JPEG (cap-protected) and emit its dimensions and the
/// `image.*` pixel statistics, or say why there are none.
/// Whole-file `file.entropy` is not repeated here: the generic pass emits it
/// for every file before this extractor runs. `scans` is the segment walk's
/// count of start-of-scan markers; past [`MAX_DECODE_SCANS`] only the header
/// facts are emitted. `ends` says whether the walk reached an EOI, and `adobe`
/// whether it met an Adobe APP14 segment.
fn extract_pixel_stats(
    bytes: &[u8],
    scans: u32,
    ends: bool,
    adobe: bool,
    metrics: &mut Metrics,
) -> Result<(), String> {
    use jpeg_decoder::{Decoder, PixelFormat};

    // Viewers show an image whose end marker is missing; the decoder needs
    // one to finish.
    let eoi: &[u8] = if ends { &[] } else { &[0xFF, EOI] };
    let mut decoder = Decoder::new(Cursor::new(bytes).chain(eoi));
    decoder
        .read_info()
        .map_err(|e| format!("header did not decode: {e}"))?;
    let info = decoder.info().ok_or("no frame header")?;
    let width = usize::from(info.width);
    let height = usize::from(info.height);
    let channels: u8 = match info.pixel_format {
        PixelFormat::L8 | PixelFormat::L16 => 1,
        PixelFormat::RGB24 => 3,
        PixelFormat::CMYK32 => 4,
    };
    metrics.insert(metric!("image.width"), f64::from(info.width));
    metrics.insert(metric!("image.height"), f64::from(info.height));
    metrics.insert(metric!("image.channels"), f64::from(channels));

    let predicted = width
        .saturating_mul(height)
        .saturating_mul(info.pixel_format.pixel_bytes());
    if predicted > image_stats::MAX_DECODE_BYTES {
        return Err("decoded image larger than the decode cap".to_string());
    }
    if scans > MAX_DECODE_SCANS {
        return Err("more scans than the decode cap".to_string());
    }
    let samples = decoder
        .decode()
        .map_err(|e| format!("image did not decode: {e}"))?;
    let (pixels, channels) = match info.pixel_format {
        PixelFormat::CMYK32 => (cmyk_to_rgb(&samples, adobe), 3),
        format => (eight_bit_samples(samples, format), usize::from(channels)),
    };
    image_stats::emit(&pixels, width, height, channels, metrics);
    Ok(())
}

/// CMYK samples as the RGB a viewer shows, ignoring any ICC profile. The
/// decoder inverts what the file stores. Adobe's files store ink inverted, so
/// theirs arrive as ink coverage; other files arrive as its complement.
fn cmyk_to_rgb(cmyk: &[u8], adobe: bool) -> Vec<u8> {
    cmyk.as_chunks::<4>()
        .0
        .iter()
        .flat_map(|&[c, m, y, k]| {
            [c, m, y].map(|ink| {
                let paper = |v: u8| u16::from(if adobe { 255 - v } else { v });
                u8::try_from(paper(ink) * paper(k) / 255).unwrap_or(u8::MAX)
            })
        })
        .collect()
}

/// The decoded samples as one byte each, the unit every statistic counts in.
/// A 16-bit sample (lossless and 12-bit images, in native byte order)
/// contributes its high byte.
fn eight_bit_samples(decoded: Vec<u8>, format: jpeg_decoder::PixelFormat) -> Vec<u8> {
    match format {
        jpeg_decoder::PixelFormat::L16 => decoded
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_ne_bytes(pair).to_be_bytes()[0])
            .collect(),
        _ => decoded,
    }
}

#[derive(Default)]
struct JpegState {
    segment_count: u32,
    /// Start-of-scan markers seen by the segment walk.
    scan_count: u32,
    scan_bytes: u64,
    app_segment_count: u32,
    app_bytes: u64,
    com_count: u32,
    dqt_count: u32,
    dht_count: u32,
    soi_count: u32,
    comment_bytes: u64,
    app1_bytes: u64,
    exif_bytes: u64,
    xmp_bytes: u64,
    icc_bytes: u64,
    iptc_bytes: u64,
    c2pa_bytes: u64,
    /// The box instance number the C2PA store's segments share.
    c2pa_box: Option<[u8; 2]>,
    restart_interval: u16,
    frame: Option<Frame>,
    quality: Option<u8>,
    /// Present once an APP1 segment opens with the EXIF header, whether or
    /// not its TIFF block yields any field.
    exif: Option<Exif>,
    comments: Vec<String>,
    /// The comment that [`MAX_LISTED_COMMENTS`] no longer lists.
    last_comment: Option<String>,
    adobe_color_transform: Option<u8>,
    features: Vec<&'static str>,
}

/// The first start-of-frame header.
struct Frame {
    process: &'static str,
    precision: u8,
    width: u16,
    height: u16,
    components: u8,
    subsampling: Option<String>,
}

impl Frame {
    /// Read a SOFn body: precision, height, width, then three bytes per
    /// component of which the second holds its sampling factors.
    fn parse(marker: u8, body: &[u8]) -> Option<Self> {
        let (&[precision, h0, h1, w0, w1, components], rest) = body.split_first_chunk::<6>()?;
        let sampling: Vec<(u8, u8)> = rest
            .as_chunks::<3>()
            .0
            .iter()
            .take(usize::from(components))
            .map(|&[_, factors, _]| (factors >> 4, factors & 0x0F))
            .collect();
        Some(Self {
            process: match marker {
                0xC0 => "baseline",
                0xC1 => "extended",
                0xC2 => "progressive",
                0xC3 => "lossless",
                0xC9 => "extended_arithmetic",
                0xCA => "progressive_arithmetic",
                0xCB => "lossless_arithmetic",
                _ => "hierarchical",
            },
            precision,
            width: u16::from_be_bytes([w0, w1]),
            height: u16::from_be_bytes([h0, h1]),
            components,
            subsampling: subsampling(&sampling),
        })
    }
}

/// The J:a:b name of a three-component frame's chroma subsampling, or the
/// bare `HxV` factors of a combination that has none.
fn subsampling(sampling: &[(u8, u8)]) -> Option<String> {
    let &[(yh, yv), cb, cr] = sampling else {
        return None;
    };
    let name = match (yh.checked_div(cb.0)?, yv.checked_div(cb.1)?) {
        _ if cb != cr || yh % cb.0 != 0 || yv % cb.1 != 0 => None,
        (1, 1) => Some("4:4:4"),
        (2, 1) => Some("4:2:2"),
        (2, 2) => Some("4:2:0"),
        (1, 2) => Some("4:4:0"),
        (4, 1) => Some("4:1:1"),
        (4, 2) => Some("4:1:0"),
        _ => None,
    };
    Some(name.map_or_else(
        || {
            let factors: Vec<String> = sampling.iter().map(|(h, v)| format!("{h}x{v}")).collect();
            factors.join(",")
        },
        str::to_string,
    ))
}

/// The luminance quantization table of ITU-T T.81 Annex K in zigzag order,
/// which libjpeg and most encoders scale by their quality setting.
const LUMINANCE: [u16; 64] = [
    16, 11, 12, 14, 12, 10, 16, 14, 13, 14, 18, 17, 16, 19, 24, 40, 26, 24, 22, 22, 24, 49, 35, 37,
    29, 40, 58, 51, 61, 60, 57, 51, 56, 55, 64, 72, 92, 78, 64, 68, 87, 69, 55, 56, 80, 109, 81,
    87, 95, 98, 103, 104, 103, 62, 77, 113, 121, 112, 100, 120, 92, 101, 103, 99,
];

/// The libjpeg quality (1 to 100) whose luminance table is closest to
/// `table`, and whether it is that table exactly.
fn closest_quality(table: &[u16; 64]) -> (u8, bool) {
    let distance = |quality: u8| -> u32 {
        let q = u32::from(quality);
        let scale = if q < 50 { 5000 / q } else { 200 - 2 * q };
        LUMINANCE
            .iter()
            .zip(table)
            .map(|(&base, &actual)| {
                let step = ((u32::from(base) * scale + 50) / 100).clamp(1, 255);
                step.abs_diff(u32::from(actual))
            })
            .sum()
    };
    let (distance, quality) = (1..=100)
        .map(|quality| (distance(quality), quality))
        .min()
        .unwrap_or((u32::MAX, 1));
    (quality, distance == 0)
}

/// Quantization table 0 of a DQT body, which may define several tables in a
/// row, each of 8- or 16-bit steps.
fn luminance_table(mut body: &[u8]) -> Option<[u16; 64]> {
    while let Some((&spec, rest)) = body.split_first() {
        let mut table = [0u16; 64];
        let (wide, id) = (spec >> 4 != 0, spec & 0x0F);
        let rest = if wide {
            let (steps, rest) = rest.split_first_chunk::<128>()?;
            for (to, &step) in table.iter_mut().zip(steps.as_chunks::<2>().0) {
                *to = u16::from_be_bytes(step);
            }
            rest
        } else {
            let (steps, rest) = rest.split_first_chunk::<64>()?;
            for (to, &step) in table.iter_mut().zip(steps) {
                *to = u16::from(step);
            }
            rest
        };
        if id == 0 {
            return Some(table);
        }
        body = rest;
    }
    None
}

/// Total size of the IPTC records (resource 0x0404) in a Photoshop image
/// resource block: `8BIM`, a two-byte id, a Pascal string and a sized body,
/// the last two padded to an even length.
fn iptc_len(mut block: &[u8]) -> u64 {
    let mut total = 0;
    while let Some(rest) = block.strip_prefix(b"8BIM") {
        let Some((&[id0, id1, name_len], rest)) = rest.split_first_chunk::<3>() else {
            break;
        };
        // The name's length byte counts towards its even padding.
        let name = (usize::from(name_len) + 1).next_multiple_of(2) - 1;
        let Some((&size, rest)) = rest.get(name..).and_then(<[u8]>::split_first_chunk::<4>) else {
            break;
        };
        let size = crate::bytes::sat_usize(u32::from_be_bytes(size));
        let Some(body) = rest.get(..size) else {
            break;
        };
        if [id0, id1] == [0x04, 0x04] {
            total += body.len() as u64;
        }
        block = rest.get(size.next_multiple_of(2)..).unwrap_or_default();
    }
    total
}

impl JpegState {
    /// Add `feature` to the feature list, once.
    fn flag(&mut self, feature: &'static str) {
        if !self.features.contains(&feature) {
            self.features.push(feature);
        }
    }

    /// Take in one segment that has a payload, scans excepted.
    fn read_segment(&mut self, marker: u8, body: &[u8]) {
        let len = body.len() as u64;
        match marker {
            0xFE => {
                self.com_count += 1;
                self.comment_bytes += len;
                let text = utf8_or_latin1(body);
                let text = text.trim_end_matches(|c: char| c == '\0' || c.is_whitespace());
                if !text.is_empty() {
                    if self.comments.len() < MAX_LISTED_COMMENTS {
                        self.comments.push(text.to_string());
                    } else {
                        self.last_comment = Some(text.to_string());
                    }
                }
            }
            0xE0..=0xEF => {
                self.app_segment_count += 1;
                self.app_bytes += len;
                self.read_app(marker, body);
            }
            0xDB => {
                self.dqt_count += 1;
                if self.quality.is_none()
                    && let Some(table) = luminance_table(body)
                {
                    let (quality, exact) = closest_quality(&table);
                    self.quality = Some(quality);
                    if !exact {
                        self.flag("custom_quantization");
                    }
                }
            }
            0xC4 => self.dht_count += 1,
            0xDD => {
                if let Some(&interval) = body.first_chunk::<2>() {
                    self.restart_interval = u16::from_be_bytes(interval);
                }
            }
            // SOFn, without the DHT, JPG and DAC markers among them.
            0xC0..=0xCF if !matches!(marker, 0xC8 | 0xCC) && self.frame.is_none() => {
                self.frame = Frame::parse(marker, body);
            }
            _ => {}
        }
        if (marker == 0xFE || (0xE0..=0xEF).contains(&marker))
            && body.len() >= 16_384
            && !(marker == 0xE1 && memchr::memmem::find(body, b"xmpGImg:image").is_some())
            && carrier::max_printable_token_len(body) >= 16_384
        {
            self.flag("encoded_metadata_segment");
        }
    }

    fn read_app(&mut self, marker: u8, body: &[u8]) {
        let len = body.len() as u64;
        match marker {
            // Bytes 12 and 13 are the thumbnail width and height.
            0xE0 if body.starts_with(b"JFIF\0")
                && matches!(body.get(12..14), Some(&[w, h]) if w != 0 && h != 0) =>
            {
                self.flag("jfif_thumbnail");
            }
            0xE1 => {
                self.app1_bytes += len;
                if let Some(tiff) = body.strip_prefix(b"Exif\0\0") {
                    self.exif_bytes += len;
                    self.exif.get_or_insert_default().read(tiff);
                } else if memchr::memmem::find(body, b"http://ns.adobe.com/xap/1.0/").is_some() {
                    self.xmp_bytes += len;
                    self.flag("xmp");
                } else if body.starts_with(b"http://ns.adobe.com/xmp/extension/\0") {
                    // The overflow of a packet too long for one segment.
                    self.xmp_bytes += len;
                }
            }
            0xE2 if body.starts_with(b"MPF\0") => self.flag("mpf"),
            0xE2 => {
                // Each part of a profile follows its number and their count.
                if let Some(part) = body
                    .strip_prefix(b"ICC_PROFILE\0")
                    .and_then(|rest| rest.get(2..))
                {
                    self.icc_bytes += part.len() as u64;
                    // A profile opens with a 128-byte header; this much of it
                    // is enough to recognize one.
                    if part.len() >= 84 {
                        self.flag("icc");
                    }
                }
            }
            // JUMBF boxes: `JP`, the number of the box this is a part of, the
            // part's own number in four bytes, then the box, whose header
            // every part repeats.
            0xEB => {
                if let Some((&[b'J', b'P', n0, n1, ..], jumbf)) = body.split_first_chunk::<8>() {
                    if is_c2pa_store(jumbf) {
                        self.flag("c2pa");
                        self.c2pa_box = Some([n0, n1]);
                    }
                    if self.c2pa_box == Some([n0, n1]) {
                        self.c2pa_bytes += len;
                    }
                }
            }
            0xED => {
                if let Some(block) = body.strip_prefix(b"Photoshop 3.0\0") {
                    self.flag("photoshop_irb");
                    let iptc = iptc_len(block);
                    if iptc > 0 {
                        self.flag("iptc");
                    }
                    self.iptc_bytes += iptc;
                }
            }
            // A short APP14 records nothing, exactly as the catch-all arm would.
            0xEE if body.starts_with(b"Adobe\0") => {
                if let Some(&transform) = body.get(11) {
                    self.adobe_color_transform = Some(transform);
                }
            }
            _ => {}
        }
    }

    /// Write every structural fact the walk collected.
    fn emit(mut self, values: &mut Values, metrics: &mut Metrics, limits: &mut Limits) {
        let (mut maker_note_bytes, mut thumbnail_bytes) = (0, 0);
        if let Some(exif) = self.exif.take() {
            (maker_note_bytes, thumbnail_bytes) = (exif.maker_note_bytes, exif.thumbnail_bytes);
            if exif.gps {
                self.flag("gps");
            }
            let fields = exif.into_fields();
            if !fields.is_empty() {
                values.insert_key(value_key!("jpeg.exif"), JsonValue::Object(fields));
            }
            self.features.insert(0, "exif");
        }
        if self.last_comment.is_some() {
            limits.push(
                "comment-list",
                format!("jpeg.comments lists the first {MAX_LISTED_COMMENTS} comments"),
            );
        }
        if let Some(last) = self.last_comment.or_else(|| self.comments.last().cloned()) {
            put_str(values, value_key!("jpeg.comment"), last);
        }
        if self.comments.len() > 1 {
            values.insert_key(value_key!("jpeg.comments"), JsonValue::from(self.comments));
        }
        if let Some(transform) = self.adobe_color_transform {
            values.insert_key(value_key!("jpeg.adobe.color_transform"), json!(transform));
        }
        if let Some(frame) = self.frame {
            let pixels = u64::from(frame.width) * u64::from(frame.height);
            metrics.insert(metric!("image.width"), f64::from(frame.width));
            metrics.insert(metric!("image.height"), f64::from(frame.height));
            metrics.insert(metric!("image.channels"), f64::from(frame.components));
            metrics.insert(metric!("image.bit_depth"), f64::from(frame.precision));
            if pixels > 0 {
                metrics.insert(
                    metric!("jpeg.bits_per_pixel"),
                    self.scan_bytes as f64 * 8.0 / pixels as f64,
                );
            }
            let mut fields = json!({
                "process": frame.process,
                "precision": frame.precision,
                "width": frame.width,
                "height": frame.height,
                "components": frame.components,
            });
            if let (Some(fields), Some(name)) = (fields.as_object_mut(), frame.subsampling) {
                fields.insert("subsampling".into(), JsonValue::String(name));
            }
            values.insert_key(value_key!("jpeg.frame"), fields);
        }
        if !self.features.is_empty() {
            values.insert_key(value_key!("jpeg.features"), JsonValue::from(self.features));
        }
        if let Some(quality) = self.quality {
            metrics.insert(metric!("jpeg.quality"), f64::from(quality));
        }
        for (key, count) in [
            (metric!("jpeg.segment_count"), self.segment_count),
            (metric!("jpeg.app_segment_count"), self.app_segment_count),
            (metric!("jpeg.com_count"), self.com_count),
            (metric!("jpeg.dqt_count"), self.dqt_count),
            (metric!("jpeg.dht_count"), self.dht_count),
            (metric!("jpeg.soi_count"), self.soi_count),
            (metric!("jpeg.scan_count"), self.scan_count),
            (
                metric!("jpeg.restart_interval"),
                u32::from(self.restart_interval),
            ),
        ] {
            metrics.insert(key, f64::from(count));
        }
        for (key, size) in [
            (metric!("jpeg.app_bytes"), self.app_bytes),
            (metric!("jpeg.comment_bytes"), self.comment_bytes),
            (metric!("jpeg.app1_bytes"), self.app1_bytes),
            (metric!("jpeg.exif_bytes"), self.exif_bytes),
            (metric!("jpeg.xmp_bytes"), self.xmp_bytes),
            (metric!("jpeg.icc_bytes"), self.icc_bytes),
            (metric!("jpeg.iptc_bytes"), self.iptc_bytes),
            (metric!("jpeg.c2pa_bytes"), self.c2pa_bytes),
            (metric!("jpeg.maker_note_bytes"), maker_note_bytes),
            (metric!("jpeg.thumbnail_bytes"), thumbnail_bytes),
            (metric!("jpeg.scan_bytes"), self.scan_bytes),
        ] {
            metrics.insert(key, size as f64);
        }
    }
}

#[cfg(test)]
mod tests;
