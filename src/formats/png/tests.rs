use super::*;
use crate::scan::entropy;

fn build_png(chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(SIGNATURE);
    for (ctype, body) in chunks {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(*ctype);
        out.extend_from_slice(body);
        let mut crc = crc32fast::Hasher::new();
        crc.update(*ctype);
        crc.update(body);
        out.extend_from_slice(&crc.finalize().to_be_bytes());
    }
    out
}

fn run(bytes: &[u8]) -> (Values, Metrics) {
    let mut v = Values::new();
    let mut s = Strings::default();
    let mut m = Metrics::new();
    extract(bytes, &mut v, &mut s, &mut m);
    (v, m)
}

#[test]
fn parses_ihdr_dimensions() {
    let ihdr: Vec<u8> = vec![
        0, 0, 0, 100, // width=100
        0, 0, 0, 50, // height=50
        8,  // bit_depth
        2,  // color_type=truecolor
        0, 0, 1, // compression, filter, interlace=adam7
    ];
    let png = build_png(&[(b"IHDR", &ihdr), (b"IEND", &[])]);
    let (v, _) = run(&png);
    let dim = v.get("png.dimensions").and_then(|x| x.as_object()).unwrap();
    assert_eq!(dim.get("width").and_then(|x| x.as_u64()), Some(100));
    assert_eq!(dim.get("height").and_then(|x| x.as_u64()), Some(50));
    assert_eq!(
        dim.get("color_type").and_then(|x| x.as_str()),
        Some("truecolor")
    );
    assert_eq!(dim.get("interlace").and_then(|x| x.as_str()), Some("adam7"));
}

#[test]
fn extracts_text_chunk() {
    let text = b"Software\0Adobe Photoshop";
    let png = build_png(&[(b"tEXt", text), (b"IEND", &[])]);
    let (v, _) = run(&png);
    assert_eq!(
        v.get("png.text.software").and_then(|x| x.as_str()),
        Some("Adobe Photoshop")
    );
}

#[test]
fn flags_apng_and_icc() {
    let png = build_png(&[
        (b"iCCP", b"sRGB\0\0xxx"),
        (b"acTL", &[0; 8]),
        (b"IEND", &[]),
    ]);
    let (v, _) = run(&png);
    let feats = v.get("png.features").and_then(|x| x.as_array()).unwrap();
    let names: Vec<&str> = feats.iter().filter_map(|x| x.as_str()).collect();
    assert!(names.contains(&"icc"));
    assert!(names.contains(&"apng"));
    assert_eq!(
        v.get("png.icc_profile_name").and_then(|x| x.as_str()),
        Some("sRGB")
    );
}

#[test]
fn c2pa_chunk_is_claimed_metadata_not_an_interior_hole() {
    let mut manifest = b"\0\0\0\x14jumbc2pa metadata".to_vec();
    manifest.resize(4096, b' ');
    let png = build_png(&[(b"caBX", &manifest), (b"IEND", &[])]);
    let (v, m) = run(&png);
    assert_eq!(m.get("png.unknown_chunk_count"), Some(0.0));
    assert!(v.get("png.unknown_chunks").is_none());
    assert_eq!(m.get("media.gap_bytes"), Some(0.0));
    assert_eq!(m.get("media.hidden_bytes"), Some(0.0));
    assert!(v.get("media.hidden_content_kinds").is_none());
    assert!(
        v.get("png.chunks")
            .unwrap()
            .as_array()
            .unwrap()
            .contains(&json!("caBX"))
    );
}

#[test]
fn c2pa_chunk_does_not_hide_an_embedded_executable() {
    let mut payload = vec![0; 512];
    payload[..2].copy_from_slice(b"MZ");
    payload[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    payload[0x40..0x44].copy_from_slice(b"PE\0\0");
    let png = build_png(&[(b"caBX", &payload), (b"IEND", &[])]);
    let (v, m) = run(&png);
    assert_eq!(m.get("media.gap_bytes"), Some(0.0));
    assert!(
        v.get("media.hidden_content_kinds")
            .unwrap()
            .as_array()
            .unwrap()
            .contains(&json!("pe"))
    );
}

#[test]
fn c2pa_chunk_does_not_claim_neighboring_unknown_chunks_or_trailers() {
    let hidden = vec![b'X'; 1024];
    let mut png = build_png(&[(b"caBX", b"provenance"), (b"sTeG", &hidden), (b"IEND", &[])]);
    png.extend_from_slice(&hidden);
    let (v, m) = run(&png);
    assert_eq!(m.get("png.unknown_chunk_count"), Some(1.0));
    assert_eq!(v.get("png.unknown_chunks"), Some(&json!(["sTeG"])));
    assert!(m.get("media.gap_bytes").unwrap() >= 1024.0);
    assert!(m.get("media.trailing_bytes").unwrap() >= 1000.0);
}

fn ninepatch_body(x: u8, y: u8, colors: u8) -> Vec<u8> {
    let mut body = vec![0u8; 32 + 4 * (x as usize + y as usize + colors as usize)];
    body[0] = 1;
    body[1] = x;
    body[2] = y;
    body[3] = colors;
    body
}

#[test]
fn aapt_ninepatch_chunks_are_claimed_structure() {
    let np_tc = ninepatch_body(2, 2, 9);
    let png = build_png(&[
        (b"npOl", &[0u8; 24]),
        (b"npTc", &np_tc),
        (b"npLb", &[0u8; 16]),
        (b"IEND", &[]),
    ]);
    let (v, m) = run(&png);
    // Still reported as non-standard chunk types...
    assert_eq!(m.get("png.unknown_chunk_count"), Some(3.0));
    assert!(v.get("png.unknown_chunks").is_some());
    // ...but not as unaccounted-for bytes.
    assert_eq!(m.get("media.gap_bytes"), Some(0.0));
    assert_eq!(m.get("media.hidden_bytes"), Some(0.0));
}

#[test]
fn payload_named_nptc_is_still_a_hole() {
    // Right name, wrong shape: counts claim 13 entries but the body is 1 KiB.
    let mut body = ninepatch_body(2, 2, 9);
    body.resize(1024, b'X');
    let png = build_png(&[(b"npTc", &body), (b"IEND", &[])]);
    let (_, m) = run(&png);
    assert!(m.get("media.gap_bytes").unwrap() >= 1024.0);
}

#[test]
fn nptc_with_bad_crc_is_still_a_hole() {
    let body = ninepatch_body(2, 2, 9);
    let mut png = build_png(&[(b"npTc", &body), (b"IEND", &[])]);
    // Flip one CRC byte of the npTc chunk (8 sig + 8 header + body).
    let crc_at = 8 + 8 + body.len();
    png[crc_at] ^= 0xff;
    let (_, m) = run(&png);
    assert!(m.get("media.gap_bytes").unwrap() >= body.len() as f64);
}

#[test]
fn detects_unknown_chunks() {
    let png = build_png(&[(b"sTeG", b"hidden"), (b"IEND", &[])]);
    let (v, _) = run(&png);
    let unk = v
        .get("png.unknown_chunks")
        .and_then(|x| x.as_array())
        .unwrap();
    assert_eq!(unk.len(), 1);
    assert_eq!(unk[0].as_str(), Some("sTeG"));
}

/// A file of many distinct non-standard chunk types: every type is
/// counted, and the listings are capped and say so.
#[test]
fn many_distinct_unknown_chunks_are_listed_up_to_caps() {
    let types: Vec<[u8; 4]> = (0..20_000_u32)
        .map(|n| {
            let letter = |k: u32| b'a' + (k % 26) as u8;
            [b'q', letter(n / 676), letter(n / 26), letter(n)]
        })
        .collect();
    let chunks: Vec<(&[u8; 4], &[u8])> = types.iter().map(|t| (t, &[][..])).collect();
    let png = build_png(&chunks);
    let (v, m) = run(&png);
    assert_eq!(m.get("png.chunk_count"), Some(20_000.0));
    assert_eq!(m.get("png.unknown_chunk_count"), Some(20_000.0));
    let unknown = v
        .get("png.unknown_chunks")
        .and_then(|x| x.as_array())
        .unwrap();
    assert_eq!(unknown.len(), MAX_LISTED_UNKNOWN);
    let listed = v.get("png.chunks").and_then(|x| x.as_array()).unwrap();
    assert_eq!(listed.len(), MAX_LISTED_CHUNKS);
    let limits = v.get("png.limits").and_then(|x| x.as_array()).unwrap();
    assert_eq!(limits[0]["stage"].as_str(), Some("chunk-list"));
}

/// Repeats of one unknown type list it once.
#[test]
fn repeated_unknown_chunk_type_is_listed_once() {
    let chunks: Vec<(&[u8; 4], &[u8])> = (0..1000).map(|_| (b"sTeG", &[][..])).collect();
    let (v, m) = run(&build_png(&chunks));
    let unknown = v
        .get("png.unknown_chunks")
        .and_then(|x| x.as_array())
        .unwrap();
    assert_eq!(unknown.len(), 1);
    assert_eq!(m.get("png.unknown_chunk_count"), Some(1000.0));
    assert!(
        !v.get("png.limits")
            .and_then(JsonValue::as_array)
            .into_iter()
            .flatten()
            .any(|limit| limit.get("stage").and_then(JsonValue::as_str) == Some("chunk-list"))
    );
}

#[test]
fn detects_trailing_bytes() {
    let mut png = build_png(&[(b"IEND", &[])]);
    png.extend_from_slice(b"stowaway data");
    let (v, m) = run(&png);
    let feats = v.get("png.features").and_then(|x| x.as_array()).unwrap();
    let names: Vec<&str> = feats.iter().filter_map(|x| x.as_str()).collect();
    assert!(names.contains(&"trailing_data"));
    assert!(m.get("png.trailing_bytes").unwrap() > 0.0);
}

#[test]
fn no_signature_is_silent() {
    let (v, _) = run(b"not a png");
    assert!(v.get("png.dimensions").is_none());
}

#[test]
fn truncated_chunk_length_doesnt_crash() {
    // Signature plus a length that overruns the buffer.
    let mut png = Vec::new();
    png.extend_from_slice(SIGNATURE);
    png.extend_from_slice(&999_999u32.to_be_bytes());
    png.extend_from_slice(b"IDAT");
    let (v, _) = run(&png);
    // Should not panic; no IHDR was emitted.
    assert!(v.get("png.dimensions").is_none());
}

#[test]
fn empty_input_is_silent() {
    let (v, _) = run(&[]);
    assert!(v.get("png.dimensions").is_none());
}

#[test]
fn chunk_metrics_count_correctly() {
    let ihdr: Vec<u8> = vec![0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0];
    let png = build_png(&[
        (b"IHDR", &ihdr),
        (b"IDAT", &[0; 4]),
        (b"IDAT", &[0; 4]),
        (b"IDAT", &[0; 4]),
        (b"IEND", &[]),
    ]);
    let (_, m) = run(&png);
    assert_eq!(m.get("png.idat_chunk_count"), Some(3.0));
    assert_eq!(m.get("png.chunk_count"), Some(5.0));
    assert_eq!(m.get("png.trailing_chunk_count"), Some(0.0));
}

#[test]
fn idat_payload_after_zlib_stream_is_stowaway() {
    use std::io::Write;

    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"\0rendered pixels").unwrap();
    let compressed = encoder.finish().unwrap();
    let split = compressed.len() / 2;
    let hidden: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
    let mut final_idat = compressed[split..].to_vec();
    final_idat.extend_from_slice(&hidden);
    let png = build_png(&[
        (b"IDAT", &compressed[..split]),
        (b"IDAT", &final_idat),
        (b"IEND", &[]),
    ]);

    let (v, m) = run(&png);
    assert_eq!(
        m.get("png.idat_bytes"),
        Some((compressed.len() + hidden.len()) as f64)
    );
    assert_eq!(m.get("png.idat_zlib_bytes"), Some(compressed.len() as f64));
    assert_eq!(m.get("png.idat_unused_bytes"), Some(hidden.len() as f64));
    assert_eq!(m.get("media.hidden_bytes"), Some(hidden.len() as f64));
    assert_eq!(m.get("media.gap_bytes"), Some(hidden.len() as f64));
    assert_eq!(
        v.get("media.hidden_content_kinds"),
        Some(&json!(["high_entropy"]))
    );
    assert_eq!(v.get("media.valid"), Some(&json!(false)));
}

#[test]
fn chunks_after_iend_counted() {
    let png = build_png(&[
        (b"IEND", &[]),
        // tEXt chunk after IEND — should bump chunks_after_iend.
        (b"tEXt", b"k\0v"),
    ]);
    let (_, m) = run(&png);
    assert_eq!(m.get("png.trailing_chunk_count"), Some(1.0));
}

#[test]
fn text_chunk_bytes_metric_accumulates() {
    let png = build_png(&[
        (b"tEXt", b"k1\0value-one"),
        (b"tEXt", b"k2\0value-two"),
        (b"IEND", &[]),
    ]);
    let (_, m) = run(&png);
    let bytes = m.get("png.text_chunk_bytes").unwrap();
    assert!(bytes > 0.0);
}

/// Encode a real RGB PNG via the `png` crate so the pixel-stat
/// decode path runs end-to-end. Constant-color image → zero pixel
/// entropy, zero edge density, low histogram flatness.
fn encode_rgb_png(width: u32, height: u32, fill: [u8; 3]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, width, height);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().unwrap();
        let mut pixels = Vec::with_capacity((width * height * 3) as usize);
        for _ in 0..(width * height) {
            pixels.extend_from_slice(&fill);
        }
        writer.write_image_data(&pixels).unwrap();
    }
    out
}

#[test]
fn pixel_stats_constant_rgb_image() {
    let png = encode_rgb_png(16, 16, [128, 128, 128]);
    let (_, m) = run(&png);
    assert_eq!(m.get("image.width"), Some(16.0));
    assert_eq!(m.get("image.height"), Some(16.0));
    assert_eq!(m.get("image.channels"), Some(3.0));
    // Constant image — pixel entropy is exactly 0 bits/byte.
    let pe = m.get("image.pixel_entropy").unwrap();
    assert!(pe.abs() < 1e-6, "expected ~0 entropy, got {pe}");
    let ed = m.get("image.edge_density").unwrap();
    assert!(ed.abs() < 1e-6, "expected ~0 edge density, got {ed}");
    // Histogram flatness is just pixel_entropy / 8.
    let hf = m.get("image.histogram_flatness").unwrap();
    assert!(hf.abs() < 1e-6);
    // Channel-entropy fields are populated.
    assert!(m.get("image.red_entropy").is_some());
    assert!(m.get("image.green_entropy").is_some());
    assert!(m.get("image.blue_entropy").is_some());
    // Compression ratio defined (real PNG > raw size for tiny imgs).
    assert!(m.get("png.compression_ratio").unwrap() > 0.0);
    // No alpha channel — alpha_entropy stays 0.
    assert_eq!(m.get("png.alpha_entropy"), Some(0.0));
}

#[test]
fn pixel_stats_natural_image_has_nonzero_entropy() {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, 32, 32);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().unwrap();
        let mut pixels = Vec::with_capacity(32 * 32 * 3);
        // Deterministic pseudo-random pattern with structure
        // (gradient + noise) — non-trivial entropy, some edges.
        for y in 0..32u32 {
            for x in 0..32u32 {
                pixels.push(((x * 8 + y * 3) % 256) as u8);
                pixels.push(((x * 5 + y * 11) % 256) as u8);
                pixels.push(((x * 13 + y * 7) % 256) as u8);
            }
        }
        writer.write_image_data(&pixels).unwrap();
    }
    let (_, m) = run(&out);
    let pe = m.get("image.pixel_entropy").unwrap();
    assert!(pe > 1.0, "expected significant entropy, got {pe}");
    let r = m.get("image.red_entropy").unwrap();
    let g = m.get("image.green_entropy").unwrap();
    let b = m.get("image.blue_entropy").unwrap();
    assert!(r > 0.0 && g > 0.0 && b > 0.0);
}

/// `file.entropy` comes from the generic pass that runs ahead of every
/// extractor, not from the PNG extractor; the full pipeline reports it,
/// decodable or not.
#[test]
fn file_entropy_comes_from_the_generic_pass() {
    // Valid PNG signature + IHDR claiming a width that overruns
    // the IDAT stream, so the pixel decode fails.
    let ihdr = vec![0, 0, 0, 100, 0, 0, 0, 100, 8, 2, 0, 0, 0];
    let broken = build_png(&[(b"IHDR", &ihdr), (b"IDAT", &[0; 4]), (b"IEND", &[])]);
    let (_, m) = run(&broken);
    assert!(m.get("file.entropy").is_none());

    for bytes in [broken, encode_rgb_png(16, 16, [128, 128, 128])] {
        let parsed = crate::OpenOptions::new()
            .path(std::path::Path::new("x.png"))
            .open(&bytes);
        assert_eq!(parsed.fileid().file_type(), crate::FileType::Png);
        let h = parsed.metrics().get("file.entropy").unwrap();
        assert!((h - entropy::shannon(&bytes)).abs() < 1e-9);
    }
}

#[test]
fn counts_only_crc_correct_iend_records_in_unframed_trailer() {
    let end = b"\0\0\0\0IEND\xae\x42\x60\x82";
    let mut bytes = build_png(&[
        (b"tEXt", &[b"Comment\0".as_slice(), end].concat()),
        (b"IEND", &[]),
    ]);
    let first_end = bytes.len();
    bytes.extend_from_slice(b"unframed compressed residue");
    let first_marker = bytes.len();
    bytes.extend_from_slice(end);
    bytes.extend_from_slice(b"more old image bytes");
    let second_marker = bytes.len();
    bytes.extend_from_slice(end);
    let (values, metrics) = run(&bytes);
    assert_eq!(metrics.get("png.trailing_iend_count"), Some(2.0));
    assert_eq!(
        values.get("png.trailing_iend_offsets"),
        Some(&json!([first_marker, second_marker]))
    );
    assert_eq!(
        metrics.get("png.trailing_bytes"),
        Some((bytes.len() - first_end) as f64)
    );
    assert!(
        values
            .get("png.features")
            .unwrap()
            .as_array()
            .unwrap()
            .contains(&json!("trailer_ends_with_iend"))
    );
    let mut corrupt = bytes.clone();
    corrupt[first_marker + 11] ^= 1;
    *corrupt.last_mut().unwrap() ^= 1;
    let (values, metrics) = run(&corrupt);
    assert_eq!(metrics.get("png.trailing_iend_count"), Some(0.0));
    assert!(values.get("png.trailing_iend_offsets").is_none());
}

#[test]
fn contiguous_post_iend_chunks_are_not_unframed_residue() {
    let bytes = build_png(&[(b"IEND", &[]), (b"IEND", &[])]);
    let (values, metrics) = run(&bytes);
    assert_eq!(metrics.get("png.trailing_iend_count"), Some(0.0));
    assert_eq!(metrics.get("png.trailing_chunk_count"), Some(1.0));
    assert!(values.get("png.trailing_iend_offsets").is_none());
}

#[test]
fn iend_suffix_never_hides_an_appended_executable() {
    let mut bytes = build_png(&[(b"IEND", &[])]);
    let first_end = bytes.len();
    let mut pe = vec![0u8; 2048];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    bytes.extend_from_slice(&pe);
    bytes.extend_from_slice(b"\0\0\0\0IEND\xae\x42\x60\x82");
    let (values, metrics) = run(&bytes);
    assert_eq!(metrics.get("png.trailing_iend_count"), Some(1.0));
    assert_eq!(
        metrics.get("png.trailing_bytes"),
        Some((bytes.len() - first_end) as f64)
    );
    assert!(
        values
            .get("media.hidden_content_kinds")
            .unwrap()
            .as_array()
            .unwrap()
            .contains(&json!("pe"))
    );
}

#[test]
fn iend_trailer_offsets_are_bounded_but_all_records_count() {
    let mut bytes = build_png(&[(b"IEND", &[])]);
    bytes.extend_from_slice(b"unframed");
    for _ in 0..70 {
        bytes.extend_from_slice(b"\0\0\0\0IEND\xae\x42\x60\x82");
    }
    let (values, metrics) = run(&bytes);
    assert_eq!(metrics.get("png.trailing_iend_count"), Some(70.0));
    assert_eq!(
        values
            .get("png.trailing_iend_offsets")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        64
    );
    assert!(
        values
            .get("png.limits")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.get("stage").and_then(JsonValue::as_str) == Some("trailer-iend-list"))
    );
}

#[test]
fn oversized_encoded_text_chunk_is_flagged_without_affecting_wrapped_text() {
    let mut payload = b"Comment\0".to_vec();
    payload.extend(
        std::iter::repeat_n(b"xK9mP2qR7vW4nB8z", 640)
            .flatten()
            .copied(),
    );
    let png = build_png(&[(b"tEXt", &payload), (b"IEND", &[])]);
    let (values, metrics) = run(&png);
    assert_eq!(metrics.get("png.trailing_bytes"), Some(0.0));
    assert!(metrics.get("png.max_text_chunk_bytes").unwrap() >= 10240.0);
    assert!(metrics.get("png.longest_text_run_bytes").unwrap() >= 10240.0);
    assert!(
        values
            .get("png.features")
            .unwrap()
            .as_array()
            .unwrap()
            .contains(&json!("encoded_text_chunk"))
    );

    // Wrapped prose / XML metadata of the same size must not trip encoded_text_chunk.
    let mut prose = b"Description\0".to_vec();
    prose.extend(
        std::iter::repeat_n(b"Ordinary image metadata line with spaces.\n", 300)
            .flatten()
            .copied(),
    );
    let benign = build_png(&[(b"tEXt", &prose), (b"IEND", &[])]);
    let (v2, m2) = run(&benign);
    assert!(m2.get("png.longest_text_run_bytes").unwrap() < 64.0);
    assert!(
        !v2.get("png.features")
            .and_then(JsonValue::as_array)
            .is_some_and(|a| a.contains(&json!("encoded_text_chunk")))
    );
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut encoder, data).unwrap();
    encoder.finish().unwrap()
}

fn ihdr(width: u32, height: u32, bit_depth: u8, color_type: u8, interlace: u8) -> Vec<u8> {
    let mut body = width.to_be_bytes().to_vec();
    body.extend(height.to_be_bytes());
    body.extend([bit_depth, color_type, 0, 0, interlace]);
    body
}

/// A 4x2 RGBA picture: two rows behind their filter bytes.
fn rgba_rows() -> Vec<u8> {
    let mut rows = vec![0];
    rows.extend([200, 100, 50, 255].repeat(4));
    rows.push(0);
    rows.extend([10, 20, 30, 0].repeat(4));
    rows
}

fn features(values: &Values) -> Vec<&str> {
    values
        .get("png.features")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default()
}

fn text<'a>(values: &'a Values, key: &str) -> Option<&'a str> {
    values.get("png.text")?.get(key)?.as_str()
}

/// Compressed text reads like any other, in the values, the strings and the
/// token metric alike.
#[test]
fn compressed_text_is_inflated() {
    let payload = format!("powershell -enc {}", "QUJD".repeat(3000));
    let mut ztxt = b"Comment\0\0".to_vec();
    ztxt.extend(zlib(payload.as_bytes()));
    let mut itxt = b"Notes\0\x01\0en\0\0".to_vec();
    itxt.extend(zlib("h\u{e9}llo".as_bytes()));
    let png = build_png(&[(b"zTXt", &ztxt), (b"iTXt", &itxt), (b"IEND", &[])]);
    let (mut v, mut s, mut m) = (Values::new(), Strings::default(), Metrics::new());
    extract(&png, &mut v, &mut s, &mut m);
    assert_eq!(text(&v, "comment"), Some(payload.as_str()));
    assert_eq!(text(&v, "notes"), Some("h\u{e9}llo"));
    assert_eq!(m.get("png.text_chunk_count"), Some(2.0));
    assert_eq!(
        m.get("png.text_inflated_bytes"),
        Some(payload.len() as f64 + 6.0)
    );
    assert_eq!(m.get("png.longest_text_run_bytes"), Some(12_000.0));
    assert!(features(&v).contains(&"encoded_text_chunk"));
    assert!(s.text.iter().any(|row| row.value.contains("powershell")));
}

#[test]
fn damaged_compressed_text_keeps_what_decoded() {
    let whole: Vec<u8> = (0..4000u32)
        .flat_map(|n| format!("{n} ").into_bytes())
        .collect();
    let mut body = b"Comment\0\0".to_vec();
    let stream = zlib(&whole);
    body.extend(&stream[..stream.len() / 2]);
    let (v, _) = run(&build_png(&[(b"zTXt", &body), (b"IEND", &[])]));
    assert!(text(&v, "comment").unwrap().starts_with("0 1 2 3 "));
    assert!(features(&v).contains(&"malformed_chunk"));
}

/// The standard's Latin-1 text is not UTF-8, and a repeated keyword must not
/// hide the text it repeats.
#[test]
fn latin1_and_repeated_text_survive() {
    let png = build_png(&[
        (b"tEXt", b"Author\0Ren\xe9"),
        (b"tEXt", b"Comment\0first"),
        (b"tEXt", b"Comment\0second"),
        (b"IEND", &[]),
    ]);
    let (v, _) = run(&png);
    assert_eq!(text(&v, "author"), Some("Ren\u{e9}"));
    assert_eq!(text(&v, "comment"), Some("second"));
    assert_eq!(
        v.get("png.repeated_text"),
        Some(&json!({"comment": ["first", "second"]}))
    );
}

/// Zeros after the image are not a hundred chunks of an unknown type.
#[test]
fn bytes_that_are_not_a_chunk_type_end_the_walk() {
    let mut png = build_png(&[(b"IEND", &[])]);
    png.extend([0u8; 1200]);
    let (v, m) = run(&png);
    assert_eq!(m.get("png.chunk_count"), Some(1.0));
    assert_eq!(m.get("png.unknown_chunk_count"), Some(0.0));
    assert_eq!(m.get("png.trailing_bytes"), Some(1200.0));
    assert_eq!(m.get("png.bytes_after_iend"), Some(1200.0));
    assert!(v.get("media.hidden_content_kinds").is_none());
}

#[test]
fn bytes_after_iend_count_framed_and_unframed_data() {
    let png = build_png(&[(b"IEND", &[]), (b"tEXt", b"k\0v")]);
    let (v, m) = run(&png);
    assert_eq!(m.get("png.bytes_after_iend"), Some(15.0));
    assert_eq!(m.get("png.trailing_bytes"), Some(0.0));
    assert!(!features(&v).contains(&"missing_iend"));
}

#[test]
fn a_cut_off_image_says_so() {
    let mut png = build_png(&[
        (b"IHDR", &ihdr(4, 2, 8, 6, 0)),
        (b"IDAT", &zlib(&rgba_rows())),
    ]);
    png.truncate(png.len() - 6);
    let (v, _) = run(&png);
    let names = features(&v);
    assert!(names.contains(&"truncated_chunk") && names.contains(&"missing_iend"));
}

#[test]
fn checksum_errors_are_counted() {
    let mut png = build_png(&[(b"tEXt", b"k\0v"), (b"IEND", &[])]);
    let (v, m) = run(&png);
    assert_eq!(m.get("png.crc_error_count"), Some(0.0));
    assert!(features(&v).is_empty());
    png[16] ^= 1;
    let (v, m) = run(&png);
    assert_eq!(m.get("png.crc_error_count"), Some(1.0));
    assert_eq!(features(&v), ["crc_mismatch"]);
}

/// A chunk name the standard knows does not vouch for a body it never holds.
#[test]
fn an_oversized_standard_chunk_is_a_hole() {
    let payload = b"cmd /c whoami & ".repeat(64);
    let (v, m) = run(&build_png(&[(b"gAMA", &payload), (b"IEND", &[])]));
    assert!(features(&v).contains(&"malformed_chunk"));
    assert!(m.get("media.gap_bytes").unwrap() >= 1024.0);
    let (v, m) = run(&build_png(&[
        (b"gAMA", &[0, 0, 0xb1, 0x8f]),
        (b"IEND", &[]),
    ]));
    assert!(features(&v).is_empty());
    assert_eq!(m.get("media.gap_bytes"), Some(0.0));
}

/// Data inside the zlib stream but past the last pixel is invisible to
/// viewers and to a check for bytes after the stream.
#[test]
fn data_behind_the_pixels_is_found() {
    let mut rows = rgba_rows();
    rows.extend(b"Invoke-Expression $payload ".repeat(10));
    let png = build_png(&[
        (b"IHDR", &ihdr(4, 2, 8, 6, 0)),
        (b"IDAT", &zlib(&rows)),
        (b"IEND", &[]),
    ]);
    let (mut v, mut s, mut m) = (Values::new(), Strings::default(), Metrics::new());
    extract(&png, &mut v, &mut s, &mut m);
    assert_eq!(m.get("png.idat_inflated_excess_bytes"), Some(270.0));
    assert_eq!(m.get("png.idat_unused_bytes"), Some(0.0));
    assert!(features(&v).contains(&"idat_excess_data"));
    assert_eq!(v.get("media.valid"), Some(&json!(false)));
    assert!(
        s.text
            .iter()
            .any(|row| row.value.contains("Invoke-Expression"))
    );
}

/// A stream that cannot be read to its end was not checked for hidden bytes.
#[test]
fn an_unreadable_stream_is_not_reported_clean() {
    let png = build_png(&[
        (b"IHDR", &ihdr(4, 2, 8, 6, 0)),
        (b"IDAT", b"not a zlib stream"),
        (b"IEND", &[]),
    ]);
    let (v, m) = run(&png);
    assert!(m.get("png.idat_unused_bytes").is_none());
    assert!(m.get("png.idat_zlib_bytes").is_none());
    assert!(m.get("png.idat_inflated_excess_bytes").is_none());
    assert_eq!(m.get("image.width"), Some(4.0));
    assert!(features(&v).contains(&"idat_invalid"));
    let limits = v.get("png.limits").unwrap().to_string();
    assert!(limits.contains("idat-stream") && limits.contains("pixel-decode"));
}

/// Sizes worked out by hand from the standard's pass table.
#[test]
fn inflated_length_follows_depth_and_interlacing() {
    let len = |w, h, depth, color, interlace| {
        Header::parse(&ihdr(w, h, depth, color, interlace))
            .unwrap()
            .inflated_len()
    };
    assert_eq!(len(4, 2, 8, 6, 0), Some(2 * 17));
    assert_eq!(len(10, 3, 1, 3, 0), Some(3 * 3));
    assert_eq!(len(3, 1, 16, 2, 0), Some(19));
    // 8x8 gray: passes of 1x1, 1x1, 2x1, 2x2, 4x2, 4x4 and 8x4 pixels.
    assert_eq!(len(8, 8, 8, 0, 1), Some(2 + 2 + 3 + 6 + 10 + 20 + 36));
    // One pixel: every pass but the first is empty.
    assert_eq!(len(1, 1, 8, 0, 1), Some(2));
    assert_eq!(len(1, 1, 8, 5, 0), None);
    assert_eq!(len(1, 1, 8, 0, 2), None);
    assert_eq!(len(u32::MAX, u32::MAX, 255, 6, 0), None);
}

/// The ratio is that of the pixels: neither metadata nor a trailer moves it.
#[test]
fn compression_ratio_ignores_everything_but_the_pixels() {
    let idat = zlib(&rgba_rows());
    let header = ihdr(4, 2, 8, 6, 0);
    let bare = build_png(&[(b"IHDR", &header), (b"IDAT", &idat), (b"IEND", &[])]);
    let mut padded = build_png(&[
        (b"IHDR", &header),
        (b"tEXt", &[b"k\0".as_slice(), &[b'x'; 5000]].concat()),
        (b"IDAT", &idat),
        (b"IEND", &[]),
    ]);
    padded.extend([7u8; 5000]);
    for png in [bare, padded] {
        let (_, m) = run(&png);
        assert_eq!(
            m.get("png.compression_ratio"),
            Some(idat.len() as f64 / 34.0)
        );
    }
}

#[test]
fn alpha_is_measured_apart_from_color() {
    let png = build_png(&[
        (b"IHDR", &ihdr(4, 2, 8, 6, 0)),
        (b"IDAT", &zlib(&rgba_rows())),
        (b"IEND", &[]),
    ]);
    let (_, m) = run(&png);
    assert_eq!(m.get("png.alpha_entropy"), Some(1.0));
    assert_eq!(m.get("png.transparent_ratio"), Some(0.5));
    assert_eq!(m.get("image.color_count"), Some(2.0));
    assert_eq!(m.get("image.red_entropy"), Some(1.0));
    assert_eq!(m.get("image.bit_depth"), Some(8.0));
}

/// Apple's variant of a picture measures as the picture.
#[test]
fn cgbi_reads_as_the_image_it_was_made_from() {
    let rows = rgba_rows();
    let plain = build_png(&[
        (b"IHDR", &ihdr(4, 2, 8, 6, 0)),
        (b"IDAT", &zlib(&rows)),
        (b"IEND", &[]),
    ]);
    let mut swapped = rows;
    for row in swapped.as_chunks_mut::<17>().0 {
        for pixel in row[1..].as_chunks_mut::<4>().0 {
            pixel.swap(0, 2);
        }
    }
    let stream = zlib(&swapped);
    let apple = build_png(&[
        (b"CgBI", &[0x50, 0, 0x20, 2]),
        (b"IHDR", &ihdr(4, 2, 8, 6, 0)),
        (b"IDAT", &stream[2..stream.len() - 4]),
        (b"IEND", &[]),
    ]);
    let ((_, expected), (v, m)) = (run(&plain), run(&apple));
    assert!(features(&v).contains(&"cgbi"));
    assert_eq!(m.get("png.idat_unused_bytes"), Some(0.0));
    for key in [
        "image.red_entropy",
        "image.blue_entropy",
        "image.neighbor_difference_entropy",
        "image.color_count",
        "image.channels",
        "png.transparent_ratio",
    ] {
        assert!(m.get(key).is_some());
        assert_eq!(m.get(key), expected.get(key), "{key}");
    }
}

#[test]
fn icc_profile_is_checked_against_its_header() {
    let mut profile = vec![0u8; 200];
    profile[..4].copy_from_slice(&200u32.to_be_bytes());
    profile[36..40].copy_from_slice(b"acsp");
    let chunk = |profile: &[u8]| [b"Display\0\0".as_slice(), &zlib(profile)].concat();
    let (v, m) = run(&build_png(&[(b"iCCP", &chunk(&profile)), (b"IEND", &[])]));
    assert_eq!(features(&v), ["icc"]);
    assert_eq!(m.get("png.icc_profile_bytes"), Some(200.0));
    assert_eq!(v.get("png.icc_profile_name"), Some(&json!("Display")));
    profile.extend(b"more than a profile");
    let (v, _) = run(&build_png(&[(b"iCCP", &chunk(&profile)), (b"IEND", &[])]));
    assert_eq!(features(&v), ["icc", "icc_invalid"]);
}

#[test]
fn animation_palette_and_exif_are_measured() {
    let png = build_png(&[
        (b"PLTE", &[0; 30]),
        (b"acTL", &[0; 8]),
        (b"fcTL", &[0; 26]),
        (b"fcTL", &[0; 26]),
        (b"fdAT", &[0; 104]),
        (
            b"eXIf",
            b"II\x2a\0\x08\0\0\0\x01\0\x31\x01\x02\0\x04\0\0\0GNU\0\0\0\0\0",
        ),
        (b"sTeG", &[1; 40]),
        (b"IEND", &[]),
    ]);
    let (v, m) = run(&png);
    assert_eq!(m.get("png.palette_entries"), Some(10.0));
    assert_eq!(m.get("png.apng_frame_count"), Some(2.0));
    assert_eq!(m.get("png.fdat_bytes"), Some(100.0));
    assert_eq!(m.get("png.exif_bytes"), Some(26.0));
    assert_eq!(m.get("png.unknown_chunk_bytes"), Some(40.0));
    assert_eq!(v.get("png.exif"), Some(&json!({"software": "GNU"})));
}

#[test]
fn an_impossible_timestamp_is_not_reported() {
    for (body, expected) in [
        (
            [0x07, 0xe8, 2, 29, 23, 59, 60],
            Some("2024-02-29T23:59:60Z"),
        ),
        ([0x07, 0xe8, 13, 1, 0, 0, 0], None),
        ([0, 0, 0, 0, 0, 0, 0], None),
    ] {
        let (v, _) = run(&build_png(&[(b"tIME", &body), (b"IEND", &[])]));
        assert_eq!(
            v.get("png.last_modified").and_then(|x| x.as_str()),
            expected
        );
    }
}

/// Too few rows is a different fault from no zlib stream at all.
#[test]
fn an_image_short_of_data_says_so() {
    let rows = rgba_rows();
    for (rows, incomplete) in [(&rows[..17], true), (&rows[..], false)] {
        let (v, m) = run(&build_png(&[
            (b"IHDR", &ihdr(4, 2, 8, 6, 0)),
            (b"IDAT", &zlib(rows)),
            (b"IEND", &[]),
        ]));
        assert_eq!(features(&v).contains(&"idat_incomplete"), incomplete);
        assert!(!features(&v).contains(&"idat_invalid"));
        assert_eq!(m.get("png.idat_unused_bytes"), Some(0.0));
    }
}

/// EXIF written as hexadecimal text, as Google's image servers do.
#[test]
fn exif_in_a_raw_profile_is_read() {
    let tiff = "49492a00080000000100310102000700\n00001a00000000000000476f6f676c650000\n";
    let text = format!("\ngeneric profile\n      34\n{tiff}");
    let body = [
        b"Raw profile type APP1\0\0".as_slice(),
        &zlib(text.as_bytes()),
    ]
    .concat();
    let (v, m) = run(&build_png(&[(b"zTXt", &body), (b"IEND", &[])]));
    assert_eq!(v.get("png.exif"), Some(&json!({"software": "Google"})));
    assert_eq!(m.get("png.exif_bytes"), Some(34.0));
    assert_eq!(features(&v), ["exif"]);
}

/// Any profile's bytes are searchable text, and text of another shape is
/// left alone.
#[test]
fn raw_profiles_decode_or_are_left_alone() {
    let hex: String = b"Invoke-Expression $payload"
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let body = format!("Raw profile type xmp\0\nxmp\n      26\n{hex}\n");
    let png = build_png(&[(b"tEXt", body.as_bytes()), (b"IEND", &[])]);
    let (mut v, mut s, mut m) = (Values::new(), Strings::default(), Metrics::new());
    extract(&png, &mut v, &mut s, &mut m);
    assert!(
        s.text
            .iter()
            .any(|row| row.value.contains("Invoke-Expression"))
    );
    assert!(features(&v).is_empty());
    for text in ["", "xmp", "xmp\n12", "xmp\nlong\n00ff", "xmp\n2\nnot hex"] {
        assert_eq!(raw_profile(text), None, "{text:?}");
    }
    assert_eq!(raw_profile("\nxmp\n 2\n00\nff"), Some(vec![0, 255]));
}

/// The start of a C2PA manifest store: its superbox and description box.
fn c2pa_store() -> Vec<u8> {
    let mut store = b"\0\0\0\x26jumb\0\0\0\x1ejumdc2pa".to_vec();
    store.extend([0, 0x11, 0, 0x10, 0x80, 0, 0, 0xAA, 0, 0x38, 0x9B, 0x71]);
    store.extend(b"\x03c2pa\0");
    store
}

#[test]
fn a_manifest_store_is_told_from_other_data_in_its_chunk() {
    let store = c2pa_store();
    let (v, m) = run(&build_png(&[(b"caBX", &store), (b"IEND", &[])]));
    assert_eq!(features(&v), ["c2pa"]);
    assert_eq!(m.get("png.c2pa_bytes"), Some(store.len() as f64));
    for other in [&b""[..], b"provenance", &store[..31]] {
        let (v, m) = run(&build_png(&[(b"caBX", other), (b"IEND", &[])]));
        assert_eq!(features(&v), ["malformed_chunk"]);
        assert_eq!(m.get("png.c2pa_bytes"), Some(0.0));
    }
}

/// Display P3 with the PQ curve, as an HDR screenshot has it.
#[test]
fn cicp_names_the_color_space() {
    let (v, _) = run(&build_png(&[
        (b"cICP", &[12, 16, 0, 1]),
        (b"cICP", &[1, 13, 0, 1]),
        (b"IEND", &[]),
    ]));
    assert_eq!(
        v.get("png.cicp"),
        Some(&json!({
            "color_primaries": 12,
            "transfer_function": 16,
            "matrix_coefficients": 0,
            "full_range": 1,
        }))
    );
    let (v, _) = run(&build_png(&[(b"cICP", &[12, 16, 0, 1, 9]), (b"IEND", &[])]));
    assert!(v.get("png.cicp").is_none());
    assert_eq!(features(&v), ["malformed_chunk"]);
}
