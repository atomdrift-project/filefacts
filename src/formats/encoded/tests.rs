use super::*;
use base64::engine::general_purpose::STANDARD;

fn facts(svg: &str) -> (Values, Metrics) {
    let mut values = Values::new();
    let mut metrics = Metrics::new();
    extract_markup(svg.as_bytes(), &mut values, &mut metrics);
    (values, metrics)
}

fn blocks(svg: &str) -> Vec<JsonValue> {
    facts(svg)
        .0
        .get("encoded.blocks")
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
}

fn unrecognized(svg: &str) -> f64 {
    facts(svg)
        .1
        .get("encoded.unrecognized_bytes")
        .expect("always emitted")
}

fn svg(body: &str) -> String {
    format!("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 9 9\">{body}</svg>")
}

/// Illustrator private data: compressed PostScript with incompressible art.
fn postscript(compress: impl Fn(&[u8]) -> Vec<u8>) -> String {
    let mut data = b"%!PS-Adobe-3.0 \r%%Creator: Adobe Illustrator".to_vec();
    data.extend(noise(6000));
    STANDARD.encode(compress(&data))
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut out = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut out, data).unwrap();
    out.finish().unwrap()
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut out = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut out, data).unwrap();
    out.finish().unwrap()
}

/// Diagram source: `start`, then text varied enough to stay large.
fn diagram(start: &str) -> Vec<u8> {
    let mut data = start.as_bytes().to_vec();
    data.extend(STANDARD.encode(noise(3000)).bytes());
    data
}

/// Base64 in pieces, each padded by itself, as Illustrator writes it.
fn padded_pieces(data: &[u8]) -> String {
    data.chunks(1000)
        .map(|piece| STANDARD.encode(piece))
        .collect()
}

/// PlantUML's alphabet runs digits, capitals, lower case.
fn plantuml(source: &[u8]) -> String {
    const STANDARD_ORDER: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const PLANTUML_ORDER: &[u8] =
        b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_";
    STANDARD_NO_PAD
        .encode(deflate(source))
        .bytes()
        .map(|b| {
            let index = STANDARD_ORDER.iter().position(|&c| c == b).unwrap();
            char::from(PLANTUML_ORDER[index])
        })
        .collect()
}

fn zstd(data: &[u8]) -> Vec<u8> {
    ::zstd::encode_all(data, 3).unwrap()
}

/// Ciphertext stand-in: xorshift output, uniform and without structure.
fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect()
}

fn with_magic(magic: &[u8], len: usize) -> String {
    let mut data = magic.to_vec();
    data.extend(noise(len));
    STANDARD.encode(data)
}

fn wrap(encoded: &str, width: usize, separator: &str) -> String {
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(width)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    lines.join(separator)
}

#[test]
fn finds_a_payload_wherever_it_is_written() {
    let data = STANDARD.encode(noise(6000));
    for (place, body) in [
        (
            "text",
            format!(
                "<metadata id=\"x\">\n{}\n</metadata>",
                wrap(&data, 120, "\n")
            ),
        ),
        ("text", format!("<desc>{data}</desc>")),
        ("text", format!("<desc>v1:{data}</desc>")),
        ("cdata", format!("<style><![CDATA[{data}]]></style>")),
        ("comment", format!("<!-- {data} -->")),
        ("attribute", format!("<g data-x='{data}'/>")),
        ("instruction", format!("<?x {data}?>")),
    ] {
        let found = blocks(&svg(&body));
        assert_eq!(found.len(), 1, "{place}");
        assert_eq!(found[0]["where"], place);
        assert_eq!(found[0]["encoding"], "base64", "{place}");
        assert_eq!(found[0]["bytes"], 8000, "{place}");
        assert_eq!(found[0]["content_kind"], "high_entropy", "{place}");
        assert!(found[0].get("producer").is_none(), "{place}");
    }
}

#[test]
fn splitting_a_payload_does_not_shrink_it() {
    let data = STANDARD.encode(noise(6000));
    for body in [
        format!(
            "<desc><![CDATA[{}]]></desc>",
            wrap(&data, 900, "]]><![CDATA[")
        ),
        format!(
            "<desc><![CDATA[{}]]></desc>",
            wrap(&data, 100, "]]><![CDATA[")
        ),
        format!(
            "<text><tspan>{}</tspan></text>",
            wrap(&data, 100, "</tspan><tspan>")
        ),
        format!(
            "<text><tspan>{}</tspan></text>",
            wrap(&data, 400, "</tspan><tspan>")
        ),
        format!("<desc>{}</desc>", wrap(&data, 20, " ")),
        format!("<desc>{}</desc>", wrap(&data, 76, "&#xA;")),
    ] {
        assert_eq!(unrecognized(&svg(&body)), 8000.0, "{}", &body[..60]);
    }
}

#[test]
fn reads_url_safe_hex_and_base85() {
    let raw = noise(4000);
    let url_safe = STANDARD.encode(&raw).replace('+', "-").replace('/', "_");
    assert_eq!(
        blocks(&svg(&format!("<desc>{url_safe}</desc>")))[0]["encoding"],
        "base64"
    );

    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let found = blocks(&svg(&format!("<desc>{hex}</desc>")));
    assert_eq!(found[0]["encoding"], "hex");
    assert_eq!(found[0]["content_kind"], "high_entropy");

    // Z85's alphabet, less the characters markup escapes.
    let z85 = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?()[]{}@%$#";
    let text: String = raw
        .iter()
        .map(|b| char::from(z85[*b as usize % z85.len()]))
        .collect();
    assert_eq!(
        blocks(&svg(&format!("<desc>{text}</desc>")))[0]["encoding"],
        "base85"
    );
}

#[test]
fn names_an_encoded_executable() {
    let mut pe = vec![0u8; 0x40];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c] = 0x40;
    pe.extend_from_slice(b"PE\0\0");
    let found = blocks(&svg(&format!("<title>{}</title>", with_magic(&pe, 2000))));
    assert_eq!(found[0]["content_kind"], "pe");
    // Padding pieces one by one does not hide it.
    pe.extend(noise(2000));
    let pieces: String = pe.chunks(100).map(|piece| STANDARD.encode(piece)).collect();
    let found = blocks(&svg(&format!("<title>{pieces}</title>")));
    assert_eq!(found[0]["content_kind"], "pe");
    // An image MIME type does not account for an executable.
    let uri = format!(
        "<image href=\"data:image/png;base64,{}\"/>",
        with_magic(&pe, 2000)
    );
    assert!(blocks(&svg(&uri))[0].get("producer").is_none());
}

#[test]
fn recognizes_what_editors_store() {
    for (producer, body) in [
        (
            "illustrator",
            format!(
                "<i:pgf id=\"adobe_illustrator_pgf\">{}</i:pgf>",
                postscript(zlib)
            ),
        ),
        (
            "illustrator",
            format!(
                "<i:aipgf i:pgfEncoding=\"zstd/base64\"><![CDATA[{}]]></i:aipgf>",
                wrap(&postscript(zstd), 700, "]]><![CDATA[")
            ),
        ),
        (
            "illustrator",
            format!(
                "<i:aipgf><![CDATA[{}]]></i:aipgf>",
                padded_pieces(&STANDARD.decode(postscript(zstd)).unwrap())
            ),
        ),
        (
            "xmp_thumbnail",
            format!(
                "<xmpGImg:image>{}</xmpGImg:image>",
                wrap(
                    &with_magic(b"\xff\xd8\xff\xe0\0\x04ab\xff\xdb", 3000),
                    76,
                    "&#xA;"
                )
            ),
        ),
        (
            "c2pa",
            format!(
                "<c2pa:manifest>{}</c2pa:manifest>",
                with_magic(b"\0\0\x16\x82jumb", 3000)
            ),
        ),
        (
            "drawio",
            format!(
                "<g content=\"&lt;diagram id=&quot;a&quot;&gt;{}&lt;/diagram&gt;\"/>",
                STANDARD.encode(deflate(&diagram("%3CmxGraphModel%20dx%3D%221426%22")))
            ),
        ),
        (
            "plantuml",
            format!("<?plantuml-src {}?>", plantuml(&diagram("@startuml\n"))),
        ),
        (
            "plantuml",
            format!("<!--SRC=[{}]-->", plantuml(&diagram("title Flow\n"))),
        ),
        (
            "excalidraw",
            format!(
                "<metadata><!-- payload-start -->{}<!-- payload-end --></metadata>",
                with_magic(b"{\"version\":\"1\"", 3000)
            ),
        ),
        (
            "data_uri",
            format!(
                "<image href=\"data:image/png;base64,{}\"/>",
                with_magic(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", 3000)
            ),
        ),
        (
            "data_uri",
            format!(
                "<style>@font-face{{src:url(data:font/woff2;base64,{})}}</style>",
                with_magic(b"wOF2\0\x01\0\0", 3000)
            ),
        ),
    ] {
        let doc = svg(&body);
        let found = blocks(&doc);
        assert_eq!(found.len(), 1, "{producer}");
        assert_eq!(found[0]["producer"], producer);
        assert_eq!(unrecognized(&doc), 0.0, "{producer}");
    }
}

/// Either half of a producer's signature can be copied; one is not enough.
#[test]
fn a_label_without_its_content_is_unrecognized() {
    let data = STANDARD.encode(noise(3000));
    for body in [
        format!("<i:pgf id=\"adobe_illustrator_pgf\">{data}</i:pgf>"),
        format!("<c2pa:manifest>{data}</c2pa:manifest>"),
        format!("<image href=\"data:image/png;base64,{data}\"/>"),
        format!("<a href=\"data:application/octet-stream;base64,{data}\"/>"),
        format!("<desc>{}</desc>", with_magic(b"\x78\x9c", 3000)),
        format!("<?plantuml-src {data}?>"),
        format!("<!--SRC=[{data}]-->"),
        format!("<g content=\"&lt;diagram&gt;{data}&lt;/diagram&gt;\"/>"),
        // A copied magic number does not make the content real.
        format!("<i:pgf>{}</i:pgf>", with_magic(b"\x78\x9c", 3000)),
        format!("<i:pgf>{}</i:pgf>", with_magic(b"\x28\xb5\x2f\xfd", 3000)),
        format!(
            "<xmpGImg:image>{}</xmpGImg:image>",
            with_magic(b"\xff\xd8\xff\xe0\0\x04ab\x01", 3000)
        ),
    ] {
        assert!(unrecognized(&svg(&body)) >= 4000.0, "{}", &body[..30]);
    }
}

/// A magic number costs nothing to write, so it explains nothing by itself.
#[test]
fn a_magic_number_does_not_explain_ciphertext() {
    for (mime, magic) in [
        ("image/avif", &b""[..]),
        ("image/bmp", b""),
        ("image/bmp", b"BM"),
        ("image/x-icon", b"\0\0\x01\0"),
        ("image/gif", b"GIF8"),
        ("image/webp", b"RIFF"),
        ("image/svg+xml", b""),
        ("application/vnd.ms-fontobject", b""),
        ("font/ttf", b"\0\x01\0\0"),
        ("font/woff2", b"wOF2"),
        ("application/zlib", b"\x78\x9c"),
    ] {
        let body = format!(
            "<image href=\"data:{mime};base64,{}\"/>",
            with_magic(magic, 6000)
        );
        let found = blocks(&svg(&body));
        assert_eq!(found.len(), 1, "{mime}");
        assert_eq!(found[0]["producer"], JsonValue::Null, "{mime}");
        assert_eq!(found[0]["content_kind"], "high_entropy", "{mime}");
    }
}

#[test]
fn media_with_its_own_structure_is_recognized() {
    for (mime, magic) in [
        ("image/avif", &b"\0\0\0\x20ftypavif"[..]),
        ("image/bmp", b"BM\x36\x10\0\0\0\0\0\0\x36\0\0\0\x28\0\0\0"),
        ("image/x-icon", b"\0\0\x01\0\x01\0\x10\x10\0\0\x01\0"),
        ("image/gif", b"GIF89a"),
        (
            "font/ttf",
            b"\0\x01\0\0\0\x0f\0\x80\0\x03\0\x70GDEF\0\0\0\0\0\0\0\0\0\0\0\0GPOS",
        ),
        ("font/woff2", b"wOF2\0\x01\0\0"),
    ] {
        let body = format!(
            "<image href=\"data:{mime};base64,{}\"/>",
            with_magic(magic, 6000)
        );
        assert_eq!(blocks(&svg(&body))[0]["producer"], "data_uri", "{mime}");
    }
}

#[test]
fn decoys_do_not_hide_a_payload() {
    let decoy = format!("<i:pgf>{}</i:pgf>", postscript(zlib));
    let body = decoy.repeat(40) + &format!("<desc>{}</desc>", STANDARD.encode(noise(3000)));
    let doc = svg(&body);
    assert_eq!(unrecognized(&doc), 4000.0);
    let found = blocks(&doc);
    assert_eq!(found.len(), MAX_LISTED);
    assert_eq!(found[0]["element"], "desc");
    assert_eq!(facts(&doc).1.get("encoded.block_count"), Some(41.0));
}

#[test]
fn ordinary_drawings_hold_no_blocks() {
    let path = "M10-20l30-4h5v200H0zc12-7-8-9-3-1".repeat(400);
    let digits = "31415926535897932384626433832795".repeat(100);
    let prose = "The quick brown fox jumps over the lazy dog and runs home ".repeat(200);
    let digest = "<use id=\"sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==\"/>".repeat(50);
    let css = "<style>.a{fill:#fff;stroke:rgba(0,0,0,.5)}.b>c{d:e}</style>"
        .replace("fill", &"x".repeat(1200));
    let body =
        format!("<path d=\"{path}\"/><text>{digits}</text><desc>{prose}</desc>{digest}{css}");
    assert!(blocks(&svg(&body)).is_empty());
}

#[test]
fn malformed_markup_terminates() {
    let data = STANDARD.encode(noise(3000));
    for doc in [
        String::new(),
        "<".into(),
        "<svg".into(),
        "<svg a=\"".into(),
        "<!--".into(),
        "<![CDATA[".into(),
        "<?".into(),
        "</".into(),
    ] {
        facts(&doc);
        assert_eq!(
            unrecognized(&format!("<svg><desc>{data}{doc}")),
            4000.0,
            "{doc}"
        );
    }
}

#[test]
fn reads_json_strings() {
    let scan = |json: &str| {
        let mut values = Values::new();
        let mut metrics = Metrics::new();
        extract_strings(json.as_bytes(), &mut values, &mut metrics);
        metrics.get("encoded.unrecognized_bytes")
    };
    let data = STANDARD.encode(noise(3000));
    assert_eq!(
        scan(&format!("{{\"glyphs\":{{\"notdef\":\"{data}\"}}}}")),
        Some(4000.0)
    );
    let escaped = wrap(&data, 64, "\\n").replace('/', "\\/");
    assert_eq!(scan(&format!("[\"{escaped}\"]")), Some(4000.0));

    let png = with_magic(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", 3000);
    let lock = "{\"integrity\":\"sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==\"},";
    for ordinary in [
        format!("{{\"image/png\":\"{png}\"}}"),
        lock.repeat(99),
        format!(
            "{{\"mappings\":\"{}\"}}",
            "AAAA,CAACA,SAASC;EACT,gBAAgBC,".repeat(200)
        ),
    ] {
        assert_eq!(scan(&ordinary), Some(0.0), "{}", &ordinary[..30]);
    }
}

#[test]
fn a_run_continues_across_siblings_of_one_name() {
    let text = STANDARD.encode(noise(3000));
    let siblings = |names: [&str; 2]| {
        let pieces = text.as_bytes().chunks(100).map(String::from_utf8_lossy);
        let body: String = pieces
            .zip(names.into_iter().cycle())
            .map(|(piece, name)| format!("<{name}>{piece}</{name}>"))
            .collect();
        blocks(&svg(&body))
    };
    let same = siblings(["desc", "desc"]);
    assert_eq!(same.len(), 1);
    assert_eq!(same[0]["element"], "desc");
    assert_eq!(same[0]["bytes"], text.len());
    assert!(siblings(["desc", "text"]).is_empty());
}
