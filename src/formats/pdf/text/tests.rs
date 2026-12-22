use std::io::Write;

/// Assemble `objects` (number, body) into a PDF with no xref: the
/// extractor never reads one.
fn pdf(objects: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n".to_vec();
    for (n, body) in objects {
        out.extend(format!("{n} 0 obj\n").as_bytes());
        out.extend(body);
        out.extend(b"\nendobj\n");
    }
    out.extend(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    out
}

fn stream(dict: &str, body: &[u8], flate: bool) -> Vec<u8> {
    let body = if flate {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(body).unwrap();
        z.finish().unwrap()
    } else {
        body.to_vec()
    };
    let filter = if flate { " /Filter /FlateDecode" } else { "" };
    let mut out = format!("<< {dict}{filter} /Length {} >>\nstream\n", body.len()).into_bytes();
    out.extend(body);
    out.extend(b"\nendstream");
    out
}

/// A Type0 / Identity-H font whose glyph ids mean nothing without its
/// ToUnicode CMap, as wkhtmltopdf and most browsers' print-to-PDF write.
fn cid_pdf() -> Vec<u8> {
    let cmap = b"/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
3 beginbfchar\n<0001> <0049>\n<0002> <0020>\n<0006> <0628>\nendbfchar\n\
2 beginbfrange\n<0003> <0005> <0068>\n<0007> <0008> [<0021> <00410042>]\nendbfrange\n\
endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n";
    // "I hhi" spelled one positioned glyph at a time, then "jb!AB".
    let content = b"BT\n/F6 15 Tf 1 0 0 -1 0 0 Tm\n8 -28 Td <0001> Tj\n7 0 Td <0002> Tj\n\
6 0 Td <0003> Tj 7 0 Td <0003> Tj 7 0 Td <0005> Tj\nET\n\
BT\n/F6 15 Tf 0 -40 Td [<0004> -120 <0006>] TJ <00070008> Tj\nET\n";
    pdf(&[
        (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
        (
            2,
            b"<< /Type /Pages /Kids [5 0 R] /Count 1 /Resources 11 0 R >>".to_vec(),
        ),
        (
            5,
            b"<< /Type /Page /Parent 2 0 R /Contents 9 0 R >>".to_vec(),
        ),
        (9, stream("", content, true)),
        (11, b"<< /Font << /F6 6 0 R >> >>".to_vec()),
        (
            6,
            b"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H \
/DescendantFonts [15 0 R] /ToUnicode 16 0 R >>"
                .to_vec(),
        ),
        (16, stream("", cmap, true)),
    ])
}

fn text_of(bytes: &[u8]) -> (String, Vec<String>) {
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("x.pdf"))
        .open(bytes);
    let text = parsed
        .values()
        .get("pdf.text")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let literals = parsed.literals().iter().map(|l| l.value.clone()).collect();
    (text, literals)
}

#[test]
fn cid_font_text_decodes_through_to_unicode() {
    let (text, literals) = text_of(&cid_pdf());
    assert_eq!(text, "I hhj\niب!AB", "{text:?}");
    assert!(literals.iter().any(|l| l.contains("I hhj")), "{literals:?}");
}

#[test]
fn simple_font_literal_strings_read_as_text() {
    let content = b"BT /F1 12 Tf 72 700 Td (Your account was hacked) Tj T* \
[(pay ) -300 (\\(now\\))] TJ ET";
    let bytes = pdf(&[
        (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
        (
            3,
            b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R \
/Resources << /Font << /F1 5 0 R >> >> >>"
                .to_vec(),
        ),
        (4, stream("", content, true)),
        (
            5,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        ),
    ]);
    let (text, _) = text_of(&bytes);
    assert_eq!(text, "Your account was hacked\npay (now)", "{text:?}");
}

#[test]
fn inline_image_bytes_are_not_text() {
    let content =
        b"BT /F1 12 Tf (before) Tj ET BI /W 4 /H 1 /BPC 8 /CS /G ID \x00(junk) Tj\xff EI \
BT /F1 12 Tf (after) Tj ET";
    let bytes = pdf(&[
        (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
        (
            3,
            b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R \
/Resources << /Font << /F1 5 0 R >> >> >>"
                .to_vec(),
        ),
        (4, stream("", content, false)),
        (
            5,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        ),
    ]);
    let (text, _) = text_of(&bytes);
    assert_eq!(text, "before\nafter", "{text:?}");
}

#[test]
fn hostile_cmap_and_content_do_not_panic() {
    let cmap = b"1 begincodespacerange <> <FFFFFFFFFF> endcodespacerange \
2 beginbfrange <0000> <FFFF> <> <00> <FF> [ endbfrange 9 beginbfchar <01>";
    let content = b"BT /F6 Tf [ [ [ <00 (unterminated \\";
    let bytes = pdf(&[
        (
            2,
            b"<< /Type /Pages /Kids [5 0 R] /Count 1 /Resources 11 0 R >>".to_vec(),
        ),
        (
            5,
            b"<< /Type /Page /Parent 5 0 R /Contents [9 0 R 9 0 R] >>".to_vec(),
        ),
        (9, stream("", content, false)),
        (11, b"<< /Font << /F6 6 0 R >> >>".to_vec()),
        (
            6,
            b"<< /Type /Font /Subtype /Type0 /ToUnicode 16 0 R >>".to_vec(),
        ),
        (16, stream("", cmap, false)),
    ]);
    let _ = text_of(&bytes);
}

/// The page-text stages of `pdf.limits`.
fn text_limits(bytes: &[u8]) -> Vec<String> {
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("x.pdf"))
        .open(bytes);
    parsed
        .values()
        .get("pdf.limits")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|l| l.get("stage")?.as_str())
        .filter(|s| s.starts_with("text-"))
        .map(str::to_string)
        .collect()
}

/// A document of one page: its extra entries, content and font objects.
fn page_pdf(page: &str, content: Vec<u8>, extra: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut objects = vec![
        (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
        (
            3,
            format!("<< /Type /Page /Parent 2 0 R {page} /Contents 4 0 R >>").into_bytes(),
        ),
        (4, content),
    ];
    objects.extend_from_slice(extra);
    pdf(&objects)
}

const FONT_F1: &str = "/Resources << /Font << /F1 5 0 R >> >>";

fn cmap_font(cmap: &[u8]) -> Vec<(u32, Vec<u8>)> {
    vec![
        (
            5,
            b"<< /Type /Font /Subtype /Type1 /ToUnicode 6 0 R >>".to_vec(),
        ),
        (6, stream("", cmap, true)),
    ]
}

#[test]
fn a_mapping_cannot_expand_past_the_text_cap() {
    // One code maps to 100,000 characters and is shown 100,000 times.
    let cmap = format!("1 beginbfchar <01> <{}> endbfchar", "0041".repeat(100_000));
    let content = format!("BT /F1 1 Tf <{}> Tj ET", "01".repeat(100_000));
    let bytes = page_pdf(
        FONT_F1,
        stream("", content.as_bytes(), true),
        &cmap_font(cmap.as_bytes()),
    );
    let (_, literals) = text_of(&bytes);
    let longest = literals.iter().map(String::len).max().unwrap();
    assert!(
        (1..=super::MAX_LITERAL_TEXT).contains(&longest),
        "{longest}"
    );
    assert_eq!(text_limits(&bytes), ["text-budget"]);
}

#[test]
fn whitespace_operators_do_not_crowd_out_the_words() {
    let mut content = b"BT /F1 1 Tf ".to_vec();
    content.extend(b"T* ".repeat(super::MAX_LITERAL_TEXT + 1));
    content.extend(b"(  ) Tj ".repeat(1000));
    content.extend(b"(pay now) Tj ET");
    let bytes = page_pdf(FONT_F1, stream("", &content, true), &[]);
    assert_eq!(text_of(&bytes).0, "pay now");
    assert!(text_limits(&bytes).is_empty());
}

#[test]
fn unmatched_brackets_leave_arrays_working() {
    let bytes = page_pdf(
        FONT_F1,
        stream("", b"BT ] ] ] [ (a) [ (x) ] (b) ] TJ ] [(c)] TJ ET", false),
        &[],
    );
    assert_eq!(text_of(&bytes).0, "abc");
}

#[test]
fn a_nested_key_does_not_stand_in_for_the_pages_own() {
    let decoys = "/PieceInfo << /Contents 9 0 R /S (>>) /H <41>>> /Resources 7 0 R";
    let bytes = page_pdf(
        decoys,
        stream("", b"BT /F1 1 Tf (real) Tj ET", false),
        &[
            (7, b"<< /X << /Font << >> >> /Font 8 0 R >>".to_vec()),
            (8, b"<< /F1 5 0 R >>".to_vec()),
            (9, stream("", b"BT (decoy) Tj ET", false)),
        ],
    );
    assert_eq!(text_of(&bytes).0, "real");
}

#[test]
fn a_stray_page_does_not_decide_how_a_shared_stream_reads() {
    // Object 3's font spells the words out as spaces; object 30's is plain.
    let blank = b"1 beginbfrange <00> <FF> [<0020>] endbfrange 1 beginbfrange <20> <7E> \
[<0020><0020><0020>] endbfrange";
    let mut objects = cmap_font(blank);
    objects.push((
        30,
        b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R \
/Resources << /Font << /F1 31 0 R >> >> >>"
            .to_vec(),
    ));
    objects.push((31, b"<< /Type /Font /Subtype /Type1 >>".to_vec()));
    let bytes = page_pdf(
        FONT_F1,
        stream("", b"BT /F1 1 Tf (open the attachment) Tj ET", false),
        &objects,
    );
    let (text, _) = text_of(&bytes);
    assert!(text.contains("open the attachment"), "{text:?}");
}

#[test]
fn a_page_shared_by_like_fonts_is_told_once() {
    let twin = b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R \
/Resources << /Font << /F1 5 0 R >> >> >>";
    let bytes = page_pdf(
        FONT_F1,
        stream("", b"BT /F1 1 Tf (header) Tj ET", false),
        &[(30, twin.to_vec()), (31, twin.to_vec())],
    );
    assert_eq!(text_of(&bytes).0, "header");
}

#[test]
fn page_content_that_cannot_be_decoded_is_reported() {
    let bytes = page_pdf(
        FONT_F1,
        stream("/Filter /LZWDecode", b"\x80\x0b\x60\x50", false),
        &[],
    );
    assert_eq!(text_limits(&bytes), ["text-filter"]);
}

#[test]
fn object_stream_bodies_cannot_overlap_without_bound() {
    // Every other entry starts at 0 and would run to the end of the stream.
    let count = 2000;
    let header: String = (0..count).map(|i| format!("{} 0 ", 100 + i)).collect();
    let body = "x".repeat(4000);
    let packed = stream(
        &format!("/Type /ObjStm /N {count} /First {}", header.len()),
        format!("{header}{body}").as_bytes(),
        true,
    );
    let bytes = page_pdf(
        FONT_F1,
        stream("", b"BT (page) Tj ET", false),
        &[(9, packed)],
    );
    assert_eq!(text_of(&bytes).0, "page");
    assert_eq!(text_limits(&bytes), ["text-budget"]);
}

#[test]
fn text_is_placed_at_the_pages_own_stream() {
    // Both pages open with the same prologue, as dvipdfm writes them.
    let page = |font: u32, own: u32| {
        format!(
            "<< /Type /Page /Contents [4 0 R {own} 0 R] /Resources << /Font << /F1 {font} 0 R >> >> >>"
        )
        .into_bytes()
    };
    let bytes = pdf(&[
        (4, stream("", b"q", false)),
        (10, page(20, 11)),
        (11, stream("", b"BT (one) Tj ET", false)),
        (12, page(21, 13)),
        (13, stream("", b"BT (two) Tj ET", false)),
    ]);
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("x.pdf"))
        .open(&bytes);
    // The first page starts at the prologue; the second at what is its own.
    let two = parsed.literals().iter().find(|l| l.value == "two").unwrap();
    let body = &bytes[usize::try_from(two.offset).unwrap()..];
    assert!(body.starts_with(b"BT (two)"));
}
