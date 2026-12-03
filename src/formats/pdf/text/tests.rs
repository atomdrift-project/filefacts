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
