use std::io::{Cursor, Write};

use super::{MAX_LITERAL_TEXT, MAX_TEXT};

use zip::CompressionMethod;
use zip::write::{SimpleFileOptions, ZipWriter};

/// Deflated, as Word writes them: the text is in no byte scan of the file.
fn build(members: &[(&str, &str)]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::<u8>::new());
    {
        let mut w = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (path, body) in members {
            w.start_file(*path, opts).unwrap();
            w.write_all(body.as_bytes()).unwrap();
        }
        w.finish().unwrap();
    }
    buf.into_inner()
}

const TYPES: &str = r#"<?xml version="1.0"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;

const DOCUMENT: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:body>
<w:p><w:r><w:t>مبروك</w:t></w:r><w:r><w:t xml:space="preserve"> لقد ربحت </w:t></w:r><w:r><w:t>1,000,000$</w:t></w:r></w:p>
<w:p><w:r><w:t>Contact</w:t><w:tab/><w:t>claims@example.test</w:t></w:r>
<w:r><w:instrText> HYPERLINK "x" </w:instrText></w:r><w:del><w:r><w:delText>gone</w:delText></w:r></w:del></w:p>
</w:body></w:document>"#;

fn parsed(bytes: &[u8]) -> (String, Vec<String>) {
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("x.doc"))
        .open(bytes);
    let text = parsed
        .values()
        .get("office.text")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let literals = parsed.literals().iter().map(|l| l.value.clone()).collect();
    (text, literals)
}

#[test]
fn word_body_text_is_extracted() {
    let bytes = build(&[
        ("[Content_Types].xml", TYPES),
        ("word/document.xml", DOCUMENT),
    ]);
    let (text, literals) = parsed(&bytes);
    assert_eq!(
        text, "مبروك لقد ربحت 1,000,000$\nContact claims@example.test",
        "{text:?}"
    );
    assert!(
        literals.iter().any(|l| l.contains("لقد ربحت")),
        "{literals:?}"
    );
}

#[test]
fn shared_strings_and_slides_are_extracted() {
    let types = r#"<?xml version="1.0"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
</Types>"#;
    let shared = r#"<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2">
<si><t>Invoice overdue</t></si><si><r><t>Enable </t></r><r><t>editing</t></r></si></sst>"#;
    let bytes = build(&[
        ("[Content_Types].xml", types),
        (
            "xl/workbook.xml",
            r#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>"#,
        ),
        ("xl/sharedStrings.xml", shared),
    ]);
    let (text, _) = parsed(&bytes);
    assert_eq!(text, "Invoice overdue\nEnable editing", "{text:?}");
}

#[test]
fn malformed_part_is_skipped() {
    let bytes = build(&[
        ("[Content_Types].xml", TYPES),
        ("word/document.xml", "<w:document><w:t>unclosed"),
    ]);
    let (text, _) = parsed(&bytes);
    assert!(text.is_empty());
}

fn limit_stages(bytes: &[u8]) -> Vec<String> {
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("x.docx"))
        .open(bytes);
    parsed
        .values()
        .get("office.limits")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|l| l["stage"].as_str().map(str::to_string))
        .collect()
}

/// Word finds its body by relationship and content type, so a body under
/// any other name is still the document's text.
#[test]
fn a_body_under_another_name_is_read() {
    let types = TYPES.replace("/word/document.xml", "/word/body.xml");
    let bytes = build(&[("[Content_Types].xml", &types), ("word/body.xml", DOCUMENT)]);
    let (text, _) = parsed(&bytes);
    assert!(text.contains("claims@example.test"), "{text:?}");
    assert!(limit_stages(&bytes).is_empty());
}

#[test]
fn text_cut_by_a_cap_is_reported() {
    let document = |len: usize| {
        DOCUMENT.replace(
            "<w:body>",
            &format!(
                "<w:body><w:p><w:r><w:t>{}</w:t></w:r></w:p>",
                "x".repeat(len)
            ),
        )
    };
    for (len, stages) in [
        (MAX_TEXT / 2, vec![]),
        (MAX_TEXT, vec!["text"]),
        (MAX_LITERAL_TEXT, vec!["text-parts", "text"]),
    ] {
        let bytes = build(&[
            ("[Content_Types].xml", TYPES),
            ("word/document.xml", &document(len)),
        ]);
        assert_eq!(limit_stages(&bytes), stages, "{len}");
    }
}
