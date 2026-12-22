use super::*;
use std::io::Write as _;

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(data).unwrap();
    z.finish().unwrap()
}

fn container(stream_at: usize, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; stream_at];
    out[..10].copy_from_slice(MAGIC);
    out[0x1e..0x20].copy_from_slice(&u16::try_from(stream_at - 46).unwrap().to_le_bytes());
    out.extend(zlib(body));
    out
}

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn ole() -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    cfb::CompoundFile::create(&mut buf).unwrap();
    buf.into_inner()
}

#[test]
fn finds_parts_in_xml_and_mime_bodies() {
    let part = container(0x32, b"payload");
    let encoded = b64(&part);
    let (a, b) = encoded.split_at(40);
    let xml = format!("<w:binData w:name=\"editdata.mso\">{a}\r\n{b}</w:binData>");
    let found = parts(xml.as_bytes());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].1, part);
    assert_eq!(&xml[found[0].0..found[0].0 + 14], "QWN0aXZlTWltZQ");
    let mime = format!("Content-Type: application/x-mso\r\n\r\n{a}\r\n{b}\r\n\r\n------=_NextPart");
    assert_eq!(parts(mime.as_bytes()).len(), 1);
}

#[test]
fn anchor_inside_a_run_or_undecodable_is_skipped() {
    // The anchor mid-run is not at decoded offset 0.
    let mid = format!("<a>AAAA{}</a>", b64(&container(0x32, b"x")));
    assert!(parts(mid.as_bytes()).is_empty());
    // Not valid base64 once collected.
    assert!(parts(b"<a>QWN0aXZlTWltZQ=A=</a>").is_empty());
    assert!(parts(b"").is_empty());
    assert!(parts(b"QWN0aXZlTWltZQ").is_empty());
}

#[test]
fn compound_file_from_declared_word_and_scanned_offsets() {
    let doc = ole();
    assert_eq!(
        compound_file(&container(0x32, &doc), 1 << 20),
        Some(doc.clone())
    );
    assert_eq!(
        compound_file(&container(0x22a, &doc), 1 << 20),
        Some(doc.clone())
    );
    // A header pointing elsewhere: found by the scan.
    let mut odd = container(0x40, &doc);
    odd[0x1e] = 0xee;
    assert_eq!(compound_file(&odd, 1 << 20), Some(doc.clone()));
    // Past the cap, or not a compound file, or not ActiveMime: nothing.
    assert_eq!(compound_file(&container(0x32, &doc), 16), None);
    assert_eq!(compound_file(&container(0x32, b"plain"), 1 << 20), None);
    let mut renamed = container(0x32, &doc);
    renamed[0] = b'a';
    assert_eq!(compound_file(&renamed, 1 << 20), None);
}

#[test]
fn many_fake_streams_are_tried_a_bounded_number_of_times() {
    // A window full of valid zlib headers, each a bomb that never yields a
    // compound file: only MAX_ATTEMPTS inflate, so the work is bounded.
    let bomb = zlib(&vec![0u8; 4 << 20]);
    let mut data = MAGIC.to_vec();
    data.resize(0x20, 0);
    while data.len() < SCAN_WINDOW {
        data.extend_from_slice(&bomb);
    }
    let start = std::time::Instant::now();
    assert_eq!(compound_file(&data, 8 << 20), None);
    assert!(start.elapsed().as_secs() < 10);
}

#[test]
fn a_run_is_read_once_however_many_anchors_it_holds() {
    let part = b64(&container(0x32, b"payload"));
    // A run of anchors that never decodes to a part, then a real one.
    let text = format!("<a>{}=</a><b>{part}</b>", "QWN0aXZlTWltZQ".repeat(5000));
    let found = parts(text.as_bytes());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, text.find("<b>").unwrap() + 3);
}
