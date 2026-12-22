use super::*;

#[test]
fn compiled_jxa_exposes_its_javascript_without_a_filename() {
    let source = "'é⚙️'.length";
    let mut bytes = JXA_MAGIC.to_vec();
    plist::to_writer_binary(&mut bytes, &json!({ "script": source })).unwrap();
    bytes.extend_from_slice(JXA_FOOTER);

    let parsed = crate::open(&bytes);
    assert_eq!(parsed.fileid().file_type(), crate::FileType::AppleScript);
    assert!(parsed.errors().is_empty());
    let scripts: Vec<_> = parsed.embedded_sources().collect();
    assert_eq!(scripts.len(), 1);
    assert_eq!(scripts[0].file_type, Some(crate::FileType::JavaScript));
    assert_eq!(scripts[0].source, source);
    assert_eq!(
        parsed.values().as_json().pointer(&scripts[0].pointer),
        Some(&json!(source))
    );
}

#[test]
fn malformed_compiled_jxa_reports_a_parse_error() {
    let mut bytes = JXA_MAGIC.to_vec();
    bytes.extend_from_slice(b"bplist00broken");
    let parsed = crate::open(&bytes);
    assert!(!parsed.errors().is_empty());
    assert_eq!(parsed.embedded_sources().count(), 0);
}

#[test]
fn compiled_base64_exposes_decoded_text_without_changing_call_arguments() {
    let bytes = include_bytes!("../../../tests/fixtures/base64.scpt");
    let parsed = crate::open(bytes);
    let literals = parsed.literals();
    let encoded = literals
        .iter()
        .find(|s| s.value == "cHJpbnRmICclc1xuJyAnU0NQVF9CQVNFNjRfT0sn")
        .unwrap();
    let decoded = literals
        .iter()
        .find(|s| s.value == "printf '%s\\n' 'SCPT_BASE64_OK'")
        .unwrap();
    assert_eq!(decoded.offset, encoded.offset);
    assert_eq!(encoded.encoding, Some(LiteralEncoding::Utf16be));
    assert_eq!(decoded.method, Some(LiteralMethod::ScptBase64));
    assert!(parsed.symbols().iter().any(|s| matches!(s,
        Symbol::Call { target: Some(name), args, .. }
        if name == "syso.exec" && matches!(args.as_slice(), [Arg::Expression]))));
    assert!(parsed.errors().is_empty());
    let restored: crate::output::Literals =
        serde_json::from_str(&serde_json::to_string(literals).unwrap()).unwrap();
    assert!(restored.iter().any(|s| s.value == decoded.value
        && s.offset == encoded.offset
        && s.method == Some(LiteralMethod::ScptBase64)));
}

#[test]
fn legacy_text_is_skipped_and_native_unicode_is_kept() {
    // FAS-12 stores single-byte text here; even byte length proves nothing.
    let bytes = b"FasdUAS 1.101.10\x0c\0\0\0\0\0\x04ABCD\0\0";
    let parsed = crate::open(bytes);
    assert!(
        !parsed
            .literals()
            .iter()
            .any(|s| s.method == Some(LiteralMethod::ScptLiteral))
    );
    let bytes = fixture::compiled();
    let parsed = crate::open(&bytes);
    assert!(parsed.literals().iter().any(|s| s.value == "Hello World"
        && s.method == Some(LiteralMethod::ScptLiteral)
        && s.encoding == Some(LiteralEncoding::Utf16be)));
}

#[test]
fn shared_payloads_and_invalid_text_are_decoded_at_most_once() {
    let mut parsed = parser::Parsed {
        nodes: vec![parser::Node {
            offset: 100,
            value: Value::Bytes {
                tag: None,
                data: vec![0, b'A', 0, b'B'],
            },
        }],
        root: 0,
        version: "1.10".into(),
        truncated: None,
    };
    let mut reader = TextReader::new(6);
    assert_eq!(reader.read(&parsed, &[0]), Some((100, "AB".into())));
    for _ in 0..4096 {
        assert!(reader.read(&parsed, &[0]).is_none());
    }
    assert_eq!(reader.remaining, 2);
    assert!(!reader.limited);
    parsed.nodes.push(parser::Node {
        offset: 200,
        value: Value::Bytes {
            tag: None,
            data: vec![0xd8, 0], // Unpaired UTF-16 surrogate.
        },
    });
    assert!(reader.read(&parsed, &[1]).is_none());
    assert_eq!(reader.remaining, 0);
    assert!(reader.read(&parsed, &[1]).is_none());
    assert!(!reader.limited);
    parsed.nodes.push(parser::Node {
        offset: 300,
        value: Value::Bytes {
            tag: None,
            data: vec![0, b'C'],
        },
    });
    assert!(reader.read(&parsed, &[2]).is_none());
    assert!(reader.limited);
    assert_eq!(reader.remaining, 0);
}

#[test]
fn stored_text_budget_is_reported() {
    let size = MAX_LITERAL_BYTES + 2;
    // Native Unicode vector referencing a long untyped data record.
    let mut bytes = b"FasdUAS 1.101.10\x0e\0\0\0\x01\xb1\0\x01\x13\0\x01\0\0".to_vec();
    bytes.extend_from_slice(&(size as u32).to_be_bytes());
    bytes.resize(bytes.len() + size, 0);
    let mut sinks = crate::formats::Sinks::default();
    extract(&bytes, sinks.ctx()).unwrap();
    let values = sinks.values;
    assert!(sinks.strings.literals.is_empty());
    assert_eq!(
        values.get("scpt.limits"),
        Some(&json!([
            {"reason": "stored text work limit reached"}
        ]))
    );
}

#[test]
fn shebang_prefixed_compiled_script_is_extracted() {
    let mut bytes = b"#!/usr/bin/osascript\n".to_vec();
    bytes.extend_from_slice(&fixture::compiled());
    let parsed = crate::open(&bytes);
    assert_eq!(parsed.fileid().file_type(), crate::FileType::AppleScript);
    assert!(
        parsed
            .literals()
            .iter()
            .any(|s| s.value == "Hello World" && s.method == Some(LiteralMethod::ScptLiteral))
    );
}

#[test]
fn shebang_prefixed_plaintext_is_not_parsed() {
    let bytes = b"#!/usr/bin/osascript\ndo shell script \"id\"\n";
    let parsed = crate::open(bytes);
    assert_eq!(parsed.fileid().file_type(), crate::FileType::AppleScript);
    assert!(parsed.errors().is_empty());
}

#[test]
fn compiler_fixture_exposes_literals_calls_and_no_variable_imports() {
    let bytes = fixture::compiled();
    let parsed = crate::open(&bytes);
    assert!(parsed.literals().iter().any(|s| s.value == "Hello World"));
    assert!(parsed.symbols().iter().any(|s| matches!(s,
        Symbol::Call { target: Some(name), args, .. }
        if name == "greet" && matches!(args.as_slice(), [Arg::Number { value: 1, .. }]))));
    assert!(!parsed.symbols().iter().any(|s| matches!(s,
        Symbol::Import { name, .. } if name == "x" || name == "greet")));
    assert!(parsed.errors().is_empty());
}

#[test]
fn obfuscated_stealer_exposes_commands_and_stored_targets() {
    let Some(bytes) = crate::test_corpus::sample("scpt/stage4.scpt.zst") else {
        return;
    };
    let parsed = crate::open(&bytes);
    let literals = parsed.literals();
    assert!(literals.iter().any(|s| s.value == "Cookies.binarycookies"));
    assert!(literals.iter().any(|s| s.value == "NoteStore.sqlite"));
    assert!(
        literals
            .iter()
            .any(|s| s.value.contains("ditto -c -k --sequesterRsrc"))
    );
    assert!(
        literals
            .iter()
            .any(|s| s.value.contains("com.apple.quarantine"))
    );
    assert!(
        literals
            .iter()
            .filter(|s| s.method == Some(LiteralMethod::ScptConstant))
            .count()
            >= 839
    );
    assert!(literals.iter().all(|s| s.offset < bytes.len() as u64));
    assert!(parsed.symbols().iter().any(|s| matches!(s,
        Symbol::Call { target: Some(name), args, offset: Some(offset) }
        if name == "syso.exec" && *offset < bytes.len() as u64 && matches!(args.first(),
            Some(Arg::String { value }) if value == "security find-generic-password -w -s 'Chrome Safe Storage' 2>/dev/null"))));
    assert!(parsed.errors().is_empty());
}

/// `file.binary` follows a successful parse, never the magic alone: source
/// that merely starts with `Fasd` stays text, or prepending four bytes would
/// switch a consumer's text rules off.
#[test]
fn only_a_parsed_compiled_script_is_binary() {
    let binary = |bytes: &[u8]| {
        crate::OpenOptions::new()
            .file_type(crate::FileType::AppleScript)
            .open(bytes)
            .metrics()
            .get("file.binary")
            == Some(1.0)
    };
    assert!(binary(&fixture::compiled()));
    assert!(!binary(b"set x to \"Fasd\"\ndisplay dialog x\n"));
    assert!(!binary(b"Fasd is not compiled\n"));
    assert!(!binary(b"FasdUAS"));
}

#[test]
fn shebang_prefixed_compiled_jxa_extracts_jxa_source() {
    let mut bytes = b"#!/usr/bin/osascript -l JavaScript\nJsOsaDAS1.001.00".to_vec();
    plist::to_writer_binary(
        &mut bytes,
        &serde_json::json!({ "script": "ObjC.import('Foundation'); console.log('jxa-ok');" }),
    )
    .expect("plist");
    bytes.extend_from_slice(b"jscr\0\x01\0\x0c\xfa\xde\xde\xad");
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("payload.scpt"))
        .open(&bytes);
    assert_eq!(parsed.fileid.file_type(), crate::FileType::AppleScript);
    assert_eq!(
        parsed
            .values()
            .lookup(crate::value_key!("scpt.jxa_source"))
            .and_then(serde_json::Value::as_str),
        Some("ObjC.import('Foundation'); console.log('jxa-ok');")
    );
}

/// A plist whose arrays each name the next twice expands exponentially when
/// it is read as a tree.
#[test]
fn compiled_jxa_with_shared_plist_objects_is_refused() {
    let levels = 60u8;
    let mut plist = b"bplist00".to_vec();
    let mut offsets = Vec::new();
    // Object 0: {"script": <array 2>}; object 1: the key.
    offsets.push(plist.len());
    plist.extend_from_slice(&[0xD1, 1, 2]);
    offsets.push(plist.len());
    plist.extend_from_slice(b"\x56script");
    for level in 0..levels {
        offsets.push(plist.len());
        plist.extend_from_slice(&[0xA2, level + 3, level + 3]);
    }
    offsets.push(plist.len());
    plist.extend_from_slice(b"\x51x");
    let table = plist.len();
    for &offset in &offsets {
        plist.extend_from_slice(&u16::try_from(offset).unwrap().to_be_bytes());
    }
    plist.extend_from_slice(&[0, 0, 0, 0, 0, 0, 2, 1]);
    for field in [offsets.len(), 0, table] {
        plist.extend_from_slice(&(field as u64).to_be_bytes());
    }
    let mut bytes = JXA_MAGIC.to_vec();
    bytes.extend_from_slice(&plist);
    bytes.extend_from_slice(JXA_FOOTER);
    let parsed = crate::open(&bytes);
    assert!(!parsed.errors().is_empty());
    assert_eq!(parsed.embedded_sources().count(), 0);
}
