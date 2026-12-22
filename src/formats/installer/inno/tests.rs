#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;

const SALT: [u8; 8] = [0x0a, 0x7e, 0x2e, 0x60, 0x5e, 0x67, 0xe8, 0x05];

/// `text` as an ANSI or UTF-16LE header string.
fn encode(text: &str, unicode: bool) -> Vec<u8> {
    if unicode {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    } else {
        text.as_bytes().to_vec()
    }
}

/// A setup header for `version` naming `app`, with `password` set (or not)
/// and `code` as its compiled `[Code]` script.
fn header(
    version: Version,
    unicode: bool,
    app: &str,
    password: Option<&str>,
    code: &[u8],
) -> Vec<u8> {
    let mut out = vec![];
    for field in string_fields(version) {
        let value = match field {
            "app_name" => encode(app, unicode),
            "app_versioned_name" => encode(&format!("{app} 1.0"), unicode),
            "compiled_code" => code.to_vec(),
            _ => vec![],
        };
        out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&value);
    }
    let mut fixed = ENTRY_COUNTS * 4 + WINDOWS_VERSION_RANGE_LEN + 8;
    if !unicode {
        fixed += LEAD_BYTES_LEN;
    }
    if version < (5, 5, 7, 0) {
        fixed += 4;
    }
    if version >= (6, 0, 0, 0) {
        fixed += 9;
    }
    if version >= (5, 5, 7, 0) {
        fixed += 1;
    }
    out.resize(out.len() + fixed, 0);
    match password {
        Some(password) => {
            out.extend(digest::<Sha1>(&SALT, &encode(password, unicode)));
            out.extend_from_slice(&SALT);
        }
        None => out.resize(out.len() + 28, 0),
    }
    // Disk space and slices per disk, so the header runs past the salt.
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&1u32.to_le_bytes());
    out
}

/// A compiled script holding `literal` as a length-prefixed constant.
fn code_with(literal: &[u8]) -> Vec<u8> {
    let mut code = b"IFPS\x16\x00\x00\x00\x01\x00".to_vec();
    code.extend_from_slice(&u32::try_from(literal.len()).unwrap().to_le_bytes());
    code.extend_from_slice(literal);
    code.extend_from_slice(b"\x00\x00\x01");
    code
}

/// An installer: a loader stub that names the banner in its code, then a
/// setup-0 block holding `header`, LZMA-compressed when `compressed`.
fn installer(banner: &str, header: &[u8], compressed: bool) -> Vec<u8> {
    let payload = if compressed {
        let options = lzma_rust2::LzmaOptions::with_preset(6);
        let mut writer = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &options, true).unwrap();
        std::io::Write::write_all(&mut writer, header).unwrap();
        let stream = writer.finish().unwrap();
        let mut payload = vec![options.get_props()];
        payload.extend_from_slice(&options.dict_size.to_le_bytes());
        payload.extend(stream);
        payload
    } else {
        header.to_vec()
    };
    let mut stored = vec![];
    for chunk in payload.chunks(CHUNK_LEN) {
        stored.extend_from_slice(&crc32fast::hash(chunk).to_le_bytes());
        stored.extend_from_slice(chunk);
    }
    let mut banner_bytes = banner.as_bytes().to_vec();
    banner_bytes.resize(BANNER_LEN, 0);

    let mut data = b"MZ".to_vec();
    data.resize(512, 0);
    // The loader's own copy of the banner text, with no block after it.
    data.extend_from_slice(&banner_bytes);
    data.resize(1024, 0xcc);
    data.extend_from_slice(&banner_bytes);
    let mut fields = u32::try_from(stored.len()).unwrap().to_le_bytes().to_vec();
    fields.push(u8::from(compressed));
    data.extend_from_slice(&crc32fast::hash(&fields).to_le_bytes());
    data.extend_from_slice(&fields);
    data.extend(stored);
    data
}

#[test]
fn finds_a_password_the_ansi_header_carries() {
    let version = (5, 5, 0, 0);
    let code = code_with(b"638cd2b113670451eba");
    let head = header(
        version,
        false,
        "Darel VideoStudio",
        Some("638cd2b113670451eba"),
        &code,
    );
    let setup = setup(&installer("Inno Setup Setup Data (5.5.0)", &head, true)).unwrap();
    assert_eq!(setup.version, "5.5.0");
    assert!(!setup.unicode);
    assert_eq!(setup.app_name, "Darel VideoStudio");
    assert_eq!(setup.app_versioned_name, "Darel VideoStudio 1.0");
    assert_eq!(setup.password_check, Some(PasswordCheck::Sha1));
    assert_eq!(
        setup.embedded_password.as_deref(),
        Some("638cd2b113670451eba")
    );
}

#[test]
fn finds_a_utf16_password_in_a_unicode_header() {
    let version = (6, 0, 0, 0);
    let literal: Vec<u8> = "s3cret-pw"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    // Unicode PascalScript constants store their length in characters.
    let mut code = b"IFPS".to_vec();
    code.extend_from_slice(&9u32.to_le_bytes());
    code.extend(literal);
    let head = header(version, true, "VkontakteDJ", Some("s3cret-pw"), &code);
    let setup = setup(&installer(
        "Inno Setup Setup Data (6.0.0) (u)",
        &head,
        false,
    ))
    .unwrap();
    assert!(setup.unicode);
    assert_eq!(setup.app_name, "VkontakteDJ");
    assert_eq!(setup.embedded_password.as_deref(), Some("s3cret-pw"));
}

#[test]
fn a_password_kept_out_of_the_header_is_only_reported_as_checked() {
    let version = (5, 5, 0, 0);
    let head = header(
        version,
        false,
        "App",
        Some("typed-by-the-user"),
        &code_with(b"other"),
    );
    let setup = setup(&installer("Inno Setup Setup Data (5.5.0)", &head, true)).unwrap();
    assert_eq!(setup.password_check, Some(PasswordCheck::Sha1));
    assert_eq!(setup.embedded_password, None);
    let values = values(&setup);
    assert_eq!(values["password_check"], "sha1");
    assert!(values.get("embedded_password").is_none());
}

#[test]
fn no_password_leaves_the_check_out() {
    let version = (6, 2, 0, 0);
    let head = header(version, true, "App", None, &code_with(b"anything"));
    let setup = setup(&installer("Inno Setup Setup Data (6.2.0) (u)", &head, true)).unwrap();
    assert_eq!(setup.password_check, None);
    assert!(values(&setup).get("password_check").is_none());
}

#[test]
fn a_corrupt_chunk_is_an_error_not_a_guess() {
    let head = header((5, 5, 0, 0), false, "App", None, &code_with(b"x"));
    let mut data = installer("Inno Setup Setup Data (5.5.0)", &head, false);
    let last = data.len() - 1;
    data[last] ^= 0xff;
    assert!(setup(&data).is_err());
}

#[test]
fn a_banner_without_a_valid_block_is_ignored() {
    let mut data = b"MZ".to_vec();
    data.extend_from_slice(b"Inno Setup Setup Data (5.5.0)");
    data.resize(256, 0);
    assert!(setup(&data).is_err());
}

#[test]
fn reads_the_banner_version() {
    let banner = |text: &str| {
        let mut bytes = text.as_bytes().to_vec();
        bytes.resize(BANNER_LEN, 0);
        banner_version(&bytes)
    };
    assert_eq!(
        banner("Inno Setup Setup Data (5.5.0)"),
        Some(((5, 5, 0, 0), false))
    );
    assert_eq!(
        banner("Inno Setup Setup Data (6.4.0.1) (u)"),
        Some(((6, 4, 0, 1), true))
    );
    assert_eq!(banner("Inno Setup Setup Data (x)"), None);
}

#[test]
fn versions_outside_the_decoded_range_are_errors() {
    assert!(parse((5, 1, 0, 0), false, &[]).is_err());
    assert!(parse((7, 0, 0, 0), true, &[]).is_err());
}

/// A decoy block that fails its checksum or does not parse is passed over,
/// and one that decodes is reported beside the real header, not instead.
#[test]
fn a_decoy_block_does_not_hide_the_real_header() {
    const BANNER_TEXT: &str = "Inno Setup Setup Data (5.5.0)";
    let app = |name: &str| {
        let head = header((5, 5, 0, 0), false, name, None, &code_with(b"x"));
        installer(BANNER_TEXT, &head, false)
    };
    let real = app("Real");
    let mut corrupt = app("Corrupt");
    *corrupt.last_mut().unwrap() ^= 0xff;
    let unparsable = installer(BANNER_TEXT, b"short", false);
    for decoy in [corrupt, unparsable] {
        let setup = setup(&[decoy, real.clone()].concat()).unwrap();
        assert_eq!(setup.app_name, "Real");
        assert!(setup.others.is_empty());
    }

    let both = setup(&[app("Benign"), real.clone()].concat()).unwrap();
    assert_eq!(both.app_name, "Benign");
    assert_eq!(both.others[0].app_name, "Real");
    assert_eq!(values(&both)["others"][0]["app_name"], "Real");
    assert!(both.complete);
    // One header alone has the shape it always had.
    let one = values(&setup(&real).unwrap());
    assert!(one.get("others").is_none() && one.get("complete").is_none());

    let many = setup(&app("Benign").repeat(MAX_BLOCKS + 1)).unwrap();
    assert_eq!(many.others.len(), MAX_BLOCKS - 1);
    assert_eq!(values(&many)["complete"], false);
}
