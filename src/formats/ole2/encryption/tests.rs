use super::*;

/// An agile descriptor as Office writes it, around a password key encryptor
/// whose verifier was built for `VelvetSweatshop` at 1,000 spins.
fn agile_xml(spin_count: u32) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<encryption xmlns="http://schemas.microsoft.com/office/2006/encryption" xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><keyData saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="AAECAwQFBgcICQoLDA0ODw=="/><keyEncryptors><keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><p:encryptedKey spinCount="{spin_count}" saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="AAECAwQFBgcICQoLDA0ODw==" encryptedVerifierHashInput="Gw51a4qOraudHqbbET11aw==" encryptedVerifierHashValue="PHaHsSWL8cVG/NJ8PtLSPiaivQdzhh2O74Oz9RD7l+axJD4I+2Hry4rQZ8RmlwsDsX7drIf6yeub+cviH13fmQ==" encryptedKeyValue="AAAAAAAAAAAAAAAAAAAAAA=="/></keyEncryptor></keyEncryptors></encryption>"#
    )
}

#[test]
fn agile_descriptor_reports_cipher_and_encryptor() {
    let facts = agile(agile_xml(1000).as_bytes()).unwrap();
    assert_eq!(facts.method, "agile");
    assert_eq!(facts.cipher.as_deref(), Some("AES"));
    assert_eq!(facts.chaining.as_deref(), Some("CBC"));
    assert_eq!(facts.hash.as_deref(), Some("SHA512"));
    assert_eq!(facts.key_bits, Some(256));
    assert_eq!(facts.spin_count, Some(1000));
    assert_eq!(facts.key_encryptors, ["password"]);
}

#[test]
fn agile_default_password_is_recognized() {
    let facts = agile(agile_xml(1000).as_bytes()).unwrap();
    assert_eq!(facts.default_password, Some(true));
}

/// Same verifier, different derivation: the default password does not open it.
#[test]
fn agile_other_password_is_not_default() {
    let facts = agile(agile_xml(999).as_bytes()).unwrap();
    assert_eq!(facts.default_password, Some(false));
}

/// A spin count past what Office writes is reported, not run.
#[test]
fn agile_excessive_spin_count_is_not_checked() {
    let facts = agile(agile_xml(5_000_000).as_bytes()).unwrap();
    assert_eq!(facts.spin_count, Some(5_000_000));
    assert_eq!(facts.default_password, None);
}

/// A standard (binary) AES-128 `EncryptionInfo` whose verifier was built
/// for `VelvetSweatshop`.
fn standard_info(salt_byte_flip: bool) -> Vec<u8> {
    let csp: Vec<u8> = "Microsoft Enhanced RSA and AES Cryptographic Provider\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut header = Vec::new();
    for field in [0x24u32, 0, 0x660E, 0x8004, 128, 0x18, 0, 0] {
        header.extend(field.to_le_bytes());
    }
    header.extend(&csp);
    let mut info = Vec::new();
    info.extend(3u16.to_le_bytes());
    info.extend(2u16.to_le_bytes());
    info.extend(0x24u32.to_le_bytes());
    info.extend(u32::try_from(header.len()).unwrap().to_le_bytes());
    info.extend(&header);
    let mut salt: Vec<u8> = (0x20..0x30).collect();
    if salt_byte_flip {
        salt[0] ^= 1;
    }
    info.extend(16u32.to_le_bytes());
    info.extend(&salt);
    info.extend(hex("ff9fe3118a354b71f304011ef91aea49"));
    info.extend(20u32.to_le_bytes());
    info.extend(hex(
        "7b67746da03fb5347f693f32f28cead9fc5d708720637166b733a69bf08ce84f",
    ));
    info
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn standard_header_reports_cipher_and_provider() {
    let facts = standard(&standard_info(false)).unwrap();
    assert_eq!(facts.method, "standard");
    assert_eq!(facts.cipher.as_deref(), Some("AES"));
    assert_eq!(facts.key_bits, Some(128));
    assert_eq!(
        facts.provider.as_deref(),
        Some("Microsoft Enhanced RSA and AES Cryptographic Provider")
    );
    assert_eq!(facts.default_password, Some(true));
}

#[test]
fn standard_other_password_is_not_default() {
    let facts = standard(&standard_info(true)).unwrap();
    assert_eq!(facts.default_password, Some(false));
}

/// AES has three key sizes. Any other declared size is refused before it
/// becomes an allocation.
#[test]
fn key_sizes_aes_does_not_have_are_refused() {
    for bits in ["0", "129", "4294967288", "18446744073709551608"] {
        let xml = agile_xml(1000).replace(r#"keyBits="256""#, &format!(r#"keyBits="{bits}""#));
        let facts = agile(xml.as_bytes()).unwrap();
        assert_eq!(facts.default_password, None, "{bits}");
        assert_eq!(facts.spin_count, Some(1000));
    }
    let mut info = standard_info(false);
    info[12 + 16..12 + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(standard(&info).unwrap().default_password, None);
}

/// A count past the default, which Excel still opens, is checked; one past
/// the limit is reported as not checked.
#[test]
fn a_skipped_password_check_is_a_reported_limit() {
    let limits = |spins: u32| {
        let mut cfb = cfb::CompoundFile::create(std::io::Cursor::new(Vec::new())).unwrap();
        let mut info = vec![4, 0, 4, 0, 0x40, 0, 0, 0];
        info.extend(agile_xml(spins).into_bytes());
        std::io::Write::write_all(&mut cfb.create_stream("/EncryptionInfo").unwrap(), &info)
            .unwrap();
        let mut limits = Limits::default();
        let (mut values, mut metrics) = (Values::new(), Metrics::new());
        extract(
            &mut cfb,
            &mut values,
            &mut metrics,
            &mut limits,
            &mut Errors::new(),
        );
        limits.emit(&mut values, value_key!("office.limits"));
        (
            metrics.get("office.encryption.default_password").is_some(),
            values.get("office.limits").is_some(),
        )
    };
    assert_eq!(limits(100_001), (true, false));
    assert_eq!(limits(MAX_SPIN_COUNT + 1), (false, true));
}
