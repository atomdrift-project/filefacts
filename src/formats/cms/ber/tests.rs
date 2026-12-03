use super::{COPIED, to_der};

#[test]
fn definite_der_passes_through_unchanged() {
    let der = [0x30, 0x06, 0x02, 0x01, 0x05, 0x04, 0x01, 0xAA];
    assert_eq!(to_der(&der).unwrap(), der);
}

#[test]
fn indefinite_lengths_become_definite() {
    // SEQUENCE (indefinite) { INTEGER 5 } EOC, then trailing padding.
    let ber = [0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00, 0x00, 0x00];
    assert_eq!(to_der(&ber).unwrap(), [0x30, 0x03, 0x02, 0x01, 0x05]);
}

#[test]
fn non_minimal_lengths_are_shortened() {
    let ber = [0x04, 0x82, 0x00, 0x02, 0xAA, 0xBB];
    assert_eq!(to_der(&ber).unwrap(), [0x04, 0x02, 0xAA, 0xBB]);
}

#[test]
fn constructed_octet_strings_are_folded() {
    // OCTET STRING (constructed, indefinite) { "ab", "c" } EOC.
    let ber = [
        0x24, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c', 0x00, 0x00,
    ];
    assert_eq!(to_der(&ber).unwrap(), [0x04, 0x03, b'a', b'b', b'c']);
}

#[test]
fn long_contents_get_a_long_form_length() {
    let mut ber = vec![0x30, 0x80, 0x04, 0x81, 0xC8];
    ber.extend([0u8; 200]);
    ber.extend([0x00, 0x00]);
    let der = to_der(&ber).unwrap();
    assert_eq!(der.get(..3), Some(&[0x30, 0x81, 0xCB][..]));
    assert_eq!(der.len(), 3 + 203);
}

#[test]
fn malformed_input_is_rejected() {
    // Primitive element with an indefinite length.
    assert!(to_der(&[0x04, 0x80, 0x00, 0x00]).is_none());
    // Missing end-of-contents.
    assert!(to_der(&[0x30, 0x80, 0x02, 0x01, 0x05]).is_none());
    // Length past the input.
    assert!(to_der(&[0x04, 0x05, 0x01]).is_none());
    // A constructed OCTET STRING holding something other than chunks.
    assert!(to_der(&[0x24, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00]).is_none());
}

#[test]
fn nesting_beyond_the_cap_is_rejected() {
    let mut ber = Vec::new();
    for _ in 0..100 {
        ber.extend([0x30, 0x80]);
    }
    for _ in 0..100 {
        ber.extend([0x00, 0x00]);
    }
    assert!(to_der(&ber).is_none());
}

#[test]
fn deep_nesting_copies_each_content_byte_once() {
    // 60 indefinite SEQUENCEs around a 4 KiB OCTET STRING: normalizing must
    // copy the string once, not once per enclosing level.
    let mut ber = Vec::new();
    for _ in 0..60 {
        ber.extend([0x30, 0x80]);
    }
    ber.extend([0x04, 0x82, 0x10, 0x00]);
    ber.extend([0xAB; 4096]);
    for _ in 0..60 {
        ber.extend([0x00, 0x00]);
    }
    COPIED.with(|copied| copied.set(0));
    let der = to_der(&ber).unwrap();
    // Every SEQUENCE gets a four-byte header: tag, 0x82, two length octets.
    assert_eq!(der.len(), 4100 + 60 * 4);
    assert_eq!(COPIED.with(std::cell::Cell::get), 4096);
}

#[test]
fn repeated_certificates_are_dropped() {
    use super::dedupe_certificates;
    // SignedData SEQUENCE { INTEGER 1, [0] { certA, certB, certA }, SET {} }
    // with stand-in "certificates" (OCTET STRINGs keep the test small).
    let cert_a = [0x04, 0x02, 0xAA, 0xBB];
    let cert_b = [0x04, 0x01, 0xCC];
    let mut certs = Vec::new();
    certs.extend_from_slice(&cert_a);
    certs.extend_from_slice(&cert_b);
    certs.extend_from_slice(&cert_a);
    let mut body = vec![0x02, 0x01, 0x01, 0xA0, u8::try_from(certs.len()).unwrap()];
    body.extend_from_slice(&certs);
    body.extend_from_slice(&[0x31, 0x00]);
    let mut signed_data = vec![0x30, u8::try_from(body.len()).unwrap()];
    signed_data.extend_from_slice(&body);

    let deduped = dedupe_certificates(&signed_data).unwrap();
    let expected = [
        0x30, 0x0E, 0x02, 0x01, 0x01, 0xA0, 0x07, 0x04, 0x02, 0xAA, 0xBB, 0x04, 0x01, 0xCC, 0x31,
        0x00,
    ];
    assert_eq!(deduped, expected);
}

#[test]
fn certificates_without_repeats_are_left_alone() {
    use super::dedupe_certificates;
    let signed_data = [
        0x30, 0x09, 0x02, 0x01, 0x01, 0xA0, 0x02, 0x05, 0x00, 0x31, 0x00,
    ];
    assert!(dedupe_certificates(&signed_data).is_none());
}
