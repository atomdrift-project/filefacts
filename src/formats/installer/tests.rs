#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;
use crate::formats::embedded::{EmbeddedKind, scan};

/// A 256-byte buffer with a DOS header: enough for marker scanning.
fn pe_stub() -> Vec<u8> {
    let mut buf = vec![0u8; 256];
    buf[..2].copy_from_slice(b"MZ");
    buf
}

/// A minimal valid PE32 image at `offset`.
fn make_synthetic_pe(buf: &mut Vec<u8>, offset: usize) {
    if buf.len() < offset + 4096 {
        buf.resize(offset + 4096, 0);
    }
    buf[offset..offset + 2].copy_from_slice(b"MZ");
    buf[offset + 0x3C..offset + 0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = offset + 0x80;
    buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
    buf[pe + 4..pe + 6].copy_from_slice(&0x014Cu16.to_le_bytes());
    buf[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
    buf[pe + 20..pe + 22].copy_from_slice(&0x00E0u16.to_le_bytes());
    buf[pe + 24..pe + 26].copy_from_slice(&0x010Bu16.to_le_bytes());
    buf[pe + 80..pe + 84].copy_from_slice(&4096u32.to_le_bytes());
    let section = pe + 24 + 0xE0;
    buf[section + 16..section + 20].copy_from_slice(&512u32.to_le_bytes());
    buf[section + 20..section + 24].copy_from_slice(&512u32.to_le_bytes());
}

fn image(offset: usize, size: usize, format: Option<&'static str>) -> EmbeddedBinary {
    EmbeddedBinary {
        offset,
        kind: EmbeddedKind::Pe32,
        size,
        encoding: None,
        format,
    }
}

fn kind(data: &[u8], embedded: &[EmbeddedBinary]) -> Option<&'static str> {
    detect(data, embedded).map(|(kind, _)| kind)
}

#[test]
fn nsis_needs_its_header_and_a_string() {
    let mut data = pe_stub();
    data.extend_from_slice(NSIS_DEADBEEF);
    assert_eq!(kind(&data, &[]), None);
    data.extend_from_slice(b"NSIS Error");
    assert_eq!(detect(&data, &[]), Some(("nsis", Some(256))));
}

#[test]
fn inno_marker() {
    let mut data = pe_stub();
    data.extend_from_slice(INNO_MARKER);
    assert_eq!(detect(&data, &[]), Some(("inno", Some(256))));
}

#[test]
fn inno_takes_precedence_over_a_weak_nsis_marker() {
    let mut data = pe_stub();
    data.extend_from_slice(INNO_MARKER);
    data.extend_from_slice(NSIS_DEADBEEF);
    assert_eq!(kind(&data, &[]), Some("inno"));
}

#[test]
fn markers_inside_an_embedded_image_are_the_childs() {
    let mut data = vec![0u8; 1024];
    data[..2].copy_from_slice(b"MZ");
    data[512..514].copy_from_slice(b"MZ");
    data[576..576 + INNO_MARKER.len()].copy_from_slice(INNO_MARKER);
    assert_eq!(kind(&data, &[image(512, 512, Some("inno"))]), None);

    let mut nsis = vec![0u8; 1024];
    nsis[..2].copy_from_slice(b"MZ");
    nsis[576..580].copy_from_slice(NSIS_DEADBEEF);
    nsis[608..618].copy_from_slice(b"NSIS Error");
    assert_eq!(kind(&nsis, &[image(512, 512, Some("nsis"))]), None);
}

#[test]
fn a_root_marker_still_counts_beside_a_nested_one() {
    let mut data = vec![0u8; 1024];
    data[..2].copy_from_slice(b"MZ");
    data[256..256 + INNO_MARKER.len()].copy_from_slice(INNO_MARKER);
    data[576..576 + INNO_MARKER.len()].copy_from_slice(INNO_MARKER);
    assert_eq!(
        detect(&data, &[image(512, 512, Some("inno"))]),
        Some(("inno", Some(256)))
    );
}

#[test]
fn the_scanners_span_keeps_a_nested_installer_off_the_host() {
    let mut data = vec![0u8; 8192];
    data[..2].copy_from_slice(b"MZ");
    make_synthetic_pe(&mut data, 512);
    data[1536..1536 + INNO_MARKER.len()].copy_from_slice(INNO_MARKER);
    let embedded = scan(&data);
    assert!(
        embedded
            .iter()
            .any(|e| e.offset == 512 && e.format == Some("inno"))
    );
    assert_eq!(kind(&data, &embedded), None);
}

#[test]
fn nuitka_needs_its_runtime_and_payload_outside_embedded_images() {
    let mut data = pe_stub();
    data.extend_from_slice(b"NUITKA_ONEFILE_PARENT\0");
    let payload = data.len();
    data.extend_from_slice(NUITKA_PAYLOAD);
    data.extend_from_slice(b"compressed records");
    assert_eq!(detect(&data, &[]), Some(("nuitka", Some(payload))));
    let len = data.len();
    assert_eq!(kind(&data, &[image(payload, len - payload, None)]), None);
    assert_eq!(kind(b"MZNUITKA_ONEFILE_PARENT", &[]), None);
}

#[test]
fn nuitka_table_of_contents_needs_no_marker() {
    let mut data = pe_stub();
    data.extend_from_slice(b"NUITKA_ONEFILE_PARENT\0");
    let payload = data.len();
    let (table, body) = (b"table of contents", [ZSTD_MAGIC, b" members"].concat());
    data.extend_from_slice(&(table.len() as u64).to_le_bytes());
    data.extend_from_slice(&(body.len() as u64).to_le_bytes());
    data.extend_from_slice(table);
    data.extend_from_slice(&body);
    assert_eq!(detect(&data, &[]), Some(("nuitka", Some(payload))));
    // The payload of an embedded program is not the host's.
    let len = data.len();
    assert_eq!(kind(&data, &[image(payload, len - payload, None)]), None);
    // Without the runtime the same bytes are not a payload, nor is a body
    // that runs past the end of the file.
    assert_eq!(kind(&[b"MZ", &data[payload..]].concat(), &[]), None);
    assert_eq!(kind(&data[..len - 1], &[]), None);
}

#[test]
fn iexpress_needs_its_resources_and_a_bounded_cabinet() {
    let mut data = b"MZ".to_vec();
    for name in ["CABINET", "RUNPROGRAM"] {
        data.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
    }
    let start = data.len();
    let mut cab = [0_u8; 64];
    cab[..4].copy_from_slice(b"MSCF");
    cab[8..12].copy_from_slice(&64_u32.to_le_bytes());
    cab[16..20].copy_from_slice(&44_u32.to_le_bytes());
    cab[24..30].copy_from_slice(&[3, 1, 1, 0, 1, 0]);
    data.extend(cab);
    assert_eq!(detect(&data, &[]), Some(("iexpress", Some(start))));
    assert_eq!(kind(&data[..start + 48], &[]), None);
    let mut version_only = b"MZ Microsoft wextract.pdb".to_vec();
    version_only.extend(cab);
    assert_eq!(kind(&version_only, &[]), None);
    data[start + 28] = 0;
    assert_eq!(kind(&data, &[]), None);
}

#[test]
fn nothing_in_benign_or_empty_data() {
    assert_eq!(
        kind(b"a normal binary without installer markers", &[]),
        None
    );
    assert_eq!(kind(&[], &[]), None);
}

#[test]
fn emits_the_kind_and_marker() {
    let mut data = pe_stub();
    data.extend_from_slice(INNO_MARKER);
    let mut values = Values::new();
    emit(&data, &[], None, &mut values);
    assert_eq!(
        values.get("binary.installer.kind"),
        Some(&JsonValue::from("inno"))
    );
    assert_eq!(
        values.get("binary.installer.marker_offset"),
        Some(&JsonValue::from(256))
    );
}

/// A search a reader ran ahead is the one `emit` reports, and `emit` leaves
/// its own where none was run: the bytes are searched once either way.
#[test]
fn emit_shares_one_search_with_a_reader_ahead() {
    let mut data = pe_stub();
    data.extend_from_slice(INNO_MARKER);
    let plain = {
        let mut values = Values::new();
        emit(&data, &[], None, &mut values);
        values
    };

    // Left by `emit` for a reader who comes after.
    let slot = std::sync::OnceLock::new();
    let mut values = Values::new();
    emit(&data, &[], Some(&slot), &mut values);
    assert_eq!(slot.get(), Some(&find(&data, &[])));
    assert_eq!(
        values.get("binary.installer"),
        plain.get("binary.installer")
    );

    // Read by `emit` where a reader came first: other bytes prove it was
    // not searched for again.
    let mut values = Values::new();
    emit(&pe_stub(), &[], Some(&slot), &mut values);
    assert_eq!(
        values.get("binary.installer.kind"),
        Some(&JsonValue::from("inno"))
    );
}

#[test]
fn pyinstaller_reports_the_cookie_python_version() {
    for (encoded, version) in [(311u32, "3.11"), (27, "2.7"), (39, "3.9")] {
        let mut data = pe_stub();
        data.extend_from_slice(PYINSTALLER_COOKIE);
        data.extend_from_slice(&[0; 12]);
        data.extend_from_slice(&encoded.to_be_bytes());
        let mut values = Values::new();
        emit(&data, &[], None, &mut values);
        assert_eq!(
            values.get("binary.installer.python_version"),
            Some(&JsonValue::from(version))
        );
    }
    let mut data = pe_stub();
    data.extend_from_slice(PYINSTALLER_COOKIE);
    data.extend_from_slice(&[0xff; 16]);
    let mut values = Values::new();
    emit(&data, &[], None, &mut values);
    assert_eq!(values.get("binary.installer.python_version"), None);
}

#[test]
fn outer_nsis_header_precedes_inner_inno_banner() {
    let mut data = pe_stub();
    data.extend_from_slice(b"NSIS Error");
    data.resize(512, 0);
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(NSIS_DEADBEEF);
    data.extend_from_slice(b"NullsoftInst");
    data.resize(1024, 0);
    data.extend_from_slice(INNO_MARKER);
    assert_eq!(detect(&data, &[]), Some(("nsis", Some(516))));
}

#[test]
fn python_bundle_detects_pyinstaller_and_ignores_windows_installers() {
    let mut elf_inno = b"\x7fELF".to_vec();
    elf_inno.resize(256, 0);
    elf_inno.extend_from_slice(INNO_MARKER);
    let mut values = Values::new();
    emit_python_bundle(&elf_inno, &[], &mut values);
    assert_eq!(values.get("binary.installer"), None);

    let mut elf_pyi = b"\x7fELF".to_vec();
    elf_pyi.resize(128, 0);
    // An earlier literal copy of the cookie must not shadow the real trailing cookie.
    elf_pyi.extend_from_slice(PYINSTALLER_COOKIE);
    elf_pyi.extend_from_slice(&[0xff; 16]);
    let cookie_offset = elf_pyi.len();
    elf_pyi.extend_from_slice(PYINSTALLER_COOKIE);
    elf_pyi.extend_from_slice(&[0; 12]);
    elf_pyi.extend_from_slice(&306u32.to_be_bytes());
    let mut values = Values::new();
    emit_python_bundle(&elf_pyi, &[], &mut values);
    assert_eq!(
        values.get("binary.installer.kind"),
        Some(&JsonValue::from("pyinstaller"))
    );
    assert_eq!(
        values.get("binary.installer.marker_offset"),
        Some(&JsonValue::from(cookie_offset))
    );
    assert_eq!(
        values.get("binary.installer.python_version"),
        Some(&JsonValue::from("3.6"))
    );
}

#[test]
fn pyinstaller_cookie_is_found_without_its_magic() {
    let cookie = |package: u32| {
        let mut data = b"\x7fELF".to_vec();
        data.resize(256, 0);
        let at = data.len();
        data.extend_from_slice(b"XYZ\x01\x02\x03\x04\x05");
        for field in [package, 100, 60, 312] {
            data.extend_from_slice(&field.to_be_bytes());
        }
        data.extend_from_slice(b"libpython3.12.so.1.0");
        data.resize(at + 88, 0);
        (data, at)
    };
    let (data, at) = cookie(100 + 60 + 88);
    assert_eq!(
        detect_python_bundle(&data, &[]),
        Some(("pyinstaller", Some(at)))
    );
    // A length that does not add up is a library name, not a cookie.
    let (data, _) = cookie(100 + 60 + 87);
    assert_eq!(detect_python_bundle(&data, &[]), None);
}

#[test]
fn the_last_unmarked_pyinstaller_cookie_is_the_one_reported() {
    let cookie = |data: &mut Vec<u8>| {
        let at = data.len();
        data.extend_from_slice(b"XYZ\x01\x02\x03\x04\x05");
        for field in [100 + 60 + 88, 100, 60, 312_u32] {
            data.extend_from_slice(&field.to_be_bytes());
        }
        data.extend_from_slice(b"libpython3.12.so.1.0");
        data.resize(at + 88, 0);
        at
    };
    let mut data = b"\x7fELF".to_vec();
    data.resize(256, 0);
    let first = cookie(&mut data);
    data.resize(data.len() + 300, 0);
    let last = cookie(&mut data);
    assert!(first < last);
    assert_eq!(
        detect_python_bundle(&data, &[]),
        Some(("pyinstaller", Some(last)))
    );
    // A name with no `lib` before it is read where `python` starts.
    let mut data = b"\x7fELF".to_vec();
    data.resize(256, 0);
    let at = data.len();
    data.extend_from_slice(b"XYZ\x01\x02\x03\x04\x05");
    for field in [100 + 60 + 88, 100, 60, 312_u32] {
        data.extend_from_slice(&field.to_be_bytes());
    }
    data.extend_from_slice(b"python312.dll");
    data.resize(at + 88, 0);
    assert_eq!(
        detect_python_bundle(&data, &[]),
        Some(("pyinstaller", Some(at)))
    );
}
