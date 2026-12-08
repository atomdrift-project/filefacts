use super::*;

#[test]
fn partial_section_geometry_detects_overflow_only_with_complete_table() {
    let bytes = vec![0u8; 512];
    let section = |name: &str, size: u32, pointer: u32| SectionTable {
        real_name: Some(name.into()),
        size_of_raw_data: size,
        pointer_to_raw_data: pointer,
        ..SectionTable::default()
    };
    let sections = [section(".text", 64, 256), section(".rsrc", 500, 400)];
    let mut values = Values::new();
    let mut metrics = Metrics::new();
    partial_section_overflows(&sections, 2, &bytes, &mut values, &mut metrics);
    assert_eq!(metrics.get("pe.section_overflow_count"), Some(1.0));
    assert_eq!(
        values.lookup(value_key!("pe.overflowing_sections")),
        Some(&serde_json::json!([".rsrc"]))
    );
    for (sections, count) in [(&sections[..1], 2), (&sections[..], 0)] {
        let mut absent = Metrics::new();
        partial_section_overflows(sections, count, &bytes, &mut Values::new(), &mut absent);
        assert!(absent.get("pe.section_overflow_count").is_none());
    }
}

/// `test.exe` with `overlay` bytes appended, and its PE signature offset.
fn with_overlay(overlay: usize) -> (Vec<u8>, usize) {
    let mut bytes = std::fs::read("tests/fixtures/test.exe").expect("test.exe fixture");
    bytes.resize(bytes.len() + overlay, 0x5a);
    let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    (bytes, pe)
}

fn overlay_size(bytes: &[u8]) -> Option<f64> {
    let mut out = crate::formats::Sinks::default();
    crate::formats::pe::extract(bytes, out.ctx()).unwrap();
    out.metrics.get("pe.overlay_size")
}

/// The loader maps nothing from the file for a section with no raw data,
/// whatever its `PointerToRawData` says, so such a pointer past the end of
/// the file must not swallow the overlay.
#[test]
fn a_section_without_raw_data_does_not_hide_the_overlay() {
    let (mut bytes, pe) = with_overlay(1024);
    assert_eq!(overlay_size(&bytes), Some(1024.0));
    // A seventh section header after the fixture's six: uninitialized
    // data whose raw pointer lies far past the end of the file.
    let count = pe + 6;
    bytes[count] = 7;
    let at = pe + 24 + 0xf0 + 6 * 40;
    bytes[at..at + 4].copy_from_slice(b".bss");
    bytes[at + 8..at + 12].copy_from_slice(&0x1000_u32.to_le_bytes()); // VirtualSize
    bytes[at + 12..at + 16].copy_from_slice(&0x7000_u32.to_le_bytes()); // VirtualAddress
    bytes[at + 20..at + 24].copy_from_slice(&0xffff_fe00_u32.to_le_bytes()); // PointerToRawData
    bytes[at + 36..at + 40].copy_from_slice(&0xc000_0080_u32.to_le_bytes());
    assert_eq!(overlay_size(&bytes), Some(1024.0));
}

/// A certificate table is excluded from the overlay only where Authenticode
/// puts it, at the end of the file: one declared at the overlay's start
/// with data past it must not hide that data.
#[test]
fn a_certificate_table_short_of_the_end_does_not_hide_the_overlay() {
    let (mut bytes, pe) = with_overlay(1024);
    let start = (bytes.len() - 1024) as u32;
    // PE32+: the certificate directory is data directory 4.
    let cert = pe + 24 + 112 + 4 * 8;
    bytes[cert..cert + 4].copy_from_slice(&start.to_le_bytes());
    bytes[cert + 4..cert + 8].copy_from_slice(&8_u32.to_le_bytes());
    assert_eq!(overlay_size(&bytes), Some(1024.0));
    // A table running to the end of the file is the signature, no overlay.
    bytes[cert + 4..cert + 8].copy_from_slice(&1024_u32.to_le_bytes());
    assert_eq!(overlay_size(&bytes), None);
}

/// A section name reserved for one directory identifies that directory; the
/// general-purpose names and any invented name claim nothing, which keeps
/// `pe.directory_section_mismatch_count` from firing on ordinary packers.
#[test]
fn reserved_section_names_only_cover_single_purpose_sections() {
    assert_eq!(section_name_reserved_for(".rsrc"), Some("resource"));
    assert_eq!(section_name_reserved_for(".reloc"), Some("base_relocation"));
    assert_eq!(section_name_reserved_for(".tls"), Some("tls"));
    for shared in [".text", ".rdata", ".data", "UPX1", ".vmp0", ""] {
        assert_eq!(
            section_name_reserved_for(shared),
            None,
            "{shared} must claim no directory"
        );
    }
    // Every reserved owner is a directory name the header walk reports.
    for name in [
        ".rsrc", ".reloc", ".edata", ".idata", ".pdata", ".tls", ".didat",
    ] {
        let owner = section_name_reserved_for(name).unwrap();
        assert!(DIRECTORY_NAMES.contains(&owner), "{name} -> {owner}");
    }
}

/// Prose vs. code, at the ratios measured on the sample that motivated the
/// metric: its stuffed sections ran ~0.99 printable / ~0.15 space / ~0.80
/// letters, its real code section 0.32 / 0.005 / 0.19.
#[test]
fn prose_sections_separate_from_code_and_padding() {
    let prose = b"You may make a single copy of the software for backup purposes, and use \
            that backup copy as described in this agreement. If you are seeking a refund, and \
            you cannot obtain one where you acquired the software, contact the manufacturer. "
        .repeat(4);
    assert!(section_is_prose(&prose));
    // Alignment padding must not drag the ratios down.
    let mut padded = prose.clone();
    padded.resize(4096, 0);
    assert!(section_is_prose(&padded));
    // Opcode soup: printable-ish bytes but almost no spaces.
    let code: Vec<u8> = (0..2048u32)
        .map(|i| (i.wrapping_mul(37) % 251) as u8)
        .collect();
    assert!(!section_is_prose(&code));
    // An all-zero section trims to nothing rather than scoring as text.
    assert!(!section_is_prose(&[0u8; 4096]));
    // Too short to judge: a lone string, not a document.
    assert!(!section_is_prose(
        b"the quick brown fox jumps over the lazy dog"
    ));
}

/// The early exit decides exactly as reading every byte did, on both sides
/// of each threshold and with the unprintable bytes early, late or spread.
#[test]
fn prose_early_exit_matches_a_full_count() {
    fn full_count(bytes: &[u8]) -> bool {
        let trimmed = bytes
            .iter()
            .rposition(|&b| b != 0)
            .and_then(|last| bytes.get(..=last))
            .unwrap_or_default();
        if trimmed.len() < 256 {
            return false;
        }
        let (mut printable, mut spaces, mut letters) = (0_usize, 0_usize, 0_usize);
        for &b in trimmed {
            printable +=
                usize::from((0x20..0x7f).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'));
            spaces += usize::from(b == b' ');
            letters += usize::from(b.is_ascii_alphabetic());
        }
        let len = trimmed.len() as f64;
        printable as f64 / len >= 0.95
            && spaces as f64 / len >= 0.08
            && letters as f64 / len >= 0.60
    }
    let words = b"the quick brown fox jumps over the lazy dog ".repeat(400);
    for unprintable_per_mille in [0, 10, 49, 50, 51, 60, 300] {
        for place in ["front", "back", "spread"] {
            let mut bytes = words.clone();
            let n = bytes.len() * unprintable_per_mille / 1000;
            for i in 0..n {
                let at = match place {
                    "front" => i,
                    "back" => bytes.len() - 1 - i,
                    _ => i * bytes.len() / n.max(1),
                };
                bytes[at] = 0x01;
            }
            assert_eq!(
                section_is_prose(&bytes),
                full_count(&bytes),
                "{unprintable_per_mille}/1000 unprintable, {place}"
            );
        }
    }
}

#[test]
fn header_section_drift_detects_inflated_data_section() {
    let (mut bytes, pe) = with_overlay(0);
    let mut clean = crate::formats::Sinks::default();
    crate::formats::pe::extract(&bytes, clean.ctx()).unwrap();
    let base_ratio = clean
        .metrics
        .get("pe.init_data_size_header_ratio")
        .expect("init_data_size_header_ratio");
    assert!(
        base_ratio < 5.0,
        "clean fixture ratio should be modest, got {base_ratio}"
    );

    // Shrink OptionalHeader.SizeOfInitializedData (offset +8 inside optional header)
    // without shrinking the sections themselves, simulating post-link data bloat.
    let init_data_off = pe + 24 + 8;
    bytes[init_data_off..init_data_off + 4].copy_from_slice(&0x100_u32.to_le_bytes());
    let mut drifted = crate::formats::Sinks::default();
    crate::formats::pe::extract(&bytes, drifted.ctx()).unwrap();
    let drifted_ratio = drifted
        .metrics
        .get("pe.init_data_size_header_ratio")
        .expect("drifted init_data_size_header_ratio");
    assert!(
        drifted_ratio > base_ratio * 5.0,
        "expected inflated ratio after shrinking header field, got {drifted_ratio} vs {base_ratio}"
    );
}

#[test]
fn pdata_entry_integrity_flags_hijacked_entry_tail_jump_and_unregistered_ep() {
    let (mut bytes, pe_off) = with_overlay(0);
    let parsed = PE::parse(&bytes).expect("parse test.exe");
    let ep_rva = parsed
        .header
        .optional_header
        .as_ref()
        .expect("opt")
        .standard_fields
        .address_of_entry_point;
    let ep_file_off = layout::rva_to_file_offset(&parsed, ep_rva).expect("ep file offset");
    // Place a 4-entry synthetic `.pdata` table at the start of the second section.
    let pdata_sec = parsed.sections.get(1).expect("second section");
    let pdata_rva = pdata_sec.virtual_address;
    let pdata_off = pdata_sec.pointer_to_raw_data as usize;
    let entries: [(u32, u32, u32); 4] = [
        (ep_rva, ep_rva + 0x20, 0),
        (ep_rva + 0x40, ep_rva + 0x80, 0),
        (ep_rva + 0x80, ep_rva + 0xc0, 0),
        (ep_rva + 0xc0, ep_rva + 0x100, 0),
    ];
    for (idx, (begin, end, unwind)) in entries.iter().enumerate() {
        let off = pdata_off + idx * 12;
        bytes[off..off + 4].copy_from_slice(&begin.to_le_bytes());
        bytes[off + 4..off + 8].copy_from_slice(&end.to_le_bytes());
        bytes[off + 8..off + 12].copy_from_slice(&unwind.to_le_bytes());
    }
    // Point Exception Table (PE32+ data directory 3) at our 48-byte table.
    let exc_dir = pe_off + 24 + 112 + 3 * 8;
    bytes[exc_dir..exc_dir + 4].copy_from_slice(&pdata_rva.to_le_bytes());
    bytes[exc_dir + 4..exc_dir + 8].copy_from_slice(&48_u32.to_le_bytes());

    // 1. Entry jumps cleanly to registered function start `ep_rva + 0x40` (rel32 = 0x3b).
    bytes[ep_file_off..ep_file_off + 5].copy_from_slice(&[0xE9, 0x3B, 0x00, 0x00, 0x00]);
    let mut clean = crate::formats::Sinks::default();
    crate::formats::pe::extract(&bytes, clean.ctx()).unwrap();
    assert_eq!(clean.metrics.get("pe.entry_point_outside_pdata"), None);
    assert_eq!(clean.metrics.get("pe.entry_branch_outside_pdata"), None);

    // 2. Entry tail jump redirected mid-function (`ep_rva + 0x50`, rel32 = 0x4b).
    bytes[ep_file_off..ep_file_off + 5].copy_from_slice(&[0xE9, 0x4B, 0x00, 0x00, 0x00]);
    let mut hijacked = crate::formats::Sinks::default();
    crate::formats::pe::extract(&bytes, hijacked.ctx()).unwrap();
    assert_eq!(hijacked.metrics.get("pe.entry_point_outside_pdata"), None);
    assert_eq!(
        hijacked.metrics.get("pe.entry_branch_outside_pdata"),
        Some(1.0)
    );

    // 3. Entry point moved outside any `.pdata` range (`ep_rva + 0x28`).
    let ep_hdr = pe_off + 24 + 16;
    bytes[ep_hdr..ep_hdr + 4].copy_from_slice(&(ep_rva + 0x28).to_le_bytes());
    let mut outside = crate::formats::Sinks::default();
    crate::formats::pe::extract(&bytes, outside.ctx()).unwrap();
    assert_eq!(
        outside.metrics.get("pe.entry_point_outside_pdata"),
        Some(1.0)
    );
}
