use super::notes::{gnu_property_name, pauth_platform_name};
use super::symbols::static_function_fallback;
use super::*;
use crate::output::{Metrics, Strings, SymbolKind, Values};

#[test]
fn header_only_and_memory_only_segments_do_not_admit_code_recovery() {
    let mut bytes = note_cavity_elf(false);
    let parsed = goblin::elf::Elf::parse(&bytes).unwrap();
    assert!(has_present_load_or_code_bytes(&parsed, bytes.len()));
    // A complete program table remains, while both payload and section table
    // have been split away. The load segment starts beyond this member.
    bytes[40..48].copy_from_slice(&0_u64.to_le_bytes());
    bytes[60..64].fill(0);
    bytes[72..80].copy_from_slice(&0x200_u64.to_le_bytes());
    bytes.truncate(0x200);
    let mut elf = goblin::elf::Elf::parse(&bytes).unwrap();
    assert!(!has_present_load_or_code_bytes(&elf, bytes.len()));
    let load = elf
        .program_headers
        .iter_mut()
        .find(|p| p.p_type == goblin::elf::program_header::PT_LOAD)
        .unwrap();
    load.p_offset = 0x100;
    load.p_filesz = 0; // BSS reserves memory without supplying instruction bytes.
    assert!(!has_present_load_or_code_bytes(&elf, bytes.len()));
    let load = elf
        .program_headers
        .iter_mut()
        .find(|p| p.p_type == goblin::elf::program_header::PT_LOAD)
        .unwrap();
    load.p_filesz = 1; // A present prefix is still worth recovering.
    assert!(has_present_load_or_code_bytes(&elf, bytes.len()));
}

fn run(bytes: &[u8]) -> (Values, Strings, Metrics) {
    let mut out = crate::formats::Sinks::default();
    // Ignore the Result — most negative-path tests pass malformed
    // bytes and we only care that extract returns without panic.
    extract(bytes, out.ctx());
    (out.values, out.strings, out.metrics)
}

#[test]
fn truncated_section_table_does_not_claim_metadata_absence() {
    let complete = elf_with_section(".comment", b"compiler\0");
    let section_offset = u64::from_le_bytes(complete[40..48].try_into().unwrap());
    let (_, _, complete_metrics) = run(&complete);
    assert_eq!(complete_metrics.get("binary.is_stripped"), Some(1.0));

    let mut truncated = complete;
    truncated.truncate(truncated.len() - 1);
    let (values, _, metrics) = run(&truncated);
    assert_eq!(metrics.get("elf.section_headers_truncated"), Some(1.0));
    assert_eq!(metrics.get("binary.is_pie"), Some(0.0));
    assert_eq!(
        values.get("elf.shoff").and_then(|v| v.as_u64()),
        Some(section_offset)
    );
    assert_eq!(values.get("elf.shstrndx").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(metrics.get("binary.is_stripped"), None);
    assert_eq!(
        metrics.get("binary.full_symbol_table_absent_or_empty"),
        None
    );
    assert_eq!(metrics.get("elf.absent_metadata_section_count"), None);
    assert!(values.get("elf.absent_metadata_sections").is_none());
}

#[test]
fn split_mdt_header_contract_requires_private_segments_and_absent_load_bytes() {
    let mut b = vec![0_u8; 148];
    b[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    b[16..18].copy_from_slice(&2_u16.to_le_bytes());
    b[18..20].copy_from_slice(&3_u16.to_le_bytes());
    b[20..24].copy_from_slice(&1_u32.to_le_bytes());
    b[28..32].copy_from_slice(&52_u32.to_le_bytes());
    b[40..42].copy_from_slice(&52_u16.to_le_bytes());
    b[42..44].copy_from_slice(&32_u16.to_le_bytes());
    b[44..46].copy_from_slice(&3_u16.to_le_bytes());
    b[46..48].copy_from_slice(&40_u16.to_le_bytes());
    // First NULL segment contains the complete ELF/program header pair.
    b[68..72].copy_from_slice(&148_u32.to_le_bytes());
    b[76..80].copy_from_slice(&(7_u32 << 24).to_le_bytes());
    // The hash NULL segment and the actual LOAD live in sibling members.
    b[88..92].copy_from_slice(&4096_u32.to_le_bytes());
    b[100..104].copy_from_slice(&136_u32.to_le_bytes());
    b[108..112].copy_from_slice(&(2_u32 << 24).to_le_bytes());
    b[116..120].copy_from_slice(&1_u32.to_le_bytes());
    b[120..124].copy_from_slice(&8192_u32.to_le_bytes());
    b[132..136].copy_from_slice(&16_u32.to_le_bytes());
    b[136..140].copy_from_slice(&16_u32.to_le_bytes());
    b[140..144].copy_from_slice(&5_u32.to_le_bytes());
    let (_, _, m) = run(&b);
    assert_eq!(m.get("elf.qcom_mdt_header_layout"), Some(1.0));
    assert_eq!(m.get("elf.load_segments_without_member_bytes"), Some(1.0));
    b[108..112].copy_from_slice(&0_u32.to_le_bytes());
    assert_eq!(run(&b).2.get("elf.qcom_mdt_header_layout"), Some(0.0));
    b[108..112].copy_from_slice(&(2_u32 << 24).to_le_bytes());
    b[68..72].copy_from_slice(&147_u32.to_le_bytes());
    assert_eq!(run(&b).2.get("elf.qcom_mdt_header_layout"), Some(0.0));
    b[68..72].copy_from_slice(&148_u32.to_le_bytes());
    b.resize(8193, 0);
    let (_, _, m) = run(&b);
    assert_eq!(m.get("elf.qcom_mdt_header_layout"), Some(1.0));
    assert_eq!(m.get("elf.load_segments_without_member_bytes"), Some(0.0));
}

/// Build a minimal, goblin-parseable ELF64 (little-endian) carrying a
/// single named section with the given contents, plus the `.shstrtab`
/// goblin needs to resolve section names. Pure-Rust — no committed binary
/// fixture, no toolchain — so the Go fast-path stays covered everywhere.
fn elf_with_section(name: &str, data: &[u8]) -> Vec<u8> {
    const EH: usize = 64; // ELF64 header size
    const SH: usize = 64; // ELF64 section header size

    // Section-name string table; index 0 is the empty name.
    let mut shstr = vec![0u8];
    let name_off = shstr.len() as u32;
    shstr.extend_from_slice(name.as_bytes());
    shstr.push(0);
    let shstrtab_name_off = shstr.len() as u32;
    shstr.extend_from_slice(b".shstrtab");
    shstr.push(0);

    let data_off = EH;
    let shstr_off = data_off + data.len();
    let shtab_off = shstr_off + shstr.len();
    let mut buf = vec![0u8; shtab_off + 3 * SH];

    // ELF header.
    buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // e_machine = EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    buf[40..48].copy_from_slice(&(shtab_off as u64).to_le_bytes()); // e_shoff
    buf[52..54].copy_from_slice(&(EH as u16).to_le_bytes()); // e_ehsize
    buf[58..60].copy_from_slice(&(SH as u16).to_le_bytes()); // e_shentsize
    buf[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
    buf[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx

    // Section contents.
    buf[data_off..data_off + data.len()].copy_from_slice(data);
    buf[shstr_off..shstr_off + shstr.len()].copy_from_slice(&shstr);

    // Section headers: [0] null (already zeroed), [1] named, [2] shstrtab.
    fn put_sh(buf: &mut [u8], base: usize, name: u32, ty: u32, off: u64, size: u64) {
        buf[base..base + 4].copy_from_slice(&name.to_le_bytes()); // sh_name
        buf[base + 4..base + 8].copy_from_slice(&ty.to_le_bytes()); // sh_type
        buf[base + 24..base + 32].copy_from_slice(&off.to_le_bytes()); // sh_offset
        buf[base + 32..base + 40].copy_from_slice(&size.to_le_bytes()); // sh_size
    }
    put_sh(
        &mut buf,
        shtab_off + SH,
        name_off,
        1, // SHT_PROGBITS
        data_off as u64,
        data.len() as u64,
    );
    put_sh(
        &mut buf,
        shtab_off + 2 * SH,
        shstrtab_name_off,
        3, // SHT_STRTAB
        shstr_off as u64,
        shstr.len() as u64,
    );
    buf
}

#[test]
fn synthetic_elf_builder_parses_and_names_sections() {
    // Guards the test harness itself: if goblin can't parse what
    // `elf_with_section` emits, the Go-path tests below are meaningless.
    let bytes = elf_with_section(".gopclntab", &[0xf0, 0xff, 0xff, 0xff]);
    let elf = Elf::parse(&bytes).expect("synthetic ELF must parse");
    assert!(
        elf.section_headers
            .iter()
            .any(|sh| elf.shdr_strtab.get_at(sh.sh_name) == Some(".gopclntab")),
        "named section must be resolvable"
    );
}

fn has_go_pclntab(elf: &Elf<'_>, bytes: &[u8]) -> bool {
    read_section(elf, bytes, ".gopclntab").is_some_and(crate::formats::go_pclntab::has_magic)
}

#[test]
fn go_pclntab_magic_is_detected() {
    // Go 1.18 pclntab magic (0xfffffff0, little-endian) + a plausible tail.
    let pclntab = [0xf0, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08];
    let bytes = elf_with_section(".gopclntab", &pclntab);
    let elf = Elf::parse(&bytes).expect("synthetic ELF must parse");
    assert!(
        has_go_pclntab(&elf, &bytes),
        "a valid Go pclntab must be detected"
    );
}

#[test]
fn go_pclntab_big_endian_magic_is_detected() {
    // s390x/ppc64 Go binaries lay the magic out big-endian (0xfffffff1).
    let pclntab = [0xff, 0xff, 0xff, 0xf1, 0x00, 0x00, 0x01, 0x08];
    let bytes = elf_with_section(".gopclntab", &pclntab);
    let elf = Elf::parse(&bytes).expect("synthetic ELF must parse");
    assert!(has_go_pclntab(&elf, &bytes));
}

#[test]
fn spoofed_gopclntab_without_magic_is_not_go() {
    // A section *named* `.gopclntab` but carrying no valid magic is an
    // evasion attempt to dodge deep function discovery. It MUST stay on
    // `aaa` so hidden functions are still recovered.
    let bytes = elf_with_section(".gopclntab", b"not a real pclntab header");
    let elf = Elf::parse(&bytes).expect("synthetic ELF must parse");
    assert!(!has_go_pclntab(&elf, &bytes));
}

#[test]
fn non_go_binary_has_no_pclntab() {
    let bytes = elf_with_section(".text", &[0x55, 0x48, 0x89, 0xe5]);
    let elf = Elf::parse(&bytes).expect("synthetic ELF must parse");
    assert!(!has_go_pclntab(&elf, &bytes));
}

#[test]
fn machine_string_handles_known() {
    assert_eq!(machine_string(header::EM_X86_64), "x86_64");
    assert_eq!(machine_string(header::EM_AARCH64), "aarch64");
    assert_eq!(machine_string(header::EM_ARM), "arm");
    assert_eq!(machine_string(header::EM_386), "i386");
    assert_eq!(machine_string(header::EM_RISCV), "riscv");
    assert_eq!(machine_string(header::EM_PPC64), "powerpc64");
    assert_eq!(machine_string(header::EM_S390), "s390");
    assert_eq!(machine_string(header::EM_LOONGARCH), "loongarch");
    assert_eq!(machine_string(header::EM_VIDEOCORE3), "videocore3");
    assert_eq!(machine_string(header::EM_QDSP6), "qdsp6");
    assert_eq!(machine_string(header::EM_XTENSA), "xtensa");
    assert_eq!(machine_string(0xeeee), "unknown");
}

#[test]
fn elf_type_string_covers_canonical_set() {
    assert_eq!(elf_type_string(header::ET_NONE), "none");
    assert_eq!(elf_type_string(header::ET_REL), "relocatable");
    assert_eq!(elf_type_string(header::ET_EXEC), "executable");
    assert_eq!(elf_type_string(header::ET_DYN), "dynamic");
    assert_eq!(elf_type_string(header::ET_CORE), "core");
    assert_eq!(elf_type_string(0x9999), "unknown");
}

#[test]
fn section_flags_decompose_each_bit() {
    // SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR
    let f = section_flags(0x1 | 0x2 | 0x4);
    assert_eq!(
        f,
        vec![
            SectionFlag::Writable,
            SectionFlag::Alloc,
            SectionFlag::Executable
        ]
    );
}

#[test]
fn section_flags_picks_up_strings_and_merge() {
    // SHF_MERGE | SHF_STRINGS — `.rodata.str` section uses these.
    let f = section_flags(0x10 | 0x20);
    assert_eq!(f, vec![SectionFlag::Merge, SectionFlag::Strings]);
}

#[test]
fn section_flags_tls_bit() {
    let f = section_flags(0x100);
    assert_eq!(f, vec![SectionFlag::Tls]);
}

#[test]
fn section_flags_empty_when_zero() {
    assert!(section_flags(0).is_empty());
}

#[test]
fn gnu_property_name_handles_x86_features() {
    // GNU_PROPERTY_X86_FEATURE_1_AND (0xc0000002) carries IBT/SHSTK
    // markers on hardened x86 builds.
    assert!(gnu_property_name(0xc0000002, false).is_some());
}

#[test]
fn gnu_property_name_handles_aarch64_pauth() {
    // BTI / PAC properties are aarch64-only.
    let bti = gnu_property_name(0xc0000000, true);
    assert!(bti.is_some());
}

#[test]
fn pauth_platform_name_known_vendors() {
    // Apple = 1, LLVM = 2; vendor IDs come from the AArch64 ABI
    // supplement.
    assert!(!pauth_platform_name(1).is_empty());
    assert!(!pauth_platform_name(2).is_empty());
}

#[test]
fn rejects_non_elf_bytes() {
    let (v, _, m) = run(b"not an elf");
    assert!(v.is_empty());
    // file.size is emitted by the dispatcher, not extract; nothing
    // from elf.* should be present here.
    assert!(m.get("binary.is_pie").is_none());
}

#[test]
fn empty_input_doesnt_crash() {
    let (_, _, _) = run(&[]);
}

#[test]
fn truncated_elf_header_doesnt_crash() {
    let mut bytes = vec![0u8; 32];
    bytes[..4].copy_from_slice(b"\x7fELF");
    let (_, _, _) = run(&bytes);
}

/// Read a real binary fixture from `tests/fixtures`, to exercise the full
/// extractor against a non-trivial ELF.
fn read_fixture(name: &str) -> Vec<u8> {
    let path = format!("tests/fixtures/{name}");
    std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {path}: {e}"))
}

/// Extract and return the typed symbols (the `run` helper drops them).
fn run_symbols(bytes: &[u8]) -> crate::Symbols {
    let mut out = crate::formats::Sinks::default();
    extract(bytes, out.ctx());
    out.symbols
}

/// Zero the section-header table in an ELF64 image, simulating a
/// release/packed binary that ships only program headers. goblin still
/// resolves dynamic symbols through `PT_DYNAMIC`, so the names survive — the
/// only thing lost is the `.dynstr` *section*.
fn strip_section_headers(bytes: &mut [u8]) {
    bytes[0x28..0x30].copy_from_slice(&0u64.to_le_bytes()); // e_shoff
    bytes[0x3c..0x3e].copy_from_slice(&0u16.to_le_bytes()); // e_shnum
    bytes[0x3e..0x40].copy_from_slice(&0u16.to_le_bytes()); // e_shstrndx
}

/// Section-header-stripped binaries must still anchor every import at its
/// name's file offset. The `.dynstr` section is gone, but `DT_STRTAB` in the
/// dynamic segment locates the same string table, so no import match is
/// left without a file offset.
#[test]
fn stripped_section_headers_still_anchor_import_names() {
    use crate::output::{Symbol, SymbolKind};
    let bytes = read_fixture("test.elf");
    let with_shdrs = run_symbols(&bytes);
    let baseline: std::collections::HashMap<String, Option<u64>> = with_shdrs
        .iter_kind(SymbolKind::Import)
        .filter_map(|s| match s {
            Symbol::Import { name, offset, .. } => Some((name.clone(), *offset)),
            _ => None,
        })
        .collect();
    assert!(!baseline.is_empty(), "fixture should carry dynamic imports");
    assert!(
        baseline.values().all(Option::is_some),
        "baseline imports already anchored via .dynstr section"
    );

    let mut stripped = bytes.clone();
    strip_section_headers(&mut stripped);
    let recovered = run_symbols(&stripped);
    let mut import_count = 0;
    for sym in recovered.iter_kind(SymbolKind::Import) {
        let Symbol::Import { name, offset, .. } = sym else {
            continue;
        };
        import_count += 1;
        // Every import keeps an offset, and it matches the section-based one:
        // both point at the name string in `.dynstr`.
        assert_eq!(
            *offset,
            baseline.get(name).copied().flatten(),
            "import {name} lost or changed its offset when section headers were stripped"
        );
    }
    assert_eq!(
        import_count,
        baseline.len(),
        "same imports recovered without section headers"
    );
}

#[test]
fn end_to_end_parses_real_elf_fixture() {
    let bytes = read_fixture("test.elf");
    let (v, _, m) = run(&bytes);
    // Pike-style flat schema: header fields live under `elf.<name>`
    // directly, not nested in `elf.header.*`.
    assert!(v.get("elf.class").is_some());
    assert!(v.get("elf.endian").is_some());
    assert!(v.get("elf.entry").is_some());
    // PIE / stripped flags are present (0 or 1) for any ELF.
    assert!(m.get("binary.is_pie").is_some());
    assert!(m.get("binary.is_stripped").is_some());
}

/// Pin the header, segment and dependency facts consumers read as typed
/// metrics: if one stops being emitted, a consumer silently falls back to a
/// default.
#[test]
fn pinned_elf_metrics() {
    let bytes = read_fixture("test.elf");
    let (v, _, m) = run(&bytes);
    // Header / section / segment counts.
    assert!(m.get("elf.bits").unwrap() == 64.0 || m.get("elf.bits").unwrap() == 32.0);
    assert!(m.get("elf.program_header_count").unwrap() > 0.0);
    // Section count flows through cross-format `sections.count`
    // emitted from `lib.rs::extract_all`. The per-format `extract`
    // call this test exercises populates the `sections` Vec
    // directly — the aggregate metric is asserted in the
    // top-level pipeline tests.
    assert!(m.get("dependencies.count").is_some());
    // Anomaly metrics are emitted as zero only when set; their
    // absence on a healthy binary is expected. We verify the
    // dependency-loaded metrics are present.
    assert!(v.get("elf.machine").is_some());
    assert!(v.get("elf.type").is_some());
    // segments[] entries carry `flags_hex` beside the `perms` string.
    let segs = v.get("elf.segments").and_then(|j| j.as_array()).unwrap();
    let first = segs.first().unwrap().as_object().unwrap();
    assert!(first.contains_key("flags_hex"));
    assert!(first.contains_key("perms"));
    assert!(first.contains_key("type"));
    // Completeness: every program-header field is carried.
    for key in [
        "vaddr",
        "paddr",
        "file_offset",
        "file_size",
        "memory_size",
        "align",
    ] {
        assert!(first.contains_key(key), "segment missing {key}");
    }

    // The full ELF header is surfaced — table offsets and entity
    // sizes included — so no header field can change unnoticed.
    for key in [
        "elf.phoff",
        "elf.shoff",
        "elf.shstrndx",
        "elf.ehsize",
        "elf.phentsize",
        "elf.shentsize",
        "elf.osabi",
        "elf.abi_version",
        "elf.ident_version",
    ] {
        assert!(v.get(key).is_some(), "header fact missing {key}");
    }

    // elf.sections[] carries every Elf64_Shdr field, including the
    // ELF-only fields the cross-format Section list cannot hold.
    let section_headers = v.get("elf.sections").and_then(|j| j.as_array()).unwrap();
    assert!(!section_headers.is_empty());
    let first_header = section_headers.first().unwrap().as_object().unwrap();
    for key in [
        "name",
        "name_offset",
        "type",
        "type_raw",
        "flags",
        "flags_hex",
        "addr",
        "file_offset",
        "size",
        "link",
        "info",
        "addralign",
        "entsize",
    ] {
        assert!(
            first_header.contains_key(key),
            "section header missing {key}"
        );
    }

    // Executable PT_LOAD segments are counted for the grafted-segment
    // (note-cavity) tell.
    assert!(m.get("elf.executable_segment_count").unwrap() >= 1.0);
}

#[test]
fn osabi_string_decodes_known_and_falls_back() {
    assert_eq!(osabi_string(0), "sysv");
    assert_eq!(osabi_string(3), "linux");
    assert_eq!(osabi_string(9), "freebsd");
    // Unknown values keep the raw byte so a change still diffs.
    assert_eq!(osabi_string(200), "osabi:200");
}

#[test]
fn shdr_type_name_covers_common_and_falls_back() {
    assert_eq!(shdr_type_name(1), "progbits"); // SHT_PROGBITS
    assert_eq!(shdr_type_name(7), "note"); // SHT_NOTE
    assert_eq!(shdr_type_name(8), "nobits"); // SHT_NOBITS
    // 0x4242 is unassigned (above the base SHT_* set, below SHT_LOOS).
    assert_eq!(shdr_type_name(0x4242), "other");
}

/// Build a minimal, goblin-parseable ELF64 exercising the note-cavity
/// signals. `infected` selects the post-infection shape: the build-id
/// note's PT_NOTE program header is replaced by a second executable
/// PT_LOAD (the grafted `.attack` segment) and the entry is redirected
/// into `.attack`. The clean shape keeps a PT_NOTE over the build-id
/// note and the entry in `.text`. Virtual addresses equal file offsets
/// to keep the layout easy to reason about.
fn note_cavity_elf(infected: bool) -> Vec<u8> {
    const EH: usize = 64;
    const PH: usize = 56;
    const SH: usize = 64;
    const PHOFF: u64 = 64;
    const TEXT_OFF: u64 = 0x200;
    const NOTE_OFF: u64 = 0x300;
    const ATTACK_OFF: u64 = 0x400;
    const SHSTR_OFF: u64 = 0x500;
    const SHT_OFF: u64 = 0x600;

    fn w16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn w32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn w64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn put_ph(b: &mut [u8], base: usize, ty: u32, flags: u32, off: u64, va: u64, size: u64) {
        w32(b, base, ty);
        w32(b, base + 4, flags);
        w64(b, base + 8, off);
        w64(b, base + 16, va);
        w64(b, base + 24, va); // p_paddr
        w64(b, base + 32, size); // p_filesz
        w64(b, base + 40, size); // p_memsz
        w64(b, base + 48, 0x1000); // p_align
    }
    fn put_sh(b: &mut [u8], base: usize, name: u32, ty: u32, flags: u64, addr: u64, size: u64) {
        w32(b, base, name);
        w32(b, base + 4, ty);
        w64(b, base + 8, flags);
        w64(b, base + 16, addr);
        w64(b, base + 24, addr); // sh_offset == addr in this layout
        w64(b, base + 32, size);
        w64(b, base + 48, 4); // sh_addralign
    }

    // Section-name string table.
    let mut shstr = vec![0u8];
    let text_name = shstr.len() as u32;
    shstr.extend_from_slice(b".text\0");
    let note_name = shstr.len() as u32;
    shstr.extend_from_slice(b".note.gnu.build-id\0");
    let attack_name = shstr.len() as u32;
    shstr.extend_from_slice(b".attack\0");
    let shstrtab_name = shstr.len() as u32;
    shstr.extend_from_slice(b".shstrtab\0");

    let mut buf = vec![0u8; 0x800];

    // ELF header.
    buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    w16(&mut buf, 16, 2); // e_type = ET_EXEC
    w16(&mut buf, 18, 62); // e_machine = EM_X86_64
    w32(&mut buf, 20, 1); // e_version
    let entry = if infected { ATTACK_OFF } else { TEXT_OFF };
    w64(&mut buf, 24, entry); // e_entry
    w64(&mut buf, 32, PHOFF); // e_phoff
    w64(&mut buf, 40, SHT_OFF); // e_shoff
    w16(&mut buf, 52, EH as u16); // e_ehsize
    w16(&mut buf, 54, PH as u16); // e_phentsize
    w16(&mut buf, 56, 2); // e_phnum
    w16(&mut buf, 58, SH as u16); // e_shentsize
    w16(&mut buf, 60, 5); // e_shnum
    w16(&mut buf, 62, 4); // e_shstrndx (.shstrtab)

    // Program headers. PT_LOAD=1, PT_NOTE=4; PF_X=1, PF_R=4.
    put_ph(&mut buf, PHOFF as usize, 1, 4 | 1, 0, 0, 0x210); // r-x LOAD over header+.text
    if infected {
        // Grafted r-x LOAD over .attack — highest vaddr, so last.
        put_ph(
            &mut buf,
            PHOFF as usize + PH,
            1,
            4 | 1,
            ATTACK_OFF,
            ATTACK_OFF,
            0x10,
        );
    } else {
        // PT_NOTE covering the build-id note.
        put_ph(
            &mut buf,
            PHOFF as usize + PH,
            4,
            4,
            NOTE_OFF,
            NOTE_OFF,
            0x20,
        );
    }

    // .text / .attack dummy code (nop; nop; nop; ret).
    buf[TEXT_OFF as usize..TEXT_OFF as usize + 4].copy_from_slice(&[0x90, 0x90, 0x90, 0xc3]);
    buf[ATTACK_OFF as usize..ATTACK_OFF as usize + 4].copy_from_slice(&[0x90, 0x90, 0x90, 0xc3]);

    // GNU build-id note: namesz=4, descsz=16, type=NT_GNU_BUILD_ID(3),
    // name "GNU\0", 16-byte descriptor.
    let n = NOTE_OFF as usize;
    w32(&mut buf, n, 4);
    w32(&mut buf, n + 4, 16);
    w32(&mut buf, n + 8, 3);
    buf[n + 12..n + 16].copy_from_slice(b"GNU\0");
    for b in buf.iter_mut().skip(n + 16).take(16) {
        *b = 0xAB;
    }

    buf[SHSTR_OFF as usize..SHSTR_OFF as usize + shstr.len()].copy_from_slice(&shstr);

    // Section headers. SHT_PROGBITS=1, SHT_NOTE=7, SHT_STRTAB=3;
    // SHF_ALLOC=2, SHF_EXECINSTR=4.
    let base = SHT_OFF as usize;
    put_sh(&mut buf, base + SH, text_name, 1, 2 | 4, TEXT_OFF, 0x10);
    put_sh(&mut buf, base + 2 * SH, note_name, 7, 2, NOTE_OFF, 0x20);
    put_sh(
        &mut buf,
        base + 3 * SH,
        attack_name,
        1,
        2 | 4,
        ATTACK_OFF,
        0x10,
    );
    // .shstrtab: not allocated, sh_offset is its file position.
    let sb = base + 4 * SH;
    w32(&mut buf, sb, shstrtab_name);
    w32(&mut buf, sb + 4, 3);
    w64(&mut buf, sb + 24, SHSTR_OFF);
    w64(&mut buf, sb + 32, shstr.len() as u64);
    w64(&mut buf, sb + 48, 1);

    buf
}

#[test]
fn note_cavity_infected_trips_all_signals_and_retains_build_id() {
    let (v, _, m) = run(&note_cavity_elf(true));
    assert_eq!(m.get("elf.executable_segment_count"), Some(2.0));
    assert_eq!(m.get("elf.entry_in_nonstandard_section"), Some(1.0));
    assert_eq!(m.get("elf.entry_in_last_segment"), Some(1.0));
    assert_eq!(m.get("elf.uncovered_note_count"), Some(1.0));
    assert_eq!(m.get("elf.build_id_uncovered"), Some(1.0));
    // Identity retained: read from the section table even though no
    // PT_NOTE covers the build-id note any more.
    assert!(v.get("elf.build_id").is_some());
    assert_eq!(m.get("elf.has_build_id"), Some(1.0));
}

#[test]
fn note_cavity_clean_trips_no_infection_signals() {
    let (v, _, m) = run(&note_cavity_elf(false));
    assert_eq!(m.get("elf.executable_segment_count"), Some(1.0));
    assert!(m.get("elf.entry_in_nonstandard_section").is_none());
    assert!(m.get("elf.uncovered_note_count").is_none());
    assert!(m.get("elf.build_id_uncovered").is_none());
    // Build-id still read, here from the PT_NOTE-covered note section.
    assert!(v.get("elf.build_id").is_some());
}

#[test]
fn header_and_layout_anomalies_fire_on_patched_bytes() {
    let mut b = note_cavity_elf(false);
    // Non-zero EI_PAD byte (e_ident[10]) — a hidden-data channel.
    b[10] = 0x41;
    // Blow up `.text` (section index 1) so its bytes run past EOF:
    // sh_size lives at SHT_OFF(0x600) + 1*SH(64) + 32.
    let sh_size_off = 0x600 + 64 + 32;
    b[sh_size_off..sh_size_off + 8].copy_from_slice(&0x0010_0000u64.to_le_bytes());
    let (v, _, m) = run(&b);
    assert_eq!(m.get("elf.ident_pad_nonzero"), Some(1.0));
    assert!(v.get("elf.ident_pad").is_some());
    assert!(m.get("elf.section_past_eof_count").is_some());
}

#[test]
fn absence_fields_distinguish_section_presence_and_empty_full_tables() {
    let absent = elf_with_section(".data", &[0]);
    let (v, _, m) = run(&absent);
    assert_eq!(m.get("binary.full_symbol_table_absent_or_empty"), Some(1.0));
    assert!(
        v.get("elf.absent_metadata_sections")
            .unwrap()
            .as_array()
            .unwrap()
            .contains(&serde_json::json!(".comment"))
    );
    let comment = elf_with_section(".comment", b"compiler\0");
    let (v, _, _) = run(&comment);
    assert!(
        !v.get("elf.absent_metadata_sections")
            .unwrap()
            .as_array()
            .unwrap()
            .contains(&serde_json::json!(".comment"))
    );

    // A declared zero-entry SHT_SYMTAB is empty, not evidence of a prior
    // stripping operation. A table containing an entry is not empty.
    for (entries, expected) in [(0, 1.0), (1, 0.0)] {
        let mut bytes = elf_with_section(".symtab", &vec![0; entries * 24]);
        let base = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize + 64;
        bytes[base + 4..base + 8].copy_from_slice(&2_u32.to_le_bytes());
        bytes[base + 40..base + 44].copy_from_slice(&2_u32.to_le_bytes());
        bytes[base + 56..base + 64].copy_from_slice(&24_u64.to_le_bytes());
        let elf = Elf::parse(&bytes).unwrap();
        assert_eq!(elf.syms.len(), entries);
        let (_, _, m) = run(&bytes);
        assert_eq!(
            m.get("binary.full_symbol_table_absent_or_empty"),
            Some(expected)
        );
        // The legacy absence-only flag keeps its established API contract.
        assert_eq!(m.get("binary.is_stripped"), Some(0.0));
    }
}

/// One section header for [`elf_over_payload`], over the file range
/// `off..off + size`.
#[derive(Clone, Copy, Default)]
struct Sec<'a> {
    name: &'a str,
    ty: u32,
    flags: u64,
    off: u64,
    size: u64,
    link: u32,
    info: u32,
    entsize: u64,
}

/// File offset of the `payload` argument in [`elf_over_payload`].
const PAYLOAD: u64 = 64;

/// A little-endian ELF64 `ET_DYN` with `payload` at [`PAYLOAD`], then a
/// `.shstrtab`, the program headers `phdrs` (`(p_type, p_offset, p_filesz)`,
/// vaddr equal to offset) and the section headers `secs` (indices from 1,
/// `.shstrtab` last). Equal names share one string.
fn elf_over_payload(payload: &[u8], phdrs: &[(u32, u64, u64)], secs: &[Sec<'_>]) -> Vec<u8> {
    let mut b = vec![0u8; PAYLOAD as usize];
    b.extend_from_slice(payload);
    let shstr_off = b.len();
    let mut shstr = vec![0u8];
    let mut name_off = std::collections::HashMap::new();
    for name in secs.iter().map(|s| s.name).chain([".shstrtab"]) {
        name_off.entry(name).or_insert_with(|| {
            let off = shstr.len() as u32;
            shstr.extend_from_slice(name.as_bytes());
            shstr.push(0);
            off
        });
    }
    b.extend_from_slice(&shstr);
    b.resize(b.len().next_multiple_of(8), 0);
    let phoff = b.len();
    for &(ty, off, size) in phdrs {
        let mut ph = [0u8; 56];
        ph[0..4].copy_from_slice(&ty.to_le_bytes());
        ph[4..8].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        ph[8..16].copy_from_slice(&off.to_le_bytes());
        ph[16..24].copy_from_slice(&off.to_le_bytes());
        ph[24..32].copy_from_slice(&off.to_le_bytes());
        ph[32..40].copy_from_slice(&size.to_le_bytes());
        ph[40..48].copy_from_slice(&size.to_le_bytes());
        ph[48..56].copy_from_slice(&4u64.to_le_bytes());
        b.extend_from_slice(&ph);
    }
    let shoff = b.len();
    b.extend_from_slice(&[0u8; 64]); // SHN_UNDEF
    let shstrtab = Sec {
        name: ".shstrtab",
        ty: 3,
        off: shstr_off as u64,
        size: shstr.len() as u64,
        ..Sec::default()
    };
    for s in secs.iter().chain([&shstrtab]) {
        let mut sh = [0u8; 64];
        sh[0..4].copy_from_slice(&name_off[s.name].to_le_bytes());
        sh[4..8].copy_from_slice(&s.ty.to_le_bytes());
        sh[8..16].copy_from_slice(&s.flags.to_le_bytes());
        sh[24..32].copy_from_slice(&s.off.to_le_bytes());
        sh[32..40].copy_from_slice(&s.size.to_le_bytes());
        sh[40..44].copy_from_slice(&s.link.to_le_bytes());
        sh[44..48].copy_from_slice(&s.info.to_le_bytes());
        sh[48..56].copy_from_slice(&8u64.to_le_bytes());
        sh[56..64].copy_from_slice(&s.entsize.to_le_bytes());
        b.extend_from_slice(&sh);
    }
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // ELFDATA2LSB
    b[6] = 1; // EV_CURRENT
    b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    b[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
    b[58..60].copy_from_slice(&64u16.to_le_bytes());
    b[60..62].copy_from_slice(&(secs.len() as u16 + 2).to_le_bytes());
    b[62..64].copy_from_slice(&(secs.len() as u16 + 1).to_le_bytes());
    b
}

/// A `.dynamic` image: each `(d_tag, d_val)` then `DT_NULL`.
fn dynamic_entries(entries: &[(u64, u64)]) -> Vec<u8> {
    entries
        .iter()
        .chain([&(0, 0)])
        .flat_map(|&(tag, val)| [tag.to_le_bytes(), val.to_le_bytes()])
        .flatten()
        .collect()
}

/// Total bytes of the strings in the JSON array at `key`.
fn string_bytes(v: &Values, key: &str) -> usize {
    v.get(key).and_then(JsonValue::as_array).map_or(0, |a| {
        a.iter().filter_map(JsonValue::as_str).map(str::len).sum()
    })
}

#[test]
fn name_budget_refuses_everything_after_the_first_overrun() {
    let mut names = NameBudget::new(5);
    assert!(names.take(6));
    assert!(names.take(4));
    assert!(!names.refused());
    assert!(!names.take(1));
    assert!(!names.take(0), "a spent view stays spent");
    assert!(names.refused());
}

#[test]
fn range_cover_matches_a_pairwise_scan() {
    let ranges = [(0, 10), (5, 7), (20, 30), (25, 40), (100, 100)];
    let cover = RangeCover::new(ranges.to_vec());
    for start in 0..45 {
        for end in start..45 {
            let pairwise = ranges.iter().any(|&(s, e)| start >= s && end <= e);
            assert_eq!(cover.contains(start, end), pairwise, "{start}..{end}");
        }
    }
    assert!(!cover.is_empty());
    assert!(RangeCover::new(Vec::new()).is_empty());
    assert!(!RangeCover::new(Vec::new()).contains(0, 0));
}

/// Every `DT_NEEDED` entry may name the same NUL-less run: 2048 entries over
/// a 64 KiB run would be 128 MiB of library names, and twice that again in
/// `dyn_hash`. The copies stop at twice the file length.
#[test]
fn shared_long_library_name_is_not_copied_per_entry() {
    const RUN: usize = 64 * 1024;
    const NEEDED: u64 = 2048;
    let mut payload = vec![0u8]; // dynstr: "" then a run with no NUL
    payload.extend(std::iter::repeat_n(b'a', RUN));
    let dyn_off = PAYLOAD + payload.len() as u64;
    let mut entries = vec![(5, PAYLOAD), (10, payload.len() as u64)]; // DT_STRTAB, DT_STRSZ
    entries.extend((0..NEEDED).map(|_| (1, 1))); // DT_NEEDED "aaa…"
    let dynamic = dynamic_entries(&entries);
    payload.extend_from_slice(&dynamic);
    let file_end = PAYLOAD + payload.len() as u64;
    let bytes = elf_over_payload(
        &payload,
        &[(1, 0, file_end), (2, dyn_off, dynamic.len() as u64)], // PT_LOAD, PT_DYNAMIC
        &[],
    );
    let elf = Elf::parse(&bytes).unwrap();
    assert_eq!(
        elf.libraries.len(),
        NEEDED as usize,
        "goblin keeps every entry"
    );

    let (v, _, _) = run(&bytes);
    let copied = string_bytes(&v, "elf.needed");
    assert!(
        copied > 0 && copied <= 2 * bytes.len(),
        "{copied} bytes copied"
    );
    assert!(
        v.get("elf.hashes.dyn_hash").is_none(),
        "no hash of a partial list"
    );
}

/// `.symtab` entries may all name one NUL-less run, and lowercasing a copy
/// per entry would be 4096 × 64 KiB = 256 MiB. An overrun yields no hash,
/// while an ordinary table still hashes.
#[test]
fn shared_long_symbol_name_does_not_amplify_symtab_import_hash() {
    fn symtab_elf(strtab: &[u8], count: usize) -> Vec<u8> {
        let mut payload = strtab.to_vec();
        payload.resize(payload.len().next_multiple_of(8), 0);
        let symtab_off = PAYLOAD + payload.len() as u64;
        for _ in 0..count {
            let mut sym = [0u8; 24];
            sym[0..4].copy_from_slice(&1u32.to_le_bytes()); // st_name
            sym[4] = 0x10; // STB_GLOBAL, SHN_UNDEF
            payload.extend_from_slice(&sym);
        }
        elf_over_payload(
            &payload,
            &[],
            &[
                Sec {
                    name: ".strtab",
                    ty: 3,
                    off: PAYLOAD,
                    size: strtab.len() as u64,
                    ..Sec::default()
                },
                Sec {
                    name: ".symtab",
                    ty: 2,
                    off: symtab_off,
                    size: (count * 24) as u64,
                    link: 1,
                    entsize: 24,
                    ..Sec::default()
                },
            ],
        )
    }
    let mut run_strtab = vec![0u8];
    run_strtab.extend(std::iter::repeat_n(b'A', 64 * 1024));
    let bytes = symtab_elf(&run_strtab, 4096);
    assert_eq!(Elf::parse(&bytes).unwrap().syms.len(), 4096);
    assert!(run(&bytes).0.get("elf.hashes.symtab_import_hash").is_none());

    let bytes = symtab_elf(b"\0printf\0", 2);
    assert!(run(&bytes).0.get("elf.hashes.symtab_import_hash").is_some());
}

/// Version-need walks follow file-controlled links with a 16-bit aux count
/// per need, so 1024 needs sharing one 1024-entry aux chain would be a
/// million `lib@ver` strings from 32 KiB. The walk stops at the record cap.
#[test]
fn shared_verneed_aux_chain_is_walked_once_per_cap() {
    const NEEDS: u32 = 1024;
    const AUX: u32 = 1024;
    let mut payload = b"\0a\0b\0".to_vec(); // dynstr
    payload.resize(8, 0);
    let verneed_off = PAYLOAD + payload.len() as u64;
    let aux_start = 16 * NEEDS;
    for i in 0..NEEDS {
        payload.extend_from_slice(&1u16.to_le_bytes()); // vn_version
        payload.extend_from_slice(&(AUX as u16).to_le_bytes()); // vn_cnt
        payload.extend_from_slice(&1u32.to_le_bytes()); // vn_file "a"
        payload.extend_from_slice(&(aux_start - 16 * i).to_le_bytes()); // vn_aux
        payload.extend_from_slice(&16u32.to_le_bytes()); // vn_next
    }
    for _ in 0..AUX {
        payload.extend_from_slice(&[0; 8]); // vna_hash, vna_flags, vna_other
        payload.extend_from_slice(&3u32.to_le_bytes()); // vna_name "b"
        payload.extend_from_slice(&16u32.to_le_bytes()); // vna_next
    }
    let verneed_len = PAYLOAD + payload.len() as u64 - verneed_off;
    let dyn_off = PAYLOAD + payload.len() as u64;
    let dynamic = dynamic_entries(&[(5, PAYLOAD), (10, 5)]); // DT_STRTAB, DT_STRSZ
    payload.extend_from_slice(&dynamic);
    let file_end = PAYLOAD + payload.len() as u64;
    let bytes = elf_over_payload(
        &payload,
        &[(1, 0, file_end), (2, dyn_off, dynamic.len() as u64)],
        &[Sec {
            name: ".gnu.version_r",
            ty: 0x6fff_fffe, // SHT_GNU_VERNEED
            off: verneed_off,
            size: verneed_len,
            info: NEEDS, // need count
            ..Sec::default()
        }],
    );
    let (v, _, _) = run(&bytes);
    let versions = v.get("elf.needed_versions").unwrap().as_array().unwrap();
    assert_eq!(versions.len(), MAX_VERSION_RECORDS);
    assert_eq!(versions[0], "a@b");
}

/// Note program headers may all cover one run of notes: 2000 `PT_NOTE`
/// headers over 4096 empty notes would be 8 million drained notes. The walk
/// is charged against the file length.
#[test]
fn overlapping_note_segments_are_walked_within_the_file_budget() {
    let mut payload = Vec::new();
    for _ in 0..4096 {
        payload.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]); // empty note, type 1
    }
    let len = payload.len() as u64;
    let phdrs = vec![(4, PAYLOAD, len); 2000]; // PT_NOTE
    let bytes = elf_over_payload(&payload, &phdrs, &[]);
    let (_, _, m) = run(&bytes);
    let notes = m.get("elf.note_count").unwrap();
    assert!(
        notes >= 4096.0 && notes <= (bytes.len() / 12) as f64,
        "{notes}"
    );
}

/// Section names are cut before they are hashed or copied: every header may
/// name a distinct suffix of one NUL-less run, which copied whole would be
/// 64 MiB of keys for 1000 headers over 64 KiB.
#[test]
fn distinct_long_section_names_are_cut() {
    let mut payload = vec![b'.'];
    payload.extend(std::iter::repeat_n(b'x', 64 * 1024));
    let mut bytes = elf_over_payload(&payload, &[], &[]);
    let elf = Elf::parse(&bytes).unwrap();
    let shstrtab = elf.section_headers.last().unwrap().clone();
    drop(elf);
    // Point `.shstrtab` at the run plus its own table, then grow the header
    // count by repeating the last header with names walking the run.
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let run_size = shstrtab.sh_offset + shstrtab.sh_size - PAYLOAD;
    bytes[shoff + 64 + 24..shoff + 64 + 32].copy_from_slice(&PAYLOAD.to_le_bytes());
    bytes[shoff + 64 + 32..shoff + 64 + 40].copy_from_slice(&run_size.to_le_bytes());
    let template: [u8; 64] = bytes[shoff + 64..shoff + 128].try_into().unwrap();
    for i in 0..1000u32 {
        let mut sh = template;
        sh[0..4].copy_from_slice(&i.to_le_bytes());
        sh[4..8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        bytes.extend_from_slice(&sh);
    }
    bytes[60..62].copy_from_slice(&1002u16.to_le_bytes());
    let elf = Elf::parse(&bytes).unwrap();
    let names: Vec<&str> = elf
        .section_headers
        .iter()
        .map(|sh| section_name(&elf, sh))
        .collect();
    assert!(names.iter().all(|n| n.chars().count() <= MAX_SECTION_NAME));
    assert!(names.iter().any(|n| n.chars().count() == MAX_SECTION_NAME));
    let (_, _, m) = run(&bytes);
    assert!(m.get("elf.duplicate_section_name_count").is_some());
}

#[test]
fn static_function_fallback_recovers_only_defined_executable_functions() {
    use crate::output::{Symbol, SymbolKind};
    let text = [0x90_u8; 16];
    let strtab = b"\0local_handler\0data_object\0undefined\0";
    let mut payload = text.to_vec();
    let str_off = PAYLOAD + payload.len() as u64;
    payload.extend_from_slice(strtab);
    payload.resize(payload.len().next_multiple_of(8), 0);
    let sym_off = PAYLOAD + payload.len() as u64;
    payload.extend_from_slice(&[0_u8; 24]);
    for (name, kind, section, address, size) in [
        (1_u32, 2_u8, 1_u16, PAYLOAD, 4_u64),
        (15, 1, 1, PAYLOAD, 4),
        (27, 2, 0, 0, 0),
    ] {
        let mut sym = [0_u8; 24];
        sym[0..4].copy_from_slice(&name.to_le_bytes());
        sym[4] = kind;
        sym[6..8].copy_from_slice(&section.to_le_bytes());
        sym[8..16].copy_from_slice(&address.to_le_bytes());
        sym[16..24].copy_from_slice(&size.to_le_bytes());
        payload.extend_from_slice(&sym);
    }
    let bytes = elf_over_payload(
        &payload,
        &[],
        &[
            Sec {
                name: ".text",
                ty: 1,
                flags: 6,
                off: PAYLOAD,
                size: text.len() as u64,
                ..Sec::default()
            },
            Sec {
                name: ".strtab",
                ty: 3,
                off: str_off,
                size: strtab.len() as u64,
                ..Sec::default()
            },
            Sec {
                name: ".symtab",
                ty: 2,
                off: sym_off,
                size: 96,
                link: 2,
                entsize: 24,
                ..Sec::default()
            },
        ],
    );
    let elf = Elf::parse(&bytes).unwrap();
    let mut out = crate::Symbols::default();
    static_function_fallback(&elf, bytes.len(), &mut out);
    let functions: Vec<_> = out
        .iter()
        .filter(|s| s.kind() == SymbolKind::Function)
        .collect();
    assert_eq!(functions.len(), 1);
    assert!(
        matches!(functions[0], Symbol::Function { name, offset: Some(64), complexity: None, .. } if name == "local_handler")
    );

    let mut rich = crate::Symbols::default();
    rich.push(Symbol::Function {
        name: "analyzed".into(),
        offset: Some(64),
        complexity: Some(3),
        callees: vec!["target".into()],
    });
    static_function_fallback(&elf, bytes.len(), &mut rich);
    assert_eq!(
        rich.iter()
            .filter(|s| s.kind() == SymbolKind::Function)
            .count(),
        1
    );
    assert!(
        matches!(rich.iter().next(), Some(Symbol::Function { name, complexity: Some(3), .. }) if name == "analyzed")
    );
}

/// Function names the `.symtab` fallback recovers from a checked-in fixture.
fn fallback_function_names(fixture: &str) -> Vec<String> {
    use crate::output::Symbol;
    let bytes = read_fixture(fixture);
    let elf = Elf::parse(&bytes).unwrap();
    let mut out = crate::Symbols::default();
    static_function_fallback(&elf, bytes.len(), &mut out);
    out.iter()
        .filter_map(|s| match s {
            Symbol::Function { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn static_function_fallback_keeps_static_executable_globals() {
    // musl links `syscall`, `main` and the program's own entry points as
    // `.symtab` globals; nothing exports them through `.dynsym`.
    let names = fallback_function_names("elf-syscall-wrapper-static.elf");
    for global in ["syscall", "main", "exported_entry", "__libc_start_main"] {
        assert!(names.iter().any(|n| n == global), "{global} in {names:?}");
    }
}

#[test]
fn recovered_inventory_keeps_public_symtab_aliases() {
    use crate::output::Symbol;
    // binform names each address once; a static libc's public entry point
    // (`syscall`, `sendto`) must survive beside the inventory, while locals
    // and names already present are not repeated.
    let bytes = read_fixture("elf-syscall-wrapper-static.elf");
    let elf = Elf::parse(&bytes).unwrap();
    let mut out = crate::Symbols::default();
    out.push(Symbol::Function {
        name: "main".into(),
        offset: Some(64),
        complexity: Some(3),
        callees: Vec::new(),
    });
    static_function_fallback(&elf, bytes.len(), &mut out);
    let names: Vec<&str> = out
        .iter_kind(SymbolKind::Function)
        .filter_map(Symbol::name)
        .collect();
    assert!(names.contains(&"syscall"), "{names:?}");
    assert_eq!(
        names.iter().filter(|n| **n == "main").count(),
        1,
        "{names:?}"
    );
}

#[test]
fn the_symtab_fallback_names_the_executable_section_functions() {
    // The last-resort path (binform recovered nothing, no pclntab): every
    // `.symtab` function in an executable section is named.
    let bytes = read_fixture("elf-syscall-wrapper-static.elf");
    let elf = Elf::parse(&bytes).unwrap();
    let mut out = crate::Symbols::default();
    static_function_fallback(&elf, bytes.len(), &mut out);
    assert_eq!(out.iter_kind(SymbolKind::Function).count(), 32);
}

#[test]
fn an_unstripped_elf_keeps_its_symbol_table_functions() {
    // End to end: binform is the authority for the inventory. It seeds from the
    // `.symtab`, so the functions keep their names, and it adds the complexity
    // and call-graph a bare symbol table cannot — the symtab fallback no longer
    // stands in ahead of it.
    let bytes = read_fixture("elf-syscall-wrapper-static.elf");
    let parsed = crate::OpenOptions::new().cache(false).open(&bytes);
    let names: Vec<&str> = parsed
        .symbols()
        .iter_kind(SymbolKind::Function)
        .filter_map(crate::output::Symbol::name)
        .collect();
    // Named from the symbol table binform seeded from, not anonymised.
    for named in ["_start", "main", "memcpy", "syscall"] {
        assert!(names.contains(&named), "{named} missing from {names:?}");
    }
    // Complexity is present now that binform recovers the bodies.
    assert!(parsed.metrics().get("binary.avg_complexity").is_some());
}

/// A `.dynsym` section with no `PT_DYNAMIC`, its `sh_entsize` zero as crafted
/// files leave it: goblin sees no dynamic symbols, binform reads the section
/// and reports the export, and the export's name must still be anchored at its
/// bytes in `.dynstr` (an unanchored symbol match has no file offset).
#[test]
fn section_only_dynsym_anchors_export_names() {
    use crate::output::Symbol;
    let data = [0u8; 16];
    let dynstr = b"\0_kDartIsolateSnapshotData\0";
    let mut sym = [0u8; 24];
    sym[0..4].copy_from_slice(&1u32.to_le_bytes()); // st_name
    sym[4] = 0x11; // STB_GLOBAL, STT_OBJECT
    sym[6..8].copy_from_slice(&1u16.to_le_bytes()); // st_shndx: `.isolate`
    sym[8..16].copy_from_slice(&PAYLOAD.to_le_bytes()); // st_value
    sym[16..24].copy_from_slice(&16u64.to_le_bytes()); // st_size
    let mut payload = data.to_vec();
    payload.extend_from_slice(&[0u8; 24]); // STN_UNDEF
    payload.extend_from_slice(&sym);
    payload.extend_from_slice(dynstr);
    let dynsym_off = PAYLOAD + 16;
    let dynstr_off = dynsym_off + 48;
    let secs = [
        Sec {
            name: ".isolate",
            ty: 1,
            flags: 3,
            off: PAYLOAD,
            size: 16,
            ..Sec::default()
        },
        Sec {
            name: ".dynsym",
            ty: 11,
            flags: 2,
            off: dynsym_off,
            size: 48,
            link: 3,
            ..Sec::default()
        },
        Sec {
            name: ".dynstr",
            ty: 3,
            flags: 2,
            off: dynstr_off,
            size: dynstr.len() as u64,
            ..Sec::default()
        },
    ];
    let bytes = elf_over_payload(&payload, &[(1, PAYLOAD, payload.len() as u64)], &secs);
    assert!(
        Elf::parse(&bytes).unwrap().dynsyms.is_empty(),
        "goblin reads .dynsym only through PT_DYNAMIC"
    );
    let exports: Vec<(String, Option<u64>)> = run_symbols(&bytes)
        .iter()
        .filter_map(|s| match s {
            Symbol::Export { name, offset, .. } => Some((name.clone(), *offset)),
            _ => None,
        })
        .collect();
    assert_eq!(
        exports,
        [(
            "_kDartIsolateSnapshotData".to_string(),
            Some(dynstr_off + 1)
        )]
    );
}

#[test]
fn static_function_fallback_leaves_dynamic_exports_as_exports() {
    use crate::output::Symbol;
    // `-rdynamic` exports every global; `.dynsym` already reports them.
    let names = fallback_function_names("elf-syscall-wrapper-plt.elf");
    assert!(!names.iter().any(|n| n == "exported_entry" || n == "main"));
    // Without `-rdynamic` the dynamic linker never sees them: functions.
    let names = fallback_function_names("elf-syscall-wrapper-noplt.elf");
    for global in ["exported_entry", "main"] {
        assert!(names.iter().any(|n| n == global), "{global} in {names:?}");
    }
    // The `.dynsym` view is unchanged: an export, and `syscall` an import.
    let bytes = read_fixture("elf-syscall-wrapper-plt.elf");
    let elf = Elf::parse(&bytes).unwrap();
    let layout = binform::parse(&bytes).ok();
    let mut out = crate::Symbols::default();
    symbols::emit(
        &elf,
        layout.as_ref(),
        &bytes,
        &mut Values::default(),
        &mut Metrics::default(),
        &mut out,
    );
    assert!(
        out.iter()
            .any(|s| matches!(s, Symbol::Export { name, .. } if name == "exported_entry"))
    );
    assert!(
        out.iter()
            .any(|s| matches!(s, Symbol::Import { name, .. } if name == "syscall"))
    );
}

#[test]
fn static_function_fallback_keeps_every_binding_of_defined_functions() {
    use crate::output::Symbol;
    let text = [0x90_u8; 16];
    // Offsets: local_fn 1, global_fn 10, weak_fn 20, data_object 28, undefined 40.
    let strtab = b"\0local_fn\0global_fn\0weak_fn\0data_object\0undefined\0";
    let mut payload = text.to_vec();
    let str_off = PAYLOAD + payload.len() as u64;
    payload.extend_from_slice(strtab);
    payload.resize(payload.len().next_multiple_of(8), 0);
    let sym_off = PAYLOAD + payload.len() as u64;
    payload.extend_from_slice(&[0_u8; 24]);
    // st_info is (binding << 4) | type: STB_LOCAL 0, STB_GLOBAL 1, STB_WEAK 2;
    // STT_OBJECT 1, STT_FUNC 2.
    for (name, info, section, address, size) in [
        (1_u32, 0x02_u8, 1_u16, PAYLOAD, 4_u64),
        (10, 0x12, 1, PAYLOAD + 4, 4),
        (20, 0x22, 1, PAYLOAD + 8, 4),
        (28, 0x11, 1, PAYLOAD + 12, 4),
        (40, 0x12, 0, 0, 0),
    ] {
        let mut sym = [0_u8; 24];
        sym[0..4].copy_from_slice(&name.to_le_bytes());
        sym[4] = info;
        sym[6..8].copy_from_slice(&section.to_le_bytes());
        sym[8..16].copy_from_slice(&address.to_le_bytes());
        sym[16..24].copy_from_slice(&size.to_le_bytes());
        payload.extend_from_slice(&sym);
    }
    let bytes = elf_over_payload(
        &payload,
        &[],
        &[
            Sec {
                name: ".text",
                ty: 1,
                flags: 6,
                off: PAYLOAD,
                size: text.len() as u64,
                ..Sec::default()
            },
            Sec {
                name: ".strtab",
                ty: 3,
                off: str_off,
                size: strtab.len() as u64,
                ..Sec::default()
            },
            Sec {
                name: ".symtab",
                ty: 2,
                off: sym_off,
                size: 6 * 24,
                link: 2,
                entsize: 24,
                ..Sec::default()
            },
        ],
    );
    let elf = Elf::parse(&bytes).unwrap();
    let mut out = crate::Symbols::default();
    static_function_fallback(&elf, bytes.len(), &mut out);
    let mut names: Vec<_> = out
        .iter()
        .filter_map(|s| match s {
            Symbol::Function { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["global_fn", "local_fn", "weak_fn"]);
}

/// Overlap is any pair of ranges intersecting, not just sorted neighbours:
/// `[0, 100)` holds `[30, 40)` though `[10, 20)` sorts between them.
#[test]
fn overlapping_matches_a_pairwise_scan() {
    let pairwise = |ranges: &[(u64, u64)]| -> BTreeSet<usize> {
        let mut out = BTreeSet::new();
        for (i, &(a_start, a_end)) in ranges.iter().enumerate() {
            for (j, &(b_start, b_end)) in ranges.iter().enumerate() {
                let (first, second) = if (a_start, a_end, i) <= (b_start, b_end, j) {
                    ((a_start, a_end), b_start)
                } else {
                    ((b_start, b_end), a_start)
                };
                if i != j && first.1 > second && second >= first.0 {
                    out.insert(i);
                }
            }
        }
        out
    };
    let indexed = |ranges: &[(u64, u64)]| {
        ranges
            .iter()
            .enumerate()
            .map(|(i, &(s, e))| (s, e, i))
            .collect()
    };
    for ranges in [
        &[(0, 100), (10, 20), (30, 40)][..],
        &[(0, 10), (10, 20), (20, 30)],
        &[(30, 40), (0, 100), (200, 300), (250, 260), (10, 20)],
        &[(5, 5), (0, 10), (10, 10)],
        &[],
    ] {
        assert_eq!(overlapping(indexed(ranges)), pairwise(ranges), "{ranges:?}");
    }
    assert_eq!(
        overlapping(indexed(&[(0, 100), (10, 20), (30, 40)])),
        BTreeSet::from([0, 1, 2])
    );
}

/// A section nested in another past an intervening one is counted; the
/// sorted-neighbour comparison saw only the first pair.
#[test]
fn nested_section_past_a_neighbour_counts_as_overlap() {
    let sec = |name, off, size| Sec {
        name,
        ty: 1,
        off,
        size,
        ..Sec::default()
    };
    let bytes = elf_over_payload(
        &[0u8; 100],
        &[],
        &[
            sec(".a", PAYLOAD, 100),
            sec(".b", PAYLOAD + 10, 10),
            sec(".c", PAYLOAD + 30, 10),
        ],
    );
    assert_eq!(run(&bytes).2.get("elf.section_overlap_count"), Some(3.0));
}

/// Go build info is read from `.go.buildinfo`, at an aligned offset, and a
/// build-info magic in any other section (an embedded payload, a decoy) does
/// not make the binary Go.
#[test]
fn go_build_info_is_read_only_from_its_section() {
    let mut blob = b"\xff Go buildinf:".to_vec();
    blob.extend_from_slice(&[8, 0x2]); // ptr_size, inline-string flag
    blob.resize(32, 0);
    blob.push(8);
    blob.extend_from_slice(b"go1.22.4");
    blob.push(0);
    let go = |section: &str| {
        run(&elf_with_section(section, &blob))
            .0
            .get("elf.go")
            .cloned()
    };
    assert_eq!(go(".go.buildinfo").unwrap()["version"], "go1.22.4");
    assert_eq!(go(".rodata"), None);
}

/// A `.debug_info` stored `SHF_COMPRESSED` (zlib or zstd) is inflated before
/// the unit walk, rather than parsed as compressed bytes.
#[test]
fn compressed_debug_info_is_inflated() {
    use std::io::Write;
    // Abbreviation 1: DW_TAG_compile_unit, no children, DW_AT_name string.
    let abbrev = [1u8, 0x11, 0, 0x03, 0x08, 0, 0, 0];
    let mut info = Vec::new();
    info.extend(15u32.to_le_bytes()); // unit_length
    info.extend(4u16.to_le_bytes()); // DWARF 4
    info.extend(0u32.to_le_bytes()); // debug_abbrev_offset
    info.push(8); // address size
    info.push(1); // root DIE, abbreviation 1
    info.extend_from_slice(b"main.c\0");
    let zlib = {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&info).unwrap();
        z.finish().unwrap()
    };
    let zstd = zstd::encode_all(&info[..], 0).unwrap();
    for (ch_type, stream) in [(1u32, zlib), (2, zstd)] {
        // Elf64_Chdr: ch_type, ch_reserved, ch_size, ch_addralign.
        let mut compressed = ch_type.to_le_bytes().to_vec();
        compressed.extend(0u32.to_le_bytes());
        compressed.extend((info.len() as u64).to_le_bytes());
        compressed.extend(1u64.to_le_bytes());
        compressed.extend_from_slice(&stream);
        let mut payload = abbrev.to_vec();
        payload.extend_from_slice(&compressed);
        let bytes = elf_over_payload(
            &payload,
            &[],
            &[
                Sec {
                    name: ".debug_abbrev",
                    ty: 1,
                    off: PAYLOAD,
                    size: abbrev.len() as u64,
                    ..Sec::default()
                },
                Sec {
                    name: ".debug_info",
                    ty: 1,
                    flags: 0x800, // SHF_COMPRESSED
                    off: PAYLOAD + abbrev.len() as u64,
                    size: compressed.len() as u64,
                    ..Sec::default()
                },
            ],
        );
        assert_eq!(
            run(&bytes).0.get("elf.dwarf.source_files"),
            Some(&serde_json::json!(["main.c"])),
            "ch_type {ch_type}"
        );
    }
}

/// A file goblin rejects carries goblin's reason alone: binform's, for the
/// same defect, says nothing more.
#[test]
fn an_unreadable_elf_records_one_parse_error() {
    let mut bytes = b"\x7fELF".to_vec();
    bytes.resize(64, 0);
    let mut out = crate::formats::Sinks::default();
    extract(&bytes, out.ctx());
    let messages: Vec<&str> = out.errors.iter().map(|d| d.message.as_str()).collect();
    assert!(!messages.is_empty());
    assert!(
        messages.iter().all(|m| !m.starts_with("layout:")),
        "{messages:?}"
    );
}

#[test]
fn sonames_reduce_to_the_library_stem() {
    use super::symbols::soname_stem;
    assert_eq!(soname_stem("libc.so.6"), "libc");
    assert_eq!(soname_stem("ld-linux-x86-64.so.2"), "ld-linux-x86-64");
    assert_eq!(soname_stem("libGL.so"), "libgl");
    assert_eq!(soname_stem("/lib/libz.so.1.2.13"), "libz");
    assert_eq!(soname_stem("libsoap.so.1"), "libsoap");
    assert_eq!(soname_stem("libfoo"), "libfoo");
}

#[test]
fn debuglink_and_parse_error_facts() {
    let linked = elf_with_section(".gnu_debuglink", b"app.debug\0\0\0\x12\x34\x56\x78");
    let (values, _, _) = run(&linked);
    assert_eq!(
        values.get("elf.debuglink").and_then(|v| v.as_str()),
        Some("app.debug")
    );
    assert!(values.get("elf.parse_error").is_none());

    let mut truncated = linked;
    truncated.truncate(truncated.len() - 1);
    let (values, _, _) = run(&truncated);
    assert!(values.get("elf.parse_error").is_some());
}

#[test]
fn raw_header_salvages_machine_class_and_order() {
    let mut header = vec![0u8; 64];
    header[..4].copy_from_slice(b"\x7fELF");
    header[4] = 2; // ELFCLASS64
    header[5] = 2; // big-endian
    header[18..20].copy_from_slice(&22u16.to_be_bytes()); // EM_S390
    let mut values = Values::new();
    raw_header(&header, &mut values);
    assert_eq!(
        values.get("elf.class").and_then(|v| v.as_str()),
        Some("elf64")
    );
    assert_eq!(
        values.get("elf.endian").and_then(|v| v.as_str()),
        Some("big")
    );
    assert_eq!(
        values.get("elf.machine").and_then(|v| v.as_str()),
        Some(machine_string(22))
    );
    let mut none = Values::new();
    raw_header(b"MZ", &mut none);
    assert!(none.get("elf.machine").is_none());
}

/// Symbols that all name one unterminated run stop being scanned and hashed
/// once the names cost twice the file.
#[test]
fn section_dynsym_names_spend_a_shared_budget() {
    let count = 64usize;
    let mut payload = Vec::new();
    for i in 0..count {
        let mut sym = [0u8; 24];
        sym[0..4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
        payload.extend_from_slice(&sym);
    }
    let dynstr_off = PAYLOAD + payload.len() as u64;
    payload.extend_from_slice(&[b'a'; 8192]);
    let secs = [
        Sec {
            name: ".dynsym",
            ty: 11,
            flags: 2,
            off: PAYLOAD,
            size: (count * 24) as u64,
            link: 2,
            ..Sec::default()
        },
        Sec {
            name: ".dynstr",
            ty: 3,
            flags: 2,
            off: dynstr_off,
            size: 8192,
            ..Sec::default()
        },
    ];
    let bytes = elf_over_payload(&payload, &[(1, PAYLOAD, payload.len() as u64)], &secs);
    let elf = Elf::parse(&bytes).unwrap();
    let mut offsets = std::collections::HashMap::new();
    let mut budget = NameBudget::new(bytes.len());
    symbols::section_dynsym_names(&elf, &bytes, &mut offsets, &mut budget);
    assert!(budget.refused());
    assert!(offsets.len() < 4, "{}", offsets.len());
}

/// A large binary's strings, structure and functions are read side by side,
/// a small one's in turn, and both ways give the same views: a file padded
/// past the size where the three are read at once reads as it did before,
/// for a binary whose functions come from recovery and one that reaches its
/// syscalls through a wrapper. The metrics that measure the file as a whole
/// (its size, its entropy) are the generic pass's, not this extractor's.
#[test]
fn a_large_binary_read_side_by_side_gives_the_same_views() {
    for fixture in ["test.elf", "elf-syscall-wrapper-static.elf"] {
        let small = read_fixture(fixture);
        assert!(small.len() < SIDE_BY_SIDE_MIN_BYTES);
        let mut large = small.clone();
        large.resize(SIDE_BY_SIDE_MIN_BYTES, 0);
        let (mut in_turn, mut at_once) = (
            crate::formats::Sinks::default(),
            crate::formats::Sinks::default(),
        );
        extract(&small, in_turn.ctx());
        extract(&large, at_once.ctx());
        assert!(!in_turn.symbols.is_empty() && !in_turn.sections.is_empty());
        assert_eq!(at_once.symbols, in_turn.symbols, "{fixture}");
        assert_eq!(at_once.sections, in_turn.sections, "{fixture}");
        assert_eq!(
            at_once.values.as_json(),
            in_turn.values.as_json(),
            "{fixture}"
        );
        // A file past stng's XOR scan size gets no XOR-decoded strings,
        // read in turn or at once: every other string is the same.
        let text = |sinks: &crate::formats::Sinks| -> Vec<serde_json::Value> {
            serde_json::to_value(&sinks.strings).unwrap()["text"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|string| string["method"] != "xor_decode")
                .cloned()
                .collect()
        };
        assert!(!text(&in_turn).is_empty());
        assert_eq!(text(&at_once), text(&in_turn), "{fixture}");
        assert_eq!(
            serde_json::to_value(&at_once.metrics).unwrap(),
            serde_json::to_value(&in_turn.metrics).unwrap(),
            "{fixture}"
        );
        assert_eq!(at_once.errors.iter().count(), in_turn.errors.iter().count());
    }
}
