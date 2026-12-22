use super::*;

/// One `ar` member header (and body, padded to an even offset) with the raw
/// 16-byte `name` field.
fn member(out: &mut Vec<u8>, name: &str, body: &[u8]) {
    out.extend_from_slice(
        format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            1_700_000_000u64,
            0,
            0,
            "100644",
            body.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(body);
    if out.len() % 2 == 1 {
        out.push(b'\n');
    }
}

fn run(bytes: &[u8]) -> (Values, Metrics, Vec<ArchiveMember>) {
    let mut values = Values::new();
    let mut metrics = Metrics::new();
    let mut members = Vec::new();
    extract(bytes, &mut values, &mut metrics, &mut members);
    (values, metrics, members)
}

fn payload<'b>(bytes: &'b [u8], m: &ArchiveMember) -> &'b [u8] {
    let start = m.offsets.data.unwrap() as usize;
    &bytes[start..start + m.size_bytes as usize]
}

/// A GNU archive: the symbol table and long-name table are not members; a
/// short name drops its `/` terminator and a long one resolves through the
/// table. Each member's extent is listed for a caller to read.
#[test]
fn gnu_archive_lists_members_with_extents() {
    let mut ar = AR_MAGIC.to_vec();
    member(&mut ar, "/", b"\x00\x00\x00\x00");
    member(&mut ar, "//", b"a_rather_long_object_name.o/\n");
    member(&mut ar, "virus/", b"MZ\x90\x00payload");
    member(&mut ar, "/0", b"\x7fELF object");
    let (values, metrics, members) = run(&ar);
    let names: Vec<&str> = members.iter().map(|m| m.path.as_str()).collect();
    assert_eq!(names, ["virus", "a_rather_long_object_name.o"]);
    assert_eq!(payload(&ar, &members[0]), b"MZ\x90\x00payload");
    assert_eq!(payload(&ar, &members[1]), b"\x7fELF object");
    assert_eq!(members[0].ownership.mode_octal, Some(0o100_644));
    assert_eq!(members[0].mtime_unix, Some(1_700_000_000));
    assert_eq!(members[0].compression.method.as_deref(), Some("stored"));
    assert_eq!(values.get("archive.format.kind").unwrap(), "ar");
    assert_eq!(values.get("ar.complete").unwrap(), true);
    assert_eq!(metrics.get("archive.member_count"), Some(2.0));
}

/// A BSD archive stores a long name after the header (`#1/<len>`), inside the
/// member's size; the BSD symbol table is not a member.
#[test]
fn bsd_archive_reads_names_stored_after_the_header() {
    let mut ar = AR_MAGIC.to_vec();
    member(&mut ar, "__.SYMDEF SORTED", b"\x00\x00\x00\x00");
    let mut body = b"long_member_name.o\0\0".to_vec();
    body.extend_from_slice(b"\xcf\xfa\xed\xfeobject");
    member(&mut ar, "#1/20", &body);
    let (_, _, members) = run(&ar);
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].path, "long_member_name.o");
    assert_eq!(payload(&ar, &members[0]), b"\xcf\xfa\xed\xfeobject");
}

/// A member that runs past the end of the input stops the walk; the members
/// before it stay listed and the archive is marked incomplete.
#[test]
fn truncated_archive_keeps_the_members_before_the_cut() {
    let mut ar = AR_MAGIC.to_vec();
    member(&mut ar, "a.o/", b"first");
    member(&mut ar, "b.o/", &[0u8; 100]);
    ar.truncate(ar.len() - 50);
    let (values, _, members) = run(&ar);
    let names: Vec<&str> = members.iter().map(|m| m.path.as_str()).collect();
    assert_eq!(names, ["a.o"]);
    assert_eq!(values.get("ar.complete").unwrap(), false);
}

/// Something that is not an `ar` archive lists nothing.
#[test]
fn non_archive_lists_nothing() {
    let (_, _, members) = run(b"!<thin>\nnot here");
    assert!(members.is_empty());
}

/// A long-name table without a terminator is not copied whole into every
/// member that names it, and the cut names are reported.
#[test]
fn unterminated_long_names_are_cut_and_reported() {
    let mut ar = AR_MAGIC.to_vec();
    member(&mut ar, "//", &vec![b'a'; MAX_NAME * 4]);
    member(&mut ar, "/0", b"first");
    member(&mut ar, "/1", b"second");
    member(&mut ar, "last.o/", b"third");
    let (values, _, members) = run(&ar);
    let lengths: Vec<usize> = members.iter().map(|m| m.path.len()).collect();
    assert_eq!(lengths, [MAX_NAME, MAX_NAME, 6]);
    assert_eq!(values.get("ar.complete").unwrap(), false);
}

/// The names of all members together are bounded too.
#[test]
fn member_names_share_one_budget() {
    let mut ar = AR_MAGIC.to_vec();
    let mut table = vec![b'a'; MAX_NAME - 1];
    table.push(b'\n');
    member(&mut ar, "//", &table);
    let fit = MAX_PATH_BYTES / (MAX_NAME - 1);
    for _ in 0..fit + 5 {
        member(&mut ar, "/0", b"");
    }
    let mut members = Vec::new();
    assert!(!index(&ar, &mut members, MAX_ARCHIVE_MEMBERS));
    assert_eq!(members.len(), fit);
}
