use super::*;
use crate::output::{Metrics, Values};
use tar::{Builder, Header};

fn run(bytes: &[u8]) -> (Values, Metrics) {
    let mut v = Values::new();
    let mut m = Metrics::new();
    // Plain tar; compressed variants test elsewhere.
    let mut archive_members = Vec::new();
    let _ = extract(
        bytes,
        FileType::Tar,
        None,
        &mut v,
        &mut m,
        &mut archive_members,
    );
    (v, m)
}

/// Build a minimal in-memory tar archive. Each tuple is
/// `(path, mode, uid, gid, mtime, body)`. Set `uname`/`gname`
/// via the per-entry closure.
fn build_tar(entries: &[(&str, u32, u64, u64, u64, &[u8])]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    {
        let mut b = Builder::new(&mut out);
        for (path, mode, uid, gid, mtime, body) in entries {
            let mut h = Header::new_ustar();
            h.set_path(path).unwrap();
            h.set_mode(*mode);
            h.set_uid(*uid);
            h.set_gid(*gid);
            h.set_mtime(*mtime);
            h.set_size(body.len() as u64);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_cksum();
            b.append(&h, &body[..]).unwrap();
        }
        b.finish().unwrap();
    }
    out
}

#[test]
fn empty_input_returns_empty_member_list() {
    let (v, m) = run(&[]);
    // tar::Archive over empty bytes returns an empty entry iter; the
    // walker still emits the empty list (so downstream consumers can
    // distinguish "no members" from "archive not parsed").
    let members = v.get("archive.members").and_then(|x| x.as_array()).unwrap();
    assert!(members.is_empty());
    assert_eq!(m.get("archive.member_count"), Some(0.0));
}

#[test]
fn freebsd_installation_paths_keep_their_listing_without_counting_as_traversal() {
    let member = "/usr/local/share/example/readme.txt";
    let mut archive = Builder::new(Vec::new());
    for (path, body) in [
        ("+COMPACT_MANIFEST", b"{}\n".as_slice()),
        (member, b"Example package documentation.\n".as_slice()),
    ] {
        let mut header = Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(body.len() as u64);
        header.as_gnu_mut().unwrap().name[..path.len()].copy_from_slice(path.as_bytes());
        header.set_cksum();
        archive.append(&header, body).unwrap();
    }
    let bytes = archive.into_inner().unwrap();
    for (kind, traversals) in [(FileType::PkgFreebsd, 0.0), (FileType::Tar, 1.0)] {
        let mut values = Values::new();
        let mut metrics = Metrics::new();
        let mut members = Vec::new();
        walk_entries(
            &mut tar::Archive::new(bytes.as_slice()),
            kind,
            &mut values,
            &mut metrics,
            &mut members,
            &mut Limits::default(),
        )
        .unwrap();
        assert_eq!(members[1].path, member);
        assert_eq!(
            metrics.get("archive.path_traversal_count"),
            Some(traversals)
        );
    }
}

#[test]
fn surfaces_member_listing_and_metadata() {
    let tar = build_tar(&[
        (
            "usr/bin/script.sh",
            0o755,
            1000,
            1000,
            1_700_000_000,
            b"#!/bin/sh\n",
        ),
        ("etc/config", 0o644, 0, 0, 1_700_000_100, b"key=value\n"),
    ]);
    let (v, m) = run(&tar);

    let members = v.get("archive.members").and_then(|x| x.as_array()).unwrap();
    assert_eq!(members.len(), 2);

    // First member's structural fields.
    let m0 = members[0].as_object().unwrap();
    assert_eq!(m0["path"].as_str(), Some("usr/bin/script.sh"));
    assert_eq!(m0["entry_type"].as_str(), Some("regular"));
    assert_eq!(m0["mode_octal"].as_u64(), Some(0o755));
    assert_eq!(m0["uid"].as_u64(), Some(1000));
    assert_eq!(m0["gid"].as_u64(), Some(1000));
    assert_eq!(m0["mtime_unix"].as_i64(), Some(1_700_000_000));
    assert_eq!(m0["size_bytes"].as_u64(), Some(b"#!/bin/sh\n".len() as u64));

    // Aggregates.
    assert_eq!(m.get("archive.member_count"), Some(2.0));
    assert_eq!(m.get("archive.format.regular_count"), Some(2.0));
}

#[test]
fn typed_members_track_tar_headers() {
    let tar = build_tar(&[(
        "usr/bin/script.sh",
        0o755,
        1000,
        1000,
        1_700_000_000,
        b"#!/bin/sh\n",
    )]);
    let mut values = Values::new();
    let mut metrics = Metrics::new();
    let mut archive_members = Vec::new();
    extract(
        &tar,
        FileType::Tar,
        None,
        &mut values,
        &mut metrics,
        &mut archive_members,
    )
    .unwrap();

    assert_eq!(archive_members.len(), 1);
    let member = &archive_members[0];
    assert_eq!(member.path, "usr/bin/script.sh");
    assert_eq!(member.size_bytes, b"#!/bin/sh\n".len() as u64);
    let ownership = &member.ownership;
    assert_eq!(ownership.mode_octal, Some(0o755));
    assert_eq!(ownership.uid, Some(1000));
    assert_eq!(ownership.gid, Some(1000));
    assert_eq!(member.mtime_unix, Some(1_700_000_000));
    assert_eq!(member.entry_type, crate::EntryType::Regular);
    assert_eq!(member.offsets.header, Some(0));
    assert_eq!(member.offsets.data, Some(512));
}

#[test]
fn flags_setuid_in_security_metrics() {
    // Setuid bit (04000) on root-owned binary.
    let tar = build_tar(&[("bin/pwn", 0o4755, 0, 0, 0, b"")]);
    let (_, m) = run(&tar);
    assert_eq!(m.get("archive.security.setuid_count"), Some(1.0));
    // World-writable is not set on 0o4755.
    assert!(
        m.get("archive.security.world_writable_count")
            .unwrap_or(0.0)
            < 1.0
    );
}

#[test]
fn flags_world_writable_and_setgid() {
    let tar = build_tar(&[
        ("data", 0o666, 1000, 1000, 0, b""),
        ("bin/setgid", 0o2755, 0, 100, 0, b""),
    ]);
    let (_, m) = run(&tar);
    assert_eq!(m.get("archive.security.world_writable_count"), Some(1.0));
    assert_eq!(m.get("archive.security.setgid_count"), Some(1.0));
}

#[test]
fn timing_spread_zero_for_single_mtime() {
    let tar = build_tar(&[
        ("a", 0o644, 0, 0, 1_700_000_000, b""),
        ("b", 0o644, 0, 0, 1_700_000_000, b""),
    ]);
    let (_, m) = run(&tar);
    assert_eq!(m.get("archive.timing.mtime_spread_seconds"), Some(0.0));
    assert_eq!(m.get("archive.timing.mtime_unique_count"), Some(1.0));
}

#[test]
fn timing_spread_captures_range() {
    let tar = build_tar(&[
        ("a", 0o644, 0, 0, 1_700_000_000, b""),
        ("b", 0o644, 0, 0, 1_700_086_400, b""), // +24h
    ]);
    let (_, m) = run(&tar);
    assert_eq!(m.get("archive.timing.mtime_spread_seconds"), Some(86400.0));
    assert_eq!(m.get("archive.timing.mtime_unique_count"), Some(2.0));
}

#[test]
fn format_kind_set_to_tar() {
    let tar = build_tar(&[("a", 0o644, 0, 0, 0, b"")]);
    let (v, _) = run(&tar);
    assert_eq!(
        v.get("archive.format.kind").and_then(|x| x.as_str()),
        Some("tar")
    );
}

fn extract_as(bytes: &[u8], file_type: FileType) -> (Result<(), Error>, Values, Metrics) {
    let mut values = Values::new();
    let mut metrics = Metrics::new();
    let mut archive_members = Vec::new();
    let result = extract(
        bytes,
        file_type,
        None,
        &mut values,
        &mut metrics,
        &mut archive_members,
    );
    (result, values, metrics)
}

#[test]
fn bzip2_and_alpine_packages_report_format_only() {
    // No bzip2 decoder, and an Alpine apk's concatenated streams are its own
    // module's: the bytes are never inflated here.
    for (file_type, label) in [(FileType::TarBz2, "tar.bz2"), (FileType::ApkAlpine, "apk")] {
        let (result, values, _) = extract_as(b"any bytes", file_type);
        assert!(result.is_ok(), "label-only is not a parse failure");
        assert_eq!(
            values.get("archive.format.kind").and_then(|x| x.as_str()),
            Some(label)
        );
        assert!(values.get("archive.members").is_none());
    }
}

#[test]
fn bare_compressed_tars_report_member_aggregates() {
    use std::io::Write;
    let tar = build_tar(&[
        ("pkg/a.txt", 0o644, 0, 0, 1_700_000_000, b"a\n"),
        ("pkg/b.txt", 0o644, 0, 0, 1_700_000_000, b"b\n"),
    ]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar).unwrap();
    let gz = gz.finish().unwrap();
    let zst = zstd::encode_all(&tar[..], 3).unwrap();
    let mut xz = Vec::new();
    {
        let mut w = lzma_rust2::XzWriter::new(&mut xz, lzma_rust2::XzOptions::default()).unwrap();
        w.write_all(&tar).unwrap();
        w.finish().unwrap();
    }
    for (bytes, file_type) in [
        (gz, FileType::TarGz),
        (xz, FileType::TarXz),
        (zst, FileType::TarZst),
    ] {
        let (result, values, metrics) = extract_as(&bytes, file_type);
        assert!(result.is_ok(), "{file_type:?}: {result:?}");
        assert_eq!(
            metrics.get("archive.file_count"),
            Some(2.0),
            "{file_type:?}"
        );
        let members = values
            .get("archive.members")
            .and_then(|x| x.as_array())
            .unwrap();
        assert_eq!(members.len(), 2, "{file_type:?}");
        // Offsets index the bytes handed in, which a compressed stream isn't.
        assert!(members[0].get("header_offset").is_none(), "{file_type:?}");
    }
}

#[test]
fn undecodable_tar_gz_is_malformed() {
    let (result, values, _) = extract_as(b"not gzip at all", FileType::TarGz);
    assert!(
        result.is_err(),
        "a stream that won't inflate is a parse failure"
    );
    assert_eq!(
        values.get("archive.format.kind").and_then(|x| x.as_str()),
        Some("tar.gz")
    );
}

/// A well-formed `.tar.gz` opens without errors.
#[test]
fn valid_tar_gz_opens_without_errors() {
    use std::io::Write;
    let tar = build_tar(&[("pkg/README", 0o644, 0, 0, 1_700_000_000, b"hello\n")]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar).unwrap();
    let bytes = gz.finish().unwrap();

    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("pkg.tar.gz"))
        .open(&bytes);
    assert_eq!(parsed.fileid().file_type(), FileType::TarGz);
    assert!(parsed.errors().is_empty(), "{:?}", parsed.errors());
    assert_eq!(
        parsed
            .values()
            .get("archive.format.kind")
            .and_then(|x| x.as_str()),
        Some("tar.gz")
    );
}

#[test]
fn symlink_entry_recorded_with_linkname() {
    // tar::Builder can append symlinks via append_link.
    let mut out: Vec<u8> = Vec::new();
    {
        let mut b = Builder::new(&mut out);
        let mut h = Header::new_ustar();
        h.set_path("link").unwrap();
        h.set_size(0);
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_link_name("target.bin").unwrap();
        h.set_cksum();
        b.append(&h, std::io::empty()).unwrap();
        b.finish().unwrap();
    }
    let (v, m) = run(&out);
    let members = v.get("archive.members").and_then(|x| x.as_array()).unwrap();
    assert_eq!(members[0]["entry_type"].as_str(), Some("symlink"));
    assert_eq!(members[0]["linkname"].as_str(), Some("target.bin"));
    assert_eq!(m.get("archive.security.symlink_count"), Some(1.0));
}

#[test]
fn truncated_tar_doesnt_crash() {
    // Just a partial header — should error inside, not panic.
    let _ = run(&[0u8; 50]);
}

#[test]
fn symlink_escape_flagged_when_target_uses_dotdot() {
    let mut out: Vec<u8> = Vec::new();
    {
        let mut b = Builder::new(&mut out);
        let mut h = Header::new_ustar();
        h.set_path("link").unwrap();
        h.set_size(0);
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_link_name("../../etc/passwd").unwrap();
        h.set_cksum();
        b.append(&h, std::io::empty()).unwrap();
        b.finish().unwrap();
    }
    let (_, m) = run(&out);
    assert_eq!(m.get("archive.symlink_escape_count"), Some(1.0));
}

/// A GNU base-256 mtime of 2^63 reads back as `i64::MIN`. Its spread
/// against an ordinary mtime overflowed `max - min`, a panic in builds
/// with overflow checks and a wrapped, negative spread otherwise.
#[test]
fn base256_mtime_spread_does_not_overflow() {
    let mut out: Vec<u8> = Vec::new();
    {
        let mut b = Builder::new(&mut out);
        for (name, mtime) in [("old", 1u64 << 63), ("new", 1_700_000_000)] {
            let mut h = Header::new_gnu();
            h.set_path(name).unwrap();
            h.set_size(1);
            h.set_mtime(mtime);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_cksum();
            b.append(&h, &b"x"[..]).unwrap();
        }
        b.finish().unwrap();
    }
    let (v, m) = run(&out);
    assert_eq!(
        v.get("archive.timing.mtime_min").and_then(|x| x.as_i64()),
        Some(i64::MIN)
    );
    assert_eq!(
        m.get("archive.timing.mtime_spread_seconds"),
        Some((1_700_000_000u64 + (1u64 << 63)) as f64)
    );
}

#[test]
fn tar_file_count_and_total_uncompressed() {
    let tar = build_tar(&[
        ("a.txt", 0o644, 0, 0, 0, b"hello"),
        ("b.txt", 0o644, 0, 0, 0, b"world"),
    ]);
    let (_, m) = run(&tar);
    assert_eq!(m.get("archive.file_count"), Some(2.0));
    assert_eq!(m.get("archive.uncompressed_size"), Some(10.0));
}

#[test]
fn tar_executable_count_uses_mode_bit() {
    let tar = build_tar(&[
        ("bin/x", 0o755, 0, 0, 0, b""),
        ("data", 0o644, 0, 0, 0, b""),
    ]);
    let (_, m) = run(&tar);
    // Mode 0755 has exec bits → executable.
    assert_eq!(m.get("archive.executable_count"), Some(1.0));
}

#[test]
fn builder_unames_collected_when_present() {
    // We can't easily set uname via the default ustar header API,
    // so build a header that has it. Cheating: use a longer header
    // construction.
    let mut h = Header::new_ustar();
    h.set_path("a").unwrap();
    h.set_size(0);
    h.set_entry_type(tar::EntryType::Regular);
    h.set_username("alice").unwrap();
    h.set_groupname("dev").unwrap();
    h.set_cksum();
    let mut out: Vec<u8> = Vec::new();
    {
        let mut b = Builder::new(&mut out);
        b.append(&h, std::io::empty()).unwrap();
        b.finish().unwrap();
    }
    let (v, _) = run(&out);
    let unames = v
        .get("archive.builder.unames")
        .and_then(|x| x.as_array())
        .unwrap();
    assert!(unames.iter().any(|s| s.as_str() == Some("alice")));
    let gnames = v
        .get("archive.builder.gnames")
        .and_then(|x| x.as_array())
        .unwrap();
    assert!(gnames.iter().any(|s| s.as_str() == Some("dev")));
}

/// A tar of empty files holds a member per 512 bytes. Past the shared
/// member cap they are counted, not listed, and the cap is recorded.
#[test]
fn members_past_the_cap_are_counted_not_listed() {
    let one = build_tar(&[("f", 0o644, 0, 0, 0, b"")]);
    let header = &one[..512];
    let total = MAX_ARCHIVE_MEMBERS + 2;
    let mut bytes = Vec::with_capacity(total * 512 + 1024);
    for _ in 0..total {
        bytes.extend_from_slice(header);
    }
    bytes.extend_from_slice(&[0_u8; 1024]);
    let mut v = Values::new();
    let mut m = Metrics::new();
    let mut typed = Vec::new();
    extract(&bytes, FileType::Tar, None, &mut v, &mut m, &mut typed).unwrap();
    assert_eq!(typed.len(), MAX_ARCHIVE_MEMBERS);
    let listed = v.get("archive.members").and_then(|x| x.as_array()).unwrap();
    assert_eq!(listed.len(), MAX_ARCHIVE_MEMBERS);
    assert_eq!(m.get("archive.member_count"), Some(total as f64));
    let limits = v.get("tar.limits").and_then(|x| x.as_array()).unwrap();
    assert_eq!(limits[0]["stage"].as_str(), Some("member-cap"));
}

#[test]
fn damaged_header_keeps_the_members_walked_before_it() {
    let mut bytes = build_tar(&[("a.txt", 0o644, 0, 0, 0, b"hello")]);
    // Replace the end-of-archive block with a header whose checksum is wrong.
    let end = 1024;
    bytes[end..end + 512].fill(b'x');
    let mut values = Values::new();
    let mut metrics = Metrics::new();
    let mut members = Vec::new();
    let result = extract(
        &bytes,
        FileType::Tar,
        None,
        &mut values,
        &mut metrics,
        &mut members,
    );
    assert!(result.is_err());
    assert_eq!(members.len(), 1);
    let listed = values.get("archive.members").and_then(|x| x.as_array());
    assert_eq!(listed.map(Vec::len), Some(1));
    assert_eq!(metrics.get("archive.member_count"), Some(1.0));
}

#[test]
fn compressed_packages_list_their_members() {
    use std::io::Write;
    let tar = build_tar(&[
        ("package/package.json", 0o644, 0, 0, 1_700_000_000, b"{}"),
        ("package/index.js", 0o644, 0, 0, 1_700_000_000, b"//"),
    ]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar).unwrap();
    let gz = gz.finish().unwrap();
    for file_type in [FileType::Npm, FileType::PythonSdist, FileType::Crate] {
        let (result, values, _) = extract_as(&gz, file_type);
        assert!(result.is_ok(), "{file_type:?}");
        let members = values
            .get("archive.members")
            .and_then(|m| m.as_array())
            .unwrap();
        let paths: Vec<_> = members.iter().filter_map(|m| m["path"].as_str()).collect();
        assert_eq!(
            paths,
            ["package/package.json", "package/index.js"],
            "{file_type:?}"
        );
    }
}
