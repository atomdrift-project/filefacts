//! What archive or compressed stream a run of bytes starts with, by magic.
//!
//! Used for the data appended past a program's image (`binary.overlay_archive`:
//! the self-extractor's payload, an AppImage's squashfs) and by callers
//! classifying a decoded blob.

/// The archive or compression format `bytes` begins with: `zip`, `7z`,
/// `rar`, `gz`, `xz`, `zst`, `bz2`, `cab`, `lzh`, `cpio`, `squashfs`, `iso`.
#[must_use]
pub fn archive_magic(bytes: &[u8]) -> Option<&'static str> {
    const STARTS: &[(&[u8], &str)] = &[
        (b"PK\x03\x04", "zip"),
        (b"7z\xBC\xAF\x27\x1C", "7z"),
        (b"Rar!\x1A\x07", "rar"),
        (b"\x1F\x8B", "gz"),
        (b"\xFD7zXZ\x00", "xz"),
        (b"\x28\xB5\x2F\xFD", "zst"),
        (b"BZh", "bz2"),
        (b"MSCF", "cab"),
        (b"070701", "cpio"),
        (b"070702", "cpio"),
        (b"hsqs", "squashfs"),
        (b"sqsh", "squashfs"),
    ];
    if bytes.len() < 4 {
        return None;
    }
    if let Some((_, kind)) = STARTS.iter().find(|(magic, _)| bytes.starts_with(magic)) {
        return Some(kind);
    }
    // LHA: a header-size byte (and a checksum byte, or a 16-bit size in
    // level 2) precede the method ID, so "-lh5-" sits at offset 2.
    if let Some(method) = bytes.get(2..7) {
        if (method.starts_with(b"-lh") || method.starts_with(b"-lz"))
            && method.get(4) == Some(&b'-')
        {
            return Some("lzh");
        }
    }
    // ISO 9660: the primary volume descriptor's identifier, 16 sectors in.
    (bytes.get(0x8001..0x8006) == Some(b"CD001")).then_some("iso")
}

/// The archive a program's overlay holds: its kind, where it starts in
/// `overlay`, and where it ends when that is known short of the overlay's
/// end. An overlay that starts with an [`archive_magic`] format names it at
/// offset 0. A 7-Zip SFX configuration can precede its archive, and a zip
/// behind other data can be located by its directory.
#[must_use]
pub(crate) fn overlay_archive(overlay: &[u8]) -> Option<(&'static str, usize, Option<usize>)> {
    if let Some(kind) = archive_magic(overlay) {
        return Some((kind, 0, None));
    }
    const SFX_START: &[u8] = b";!@Install@!UTF-8!";
    const SFX_END: &[u8] = b";!@InstallEnd@!";
    let config = overlay.strip_prefix(b"\xef\xbb\xbf").unwrap_or(overlay);
    if config.starts_with(SFX_START)
        && let Some(end) = overlay.windows(SFX_END.len()).position(|w| w == SFX_END)
    {
        let mut start = end + SFX_END.len();
        while overlay.get(start).is_some_and(u8::is_ascii_whitespace) {
            start += 1;
        }
        if overlay.get(start..).and_then(archive_magic) == Some("7z") {
            return Some(("7z", start, Some(overlay.len())));
        }
    }
    let (start, end) = super::zip::embedded_zip_extent(overlay)?;
    Some(("zip", start, Some(end)))
}

/// The format a decoded payload `bytes` begins with: an [`archive_magic`]
/// format, or `pe` (`MZ`) or `elf`. For a caller deciding whether a decoded
/// blob is a file worth analyzing.
#[must_use]
pub fn payload_magic(bytes: &[u8]) -> Option<&'static str> {
    archive_magic(bytes).or_else(|| {
        if bytes.starts_with(b"MZ") {
            Some("pe")
        } else if bytes.starts_with(b"\x7fELF") {
            Some("elf")
        } else {
            None
        }
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn known_magics() {
        for (bytes, kind) in [
            (&b"PK\x03\x04rest"[..], "zip"),
            (b"7z\xBC\xAF\x27\x1Crest", "7z"),
            (b"Rar!\x1A\x07\x00rest", "rar"),
            (b"Rar!\x1A\x07\x01\x00rest", "rar"),
            (b"\x1F\x8B\x08\x00", "gz"),
            (b"\xFD7zXZ\x00rest", "xz"),
            (b"\x28\xB5\x2F\xFDrest", "zst"),
            (b"BZh9rest", "bz2"),
            (b"MSCFrest", "cab"),
            (b"\x2a\x8c-lh7-rest", "lzh"),
            (b"\x1f\x00-lh5-rest", "lzh"),
            (b"070701rest", "cpio"),
            (b"hsqsrest", "squashfs"),
            (b"sqshrest", "squashfs"),
        ] {
            assert_eq!(archive_magic(bytes), Some(kind), "{kind}");
        }
    }

    #[test]
    fn payload_magics_add_executables() {
        assert_eq!(payload_magic(b"MZ"), Some("pe"));
        assert_eq!(payload_magic(b"\x7fELF\x02"), Some("elf"));
        assert_eq!(payload_magic(b"PK\x03\x04"), Some("zip"));
        assert_eq!(payload_magic(b"\x7fEL"), None);
        assert_eq!(payload_magic(b"plain text"), None);
    }

    #[test]
    fn iso_volume_descriptor() {
        let mut iso = vec![0u8; 0x8010];
        iso[0x8001..0x8006].copy_from_slice(b"CD001");
        assert_eq!(archive_magic(&iso), Some("iso"));
    }

    /// An overlay that starts with an archive names it from offset 0; one
    /// holding a zip behind other data (PAR::Packer: libraries, then the
    /// zip, then a trailer) names the zip and where it lies.
    #[test]
    fn overlay_archive_finds_a_zip_behind_leading_data() {
        assert_eq!(overlay_archive(b"hsqs....."), Some(("squashfs", 0, None)));
        let mut zip = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip));
            w.start_file("script/main.pl", zip::write::SimpleFileOptions::default())
                .unwrap();
            std::io::Write::write_all(&mut w, b"print 1").unwrap();
            w.finish().unwrap();
        }
        let mut overlay = b"FILE\x00\x00\x00\x10lib/Some/Module.pm".to_vec();
        overlay.extend_from_slice(&[0u8; 64]);
        let start = overlay.len();
        overlay.extend_from_slice(&zip);
        let end = overlay.len();
        overlay.extend_from_slice(b"\x00\x00\x00\x00CACHE\x00\x00\x00\x00\nPAR.pm\n");
        assert_eq!(overlay_archive(&overlay), Some(("zip", start, Some(end))));
        assert_eq!(overlay_archive(&[1u8; 128]), None);
    }

    #[test]
    fn overlay_archive_finds_7z_after_sfx_config() {
        let mut overlay = b";!@Install@!UTF-8!\r\nProgress=\"no\"\r\n;!@InstallEnd@!\r\n".to_vec();
        let start = overlay.len();
        overlay.extend_from_slice(b"7z\xBC\xAF\x27\x1Crest");
        assert_eq!(
            overlay_archive(&overlay),
            Some(("7z", start, Some(overlay.len())))
        );
        overlay[start] = b'X';
        assert_eq!(overlay_archive(&overlay), None);
        assert_eq!(overlay_archive(b"prefix 7z\xBC\xAF\x27\x1Crest"), None);

        let mut bom = b"\xef\xbb\xbf;!@Install@!UTF-8!\n;!@InstallEnd@!\n".to_vec();
        let start = bom.len();
        bom.extend_from_slice(b"7z\xBC\xAF\x27\x1Crest");
        assert_eq!(overlay_archive(&bom), Some(("7z", start, Some(bom.len()))));
    }

    #[test]
    fn not_archives() {
        // A partial 7z magic, a PKCS#7 signature, short and empty input.
        for bytes in [&b"7z\xBC\xAFxx"[..], b"\x30\x82\x05\x00", b"PK", b""] {
            assert_eq!(archive_magic(bytes), None);
        }
    }
}
