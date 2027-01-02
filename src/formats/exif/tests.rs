use super::*;

/// A TIFF block from directories of `(tag, type, count, value)` entries, each
/// followed by the next one. Values longer than four bytes go to the end.
fn tiff(little: bool, directories: &[Vec<(u16, u16, &[u8])>]) -> Vec<u8> {
    let u16b = |v: u16| {
        if little {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };
    let u32b = |v: u32| {
        if little {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };
    let mut out = if little {
        b"II".to_vec()
    } else {
        b"MM".to_vec()
    };
    out.extend(u16b(42));
    out.extend(u32b(8));
    let tables: usize = directories.iter().map(|d| 6 + 12 * d.len()).sum();
    let mut data = Vec::new();
    for (index, directory) in directories.iter().enumerate() {
        out.extend(u16b(directory.len() as u16));
        for &(tag, kind, value) in directory {
            out.extend(u16b(tag));
            out.extend(u16b(kind));
            let unit = if kind == 4 { 4 } else { 1 };
            out.extend(u32b((value.len() / unit) as u32));
            if value.len() <= 4 {
                let mut inline = value.to_vec();
                inline.resize(4, 0);
                out.extend(inline);
            } else {
                out.extend(u32b((8 + tables + data.len()) as u32));
                data.extend_from_slice(value);
            }
        }
        let next = if index + 1 < directories.len() {
            out.len() as u32 + 4
        } else {
            0
        };
        out.extend(u32b(next));
    }
    out.extend(data);
    out
}

fn read(block: &[u8]) -> Exif {
    let mut exif = Exif::default();
    exif.read(block);
    exif
}

#[test]
fn fields_read_in_either_byte_order() {
    for little in [true, false] {
        let block = tiff(
            little,
            &[vec![
                (0x010E, 2, b"a holiday picture\0"),
                (0x010F, 2, b"Canon\0"),
                (0x0131, 2, b"GNU\0"),
                (0x8298, 2, b"Ren\xe9 Dupont\0"),
            ]],
        );
        let fields = read(&block).into_fields();
        assert_eq!(fields["description"], "a holiday picture");
        assert_eq!(fields["make"], "Canon");
        assert_eq!(fields["software"], "GNU");
        assert_eq!(fields["copyright"], "René Dupont");
        assert_eq!(fields.len(), 4);
    }
}

/// The thumbnail is described by the directory after the root, and counts
/// only when it is there.
#[test]
fn thumbnail_counts_when_it_lies_in_the_block() {
    for (length, expected) in [(20u32, 20), (20_000, 0)] {
        let offset = 8u32.to_le_bytes();
        let length = length.to_le_bytes();
        let block = tiff(
            true,
            &[
                vec![(0x010F, 2, b"Canon\0")],
                vec![(0x0201, 4, &offset), (0x0202, 4, &length)],
            ],
        );
        assert_eq!(read(&block).thumbnail_bytes, expected);
    }
}

#[test]
fn user_comment_honors_its_character_code() {
    let utf16 = |order: fn(u16) -> [u8; 2]| -> Vec<u8> {
        let mut out = b"UNICODE\0".to_vec();
        out.extend("héllo".encode_utf16().flat_map(order));
        out
    };
    assert_eq!(
        user_comment(Some(&utf16(u16::to_le_bytes)), true).as_deref(),
        Some("héllo")
    );
    assert_eq!(
        user_comment(Some(&utf16(u16::to_be_bytes)), false).as_deref(),
        Some("héllo")
    );
    assert_eq!(
        user_comment(Some(b"ASCII\0\0\0plain  \0"), true).as_deref(),
        Some("plain")
    );
    assert_eq!(user_comment(Some(b"ASCII\0\0\0"), true), None);
    assert_eq!(user_comment(Some(b"short"), true), None);
}

/// Directories that point at themselves, past the block, or nowhere end the
/// walk instead of looping or panicking.
#[test]
fn hostile_directories_end() {
    let mut looping = b"II\x2a\0\x08\0\0\0\x01\0".to_vec();
    looping.extend(0x8769u16.to_le_bytes());
    looping.extend([4, 0, 1, 0, 0, 0, 8, 0, 0, 0]);
    looping.extend(8u32.to_le_bytes());
    for block in [
        &looping[..],
        b"II\x2a\0\xff\xff\xff\xff",
        b"MM\0\x2a\0\0\0\x08\xff\xff",
        b"II",
        b"",
    ] {
        assert!(read(block).into_fields().is_empty());
    }
}
