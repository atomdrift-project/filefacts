use super::*;

/// A ustar header for a `size`-byte member, its size field then set to `field`.
fn header(path: &str, kind: tar::EntryType, size: u64, field: Option<&[u8; 12]>) -> Header {
    let mut h = Header::new_ustar();
    h.set_path(path).unwrap();
    h.set_entry_type(kind);
    h.set_mode(0o644);
    h.set_size(size);
    if let Some(field) = field {
        h.as_old_mut().size = *field;
    }
    h.set_cksum();
    h
}

fn push(out: &mut Vec<u8>, h: &Header, body: &[u8]) {
    out.extend_from_slice(h.as_bytes());
    out.extend_from_slice(body);
    out.resize(out.len().next_multiple_of(512), 0);
}

/// Members as `(path, bytes)`, up to the first error, and whether there was one.
fn walk<R: Read>(mut archive: Archive<R>) -> (Vec<(String, Vec<u8>)>, bool) {
    let mut members = Vec::new();
    for entry in archive.entries().unwrap() {
        let Ok(mut entry) = entry else {
            return (members, true);
        };
        let mut body = Vec::new();
        if entry.read_to_end(&mut body).is_err() {
            return (members, true);
        }
        members.push((entry.path().unwrap().to_string_lossy().into_owned(), body));
    }
    (members, false)
}

/// Hands out one byte per read, so nothing may rely on full reads.
struct Trickle<'a>(&'a [u8]);

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(1);
        self.0.read(&mut buf[..n])
    }
}

const BLANK: Option<&[u8; 12]> = Some(&[0; 12]);

#[test]
fn a_blank_size_is_zero() {
    use tar::EntryType::{Directory, Regular};
    let mut bytes = Vec::new();
    push(&mut bytes, &header("package", Directory, 0, BLANK), b"");
    push(&mut bytes, &header("package/a", Regular, 3, None), b"abc");
    let spaces = Some(b"           \0");
    push(
        &mut bytes,
        &header("package/lib", Directory, 0, spaces),
        b"",
    );
    push(
        &mut bytes,
        &header("package/lib/b", Regular, 600, None),
        &[7; 600],
    );
    bytes.resize(bytes.len() + 1024, 0);

    // The crate alone sees nothing, which is why this exists.
    assert_eq!(walk(Archive::new(&bytes[..])), (vec![], true));
    let want = vec![
        ("package".to_owned(), vec![]),
        ("package/a".to_owned(), b"abc".to_vec()),
        ("package/lib".to_owned(), vec![]),
        ("package/lib/b".to_owned(), vec![7; 600]),
    ];
    assert_eq!(walk(archive(&bytes[..])), (want.clone(), false));
    assert_eq!(walk(archive(Trickle(&bytes))), (want, false));
}

#[test]
fn a_pax_size_outranks_a_blank_one() {
    use tar::EntryType::{Directory, Regular, XHeader};
    let mut bytes = Vec::new();
    push(
        &mut bytes,
        &header("pax", XHeader, 12, None),
        b"12 size=513\n",
    );
    push(&mut bytes, &header("big", Regular, 0, BLANK), &[9; 513]);
    push(&mut bytes, &header("dir", Directory, 0, BLANK), b"");
    let (members, failed) = walk(archive(&bytes[..]));
    assert!(!failed);
    let sizes: Vec<_> = members.iter().map(|(p, b)| (p.as_str(), b.len())).collect();
    assert_eq!(sizes, [("big", 513), ("dir", 0)]);
}

#[test]
fn nothing_else_is_rewritten() {
    use tar::EntryType::{Directory, Regular};
    let read = |bytes: &[u8]| {
        let mut out = Vec::new();
        archive(bytes).into_inner().read_to_end(&mut out).unwrap();
        out
    };
    let mut sound = Vec::new();
    push(&mut sound, &header("a", Regular, 700, None), &[1; 700]);
    push(&mut sound, &header("b", Regular, 0, None), b"");
    sound.resize(sound.len() + 1024, 0);
    sound.extend_from_slice(b"trailing bytes");
    assert_eq!(read(&sound), sound);
    for cut in [0, 1, 511, 512, 513, 1200, 2048] {
        assert_eq!(read(&sound[..cut]), sound[..cut], "cut at {cut}");
    }

    // A wrong checksum or other junk in the size is the file's own business.
    let mut forged = header("package", Directory, 0, BLANK);
    forged.as_old_mut().mode[0] ^= 1;
    assert_eq!(read(forged.as_bytes()), forged.as_bytes());
    let junk = header("package", Directory, 0, Some(b"zzzzzzzzzzz\0"));
    assert_eq!(read(junk.as_bytes()), junk.as_bytes());
}
