use super::*;
use std::io::{Cursor, Write};
use zip::write::SimpleFileOptions;

const BOUND_MF: &[u8] = include_bytes!("../../../../tests/fixtures/apk/BOUND.MF");
const BOUND_SF: &[u8] = include_bytes!("../../../../tests/fixtures/apk/BOUND.SF");

fn archive(members: &[(&str, &[u8])]) -> ::zip::ZipArchive<Cursor<Vec<u8>>> {
    let mut w = ::zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, body) in members {
        w.start_file(*name, SimpleFileOptions::default()).unwrap();
        w.write_all(body).unwrap();
    }
    ::zip::ZipArchive::new(Cursor::new(w.finish().unwrap().into_inner())).unwrap()
}

fn bound(budget: u64) -> Binding {
    let mut zip = archive(&[
        ("AndroidManifest.xml", b"not axml"),
        ("classes.dex", b"dex\n035\0"),
        ("META-INF/MANIFEST.MF", BOUND_MF),
    ]);
    Verifier::new(Scheme::Android, budget).bind(&mut zip, BOUND_SF)
}

#[test]
fn a_signature_file_over_its_manifest_and_members_is_bound() {
    assert_eq!(bound(MAX_HASHED_BYTES), Binding::Bound);
}

/// Hashing stops at the budget, and a check it stops is unverifiable,
/// never bound.
#[test]
fn a_spent_hash_budget_is_unverifiable() {
    // The whole manifest digest alone costs its length.
    assert_eq!(
        bound(BOUND_MF.len() as u64 - 1),
        Binding::Unverifiable("hash budget spent")
    );
    // Enough for the manifest, not for both members.
    assert_eq!(
        bound(BOUND_MF.len() as u64 + 8),
        Binding::Unverifiable("hash budget spent")
    );
    assert_eq!(bound(BOUND_MF.len() as u64 + 16), Binding::Bound);
}

/// Sections end at a blank line, which their digest covers; continuation
/// lines join their value; CR LF, LF and CR all end a line.
#[test]
fn manifest_sections_split_as_jar_tools_write_them() {
    let text = b"Manifest-Version: 1.0\r\n\r\nName: a/very/long/na\r\n me.txt\r\nSHA-256-Digest: x\r\n\r\n\nName: b\nSHA1-Digest: y\r";
    let parsed = sections(text).unwrap();
    assert_eq!(parsed.len(), 3);
    assert_eq!(
        &text[parsed[0].raw.clone()],
        b"Manifest-Version: 1.0\r\n\r\n"
    );
    assert_eq!(parsed[1].name(), Some(&b"a/very/long/name.txt"[..]));
    assert!(text[parsed[1].raw.clone()].ends_with(b"x\r\n\r\n"));
    assert_eq!(parsed[2].name(), Some(&b"b"[..]));
    assert_eq!(&text[parsed[2].raw.clone()], b"Name: b\nSHA1-Digest: y\r");
    // A line that is no attribute, and a continuation of nothing.
    assert!(sections(b"Name: a\r\nnot an attribute\r\n").is_none());
    assert!(sections(b" continued\r\n").is_none());
}

/// Every algorithm a section names must match; one that does not, or a
/// section naming only algorithms Android does not check, binds nothing.
#[test]
fn every_named_digest_must_match() {
    let sha256 = STANDARD.encode(Sha256::digest(b"data"));
    let sha1 = STANDARD.encode(Sha1::digest(b"data"));
    let wrong = STANDARD.encode(Sha1::digest(b"other"));
    let section = |attrs: &str| sections(attrs.as_bytes()).unwrap().remove(0);
    let verdict = |attrs: String| {
        matches!(
            check(&section(&attrs), "-Digest", b"data", &mut u64::MAX.clone()),
            Check::Match
        )
    };
    assert!(verdict(format!("SHA-256-Digest: {sha256}\r\n")));
    assert!(verdict(format!(
        "SHA1-Digest: {sha1}\r\nSHA-256-Digest: {sha256}\r\n"
    )));
    assert!(!verdict(format!(
        "SHA1-Digest: {wrong}\r\nSHA-256-Digest: {sha256}\r\n"
    )));
    assert!(!verdict(format!(
        "SHA-256-Digest: {sha256}\r\nSHA-256-Digest: {wrong}\r\n"
    )));
    assert!(matches!(
        check(
            &section("MD5-Digest: x\r\n"),
            "-Digest",
            b"data",
            &mut u64::MAX.clone()
        ),
        Check::Absent
    ));
}

#[test]
fn signing_files_need_no_digest() {
    for name in [
        "META-INF/MANIFEST.MF",
        "META-INF/CERT.SF",
        "META-INF/cert.rsa",
        "META-INF/A.EC",
        "META-INF/SIG-X",
        "res/",
    ] {
        assert!(!needs_digest(name), "{name}");
    }
    for name in [
        "classes.dex",
        "META-INF/services/x",
        "META-INF/a.kotlin_module",
        "meta-inf/CERT.SF",
    ] {
        assert!(needs_digest(name), "{name}");
    }
}

/// Firefox exempts its three signing files, by the names it reads them
/// under, and nothing else: the COSE signature must be digested.
#[test]
fn firefox_exempts_only_its_own_signing_files() {
    for name in [
        "META-INF/manifest.mf",
        "META-INF/mozilla.sf",
        "META-INF/mozilla.rsa",
        "icons/",
    ] {
        assert!(!Scheme::Mozilla.needs_digest(name), "{name}");
    }
    for name in [
        "META-INF/cose.sig",
        "META-INF/cose.manifest",
        "META-INF/MANIFEST.MF",
        "META-INF/CERT.RSA",
        "background.js",
    ] {
        assert!(Scheme::Mozilla.needs_digest(name), "{name}");
    }
}

/// A manifest of tiny lines, which deflates to nothing and would take many
/// times its size to hold, is not parsed; the check says why.
#[test]
fn a_manifest_over_the_line_cap_is_unverifiable() {
    assert!(!over_line_cap(&b"a: \r\n".repeat(MAX_LINES)));
    assert!(over_line_cap(&b"a: \r\n".repeat(MAX_LINES + 1)));
    assert!(over_line_cap(&b"\n".repeat(MAX_LINES + 1)));
    assert!(over_line_cap(&b"\r".repeat(MAX_LINES + 1)));

    let many = b"a: \n".repeat(MAX_LINES + 1);
    let mut zip = archive(&[("META-INF/MANIFEST.MF", &many)]);
    assert_eq!(
        Verifier::new(Scheme::Android, MAX_HASHED_BYTES).bind(&mut zip, BOUND_SF),
        Binding::Unverifiable("manifest over the line cap")
    );
    let mut zip = archive(&[
        ("AndroidManifest.xml", b"not axml"),
        ("classes.dex", b"dex\n035\0"),
        ("META-INF/MANIFEST.MF", BOUND_MF),
    ]);
    assert_eq!(
        Verifier::new(Scheme::Android, MAX_HASHED_BYTES).bind(&mut zip, &many),
        Binding::Unverifiable("signature file over the line cap")
    );
}

/// Many members hashed side by side bind, fail and charge the budget as
/// they do hashed in turn: the first member in archive order that fails
/// decides, and nothing after it is charged.
#[test]
fn members_hashed_side_by_side_are_the_members_hashed_in_turn() {
    use base64::Engine as _;
    let bodies: Vec<(String, Vec<u8>)> = (0..40)
        .map(|i| (format!("res/f{i:02}.bin"), vec![i as u8; 1000 + 37 * i]))
        .collect();
    let digest = |body: &[u8]| STANDARD.encode(Sha256::digest(body));
    let manifest_of = |wrong: &[usize]| {
        let mut manifest = String::from("Manifest-Version: 1.0\r\n\r\n");
        for (i, (name, body)) in bodies.iter().enumerate() {
            let body: &[u8] = if wrong.contains(&i) { b"other" } else { body };
            manifest.push_str(&format!(
                "Name: {name}\r\nSHA-256-Digest: {}\r\n\r\n",
                digest(body)
            ));
        }
        manifest.into_bytes()
    };
    let total: u64 = bodies.iter().map(|(_, body)| body.len() as u64).sum();
    let through = |n: usize| -> u64 { bodies[..=n].iter().map(|(_, b)| b.len() as u64).sum() };
    let read = |manifest: &[u8], budget: u64| {
        let mut members: Vec<(&str, &[u8])> = bodies
            .iter()
            .map(|(name, body)| (name.as_str(), body.as_slice()))
            .collect();
        members.push(("META-INF/MANIFEST.MF", manifest));
        let mut zip = archive(&members);
        let mut left = budget;
        let archive = Archive::read(&mut zip, Scheme::Android, &mut left)
            .unwrap_or_else(|_| panic!("manifest reads"));
        // In turn, on the same archive and budget.
        let mut in_turn_left = budget;
        let mut in_turn = Binding::Bound;
        let mut buf = vec![0; CHUNK];
        for name in &archive.needed {
            let section = archive.section(name.as_bytes()).unwrap();
            let mut digests = Digests::of(section, "-Digest");
            if let Err(reason) =
                hash_member(&mut zip, name, &mut digests, &mut buf, &mut in_turn_left)
            {
                in_turn = Binding::Unverifiable(reason);
                break;
            }
            if !digests.matches() {
                in_turn = Binding::Broken(Failure::JarMemberMismatch);
                break;
            }
        }
        assert_eq!(archive.members, in_turn, "budget {budget}");
        assert_eq!(left, in_turn_left, "budget {budget}");
        (archive.members, budget - left)
    };

    let good = manifest_of(&[]);
    assert_eq!(read(&good, MAX_HASHED_BYTES), (Binding::Bound, total));
    assert_eq!(read(&good, total), (Binding::Bound, total));
    // Short of the budget by a byte, by half, and with none.
    for budget in [total - 1, total / 2, 0] {
        let (binding, _) = read(&good, budget);
        assert_eq!(binding, Binding::Unverifiable("hash budget spent"));
    }
    // The first mismatch decides, and the members after it are not charged.
    let wrong = manifest_of(&[7, 23]);
    assert_eq!(
        read(&wrong, MAX_HASHED_BYTES),
        (Binding::Broken(Failure::JarMemberMismatch), through(7))
    );
    // A budget that ends before the mismatch is spent, not a mismatch.
    let (binding, _) = read(&wrong, through(7) - 1);
    assert_eq!(binding, Binding::Unverifiable("hash budget spent"));
    // One that reaches it is a mismatch, though the rest would not fit.
    assert_eq!(
        read(&wrong, through(7)),
        (Binding::Broken(Failure::JarMemberMismatch), through(7))
    );
}
