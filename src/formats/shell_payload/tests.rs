use std::io::Write;

use super::*;

const MAKESELF_HEADER: &str = "#!/bin/sh\n\
# This script was generated using Makeself 2.4.2\n\
label=\"Demo Installer\"\n\
script=\"./setup\"\n\
targetdir=\"makeself-1-2\"\n\
decrypt_cmd=\"\"\n\
skip=\"8\"\n\
exit 0\n";

fn gzip(body: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(body).unwrap();
    gz.finish().unwrap()
}

/// One ustar member named `name` holding `body`.
fn tar(name: &str, body: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut out = header.to_vec();
    out.extend_from_slice(body);
    out.resize(out.len().div_ceil(512) * 512 + 1024, 0);
    out
}

fn run(bytes: &[u8]) -> Values {
    let mut values = Values::new();
    extract(bytes, &mut values);
    values
}

#[test]
fn makeself_gzip_payload_is_located_and_described() {
    let mut file = MAKESELF_HEADER.as_bytes().to_vec();
    let offset = file.len();
    file.extend(gzip(&tar("./setup", b"#!/bin/sh\necho hi\n")));
    let values = run(&file);
    assert_eq!(values.get("shell.payload_archive").unwrap(), "gz");
    assert_eq!(values.get("shell.payload_offset").unwrap(), offset);
    assert_eq!(
        values.get("shell.payload_size").unwrap(),
        file.len() - offset
    );
    let installer = values.get("shell.installer").unwrap();
    assert_eq!(installer["kind"], "makeself");
    assert_eq!(installer["version"], "2.4.2");
    assert_eq!(installer["label"], "Demo Installer");
    assert_eq!(installer["script"], "./setup");
    assert_eq!(installer["target_dir"], "makeself-1-2");
    assert_eq!(installer["encrypted"], false);
}

#[test]
fn uncompressed_tar_payload_needs_a_valid_checksum() {
    let script = b"#!/bin/sh\ntail -n +4 \"$0\" | tar x\nexit 0\n";
    let mut file = script.to_vec();
    file.extend(tar("./payload", b"data"));
    let values = run(&file);
    assert_eq!(values.get("shell.payload_archive").unwrap(), "tar");
    assert_eq!(values.get("shell.payload_offset").unwrap(), script.len());

    // A renamed member whose checksum was not recomputed.
    let mut broken = script.to_vec();
    let mut member = tar("./payload", b"data");
    member[0] = b'X';
    broken.extend(member);
    assert!(run(&broken).get("shell.payload_archive").is_none());
}

#[test]
fn stray_gzip_magic_on_a_line_does_not_qualify() {
    let mut file = b"#!/bin/sh\necho start\n".to_vec();
    file.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, b'n', b'o', b'p', b'e', b'\n']);
    file.extend_from_slice(b"echo done\n");
    assert!(run(&file).get("shell.payload_archive").is_none());
}

#[test]
fn plain_script_has_no_payload_or_installer() {
    let values = run(b"#!/bin/sh\nset -e\ntar xzf archive.tar.gz\n");
    assert!(values.get("shell.payload_archive").is_none());
    assert!(values.get("shell.installer").is_none());
}

#[test]
fn encrypted_makeself_payload_still_names_the_installer() {
    let header = MAKESELF_HEADER.replace("decrypt_cmd=\"\"", "decrypt_cmd=\"gpg -d\"");
    let mut file = header.into_bytes();
    file.extend_from_slice(b"\x85\x02\x0c\x03random ciphertext\x00\xff");
    let values = run(&file);
    assert!(values.get("shell.payload_archive").is_none());
    assert_eq!(values.get("shell.installer").unwrap()["encrypted"], true);
}

#[test]
fn bzip2_payload_needs_its_block_magic() {
    let mut file = b"#!/bin/sh\nexit 0\n".to_vec();
    file.extend_from_slice(b"BZh91AY&SY\x00\x01\x02");
    assert_eq!(run(&file).get("shell.payload_archive").unwrap(), "bz2");
    assert!(
        run(b"#!/bin/sh\nBZh9 is not a stream\n")
            .get("shell.payload_archive")
            .is_none()
    );
}

#[test]
fn plausible_gzip_header_before_text_must_still_inflate() {
    let mut file = b"#!/bin/sh\necho start\n".to_vec();
    file.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
    file.extend_from_slice(b"cp -f /tmp/a /usr/bin/a\nchmod 755 /usr/bin/a\necho done\n");
    assert!(run(&file).get("shell.payload_archive").is_none());
}

#[test]
fn makeself_installer_specimen_payload_and_header() {
    let Some(bytes) = crate::test_corpus::sample("shell/grip.zst") else {
        return;
    };
    let values = run(&bytes);
    // Makeself's `skip="666"` lines end at byte 16,839; `filesizes` is the rest.
    assert_eq!(values.get("shell.payload_archive").unwrap(), "gz");
    assert_eq!(values.get("shell.payload_offset").unwrap(), 16_839);
    assert_eq!(values.get("shell.payload_size").unwrap(), 1_864_279);
    let installer = values.get("shell.installer").unwrap();
    assert_eq!(installer["version"], "2.4.2");
    assert_eq!(installer["label"], "Grip Installer");
    assert_eq!(installer["script"], "./s");
    assert_eq!(installer["target_dir"], "makeself-98498-20260818124750");
    assert_eq!(installer["encrypted"], false);
}

#[test]
fn cheap_decoys_do_not_hide_the_payload() {
    // Lines that open like an archive but are refused without an inflate.
    let mut file = b"#!/bin/sh\n".to_vec();
    file.extend(b"\x1f\x8b\n".repeat(1000));
    file.extend(b"BZh\n".repeat(1000));
    let offset = file.len();
    file.extend(gzip(&tar("./setup", b"hi")));
    let values = run(&file);
    assert_eq!(values.get("shell.payload_offset").unwrap(), offset);
    assert!(values.get("shell.limits").is_none());

    // Headers that do cost an inflate are bounded, and the bound is reported.
    let mut file = b"#!/bin/sh\n".to_vec();
    file.extend(b"\x1f\x8b\x08\0\0\0\0\0\0\x03\xff\n".repeat(MAX_INFLATES + 1));
    file.extend(gzip(&tar("./setup", b"hi")));
    let values = run(&file);
    assert!(values.get("shell.payload_offset").is_none());
    assert_eq!(values.get("shell.limits").unwrap()[0]["stage"], "payload");
}
