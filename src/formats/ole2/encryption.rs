//! How an encrypted Office package is protected ([MS-OFFCRYPTO] 2.3.4).
//!
//! An OOXML document saved with a password is an OLE2 container holding an
//! `EncryptionInfo` stream and the ciphertext in `EncryptedPackage`. The
//! content is out of reach, but the wrapper says how it was locked: the
//! encryption method and cipher, whether a password or a certificate holds
//! the key, the size of the document inside, and whether the password is
//! the one Office applies silently (`VelvetSweatshop`), which opens without
//! a prompt and so hides the content from scanners only.

use std::io::{Read, Seek};

use aes::cipher::{BlockCipherDecrypt, KeyInit};
use base64::Engine as _;
use serde_json::Value as JsonValue;
use sha1::Sha1;
use sha2::{Digest, Sha512};

use super::{Limits, read_stream_data};
use crate::bytes;
use crate::formats::common::put_str;
use crate::metric;
use crate::output::{Errors, Metrics, Values};
use crate::value_key;

/// Read cap for `EncryptionInfo`. Office writes about 1 KiB; a certificate
/// key encryptor carries a certificate and stays well under this.
const MAX_INFO_BYTES: u64 = 64 * 1024;

/// Highest spin count the default-password check will run. Office writes
/// 100,000 (agile) or a fixed 50,000 (standard) and opens any count up to
/// 10,000,000, which a forged header could use to stall the scan.
const MAX_SPIN_COUNT: u32 = 1_000_000;

/// The password Excel applies when it encrypts a workbook without one the
/// user chose, and tries on its own when opening one.
const DEFAULT_PASSWORD: &str = "VelvetSweatshop";

/// Block keys of the agile password key encryptor ([MS-OFFCRYPTO] 2.3.4.11).
const BLOCK_VERIFIER_INPUT: [u8; 8] = [0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79];
const BLOCK_VERIFIER_HASH: [u8; 8] = [0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e];

/// Fixed iteration count of standard encryption ([MS-OFFCRYPTO] 2.3.4.7).
const STANDARD_SPIN_COUNT: u32 = 50_000;

const PASSWORD_ENCRYPTOR_URI: &str =
    "http://schemas.microsoft.com/office/2006/keyEncryptor/password";
const CERTIFICATE_ENCRYPTOR_URI: &str =
    "http://schemas.microsoft.com/office/2006/keyEncryptor/certificate";

/// Emit the `office.encryption.*` facts of the container's `EncryptionInfo`
/// and the declared plaintext size of its `EncryptedPackage`.
pub(super) fn extract<R: Read + Seek>(
    comp: &mut cfb::CompoundFile<R>,
    values: &mut Values,
    metrics: &mut Metrics,
    limits: &mut Limits,
    errors: &mut Errors,
) {
    // Only the 8-byte plaintext-size header is wanted; the ciphertext
    // behind it is opaque.
    let mut head = [0u8; 8];
    if comp
        .open_stream("/EncryptedPackage")
        .and_then(|mut stream| stream.read_exact(&mut head))
        .is_ok()
    {
        metrics.insert(
            metric!("office.encrypted_package_size"),
            u64::from_le_bytes(head) as f64,
        );
    }
    let Some(info) = read_stream_data(comp, "/EncryptionInfo", MAX_INFO_BYTES, limits, errors)
    else {
        return;
    };
    let (Some(major), Some(minor)) = (bytes::u16_le(&info, 0), bytes::u16_le(&info, 2)) else {
        return;
    };
    put_str(
        values,
        value_key!("office.encryption.version"),
        format!("{major}.{minor}"),
    );
    let facts = match (major, minor) {
        (4, 4) => agile(info.get(8..).unwrap_or_default()),
        (2..=4, 2) => standard(&info),
        (3 | 4, 3) => Some(Facts::method("extensible")),
        _ => None,
    };
    let Some(facts) = facts else {
        put_str(values, value_key!("office.encryption.method"), "unknown");
        return;
    };
    if let Some(spins) = facts.spin_count.filter(|&n| n > MAX_SPIN_COUNT) {
        limits.push(
            "encryption-spin-count",
            format!("default password not tried: {spins} spins, over {MAX_SPIN_COUNT}"),
        );
    }
    facts.emit(values, metrics);
}

/// What one `EncryptionInfo` says about the protection.
#[derive(Default)]
struct Facts {
    method: &'static str,
    cipher: Option<String>,
    chaining: Option<String>,
    hash: Option<String>,
    provider: Option<String>,
    key_bits: Option<u32>,
    spin_count: Option<u32>,
    key_encryptors: Vec<String>,
    /// `Some` when the default password was tried.
    default_password: Option<bool>,
}

impl Facts {
    fn method(method: &'static str) -> Self {
        Self {
            method,
            ..Self::default()
        }
    }

    fn emit(self, values: &mut Values, metrics: &mut Metrics) {
        put_str(values, value_key!("office.encryption.method"), self.method);
        for (key, value) in [
            (value_key!("office.encryption.cipher"), self.cipher),
            (value_key!("office.encryption.chaining"), self.chaining),
            (value_key!("office.encryption.hash"), self.hash),
            (value_key!("office.encryption.provider"), self.provider),
        ] {
            if let Some(value) = value.filter(|v| !v.is_empty()) {
                put_str(values, key, &value);
            }
        }
        if let Some(bits) = self.key_bits {
            metrics.insert(metric!("office.encryption.key_bits"), f64::from(bits));
        }
        if let Some(spins) = self.spin_count {
            metrics.insert(metric!("office.encryption.spin_count"), f64::from(spins));
        }
        if !self.key_encryptors.is_empty() {
            values.insert_key(
                value_key!("office.encryption.key_encryptors"),
                JsonValue::Array(
                    self.key_encryptors
                        .into_iter()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
        }
        if let Some(opens) = self.default_password {
            metrics.insert(
                metric!("office.encryption.default_password"),
                f64::from(u8::from(opens)),
            );
        }
    }
}

/// Agile encryption: an XML descriptor after the 8-byte version header.
fn agile(xml: &[u8]) -> Option<Facts> {
    let text = std::str::from_utf8(xml).ok()?;
    let text = text
        .trim_start_matches('\u{feff}')
        .trim_end_matches(['\0', '\r', '\n', ' ']);
    let doc = roxmltree::Document::parse(text).ok()?;
    let mut facts = Facts::method("agile");
    if let Some(key_data) = doc.descendants().find(|n| n.has_tag_name("keyData")) {
        facts.cipher = key_data.attribute("cipherAlgorithm").map(str::to_owned);
        facts.chaining = key_data
            .attribute("cipherChaining")
            .map(|c| c.trim_start_matches("ChainingMode").to_owned());
        facts.hash = key_data.attribute("hashAlgorithm").map(str::to_owned);
        facts.key_bits = key_data.attribute("keyBits").and_then(|b| b.parse().ok());
    }
    for encryptor in doc.descendants().filter(|n| n.has_tag_name("keyEncryptor")) {
        let kind = match encryptor.attribute("uri") {
            Some(PASSWORD_ENCRYPTOR_URI) => "password",
            Some(CERTIFICATE_ENCRYPTOR_URI) => "certificate",
            Some(other) => other,
            None => continue,
        };
        facts.key_encryptors.push(kind.to_owned());
    }
    // The password key encryptor's own element carries the spin count and
    // the verifier the default-password check needs.
    if let Some(key) = doc.descendants().find(|n| {
        n.has_tag_name("encryptedKey")
            && n.parent()
                .and_then(|p| p.attribute("uri"))
                .is_some_and(|uri| uri == PASSWORD_ENCRYPTOR_URI)
    }) {
        let spin_count = key.attribute("spinCount").and_then(|s| s.parse().ok());
        facts.spin_count = spin_count;
        facts.default_password = spin_count
            .filter(|&n| n <= MAX_SPIN_COUNT)
            .and_then(|spins| agile_password_opens(&key, spins, DEFAULT_PASSWORD));
    }
    Some(facts)
}

/// Whether `password` unlocks an agile password key encryptor, or `None`
/// when its parameters are outside what Office writes.
fn agile_password_opens(key: &roxmltree::Node<'_, '_>, spins: u32, password: &str) -> Option<bool> {
    let b64 = |name: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(key.attribute(name)?)
            .ok()
    };
    let salt = b64("saltValue")?;
    let input = b64("encryptedVerifierHashInput")?;
    let value = b64("encryptedVerifierHashValue")?;
    let key_len = aes_key_len(key.attribute("keyBits")?.parse().ok()?)?;
    let hash_len: usize = key.attribute("hashSize")?.parse().ok()?;
    let iv: [u8; 16] = salt.get(..16)?.try_into().ok()?;
    let hash: fn(&[&[u8]]) -> Vec<u8> = match key.attribute("hashAlgorithm")? {
        "SHA512" => digest::<Sha512>,
        "SHA1" => digest::<Sha1>,
        _ => return None,
    };
    if key.attribute("cipherAlgorithm")? != "AES"
        || key.attribute("cipherChaining")? != "ChainingModeCBC"
    {
        return None;
    }

    let mut h = hash(&[&salt, &utf16le(password)]);
    for i in 0..spins {
        h = hash(&[&i.to_le_bytes(), &h]);
    }
    let derive = |block: &[u8]| {
        let mut k = hash(&[&h, block]);
        k.resize(key_len, 0x36);
        k
    };
    let verifier = aes_decrypt(&derive(&BLOCK_VERIFIER_INPUT), Some(iv), &input)?;
    let expected = aes_decrypt(&derive(&BLOCK_VERIFIER_HASH), Some(iv), &value)?;
    let actual = hash(&[verifier.get(..salt.len())?]);
    Some(actual.get(..hash_len)? == expected.get(..hash_len)?)
}

/// The bytes in an AES key of `bits`, or `None` when AES has no such key.
/// The size is the file's own claim and becomes an allocation, so it is
/// checked before any key is derived.
fn aes_key_len(bits: u32) -> Option<usize> {
    match bits {
        128 => Some(16),
        192 => Some(24),
        256 => Some(32),
        _ => None,
    }
}

/// Standard encryption: a binary `EncryptionHeader` and verifier.
fn standard(info: &[u8]) -> Option<Facts> {
    let header_size = bytes::u32_le(info, 8)? as usize;
    let header = info.get(12..12usize.checked_add(header_size)?)?;
    let alg_id = bytes::u32_le(header, 8)?;
    let key_bits = bytes::u32_le(header, 16)?;
    let mut facts = Facts::method("standard");
    facts.cipher = Some(
        match alg_id {
            0x6801 => "RC4",
            0x660E..=0x6610 => "AES",
            _ => "unknown",
        }
        .to_owned(),
    );
    if facts.cipher.as_deref() == Some("AES") {
        facts.chaining = Some("ECB".to_owned());
    }
    facts.hash = Some("SHA1".to_owned());
    facts.key_bits = Some(key_bits);
    facts.spin_count = Some(STANDARD_SPIN_COUNT);
    facts.key_encryptors.push("password".to_owned());
    facts.provider = header.get(32..).map(|csp| {
        let units: Vec<u16> = csp
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .take_while(|&unit| unit != 0)
            .collect();
        String::from_utf16_lossy(&units)
    });
    if (0x660E..=0x6610).contains(&alg_id) {
        let verifier = info.get(12 + header_size..)?;
        facts.default_password = aes_key_len(key_bits)
            .and_then(|key_len| standard_password_opens(verifier, key_len, DEFAULT_PASSWORD));
    }
    Some(facts)
}

/// Whether `password` unlocks a standard AES `EncryptionVerifier`.
fn standard_password_opens(verifier: &[u8], key_len: usize, password: &str) -> Option<bool> {
    let salt_size = bytes::u32_le(verifier, 0)? as usize;
    let salt = verifier.get(4..4 + salt_size)?;
    let encrypted_verifier = verifier.get(4 + salt_size..20 + salt_size)?;
    let encrypted_hash = verifier.get(24 + salt_size..56 + salt_size)?;

    let mut h = digest::<Sha1>(&[salt, &utf16le(password)]);
    for i in 0..STANDARD_SPIN_COUNT {
        h = digest::<Sha1>(&[&i.to_le_bytes(), &h]);
    }
    let h = digest::<Sha1>(&[&h, &0u32.to_le_bytes()]);
    let pad = |fill: u8| {
        let mut buf = [fill; 64];
        buf.iter_mut().zip(&h).for_each(|(b, x)| *b ^= x);
        digest::<Sha1>(&[&buf])
    };
    let mut key = pad(0x36);
    key.extend(pad(0x5c));
    key.truncate(key_len);

    let plain = aes_decrypt(&key, None, encrypted_verifier)?;
    let plain_hash = aes_decrypt(&key, None, encrypted_hash)?;
    Some(digest::<Sha1>(&[&plain]).get(..20)? == plain_hash.get(..20)?)
}

fn digest<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
    let mut d = D::new();
    for part in parts {
        d.update(part);
    }
    d.finalize().to_vec()
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// AES-decrypt whole blocks: CBC with `iv`, ECB without.
fn aes_decrypt(key: &[u8], iv: Option<[u8; 16]>, data: &[u8]) -> Option<Vec<u8>> {
    match key.len() {
        16 => blocks(&aes::Aes128::new_from_slice(key).ok()?, iv, data),
        24 => blocks(&aes::Aes192::new_from_slice(key).ok()?, iv, data),
        32 => blocks(&aes::Aes256::new_from_slice(key).ok()?, iv, data),
        _ => None,
    }
}

fn blocks<C: BlockCipherDecrypt<BlockSize = aes::cipher::consts::U16>>(
    cipher: &C,
    iv: Option<[u8; 16]>,
    data: &[u8],
) -> Option<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return None;
    }
    let mut prev = iv;
    let mut out = Vec::with_capacity(data.len());
    for &raw in data.as_chunks::<16>().0 {
        let mut block = raw.into();
        cipher.decrypt_block(&mut block);
        let mut plain: [u8; 16] = block.into();
        if let Some(prev) = prev.as_mut() {
            plain.iter_mut().zip(prev.iter()).for_each(|(p, c)| *p ^= c);
            *prev = raw;
        }
        out.extend_from_slice(&plain);
    }
    Some(out)
}

#[cfg(test)]
mod tests;
