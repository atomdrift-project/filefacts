//! The setup header of an Inno Setup installer: its version, the product it
//! names, and its password check.
//!
//! Inno appends its setup data to a loader stub. The first block, `setup-0`,
//! starts with a 64-byte banner and holds the setup header compressed:
//!
//! ```text
//! banner        "Inno Setup Setup Data (5.5.0)" [" (u)"], NUL-padded to 64
//! block header  u32 crc32(next 5)  u32 stored_len  u8 compressed
//! stored        repeated: u32 crc32(chunk)  chunk (4096 bytes, last shorter)
//! payload       LZMA1: 5-byte properties, then the raw stream
//! header        u32-length strings (app name, ..., compiled [Code] script),
//!               counts, colors, password hash and salt, options, ...
//! ```
//!
//! The banner text also sits in the loader stub's code, so a banner counts
//! only when the block header after it passes its CRC.
//!
//! When `Password` is set the header stores a check of it, not the password:
//! SHA-1 (MD5 before 5.3.9) of `"PasswordCheckHash"`, an 8-byte salt and the
//! password, which Unicode builds hash as UTF-16LE. An installer that also
//! carries the password in its own header, as a `[Code]` literal that fills
//! in the password page, encrypts its files from scanners while opening them
//! unattended. The strings the header holds are tried against the check, and
//! a match is reported.
//!
//! Headers from 5.2.5 up to 7.0 are read. Inno 6.4 replaced the hash with a
//! PBKDF2 key check, which is reported but not tried.

use std::collections::HashSet;
use std::io::Read;

use md5::Md5;
use memchr::memmem;
use serde_json::{Map, Value as JsonValue};
use sha1::{Digest, Sha1};

use crate::bytes::{sat_usize, u32_le};
use crate::error::Error;

/// Format label for errors.
const FORMAT: &str = "inno";
/// The start of the setup-0 banner.
const BANNER: &[u8] = b"Inno Setup Setup Data (";
/// The banner's padded length.
const BANNER_LEN: usize = 64;
/// Bytes of the block header after the banner.
const BLOCK_HEADER_LEN: usize = 9;
/// Stored bytes between chunk checksums.
const CHUNK_LEN: usize = 4096;
/// Most setup-0 blocks decoded. A real installer has one.
const MAX_BLOCKS: usize = 16;
/// Largest decompressed header accepted. Real ones are tens of kilobytes,
/// a few megabytes with many files and languages.
const MAX_HEADER_LEN: usize = 16 * 1024 * 1024;
/// Decompressed header bytes after which no further block is decoded.
const MAX_HEADERS_LEN: usize = 16 * 1024 * 1024;
/// The smallest LZMA dictionary.
const LZMA_MIN_DICT: u32 = 4096;
/// Longest string tried as a password, in characters.
const MAX_PASSWORD_LEN: usize = 128;
/// Most distinct strings tried as a password.
const MAX_CANDIDATES: usize = 100_000;
/// Longest header string published as a value, in characters.
const MAX_PUBLISHED_CHARS: usize = 256;
/// The constant the password check hashes before the salt.
const CHECK_PREFIX: &[u8] = b"PasswordCheckHash";
/// Bytes of the Windows-version range: two `(build, minor, major)` triples
/// and a service pack each.
const WINDOWS_VERSION_RANGE_LEN: usize = 20;
/// Bytes of the ANSI lead-byte set.
const LEAD_BYTES_LEN: usize = 32;
/// The counts after the strings: language, message, permission, type,
/// component, task, then ten entry tables.
const ENTRY_COUNTS: usize = 16;

/// An Inno Setup data version, `5.5.0` or `5.5.0.1`.
type Version = (u8, u8, u8, u8);

/// How a header checks its password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PasswordCheck {
    /// MD5 of the prefix, salt and password (5.2.5 to 5.3.8).
    Md5,
    /// SHA-1 of the prefix, salt and password (5.3.9 to 6.3).
    Sha1,
    /// A PBKDF2-SHA256 key check (6.4 on); not tried.
    Pbkdf2,
}

impl PasswordCheck {
    fn name(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Pbkdf2 => "pbkdf2-sha256",
        }
    }
}

/// What a setup header says about its installer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) struct Setup {
    /// The setup data version, `5.5.0`.
    pub version: String,
    /// Whether this is a Unicode build.
    pub unicode: bool,
    /// The product name.
    pub app_name: String,
    /// The product name with its version.
    pub app_versioned_name: String,
    /// The publisher, empty when not set.
    pub publisher: String,
    /// How the password is checked, or `None` without `Password`.
    pub password_check: Option<PasswordCheck>,
    /// A string from the header that passes the password check.
    pub embedded_password: Option<String>,
    /// Every later setup header in the file. The loader runs one of them;
    /// an ordinary installer has no others.
    pub others: Vec<Setup>,
    /// Whether every setup-0 block was tried.
    pub complete: bool,
}

/// Decode the setup header of the Inno installer `data`: the first block
/// that decodes, with any later ones in [`Setup::others`].
pub(crate) fn setup(data: &[u8]) -> Result<Setup, Error> {
    let mut setups = Vec::new();
    let mut failure = None;
    let mut decoded = 0usize;
    let mut complete = true;
    let blocks = memmem::find_iter(data, BANNER).filter_map(|at| setup_block(data, at));
    for (tried, block) in blocks.enumerate() {
        if tried == MAX_BLOCKS || decoded >= MAX_HEADERS_LEN {
            tracing::debug!(target: "filefacts::inno", tried, decoded, "setup-0 block limit reached; stopping");
            complete = false;
            break;
        }
        let setup = unchunk(block.stored)
            .and_then(|payload| decompress(&payload, block.compressed))
            .and_then(|header| {
                decoded = decoded.saturating_add(header.len());
                parse(block.version, block.unicode, &header)
            });
        match setup {
            Ok(setup) => setups.push(setup),
            Err(error) => {
                tracing::debug!(target: "filefacts::inno", tried, %error, "setup-0 block not decoded");
                failure.get_or_insert(error);
            }
        }
    }
    let mut setups = setups.into_iter();
    let Some(mut first) = setups.next() else {
        return Err(failure
            .unwrap_or_else(|| Error::malformed(FORMAT, "no setup-0 block passes its checksum")));
    };
    first.others = setups.collect();
    first.complete = complete;
    Ok(first)
}

/// One setup-0 block: what its banner says, and its stored bytes.
struct Block<'a> {
    version: Version,
    unicode: bool,
    stored: &'a [u8],
    compressed: bool,
}

/// The setup-0 block at `at`, or `None` when no block header with a valid
/// checksum is there.
fn setup_block(data: &[u8], at: usize) -> Option<Block<'_>> {
    let banner = data.get(at..at.checked_add(BANNER_LEN)?)?;
    let (version, unicode) = banner_version(banner)?;
    let start = at + BANNER_LEN;
    let block = data.get(start..start.checked_add(BLOCK_HEADER_LEN)?)?;
    let (crc, fields) = block.split_first_chunk::<4>()?;
    if crc32fast::hash(fields) != u32::from_le_bytes(*crc) {
        return None;
    }
    let stored_len = sat_usize(u32_le(fields, 0)?);
    let compressed = fields.get(4).is_some_and(|&flag| flag != 0);
    let body = start + BLOCK_HEADER_LEN;
    let stored = data.get(body..body.saturating_add(stored_len).min(data.len()))?;
    Some(Block {
        version,
        unicode,
        stored,
        compressed,
    })
}

/// The version and Unicode flag the banner names.
fn banner_version(banner: &[u8]) -> Option<(Version, bool)> {
    let text = banner.strip_prefix(BANNER)?;
    let end = text.iter().position(|&b| b == b')')?;
    let mut parts = std::str::from_utf8(text.get(..end)?).ok()?.split('.');
    let mut next = || parts.next().and_then(|part| part.parse::<u8>().ok());
    let version = (next()?, next()?, next()?, next().unwrap_or(0));
    let rest = text.get(end + 1..)?;
    let unicode = rest.starts_with(b" (u)") || rest.starts_with(b" (U)");
    Some((version, unicode))
}

/// The stored bytes with their per-chunk checksums checked and dropped.
fn unchunk(stored: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(stored.len());
    let mut rest = stored;
    while let Some((crc, after)) = rest.split_first_chunk::<4>() {
        let (chunk, next) = after.split_at(after.len().min(CHUNK_LEN));
        if crc32fast::hash(chunk) != u32::from_le_bytes(*crc) {
            return Err(Error::malformed(FORMAT, "setup-0 chunk checksum mismatch"));
        }
        out.extend_from_slice(chunk);
        rest = next;
    }
    Ok(out)
}

/// The header `payload` holds, LZMA1-decompressed when `compressed`. The
/// stream may end without an end marker, so whatever decodes is kept.
fn decompress(payload: &[u8], compressed: bool) -> Result<Vec<u8>, Error> {
    if !compressed {
        return Ok(payload
            .get(..payload.len().min(MAX_HEADER_LEN))
            .unwrap_or_default()
            .to_vec());
    }
    let Some((&[props, d0, d1, d2, d3], stream)) = payload.split_first_chunk::<5>() else {
        return Err(Error::malformed(FORMAT, "truncated LZMA properties"));
    };
    // Match distances never reach past the output, so the dictionary need
    // not exceed the most the header may decode to.
    let dict = u32::from_le_bytes([d0, d1, d2, d3]).clamp(
        LZMA_MIN_DICT,
        u32::try_from(MAX_HEADER_LEN).unwrap_or(u32::MAX),
    );
    let reader = lzma_rust2::LzmaReader::new_with_props(stream, u64::MAX, props, dict, None)
        .map_err(|e| Error::malformed_with_source(FORMAT, "LZMA properties", e))?;
    let mut out = Vec::new();
    let read = reader.take(MAX_HEADER_LEN as u64).read_to_end(&mut out);
    if out.is_empty() {
        return Err(match read {
            Err(e) => Error::malformed_with_source(FORMAT, "header does not decompress", e),
            Ok(_) => Error::malformed(FORMAT, "empty setup header"),
        });
    }
    Ok(out)
}

/// A reader over the decompressed header.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let bytes = self.data.get(self.pos..self.pos.checked_add(len)?)?;
        self.pos += len;
        Some(bytes)
    }

    /// A string stored as its `u32` byte length and bytes.
    fn string(&mut self) -> Option<&'a [u8]> {
        let len = sat_usize(u32_le(self.data, self.pos)?);
        self.pos += 4;
        self.take(len)
    }
}

/// The names of the setup header strings before the counts, in order, for
/// `version`.
fn string_fields(version: Version) -> Vec<&'static str> {
    let at_least = |v: Version| version >= v;
    let mut fields = vec![
        "app_name",
        "app_versioned_name",
        "app_id",
        "app_copyright",
        "app_publisher",
        "app_publisher_url",
        "app_support_phone",
        "app_support_url",
        "app_updates_url",
        "app_version",
        "default_dir_name",
        "default_group_name",
        "base_filename",
        "uninstall_files_dir",
        "uninstall_name",
        "uninstall_icon",
        "app_mutex",
        "default_user_name",
        "default_user_organisation",
        "default_serial",
        "app_readme_file",
        "app_contact",
        "app_comments",
        "app_modify_path",
    ];
    if at_least((5, 3, 8, 0)) {
        fields.push("create_uninstall_registry_key");
    }
    if at_least((5, 3, 10, 0)) {
        fields.push("uninstallable");
    }
    if at_least((5, 5, 0, 0)) {
        fields.push("close_applications_filter");
    }
    if at_least((5, 5, 6, 0)) {
        fields.push("setup_mutex");
    }
    if at_least((5, 6, 1, 0)) {
        fields.extend(["changes_environment", "changes_associations"]);
    }
    if at_least((6, 3, 0, 0)) {
        fields.extend(["architectures_allowed", "architectures_64bit"]);
    }
    fields.extend(["license_text", "info_before", "info_after"]);
    if !at_least((5, 3, 10, 0)) {
        fields.push("uninstaller_signature");
    }
    fields.push("compiled_code");
    fields
}

/// Read the header fields this module reports.
fn parse(version: Version, unicode: bool, header: &[u8]) -> Result<Setup, Error> {
    if version < (5, 2, 5, 0) || version >= (7, 0, 0, 0) {
        return Err(Error::malformed(
            FORMAT,
            "setup header version is not decoded",
        ));
    }
    let truncated = || Error::malformed(FORMAT, "truncated setup header");
    let mut cursor = Cursor {
        data: header,
        pos: 0,
    };
    let (mut app_name, mut app_versioned_name, mut publisher) = Default::default();
    for field in string_fields(version) {
        let value = cursor.string().ok_or_else(truncated)?;
        match field {
            "app_name" => app_name = header_text(value, unicode),
            "app_versioned_name" => app_versioned_name = header_text(value, unicode),
            "app_publisher" => publisher = header_text(value, unicode),
            _ => {}
        }
    }
    let mut fixed = ENTRY_COUNTS * 4 + WINDOWS_VERSION_RANGE_LEN;
    if !unicode {
        fixed += LEAD_BYTES_LEN;
    }
    if version < (6, 4, 0, 1) {
        fixed += 8; // two background colors
    }
    if version < (5, 5, 7, 0) {
        fixed += 4; // image background color
    }
    if version >= (6, 0, 0, 0) {
        fixed += 9; // wizard style and resize percentages
    }
    if version >= (5, 5, 7, 0) {
        fixed += 1; // image alpha format
    }
    cursor.take(fixed).ok_or_else(truncated)?;
    let (check, hash_len, salt_len) = if version >= (6, 4, 0, 0) {
        (PasswordCheck::Pbkdf2, 4, 44)
    } else if version >= (5, 3, 9, 0) {
        (PasswordCheck::Sha1, 20, 8)
    } else {
        (PasswordCheck::Md5, 16, 8)
    };
    let hash = cursor.take(hash_len).ok_or_else(truncated)?;
    let salt = cursor.take(salt_len).ok_or_else(truncated)?;
    let password_check = hash.iter().any(|&b| b != 0).then_some(check);
    let embedded_password = match password_check {
        Some(check @ (PasswordCheck::Sha1 | PasswordCheck::Md5)) => {
            find_password(header, check, hash, salt, unicode)
        }
        _ => None,
    };
    let (major, minor, patch, build) = version;
    Ok(Setup {
        version: if build == 0 {
            format!("{major}.{minor}.{patch}")
        } else {
            format!("{major}.{minor}.{patch}.{build}")
        },
        unicode,
        app_name,
        app_versioned_name,
        publisher,
        password_check,
        embedded_password,
        others: Vec::new(),
        complete: true,
    })
}

/// A header string as text: UTF-16LE in Unicode builds, else Windows-1252
/// read as Latin-1, bounded for publishing.
fn header_text(bytes: &[u8], unicode: bool) -> String {
    let text: String = if unicode {
        char::decode_utf16(
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&pair| u16::from_le_bytes(pair)),
        )
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
    } else {
        bytes.iter().map(|&b| char::from(b)).collect()
    };
    text.chars().take(MAX_PUBLISHED_CHARS).collect()
}

/// The first length-prefixed string in `header` that passes the password
/// check. Strings are tried as stored: a `u32` length, in bytes or (UTF-16)
/// in characters, before printable ASCII text.
fn find_password(
    header: &[u8],
    check: PasswordCheck,
    hash: &[u8],
    salt: &[u8],
    unicode: bool,
) -> Option<String> {
    let mut tried = HashSet::new();
    for pos in 0..header.len().saturating_sub(4) {
        let Some(len) = u32_le(header, pos).map(sat_usize) else {
            break;
        };
        if len == 0 || len > MAX_PASSWORD_LEN * 2 {
            continue;
        }
        let body = header.get(pos + 4..).unwrap_or_default();
        let candidates = [
            body.get(..len).and_then(ascii),
            body.get(..len).and_then(ascii_utf16),
            body.get(..len.saturating_mul(2)).and_then(ascii_utf16),
        ];
        for candidate in candidates.into_iter().flatten() {
            if candidate.len() > MAX_PASSWORD_LEN || !tried.insert(candidate.clone()) {
                continue;
            }
            if opens(check, hash, salt, &candidate, unicode) {
                return Some(candidate);
            }
            if tried.len() >= MAX_CANDIDATES {
                return None;
            }
        }
    }
    None
}

/// `bytes` as text when all are printable ASCII.
fn ascii(bytes: &[u8]) -> Option<String> {
    bytes
        .iter()
        .all(|b| (0x20..0x7f).contains(b))
        .then(|| bytes.iter().map(|&b| char::from(b)).collect())
}

/// `bytes` as text when they are UTF-16LE printable ASCII.
fn ascii_utf16(bytes: &[u8]) -> Option<String> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    (rest.is_empty()
        && pairs
            .iter()
            .all(|&[lo, hi]| hi == 0 && (0x20..0x7f).contains(&lo)))
    .then(|| pairs.iter().map(|&[lo, _]| char::from(lo)).collect())
}

/// Whether `password` passes the check: Unicode builds hash it as UTF-16LE.
fn opens(check: PasswordCheck, hash: &[u8], salt: &[u8], password: &str, unicode: bool) -> bool {
    let encoded: Vec<u8> = if unicode {
        password.encode_utf16().flat_map(u16::to_le_bytes).collect()
    } else {
        password.as_bytes().to_vec()
    };
    match check {
        PasswordCheck::Sha1 => digest::<Sha1>(salt, &encoded) == hash,
        PasswordCheck::Md5 => digest::<Md5>(salt, &encoded) == hash,
        PasswordCheck::Pbkdf2 => false,
    }
}

fn digest<D: Digest>(salt: &[u8], password: &[u8]) -> Vec<u8> {
    let mut hasher = D::new();
    hasher.update(CHECK_PREFIX);
    hasher.update(salt);
    hasher.update(password);
    hasher.finalize().to_vec()
}

/// The setup header as `binary.installer.setup` values.
pub(crate) fn values(setup: &Setup) -> JsonValue {
    let mut obj = Map::new();
    obj.insert("version".into(), setup.version.clone().into());
    obj.insert("unicode".into(), setup.unicode.into());
    for (key, text) in [
        ("app_name", &setup.app_name),
        ("app_versioned_name", &setup.app_versioned_name),
        ("publisher", &setup.publisher),
    ] {
        if !text.is_empty() {
            obj.insert(key.into(), text.clone().into());
        }
    }
    if let Some(check) = setup.password_check {
        obj.insert("password_check".into(), check.name().into());
    }
    if let Some(password) = &setup.embedded_password {
        obj.insert("embedded_password".into(), password.clone().into());
    }
    if !setup.others.is_empty() {
        obj.insert(
            "others".into(),
            setup.others.iter().map(values).collect::<Vec<_>>().into(),
        );
    }
    if !setup.complete {
        obj.insert("complete".into(), false.into());
    }
    JsonValue::Object(obj)
}

#[cfg(test)]
mod tests;
