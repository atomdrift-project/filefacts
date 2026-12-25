//! ZIP archive-index extractor.
//!
//! The walk reads the central directory only. The output is the full member
//! listing, the archive comment, and a few per-entry forensic fields drawn
//! from the central-directory header. Package layers built on a ZIP read a
//! few named members (manifests, signature blocks) through [`read_member`],
//! which caps what it inflates; everything else is the caller's to unpack:
//! `filefacts` describes what's *in* the archive, not what each member
//! *contains*.
//!
//! The `zip` crate checks every local file header while opening an archive,
//! but Android and Java read members through the central directory alone.
//! One corrupted local header therefore hides an APK from the crate while
//! the device installs it — a known anti-analysis shape. [`open`] restores
//! the local-header signatures the central directory points at and tries
//! again, and when even that fails, the member listing still comes from the
//! raw central directory.

use crate::metric;
use crate::value_key;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value as JsonValue;
use zip::result::ZipError;
use zip::{CompressionMethod, ZipArchive};

use super::archive_stats::{Agg, ArchiveStats, Dominance, Reading, Scope, member_value};
use super::bounded::{Limits, MAX_ARCHIVE_MEMBERS, MemberPrefix, OnError, inflate_capped};
use crate::bytes::ends_with_ci;
use crate::error::Error;
use crate::output::{
    ArchiveCompression, ArchiveMember, ArchiveOffsets, ArchiveOwnership, EntryType, Errors,
    Metrics, Stage, Values,
};

/// The shared aggregates over the walked entries. The member count, the
/// duplicate count and the sentinel-mtime count are ZIP's own: they also
/// cover what the `zip` crate de-duplicated or the walk cap left out.
///
/// The central-directory walk never reads a symlink's target (it lives in
/// the compressed body), so `archive.symlink_escape_count` is always 0 here.
const AGGS: &[Agg] = &[
    Agg::FileCount,
    Agg::DirectoryCount,
    Agg::UncompressedSize(Scope::All),
    Agg::CompressedSize,
    Agg::CompressionRatio,
    Agg::Methods { always: true },
    Agg::EntryTypes,
    Agg::ModeBits,
    Agg::SymlinkCount,
    Agg::EncryptedCount,
    Agg::MaxFilenameLength,
    Agg::HiddenFiles,
    Agg::PathTraversal(Scope::All),
    Agg::SymlinkEscapes,
    Agg::Executables,
    Agg::Scripts,
    Agg::NameTricks,
    Agg::NestedArchives,
    Agg::MisplacedExecutables,
    Agg::ZipBombRatio(Scope::Files),
    Agg::NoiseFiles,
    Agg::MtimeRange,
    Agg::MtimeAnomalies(Dominance::UntimedGroup),
];

/// Bytes the `zip` crate may read while opening an archive, per input byte,
/// on top of [`OPEN_READ_SLACK`]. Opening a well-formed archive reads its
/// end-of-central-directory search window, the central directory, and a
/// local header per member (smaller than the member's directory record):
/// under two passes over the input. But the crate tries every `PK\x05\x06`
/// in the file as an end record and, for each one that fails, rescans the
/// directory it names, so an input packed with failing candidates took
/// quadratic time to refuse (24 s for 1 MiB, minutes for a few MiB). The
/// budget turns that into a prompt open failure.
const OPEN_READS_PER_BYTE: u64 = 4;

/// Fixed part of the open read budget, so a small archive's search window
/// never counts against it.
const OPEN_READ_SLACK: u64 = 1 << 20;

/// A ZIP the `zip` crate opened: over the input itself, or over a copy whose
/// local-header signatures [`open`] restored.
///
/// A clone reads the same bytes and copies none, so members can be read
/// from several threads at once, each through a clone of its own.
pub(super) type Archive<'a> = ZipArchive<Budgeted<Cursor<Bytes<'a>>>>;

/// The bytes an [`Archive`] is open over, shared by its clones.
#[derive(Clone)]
pub(super) enum Bytes<'a> {
    Input(&'a [u8]),
    Repaired(Arc<[u8]>),
}

impl AsRef<[u8]> for Bytes<'_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Input(bytes) => bytes,
            Self::Repaired(bytes) => bytes,
        }
    }
}

/// A reader that fails once its shared byte budget is spent. [`open_crate`]
/// bounds the `zip` crate's open with it and then lifts the budget: member
/// reads after the open are bounded by their own caps.
#[derive(Clone)]
pub(super) struct Budgeted<R> {
    inner: R,
    left: Arc<AtomicU64>,
}

impl<R: Read> Read for Budgeted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // One reader while the budget counts, at the open. Lifted, it is
        // more than every clone together can read.
        let left = self.left.load(Ordering::Relaxed);
        if left == 0 && !buf.is_empty() {
            return Err(io::Error::other("zip open read budget exhausted"));
        }
        let max = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let n = self.inner.read(buf.get_mut(..max).unwrap_or_default())?;
        if left != u64::MAX {
            self.left
                .store(left.saturating_sub(n as u64), Ordering::Relaxed);
        }
        Ok(n)
    }
}

impl<R: Seek> Seek for Budgeted<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// Open `bytes` with the `zip` crate, its reads bounded by
/// [`OPEN_READS_PER_BYTE`] until the archive is open.
fn open_crate(bytes: Bytes<'_>) -> Result<Archive<'_>, ZipError> {
    let budget = (bytes.as_ref().len() as u64)
        .saturating_mul(OPEN_READS_PER_BYTE)
        .saturating_add(OPEN_READ_SLACK);
    let left = Arc::new(AtomicU64::new(budget));
    let archive = ZipArchive::new(Budgeted {
        inner: Cursor::new(bytes),
        left: Arc::clone(&left),
    })?;
    left.store(u64::MAX, Ordering::Relaxed);
    Ok(archive)
}

/// What [`open`] could make of a ZIP.
enum Opened<'a> {
    /// The `zip` crate opened it, `repaired` local headers needing their
    /// signature restored first. `directory` is the raw central directory,
    /// when the EOCD locates one, kept so the walk does not search again.
    Archive {
        archive: Archive<'a>,
        repaired: usize,
        directory: Option<RawDirectory>,
    },
    /// Not even a repaired copy opens; only the raw central directory
    /// reads. `error` is why the crate refused the original.
    RawOnly {
        error: ZipError,
        directory: RawDirectory,
    },
    /// No central directory at all (a split volume, a cut-off download):
    /// the members come from walking the local file headers.
    LocalHeaders {
        error: ZipError,
        headers: LocalHeaders,
    },
}

/// Open `bytes` as a ZIP. `Err` only when there is no central directory to
/// read at all — the input is not a ZIP.
fn open(bytes: &[u8]) -> Result<Opened<'_>, Error> {
    let directory = read_raw_directory(bytes);
    let error = match open_crate(Bytes::Input(bytes)) {
        Ok(archive) => {
            // The `zip` crate defers local-header validation until a member
            // is read, so a damaged local signature would only surface when
            // a package layer reads one. Check the central directory's
            // targets here, and repair them up front.
            if let Some(dir) = &directory
                && dir
                    .entries
                    .iter()
                    .any(|entry| !local_header_intact(bytes, dir, entry))
                && let Some((repaired_bytes, repaired)) = repair_local_headers(bytes, dir)
                && let Ok(archive) = open_crate(Bytes::Repaired(repaired_bytes.into()))
            {
                return Ok(Opened::Archive {
                    archive,
                    repaired,
                    directory,
                });
            }
            return Ok(Opened::Archive {
                archive,
                repaired: 0,
                directory,
            });
        }
        Err(error) => error,
    };
    let Some(directory) = directory else {
        let headers = scan_local_headers(bytes, MAX_ARCHIVE_MEMBERS);
        if headers.entries.is_empty() {
            return Err(Error::malformed_caused_by("zip", error));
        }
        return Ok(Opened::LocalHeaders { error, headers });
    };
    if let Some((repaired_bytes, repaired)) = repair_local_headers(bytes, &directory)
        && let Ok(archive) = open_crate(Bytes::Repaired(repaired_bytes.into()))
    {
        tracing::debug!(
            target: "filefacts::zip",
            repaired,
            error = %error,
            "zip opened after restoring local-header signatures"
        );
        return Ok(Opened::Archive {
            archive,
            repaired,
            directory: Some(directory),
        });
    }
    Ok(Opened::RawOnly { error, directory })
}

/// Open `bytes` and emit the ZIP member listing and archive facts. Returns
/// the open archive for a package layer to read members from, or `None`
/// when only the raw central directory was readable: the listing is still
/// emitted, but no member content can be.
pub(super) fn open_and_walk<'a>(
    bytes: &'a [u8],
    values: &mut Values,
    metrics: &mut Metrics,
    archive_members: &mut Vec<ArchiveMember>,
    errors: &mut Errors,
) -> Result<Option<Archive<'a>>, Error> {
    record_signature_counts(bytes, metrics);
    match open(bytes)? {
        Opened::Archive {
            mut archive,
            repaired,
            directory,
        } => {
            if repaired > 0 {
                metrics.insert(
                    metric!("archive.local_header_mismatch_count"),
                    repaired as f64,
                );
                errors.record_fallback(
                    Stage::ZipParse,
                    format!(
                        "{repaired} local file header(s) lack their signature; \
                         read through the central directory, as Android and Java do"
                    ),
                );
            } else if let Some(dir) = &directory {
                // Pointers no signature repair could fix: the listing stands,
                // but those members will not read.
                let mismatched = dir
                    .entries
                    .iter()
                    .filter(|e| !local_header_intact(bytes, dir, e))
                    .count();
                if mismatched > 0 {
                    metrics.insert(
                        metric!("archive.local_header_mismatch_count"),
                        mismatched as f64,
                    );
                    errors.record_fallback(
                        Stage::ZipParse,
                        format!(
                            "{mismatched} central-directory entries point at no local \
                             file header; their members will not read"
                        ),
                    );
                }
            }
            let walked = walk_archive(
                &mut archive,
                directory.as_ref(),
                bytes,
                values,
                metrics,
                archive_members,
                MAX_ARCHIVE_MEMBERS,
            );
            match (walked, &directory) {
                (Ok(()), _) => {}
                // An entry the crate parsed but cannot open its record for:
                // the raw central directory still lists every member.
                (Err(error), Some(dir)) => {
                    errors.record_fallback(
                        Stage::ZipParse,
                        format!("{error}; members listed from the raw central directory"),
                    );
                    walk_raw(
                        dir,
                        bytes,
                        values,
                        metrics,
                        archive_members,
                        MAX_ARCHIVE_MEMBERS,
                    );
                }
                (Err(error), None) => return Err(error),
            }
            Ok(Some(archive))
        }
        Opened::RawOnly { error, directory } => {
            let mismatched = directory
                .entries
                .iter()
                .filter(|e| !local_header_intact(bytes, &directory, e))
                .count();
            if mismatched > 0 {
                metrics.insert(
                    metric!("archive.local_header_mismatch_count"),
                    mismatched as f64,
                );
            }
            errors.record_fallback(
                Stage::ZipParse,
                format!("{error}; members listed from the raw central directory"),
            );
            walk_raw(
                &directory,
                bytes,
                values,
                metrics,
                archive_members,
                MAX_ARCHIVE_MEMBERS,
            );
            Ok(None)
        }
        Opened::LocalHeaders { error, headers } => {
            metrics.insert(
                metric!("archive.local_header_recovered_count"),
                headers.entries.len() as f64,
            );
            errors.record_fallback(
                Stage::ZipParse,
                format!(
                    "{error}; no central directory, {} member(s) recovered from local file headers",
                    headers.entries.len()
                ),
            );
            walk_local(&headers, bytes, values, metrics, archive_members);
            Ok(None)
        }
    }
}

/// Raw counts of local-header and end-of-central-directory signatures,
/// taken before parsing so they survive an archive no reader will open.
///
/// One EOCD is normal. Archives that store nested ZIPs uncompressed carry
/// one per nested archive, each with many local headers behind it. Hundreds
/// of EOCDs alongside about as many local headers means the file is a chain
/// of single-member archives, a layout built to defeat archive parsers.
fn record_signature_counts(bytes: &[u8], metrics: &mut Metrics) {
    let local_headers = memchr::memmem::find_iter(bytes, b"PK\x03\x04").count();
    let eocds = memchr::memmem::find_iter(bytes, b"PK\x05\x06").count();
    metrics.insert(
        metric!("archive.local_header_signature_count"),
        local_headers as f64,
    );
    metrics.insert(metric!("archive.eocd_signature_count"), eocds as f64);
}

/// One walked member, with the per-entry facts the walk aggregates.
struct EntryFacts {
    member: ArchiveMember,
    exec_mode: bool,
    extra_len: usize,
    extra_tags: BTreeSet<u16>,
    comment_len: usize,
}

impl EntryFacts {
    /// Facts for a member whose central-directory record gave `mode`,
    /// `extra` and `comment_len`.
    fn new(member: ArchiveMember, mode: Option<u32>, extra: &[u8], comment_len: usize) -> Self {
        // An exec bit on anything but a symlink makes it executable,
        // whatever its name.
        let exec_mode = mode.is_some_and(|m| !is_symlink_mode(m) && m & 0o111 != 0);
        Self {
            member,
            exec_mode,
            extra_len: extra.len(),
            extra_tags: enumerate_extra_tags(extra),
            comment_len,
        }
    }
}

fn is_symlink_mode(mode: u32) -> bool {
    mode & 0o170_000 == 0o120_000
}

fn entry_type(is_dir: bool, mode: Option<u32>) -> EntryType {
    if is_dir {
        EntryType::Directory
    } else if mode.is_some_and(is_symlink_mode) {
        EntryType::Symlink
    } else {
        EntryType::Regular
    }
}

/// Walk the members the `zip` crate parsed. `directory` is the raw central
/// directory [`open`] already read, if any. The member cap is a parameter so
/// it can be exercised without building a 65k-entry archive.
fn walk_archive<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    directory: Option<&RawDirectory>,
    bytes: &[u8],
    values: &mut Values,
    metrics: &mut Metrics,
    archive_members: &mut Vec<ArchiveMember>,
    max_members: usize,
) -> Result<(), Error> {
    // Entries past the cap are not walked, so every per-member list and
    // count covers the first `walked` entries; `archive.member_count`
    // still reports the full parsed count.
    let walked = archive.len().min(max_members);
    let mut facts = Vec::with_capacity(walked);
    for i in 0..walked {
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| Error::malformed_with_source("zip", format!("entry {i}"), e))?;
        let mode = entry.unix_mode();
        // Names that are not UTF-8 are decoded as CP437, which maps every
        // byte, so this fallback never runs in practice.
        let path = entry.name().map_or_else(
            |_| String::from_utf8_lossy(entry.name_raw()).into_owned(),
            Cow::into_owned,
        );
        let member = ArchiveMember {
            // None means the MS-DOS date didn't parse — Mozilla's (1980, 0, 0)
            // "no recorded timestamp" sentinel is the common case, and
            // deterministic-build tooling (web-ext, bazel) produces it on
            // purpose.
            mtime_unix: entry
                .last_modified()
                .and_then(|dt| crate::time::dos_datetime_to_unix(dt.datepart(), dt.timepart())),
            crc32: Some(entry.crc32()),
            encrypted: entry.encrypted(),
            compression: ArchiveCompression::new(
                Some(entry.compressed_size()),
                Some(method_name(entry.compression()).into()),
            ),
            ownership: mode.map(ArchiveOwnership::mode).unwrap_or_default(),
            offsets: ArchiveOffsets {
                header: Some(entry.header_start()),
                data: entry.data_start(),
                central_header: Some(entry.central_header_start()),
            },
            ..ArchiveMember::new(path, entry.size(), entry_type(entry.is_dir(), mode))
        };
        let extra = entry.extra_data().unwrap_or_default();
        facts.push(EntryFacts::new(member, mode, &extra, entry.comment().len()));
    }

    // The `zip` crate de-duplicates the central directory by name at parse
    // time, so the member loop above can't see shadowed entries. Walk the
    // raw CDH bytes as well to catch the ZIP-confusion attack shape: the
    // directory `open` read, when it starts where the crate's does.
    let cd_start = usize::try_from(archive.central_directory_start()).unwrap_or(usize::MAX);
    let scanned;
    let (raw_entries, eocd) = match directory {
        Some(d) if d.start == cd_start => (d.entries.as_slice(), Some(d.eocd)),
        _ => {
            scanned = scan_central_directory(bytes, cd_start);
            (scanned.as_slice(), find_eocd(bytes))
        }
    };
    let names: Vec<Cow<'_, str>> = archive.file_names().filter_map(Result::ok).collect();
    let names: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
    emit_walk(
        WalkInput {
            bytes,
            comment: archive.comment(),
            member_count: archive.len(),
            facts,
            raw_entries,
            names: &names,
            eocd,
        },
        values,
        metrics,
        archive_members,
    );
    Ok(())
}

/// The member listing from the raw central directory alone, for an archive
/// the `zip` crate will not open.
fn walk_raw(
    directory: &RawDirectory,
    bytes: &[u8],
    values: &mut Values,
    metrics: &mut Metrics,
    archive_members: &mut Vec<ArchiveMember>,
    max_members: usize,
) {
    let facts = directory
        .entries
        .iter()
        .take(max_members)
        .map(|e| {
            let header = directory.find_local_header(bytes, e);
            let member = ArchiveMember {
                mtime_unix: e.parsed_mtime,
                crc32: Some(e.crc32),
                encrypted: e.flags & 0x0001 != 0,
                compression: ArchiveCompression::new(
                    Some(e.compressed_size),
                    Some(method_name_from_id(e.method).into()),
                ),
                ownership: e
                    .unix_mode()
                    .map(ArchiveOwnership::mode)
                    .unwrap_or_default(),
                offsets: ArchiveOffsets {
                    header: header.map(|at| at as u64),
                    // Where the local header says the data starts, so a
                    // caller can read a member the `zip` crate would not.
                    data: header
                        .and_then(|at| local_data_start(bytes, at))
                        .map(|at| at as u64),
                    central_header: Some(e.central_header_offset as u64),
                },
                ..ArchiveMember::new(
                    e.name.clone(),
                    e.uncompressed_size,
                    entry_type(e.name.ends_with('/'), e.unix_mode()),
                )
            };
            EntryFacts::new(member, e.unix_mode(), e.extra(bytes), e.comment_len)
        })
        .collect();
    let names: Vec<&str> = directory.entries.iter().map(|e| e.name.as_str()).collect();
    emit_walk(
        WalkInput {
            bytes,
            comment: directory.comment(bytes),
            member_count: directory.entries.len(),
            facts,
            raw_entries: &directory.entries,
            names: &names,
            eocd: Some(directory.eocd),
        },
        values,
        metrics,
        archive_members,
    );
}

/// What [`emit_walk`] reports on.
struct WalkInput<'w> {
    bytes: &'w [u8],
    /// The archive (EOCD) comment.
    comment: &'w [u8],
    /// Every member, walked or not.
    member_count: usize,
    /// The walked members.
    facts: Vec<EntryFacts>,
    /// Every central-directory record, duplicates included.
    raw_entries: &'w [RawCdhEntry],
    /// Every member name.
    names: &'w [&'w str],
    /// Offset of the end-of-central-directory record, when found.
    eocd: Option<usize>,
}

/// Emit the member listing and the archive-level facts, however the members
/// were read.
fn emit_walk(
    input: WalkInput<'_>,
    values: &mut Values,
    metrics: &mut Metrics,
    archive_members: &mut Vec<ArchiveMember>,
) {
    let WalkInput {
        bytes,
        comment,
        member_count,
        facts,
        raw_entries,
        names,
        eocd,
    } = input;
    values.insert_key(
        value_key!("archive.format.kind"),
        JsonValue::String("zip".into()),
    );

    let has_comment = !comment.is_empty();
    if has_comment {
        let comment_str = String::from_utf8_lossy(comment).into_owned();
        values.insert_key(
            value_key!("archive.comment"),
            JsonValue::String(comment_str),
        );
        metrics.insert(metric!("archive.comment_size"), comment.len() as f64);
    }

    let walked = facts.len();
    if walked < member_count {
        let mut limits = Limits::default();
        limits.push(
            "member-cap",
            format!("walked {walked} of {member_count} members"),
        );
        limits.emit(values, value_key!("zip.limits"));
    }
    let mut members: Vec<JsonValue> = Vec::with_capacity(walked);
    let mut stats = ArchiveStats::new(AGGS);
    let mut extra_field_size: u64 = 0;
    let mut uses_zip64 = false;
    let mut entry_comment_count: u64 = 0;
    let mut entry_comment_size: u64 = 0;
    // Tag IDs encountered in any LFH/CDH extra field (union across members).
    let mut extra_field_tags: BTreeSet<u16> = BTreeSet::new();

    for entry in facts {
        let EntryFacts {
            member,
            exec_mode,
            extra_len,
            extra_tags,
            comment_len,
        } = entry;
        let mut reading = Reading::of(&member);
        reading.exec_mode = exec_mode;
        stats.observe(&member, &reading);

        let mut obj = member_value(&member);
        extra_field_size += extra_len as u64;
        extra_field_tags.extend(&extra_tags);
        uses_zip64 |= extra_tags.contains(&0x0001);
        // Sentinel sizes in the central directory also indicate Zip64 usage.
        let compressed = member.compression.compressed_size.unwrap_or(0);
        uses_zip64 |= compressed == 0xFFFF_FFFF || member.size_bytes == 0xFFFF_FFFF;
        if !extra_tags.is_empty() {
            let tags = extra_tags.iter().map(|t| JsonValue::from(*t)).collect();
            obj.insert("extra_tags".into(), JsonValue::Array(tags));
        }

        // Per-entry comment (CDH `file_comment` field) — separate from
        // the archive-level EOCD comment. Used in some packaging tools
        // legitimately; abused for out-of-band config strings.
        if comment_len > 0 {
            entry_comment_count += 1;
            entry_comment_size += comment_len as u64;
            obj.insert("comment_size".into(), JsonValue::from(comment_len as u64));
        }

        members.push(JsonValue::Object(obj));
        archive_members.push(member);
    }

    values.insert_key(value_key!("archive.members"), JsonValue::Array(members));
    stats.emit(values, metrics);
    metrics.insert(metric!("archive.member_count"), member_count as f64);
    metrics.insert(metric!("archive.extra_field_size"), extra_field_size as f64);
    if !extra_field_tags.is_empty() {
        let tags = extra_field_tags
            .iter()
            .map(|t| JsonValue::from(*t))
            .collect();
        values.insert_key(
            value_key!("archive.extra_field_tags"),
            JsonValue::Array(tags),
        );
    }
    if uses_zip64 {
        metrics.insert(metric!("archive.uses_zip64"), 1.0);
    }
    if has_comment {
        metrics.insert(metric!("archive.has_comment"), 1.0);
    }
    metrics.insert(
        metric!("archive.entry_comment_count"),
        entry_comment_count as f64,
    );
    if entry_comment_size > 0 {
        metrics.insert(
            metric!("archive.entry_comment_size"),
            entry_comment_size as f64,
        );
    }

    let mut name_counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut crc_counts: BTreeMap<u32, u64> = BTreeMap::new();
    for e in raw_entries {
        *name_counts.entry(e.name.as_str()).or_insert(0) += 1;
        if e.uncompressed_size > 0 {
            *crc_counts.entry(e.crc32).or_insert(0) += 1;
        }
    }

    let mut duplicate_member_count: u64 = 0;
    let mut duplicate_names: Vec<JsonValue> = Vec::new();
    for (name, count) in &name_counts {
        if *count > 1 {
            duplicate_member_count += count - 1;
            if duplicate_names.len() < 16 {
                duplicate_names.push(JsonValue::String((*name).to_string()));
            }
        }
    }
    metrics.insert(
        metric!("archive.duplicate_member_count"),
        duplicate_member_count as f64,
    );
    if !duplicate_names.is_empty() {
        values.insert_key(
            value_key!("archive.duplicate_member_names"),
            JsonValue::Array(duplicate_names),
        );
    }

    // CRC collisions: how many *extra* entries share a CRC32 with a
    // prior one (excluding zero-size entries, which all share CRC=0).
    let crc_collision_count: u64 = crc_counts.values().map(|c| c.saturating_sub(1)).sum();
    metrics.insert(
        metric!("archive.crc_collision_count"),
        crc_collision_count as f64,
    );

    // Sentinel mtime count derived from the raw CDH (the zip crate's
    // dedup keeps only one entry per name, hiding sentinel-mtime
    // duplicates from the per-member loop). Recompute from raw — the
    // value-add is that this also catches duplicates' sentinel state.
    let raw_sentinel_count = raw_entries
        .iter()
        .filter(|e| e.parsed_mtime.is_none())
        .count() as u64;
    metrics.insert(
        metric!("archive.timing.sentinel_mtime_count"),
        stats.untimed().max(raw_sentinel_count) as f64,
    );

    // Mozilla / JAR signing-pipeline detection: existence of the
    // signature-chain files in `META-INF/` is a benign-build attestation
    // (not a cryptographic verification). Emit the structural marker; the
    // consumer decides what to do with it.
    let has = |needle: &str| names.contains(&needle);
    if has("META-INF/cose.manifest") && has("META-INF/cose.sig") {
        values.insert_key(
            value_key!("archive.signing.mozilla_extension_shape"),
            JsonValue::Bool(true),
        );
    }

    // Also report `archive.signing.jar_signed_shape` when a signature file
    // (`META-INF/*.SF`) and a signature block (`*.RSA`, `*.DSA`, `*.EC`) both
    // exist. The JDK matches both suffixes without regard to case.
    let in_meta_inf = |n: &&&str| n.starts_with("META-INF/");
    let jar_signed_shape = names
        .iter()
        .filter(in_meta_inf)
        .any(|n| ends_with_ci(n, ".SF"))
        && names.iter().filter(in_meta_inf).any(|n| {
            [".RSA", ".DSA", ".EC"]
                .iter()
                .any(|ext| ends_with_ci(n, ext))
        });
    if jar_signed_shape {
        values.insert_key(
            value_key!("archive.signing.jar_signed_shape"),
            JsonValue::Bool(true),
        );
    }

    // Chrome Web Store signed-extension shape. The `_metadata/verified_contents.json`
    // entry is the canonical marker; it is unique to the Chrome web-store
    // signing pipeline and lets a CRX-renamed-to-.zip be told apart from
    // a generic ZIP without inspecting the CRX header.
    if has("_metadata/verified_contents.json") {
        values.insert_key(
            value_key!("archive.signing.chrome_webstore_shape"),
            JsonValue::Bool(true),
        );
    }

    // Container-level structural facts derived from the raw byte stream:
    // prefix bytes before the first LFH (self-extracting stubs / polyglots)
    // and trailing bytes after the EOCD record (appended payloads).
    // The offset of the first local-file header: past zero, the archive
    // carries a prefix (a self-extracting stub, a polyglot, a front-appended
    // payload). The `zip` crate reads such archives, as EOCD offsets are
    // relative to the stream, but the prefix is container-level data
    // outside any signed-content scheme.
    let prefix = memchr::memmem::find(bytes, b"PK\x03\x04").unwrap_or(0);
    if prefix > 0 {
        metrics.insert(metric!("archive.leading_bytes"), prefix as f64);
    }
    let trailing = eocd.map_or(0, |eocd| trailing_bytes(bytes, eocd));
    if trailing > 0 {
        metrics.insert(metric!("archive.trailing_bytes"), trailing as f64);
    }
}

/// Why [`read_member`] returned no bytes.
#[derive(Debug)]
pub(super) enum MemberError {
    /// The member inflates past the cap. A cut-off member would only fail
    /// to parse, so it is not returned at all.
    TooLarge { max: u64 },
    /// The `zip` crate could not open or inflate the member.
    Zip(ZipError),
}

impl fmt::Display for MemberError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { max } => write!(f, "over the {max}-byte read cap"),
            Self::Zip(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for MemberError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TooLarge { .. } => None,
            Self::Zip(e) => Some(e),
        }
    }
}

/// The part a member plays in JAR signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JarSigning {
    /// `<base>.SF`: the signature file, listing digests of the manifest.
    SignatureFile,
    /// `<base>.RSA`, `.DSA` or `.EC`: the PKCS #7 block signing the
    /// signature file of the same base.
    SignatureBlock,
}

/// `name`'s part in JAR signing, with the base name the signature file and
/// its block pair on (the path after `META-INF/`, without the extension).
/// Names are compared as the JDK compares them, without regard to case, so
/// `meta-inf/cert.sf` signs a JAR exactly as `META-INF/CERT.SF` does. JAR,
/// APK v1 and XPI signing all use this layout.
pub(super) fn jar_signing(name: &str) -> Option<(JarSigning, &str)> {
    if !super::common::starts_with_ci(name, "META-INF/") {
        return None;
    }
    let (base, ext) = name.get("META-INF/".len()..)?.rsplit_once('.')?;
    let role = if ext.eq_ignore_ascii_case("SF") {
        JarSigning::SignatureFile
    } else if ["RSA", "DSA", "EC"]
        .iter()
        .any(|block| ext.eq_ignore_ascii_case(block))
    {
        JarSigning::SignatureBlock
    } else {
        return None;
    };
    Some((role, base))
}

/// Read member `name`, refusing it when it inflates past `max` bytes.
/// `Ok(None)` when no member has that name. The cap is on what the inflater
/// actually produces: the size the central directory declares is the
/// archive's claim, and a bomb claims a small one.
pub(super) fn read_member<R: Read + Seek>(
    zip: &mut ZipArchive<R>,
    name: &str,
    max: u64,
) -> Result<Option<Vec<u8>>, MemberError> {
    match read_member_prefix(zip, name, max)? {
        Some(prefix) if prefix.truncated => Err(MemberError::TooLarge { max }),
        Some(prefix) => Ok(Some(prefix.bytes)),
        None => Ok(None),
    }
}

/// Read the manifest-like member `name` for a package layer. `None` when it
/// is absent (silently), inflates past `cap` (a `stage` entry in `limits`),
/// or will not read (a `ZipParse` error).
pub(super) fn read_manifest_member<R: Read + Seek>(
    zip: &mut ZipArchive<R>,
    name: &str,
    cap: u64,
    limits: &mut Limits,
    stage: &'static str,
    errors: &mut Errors,
) -> Option<Vec<u8>> {
    match read_member(zip, name, cap) {
        Ok(buf) => buf,
        Err(MemberError::TooLarge { max }) => {
            limits.push(stage, format!("{name} over the {max}-byte cap; not parsed"));
            None
        }
        Err(e) => {
            errors.record_malformed(Stage::ZipParse, format!("{name}: {e}"));
            None
        }
    }
}

/// Plaintext a member with a false encryption bit may inflate to: the whole
/// member is read to check its CRC before any prefix of it is used.
const MAX_VERIFIED_PLAINTEXT: u64 = 16 << 20;

/// The first `max` bytes of member `name`, and whether more followed, for a
/// caller that can use a prefix (a header block). `Ok(None)` when no member
/// has that name.
pub(super) fn read_member_prefix<R: Read + Seek>(
    zip: &mut ZipArchive<R>,
    name: &str,
    max: u64,
) -> Result<Option<MemberPrefix>, MemberError> {
    // Some APK protectors set the ZIP encryption bit on plaintext. Read raw
    // bytes only when complete bounded decompression, size and CRC agree.
    // Keep the declaration in archive facts; never treat ciphertext as text.
    if let Some(index) = zip.index_for_name(name) {
        let raw = zip.by_index_raw(index).map_err(MemberError::Zip)?;
        if raw.encrypted() {
            let size = raw.size();
            let crc = raw.crc32();
            if size > MAX_VERIFIED_PLAINTEXT {
                return Err(MemberError::TooLarge {
                    max: MAX_VERIFIED_PLAINTEXT,
                });
            }
            let whole = match raw.compression() {
                CompressionMethod::Stored => inflate_capped(raw, size, OnError::Discard),
                CompressionMethod::Deflated => inflate_capped(
                    flate2::read::DeflateDecoder::new(raw),
                    size,
                    OnError::Discard,
                ),
                _ => {
                    return Err(MemberError::Zip(ZipError::UnsupportedArchive(
                        "encrypted member cannot be read as bounded plaintext",
                    )));
                }
            }
            .map_err(|e| MemberError::Zip(ZipError::Io(e)))?;
            if whole.truncated
                || whole.bytes.len() as u64 != size
                || crc32fast::hash(&whole.bytes) != crc
            {
                return Err(MemberError::Zip(ZipError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "encrypted member is not verified plaintext",
                ))));
            }
            let mut bytes = whole.bytes;
            let truncated = bytes.len() as u64 > max;
            bytes.truncate(usize::try_from(max).unwrap_or(usize::MAX));
            return Ok(Some(MemberPrefix { bytes, truncated }));
        }
    }
    let entry = match zip.by_name(name) {
        Ok(entry) => entry,
        Err(ZipError::FileNotFound) => return Ok(None),
        Err(e) => return Err(MemberError::Zip(e)),
    };
    inflate_capped(entry, max, OnError::Discard)
        .map(Some)
        .map_err(|e| MemberError::Zip(ZipError::Io(e)))
}

/// One central-directory entry as recovered by the raw walker: what the
/// duplicate / CRC collision / sentinel-mtime detection needs, and enough
/// to list the member when the `zip` crate cannot.
struct RawCdhEntry {
    name: String,
    crc32: u32,
    uncompressed_size: u64,
    compressed_size: u64,
    parsed_mtime: Option<i64>,
    method: u16,
    flags: u16,
    /// High byte of "version made by": the host system (3 is Unix).
    host: u8,
    external_attributes: u32,
    /// Local-header offset as recorded, relative to the archive start.
    header_offset: u64,
    /// Absolute offset of this record.
    central_header_offset: usize,
    /// Absolute range of the extra field.
    extra: (usize, usize),
    comment_len: usize,
}

impl RawCdhEntry {
    fn unix_mode(&self) -> Option<u32> {
        let mode = self.external_attributes >> 16;
        (self.host == 3 && mode != 0).then_some(mode)
    }

    fn extra<'b>(&self, bytes: &'b [u8]) -> &'b [u8] {
        bytes.get(self.extra.0..self.extra.1).unwrap_or_default()
    }
}

/// Fixed part of a central-directory file header, before the name.
const CDH_FIXED_LEN: usize = 46;

/// Fixed part of a local file header, before the name.
const LFH_FIXED_LEN: usize = 30;

/// Walk the raw central directory and return every entry — including
/// duplicates that the `zip` crate's name-keyed map collapses. Starts
/// at `cd_start` (the byte offset reported by `central_directory_start`)
/// and stops when it can no longer find a `PK\x01\x02` signature.
fn scan_central_directory(bytes: &[u8], cd_start: usize) -> Vec<RawCdhEntry> {
    let mut out = Vec::new();
    let mut i = cd_start;
    while let Some(header) = bytes
        .get(i..)
        .and_then(|rest| rest.first_chunk::<CDH_FIXED_LEN>())
    {
        if !header.starts_with(b"PK\x01\x02") {
            break;
        }
        // Every field sits inside the fixed header just read.
        let u16_at = |off| crate::bytes::u16_le(header, off).unwrap_or(0);
        let u32_at = |off| crate::bytes::u32_le(header, off).unwrap_or(0);
        let name_len = usize::from(u16_at(28));
        let extra_len = usize::from(u16_at(30));
        let comment_len = usize::from(u16_at(32));
        let name_start = i + CDH_FIXED_LEN;
        let name_end = name_start + name_len;
        let Some(name) = bytes.get(name_start..name_end) else {
            break;
        };
        let parsed_mtime = crate::time::dos_datetime_to_unix(u16_at(14), u16_at(12));
        out.push(RawCdhEntry {
            name: String::from_utf8_lossy(name).into_owned(),
            crc32: u32_at(16),
            uncompressed_size: u64::from(u32_at(24)),
            compressed_size: u64::from(u32_at(20)),
            parsed_mtime,
            method: u16_at(10),
            flags: u16_at(8),
            host: header[5],
            external_attributes: u32_at(38),
            header_offset: u64::from(u32_at(42)),
            central_header_offset: i,
            extra: (name_end, name_end + extra_len),
            comment_len,
        });
        i = name_end + extra_len + comment_len;
    }
    out
}

/// The central directory located from the EOCD record alone.
struct RawDirectory {
    entries: Vec<RawCdhEntry>,
    /// Absolute offset of the first record.
    start: usize,
    /// Bytes prepended to the archive (a self-extractor stub): every offset
    /// the directory records is relative to the archive, not the file.
    /// Negative when the offsets count from bytes no longer in front of it
    /// (Java applies the same signed correction).
    archive_offset: i64,
    eocd: usize,
}

impl RawDirectory {
    /// Absolute offset of the local header `entry` points at.
    fn local_header(&self, entry: &RawCdhEntry) -> Option<usize> {
        let at = i64::try_from(entry.header_offset)
            .ok()?
            .checked_add(self.archive_offset)?;
        usize::try_from(at).ok()
    }

    /// The local header of `entry`, for reading its data: where the
    /// directory points (with the archive offset applied) or, failing that,
    /// at the offset as recorded, whichever holds a local header carrying
    /// the entry's name. A directory mixing both conventions (some offsets
    /// shifted, some not) still has every member located.
    fn find_local_header(&self, bytes: &[u8], entry: &RawCdhEntry) -> Option<usize> {
        let names_entry = |at: usize| {
            let Some(header) = bytes
                .get(at..)
                .and_then(|r| r.first_chunk::<LFH_FIXED_LEN>())
            else {
                return false;
            };
            let name_len = crate::bytes::u16_le(header, 26).map_or(0, usize::from);
            header.starts_with(b"PK\x03\x04")
                && bytes.get(at + LFH_FIXED_LEN..at + LFH_FIXED_LEN + name_len)
                    == Some(entry.name.as_bytes())
        };
        let recorded = usize::try_from(entry.header_offset).ok();
        let pointed = self.local_header(entry);
        [pointed, recorded]
            .into_iter()
            .flatten()
            .find(|&at| names_entry(at))
            .or(pointed)
    }

    fn comment<'b>(&self, bytes: &'b [u8]) -> &'b [u8] {
        let len = crate::bytes::u16_le(bytes, self.eocd + 20).map_or(0, usize::from);
        let start = self.eocd + 22;
        bytes
            .get(start..start.saturating_add(len))
            .unwrap_or_default()
    }
}

/// Locate and walk the central directory without the `zip` crate. `None`
/// when there is no EOCD record, it uses Zip64 sentinels this walker does
/// not follow, or no record parses where it points.
fn read_raw_directory(bytes: &[u8]) -> Option<RawDirectory> {
    let eocd = find_eocd(bytes)?;
    let cd_size = crate::bytes::u32_le(bytes, eocd + 12)?;
    let cd_offset = crate::bytes::u32_le(bytes, eocd + 16)?;
    if cd_size == u32::MAX || cd_offset == u32::MAX {
        return None;
    }
    // The directory ends where the EOCD begins. Where it starts according
    // to its size, minus where it says it starts, is the archive's offset
    // into the file.
    let cd_start = eocd.checked_sub(cd_size as usize)?;
    // A directory that sits before where the end record places it has
    // offsets counting from bytes that are gone; the JVM still reads it,
    // shifting every offset back. Failing that, trust the recorded offset.
    let candidates = [
        (
            cd_start,
            i64::try_from(cd_start).ok()? - i64::from(cd_offset),
        ),
        (cd_offset as usize, 0),
    ];
    let (cd_start, archive_offset, entries) = candidates
        .into_iter()
        .map(|(start, offset)| (start, offset, scan_central_directory(bytes, start)))
        .find(|(_, _, entries)| !entries.is_empty())?;
    Some(RawDirectory {
        entries,
        start: cd_start,
        archive_offset,
        eocd,
    })
}

/// Whether the local header `entry` points at starts with its signature.
fn local_header_intact(bytes: &[u8], directory: &RawDirectory, entry: &RawCdhEntry) -> bool {
    directory
        .local_header(entry)
        .and_then(|at| bytes.get(at..))
        .is_some_and(|rest| rest.starts_with(b"PK\x03\x04"))
}

/// A copy of `bytes` with the signature restored on every local header the
/// central directory points at but that lacks it, and how many were
/// restored. `None` when none needed restoring — something else is wrong.
fn repair_local_headers(bytes: &[u8], directory: &RawDirectory) -> Option<(Vec<u8>, usize)> {
    let mut repaired = None::<Vec<u8>>;
    let mut count = 0;
    for entry in &directory.entries {
        if local_header_intact(bytes, directory, entry) {
            continue;
        }
        let Some(at) = directory.local_header(entry).filter(|at| {
            at.checked_add(LFH_FIXED_LEN)
                .is_some_and(|end| end <= bytes.len())
        }) else {
            continue;
        };
        let copy = repaired.get_or_insert_with(|| bytes.to_vec());
        if let Some(signature) = copy.get_mut(at..at + 4) {
            signature.copy_from_slice(b"PK\x03\x04");
            count += 1;
        }
    }
    repaired.map(|copy| (copy, count))
}

/// Walk an extra-field TLV blob and return the set of tag IDs present.
/// Format: `[u16 tag][u16 size][size bytes]` repeating. Malformed input
/// (a length that would overrun the buffer) stops the walk silently.
pub(super) fn enumerate_extra_tags(extra: &[u8]) -> BTreeSet<u16> {
    let mut tags = BTreeSet::new();
    let mut i = 0usize;
    while let Some(&[t0, t1, s0, s1]) = extra.get(i..).and_then(|rest| rest.first_chunk::<4>()) {
        tags.insert(u16::from_le_bytes([t0, t1]));
        let size = usize::from(u16::from_le_bytes([s0, s1]));
        let Some(next) = i.checked_add(4).and_then(|n| n.checked_add(size)) else {
            break;
        };
        if next > extra.len() {
            break;
        }
        i = next;
    }
    tags
}

/// Bytes appended after the End-of-Central-Directory record at `eocd`
/// (its offset + 22 + comment length). A non-zero value means an attacker
/// (or an aggressive concatenator) stuck data on the end of the archive
/// that the canonical EOCD doesn't account for.
fn trailing_bytes(bytes: &[u8], eocd: usize) -> usize {
    // The comment length is the record's last fixed field, at +20.
    let Some(comment_len) = crate::bytes::u16_le(bytes, eocd + 20) else {
        return 0;
    };
    let end = eocd + 22 + usize::from(comment_len);
    bytes.len().saturating_sub(end)
}

/// Locate the End-of-Central-Directory signature `PK\x05\x06`. ZIP
/// readers scan backward from EOF over at most 64 KiB + 22 because the
/// EOCD itself is 22 bytes and the comment can be up to 65 535 bytes.
/// Returns the offset of the last EOCD signature in that window, or
/// `None` if not found.
fn find_eocd(bytes: &[u8]) -> Option<usize> {
    const MAX_COMMENT_LEN: usize = 65_535;
    const EOCD_LEN: usize = 22;
    if bytes.len() < EOCD_LEN {
        return None;
    }
    let scan_start = bytes.len().saturating_sub(MAX_COMMENT_LEN + EOCD_LEN);
    let window = bytes.get(scan_start..)?;
    memchr::memmem::rfind(window, b"PK\x05\x06").map(|i| scan_start + i)
}

/// The method name for a member the `zip` crate parsed. The crate keeps
/// the method's id private, so it is recovered from the crate's named
/// methods.
fn method_name(method: CompressionMethod) -> &'static str {
    use CompressionMethod as M;
    const IDS: [(CompressionMethod, u16); 20] = [
        (M::STORE, 0),
        (M::SHRINK, 1),
        (M::REDUCE_1, 2),
        (M::REDUCE_2, 3),
        (M::REDUCE_3, 4),
        (M::REDUCE_4, 5),
        (M::IMPLODE, 6),
        (M::DEFLATE, 8),
        (M::DEFLATE64, 9),
        (M::PKWARE_IMPLODE, 10),
        (M::BZIP2, 12),
        (M::LZMA, 14),
        (M::ZSTD_DEPRECATED, 20),
        (M::ZSTD, 93),
        (M::MP3, 94),
        (M::XZ, 95),
        (M::JPEG, 96),
        (M::WAVPACK, 97),
        (M::PPMD, 98),
        (M::AES, 99),
    ];
    IDS.iter()
        .find(|(m, _)| *m == method)
        .map_or("other", |&(_, id)| method_name_from_id(id))
}

/// The method name for a central-directory method id (APPNOTE 4.4.5).
fn method_name_from_id(id: u16) -> &'static str {
    match id {
        0 => "stored",
        1 => "shrink",
        2..=5 => "reduce",
        6 => "implode",
        8 => "deflate",
        9 => "deflate64",
        10 => "pkware-implode",
        12 => "bzip2",
        14 => "lzma",
        20 | 93 => "zstd",
        94 => "mp3",
        95 => "xz",
        96 => "jpeg",
        97 => "wavpack",
        98 => "ppmd",
        99 => "aes",
        _ => "other",
    }
}

/// Where a zip embedded in `bytes` starts and ends: its first local header
/// and the end of its end record. For a zip appended behind other data — a
/// PAR::Packer program stores its libraries, then the zip, then a trailer —
/// where nothing starts with a zip magic. `None` when the end of `bytes`
/// holds no end record, or the directory it names points at no local header.
#[must_use]
pub(crate) fn embedded_zip_extent(bytes: &[u8]) -> Option<(usize, usize)> {
    let directory = read_raw_directory(bytes)?;
    let start = directory
        .entries
        .iter()
        .filter_map(|entry| directory.local_header(entry))
        .min()?;
    if !bytes.get(start..)?.starts_with(b"PK\x03\x04") {
        return None;
    }
    let comment_len = crate::bytes::u16_le(bytes, directory.eocd + 20).map_or(0, usize::from);
    let end = (directory.eocd + 22 + comment_len).min(bytes.len());
    Some((start, end))
}

/// The members a local-header walk recovered, in file order.
struct LocalHeaders {
    /// One record per member, shaped like a central-directory record (no
    /// host, mode or comment: local headers do not carry them).
    entries: Vec<RawCdhEntry>,
    /// Absolute offset of each member's data.
    data: Vec<usize>,
    /// The last member runs past the end of the input: its index and the
    /// size its header declared. Its listed sizes are what survives.
    truncated: Option<(usize, u64)>,
}

/// Most bytes inflated to measure a cut-off deflate member.
const MAX_TRUNCATED_INFLATE: u64 = 512 * 1024 * 1024;

/// Where the data of the member whose local header is at `at` starts.
fn local_data_start(bytes: &[u8], at: usize) -> Option<usize> {
    let header = bytes.get(at..)?.first_chunk::<LFH_FIXED_LEN>()?;
    if !header.starts_with(b"PK\x03\x04") {
        return None;
    }
    let name_len = usize::from(crate::bytes::u16_le(header, 26)?);
    let extra_len = usize::from(crate::bytes::u16_le(header, 28)?);
    let data = at + LFH_FIXED_LEN + name_len + extra_len;
    (data <= bytes.len()).then_some(data)
}

/// The Zip64 extended-information sizes in a local header's extra field:
/// uncompressed then compressed, each present when the header field holds
/// the `0xFFFFFFFF` sentinel.
fn zip64_sizes(extra: &[u8], uncompressed: u64, compressed: u64) -> (u64, u64) {
    let mut i = 0usize;
    while let Some(&[t0, t1, s0, s1]) = extra.get(i..).and_then(|rest| rest.first_chunk::<4>()) {
        let size = usize::from(u16::from_le_bytes([s0, s1]));
        if u16::from_le_bytes([t0, t1]) == 0x0001 {
            let field = extra.get(i + 4..i + 4 + size).unwrap_or_default();
            let mut at = 0;
            let mut next = |current: u64| {
                if current != 0xFFFF_FFFF {
                    return current;
                }
                let value = crate::bytes::u64_le(field, at).unwrap_or(current);
                at += 8;
                value
            };
            let uncompressed = next(uncompressed);
            let compressed = next(compressed);
            return (uncompressed, compressed);
        }
        i += 4 + size;
    }
    (uncompressed, compressed)
}

/// A data descriptor found after a streamed member's data.
struct Descriptor {
    crc32: u32,
    compressed: u64,
    uncompressed: u64,
    len: usize,
}

/// Find the signed data descriptor that closes the streamed member whose
/// data starts at `data`: the first `PK\x07\x08` whose compressed size is
/// its own distance from `data`. A signature inside the data cannot also
/// carry that distance.
fn find_data_descriptor(bytes: &[u8], data: usize) -> Option<Descriptor> {
    let rest = bytes.get(data..)?;
    memchr::memmem::find_iter(rest, b"PK\x07\x08").find_map(|p| {
        let at = data + p;
        let crc32 = crate::bytes::u32_le(bytes, at + 4)?;
        if crate::bytes::u32_le(bytes, at + 8).map(u64::from) == Some(p as u64) {
            let uncompressed = u64::from(crate::bytes::u32_le(bytes, at + 12)?);
            return Some(Descriptor {
                crc32,
                compressed: p as u64,
                uncompressed,
                len: 16,
            });
        }
        if crate::bytes::u64_le(bytes, at + 8) == Some(p as u64) {
            let uncompressed = crate::bytes::u64_le(bytes, at + 16)?;
            return Some(Descriptor {
                crc32,
                compressed: p as u64,
                uncompressed,
                len: 24,
            });
        }
        None
    })
}

/// Length of the data descriptor at `end`, after a streamed member whose
/// header already gave its `compressed` size: signed (16 or Zip64's 24
/// bytes, whichever a header follows) or unsigned (12), 0 when none is there.
fn descriptor_len_at(bytes: &[u8], end: usize, compressed: u64) -> usize {
    let rest = bytes.get(end..).unwrap_or_default();
    if rest.starts_with(b"PK\x07\x08") {
        let next_is_header = |len: usize| rest.get(len..).is_some_and(|r| r.starts_with(b"PK"));
        return if !next_is_header(16) && next_is_header(24) {
            24
        } else {
            16
        };
    }
    if crate::bytes::u32_le(rest, 4).map(u64::from) == Some(compressed) {
        return 12;
    }
    0
}

/// How many bytes the deflate stream `raw` inflates to before it ends or
/// breaks off, read through [`MAX_TRUNCATED_INFLATE`] without keeping them.
fn inflated_len(raw: &[u8]) -> u64 {
    let mut decoder = flate2::read::DeflateDecoder::new(raw).take(MAX_TRUNCATED_INFLATE);
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    while let Ok(n) = decoder.read(&mut buf) {
        if n == 0 {
            break;
        }
        total += n as u64;
    }
    total
}

/// Walk the local file headers from the first one in `bytes`, for an
/// archive with no central directory. Each member's extent comes from its
/// header, or from its data descriptor when the header defers its sizes.
/// Something other than a header between members is skipped to the next
/// header signature. A member that runs past the end of the input is listed
/// with what survives and ends the walk.
fn scan_local_headers(bytes: &[u8], max_members: usize) -> LocalHeaders {
    let mut found = LocalHeaders {
        entries: Vec::new(),
        data: Vec::new(),
        truncated: None,
    };
    let Some(mut at) = memchr::memmem::find(bytes, b"PK\x03\x04") else {
        return found;
    };
    while found.entries.len() < max_members {
        let Some(header) = bytes
            .get(at..)
            .and_then(|r| r.first_chunk::<LFH_FIXED_LEN>())
        else {
            break;
        };
        if !header.starts_with(b"PK\x03\x04") {
            match bytes
                .get(at + 1..)
                .and_then(|rest| memchr::memmem::find(rest, b"PK\x03\x04"))
            {
                Some(next) => {
                    at += 1 + next;
                    continue;
                }
                None => break,
            }
        }
        let u16_at = |off| crate::bytes::u16_le(header, off).unwrap_or(0);
        let u32_at = |off| crate::bytes::u32_le(header, off).unwrap_or(0);
        let flags = u16_at(6);
        let method = u16_at(8);
        let name_end = at + LFH_FIXED_LEN + usize::from(u16_at(26));
        let data = name_end + usize::from(u16_at(28));
        let Some(name) = bytes.get(at + LFH_FIXED_LEN..name_end) else {
            break;
        };
        if data > bytes.len() {
            break;
        }
        let extra = bytes.get(name_end..data).unwrap_or_default();
        let (mut uncompressed, mut compressed) =
            zip64_sizes(extra, u64::from(u32_at(22)), u64::from(u32_at(18)));
        let mut crc32 = u32_at(14);
        let streamed = flags & 0x0008 != 0;
        let available = (bytes.len() - data) as u64;
        // `Some(next)` for a member whose data ends inside the input.
        let mut next = None;
        if streamed && compressed == 0 {
            if let Some(d) = find_data_descriptor(bytes, data) {
                crc32 = d.crc32;
                compressed = d.compressed;
                uncompressed = d.uncompressed;
                next = Some(data + crate::bytes::sat_usize(d.compressed) + d.len);
            }
        } else if compressed <= available {
            let end = data + crate::bytes::sat_usize(compressed);
            next = Some(if streamed {
                end + descriptor_len_at(bytes, end, compressed)
            } else {
                end
            });
        }
        if next.is_none() {
            let declared = uncompressed;
            compressed = available;
            let raw = bytes.get(data..).unwrap_or_default();
            uncompressed = match method {
                0 => available,
                8 => inflated_len(raw),
                _ => declared,
            };
            found.truncated = Some((found.entries.len(), declared));
        }
        found.entries.push(RawCdhEntry {
            name: String::from_utf8_lossy(name).into_owned(),
            crc32,
            uncompressed_size: uncompressed,
            compressed_size: compressed,
            parsed_mtime: crate::time::dos_datetime_to_unix(u16_at(12), u16_at(10)),
            method,
            flags,
            host: 0,
            external_attributes: 0,
            header_offset: at as u64,
            central_header_offset: at,
            extra: (name_end, data),
            comment_len: 0,
        });
        found.data.push(data);
        match next {
            Some(next) if next > at => at = next,
            _ => break,
        }
    }
    found
}

/// The member listing from a local-header walk, for an archive with no
/// central directory.
fn walk_local(
    headers: &LocalHeaders,
    bytes: &[u8],
    values: &mut Values,
    metrics: &mut Metrics,
    archive_members: &mut Vec<ArchiveMember>,
) {
    let facts = headers
        .entries
        .iter()
        .zip(&headers.data)
        .map(|(e, &data)| {
            let member = ArchiveMember {
                mtime_unix: e.parsed_mtime,
                crc32: Some(e.crc32),
                encrypted: e.flags & 0x0001 != 0,
                compression: ArchiveCompression::new(
                    Some(e.compressed_size),
                    Some(method_name_from_id(e.method).into()),
                ),
                offsets: ArchiveOffsets {
                    header: Some(e.header_offset),
                    data: Some(data as u64),
                    central_header: None,
                },
                ..ArchiveMember::new(
                    e.name.clone(),
                    e.uncompressed_size,
                    entry_type(e.name.ends_with('/'), None),
                )
            };
            EntryFacts::new(member, None, e.extra(bytes), 0)
        })
        .collect();
    let names: Vec<&str> = headers.entries.iter().map(|e| e.name.as_str()).collect();
    emit_walk(
        WalkInput {
            bytes,
            comment: &[],
            member_count: headers.entries.len(),
            facts,
            raw_entries: &headers.entries,
            names: &names,
            eocd: None,
        },
        values,
        metrics,
        archive_members,
    );
    if let Some((index, declared)) = headers.truncated
        && let Some(entry) = headers.entries.get(index)
    {
        values.insert_key(
            value_key!("zip.truncated_member"),
            serde_json::json!({ "path": entry.name, "declared_size": declared }),
        );
    }
}

/// `bytes` followed by a central directory rebuilt from its local headers,
/// for a ZIP with none (a split volume, a cut-off download): a reader that
/// needs the directory — to decrypt a member with a password, say — then
/// opens it. Each record takes its sizes and CRC from the local header or
/// the member's data descriptor; a member cut off by the end of the input is
/// recorded with what survives. `None` when `bytes` has a readable central
/// directory, holds no local header, or needs Zip64 to describe.
#[must_use]
pub fn with_rebuilt_directory(bytes: &[u8]) -> Option<Vec<u8>> {
    if read_raw_directory(bytes).is_some() {
        return None;
    }
    let headers = scan_local_headers(bytes, usize::from(u16::MAX));
    if headers.entries.is_empty() {
        return None;
    }
    let cd_offset = u32::try_from(bytes.len()).ok()?;
    let mut out = bytes.to_vec();
    for entry in &headers.entries {
        let at = usize::try_from(entry.header_offset).ok()?;
        let header = bytes.get(at..)?.first_chunk::<LFH_FIXED_LEN>()?;
        // The stored bytes: `entry.name` is decoded, so its length differs
        // when the stored name is not UTF-8.
        let name_len = usize::from(u16::from_le_bytes([header[26], header[27]]));
        let name = bytes
            .get(at + LFH_FIXED_LEN..at + LFH_FIXED_LEN + name_len)
            .unwrap_or(entry.name.as_bytes());
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&header[4..6]); // version made by: as needed
        out.extend_from_slice(&header[4..14]); // needed, flags, method, time, date
        out.extend_from_slice(&entry.crc32.to_le_bytes());
        out.extend_from_slice(&u32::try_from(entry.compressed_size).ok()?.to_le_bytes());
        out.extend_from_slice(&u32::try_from(entry.uncompressed_size).ok()?.to_le_bytes());
        out.extend_from_slice(&u16::try_from(name.len()).ok()?.to_le_bytes());
        out.extend_from_slice(&[0; 12]); // extra, comment, disk, attributes
        out.extend_from_slice(&u32::try_from(at).ok()?.to_le_bytes());
        out.extend_from_slice(name);
    }
    let count = u16::try_from(headers.entries.len()).ok()?.to_le_bytes();
    let cd_size = u32::try_from(out.len() - bytes.len()).ok()?;
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&count);
    out.extend_from_slice(&count);
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    Some(out)
}

#[cfg(test)]
mod tests;
