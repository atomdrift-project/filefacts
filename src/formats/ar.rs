//! Unix `ar` archive indexing: static libraries (`.a`, `.lib`), and any other
//! file in the format. Members are listed with the extents they occupy, so a
//! caller can read them; nothing is decoded. A `.deb` is also an `ar`
//! archive but has its own extractor.
//!
//! Layout: the `!<arch>\n` magic, then per member a 60-byte ASCII header
//! (name, mtime, uid, gid, octal mode, decimal size, ``"`\n"``) and its data,
//! padded to an even offset. Long names come in two dialects: GNU (and MSVC)
//! keep them in a `//` member and refer to them as `/<offset>`; BSD stores
//! them after the header as `#1/<length>`, counted in the member's size.
//! The linker's symbol tables (`/`, `/SYM64/`, `__.SYMDEF`) are not members.

use serde_json::Value as JsonValue;

use super::archive_stats::{Agg, ArchiveStats, Reading, Scope, member_value};
use super::bounded::MAX_ARCHIVE_MEMBERS;
use crate::output::{
    ArchiveCompression, ArchiveMember, ArchiveOffsets, ArchiveOwnership, EntryType, Metrics, Values,
};
use crate::value_key;

pub(super) const AR_MAGIC: &[u8] = b"!<arch>\n";
const HEADER_LEN: usize = 60;
/// Most bytes a BSD name stored after its header may take.
const MAX_BSD_NAME: usize = 4096;

const AGGS: &[Agg] = &[
    Agg::MemberCount,
    Agg::FileCount,
    Agg::UncompressedSize(Scope::Files),
    Agg::ModeBits,
    Agg::MaxFilenameLength,
    Agg::HiddenFiles,
    Agg::PathTraversal(Scope::All),
    Agg::NameTricks,
    Agg::Executables,
    Agg::Scripts,
    Agg::NestedArchives,
    Agg::MisplacedExecutables,
    Agg::NoiseFiles,
    Agg::DuplicateMembers,
    Agg::MtimeRange,
];

/// Index the members of the `ar` archive `bytes`. An archive that breaks off
/// keeps the members before the break and records `ar.complete: false`.
pub(super) fn extract(
    bytes: &[u8],
    values: &mut Values,
    metrics: &mut Metrics,
    members: &mut Vec<ArchiveMember>,
) {
    if !bytes.starts_with(AR_MAGIC) {
        return;
    }
    let first = members.len();
    let complete = index(bytes, members, MAX_ARCHIVE_MEMBERS);
    values.insert_key(value_key!("ar.complete"), JsonValue::Bool(complete));
    values.insert_key(
        value_key!("archive.format.kind"),
        JsonValue::String("ar".into()),
    );
    let indexed = members.get(first..).unwrap_or_default();
    let mut stats = ArchiveStats::new(AGGS);
    for member in indexed {
        let mut reading = Reading::of(member);
        reading.file = true;
        reading.exec_mode = member
            .ownership
            .mode_octal
            .is_some_and(|mode| mode & 0o111 != 0);
        stats.observe(member, &reading);
    }
    let list = indexed
        .iter()
        .map(|m| JsonValue::Object(member_value(m)))
        .collect();
    values.insert_key(value_key!("archive.members"), JsonValue::Array(list));
    stats.emit(values, metrics);
}

/// A header field as trimmed ASCII.
fn field(header: &[u8], start: usize, len: usize) -> &str {
    header
        .get(start..start + len)
        .and_then(|f| std::str::from_utf8(f).ok())
        .map_or("", str::trim_end)
}

/// The name a GNU `/<offset>` reference resolves to in the `//` table.
fn long_name(table: &[u8], offset: usize) -> Option<String> {
    let rest = table.get(offset..)?;
    let end = rest
        .iter()
        .position(|&b| b == b'\n' || b == 0)
        .unwrap_or(rest.len());
    let name = rest.get(..end)?;
    let name = name.strip_suffix(b"/").unwrap_or(name);
    Some(String::from_utf8_lossy(name).into_owned())
}

/// Walk the members; `true` when the walk reached the end of the input.
fn index(bytes: &[u8], members: &mut Vec<ArchiveMember>, max_members: usize) -> bool {
    let mut at = AR_MAGIC.len();
    let mut long_names: &[u8] = &[];
    while at < bytes.len() {
        if members.len() >= max_members {
            return false;
        }
        let Some(header) = bytes.get(at..at + HEADER_LEN) else {
            // A lone padding byte (or newline) at the very end is not a member.
            return bytes
                .get(at..)
                .is_some_and(|r| r.iter().all(|&b| b == b'\n'));
        };
        if header.get(58..60) != Some(b"`\n") {
            return false;
        }
        let Ok(size) = field(header, 48, 10).parse::<usize>() else {
            return false;
        };
        let header_start = at;
        let mut data = at + HEADER_LEN;
        let Some(end) = data.checked_add(size).filter(|&end| end <= bytes.len()) else {
            return false;
        };
        let raw_name = field(header, 0, 16);
        let mut data_size = size;
        let name = match raw_name {
            "/" | "/SYM64/" | "__.SYMDEF" | "__.SYMDEF SORTED" | "__.SYMDEF_64" => None,
            "//" => {
                long_names = bytes.get(data..end).unwrap_or_default();
                None
            }
            _ if raw_name.starts_with("#1/") => {
                let Some(len) = raw_name[3..]
                    .trim()
                    .parse::<usize>()
                    .ok()
                    .filter(|&len| len <= size.min(MAX_BSD_NAME))
                else {
                    return false;
                };
                let stored = bytes.get(data..data + len).unwrap_or_default();
                let stored = stored.split(|&b| b == 0).next().unwrap_or_default();
                data += len;
                data_size -= len;
                // BSD keeps its symbol table under a long name too.
                let name = String::from_utf8_lossy(stored).into_owned();
                (!name.starts_with("__.SYMDEF")).then_some(name)
            }
            _ if raw_name.len() > 1
                && raw_name.starts_with('/')
                && raw_name[1..].bytes().all(|b| b.is_ascii_digit()) =>
            {
                let Some(name) = raw_name[1..]
                    .parse::<usize>()
                    .ok()
                    .and_then(|offset| long_name(long_names, offset))
                else {
                    return false;
                };
                Some(name)
            }
            _ => Some(raw_name.strip_suffix('/').unwrap_or(raw_name).to_string()),
        };
        if let Some(name) = name {
            let mode = u32::from_str_radix(field(header, 40, 8), 8).ok();
            members.push(ArchiveMember {
                mtime_unix: field(header, 16, 12).parse::<i64>().ok(),
                compression: ArchiveCompression::new(Some(data_size as u64), Some("stored".into())),
                ownership: ArchiveOwnership {
                    uid: field(header, 28, 6).parse().ok(),
                    gid: field(header, 34, 6).parse().ok(),
                    ..mode.map(ArchiveOwnership::mode).unwrap_or_default()
                },
                offsets: ArchiveOffsets {
                    header: Some(header_start as u64),
                    data: Some(data as u64),
                    ..ArchiveOffsets::default()
                },
                ..ArchiveMember::new(name, data_size as u64, EntryType::Regular)
            });
        }
        at = end + (end & 1);
    }
    true
}

#[cfg(test)]
mod tests;
