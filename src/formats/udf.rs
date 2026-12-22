//! UDF (ISO/IEC 13346 + OSTA UDF) layer of an optical-disc image.
//!
//! Most `.iso` files carrying UDF are *bridge* discs: the same bytes are
//! described twice, once by an ISO 9660 tree and once by a UDF one. Windows
//! mounts the UDF view, older tooling mounts the ISO 9660 view, and nothing
//! requires the two to agree — so the UDF tree is walked independently here
//! and its file count is reported next to the ISO 9660 one. A disagreement
//! is the fact worth having; matching counts cost one cheap walk to prove.
//!
//! Large images (over 4 GiB of payload, or with files above the ISO 9660
//! 4 GiB extent ceiling) are frequently UDF-*only*. Without this walk they
//! would report an empty file list, which reads exactly like a benign empty
//! image.
//!
//! Emitted keys:
//!
//! - `iso.udf.revision` — OSTA revision from the domain identifier suffix,
//!   as a `"2.60"`-style string.
//! - `iso.udf.logical_volume_id`, `iso.udf.volume_set_id`
//! - `iso.udf.implementation_id` — the writing implementation's EntityID,
//!   the UDF equivalent of the ISO 9660 builder stamp.
//! - `iso.udf.partition_contents` — `+NSR02`/`+NSR03` (a real filesystem)
//!   vs `+CD001` (an ISO 9660 shadow partition).
//! - `iso.udf.file_count` / `iso.udf.directory_count` — from the tree walk.

use crate::metric;
use serde_json::Value as JsonValue;
use std::collections::{HashSet, VecDeque};

use crate::bytes::{sat_usize, u16_le, u32_le, u64_le};
use crate::output::{ArchiveMember, ArchiveOwnership, EntryType, Metrics, Values};
use crate::value_key;

use super::bounded::{MAX_ARCHIVE_MEMBERS, MAX_DIR_BYTES_TOTAL, MAX_DIR_EXTENT, MAX_PATH_BYTES};
use super::iso::SECTOR;

/// The sector of the first Anchor Volume Descriptor Pointer. ECMA-167
/// requires an anchor in at least two of three places: this one, the last
/// sector and the one 256 before it.
const ANCHOR_SECTOR: usize = 256;
/// Cap on descriptors read from the main volume descriptor sequence.
const MAX_VDS_DESCRIPTORS: usize = 64;
/// Cap on partition maps read from the Logical Volume Descriptor.
const MAX_PARTITION_MAPS: u32 = 8;
/// Cap on directories visited during the file-tree walk.
const MAX_DIRS: usize = 8192;
/// Cap on tree depth.
const MAX_DEPTH: u32 = 32;

/// Descriptor tag identifiers used here (ECMA-167 §3/4).
mod tag {
    pub(super) const PRIMARY_VOLUME: u16 = 1;
    pub(super) const ANCHOR: u16 = 2;
    pub(super) const IMPL_USE_VOLUME: u16 = 4;
    pub(super) const PARTITION: u16 = 5;
    pub(super) const LOGICAL_VOLUME: u16 = 6;
    pub(super) const TERMINATING: u16 = 8;
    pub(super) const FILE_SET: u16 = 256;
    pub(super) const FILE_IDENTIFIER: u16 = 257;
    pub(super) const FILE_ENTRY: u16 = 261;
    pub(super) const EXTENDED_FILE_ENTRY: u16 = 266;
}

/// What the UDF layer found, for the ISO 9660 side to reconcile against.
pub(super) struct UdfFacts {
    /// A UDF anchor and logical volume were found.
    pub(super) present: bool,
    /// Members recovered from the UDF file tree. Used when the ISO 9660
    /// tree produced none; otherwise only counted.
    pub(super) members: Vec<ArchiveMember>,
    pub(super) file_count: u64,
}

pub(super) fn extract(bytes: &[u8], values: &mut Values, metrics: &mut Metrics) -> UdfFacts {
    let mut facts = UdfFacts {
        present: false,
        members: Vec::new(),
        file_count: 0,
    };

    let Some(anchor) = find_anchor(bytes) else {
        return facts;
    };
    facts.present = true;

    let Some(mvds) = ExtentAd::parse(anchor.get(16..24)) else {
        return facts;
    };

    let mut lvd: Option<LogicalVolume> = None;
    let mut partition: Option<Partition> = None;
    let mut impl_id: Option<String> = None;
    let mut volume_set_id: Option<String> = None;

    // The volume descriptor sequence is a run of whole sectors, terminated
    // by a Terminating Descriptor or by the extent's declared length.
    let count = (sat_usize(mvds.length) / SECTOR).min(MAX_VDS_DESCRIPTORS);
    for i in 0..count {
        let Some(sector) = sector_at(bytes, sat_usize(mvds.location).saturating_add(i)) else {
            break;
        };
        let Some(id) = u16_le(sector, 0) else { break };
        match id {
            tag::TERMINATING => break,
            tag::PRIMARY_VOLUME => {
                volume_set_id = dstring(sector.get(72..200));
            }
            tag::IMPL_USE_VOLUME => {
                // The implementation-use VD names the writing tool.
                impl_id = entity_id(sector.get(52..84));
            }
            tag::PARTITION => {
                partition = Some(Partition {
                    contents: entity_id(sector.get(24..56)).unwrap_or_default(),
                    start: u32_le(sector, 188).unwrap_or(0),
                    length: u32_le(sector, 192).unwrap_or(0),
                });
            }
            tag::LOGICAL_VOLUME => {
                lvd = Some(LogicalVolume {
                    identifier: dstring(sector.get(84..212)).unwrap_or_default(),
                    block_size: u32_le(sector, 212).unwrap_or(crate::bytes::sat_u32(SECTOR)),
                    domain: entity_id(sector.get(216..248)).unwrap_or_default(),
                    revision: domain_revision(sector.get(216..248)),
                    // logical_volume_contents_use is a long_ad pointing at
                    // the File Set Descriptor.
                    file_set: LongAd::parse(sector.get(248..264)),
                    metadata: metadata_map(sector),
                });
            }
            _ => {}
        }
    }

    if let Some(lv) = &lvd {
        if !lv.identifier.is_empty() {
            values.insert_key(
                value_key!("iso.udf.logical_volume_id"),
                JsonValue::String(lv.identifier.clone()),
            );
        }
        if !lv.domain.is_empty() {
            values.insert_key(
                value_key!("iso.udf.domain"),
                JsonValue::String(lv.domain.clone()),
            );
        }
        if let Some(rev) = &lv.revision {
            values.insert_key(
                value_key!("iso.udf.revision"),
                JsonValue::String(rev.clone()),
            );
        }
        metrics.insert(
            metric!("iso.udf.logical_block_size"),
            f64::from(lv.block_size),
        );
    }
    if let Some(id) = impl_id {
        values.insert_key(
            value_key!("iso.udf.implementation_id"),
            JsonValue::String(id),
        );
    }
    if let Some(id) = volume_set_id {
        values.insert_key(value_key!("iso.udf.volume_set_id"), JsonValue::String(id));
    }
    if let Some(p) = &partition {
        values.insert_key(
            value_key!("iso.udf.partition_contents"),
            JsonValue::String(p.contents.clone()),
        );
        metrics.insert(metric!("iso.udf.partition_start_lba"), f64::from(p.start));
        metrics.insert(metric!("iso.udf.partition_sectors"), f64::from(p.length));
    }

    let (Some(lv), Some(part)) = (lvd, partition) else {
        return facts;
    };
    let Some(fsd_ad) = lv.file_set else {
        return facts;
    };

    let mut vol = Volume {
        bytes,
        partition_start: part.start,
        block_size: if lv.block_size == 0 {
            crate::bytes::sat_u32(SECTOR)
        } else {
            lv.block_size
        },
        metadata: None,
    };
    vol.metadata = lv
        .metadata
        .map(|map| (map.partition, metadata_extents(&vol, map.location)));

    // File Set Descriptor → root directory ICB.
    let Some(fsd) = vol.block(fsd_ad.location) else {
        return facts;
    };
    if u16_le(fsd, 0) != Some(tag::FILE_SET) {
        return facts;
    }
    if let Some(id) = dstring(fsd.get(304..336)) {
        values.insert_key(value_key!("iso.udf.file_set_id"), JsonValue::String(id));
    }
    let Some(root) = LongAd::parse(fsd.get(400..416)) else {
        return facts;
    };

    let mut walk = TreeWalk::new(&vol);
    walk.run(root.location);
    facts.file_count = walk.file_count;
    facts.members = walk.members;

    metrics.insert(metric!("iso.udf.file_count"), walk.file_count as f64);
    metrics.insert(metric!("iso.udf.directory_count"), walk.dir_count as f64);
    if walk.truncated {
        values.insert_key(value_key!("iso.udf.tree_truncated"), JsonValue::Bool(true));
    }
    facts
}

fn find_anchor(bytes: &[u8]) -> Option<&[u8]> {
    let last = bytes.len() / SECTOR;
    // 256 is mandatory; the tail copies are the fallback for images whose
    // head was overwritten or that were cut from a larger volume.
    let candidates = std::iter::once(ANCHOR_SECTOR)
        .chain(last.checked_sub(1))
        .chain(last.checked_sub(257));
    for sector in candidates {
        let Some(block) = sector_at(bytes, sector) else {
            continue;
        };
        if u16_le(block, 0) == Some(tag::ANCHOR) && u32_le(block, 12).map(sat_usize) == Some(sector)
        {
            return Some(block);
        }
    }
    None
}

#[inline]
fn sector_at(bytes: &[u8], sector: usize) -> Option<&[u8]> {
    let start = sector.checked_mul(SECTOR)?;
    bytes.get(start..start.checked_add(SECTOR)?)
}

struct Partition {
    contents: String,
    start: u32,
    length: u32,
}

struct LogicalVolume {
    identifier: String,
    block_size: u32,
    domain: String,
    revision: Option<String>,
    file_set: Option<LongAd>,
    metadata: Option<MetadataMap>,
}

struct ExtentAd {
    length: u32,
    location: u32,
}

impl ExtentAd {
    fn parse(raw: Option<&[u8]>) -> Option<Self> {
        let raw = raw?;
        Some(Self {
            length: u32_le(raw, 0)?,
            location: u32_le(raw, 4)?,
        })
    }
}

struct LongAd {
    location: u32,
}

impl LongAd {
    fn parse(raw: Option<&[u8]>) -> Option<Self> {
        let raw = raw?;
        let length = u32_le(raw, 0)?;
        let location = u32_le(raw, 4)?;
        // A zero-length long_ad is the "no such extent" encoding.
        (length != 0 || location != 0).then_some(Self { location })
    }
}

/// A `dstring`: fixed-width field whose last byte is the used length and
/// whose first content byte is a charset marker (8 = Latin-1, 16 = UCS-2BE).
fn dstring(raw: Option<&[u8]>) -> Option<String> {
    let raw = raw?;
    let used = usize::from(*raw.last()?);
    if used < 2 {
        return None;
    }
    let body = raw.get(1..used)?;
    let text = match raw.first() {
        Some(16) => crate::bytes::utf16_lossy(body, crate::bytes::Endian::Big),
        _ => body.iter().map(|b| char::from(*b)).collect(),
    };
    let text = text.trim_end_matches('\u{0}').trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// An `EntityID`: a flags byte, a 23-byte identifier, and an 8-byte suffix.
fn entity_id(raw: Option<&[u8]>) -> Option<String> {
    let raw = raw?;
    let id = raw.get(1..24)?;
    let text: String = id
        .iter()
        .take_while(|b| **b != 0)
        .map(|b| char::from(*b))
        .collect();
    let text = text.trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// The OSTA domain identifier's suffix carries the UDF revision as BCD in
/// its first two bytes: `0x0260` is UDF 2.60.
fn domain_revision(raw: Option<&[u8]>) -> Option<String> {
    let raw = raw?;
    let rev = u16_le(raw, 24)?;
    if rev == 0 {
        return None;
    }
    Some(format!("{}.{:02x}", rev >> 8, rev & 0xff))
}

/// The UDF 2.50 Metadata Partition map: a partition reference whose blocks
/// live inside a file of the physical partition. Windows writes the file set,
/// every file entry and every directory there.
#[derive(Clone, Copy)]
struct MetadataMap {
    /// Partition reference number that addresses the metadata partition.
    partition: u16,
    /// Physical block of the metadata file's File Entry.
    location: u32,
}

/// Find a "*UDF Metadata Partition" map in a Logical Volume Descriptor.
fn metadata_map(lvd: &[u8]) -> Option<MetadataMap> {
    let count = u32_le(lvd, 268)?.min(MAX_PARTITION_MAPS);
    let mut at = 440_usize;
    for partition in 0..count {
        let kind = *lvd.get(at)?;
        let len = usize::from(*lvd.get(at + 1)?);
        if len == 0 {
            return None;
        }
        if kind == 2 && lvd.get(at + 5..at + 28) == Some(b"*UDF Metadata Partition") {
            return Some(MetadataMap {
                partition: u16::try_from(partition).ok()?,
                location: u32_le(lvd, at + 40)?,
            });
        }
        at = at.checked_add(len)?;
    }
    None
}

/// A run of the metadata file's blocks.
struct MetadataExtent {
    /// The file's own number for the first block.
    logical: u64,
    /// The physical block it lies at.
    physical: u32,
    blocks: u32,
}

/// The metadata file's extents, in order.
fn metadata_extents(vol: &Volume<'_>, location: u32) -> Vec<MetadataExtent> {
    let Some(block) = vol.physical(location) else {
        return Vec::new();
    };
    let extended = match u16_le(block, 0) {
        Some(tag::FILE_ENTRY) => false,
        Some(tag::EXTENDED_FILE_ENTRY) => true,
        _ => return Vec::new(),
    };
    let ea_off = if extended { 208 } else { 168 };
    let (Some(l_ea), Some(l_ad)) = (u32_le(block, ea_off), u32_le(block, ea_off + 4)) else {
        return Vec::new();
    };
    let Some(ads) = (ea_off + 8)
        .checked_add(sat_usize(l_ea))
        .and_then(|start| block.get(start..start.checked_add(sat_usize(l_ad))?))
    else {
        return Vec::new();
    };
    // short_ad: length (high two bits are the extent type), then position.
    ads.as_chunks::<8>()
        .0
        .iter()
        .filter_map(|ad| Some((u32_le(ad, 4)?, u32_le(ad, 0)? & 0x3FFF_FFFF)))
        .take_while(|&(_, len)| len > 0)
        .scan(0u64, |next, (physical, len)| {
            let blocks = len.div_ceil(vol.block_size);
            let logical = *next;
            *next += u64::from(blocks);
            Some(MetadataExtent {
                logical,
                physical,
                blocks,
            })
        })
        .collect()
}

/// Partition-relative addressing. UDF allocation descriptors are logical
/// block numbers within a partition, not absolute sectors.
struct Volume<'a> {
    bytes: &'a [u8],
    partition_start: u32,
    block_size: u32,
    /// The metadata partition's reference number and extents, when mapped.
    metadata: Option<(u16, Vec<MetadataExtent>)>,
}

impl<'a> Volume<'a> {
    /// The physical-partition block holding `block` of partition `reference`.
    /// `None` (a short_ad, or an ICB) means the partition of the entries and
    /// directories, which is the metadata partition when one is mapped.
    fn resolve(&self, reference: Option<u16>, block: u32) -> Option<u32> {
        let Some((partition, extents)) = &self.metadata else {
            return Some(block);
        };
        if reference.is_some_and(|r| r != *partition) {
            return Some(block);
        }
        // Asked for every entry and directory, so the extents, of which a
        // file may declare thousands, are searched rather than walked.
        let extent = extents
            .partition_point(|extent| extent.logical <= u64::from(block))
            .checked_sub(1)
            .and_then(|i| extents.get(i))?;
        let within = u32::try_from(u64::from(block) - extent.logical).ok()?;
        (within < extent.blocks)
            .then(|| extent.physical.checked_add(within))
            .flatten()
    }

    /// Where physical-partition block `block` starts in the image.
    fn physical_offset(&self, block: u32) -> Option<u64> {
        (u64::from(self.partition_start) + u64::from(block)).checked_mul(u64::from(self.block_size))
    }

    fn physical(&self, block: u32) -> Option<&'a [u8]> {
        let start = usize::try_from(self.physical_offset(block)?).ok()?;
        let len = sat_usize(self.block_size);
        self.bytes.get(start..start.checked_add(len)?)
    }

    /// Where logical block `block` starts in the image; `None` past `u64`.
    fn byte_offset(&self, reference: Option<u16>, block: u32) -> Option<u64> {
        self.physical_offset(self.resolve(reference, block)?)
    }

    fn block(&self, block: u32) -> Option<&'a [u8]> {
        self.physical(self.resolve(None, block)?)
    }

    fn range(&self, reference: Option<u16>, block: u32, len: usize) -> Option<&'a [u8]> {
        let start = usize::try_from(self.byte_offset(reference, block)?).ok()?;
        let end = start.checked_add(len.min(MAX_DIR_EXTENT))?;
        self.bytes.get(start..end.min(self.bytes.len()))
    }
}

/// A parsed File Entry / Extended File Entry.
struct FileEntry {
    file_type: u8,
    info_length: u64,
    permissions: u32,
    mtime_unix: Option<i64>,
    /// First data extent as (length, block, partition), when the file's bytes
    /// are one contiguous run outside the entry itself. A short_ad names no
    /// partition: it shares the entry's.
    first_extent: Option<(u32, u32, Option<u16>)>,
    /// Data stored inline in the entry (AD type 3).
    embedded: bool,
}

fn parse_file_entry(block: &[u8]) -> Option<FileEntry> {
    let tag_id = u16_le(block, 0)?;
    let extended = match tag_id {
        tag::FILE_ENTRY => false,
        tag::EXTENDED_FILE_ENTRY => true,
        _ => return None,
    };
    // ICB tag sits at +16; its flags' low three bits select the
    // allocation-descriptor form used at the end of the entry.
    let icb_flags = u16_le(block, 16 + 18)?;
    let ad_type = icb_flags & 0x07;
    let file_type = *block.get(16 + 11)?;
    let permissions = u32_le(block, 40)?;
    // Extended File Entries insert creation time plus two reserved
    // 8-byte fields ahead of the tail, shifting everything after +176.
    let (info_off, ea_off) = if extended { (56, 208) } else { (56, 168) };
    let info_length = u64_le(block, info_off)?;
    let mtime_unix = timestamp(block.get(if extended { 96 } else { 84 }..));
    let l_ea = sat_usize(u32_le(block, ea_off)?);
    let l_ad = sat_usize(u32_le(block, ea_off + 4)?);
    let ad_start = (ea_off + 8).checked_add(l_ea)?;

    let embedded = ad_type == 3;
    let first_extent = if embedded {
        None
    } else {
        let ads = block.get(ad_start..ad_start.checked_add(l_ad)?)?;
        match ad_type {
            // short_ad (length u32, position u32) and long_ad (length u32,
            // block u32, partition u16, impl [6]) both open with the length,
            // whose high 2 bits are the extent type, then the block.
            0 | 1 => Some((
                u32_le(ads, 0)? & 0x3FFF_FFFF,
                u32_le(ads, 4)?,
                if ad_type == 1 { u16_le(ads, 8) } else { None },
            )),
            _ => None,
        }
    };
    Some(FileEntry {
        file_type,
        info_length,
        permissions,
        mtime_unix,
        first_extent,
        embedded,
    })
}

/// ECMA-167 timestamp: type/timezone u16, year i16, then byte fields.
fn timestamp(raw: Option<&[u8]>) -> Option<i64> {
    let raw = raw?;
    let b = raw.first_chunk::<12>()?;
    let year = i16::from_le_bytes([b[2], b[3]]);
    if !(1900..=2999).contains(&year) {
        return None;
    }
    let days = crate::time::days_from_civil(i32::from(year), u32::from(b[4]), u32::from(b[5]))?;
    Some(days * 86_400 + i64::from(b[6]) * 3600 + i64::from(b[7]) * 60 + i64::from(b[8]))
}

struct TreeWalk<'a, 'v> {
    vol: &'v Volume<'a>,
    members: Vec<ArchiveMember>,
    visited: HashSet<u32>,
    file_count: u64,
    dir_count: u64,
    /// Child directories queued: the work the dedup-at-queue bounds.
    dirs_queued: usize,
    /// Directory-extent bytes the rest of the walk may still parse.
    dir_budget: usize,
    /// Path bytes the rest of the walk may still build.
    path_budget: usize,
    truncated: bool,
}

impl<'a, 'v> TreeWalk<'a, 'v> {
    fn new(vol: &'v Volume<'a>) -> Self {
        Self {
            vol,
            members: Vec::new(),
            visited: HashSet::new(),
            file_count: 0,
            dir_count: 0,
            dirs_queued: 0,
            dir_budget: MAX_DIR_BYTES_TOTAL,
            path_budget: MAX_PATH_BYTES,
            truncated: false,
        }
    }

    /// `prefix/name`, charged against the path budget. `None` once the
    /// budget is spent: every member below a deep chain repeats its
    /// ancestors' names, so the paths, not the names, are what grow.
    fn path(&mut self, prefix: &str, name: &str) -> Option<String> {
        let len = prefix.len() + usize::from(!prefix.is_empty()) + name.len();
        let Some(left) = self.path_budget.checked_sub(len) else {
            self.path_budget = 0;
            self.truncated = true;
            return None;
        };
        self.path_budget = left;
        Some(if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        })
    }

    fn run(&mut self, root_icb: u32) {
        // A child directory is checked against `visited` and the caps when
        // it is queued, not when it is popped, so the queue never outgrows
        // `MAX_DIRS`: checked late, each of `MAX_DIRS` directories whose
        // identifiers all name directories would queue every one of them.
        self.visited.insert(root_icb);
        let mut queue = VecDeque::from([(root_icb, String::new(), 0_u32)]);
        while let Some((icb, prefix, depth)) = queue.pop_front() {
            if self.members.len() >= MAX_ARCHIVE_MEMBERS {
                self.truncated = true;
                return;
            }
            self.dir_count += 1;

            let Some(block) = self.vol.block(icb) else {
                continue;
            };
            let Some(entry) = parse_file_entry(block) else {
                continue;
            };
            // Directory contents live either inline in the entry (AD type 3)
            // or in the entry's first extent. Both borrow the image, not
            // the walk, so neither needs copying out.
            let data = if entry.embedded {
                let l_ea = sat_usize(u32_le(block, 168).unwrap_or(0));
                176_usize.checked_add(l_ea).and_then(|at| block.get(at..))
            } else {
                entry
                    .first_extent
                    .and_then(|(len, blk, part)| self.vol.range(part, blk, sat_usize(len)))
            };
            let Some(data) = data else { continue };
            let Some(left) = self.dir_budget.checked_sub(data.len()) else {
                self.truncated = true;
                return;
            };
            self.dir_budget = left;
            for (name, child_icb, is_dir) in parse_fids(data) {
                if is_dir {
                    if self.visited.contains(&child_icb) {
                        continue;
                    }
                    if depth >= MAX_DEPTH || self.visited.len() >= MAX_DIRS {
                        self.truncated = true;
                        continue;
                    }
                    let Some(path) = self.path(&prefix, &name) else {
                        return;
                    };
                    self.visited.insert(child_icb);
                    self.dirs_queued += 1;
                    queue.push_back((child_icb, path, depth + 1));
                    continue;
                }
                let Some(path) = self.path(&prefix, &name) else {
                    return;
                };
                self.emit_file(path, child_icb);
                if self.members.len() >= MAX_ARCHIVE_MEMBERS {
                    self.truncated = true;
                    return;
                }
            }
        }
    }

    fn emit_file(&mut self, path: String, icb: u32) {
        let Some(block) = self.vol.block(icb) else {
            return;
        };
        let Some(entry) = parse_file_entry(block) else {
            return;
        };
        self.file_count += 1;
        let offset = entry
            .first_extent
            .filter(|_| !entry.embedded)
            .and_then(|(_, blk, part)| self.vol.byte_offset(part, blk));
        let entry_type = match entry.file_type {
            4 => EntryType::Directory,
            12 => EntryType::Symlink,
            _ => EntryType::Regular,
        };
        let mut member = ArchiveMember {
            mtime_unix: entry.mtime_unix,
            ownership: ArchiveOwnership::mode(udf_permissions_to_mode(entry.permissions)),
            ..ArchiveMember::new(path, entry.info_length, entry_type)
        };
        member.offsets.data = offset.filter(|_| entry.info_length > 0);
        self.members.push(member);
    }
}

/// UDF stores permissions in 5-bit groups (delete/attrib/execute/write/read)
/// for other/group/owner. Fold them into the POSIX bits a consumer expects.
fn udf_permissions_to_mode(perms: u32) -> u32 {
    let map = |bits: u32| {
        u32::from(bits & 0x04 != 0) << 2
            | u32::from(bits & 0x02 != 0) << 1
            | u32::from(bits & 0x01 != 0)
    };
    // other = bits 0..4, group = 5..9, owner = 10..14
    (map((perms >> 10) & 0x1F) << 6) | (map((perms >> 5) & 0x1F) << 3) | map(perms & 0x1F)
}

/// Parse a directory's File Identifier Descriptors.
fn parse_fids(data: &[u8]) -> Vec<(String, u32, bool)> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    while pos + 38 <= data.len() && out.len() < MAX_ARCHIVE_MEMBERS {
        let Some(rec) = data.get(pos..) else { break };
        if u16_le(rec, 0) != Some(tag::FILE_IDENTIFIER) {
            break;
        }
        let characteristics = rec.get(18).copied().unwrap_or(0);
        let l_fi = usize::from(rec.get(19).copied().unwrap_or(0));
        // The ICB is a long_ad at +20: extent length first, then block number.
        let icb_block = u32_le(rec, 24).unwrap_or(0);
        let l_iu = usize::from(u16_le(rec, 36).unwrap_or(0));
        let name_off = 38 + l_iu;
        let total = name_off + l_fi;
        // Records are padded to a 4-byte boundary.
        let padded = total.div_ceil(4) * 4;
        if padded == 0 || pos.checked_add(padded).is_none() {
            break;
        }
        // Bit 3 marks the parent ("..") entry, which has no name.
        if characteristics & 0x08 == 0 && l_fi > 0 {
            if let Some(raw) = rec.get(name_off..total) {
                let name = decode_d_characters(raw);
                // Bit 2 = deleted, bit 0 = hidden. Deleted entries still
                // point at live bytes; keep them, they are evidence.
                if !name.is_empty() {
                    out.push((name, icb_block, characteristics & 0x02 != 0));
                }
            }
        }
        pos += padded;
    }
    out
}

/// A UDF file identifier: first byte is the compression id (8 = Latin-1,
/// 16 = UCS-2BE), the rest is the name.
fn decode_d_characters(raw: &[u8]) -> String {
    match raw.first() {
        Some(16) => {
            crate::bytes::utf16_lossy(raw.get(1..).unwrap_or_default(), crate::bytes::Endian::Big)
        }
        Some(8) => raw
            .get(1..)
            .unwrap_or_default()
            .iter()
            .map(|b| char::from(*b))
            .collect(),
        _ => String::new(),
    }
    .replace(['/', '\u{0}'], "_")
}

#[cfg(test)]
mod tests;
