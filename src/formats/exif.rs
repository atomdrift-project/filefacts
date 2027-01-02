//! EXIF attribution shared by the JPEG and PNG extractors.
//!
//! Both formats carry the same TIFF block: JPEG in an APP1 segment after an
//! `Exif\0\0` header, PNG as the whole body of an `eXIf` chunk.

use serde_json::{Map, Value as JsonValue};

use crate::bytes::sat_usize;
use crate::formats::common::utf8_or_latin1;

/// The EXIF fields read from IFD0, the Exif sub-IFD and the thumbnail IFD.
#[derive(Default)]
pub(super) struct Exif {
    make: Option<String>,
    model: Option<String>,
    software: Option<String>,
    datetime: Option<String>,
    datetime_original: Option<String>,
    artist: Option<String>,
    copyright: Option<String>,
    description: Option<String>,
    user_comment: Option<String>,
    /// IFD0 points at a GPS IFD.
    pub(super) gps: bool,
    /// Declared size of the MakerNote.
    pub(super) maker_note_bytes: u64,
    /// Size of the embedded thumbnail, when it lies inside the block.
    pub(super) thumbnail_bytes: u64,
}

/// Which directory a walk is reading. Tags mean different things in each.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ifd {
    Root,
    Exif,
    Thumbnail,
}

/// A TIFF block and its byte order.
#[derive(Clone, Copy)]
struct Tiff<'a> {
    bytes: &'a [u8],
    little: bool,
}

impl Tiff<'_> {
    fn u16(self, at: usize) -> Option<u16> {
        let b = *self.bytes.get(at..)?.first_chunk()?;
        Some(if self.little {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    }

    fn u32(self, at: usize) -> Option<u32> {
        let b = *self.bytes.get(at..)?.first_chunk()?;
        Some(if self.little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    }
}

impl Exif {
    /// Read a TIFF block: IFD0, the Exif sub-IFD it points at, and the
    /// thumbnail IFD that follows it. A block that is not TIFF adds nothing.
    /// A file's second block overrides the fields it repeats.
    pub(super) fn read(&mut self, tiff: &[u8]) {
        let little = match tiff.first_chunk::<4>() {
            Some(b"II\x2a\0") => true,
            Some(b"MM\0\x2a") => false,
            _ => return,
        };
        let tiff = Tiff {
            bytes: tiff,
            little,
        };
        if let Some(root) = tiff.u32(4) {
            self.walk(tiff, sat_usize(root), Ifd::Root);
        }
    }

    /// The text fields that were present, keyed by their fact name.
    pub(super) fn into_fields(self) -> Map<String, JsonValue> {
        [
            ("make", self.make),
            ("model", self.model),
            ("software", self.software),
            ("datetime", self.datetime),
            ("datetime_original", self.datetime_original),
            ("artist", self.artist),
            ("copyright", self.copyright),
            ("description", self.description),
            ("user_comment", self.user_comment),
        ]
        .into_iter()
        .filter_map(|(key, value)| Some((key.to_string(), JsonValue::String(value?))))
        .collect()
    }

    /// Read one directory. Only the root follows pointers, one level deep, so
    /// a block whose directories point at each other still ends.
    fn walk(&mut self, tiff: Tiff<'_>, off: usize, ifd: Ifd) {
        let Some(count) = tiff.u16(off) else {
            return;
        };
        let mut exif_ifd = None;
        let mut thumbnail = (None, None);
        // `off` is file-controlled; an entry past the address space is past
        // the end of the block, like any other unreadable entry.
        let entry_at = |index: usize| off.checked_add(2 + index * 12);
        for index in 0..usize::from(count) {
            let Some(entry) = entry_at(index) else {
                return;
            };
            let (Some(tag), Some(kind), Some(len), Some(pointer)) = (
                tiff.u16(entry),
                tiff.u16(entry + 2),
                tiff.u32(entry + 4),
                tiff.u32(entry + 8),
            ) else {
                return;
            };
            let component = match kind {
                1 | 2 | 6 | 7 => 1,
                3 | 8 => 2,
                4 | 9 | 11 => 4,
                5 | 10 | 12 => 8,
                _ => 0,
            };
            let size = sat_usize(len).saturating_mul(component);
            // A value of four bytes or fewer sits in the entry itself.
            let start = if size <= 4 {
                entry + 8
            } else {
                sat_usize(pointer)
            };
            let data = start
                .checked_add(size)
                .and_then(|end| tiff.bytes.get(start..end));

            match (ifd, tag) {
                (Ifd::Root, 0x010E) => self.description = text(data),
                (Ifd::Root | Ifd::Exif, 0x010F) => self.make = text(data),
                (Ifd::Root | Ifd::Exif, 0x0110) => self.model = text(data),
                (Ifd::Root | Ifd::Exif, 0x0131) => self.software = text(data),
                (Ifd::Root | Ifd::Exif, 0x0132) => self.datetime = text(data),
                (Ifd::Root | Ifd::Exif, 0x013B) => self.artist = text(data),
                (Ifd::Root | Ifd::Exif, 0x8298) => self.copyright = text(data),
                (Ifd::Exif, 0x9003) => self.datetime_original = text(data),
                (Ifd::Exif, 0x9286) => self.user_comment = user_comment(data, tiff.little),
                (Ifd::Exif, 0x927C) => {
                    self.maker_note_bytes = self.maker_note_bytes.saturating_add(size as u64);
                }
                (Ifd::Root, 0x8769) => exif_ifd = Some(sat_usize(pointer)),
                (Ifd::Root, 0x8825) => self.gps = true,
                (Ifd::Thumbnail, 0x0201) => thumbnail.0 = Some(sat_usize(pointer)),
                (Ifd::Thumbnail, 0x0202) => thumbnail.1 = Some(sat_usize(pointer)),
                _ => {}
            }
        }
        match ifd {
            Ifd::Root => {
                if let Some(off) = exif_ifd {
                    self.walk(tiff, off, Ifd::Exif);
                }
                // The next directory's offset follows the last entry; zero
                // means there is none.
                if let Some(next) = entry_at(usize::from(count)).and_then(|at| tiff.u32(at))
                    && next != 0
                {
                    self.walk(tiff, sat_usize(next), Ifd::Thumbnail);
                }
            }
            Ifd::Thumbnail => {
                if let (Some(start), Some(len)) = thumbnail
                    && let Some(end) = start.checked_add(len)
                    && let Some(image) = tiff.bytes.get(start..end)
                {
                    self.thumbnail_bytes = self.thumbnail_bytes.saturating_add(image.len() as u64);
                }
            }
            Ifd::Exif => {}
        }
    }
}

/// A text field without its terminator and padding. `None` when it is blank.
fn text(data: Option<&[u8]>) -> Option<String> {
    let text = utf8_or_latin1(data?);
    let trimmed = text.trim_end_matches(|c: char| c == '\0' || c.is_whitespace());
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// UserComment opens with eight bytes naming its character code.
fn user_comment(data: Option<&[u8]>, little: bool) -> Option<String> {
    let (code, body) = data?.split_first_chunk::<8>()?;
    if code != b"UNICODE\0" {
        return text(Some(body));
    }
    let units = body.as_chunks::<2>().0.iter().map(|&pair| {
        if little {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    });
    let decoded: String = char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    text(Some(decoded.as_bytes()))
}

#[cfg(test)]
mod tests;
