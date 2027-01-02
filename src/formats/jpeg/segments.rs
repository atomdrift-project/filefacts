//! The JPEG marker segment stream.

use std::ops::Range;

/// Start-of-scan marker: its segment is followed by entropy-coded data.
pub(super) const SOS: u8 = 0xDA;
/// End-of-image marker.
pub(super) const EOI: u8 = 0xD9;

/// Why the stream could not be read past a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    /// The declared length is shorter than the length field itself.
    ShortLength,
    /// The segment runs past the end of the file.
    Truncated,
}

/// One marker and the bytes that belong to it.
#[derive(Debug)]
pub(super) struct Segment<'a> {
    pub(super) marker: u8,
    /// Bytes between the previous segment and this one that belong to
    /// neither. Decoders skip them.
    pub(super) gap: Range<usize>,
    /// Offset of the 0xFF that introduces the marker.
    pub(super) start: usize,
    /// The payload after the length field; empty for a standalone marker.
    pub(super) body: &'a [u8],
    /// Offset after the payload, and after a scan's entropy-coded data.
    pub(super) end: usize,
    /// Length of the entropy-coded data that follows a start of scan.
    pub(super) scan_len: usize,
    /// Set on the last segment of a stream that broke off.
    pub(super) fault: Option<Fault>,
}

/// Iterates over the segments from `pos` up to and including the first end of
/// image, a fault, or the end of the file. Single pass: every byte is looked
/// at a constant number of times.
pub(super) struct Segments<'a> {
    bytes: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> Segments<'a> {
    pub(super) fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self {
            bytes,
            pos,
            done: false,
        }
    }

    /// Where the walk stands: nothing before this offset is read again.
    pub(super) fn position(&self) -> usize {
        self.pos
    }

    /// The offset after the entropy-coded data starting at `pos`. Stuffed
    /// bytes and restart markers stay inside the scan: returning to segment
    /// parsing at a restart loses that context and can misread a later FF 00
    /// as a segment header.
    fn scan_end(&self, mut pos: usize) -> usize {
        while let Some(found) = self
            .bytes
            .get(pos..)
            .and_then(|rest| memchr::memchr(0xFF, rest))
        {
            pos += found;
            match self.bytes.get(pos + 1) {
                Some(0x00 | 0xD0..=0xD7) => pos += 2,
                // A fill byte: the next 0xFF may open the marker.
                Some(0xFF) => pos += 1,
                Some(_) => return pos,
                None => break,
            }
        }
        self.bytes.len()
    }
}

impl<'a> Iterator for Segments<'a> {
    type Item = Segment<'a>;

    fn next(&mut self) -> Option<Segment<'a>> {
        if self.done {
            return None;
        }
        let gap_start = self.pos;
        let prefix = gap_start + memchr::memchr(0xFF, self.bytes.get(gap_start..)?)?;
        let fill = self
            .bytes
            .get(prefix..)?
            .iter()
            .take_while(|&&b| b == 0xFF)
            .count();
        let at = prefix + fill;
        self.pos = at;
        let &marker = self.bytes.get(at)?;
        self.pos = at + 1;
        let mut segment = Segment {
            marker,
            gap: gap_start..prefix,
            start: at - 1,
            body: &[],
            end: self.pos,
            scan_len: 0,
            fault: None,
        };
        // SOI, EOI, RSTn and TEM stand alone: no length, no body.
        if matches!(marker, 0xD0..=EOI | 0x01) {
            self.done = marker == EOI;
            return Some(segment);
        }
        let Some(&len) = self
            .bytes
            .get(self.pos..)
            .and_then(<[u8]>::first_chunk::<2>)
        else {
            segment.fault = Some(Fault::Truncated);
            self.done = true;
            return Some(segment);
        };
        let body_start = self.pos + 2;
        let body_end = self.pos + usize::from(u16::from_be_bytes(len));
        if body_end < body_start {
            segment.fault = Some(Fault::ShortLength);
            self.done = true;
            return Some(segment);
        }
        let Some(body) = self.bytes.get(body_start..body_end) else {
            segment.fault = Some(Fault::Truncated);
            self.done = true;
            return Some(segment);
        };
        segment.body = body;
        segment.end = body_end;
        if marker == SOS {
            segment.end = self.scan_end(body_end);
            segment.scan_len = segment.end - body_end;
        }
        self.pos = segment.end;
        Some(segment)
    }
}
