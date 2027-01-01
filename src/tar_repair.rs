//! Reads a blank tar header size field as zero.
//!
//! bsdtar and node-tar (what `npm install` unpacks with) read a size field
//! that holds no digits as 0, and old npm clients wrote directories that way.
//! The `tar` crate rejects one, and because it needs the size to find the next
//! header, a blank size ends the whole walk: an installable package would pass
//! for a plain gzip file, its manifest unread.
//!
//! [`BlankSizeRepair`] sits between the decoder and the archive. It follows the
//! archive's framing as the crate does and, in each header whose checksum is
//! valid, rewrites a blank size to octal zero. Wherever it cannot be certain
//! where the next header starts (a checksum it cannot verify, a GNU sparse
//! member, the end-of-archive block, an oversized PAX record set, a truncated
//! stream) it stops and passes the rest through, so the crate sees exactly the
//! bytes it would have seen without it.

use std::io::{self, Read};

use tar::{Archive, Header, PaxExtensions};

const BLOCK: u64 = 512;
/// Largest PAX record set followed for a size override; real ones are a few
/// hundred bytes.
const MAX_PAX: u64 = 1 << 20;

/// The tar archive in `reader`, blank size fields read as zero.
pub(crate) fn archive<R: Read>(reader: R) -> Archive<BlankSizeRepair<R>> {
    Archive::new(BlankSizeRepair {
        inner: reader,
        header: Header::new_old(),
        unserved: 0,
        data_left: 0,
        pax: None,
        pax_size: None,
        passthrough: false,
    })
}

/// A `Read` adapter that repairs blank tar size fields. See the module
/// documentation.
pub(crate) struct BlankSizeRepair<R> {
    inner: R,
    header: Header,
    /// Bytes at the end of `header` the caller has yet to be handed.
    unserved: usize,
    /// Entry bytes (data and padding) before the next header.
    data_left: u64,
    /// Records of a PAX local header being read, and the record bytes still due.
    pax: Option<(Vec<u8>, usize)>,
    /// Size override from the last PAX local header, pending its member.
    pax_size: Option<u64>,
    passthrough: bool,
}

impl<R> BlankSizeRepair<R> {
    pub(crate) fn into_inner(self) -> R {
        self.inner
    }

    /// Repair `header` and work out where the next one starts. `None` when
    /// that is uncertain, or there is no next one.
    fn inspect(&mut self) -> Option<()> {
        let header = &mut self.header;
        // Only a header intact apart from its blank size is rewritten:
        // recomputing any other checksum would launder it. The zero block that
        // ends an archive has no valid checksum either.
        let mut sealed = header.clone();
        sealed.set_cksum();
        if header.cksum().ok()? != sealed.cksum().ok()? {
            return None;
        }
        if is_blank(&header.as_old().size) {
            header.set_size(0);
            header.set_cksum();
        }
        let size = header.entry_size().ok()?;
        let kind = header.entry_type();
        let recognized = header.as_ustar().is_some() || header.as_gnu().is_some();
        let long_name = kind.is_gnu_longname() || kind.is_gnu_longlink();
        let pax = kind.is_pax_local_extensions();
        // A PAX override survives GNU long-name headers and is consumed by
        // whatever header comes next.
        let extension = long_name || pax || kind.is_pax_global_extensions();
        let size = self.pax_size.filter(|_| !extension).unwrap_or(size);
        if !(recognized && long_name) {
            self.pax_size = None;
        }
        // A sparse member may carry extension blocks the crate reads as part
        // of its header.
        if kind.is_gnu_sparse() {
            return None;
        }
        if recognized && pax && size > 0 {
            let due = usize::try_from(size).ok().filter(|_| size <= MAX_PAX)?;
            self.pax = Some((Vec::with_capacity(due), due));
        }
        self.data_left = size.checked_next_multiple_of(BLOCK)?;
        Some(())
    }

    fn capture_pax(&mut self, data: &[u8]) {
        let Some((records, due)) = &mut self.pax else {
            return;
        };
        let taken = data.get(..*due).unwrap_or(data);
        records.extend_from_slice(taken);
        *due -= taken.len();
        if *due == 0 {
            self.pax_size = pax_size(records);
            self.pax = None;
        }
    }
}

impl<R: Read> Read for BlankSizeRepair<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // At a header boundary: hold the whole block before serving any of it.
        if self.unserved == 0 && self.data_left == 0 && !self.passthrough {
            let mut block = Vec::with_capacity(512);
            let read = self.inner.by_ref().take(BLOCK).read_to_end(&mut block);
            let bytes = self.header.as_mut_bytes();
            if block.len() == bytes.len() {
                bytes.copy_from_slice(&block);
                self.passthrough = self.inspect().is_none();
            } else {
                // Cut short: serve what there is from the block's tail.
                self.passthrough = true;
                let served = bytes.len() - block.len();
                if let Some(tail) = bytes.get_mut(served..) {
                    tail.copy_from_slice(&block);
                }
            }
            self.unserved = block.len();
            read?;
        }
        if self.unserved > 0 {
            let bytes = self.header.as_bytes();
            let mut held = bytes.get(bytes.len() - self.unserved..).unwrap_or_default();
            let n = held.read(buf)?;
            self.unserved -= n;
            return Ok(n);
        }
        if self.passthrough {
            return self.inner.read(buf);
        }
        let n = self.inner.by_ref().take(self.data_left).read(buf)?;
        self.data_left -= n as u64;
        self.passthrough = n == 0;
        self.capture_pax(buf.get(..n).unwrap_or_default());
        Ok(n)
    }
}

/// A size the crate would reject for holding no digits at all. Other junk is
/// left alone: that is not what bsdtar reads as zero.
fn is_blank(field: &[u8]) -> bool {
    field
        .iter()
        .take_while(|&&b| b != 0)
        .all(u8::is_ascii_whitespace)
}

/// The `size` record of a PAX record set, as the crate looks it up: a
/// malformed record before it voids the lookup.
fn pax_size(records: &[u8]) -> Option<u64> {
    for record in PaxExtensions::new(records) {
        let record = record.ok()?;
        if record.key_bytes() == b"size" {
            return record.value().ok()?.parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests;
