//! One inflation of a compressed tar, shared with the caller that walks it.
//!
//! Listing a `.tar.xz` inflates all of it, and a caller that unpacks the same
//! file inflates all of it again. A 34 MB one of 105 MB was inflated three
//! times in its scan, 0.6 s of a core each: by the caller's walk, by the
//! member listing here, and (its first 16 MiB) by the source probe. A caller
//! that is inflating the file anyway offers the bytes as it makes them
//! ([`crate::ParsedFile::inflating`]), and the extraction reads those in
//! place of its own decoder's.
//!
//! What the extraction reports must not depend on who inflated the file, so
//! the shared bytes only ever stand in for the front of what the decoder here
//! yields. The caller says where its stream stops being that (a second
//! stream, a decoder that needs more memory than this one is allowed, an
//! error, a walk that stopped reading), and the reader goes on from there
//! with the decoder it would have used alone.

use std::io::{self, Read};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

/// How a shared inflation ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum End {
    /// The stream ended here, as the decoder here would end it.
    Whole,
    /// No more is coming: the rest is the reader's own to inflate.
    Cut,
}

#[derive(Default)]
struct State {
    bytes: Vec<u8>,
    end: Option<End>,
    // Nobody will read these bytes (the extraction is over, or was answered
    // from the cache): none are kept.
    unread: bool,
}

/// The front of a file's inflated bytes, written by one thread while others
/// read it.
#[derive(Default)]
pub(crate) struct Shared {
    state: Mutex<State>,
    grew: Condvar,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn end(&self, end: End) {
        let mut state = self.state();
        state.end.get_or_insert(end);
        drop(state);
        self.grew.notify_all();
    }

    /// Drop the bytes and keep no more of them: their readers are done.
    pub(crate) fn release(&self) {
        let mut state = self.state();
        state.unread = true;
        state.bytes = Vec::new();
    }

    /// These bytes from their start, followed by what `alone` yields past
    /// them where they are cut short. `alone` is the decoder the reader
    /// would have used without them.
    pub(crate) fn reader<'a>(
        &'a self,
        alone: impl FnOnce() -> Box<dyn Read + 'a> + 'a,
    ) -> impl Read + 'a {
        Reader {
            shared: self,
            at: 0,
            alone: Some(alone),
            own: None,
        }
    }
}

/// The writing end of a shared inflation (see [`crate::ParsedFile::inflating`]).
/// Dropped before [`Self::whole`], it leaves the rest to the reader.
pub struct Inflating(Arc<Shared>);

impl Inflating {
    /// Inflated bytes kept for the extraction, which reads no further into
    /// a compressed tar than this. A longer stream is cut here.
    pub const LIMIT: usize = 128 << 20;

    /// The memory an xz stream may need of the decoder here, as liblzma
    /// counts it for its `memlimit`. A stream that needs more is refused by
    /// the extraction, so its bytes are not to be shared past that point.
    pub const XZ_MEMORY: u64 = crate::formats::bounded::XZ_MEMORY;

    pub(crate) fn new(shared: Arc<Shared>) -> Self {
        Self(shared)
    }

    /// Add the next bytes of the stream.
    pub fn push(&mut self, bytes: &[u8]) {
        let mut state = self.0.state();
        if state.unread || state.end.is_some() {
            return;
        }
        let room = Self::LIMIT.saturating_sub(state.bytes.len());
        match bytes.get(..room) {
            // More than is kept: the reader stops at the limit too.
            Some(fits) if fits.len() < bytes.len() => {
                state.bytes.extend_from_slice(fits);
                state.end = Some(End::Cut);
            }
            _ => state.bytes.extend_from_slice(bytes),
        }
        drop(state);
        self.0.grew.notify_all();
    }

    /// The stream ended cleanly at the file's last byte: what was pushed is
    /// all the decoder here would yield.
    pub fn whole(self) {
        self.0.end(End::Whole);
    }
}

impl Drop for Inflating {
    fn drop(&mut self) {
        self.0.end(End::Cut);
    }
}

struct Reader<'a, D> {
    shared: &'a Shared,
    at: usize,
    alone: Option<D>,
    own: Option<Box<dyn Read + 'a>>,
}

impl<'a, D: FnOnce() -> Box<dyn Read + 'a>> Read for Reader<'a, D> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(own) = &mut self.own {
            return own.read(buf);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let mut state = self.shared.state();
        loop {
            if let Some(rest) = state.bytes.get(self.at..).filter(|rest| !rest.is_empty()) {
                let n = rest.len().min(buf.len());
                for (to, from) in buf.iter_mut().zip(rest) {
                    *to = *from;
                }
                self.at += n;
                return Ok(n);
            }
            match state.end {
                Some(End::Whole) => return Ok(0),
                Some(End::Cut) => break,
                None => {
                    state = self
                        .shared
                        .grew
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            }
        }
        drop(state);
        // Cut short: inflate past what was read, and go on alone.
        let Some(alone) = self.alone.take() else {
            return Ok(0);
        };
        let mut own = alone();
        let past = u64::try_from(self.at).unwrap_or(u64::MAX);
        io::copy(&mut own.by_ref().take(past), &mut io::sink())?;
        let read = own.read(buf);
        self.own = Some(own);
        read
    }
}

/// Whether a caller may offer a file's inflation, has, or no longer can.
#[derive(Default)]
enum Offer {
    /// Not offered, and the extraction has not begun.
    #[default]
    Open,
    /// Offered: the extraction reads it.
    Made(Arc<Shared>),
    /// The extraction began without one, or is over.
    Closed,
}

/// The inflation a caller offered a file's extraction, if any.
#[derive(Default)]
pub(crate) struct Offered(Mutex<Offer>);

impl Offered {
    fn offer(&self) -> MutexGuard<'_, Offer> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Offer an inflation; `None` once the extraction began or one was
    /// offered.
    pub(crate) fn make(&self) -> Option<Inflating> {
        let mut offer = self.offer();
        if !matches!(*offer, Offer::Open) {
            return None;
        }
        let shared = Arc::new(Shared::default());
        *offer = Offer::Made(Arc::clone(&shared));
        Some(Inflating::new(shared))
    }

    /// The inflation offered, for the extraction that begins now: none can
    /// be offered after.
    pub(crate) fn begin(&self) -> Option<Arc<Shared>> {
        let mut offer = self.offer();
        match &*offer {
            Offer::Made(shared) => Some(Arc::clone(shared)),
            Offer::Open => {
                *offer = Offer::Closed;
                None
            }
            Offer::Closed => None,
        }
    }

    /// The extraction is over: what was offered is read no more.
    pub(crate) fn close(&self) {
        if let Offer::Made(shared) = std::mem::replace(&mut *self.offer(), Offer::Closed) {
            shared.release();
        }
    }
}

#[cfg(test)]
mod tests;
