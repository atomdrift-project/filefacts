#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;

fn read_all(mut reader: impl Read) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.read_to_end(&mut out).map(|_| out)
}

fn offered() -> (Offered, Inflating, Arc<Shared>) {
    let offered = Offered::default();
    let writer = offered.make().unwrap();
    let shared = offered.begin().unwrap();
    (offered, writer, shared)
}

/// The reader never asks its own decoder for a stream shared whole.
#[test]
fn a_whole_stream_is_read_without_the_readers_own_decoder() {
    let (_offered, mut writer, shared) = offered();
    writer.push(b"abc");
    writer.push(b"def");
    writer.whole();
    let alone = || -> Box<dyn Read> { unreachable!("the stream was shared whole") };
    assert_eq!(read_all(shared.reader(alone)).unwrap(), b"abcdef");
    // And again from the start, for the next reader.
    let alone = || -> Box<dyn Read> { unreachable!("the stream was shared whole") };
    assert_eq!(read_all(shared.reader(alone)).unwrap(), b"abcdef");
}

/// A reader waits for bytes that are still being made.
#[test]
fn a_reader_follows_a_stream_as_it_is_written() {
    let (_offered, mut writer, shared) = offered();
    std::thread::scope(|scope| {
        let reading =
            scope.spawn(|| read_all(shared.reader(|| -> Box<dyn Read> { Box::new(io::empty()) })));
        for piece in [&b"one "[..], b"two ", b"three"] {
            std::thread::yield_now();
            writer.push(piece);
        }
        writer.whole();
        assert_eq!(reading.join().unwrap().unwrap(), b"one two three");
    });
}

/// A stream cut short is continued by the reader's own decoder, from where
/// the shared bytes stopped: its bytes before that are not read twice.
#[test]
fn a_cut_stream_goes_on_with_the_readers_own_decoder() {
    let whole = b"0123456789".to_vec();
    for cut in [0, 4, 10] {
        let (_offered, mut writer, shared) = offered();
        writer.push(&whole[..cut]);
        drop(writer);
        let alone = || -> Box<dyn Read + '_> { Box::new(&whole[..]) };
        assert_eq!(
            read_all(shared.reader(alone)).unwrap(),
            whole,
            "cut at {cut}"
        );
    }
}

/// The reader's own decoder fails as it would have alone.
#[test]
fn an_error_past_the_cut_is_the_readers_own() {
    struct Fails;
    impl Read for Fails {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("corrupt"))
        }
    }
    let (_offered, mut writer, shared) = offered();
    writer.push(b"abc");
    drop(writer);
    let front = &b"abc"[..];
    let alone = || -> Box<dyn Read + '_> { Box::new(front.chain(Fails)) };
    let mut reader = shared.reader(alone);
    let mut got = [0; 3];
    reader.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"abc");
    assert_eq!(reader.read(&mut got).unwrap_err().to_string(), "corrupt");
}

/// No more than the extraction reads is kept, and a longer stream is cut
/// there for the reader to continue.
#[test]
fn bytes_past_the_limit_are_not_kept() {
    let (_offered, mut writer, shared) = offered();
    let piece = vec![7u8; 1 << 20];
    for _ in 0..(Inflating::LIMIT >> 20) + 2 {
        writer.push(&piece);
    }
    writer.whole();
    let state = shared.state();
    assert_eq!(state.bytes.len(), Inflating::LIMIT);
    assert_eq!(state.end, Some(End::Cut));
}

/// An offer is taken once, and none is taken after the extraction began or
/// ended; bytes nobody will read are not kept.
#[test]
fn an_offer_is_made_once_and_only_before_the_extraction() {
    let offered_once = Offered::default();
    let mut writer = offered_once.make().unwrap();
    assert!(offered_once.make().is_none());
    writer.push(b"abc");
    offered_once.close();
    writer.push(b"def");
    assert!(offered_once.begin().is_none());
    assert!(offered_once.make().is_none());

    let begun = Offered::default();
    assert!(begun.begin().is_none());
    assert!(begun.make().is_none());

    let (offer, mut writer, shared) = offered();
    writer.push(b"abc");
    offer.close();
    writer.push(b"def");
    assert!(shared.state().bytes.is_empty());
}

/// A two-member `.tar.xz`, a source release with an autoconf identity, and
/// the tar it inflates to.
fn tar_xz() -> (Vec<u8>, Vec<u8>) {
    use std::io::Write;
    let filler = vec![b'x'; 70_000];
    let mut builder = tar::Builder::new(Vec::new());
    for (path, body) in [
        (
            "wget-1.21.4/configure.ac",
            &b"AC_INIT([wget], [1.21.4])\n"[..],
        ),
        ("wget-1.21.4/src/main.c", filler.as_slice()),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, path, body).unwrap();
    }
    let tar = builder.into_inner().unwrap();
    let mut xz =
        lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(1)).unwrap();
    xz.write_all(&tar).unwrap();
    (xz.finish().unwrap(), tar)
}

/// What a `.tar.xz`'s extraction reports with `share` writing its inflation.
fn reported(xz: &[u8], share: impl FnOnce(Option<Inflating>)) -> (String, usize, usize) {
    let parsed = crate::OpenOptions::new()
        .cache(false)
        .path(std::path::Path::new("wget-1.21.4.tar.xz"))
        .open(xz);
    assert_eq!(parsed.fileid().file_type(), crate::FileType::TarXz);
    share(parsed.inflating());
    (
        serde_json::to_string(parsed.values()).unwrap(),
        parsed.archive_members().len(),
        parsed.errors().len(),
    )
}

/// The extraction reports the same whoever inflated the file: itself, a
/// caller that shared all of it, one that stopped part way, one that never
/// began, and one whose bytes arrive while the extraction reads.
#[test]
fn an_extraction_reports_the_same_whoever_inflates() {
    let (xz, tar) = tar_xz();
    let alone = reported(&xz, drop);
    assert_eq!(alone.1, 2, "{alone:?}");
    assert!(alone.0.contains("wget"), "{alone:?}");

    let whole = reported(&xz, |sharing| {
        let mut sharing = sharing.unwrap();
        sharing.push(&tar);
        sharing.whole();
    });
    assert_eq!(whole, alone);

    for cut in [0, 700, tar.len()] {
        let part = reported(&xz, |sharing| sharing.unwrap().push(&tar[..cut]));
        assert_eq!(part, alone, "cut at {cut}");
    }

    std::thread::scope(|scope| {
        let beside = reported(&xz, |sharing| {
            let mut sharing = sharing.unwrap();
            let tar = &tar;
            scope.spawn(move || {
                for piece in tar.chunks(4096) {
                    sharing.push(piece);
                }
                sharing.whole();
            });
        });
        assert_eq!(beside, alone);
    });
}

/// A file's inflation is offered before its extraction, once, and only for
/// a `.tar.xz`.
#[test]
fn only_an_unread_tar_xz_is_offered() {
    let (xz, _) = tar_xz();
    let name = std::path::Path::new("wget-1.21.4.tar.xz");
    let parsed = crate::OpenOptions::new().cache(false).path(name).open(&xz);
    assert!(parsed.inflating().is_some());
    assert!(parsed.inflating().is_none());

    let parsed = crate::OpenOptions::new().cache(false).path(name).open(&xz);
    let _ = parsed.values();
    assert!(parsed.inflating().is_none());

    let parsed = crate::OpenOptions::new().cache(false).open(b"#!/bin/sh\n");
    assert!(parsed.inflating().is_none());
}

/// As much is kept as the member listing reads, and no more.
#[test]
fn the_limit_is_the_listings_inflate_budget() {
    assert_eq!(
        u64::try_from(Inflating::LIMIT).unwrap(),
        crate::formats::bounded::MAX_TARGZ_SEARCH
    );
}
