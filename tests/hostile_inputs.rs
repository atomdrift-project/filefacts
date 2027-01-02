//! Hostile-input regressions.
//!
//! Each case builds a known-bad input in memory, opens it, and touches every
//! view. To pass, the case must finish on a 2 MiB host worker thread within a
//! CPU-time budget and a peak-RSS cap.
//!
//! A stack overflow or an allocation failure aborts the process, which no
//! `catch_unwind` can stop. So every case runs in a child copy of this test
//! binary (re-invoked with [`CHILD_ENV`] set), while the parent enforces the
//! budget and the memory cap and reports how the child died. One abort then
//! fails one test instead of taking the whole harness down with it.
//!
//! The budget is the CPU time the child used, not the wall-clock time it
//! took: a loaded machine stretches the second but barely the first, and
//! the regressions these cases guard against — quadratic walks, unbounded
//! recursion — show up in both. Children run one at a time, so each one's
//! CPU time can be read from the parent's `RUSAGE_CHILDREN`; a wall-clock
//! limit several times the budget only stops a hang. Where the OS has no
//! `getrusage` the wall-clock limit is all there is.
//!
//! Run with `cargo test --release --test hostile_inputs`. The heavier cases
//! are ignored in debug builds, where unoptimised parsing makes their
//! budgets meaningless.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_lossless,
    clippy::float_cmp,
    reason = "fixtures build binary layouts from literals and compare exact expected values"
)]

mod common;

use std::hint::black_box;
use std::io::{Cursor, Read, Write};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use common::iso::{SECTOR, both16, both32, dir_record, put};
use common::{open_named, options, touch_all};
use filefacts::FileId;

/// Set in the child process: run the case body instead of supervising it.
const CHILD_ENV: &str = "FILEFACTS_HOSTILE_CHILD";

/// The stack of a host worker thread: 2 MiB, the default for spawned threads
/// in Rust and in common thread pools.
const WORKER_STACK: usize = 2 << 20;

/// Peak resident set allowed for one case, in KiB, unless the case sets its own.
const DEFAULT_RSS_CAP_KIB: u64 = 1 << 20;

/// How many times its CPU budget a case may run for, in wall-clock time,
/// before it is killed as hung.
const HANG_FACTOR: u32 = 6;

/// CPU budget for a case, given in release-build seconds. Debug builds get
/// ten times as much.
fn budget(release_secs: u64) -> Duration {
    let scale = if cfg!(debug_assertions) { 10 } else { 1 };
    Duration::from_secs(release_secs * scale)
}

/// Run `case` in a child copy of this test binary, on a [`WORKER_STACK`]
/// thread, failing if it does not exit cleanly within `limit` of CPU time
/// and `rss_cap_kib`.
fn isolated(name: &str, limit: Duration, rss_cap_kib: u64, case: fn()) {
    if std::env::var_os(CHILD_ENV).is_some() {
        let worker = std::thread::Builder::new()
            .name(name.to_owned())
            .stack_size(WORKER_STACK)
            .spawn(case)
            .expect("spawn worker thread");
        if let Err(payload) = worker.join() {
            std::panic::resume_unwind(payload);
        }
        return;
    }

    // One child at a time: `children_cpu` then measures exactly this one,
    // and the cases do not compete with each other for the machine.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _serial = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let cpu_before = children_cpu();

    let exe = std::env::current_exe().expect("test binary path");
    let mut child = Command::new(exe)
        .args([
            name,
            "--exact",
            "--include-ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child test process");
    let mut stderr = child.stderr.take().expect("child stderr");
    let drain = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stderr.read_to_end(&mut out);
        out
    });

    let hang = limit * HANG_FACTOR;
    let start = Instant::now();
    let mut peak_kib = 0;
    let verdict = loop {
        if let Some(status) = child.try_wait().expect("poll child") {
            break Ok(status);
        }
        if let Some(kib) = peak_rss_kib(child.id()) {
            peak_kib = peak_kib.max(kib);
            if kib > rss_cap_kib {
                break Err(format!(
                    "peak RSS {kib} KiB exceeded the {rss_cap_kib} KiB cap"
                ));
            }
        }
        if start.elapsed() > hang {
            break Err(format!("still running after {hang:?}; hung"));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let elapsed = start.elapsed();
    if verdict.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let cpu = children_cpu().map(|after| after.saturating_sub(cpu_before.unwrap_or_default()));
    let stderr = drain.join().unwrap_or_default();
    let stderr = tail(&stderr);
    let cpu_shown = cpu.map_or_else(|| "unmeasured".to_owned(), |cpu| format!("{cpu:.2?}"));
    match verdict {
        Ok(status) if status.success() => {
            if let Some(cpu) = cpu {
                assert!(
                    cpu <= limit,
                    "{name}: used {cpu:.2?} of CPU, over its {limit:?} budget \
                     (wall {elapsed:.2?}, peak RSS {peak_kib} KiB)\n{stderr}"
                );
            }
            eprintln!("{name}: ok, CPU {cpu_shown}, wall {elapsed:.2?}, peak RSS {peak_kib} KiB");
        }
        Ok(status) => panic!(
            "{name}: child exited with {status}, CPU {cpu_shown}, wall {elapsed:.2?} \
             (peak RSS {peak_kib} KiB)\n{stderr}"
        ),
        Err(why) => panic!("{name}: {why}\n{stderr}"),
    }
}

/// CPU time, user plus system, used by this process's reaped children.
#[cfg(unix)]
fn children_cpu() -> Option<Duration> {
    // SAFETY: `rusage` is plain old data, valid all-zero.
    #[allow(unsafe_code)]
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `usage` is valid, writable storage for the result.
    #[allow(unsafe_code)]
    let rc = unsafe { libc::getrusage(libc::RUSAGE_CHILDREN, &raw mut usage) };
    if rc != 0 {
        return None;
    }
    let time = |t: libc::timeval| {
        Duration::from_secs(u64::try_from(t.tv_sec).unwrap_or(0))
            + Duration::from_micros(u64::try_from(t.tv_usec).unwrap_or(0))
    };
    Some(time(usage.ru_utime) + time(usage.ru_stime))
}

#[cfg(not(unix))]
fn children_cpu() -> Option<Duration> {
    None
}

/// The child's peak resident set so far (`VmHWM`), where the OS exposes it.
#[cfg(target_os = "linux")]
fn peak_rss_kib(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(not(target_os = "linux"))]
fn peak_rss_kib(_pid: u32) -> Option<u64> {
    None
}

/// The last few lines of the child's stderr, for the failure message.
fn tail(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let skip = text.lines().count().saturating_sub(12);
    text.lines().skip(skip).collect::<Vec<_>>().join("\n")
}

/// Declares one hostile case as its own `#[test]`, run under [`isolated`].
macro_rules! hostile {
    (
        $(#[$attr:meta])*
        fn $name:ident(secs = $secs:expr $(, rss_kib = $rss:expr)?) $body:block
    ) => {
        $(#[$attr])*
        #[test]
        fn $name() {
            fn case() $body
            #[allow(unused_mut, unused_assignments)]
            let mut rss = DEFAULT_RSS_CAP_KIB;
            $(rss = $rss;)?
            isolated(stringify!($name), budget($secs), rss, case);
        }
    };
}

// ---------------------------------------------------------------------------
// Executables
// ---------------------------------------------------------------------------

/// A 64-bit Mach-O with one `__DATA` segment and one `LC_LOAD_DYLIB`, so a
/// bind through ordinal 1 and segment 0 is one goblin builds an import for,
/// carrying `bind` as its bind-opcode stream.
fn macho_with_bind_stream(bind: &[u8]) -> Vec<u8> {
    const SEGMENT: u32 = 72;
    const DYLIB: u32 = 40;
    const DYLD_INFO: u32 = 48;
    let bind_off = 32 + SEGMENT + DYLIB + DYLD_INFO;
    let mut file = Vec::new();
    let words = |file: &mut Vec<u8>, ws: &[u32]| {
        for w in ws {
            file.extend_from_slice(&w.to_le_bytes());
        }
    };
    words(
        &mut file,
        &[
            0xfeed_facf,
            0x0100_0007,
            3,
            2,
            3,
            SEGMENT + DYLIB + DYLD_INFO,
            0,
            0,
        ],
    );
    words(&mut file, &[0x19, SEGMENT]);
    file.extend_from_slice(b"__DATA\0\0\0\0\0\0\0\0\0\0");
    for q in [0x1000_u64, 0x1000, 0, 0] {
        file.extend_from_slice(&q.to_le_bytes());
    }
    words(&mut file, &[3, 3, 0, 0]);
    words(&mut file, &[0x0c, DYLIB, 24, 0, 0, 0]);
    file.extend_from_slice(b"libx.dylib\0\0\0\0\0\0");
    let bind_len = u32::try_from(bind.len()).expect("small bind stream");
    words(
        &mut file,
        &[
            0x8000_0022,
            DYLD_INFO,
            0,
            0,
            bind_off,
            bind_len,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
    );
    file.extend_from_slice(bind);
    file
}

hostile! {
    /// A bind stream repeating one import 2^32 - 1 times. filefacts' own
    /// import walk refuses it, but stng's ARM64 stack-XOR scan called
    /// goblin's `imports()` itself and grew a multi-gigabyte import list
    /// (found by fuzzing).
    fn macho_forged_bind_repeat_count(secs = 5) {
        // Symbol `_a`, ordinal 1, segment 0, then
        // DO_BIND_ULEB_TIMES_SKIPPING_ULEB with count 2^32 - 1, skip 0.
        let bind = [
            0x11, 0x40, b'_', b'a', 0x00, 0x70, 0x00, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0x00,
            0x00,
        ];
        touch_all(&options().open(&macho_with_bind_stream(&bind)));
    }
}

// ---------------------------------------------------------------------------
// Identification
// ---------------------------------------------------------------------------

hostile! {
    /// A long run of `(` once recursed once per byte in the batch-file
    /// line grader.
    fn paren_run_in_identification(secs = 5) {
        let mut bytes = vec![b'('; 16_000];
        bytes.extend_from_slice(b"x\n");
        black_box(FileId::from_bytes(&bytes));
        touch_all(&options().open(&bytes));
    }
}

// ---------------------------------------------------------------------------
// Structured data and source
// ---------------------------------------------------------------------------

hostile! {
    /// 20k nested `<array>` elements in an XML plist.
    fn deep_xml_plist(secs = 5) {
        let depth = 20_000;
        let mut doc = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
             \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">",
        );
        doc.push_str(&"<array>".repeat(depth));
        doc.push_str(&"</array>".repeat(depth));
        doc.push_str("</plist>\n");
        touch_all(&open_named("deep.plist", doc.as_bytes()));
    }
}

hostile! {
    /// A C parameter declarator nested 60k pointers deep, run through flow.
    fn deep_c_declarator_flow(secs = 5) {
        let src = format!("void f(int {}p){{}}\n", "*".repeat(60_000));
        touch_all(&open_named("deep_param.c", src.as_bytes()));
    }
}

hostile! {
    /// 15k functions over 20k module globals: flow once cloned every global
    /// into every function's scope.
    #[cfg_attr(debug_assertions, ignore = "release-only: run with --release")]
    fn python_many_globals_flow(secs = 3) {
        let mut src = String::new();
        for i in 0..20_000 {
            src.push_str(&format!("g{i} = {i}\n"));
        }
        for f in 0..15_000 {
            src.push_str(&format!("def f{f}(a):\n    return a + g{f}\n"));
        }
        touch_all(&open_named("globals.py", src.as_bytes()));
    }
}

// ---------------------------------------------------------------------------
// Archives and documents
// ---------------------------------------------------------------------------

hostile! {
    /// Rock Ridge continuation areas full of `CE` records that point back at
    /// their own area.
    fn iso_rock_ridge_ce_loop(secs = 5) {
        touch_all(&open_named("ce.iso", &iso_with_ce_loop(20)));
    }
}

hostile! {
    /// One JavaScript action naming the same 1 MiB deflated stream 400 times.
    /// Inflating it once per reference costs about 1 MiB of RSS per reference.
    fn pdf_repeated_js_refs(secs = 10, rss_kib = 256 << 10) {
        touch_all(&open_named("js.pdf", &pdf_with_js_refs(400)));
    }
}

hostile! {
    /// 100k distinct unknown chunk types, deduplicated with a linear scan.
    #[cfg_attr(debug_assertions, ignore = "release-only: run with --release")]
    fn png_distinct_unknown_chunks(secs = 3) {
        touch_all(&open_named("chunks.png", &png_with_chunks(100_000)));
    }
}

hostile! {
    /// Compressed text that inflates a thousandfold, chunk after chunk, in
    /// front of image data that goes on past the last pixel. One budget
    /// covers all the text, and the image data is counted, not kept.
    #[cfg_attr(debug_assertions, ignore = "release-only: run with --release")]
    fn png_inflation_bombs(secs = 5, rss_kib = 256 << 10) {
        let zeros = vec![b'A'; 16 << 20];
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        z.write_all(&zeros).unwrap();
        let text = [b"Comment\0\0".as_slice(), &z.finish().unwrap()].concat();
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        for _ in 0..64 {
            z.write_all(&zeros).unwrap();
        }
        let image = z.finish().unwrap();
        let mut chunks: Vec<([u8; 4], &[u8])> = vec![(*b"zTXt", &text); 200];
        chunks.push((*b"IDAT", &image));
        touch_all(&open_named("bomb.png", &png_from(&chunks)));
    }
}

hostile! {
    /// An appended stretch of JPEG start markers, none of which begins a
    /// complete image. Walking on from each one is quadratic.
    fn jpeg_appended_start_markers(secs = 5) {
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xD9];
        jpeg.extend(b"\xff\xd8\xff\xda\x00\x02".repeat(500_000));
        touch_all(&open_named("starts.jpg", &jpeg));
    }
}

hostile! {
    /// A .docx with 2,000 ~840 KB XML parts and no overall scan budget.
    #[cfg_attr(debug_assertions, ignore = "release-only: run with --release")]
    fn docx_many_xml_parts(secs = 10) {
        touch_all(&open_named("parts.docx", &docx_with_parts(2_000)));
    }
}

hostile! {
    /// One corrupted local file header must not hide the central directory.
    fn zip_corrupt_local_header_keeps_members(secs = 5) {
        let bytes = zip_with_bad_local_header();
        let parsed = open_named("badlfh.zip", &bytes);
        touch_all(&parsed);
        let members = parsed.archive_members().len();
        assert_eq!(members, 3, "central directory lists 3 members, extracted {members}");
    }
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

/// An ISO 9660 image whose single file carries a Rock Ridge `CE` pointing at
/// block 19, and block 19 holds `ce_per_area` `CE` records that each point
/// back at block 19.
fn iso_with_ce_loop(ce_per_area: usize) -> Vec<u8> {
    fn ce(block: u32, off: u32, len: u32) -> Vec<u8> {
        let data = [both32(block), both32(off), both32(len)].concat();
        let mut rec = vec![b'C', b'E', (4 + data.len()) as u8, 1];
        rec.extend(data);
        rec
    }

    let mut img = vec![0u8; SECTOR * 24];
    let pvd = 16 * SECTOR;
    put(&mut img, pvd, &[1]);
    put(&mut img, pvd + 1, b"CD001");
    put(&mut img, pvd + 6, &[1]);
    put(&mut img, pvd + 80, &both32(24));
    put(&mut img, pvd + 120, &both16(1));
    put(&mut img, pvd + 124, &both16(1));
    put(&mut img, pvd + 128, &both16(SECTOR as u16));
    put(
        &mut img,
        pvd + 156,
        &dir_record(b"\0", 18, SECTOR as u32, 2, [0; 7], &[]),
    );
    let term = 17 * SECTOR;
    put(&mut img, term, &[255]);
    put(&mut img, term + 1, b"CD001");
    put(&mut img, term + 6, &[1]);

    let mut su = b"RR\x05\x01\x81".to_vec();
    su.extend(ce(19, 0, SECTOR as u32));
    let root = [
        dir_record(b"\0", 18, SECTOR as u32, 2, [0; 7], &[]),
        dir_record(b"\x01", 18, SECTOR as u32, 2, [0; 7], &[]),
        dir_record(b"A;1", 20, 1, 0, [0; 7], &su),
    ]
    .concat();
    put(&mut img, 18 * SECTOR, &root);

    let area: Vec<u8> = (0..ce_per_area)
        .flat_map(|_| ce(19, 0, SECTOR as u32))
        .collect();
    assert!(area.len() <= SECTOR, "CE records overflow one sector");
    put(&mut img, 19 * SECTOR, &area);
    img
}

/// A PDF whose OpenAction is one JavaScript dictionary repeating `/JS 2 0 R`
/// `refs` times, where object 2 is a 1 MiB FlateDecode stream.
fn pdf_with_js_refs(refs: usize) -> Vec<u8> {
    let mut script = b"app.alert(1);".to_vec();
    script.resize((1 << 20) - 20, b' ');
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    z.write_all(&script).unwrap();
    let js = z.finish().unwrap();

    let mut stream =
        format!("<< /Length {} /Filter /FlateDecode >>\nstream\n", js.len()).into_bytes();
    stream.extend_from_slice(&js);
    stream.extend_from_slice(b"\nendstream");
    let objs: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 3 0 R /OpenAction 4 0 R >>".to_vec(),
        stream,
        b"<< /Type /Pages /Kids [] /Count 0 >>".to_vec(),
        format!("<< /S /JavaScript {}>>", "/JS 2 0 R ".repeat(refs)).into_bytes(),
    ];

    let mut out = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    for (i, obj) in objs.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(obj);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for off in offsets {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objs.len() + 1
        )
        .as_bytes(),
    );
    out
}

/// A 1x1 greyscale PNG carrying `n` empty ancillary chunks, each with a
/// distinct lowercase type.
fn png_with_chunks(n: usize) -> Vec<u8> {
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&[0, 0]).unwrap();
    let image = z.finish().unwrap();
    let mut chunks: Vec<([u8; 4], &[u8])> = (0..n)
        .map(|i| {
            let letter = |div: usize| b'a' + ((i / div) % 26) as u8;
            (
                [letter(1), letter(26), letter(676), letter(17_576)],
                &[][..],
            )
        })
        .collect();
    chunks.push((*b"IDAT", &image));
    png_from(&chunks)
}

/// A 1x1 greyscale PNG with `chunks` between its header and its end.
fn png_from(chunks: &[([u8; 4], &[u8])]) -> Vec<u8> {
    fn chunk(out: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
        let mut crc = crc32fast::Hasher::new();
        crc.update(&kind);
        crc.update(data);
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&crc.finalize().to_be_bytes());
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 0, 0, 0, 0]);
    chunk(&mut out, *b"IHDR", &ihdr);
    for &(kind, data) in chunks {
        chunk(&mut out, kind, data);
    }
    chunk(&mut out, *b"IEND", &[]);
    out
}

/// A minimal .docx plus `parts` copies of one ~840 KB XML part. The part is
/// deflated once and raw-copied, so building the input stays cheap.
fn docx_with_parts(parts: usize) -> Vec<u8> {
    use zip::write::SimpleFileOptions;
    let deflated =
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    let mut body = String::from("<?xml version=\"1.0\"?><r>");
    body.push_str(&"<a b=\"c\">x</a>".repeat(60_000));
    body.push_str("</r>");
    let mut template = zip::ZipWriter::new(Cursor::new(Vec::new()));
    template.start_file("part.xml", deflated).unwrap();
    template.write_all(body.as_bytes()).unwrap();
    let template = template.finish().unwrap().into_inner();
    let mut template = zip::ZipArchive::new(Cursor::new(template)).unwrap();

    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let fixed = [
        (
            "[Content_Types].xml",
            "<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
             <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
             <Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>",
        ),
        (
            "_rels/.rels",
            "<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
             <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>",
        ),
        (
            "word/document.xml",
            "<?xml version=\"1.0\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body/></w:document>",
        ),
    ];
    for (name, text) in fixed {
        zip.start_file(name, deflated).unwrap();
        zip.write_all(text.as_bytes()).unwrap();
    }
    for i in 0..parts {
        let part = template.by_index(0).unwrap();
        zip.raw_copy_file_rename(part, format!("word/p{i}.xml"))
            .unwrap();
    }
    zip.finish().unwrap().into_inner()
}

/// Three stored members; the second member's local header magic is broken.
/// The central directory is intact.
fn zip_with_bad_local_header() -> Vec<u8> {
    use zip::write::SimpleFileOptions;
    let stored = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in [
        ("AndroidManifest.xml", b"xxxxxxxxxx".to_vec()),
        (
            "classes.dex",
            [b"dex\n035\0".as_slice(), &[b'y'; 100]].concat(),
        ),
        ("b.txt", b"hello".to_vec()),
    ] {
        zip.start_file(name, stored).unwrap();
        zip.write_all(&data).unwrap();
    }
    let mut bytes = zip.finish().unwrap().into_inner();
    let second = bytes
        .windows(4)
        .enumerate()
        .skip(1)
        .find(|(_, w)| *w == b"PK\x03\x04")
        .map(|(at, _)| at)
        .expect("second local header");
    bytes
        .get_mut(second..second + 2)
        .expect("local header magic")
        .copy_from_slice(b"XX");
    bytes
}
