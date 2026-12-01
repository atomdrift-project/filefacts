//! Helpers shared by the integration test binaries.
//!
//! Every open here is hermetic: the disk cache is off, so a result depends
//! on the bytes alone — not on `FILEFACTS_CACHE` or a warm entry from an
//! earlier run — and
//! `parse_count() == 1` holds wherever a test asserts it.
#![allow(
    dead_code,
    reason = "each test binary compiles this module and uses its own subset"
)]

pub(crate) mod iso;

use std::hint::black_box;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use filefacts::{DiagnosticKind, OpenOptions, ParsedFile, Symbol, SymbolKind};

/// Options for a hermetic open: no disk cache.
pub(crate) fn options() -> OpenOptions<'static> {
    OpenOptions::new().cache(false)
}

/// `bytes` opened hermetically, without a path.
pub(crate) fn open(bytes: &[u8]) -> ParsedFile<'_> {
    options().open(bytes)
}

/// `bytes` opened hermetically under the file name `name`.
pub(crate) fn open_named<'a>(name: &str, bytes: &'a [u8]) -> ParsedFile<'a> {
    options().path(Path::new(name)).open(bytes)
}

/// The malware specimen at `rel` under `$HOSTILE_CORPUS/filefacts/` (default
/// `../hostile-corpus` beside the crate), decompressed when stored as `.zst`. Real specimens
/// live outside this repository (see `testdata/README.md`).
///
/// Returns `None` after printing a skip notice when the corpus does not hold
/// it, so a test can `let Some(bytes) = sample(..) else { return };`.
pub(crate) fn sample(rel: &str) -> Option<Vec<u8>> {
    let root = std::env::var_os("HOSTILE_CORPUS").map_or_else(
        || PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../hostile-corpus")),
        PathBuf::from,
    );
    let path = root.join("filefacts").join(rel);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // Straight to stderr, not `eprintln!`, which the test harness
            // captures and hides for a passing test.
            let _ = writeln!(
                std::io::stderr(),
                "skipping {}: {} not found (set HOSTILE_CORPUS)",
                std::thread::current().name().unwrap_or("test"),
                path.display()
            );
            return None;
        }
        Err(e) => panic!("read {}: {e}", path.display()),
    };
    if Path::new(rel).extension().is_some_and(|ext| ext == "zst") {
        Some(zstd::decode_all(&bytes[..]).expect("specimen decompresses"))
    } else {
        Some(bytes)
    }
}

/// Touch every view so each lazy extraction stage runs, the flow graph and
/// the source AST included, and fail if any stage panicked.
///
/// The pipeline catches an extractor's panic and records it in `errors()`
/// rather than unwinding, so without this check a panic would pass silently.
pub(crate) fn touch_all(parsed: &ParsedFile<'_>) {
    black_box(parsed.fileid().file_type());
    black_box(parsed.values());
    black_box(parsed.text().len());
    black_box(parsed.literals());
    black_box(parsed.comments());
    black_box(parsed.metrics().len());
    black_box(parsed.archive_members().len());
    black_box(parsed.source_ast().is_some());
    black_box(parsed.sections());
    black_box(parsed.symbols());
    black_box(parsed.flow());
    black_box(parsed.identity());
    black_box(parsed.references().len());
    black_box(parsed.embedded_sources().count());
    let panics: Vec<_> = parsed
        .errors()
        .iter()
        .filter(|d| d.kind == DiagnosticKind::Panic)
        .collect();
    assert!(panics.is_empty(), "caught extractor panics: {panics:?}");
}

/// Every call target (`Symbol::Call.target`) of a parsed file, dropping
/// dynamic-callee entries.
pub(crate) fn call_targets(parsed: &ParsedFile<'_>) -> Vec<String> {
    parsed
        .symbols()
        .iter_kind(SymbolKind::Call)
        .filter_map(|s| match s {
            Symbol::Call { target, .. } => target.clone(),
            _ => None,
        })
        .collect()
}

/// Every import name of a parsed file.
pub(crate) fn import_names(parsed: &ParsedFile<'_>) -> Vec<String> {
    parsed
        .symbols()
        .iter_kind(SymbolKind::Import)
        .filter_map(|s| match s {
            Symbol::Import { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect()
}

/// Every function name of a parsed file.
pub(crate) fn function_names(parsed: &ParsedFile<'_>) -> Vec<String> {
    parsed
        .symbols()
        .iter_kind(SymbolKind::Function)
        .filter_map(|s| match s {
            Symbol::Function { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect()
}
