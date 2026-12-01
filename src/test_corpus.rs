//! Real malware specimens for unit tests. They live outside this repository,
//! in the test corpus, so a checkout never holds a live sample (see
//! `testdata/README.md`).

use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

/// The specimen at `rel` under `$HOSTILE_CORPUS/filefacts/` (default
/// `../hostile-corpus` beside the crate), decompressed when stored as `.zst`.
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
