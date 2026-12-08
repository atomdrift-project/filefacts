# Test fixtures

Fixtures live here (`testdata/`), in `tests/fixtures/` and `tests/data/`, and,
for a few unit tests, next to the module under `src/**/testdata/`. Each
directory or fixture has a README recording its provenance.

## Policy

- **Synthetic first.** A fixture that only needs a shape (a header layout, a
  table, a malformed length) is built in the test or by a checked-in
  generator script, never copied from the wild.
- **Real specimens only when they are the point of the test.** Some behaviour
  can only be shown on real input: an obfuscator's actual output, a
  compiler's real layout, a parser bug a specific file triggers. Those files
  are kept, unmodified.
- **Real malware lives outside this repository**, in the `hostile-corpus`
  repository under `filefacts/`, grouped by file format
  (`cfml/x.zst` is `hostile-corpus/filefacts/cfml/x.zst`).
  That keeps working malware out of this checkout, where on-access scanners
  would quarantine it and packagers would reject the repository. Specimens
  are stored zstd-compressed, as `<original name>.zst`, and the test
  decompresses them in memory.
- **Tests find the corpus through `HOSTILE_CORPUS`**, which defaults to
  `../hostile-corpus` beside this repository. Unit tests read a specimen with
  `crate::test_corpus::sample`, integration tests with `common::sample`;
  both take the path relative to the corpus's `filefacts/` directory. A test whose
  specimen is missing prints `skipping <test>: <path> not found (set
  HOSTILE_CORPUS)` and passes, so a checkout without the corpus still builds
  and tests, without that coverage.
- **Never executed.** filefacts never runs its input, and no test, script or
  build step runs a fixture. Do not run them yourself; analyse them only in an
  environment suited to handling malware.
- **Provenance for every real specimen**: the SHA-256 of the *uncompressed*
  file, where it came from, its license, and what the test asserts.

## License of real specimens

Malware specimens are third-party works with no license. They are not
covered by this project's license and are redistributed unmodified, solely as
inert input for static-analysis tests. Benign third-party files carry their
own upstream license, noted beside them.

## Index

| Directory | Contents |
|---|---|
| `markdown/` | Third-party READMEs that once misidentified as source code |
| `pyarmor/` | Synthetic PyArmor runtime and containers for static recovery |
| `pyc/` | CPython 3.11 and 3.14 bytecode compiled from fixture modules |
| `../tests/fixtures/` | Executables, signatures and documents for format extractors |
| `../src/testdata/pickle/` | A legacy-format PyTorch tensor file for the pickle reader |
| `../src/fileid/testdata/` | Small identification inputs and one GPL-3.0 Binutils script |

In `hostile-corpus/filefacts/`, each with a README recording its provenance:

| Path | Contents |
|---|---|
| `cfml/` | ColdFusion webshells for the CFML tag, expression and flow parser |
| `chm/` | Malicious Compiled HTML Help files for overlay and directory-extent accounting |
| `dos-boot/` | A FAT boot-sector virus for boot-sector identification |
| `dos-com/` | Two DOS COM viruses for COM identification |
| `elf/` | A repeating-XOR (`Jv42`) concealed XMRig ELF for XOR payload recovery |
| `macho/` | A universal Mach-O for section and entropy classification, and a dylib with Darwin `$`-variant imports |
| `php/` | A PHP webshell saved as `.txt`, for language identification |
| `rtf/` | An RTF with a malformed header and two OLE objects |
| `scpt/` | An obfuscated AppleScript stealer stage |
| `shell/` | An obfuscated Bash 5.3 script for parser coverage |
| `vbs/` | A JavaScript-in-VBS wrapper for script identification |
