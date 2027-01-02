# Changelog

All notable changes to filefacts. Versions follow [semantic versioning](https://semver.org/spec/v2.0.0.html).
The output schema is versioned separately by `filefacts::SCHEMA_VERSION`; a bump is noted with its new value.

## Unreleased

### Features

- PNG compressed text and ICC profiles are now read, so scripts hidden in `zTXt` or `iTXt` become searchable text.
- PNG now reports data hidden behind the pixels (`png.idat_inflated_excess_bytes`), bad checksums, and everything after `IEND`.
- PNGs built for iOS (`CgBI`) now get the same pixel statistics as any other PNG.
- JPEG now reports its frame, quality, scans, bits per pixel, and the size of each kind of metadata separately.
- JPEG images appended to another are now counted and measured, and phone multi-picture files are marked `mpf`.
- EXIF now includes descriptions, user comments and thumbnail sizes, and is read from PNG, even stored as hex text.
- PNG image data that is not a zlib stream, or stops short, is now flagged `idat_invalid` or `idat_incomplete`.
- C2PA provenance in PNG and JPEG is now flagged `c2pa` and measured; a PNG `caBX` chunk without it is malformed.
- PNG now reports the color space of HDR images in `png.cicp`.
- `image.neighbor_difference_entropy`, `image.color_count` and `image.bit_depth` help tell pictures from data stored as pixels.
- Padding after an image, such as spaces added by a server, is now measured by `media.trailing_padding_bytes`.

### Fixes

- Breaking: bump `SCHEMA_VERSION` to 12, because several `image.*` and `png.*` metrics below changed meaning.
- `image.pixel_entropy` no longer counts alpha, and a gray image now measures the same however it was saved.
- `image.histogram_flatness` now measures the histogram; it used to be `image.pixel_entropy` divided by eight.
- `image.edge_density` now sees edges in every color channel, not only red, and CMYK JPEGs are measured as RGB.
- `png.compression_ratio` now compares pixel data alone, at its true bit depth, ignoring metadata and trailers.
- `png.idat_unused_bytes` is now absent, not 0, when the image data could not be checked.
- Zero padding after `IEND` is no longer counted as a hundred unknown chunks, nor repeated bytes called text.
- Bytes wedged between JPEG segments, and oversized standard PNG chunks, are now reported as concealed.
- Text that is not UTF-8, and all but the last of several comments, no longer vanishes from PNG and JPEG.
- Photos of up to 64 MiB decoded, and JPEGs missing their end marker, now get pixel statistics.
- JPEG now says in `jpeg.limits` why pixel statistics are missing.
- Breaking: remove `png.pixel_payload_limited` and `png.pixel_payload_probe_*`, which measured the search, not the image.
- Breaking: rename `jpeg.exif_size` to `jpeg.app1_bytes`; it counts every APP1 segment, XMP included.
- Breaking: rename `image.{r,g,b}_entropy` to `image.{red,green,blue}_entropy` and `png.a_entropy` to `png.alpha_entropy`.
- Breaking: rename `{media,font}.stowaway_{bytes,entropy}` to `{media,font}.hidden_{bytes,entropy}`.
- Breaking: rename the lists `{media,font}.stowaway` to `{media,font}.hidden_content_kinds`.
- Breaking: rename the `stowaway` font feature to `hidden_data`.
- Breaking: rename `*max_token_bytes` to `png.longest_text_run_bytes` and `media.{trailing,metadata}_longest_text_run_bytes`.
- `png.limits` now mentions the pixel payload search only when a cap cut it short, not for nearly every PNG.
- The `iptc` feature now needs an actual IPTC record; any Photoshop resource block used to raise it.

## 3.7.0 (2027-01-01)

### Features

- `patched_files` splits a unified diff into the files it changes, and rebuilds them whole when given the originals.
- Windows Installer files now expose their tables, columns and rows under `msi.database`, vendor-specific tables included.
- Go 1.18 and later binaries now report the text passed to calls like `exec.Command`, even when garbled.
- Programs with their headers cut off are now recognized as shellcode, by the way their calls share targets.
- Initializers in `elf.init_array` now list the functions they call and the constant text they pass.
- Gems that two registries both claim to supply are now reported under `bundler_lock.direct_registry_conflicts`.

### Fixes

- PowerShell is now identified by its statements under any filename, or none, including one-liners like `irm URL | iex`.
- Static musl binaries no longer hide system calls made through `syscall()` or prctl, arguments included.
- Calls in x86-64 PE files now report their arguments at the positions Windows passes them in.
- Small AArch64 constants such as 1, 2, 6 and 8 no longer vanish from call and system call arguments.
- ELF system call facts now report file offsets, as documented, instead of virtual addresses.
- JavaScript data flow is now traced through immediately invoked functions, and functions assigned to a `const`.

### Optimizations

- Go ELF functions now come from the binary's own table, instead of being rediscovered one instruction at a time.
- Source its grammar cannot read is now abandoned early; one mislabelled assembler listing used to waste 18 seconds.
- xz is now decoded by liblzma 5.8, and `ParsedFile::inflating` lets a caller share one decompression.

## 3.6.0 (2026-12-22)

### Security

- A crafted NSIS installer could recurse until the stack overflowed; string expansion no longer recurses.
- An encrypted Office file could demand an absurd allocation through `keyBits`; only real AES key sizes are accepted now.
- Crafted PDF, pickle, MSI, ELF, PE and script files could burn excessive time or memory; that work is now bounded.

### Features

- Encoded blobs hidden in SVG and JSON are now reported under `encoded.blocks`, flagging those no known program explains.
- Pickle, GGUF, shell and PE analysis now admits where it stopped early, in keys such as `pickle.limits`.
- Files carrying several installers now list the others under `binary.installer`, so a planted marker cannot hide the real one.
- NSIS scripts now say whether they were read whole, or why they could not be decoded.
- Script and frame references are listed up to 4,096 per file, not 128, and any cutoff is reported.
- Modern npm publish and prepare hooks, such as `prepublishOnly`, now count as lifecycle scripts.
- Encrypted Office files are tested for the default password up to 1,000,000 spins, not 100,000.

### Fixes

- PHP and batch files can no longer hide behind a forged signature or leading binary junk.
- Pickle payloads hidden behind octal escapes, surplus arguments or piles of decoys are now found.
- Windows XML documents with a DOCTYPE, legacy encoding or padding are now read, not silently skipped.
- MSI tables behind many decoy streams, and GGUF chat templates behind long arrays, are now found.
- Script URLs are now read as browsers read them, including backslashes, line breaks and odd scheme case.
- Scripts inside SVG and MathML elements in HTML pages are no longer missed.
- GitLab, Azure, CircleCI and Buildkite scripts are now found in arbitrarily named jobs and nested steps.
- Python code hidden after a lone carriage return in a comment is now parsed as code.
- Apple binaries signed under the older 2011 Code Signing CA are trusted again.
- LevelDB logs, Chromium cache entries, Go objects and compiled YARA-X rules are no longer mistaken for text or code.

## 3.5.0 (2026-12-21)

### Features

- Crontabs now yield each job's command via `embedded_sources`, stripping schedules and usernames so scripts cannot hide there.
- Systemd `Exec*` directives and desktop entry commands now surface as embedded scripts, honouring continuations and empty resets.
- Inline invocations like `python3 -c` in systemd and desktop entries now unwrap to their real language, not shell.

### Fixes

- Single-line shell pipelines with spaced separators or `/dev/null` redirections no longer slip past content detection.
- HTML `<iframe>` and frame sources are now reported as references, not just script sources.
- Scripts injected through a helper, by element or by XHR, are now traced to the URL each caller passes.
- Script and frame URLs containing HTML character references are now decoded, not skipped.
- Literal dynamic `import()` calls in JavaScript and TypeScript are now listed as imports.

## 3.4.0 (2026-12-20)

### Features

- Perl values are traced from `%ENV` reads through bindings, interpolation, hashes, file handles and loops.
- Library calls in binaries now carry their constant arguments, so you can see what `setsockopt` was handed.

### Fixes

- PowerShell hiding behind another language's extension, such as `stage.py`, is now identified by its content.
- Batch files behind a UTF-16 byte-order mark and VBScript padded with control bytes are now identified as scripts.
- Shellcode that opens with `cld`, as Metasploit and Cobalt Strike stubs do, is now recognized.
- Nuitka 4 programs and PyInstaller archives with a doctored cookie now appear under `binary.installer`, instead of looking empty.
- UDF metadata partitions are followed, so files on disc images written by Windows are no longer missed.
- Perl string eval, backticks and code inside Inline, Mason or Template Toolkit are no longer overlooked.
- CPAN distributions with missing, ancient or wrong metadata are now identified, as are XS sources and `cpanfile`.
- CPAN's `META.json` is parsed as JSON, not Python headers, and its dependencies are listed as imports.
- Plain text served under a `.gz` name is identified by content, instead of failing to decompress.
- Signing a message with a secret key is no longer reported as leaking that key.

### Optimizations

- Callers that only walk an archive's members can skip string extraction over its raw bytes with `archive_text`.

## 3.3.0 (2026-12-16)

### Features

- Parse Inno Setup 5.2.5 through 7.0 headers, checking bundled strings against the installer password hash under `inno.*`.
- Read encrypted Office headers into `office.encryption.*` and flag silent VelvetSweatshop workbooks that open without prompting.
- Emulate Python pickle opcodes statically to recover `LiteralMethod::PickleString` literals, call arguments, and embedded code payloads.
- Extract embedded scripts from CI YAML and MSBuild XML alongside GitHub Actions, RPMs, and pickles via `embedded_sources`.
- Report direct syscalls and network endpoints for MIPS, RISC-V, and Linux Arm OABI `socketcall` binaries.
- Recognize Snap packages, MDX, VB.NET, and direnv scripts, plus PyInstaller and Nuitka markers under `binary.installer`.
- Add Windows shortcut argument and trailing-byte metrics under `lnk.*`, and scan shortcut payloads for UTF-16 strings.
- Measure hidden Unicode tags, bidi overrides, invisible runs, and oversized text or trailing blobs inside images and media.
- Serialize `RefKind` as dep, cmd, and url while still deserializing the older long names.

### Fixes

- Stop flagging normal `.so`, dylib, and libs-directory DLL extensions inside Python wheels as misplaced executables.
- Follow Go `if` branches, inter-expression value flow, and multi-stage script payload flow without dropping assignments.
- Treat zero-tensor GGUF files as ending at their metadata table so appended bytes report in `gguf.trailing_bytes`.
- Tighten XOR recovery, RIFF size checks, and Markdown, Lua, KQL, MASM, and Go template detection.
- Fix CHM, ISO boot, OCI, OOXML, Windows registry, and embedded PHP edge cases that silently dropped facts.

## 3.2.0 (2026-12-08)

### Features

- Recover XOR- or ADD-encoded executables, archives and scripts, reporting the key under `xor.*` facts.
- Parse GGUF models for chat templates and unloaded trailing bytes, without scanning tensor weights.
- Read MSI database tables, exposing custom actions, dropped files and registry writes under `msi.*`.
- Extract PDF page text and OOXML body text, which byte scans of compressed streams never saw.
- Decompress VBA from Word 2003 XML ActiveMime parts; macros no longer hide in base64.
- Identify raw deflate and zlib streams that inflate to programs or scripts.
- Recover members from ZIPs with no central directory, such as truncated downloads and split volumes.
- Locate archives carried by self-extracting shell scripts, and ZIPs buried inside binary overlays.
- Measure PE timing stalls, RWX jumps and stray entry branches, plus mismatched fat Mach-O slices.
- Extract compiled JXA source for analysis, and list static library members like any other archive.

### Fixes

- Type crontabs, udev exec rules and forced SSH key commands as shell, so they get analyzed.
- Recognize terse shell droppers, strict-mode JavaScript and headerless Lua that content scoring missed.
- Type `.swiftinterface`, TBD, NSE, INL and mobileconfig files by extension, not by guesswork.
- Stop mistaking Markdown, WHOIS replies and Python package metadata for source code.
- Detect x86-64 shellcode by its PEB read; it needs no GetPC idiom to run.
- Recognize PE files whose NT headers overlap the DOS header, a packer trick that hid them.
- Parse signatures carrying duplicate certificates, as Microsoft Trusted Signing emits, instead of rejecting them.
- Locate ZIP members despite shifted or mixed central directory offsets.
- Find PDF keys such as `/Encrypt` written flush against the preceding token.
- Stop reporting Unity package dependencies as npm packages, which could pin unrelated malware on them.

### Optimizations

- Read large PE strings and structure in parallel.
- Abandon the PE prose-section check early, instead of reading every code section whole.

## 3.1.1 (2026-11-27)

### Features

- Read macOS installer package signatures into `xar.signatures`, verified only when they sign this package's own TOC.
- Trust Developer ID Installer certificates chaining to Apple's root, so signed packages finally name their developer.
- Report Firefox add-on signers in `xpi.signatures`; a member added or swapped after signing leaves them unverified.
- Parse Task Scheduler tasks, `.SettingContent-ms` shortcuts, libraries, search connectors and contacts into element trees, not just MSBuild.

### Fixes

- Type Windows shell documents by extension, as Explorer does, whatever decoy junk precedes their root element.
- Decode UTF-16 XML, as `schtasks` and Notepad write it, instead of silently skipping the document.
- Stop comments from splitting XML element text, so commands chopped up with `<!-- -->` read whole.
- Follow values through annotated Python parameters; `def f(x: str)` no longer breaks the trail.

## 3.1.0 (2026-11-22)

### Features

- Report script sources, dynamic imports, module sources and workers in browser JavaScript and HTML as references.
- Recover `.pyc` string constants as literals, and walk CPython 2.7 and 3.0 through 3.16 bytecode.
- Add `SliceSymbols` so every universal Mach-O slice's imports and exports come from one extraction.
- Add `compile_source_query` so callers run the Tree-sitter query they validated instead of compiling it twice.
- Recognize MIME messages, Composer lockfiles and renamed go.sum files by content, not name.
- Unwrap cabinets hidden behind a fake PNG prefix; `cab.png_prefix` records the disguise.
- Follow source value flow through member reads and the constant pieces of template strings.
- Prefer the host's own slice as a universal Mach-O's primary, falling back to x86-64, then arm64.

### Fixes

- Match PDF action keys by decoded name, so `/J#53` and similar escapes no longer hide JavaScript.
- Report a PDF OpenAction only when a catalog carries one, including catalogs inside object streams.
- Treat Excel 4.0 macro sheets named by `xlMacrosheet` relationships as macros, not just international ones.
- Stop calling classic Mac resource forks Windows icons; the first icon entry must lie past the directory.
- Detect HTML behind leading comments, classic ASP opening with a server object, and shell built by eval.

### Optimizations

- Read large Mach-O strings and structure in parallel, and hash code-signature pages across threads.
- Scan only a DMG's stored bytes for strings, skipping seconds of compressed-chunk noise on large images.
- Gather PNG stego samples once per traversal instead of once per mask and bit order.

## 3.0.0 (2026-11-17)

### Features

- Restore wiped PE header magics before analysis, so mangled samples stop hiding; `pe.header.repaired` records what changed.
- Decode NSIS installer scripts, so the commands they run and the registry keys they write are no longer hidden.
- Read InstallShield setup streams, so the files packed inside are no longer opaque.
- Recognize container image tarballs written by kaniko and crane, not just docker's layout.
- Count computed accesses on `this` and deletes of computed properties in JavaScript, both read from the parse tree.

### Fixes

- Stop untagged text scoring as PHP, so jQuery plugins are no longer called ambiguous.
- Stop treating Excel 4.0 macro sheets as VBA projects; their size lands in `office.xlm.macrosheet_size`.
- Size unpadded base64 runs from their symbols alone, so embedded ELF files missing trailing `=` are no longer skipped.

### Optimizations

- Speed up PNG bit-plane probing by appending each mask's samples in one step, not bit by bit.

## 3.0.0-beta.1 (2026-11-09)

### Security

- Escape DEL, C1, bidi and zero-width characters in JSON and terminal output, so analyzed files cannot inject terminal escapes.
- Stop JSON, YAML, TOML and plist documents from overwriting `file.basename` and other keys filefacts owns.
- Stop calling CAB and header-only PE signatures verified when nothing binds them to the file.
- Bind Mach-O and APK signatures to the file's own CodeDirectory or `.SF`; grafted signatures no longer verify.
- Verify APK v1 signatures end to end, so a grafted `.SF` no longer reads as verified.
- Require every CRX3 proof to verify, as Chrome does, and refuse headers that do not parse fully.
- Grant platform, Developer ID, Apple and CA trust only over a verified chain and the right EKU.
- Prefer a verified RFC 3161 timestamp over the signer's own, forgeable `signingTime`.
- Keep certificate attribute values untrimmed, so an escaped space cannot pose as another organization.
- Read package identity as the real installer does, so decoy members, trailers and polyglots cannot spoof it.
- Stop one unclosed HTML comment or template literal from hiding the next inline script.
- Keep the disk cache inside a directory filefacts tags itself, and distrust group-writable cache directories.
- Bound CPU and memory on hostile input across goblin, binform, archive, document and script parsers.
- Stop process aborts and panics on crafted input: deep nesting, Ren'Py pickles and binform layout reading.
- Clear a decoy Rich marker that made goblin drop every PE header, resource and signature fact.
- Report a PE overlay hidden behind a raw-size-zero section or a short certificate table.
- Count backslash and drive-letter paths as archive path traversal.

### Features

- Recover PE, ELF and Mach-O functions in-process with binform whenever no function inventory exists.
- Extract direct syscalls on 32-bit Arm and x86, and decode connect and bind destinations in `elf.network_endpoints`.
- Bind each chained-fixup Mach-O import to its library, and name PE ordinal imports from DLL export tables.
- Probe PNG pixel data for scripts and binaries hidden in bit planes, XOR, Base64 or zlib.
- Recover PyArmor layouts and RC4-encrypted DEX and ZIP containers statically, without executing anything.
- Read Ren'Py RPA archives and rpyc scripts without constructing Python objects.
- Analyze JavaScript embedded in HTML, and PHP embedded in other markup.
- Identify Commodore, ProDOS, DOS, VHD, DEX, MSBuild, Maven POM and Go module files.
- Decode PDF object streams with ASCIIHex, ASCII85 and chained filters.
- Read DWARF from big-endian ELF and compressed debug sections.
- Report signer count, key size, weak algorithms and extended key usage for signatures.
- Resolve Cargo bin, example, test and bench targets, and honour `build = false`.
- Place every file type in one of 19 groups through `filefacts::Group`.
- Expose the CLI's versioned JSON document to library users through `ParsedFile::bundle`.
- Breaking: stop running rizin; its module, options, environment variable and CLI flags are gone.
- Breaking: bump `SCHEMA_VERSION` to 11, renaming people, hash, summary and archive-member keys.
- Breaking: decode string literals without delimiters or prefixes, and report PE delay-load offsets as RVAs.
- Breaking: rename file type static-lib to `static_lib`, and report unknown files as unidentified.
- Breaking: count key-, digest- and blob-shaped strings in `binary.high_entropy_string_count`, which almost never counted anything.
- Breaking: keep the cache under a `filefacts/` subdirectory, enabled only when the caller asks.
- Breaking: drop `pe.signature_expired_days`, which went stale in cached facts; compare not_after_unix instead.
- Breaking: move recovery, cache and catalog APIs to new module paths, and remove their internals from the public surface.

### Fixes

- Compute PE imphash for ordinal imports as pefile and VirusTotal do.
- Type a file as go.mod only when every line is a directive, so Ruby modules get analyzed.
- Read ELF and Mach-O files goblin rejects, plus the exports it dropped.
- Align .NET managed resource offsets to eight bytes, so later resource streams are no longer hidden.
- Describe fat Mach-O binaries by their x86-64 or arm64 slice, so iOS binaries yield functions.
- Fix Go 1.13–1.17 build info missing from Windows binaries.
- Keep the imports found before a malformed NE relocation, and tar members walked before a damaged header.
- Stop an embedded UPX payload from marking its host as packed.
- Walk the VBA dir stream by record id, so a decoy no longer hides modules.
- Validate CAB and gzip carrier headers, cutting false stowaway findings in PNG metadata.
- Read plaintext APK entries whose ZIP encryption bit a protector set.
- Match credential paths on decoded literals, catching escaped and Windows-separator paths.
- Stop embedded PHP analysis depending on wall-clock time.

### Optimizations

- Read each binary once and share it across views, functions and stng.
- Check a signed phar's digest during extraction instead of hashing the whole file on identification.
- Stop decoding 4 MiB of UTF-16 on every identification.
- Drop the sevenz-rust and xz2 dependencies; 7z headers are parsed in-house.
- Stop parsing PE imports and attribute certificates twice; binform's walk supplies them.
- Parse each Go package member once, and skip phar-stub scans of XML and shell scripts.
- Remove O(depth × size) copying in BER-to-DER normalization.

## 2.0.1 (2026-10-10)

### Fixes

- Read Mach-O code-signature blobs only from xnu-honoured slots, ignoring decoy entitlements.
- Fail Authenticode signatures lacking an image digest, so grafted catalog signatures fail.
- Take Authenticode timestamps from the signed TSTInfo, not a forgeable byte search.
- Check nested PE signatures, and mark unrecomputable digests unverifiable, not intact.
- Correct PE `IMAGE_GUARD_*` masks for delay-load IAT and export-suppression flags.
- Use the last CRX3 header fields, as Chrome does, so decoys can't spoof extension IDs.
- Refuse cache roots that are relative, symlinked or writable by other users.
- Run rizin with an allowlisted environment, and parse its output separators strictly.
- Catch panics in metrics, identity and reference derivation instead of aborting.
- Escape control characters in CLI argument errors.
- Pickle: model the stack and memo, fix `LONG_BINGET` length, cap operand amplification.
- Budget ZIP open reads and PyTorch version reads, refusing EOCD floods and bombs.
- Cap ELF name copies, verneed/verdef walks, DWARF attributes and overlapping note walks.
- Clamp Mach-O `nsyms`, skip overlapping fat slices, and cap load-command record counts.
- Keep goblin away from PE import/export tables over 32 MiB, and cap TLS and delay-import counts.
- Limit Authenticode chain walks to 32 candidate issuers.
- Add overflow checks to CAB, CLR, APK, Authenticode, VBA and code-signature parsing.
- Cap member listings and path sizes in ISO, UDF, ASAR, RAR, 7z and CHM.
- Cap APK signature blocks, JAR `pom.properties` reads and AXML/Java string copies.
- Bound DMG reconstruction, font scanning, NIB archives and JPEG pixel decoding.
- Cap OOXML `.rels`, PDF action sites, YAML alias replay and VBA decompression.
- Read each repeated RPM header tag once, and cap Go buildinfo dependency records.
- Count reference-evidence misses against the budget, fixing slow huge `package-lock.json` scans.

### Features

- Verify CRX2 and CRX3 developer signatures, reported as `crx.signature_verified`.
- Report Authenticode `unsigned_trailing_bytes` for CVE-2013-3900-style padding.
- Add a `module_level` flag to value-flow values evaluated at load time.
- Identify Sphinx `.doctree` files as Pickle.
- Add public `tools::scrub_env` to restrict spawned tools' environments.
- Minimum Rust version raised from 1.94 to 1.97.

### Optimizations

- Resolve AST call chains once and layer flow scopes, removing quadratic slowdowns.
- Reuse PDF `endobj`/`endstream` search positions instead of rescanning to EOF per object.
- Index ELF section-in-segment checks, and parse each DWARF abbreviation table once.
- Pre-index PE API-hash call edges, so a million edges now finish.
- Replace linear dedup scans with hash sets in tar, ISO, OOXML, PKGBUILD and JS.
- Serialize only the displayed rows in CLI text views, cutting memory on large files.

## 2.0.0 (2026-10-09)

### Breaking Changes

- `open()` is now infallible; `OpenOptions` replaces `open_with_path`, `open_as` and `with_cancellation`.
- Global cache and rizin settings are replaced by per-file `OpenOptions` settings.
- Schema v9 renames 75 value and metric keys, such as `pe.imphash` → `pe.hashes.imphash`.
- `ParseError`/`ErrorKind` become `Diagnostic`/`DiagnosticKind`; `ExtractedString` becomes `Literal` with typed enums.
- Literal JSON uses `value` instead of `text` and drops `kind`, `section`, `vaddr` and `paddr`.
- Default features now include `cli` and `jemalloc`; library users should set `default-features = false`.

### Features

- New archive formats: RAR, 7z, CAB, cpio and PHP phar.
- New formats: AppleScript, nib/xib/bplist, ANI cursors, systemd units, Desktop Entry, deb822, Image4 and TorchScript.
- New language detection: YARA, JSP, ASP, CFML, TeX, PostScript, DOS COM, mIRC/ircII and Ammonite.
- Detects shellcode and decodes single-byte and repeating-key XOR PE payloads, including their symbols.
- Validates Authenticode and Mach-O signatures against embedded Microsoft and Apple root certificates.
- New `comments` and `references` CLI views; `archive_members` is now a typed member index.
- RTF objdata is now decoded, exposing OLE class names and new objdata metrics.
- Reads Mach-O imports from chained fixups and extracts text from compressed Flash (CWS) files.
- New metrics for Terraform registry lookalikes, PDF upload directories and encrypted 7z entries.

### Fixes

- `office.vba.modules[]` is now populated; it was empty for every document.
- Overlay metrics no longer count Mach-O `__LINKEDIT`, ELF section headers or fat-binary slices.
- APKs are identified by their manifest, and Office extensions no longer force OOXML parsing.
- Binaries are no longer misidentified as scripts because of chance token matches.
- Fixed Mach-O bind/export panics found by fuzzing and a tree-sitter ambiguous-parse bug.
- Improved detection of PHP, HTA, Markdown, PowerShell, Lua, shell droppers and appx/msix.
- ISO appended-payload detection now accounts for partition tables.

### Optimizations

- Upgraded to tree-sitter 0.28 with a tighter source-parse work budget.
- Go pclntab recovery uses rizin's fastest analysis mode (`aalg`).
- Identification relies on magic bytes over file extensions, and Mach-O imports/exports load lazily.
- The disk cache now writes atomically and runs a background sweep with age, count and size limits.

## 1.7.0 (2026-09-14)

### Features

- Shared `media.*` carrier facts: container, validity, stowaway classification, trailing/gap bytes, and entropy.
- Structure walkers and file types for RIFF (WAV/WebP/AVI), AIFF, ICO/CUR, GIF, BMP, MP3, MP4.
- Font extractor (`font.*`) for masquerades and table-gap stowaways.
- New Flow graph with Rust and Go producers, plus bounded payload provenance.
- `go_dependency_context`, `go_source_context` and `package_context::cargo_source_context` reconcile declarations, replacements, and checksums.
- ELF anomaly metrics from the Trusting-Trust binary-manipulation paper: entry redirection, uncovered notes and build-id, section overlap/past-EOF, full `elf.sections[]`.
- x86-64 direct-syscall site extraction with resolved numbers, constant arguments and file offsets.
- PNG recognizes C2PA caBX credentials as claimed metadata, still scanned for payloads.
- `has_named_reference_metadata` and hermetic `open_with_path`.

### Fixes

- Go PE binaries that fold `.gopclntab` into `.rdata` are detected via build-info, and rizin runs full `aaa` for Go so pclntab names survive.
- Rizin's recovery memo keys on the Go script, so Go and generic PE paths can't share an entry.
- Fonts, audio and video are distinct file-id groups.

### Optimizations

- Cache item ceiling raised to 16,384, matching stng and fletch.

## 1.6.0 (2026-09-10)

### Features

- New Xcode `.pbxproj` format parser, with pbxproj/CMake files recognized by extension and magic and usable as reference sources.
- Recognition of YAML documents, SquashFS images (hsqs/sqsh), Snap packages, Flatpak bundles, and OpenPGP signatures.

### Fixes

- npm lockfile alias keys (`alias@npm:real@^1`) now resolve to the aliased-to package instead of querying the registry for a name.
- Timing tests pre-execute staged shims so macOS EndpointSecurity's first-exec scan no longer breaks timing assertions.

## 1.5.0 (2026-09-08)

### Features

- New markdown extractor lifts README identity claims.
- New `pe_signature_trust` module splits an aged signature from a wrong one via `digest_matches` and `signed_within_validity`.
- npm manifests now emit cross-field judgements: `consistency.name_repo_mismatch`, `consistency.publisher_repo_owner_mismatch`.
- BIFF worksheet inventory (`office.sheet_count`, `office.xlm_sheet_count`, `office.hidden_sheet_count`) surfaces Excel 4.0 macro sheets.
- Source string literals and call arguments are now escape-decoded.
- `binding.gyp` parsing falls back to a tolerant Python-literal parse (`gyp.parse_lenient=1`).
- Malformed PE import directories are now detected and reported rather than silently walked.
- PE version-info consistency checks and `.lnk` location anchors.
- New `known_metrics()` API enumerates every metric key a build can emit.
- New `open_with_fileid()` lets a caller that already computed a `FileId` skip the second detection pass.

### Fixes

- Fixed a deadlock where a rizin subprocess wait could park an analysis-pool worker forever without reaping the child or firing its timeout.
- Fixed an off-by-one in ISO parsing.
- Fixed null-offset imports in PE, Java class, and WASM.
- Preserved `posix_spawn` for rizin subprocesses on FreeBSD.

### Optimizations

- PDF parsing no longer scans to end-of-file looking for a stream that isn't there.
- Rizin runs `aa; aac` instead of `aaa` on x86 PE images.
- Detection skips a redundant second byte-scan on single-stream containers.

## 1.4.0 (2026-08-25)

### Features

- Added full ISO 9660/UDF parsing and archive-member extraction.
- Added ELF syscall-site extraction for x86-64 and AArch64.
- Expanded PE native resolver, API-hash, and anomaly analysis.
- Added source/package identity extraction and richer npm/GitHub Actions references.

### Bugfixes

- Improved format heuristics for ambiguous and extensionless files.
- Hardened rizin subprocess cleanup and timeout handling.
- Corrected Mach-O symbol normalization and extraction-cache partitioning.

### Optimizations

- Added weighted code-entropy analysis and bounded source parsing.
- Improved cache reuse and tool-path resolution.

## 1.3.0 (2026-07-25)

### Detection & parsing

- PE .NET/CLR metadata (`pe.clr.*`): managed-binary detection independent of Authenticode — strong-name signing, module MVID, runtime/metadata versions, IL-only bits, and metadata stream inventory.
- Static libraries (`.a`) now identified as a distinct file type, disambiguated from `.deb` (both use the `!<arch>` magic).
- CRX signed-but-unverified detection fixed: the canonical extension ID is now read from the CRX3 signed header, correctly handling Web Store packages that carry a publisher proof before the developer proof (previously derived the wrong ID).
- Dependency extraction for `.gem` (runtime deps → `pkg:gem` PURLs) and VSIX (`<Dependency>` → `pkg:vscode` PURLs).

### Reliability

- Fixed panic parsing batch (`.bat`) comments when a line begins with a multibyte char (e.g. CJK) — a `rem` check byte-sliced mid-character. (Crashed the matrixone scan.)
- Auto-clearing cache: 30-day TTL + 2 GiB ceiling, non-blocking; also sweeps stng's on-disk string cache, which nothing else prunes in a filefacts/cleave process. Fixed an eviction-target overflow on very large `max_items`.

### Project

- Moved to GitHub (atomdrift-project/filefacts); stng dependency re-pinned. Dependency updates.

## 1.2.0 (2026-07-06)

### Features

- New formats: WebAssembly, OCI container images, Python sdist, Android DEX; better npm/gem/oci/xbps/gpkg detection.
- Recognizes SVG, Cypher/CQL, and Python template files.
- Windowed entropy metrics surface a concealed high-entropy region (peak + offset) even when overall entropy is low.
- Facts now carry byte-range spans pinpointing each measurement's evidence.
- Registry metadata gains a `security_hold` flag and `version_removed` metric.

### Performance

- Skips the XOR seed search on source/script files with no sign of XOR logic.
- Deduplicates stng strings; cache self-cleans (prunes to 90% of capacity instead of a 30-day TTL).

## 1.1.1 (2026-06-20)

- Hermetic open for cache-less testing.
- Add missing DMG support file.

## 1.1.0 (2026-06-20)

- Added external reference extraction: PURLs, URLs, evidence, offsets, hashes.
- Added package/lockfile parsing for npm, PyPI, Cargo, Go, Ruby, Composer, Arch.
- Added new file types: lockfiles, `go.mod`, `go.sum`, `.SRCINFO`, DMG.
- Added package metadata and reference output views.
- Added source call-target metrics, including obfuscated command targets.
- Improved JS/PHP/protobuf/package/DMG identification.
- Improved Go buildinfo, Mach-O slicing, and rizin symbol offsets.
- Added pre-commit hook support.

## 1.0.1 (2026-06-14)

- Program Identity extraction — pulls publisher/package metadata from CRX, npm, nupkg, Rust crate, wheel, and xpi archives.
- JCL (z/OS Job Control Language) detection; PKGBUILD classified as shell.
- Panic-safe binary parsing — goblin wrapped to fail soft on malformed PE/Mach-O/ELF instead of aborting.
- Binary fixes — corrected Mach-O FAT and PE offsets; richer PE version/debug info.
- Scanning rework — consolidated string scanning, improved wide-char handling.
- Dependency updates and cleanup.

## 1.0.0 (2026-06-12)

### New Signals

- Added richer package ecosystem identification: Android/Alpine APK, npm, Cargo crate, Ruby gem, Debian package, NuGet, VSIX, IPA, conda, egg, Arch/FreeBSD/macOS pkg.
- Added `.deb` identity features: package, version, architecture, maintainer, dependencies, installed size.
- Added `.gem` identity features: name, version, platform, homepage, authors, licenses, runtime/development dependency counts.
- Added more PE malware-relevant metrics, such as CLR managed resource count, max entropy, max size.

### Better Evidence Anchoring

- ELF dynamic imports now include offsets into `.dynstr`.
- Mach-O dylib references and code signatures now include offsets.
- Source member symbols now include byte offsets.

### Detection Quality

- Improved package disambiguation, especially Android vs Alpine `.apk`, npm `.tgz`, Arch/FreeBSD/macOS `.pkg`.
- Better AppleScript and pacman/AUR install-scriptlet detection.
- Reduced false positives by classifying unsupported OCaml, Vim, Lisp, SQL, Smali, patches/diffs, CSS-like files, and TS baselines as text instead of weakly guessing JS/Kotlin/Batch.

### Robustness For Large Corpora

- Hardened Tree-sitter extraction against panics, deep ASTs, huge query output, and scanner-risk cases.
- Added metrics such as `ast.depth_capped`, `source.query_limited.*`, and `source.ast_unavailable` so skipped/truncated AST extraction is explicit.
- Binary string extraction reuses existing PE/ELF/Mach-O parses, reducing duplicate parsing work.

### Breaking/Schema Notes

- `FileType::Pkg` became specific variants like `PkgMacos`, `PkgFreebsd`, and `PkgArch`.
- `Symbol::Member` now has optional `offset`.
- New source error stages: `SourceParse`, `SourceExtract`, `SourceAstWalk`.
- `pe.cert_table_size` moved from values to metrics.

## 0.9.5 (2026-06-09)

### Features

- Added Debian package metadata: package, version, architecture, maintainer, dependencies, and installed size.
- Added RubyGems metadata: name, version, platform, authors, licenses, homepage, and runtime deps.
- Split package ecosystems into distinct types, including Android/Alpine APK, npm, crate, conda, NuGet, IPA, VSIX, FreeBSD pkg, and Arch pkg.
- Added PE/.NET signals for managed resource entropy/size, suspicious VERSIONINFO identity text, `.reloc` overhang, and certificate table size.
- Improved AppleScript detection for plaintext macOS stealer scripts with random or unknown extensions.

### Performance

- Reuses parsed PE/ELF/Mach-O objects for string extraction instead of parsing binaries twice.
- Skips duplicate stng symbol/import extraction because filefacts already walks symbols itself.

### Bugfixes

- Hardened AST analysis against deeply nested source chains that could overflow the worker stack.
- Emits `ast.depth_capped` when hostile or generated source exceeds analysis depth.
- Reduced false positives by treating Vim, Lisp, SQL, Smali, diffs, and TS baseline files as text.
- Fixed archive disambiguation so legitimate `.apk` and `.pkg` ecosystem variants do not look like extension mismatches.

## 0.9.0 (2026-06-07)

### New language & format support

- Clojure and Windows Batch AST analysis (tree-sitter).
- AppleScript source detection.
- BEAM bytecode and FreeBSD zstd `.pkg` detection.
- `binding.gyp` parsed as JSON; Meson, Arch package metadata, and R Markdown/Quarto recognized.

### New facts & metrics

- Comments exposed as a matchable string tier; JS/TS/Go backtick strings no longer misread as comments; Lisp and Batch comment styles added.
- New obfuscation AST metrics: operator density, numeric arrays, XOR loops, const/string-return functions, identity functions, and more.
- Extension/content mismatch metrics name the transition (e.g. `binary_as_image`), with carve-outs for benign conventions.
- VBA identifier metrics: mean length, entropy, distinct trigger count.
- `binary.overall_entropy` emitted for every file type.
- Java constructors, C# qualified names, and import aliases (`import x as y`) surfaced.

### Detection accuracy

- Stylesheets treated as text, no longer misparsed as JavaScript.
- JS/Kotlin scoring fixed: `var`/`let`/`const` count for JS; `===` ignored in separator runs.
- Python relative imports keep their `.` prefix — no more false PyPI matches.
- PEs that goblin can't parse now get rizin section/import recovery.

### Performance & memory

- jemalloc tuned to release freed pages immediately: peak RSS −~60%.
- JSON output streams to stdout instead of building in memory.
- Tree-sitter queries compiled once and cached.

### API & maintenance

- Symbol objects slimmed: dropped `source`, `decl`, and rare rizin fields.
- Dependency updates.

## 0.8.0 (2026-05-28)

### Features

- Electron ASAR and Clojure support — new `.asar` archive parser and Clojure source identification.
- Generic JSON support — `.json` files are parsed into top-level keys (with a 75 KB cap; larger files stay analyzable as raw text).
- Broader file identification — more extensions in the fileid map, a dedicated PE extension map, and improved GitHub Actions workflow detection.

### Fixes

- Fixed a PDF `/Length` stream-end calculation bug that mis-bounded stream bodies when `endstream` had no preceding EOL.

### Hardening

- Capped AST recursion depth at 1000 to stop pathologically nested (generated/adversarial) source from overflowing the worker stack; `ast.max_depth` now saturates at the cap as a "deeply nested" signal.

### Internal

- Dependency updates and code cleanup.

## 0.7.0 (2026-05-26)

### New facts

- Markdown extractor — `markdown.first_heading` and deduped `markdown.github_repos[]`.
- `file.basename` / `file.stem` emitted whenever a path is supplied.
- Wheel outer-filename parsing: `whl.filename.{name_prefix,version,build,python_tag,abi_tag,platform_tag}` from the PEP 427 basename.
- PDB derived names — `pe.debug.pdb.basename` and `pe.debug.pdb.stem`.

### Hardening

- Tree-sitter scanner audit: per-grammar `ScannerAudit` table re-verified against locked crate sources; Python now models the actual combined delimiter + indent byte.
- Mach-O fat-binary panic fix — misclassified `CAFEBABE` Java `.class` no longer slices OOB on bogus `arch.offset`.
- Mach-O code-signature caps — Requirement-expression depth 32, plist depth 64, entitlement XML 1 MiB.
- CHM bounds arithmetic — directory / namelist / system walks converted to `checked_add` / `checked_mul`.
- `bytes_at::{u16,u32,u64}_{le,be}` helpers replace unchecked `try_into().unwrap()` reads.
- CLI — `--help` / `--version` no longer `process::exit`; readdir errors surface per-entry.

### Breaking API

- `unsafe_code = "deny"` (was warn).
- `FileId` fields private — use `file_type()`, `source()`, `extension_mismatch()`. `#[non_exhaustive]`.
- `ParseError.kind`/`.stage` are now `ErrorKind` / `Stage` enums (JSON wire form unchanged).
- `ArchiveMember` regrouped into `ArchiveCompression` / `ArchiveOwnership` / `ArchiveOffsets` sub-structs.
- VBA sentinel flattened to `filefacts::VBA_NON_LITERAL_SENTINEL`; rizin module no longer a re-export façade.
- `ParsedFile` is `#[must_use]`; `ParsedFile::strings()` renamed to `text()`.
- `Sections::from_iter_sections` removed in favour of standard `FromIterator`.

## 0.6.0 (2026-05-25)

### Breaking — schema v4 → v6

- Unified symbol model. The peer `Imports`, `Exports`, `Functions`, and `Ast` collections are collapsed into a single tagged `Symbols` enum with kinds `Import`, `Export`, `Function`, `Call`, `Member`, `Bind`, and `Identifier`. `Function.kind` is renamed to `decl`; `Function.calls` is renamed to `callees`. (v5)
- Strings split. `Strings` is replaced by two peers: `Text` (byte-scan ASCII + UTF-16LE — the strings(1) tier) and `Literals` (parser-extracted source string literals). The `StringCategory` enum and `ExtractedString.category` field are removed. (v6)

### New languages

- Perl, Groovy, Zig, Elixir, and Makefile join the tree-sitter language set.

### Source-analysis improvements

- Typed call arguments. Calls now emit an `Arg` enum carrying the actual literal value (`String { value }`, `Number { text, value, radix }`, `Identifier { name }`, `Bool { value }`, `Template { value }`, …), so rules can match on the literal directly instead of correlating against literals by offset.
- New `Identifier` symbol kind. Every bare-identifier leaf (variables, parameters, type names, call targets) is captured with first-seen offset, enabling naming-pattern rules.
- Subscript-as-member. `obj["constructor"]["constructor"](...)` now folds into a member chain instead of dropping out as a dynamic access, so JS sandbox-escape patterns land as `Member` symbols.
- Scanner-overflow guard. Files >2 MB, or Python sources whose estimated indent stack exceeds 450 levels, are skipped before parsing to avoid tree-sitter's external-scanner 1024-byte buffer abort in release builds.

### CLI

- New view flags: `--text`, `--literals`, `--symbols`, `--calls`, `--members`, `--binds`, `--identifiers`.
- Removed: `--strings`, `--ast` (replaced by the above).

## 0.5.0 (2026-05-24)

First release!

## Schema history

Output schema versions before 11:

- **Schema 9** — 75 value and metric keys renamed to one naming convention; section flags share one vocabulary; a `Reference` with no locatable position omits `offset`.
- **Schema 8** — located metrics serialize as `{"value", "spans"}`.
- **Schema 7** — the `Identity` view.
- **Schema 6** — `Strings` split into `Text` and `Literals`.
- **Schema 5** — `Imports`, `Exports`, `Functions` and `Ast` collapsed into the `Symbol` enum.
