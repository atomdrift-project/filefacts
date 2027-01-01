//! Fast file format identification by magic bytes, shebangs, and extensions.
//!
//! `fileid` identifies file formats with a content-first pipeline, one
//! ordered table of rules (`RULES`) where the first that claims the file
//! decides:
//!
//! 1. **Signatures** — magic bytes, shebangs and structural markers. Most sit
//!    in the first few bytes; some are read further in (a tar header at 257, an
//!    ISO volume descriptor at 32 KiB, a DMG trailer at the end), and archives
//!    are walked far enough to see which package layout they carry. The name
//!    never claims a type here; it only splits a signature that several
//!    formats share, where the bytes at hand cannot: OLE2 storage (Office or
//!    Installer, when the root directory is out of reach), SquashFS (a Snap),
//!    pickle protocols 2 and 3, Script Encoder output (JScript or VBScript), a
//!    Script Host carrier with junk before its root, and a tar or zip whose
//!    members name no package. A signature is then settled against the name
//!    where the two are known to meet (a server page's HTML prologue, a
//!    shebang on a script named for another language, `go.mod`).
//! 2. **Content rules** — formats a name and content establish together (a
//!    workflow, an extension manifest), document shapes, unmistakable marks
//!    and the language scorer, over a bounded window (a few KiB, plus the
//!    tail of a padded file; no tree-sitter)
//! 3. **Filename and extension fallback** — used only when content does not
//!    identify a stronger type; a body the name is wrong about is identified
//!    by content after all, down to the headerless programs (a DOS COM, known
//!    data shapes, shellcode) that nothing else can claim
//!
//! How far a name is believed against content is one column of the
//! [`FileType`] table, its extension strength: weak names and container names
//! whose signature is absent yield to content, a language name yields only to
//! a binary or plainly foreign body, and a name for a format defined by its
//! magic is wrong once the magic is absent. If no rule yields a result,
//! `detect` returns `None`.
//!
//! # Example
//!
//! ```
//! use filefacts::{FileId, FileType};
//!
//! let data = b"\x7fELF\x02\x01\x01\x00";
//! let id = FileId::from_bytes(data);
//! assert_eq!(id.file_type(), FileType::Elf);
//! ```

mod container;
mod data_shapes;
mod dos;
mod ext;
mod file_type;
mod go_module;
pub(crate) mod headerless_pe;
pub(crate) mod heuristics;
pub(crate) mod image4_trustcache;
mod magic;
use magic::is_program;
mod markdown;
mod marks;
mod package_layout;
mod perl_shell_shim;
pub(crate) mod phar;
mod php_tag;
mod raw_deflate;
mod resolve;
mod scripts;
mod shebang;
pub(crate) mod shellcode;
mod sniff;
mod text;
mod text_shapes;
mod torch;
mod xor_recover;
mod zip_probe;

pub use container::{ArchiveFormat, Compression, Container, container_of};
pub use file_type::{FileType, Group};
pub(crate) use magic::{looks_like_obfuscated_rtf, npy_pickle_offset};
pub use resolve::{declared_file_type, file_type, file_type_with};
pub(crate) use shebang::detect_shebang;
pub(crate) use torch::legacy_header as torch_protocol2_legacy_header;
pub use xor_recover::{PayloadTransform, XorPayload, detect_encoded_payload};

use std::path::Path;

use serde::Serialize;
use sniff::Sniff;
use stng::{RepeatingXorKey, recover_repeating_xor_pe};
use text::strip_utf8_bom;

use crate::formats::embedded_php;

/// Result of file-format identification.
///
/// `FileId` is the public face of file detection: it carries the
/// identified [`FileType`], the [`DetectionSource`] that determined it,
/// and a flag for cases where the file's extension disagrees with its
/// content. The detection pipeline never returns "unknown plus an
/// error" — failures collapse to [`FileType::Unknown`].
///
/// Access state through the accessor methods ([`Self::file_type`],
/// [`Self::source`], [`Self::extension_mismatch`]); the fields stay
/// crate-private so new state can be added without breaking
/// downstream consumers.
///
/// Serialized as `file_type`, `source`, `extension_mismatch` and
/// `mismatch_ext_type`; the last two are derived from how the extension
/// relates to the content.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct FileId {
    pub(crate) file_type: FileType,
    pub(crate) source: DetectionSource,
    /// How the extension relates to the content, benign conventions already
    /// excused. [`Self::extension_mismatch`] and the extension's type are
    /// read from it, so the two cannot disagree.
    pub(crate) ext_match: ExtensionMatch,
    /// The key of a PE under a repeating XOR key; see [`identify`].
    pub(crate) xor_pe_key: Option<RepeatingXorKey>,
    /// Any repeating-XOR payload recovered during identification (PE, ELF,
    /// Mach-O, archive, or script).
    pub(crate) xor_payload: Option<XorPayload>,
}

impl Serialize for FileId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("FileId", 4)?;
        state.serialize_field("file_type", &self.file_type)?;
        state.serialize_field("source", &self.source)?;
        state.serialize_field("extension_mismatch", &self.extension_mismatch())?;
        state.serialize_field("mismatch_ext_type", &self.mismatch_ext_type())?;
        state.end()
    }
}

impl FileId {
    /// Identify a byte slice without reference to any filename.
    ///
    /// Equivalent to passing an empty path to [`Self::from_path_and_bytes`].
    /// Always succeeds; unidentifiable input is reported as
    /// `FileType::Unknown` rather than as an error.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self::from_path_and_bytes(Path::new(""), bytes)
    }

    /// Identify a byte slice with the original filename / extension
    /// available. Extensions inform the result only as a tiebreaker —
    /// content always wins when magic bytes are conclusive.
    #[must_use]
    pub fn from_path_and_bytes(path: &Path, bytes: &[u8]) -> Self {
        // Detection runs many hand-written heuristics over untrusted bytes; a
        // panic in one must not take the caller down with it.
        let identified = crate::panic_guard::catch_infallible(|| identify(path, bytes)).ok();
        let Some((detection, xor_pe_key, xor_payload)) = identified else {
            tracing::debug!(
                target: "filefacts::fileid",
                path = %path.display(),
                len = bytes.len(),
                "identification panicked; reporting unknown"
            );
            return Self {
                source: DetectionSource::Failed,
                ..Self::forced(FileType::Unknown)
            };
        };
        match detection {
            // `identify` has already excused the benign format conventions,
            // so this is the same answer `detect` gives.
            Some(d) => Self {
                file_type: d.file_type,
                source: d.source,
                ext_match: d.ext_match,
                xor_pe_key,
                xor_payload,
            },
            None => Self {
                file_type: FileType::Unknown,
                source: DetectionSource::Unidentified,
                ext_match: ExtensionMatch::Consistent,
                xor_pe_key: None,
                xor_payload: None,
            },
        }
    }

    /// Construct a `FileId` for a caller-known type, bypassing the
    /// detection pipeline entirely.
    ///
    /// Use when the language is established by surrounding context that the
    /// bytes themselves don't carry: the inner body of an interpreter
    /// inline-code invocation (`python3 -c "<code>"`, `node -e '<code>'`)
    /// has no shebang, extension, or magic, so [`from_path_and_bytes`]
    /// would fall back to [`FileType::Unknown`] and skip source parsing.
    /// The reported [`source`](Self::source) is [`DetectionSource::Forced`];
    /// no extension comparison is made, so `extension_mismatch` is `false`.
    ///
    /// [`from_path_and_bytes`]: Self::from_path_and_bytes
    #[must_use]
    pub fn forced(file_type: FileType) -> Self {
        Self {
            file_type,
            source: DetectionSource::Forced,
            ext_match: ExtensionMatch::Consistent,
            xor_pe_key: None,
            xor_payload: None,
        }
    }

    /// The identified file type.
    #[must_use]
    pub fn file_type(&self) -> FileType {
        self.file_type
    }

    /// For opaque data that is a PE under a repeating XOR key, the key that
    /// decodes it. Recovered once, during identification.
    #[must_use]
    pub fn xor_pe_key(&self) -> Option<RepeatingXorKey> {
        self.xor_pe_key
    }

    /// For opaque data that decodes under a repeating XOR key to any
    /// recognized executable, archive, or script format, the recovered key
    /// and target [`FileType`]. Recovered once, during identification.
    #[must_use]
    pub fn xor_payload(&self) -> Option<XorPayload> {
        self.xor_payload
    }

    /// How the type was determined.
    #[must_use]
    pub fn source(&self) -> DetectionSource {
        self.source
    }

    /// `true` when content-based detection disagrees with the file's
    /// extension. Useful as a low-friction evasion signal. Benign format
    /// conventions (AppleDouble sidecars, Android APK, XHTML, FreeBSD pkg)
    /// are excluded.
    #[must_use]
    pub fn extension_mismatch(&self) -> bool {
        self.ext_match.is_mismatch(self.source)
    }

    /// When [`Self::extension_mismatch`] holds, the type the *extension*
    /// implied (`None` when the extension is unrecognized). Lets callers
    /// describe the mismatch as a content-group→extension-group transition
    /// without deciding, here, whether that transition is dangerous.
    fn mismatch_ext_type(&self) -> Option<FileType> {
        if self.extension_mismatch() {
            self.ext_match.extension_type(self.file_type)
        } else {
            None
        }
    }

    /// When [`Self::extension_mismatch`] holds, the [`Group`] labels of the
    /// `(content, extension)` transition — e.g. `("native", "images")` for a
    /// PE named `.png`. The extension group is `"unknown"` when the extension
    /// is unrecognized (e.g. `.woff2` carrying a PE).
    ///
    /// This deliberately reports *what kind* of mismatch occurred and leaves
    /// the severity call to the consumer: a `.docx` named `.doc`
    /// (`documents`→`documents`) is mundane, while a PE named `.jpeg`
    /// (`native`→`images`) is a masquerade. Returns `None` when there is no
    /// genuine mismatch.
    #[must_use]
    pub fn extension_mismatch_transition(&self) -> Option<(&'static str, &'static str)> {
        if !self.extension_mismatch() {
            return None;
        }
        let content = self.file_type.group().label();
        let ext = self
            .mismatch_ext_type()
            .map_or("unknown", |ft| ft.group().label());
        Some((content, ext))
    }
}

/// How the file type was identified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionSource {
    /// A signature in the bytes: a magic number where the format puts it (at
    /// the start, at a fixed offset, in a trailer) or a structure that parses
    /// (an archive's members, a manifest's JSON).
    Magic,
    /// Shebang line (`#!...`).
    Shebang,
    /// Well-known filename (e.g. `package.json`, `action.yml`).
    Filename,
    /// File extension mapping.
    Extension,
    /// Lightweight content heuristics (pattern matching).
    Heuristic,
    /// Extension overrode a shebang juke (e.g. `.js` file with `#!/bin/bash`).
    /// `extension_type()` returns the type the shebang claimed.
    ExtensionOverridesShebang,
    /// Type asserted by the caller via [`FileId::forced`] /
    /// [`crate::OpenOptions::file_type`], bypassing detection. Used when the language is
    /// already known from context the bytes alone don't carry — e.g. the
    /// inner source of a `python3 -c "<code>"` payload, whose extracted
    /// body has no shebang, extension, or magic to detect.
    Forced,
    /// No rule identified the file, so the type is [`FileType::Unknown`].
    Unidentified,
    /// Detection panicked on these bytes, so the type is
    /// [`FileType::Unknown`]. [`crate::ParsedFile::errors`] records it under
    /// [`crate::Stage::Identify`].
    Failed,
}

/// What the file extension implies about the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtensionMatch {
    /// Extension maps to the same type as content detection, or no extension present.
    Consistent,
    /// Extension maps to a different known type.
    Different(FileType),
    /// Extension is present but not recognized by fileid.
    Unknown,
    /// The extension was believed over a shebang naming another scripting
    /// language (see [`shebang_jukes`]), so the detected type is the
    /// extension's. Holds the type the shebang claimed.
    ShebangClaimed(FileType),
    /// The extension disagrees with the content by a known format convention
    /// (see [`CONVENTIONS`]), so it is not reported as a mismatch. Holds the
    /// type the extension implies, when it is known.
    Conventional(Option<FileType>),
}

impl ExtensionMatch {
    /// How the type the name of `sniff` implies relates to `detected`, the
    /// type the content was identified as. An extension fileid does not know
    /// is `Unknown` only when it names something; see [`has_named_extension`].
    fn of(sniff: &Sniff<'_>, detected: FileType) -> Self {
        match sniff.ext_type() {
            Some(e) if e != detected => Self::Different(e),
            None if has_named_extension(sniff.path) => Self::Unknown,
            Some(_) | None => Self::Consistent,
        }
    }

    /// Whether this disagreement is reported as a mismatch for a type that
    /// was found by `source`. A type taken from the name has nothing to
    /// disagree with.
    fn is_mismatch(self, source: DetectionSource) -> bool {
        matches!(
            source,
            DetectionSource::Magic
                | DetectionSource::Shebang
                | DetectionSource::Heuristic
                | DetectionSource::ExtensionOverridesShebang
        ) && matches!(
            self,
            Self::Different(_) | Self::Unknown | Self::ShebangClaimed(_)
        )
    }

    /// The type the extension implies, where it differs from the content
    /// or was believed over a shebang; `detected` is the type identified.
    fn extension_type(self, detected: FileType) -> Option<FileType> {
        match self {
            Self::Different(ft) | Self::Conventional(Some(ft)) => Some(ft),
            Self::ShebangClaimed(_) => Some(detected),
            Self::Consistent | Self::Unknown | Self::Conventional(None) => None,
        }
    }
}

/// Result of file format identification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Detection {
    /// The identified file type.
    pub file_type: FileType,
    /// How we identified it.
    pub source: DetectionSource,
    /// Relationship between detected type and file extension.
    ext_match: ExtensionMatch,
}

impl Detection {
    /// `file_type`, found by `source`, set against what the name of `sniff`
    /// implies.
    fn found(sniff: &Sniff<'_>, file_type: FileType, source: DetectionSource) -> Self {
        Self {
            file_type,
            source,
            ext_match: ExtensionMatch::of(sniff, file_type),
        }
    }

    /// `file_type`, found by content heuristics.
    fn heuristic(sniff: &Sniff<'_>, file_type: FileType) -> Self {
        Self::found(sniff, file_type, DetectionSource::Heuristic)
    }

    /// A type the name agrees with: the name's own claim, or one content
    /// established with nothing in the name to contradict it.
    fn named(file_type: FileType, source: DetectionSource) -> Self {
        Self {
            file_type,
            source,
            ext_match: ExtensionMatch::Consistent,
        }
    }

    /// `file_type`, found by content heuristics in a body its name is wrong
    /// about; `named` is the type the name claimed.
    fn misnamed(file_type: FileType, named: FileType) -> Self {
        Self {
            file_type,
            source: DetectionSource::Heuristic,
            ext_match: ExtensionMatch::Different(named),
        }
    }

    /// True when content-based detection identified a different type than
    /// the file's extension implies.
    ///
    /// This covers two cases:
    /// - Extension maps to a *different* known type than content detected
    /// - Extension is present but *unknown* to fileid (e.g. `.woff2` containing PE)
    ///
    /// Returns false when:
    /// - Detection was extension/filename-based (no conflict possible)
    /// - The file has no extension
    /// - The extension maps to the same type as content detection
    /// - The disagreement is a known format convention (AppleDouble sidecars,
    ///   Android/Alpine APK, package-specific archives, XHTML), as for
    ///   [`FileId::extension_mismatch`]
    #[must_use]
    pub fn extension_mismatch(&self) -> bool {
        self.ext_match.is_mismatch(self.source)
    }

    /// True when content was identified as a script language but the
    /// shebang juked toward a different scripting language. Callers can
    /// use this to label the mismatch as "shebang juke" rather than the
    /// generic extension/content disagreement.
    #[must_use]
    pub fn is_shebang_juke(&self) -> bool {
        self.source == DetectionSource::ExtensionOverridesShebang
    }

    /// The file type implied by the extension, if any.
    /// `None` when the extension is absent, unrecognized, or matches the
    /// detected type. After a shebang juke ([`Self::is_shebang_juke`]) the
    /// extension was believed, so its type is the detected type.
    #[must_use]
    pub fn extension_type(&self) -> Option<FileType> {
        self.ext_match.extension_type(self.file_type)
    }

    /// The scripting language a shebang claimed when the extension was
    /// believed over it ([`Self::is_shebang_juke`]).
    #[must_use]
    pub fn shebang_type(&self) -> Option<FileType> {
        match self.ext_match {
            ExtensionMatch::ShebangClaimed(ft) => Some(ft),
            _ => None,
        }
    }

    /// `self`, with a mismatch that is a known format convention no longer
    /// reported as one.
    fn excuse_convention(mut self, sniff: &Sniff<'_>) -> Self {
        if !self.extension_mismatch() {
            return self;
        }
        let ext = self.extension_type();
        let case = Convention {
            sniff,
            ext,
            content: self.file_type,
        };
        if let Some(&(name, _)) = CONVENTIONS.iter().find(|(_, holds)| holds(&case)) {
            tracing::debug!(
                target: "filefacts::fileid",
                convention = name,
                file_type = %self.file_type,
                extension = ?ext,
                "extension mismatch excused by format convention"
            );
            self.ext_match = ExtensionMatch::Conventional(ext);
        }
        self
    }
}

/// True when a shebang→extension mismatch should be treated as evasion.
///
/// Specifically: a shell shebang on a file whose extension claims a different
/// scripting language. We treat the extension as authoritative in this case.
/// We deliberately do NOT generalise to all script-vs-script mismatches —
/// `#!/usr/bin/env python3` on a `.py` file with no other indicators is fine.
fn shebang_jukes(detected: FileType, ext_type: FileType) -> bool {
    matches!(detected, FileType::Shell)
        && matches!(
            ext_type,
            FileType::JavaScript
                | FileType::TypeScript
                | FileType::Python
                | FileType::Ruby
                | FileType::Php
                | FileType::Perl
                | FileType::Lua
        )
}

/// An extension/content disagreement weighed against the known conventions.
struct Convention<'s, 'a> {
    sniff: &'s Sniff<'a>,
    /// The type the extension implies, when fileid knows it.
    ext: Option<FileType>,
    /// The type the content was identified as.
    content: FileType,
}

impl Convention<'_, '_> {
    fn name_ends_ci(&self, suffix: &str) -> bool {
        ext::name_ends_with_ci(self.sniff.path, suffix)
    }

    /// The legacy PyTorch and `torch.save` model suffixes.
    fn torch_model_name(&self) -> bool {
        [".pt", ".pth", ".ckpt"]
            .iter()
            .any(|suffix| self.name_ends_ci(suffix))
    }
}

/// Whether a convention holds for a disagreement.
type Holds = fn(&Convention<'_, '_>) -> bool;

/// The format conventions under which an extension and the content disagree
/// benignly, so the disagreement is not an evasion signal. The first that
/// holds excuses the mismatch; the name is logged.
const CONVENTIONS: &[(&str, Holds)] = &[
    // macOS AppleDouble sidecars (`._name`) carry resource-fork bytes whose
    // type intentionally differs from the extension.
    ("appledouble_sidecar", |c| {
        c.sniff
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("._"))
    }),
    // Apple localized `.strings` files use either binary or XML property
    // lists. This says nothing about code disguised under that suffix.
    ("apple_strings_plist", |c| {
        c.content == FileType::Plist && c.name_ends_ci(".strings")
    }),
    // Provisioning profiles carry their plist inside CMS SignedData. That
    // envelope is validated by content detection; the suffix grants no trust.
    ("apple_provisioning_plist", |c| {
        c.content == FileType::Plist
            && c.sniff.data.first() == Some(&0x30)
            && (c.name_ends_ci(".provisionprofile") || c.name_ends_ci(".mobileprovision"))
    }),
    // Legacy PyTorch uses pickle plus raw storage under its model suffixes.
    // Its native magic and version framing are required; the suffix grants
    // no trust.
    ("torch_legacy_pickle", |c| {
        c.content == FileType::Pickle && c.torch_model_name() && torch::legacy_header(c.sniff.data)
    }),
    // NumPy `.npy` arrays with an object dtype (`|O`) serialize their items
    // as a Python pickle right after the validated `\x93NUMPY` header.
    ("numpy_object_pickle", |c| {
        c.content == FileType::Pickle
            && c.name_ends_ci(".npy")
            && magic::npy_pickle_offset(c.sniff.data).is_some()
    }),
    // Joblib transparently wraps pickle streams in zlib, gzip, bz2, xz, or
    // lzma while keeping the `.joblib` suffix.
    ("joblib_compressed_pickle", |c| {
        c.name_ends_ci(".joblib")
            && matches!(
                c.content,
                FileType::Zlib | FileType::Gz | FileType::Bz2 | FileType::Xz | FileType::Lzma
            )
    }),
    // Modern torch.save and TorchScript keep those suffixes around a ZIP
    // carrier. Central-directory and serialization-role framing is required;
    // an arbitrary ZIP renamed `.pt` still disagrees with its suffix.
    ("torch_zip_carrier", |c| {
        c.content == FileType::Zip && c.torch_model_name() && torch::recognized(c.sniff)
    }),
    // Formats written in YAML or JSON: refining the generic document type to
    // the specific one is agreement about the same file.
    ("yaml_dialect", |c| {
        c.ext == Some(FileType::Yaml)
            && matches!(c.content, FileType::GithubActions | FileType::PnpmLock)
    }),
    ("npm_lockfile_json", |c| {
        c.ext == Some(FileType::Json) && c.content == FileType::PackageLockJson
    }),
    // A phar is also written as a plain tar or zip archive.
    ("phar_container", |c| {
        c.ext == Some(FileType::Phar) && matches!(c.content, FileType::Tar | FileType::Zip)
    }),
    // An XML plist is an XML document. A binary plist named `.xml` still
    // disagrees with that serialization and is not excused.
    ("xml_plist", |c| {
        let head = c.sniff.data.trim_ascii_start();
        c.ext == Some(FileType::Xml)
            && c.content == FileType::Plist
            && (head.starts_with(b"<?xml") || head.starts_with(b"<plist"))
    }),
    // `.sig` is shared by OpenPGP and certificate-bearing signature
    // containers; both are detached signatures.
    ("signature_sidecar", |c| {
        c.ext == Some(FileType::PgpSignature)
            && c.content == FileType::CertificateSignature
            && (c.name_ends_ci(".sig") || c.name_ends_ci(".sign"))
    }),
    // An Image4 payload name agrees with the trust cache it carries.
    ("image4_payload", |c| {
        c.content == FileType::Image4TrustCache
            && (c.name_ends_ci(".im4p") || c.name_ends_ci(".trustcache"))
    }),
    // `.exe` is shared by the older 16-bit Windows NE format and PE.
    ("ne_executable", |c| {
        c.ext == Some(FileType::Pe) && c.content == FileType::Ne && c.name_ends_ci(".exe")
    }),
    // A 16-bit DOS MZ program is typed `Data` for generic byte analysis,
    // but `.exe` (and `.com`, which DOS loads by its MZ header) is its name.
    ("dos_mz_executable", |c| {
        c.content == FileType::Data
            && (c.name_ends_ci(".exe") || c.name_ends_ci(".com"))
            && dos::looks_like_dos_mz(c.sniff.data)
    }),
    // `.apk` names Android's zip and Alpine's gzip tar; the container
    // decides which, and `.pkg` names macOS, FreeBSD and Arch packages.
    ("shared_package_suffix", |c| {
        (ext::names_apk(c.sniff.path)
            && matches!(c.content, FileType::ApkAndroid | FileType::ApkAlpine))
            || (c.name_ends_ci(".pkg")
                && matches!(c.content, FileType::PkgFreebsd | FileType::PkgArch))
    }),
    // The content refined a generic archive name to the package it holds
    // (an npm `.tgz`, a Go module `.zip`, an OCI `.tar`): same container,
    // same compression, so the name and the bytes agree on the archive.
    ("package_in_generic_archive", |c| {
        let data = c.sniff.data;
        c.ext.is_some_and(|ext| {
            let named = container_of(ext, data).or_else(|| {
                // A bare codec name wraps whatever tar the content holds.
                let codec = codec_of(ext)?;
                container_of(c.content, data).filter(|inner| inner.compression == codec)
            });
            named.is_some() && named == container_of(c.content, data)
        })
    }),
    // A Windows Script Host job or component declares its own language, and
    // JScript is as much at home in a `.wsf` / `.wsc` as VBScript.
    ("script_host_language", |c| {
        c.ext == Some(FileType::Vbs)
            && c.content == FileType::JavaScript
            && (c.name_ends_ci(".wsf") || c.name_ends_ci(".wsc"))
    }),
    // Rust `insta` test snapshots are readable text named `.snap`, which is
    // also the snap package suffix. The snapshot front matter is required;
    // other text named `.snap` still disagrees with the package format.
    ("insta_snapshot", |c| {
        c.ext == Some(FileType::Snap)
            && c.content == FileType::Text
            && c.sniff.data.starts_with(b"---\nsource: ")
    }),
    // XHTML served with a `.html` extension but parsed as XML.
    ("xhtml", |c| {
        let head = c.sniff.data.get(..4096).unwrap_or(c.sniff.data);
        c.ext == Some(FileType::Html)
            && c.content == FileType::Xml
            && (text::contains_ci(head, b"<!doctype html") || text::contains_ci(head, b"<html"))
    }),
];

/// The codec a single-file compression type names.
const fn codec_of(ft: FileType) -> Option<Compression> {
    match ft {
        FileType::Gz => Some(Compression::Gzip),
        FileType::Bz2 => Some(Compression::Bzip2),
        FileType::Xz => Some(Compression::Xz),
        FileType::Lzma => Some(Compression::Lzma),
        FileType::Zst => Some(Compression::Zstd),
        _ => None,
    }
}

/// Detect file type from content + path. Content is trusted first, extension as fallback.
///
/// Returns `None` if the file format cannot be identified. This is the same
/// detection [`FileId::from_path_and_bytes`] makes, benign extension
/// conventions included; only the XOR key of [`FileId::xor_pe_key`] is not
/// carried.
#[must_use]
pub fn detect(path: &Path, data: &[u8]) -> Option<Detection> {
    identify(path, data).0
}

/// [`detect`], plus the key when the file is a PE under a repeating XOR key,
/// as droppers ship their payload inside a jar or package (`hvnc.enc`,
/// `payload.bin`). Magic cannot see such a file; as Data it reaches the
/// generic analyzer, and the key lets the consumer decode the image. It is
/// recovered from known plaintext and checked against the PE header, so this
/// cannot claim random bytes. Only opaque outcomes (Data, or nothing
/// recognised) and GIF-signature carriers are tried. A GIF header can front an
/// encoded PE without changing its bytes; retain the carrier identity and
/// expose the independently validated key.
pub(crate) fn identify(
    path: &Path,
    data: &[u8],
) -> (
    Option<Detection>,
    Option<RepeatingXorKey>,
    Option<XorPayload>,
) {
    let sniff = Sniff::new(path, data);
    let known = detect_known(&sniff);
    // A PE whose loader-ignored magics were wiped reads as opaque data; its
    // surviving headers are what identify it.
    if known
        .as_ref()
        .is_none_or(|d| matches!(d.file_type, FileType::Data | FileType::Unknown))
        && let Some(header) = headerless_pe::locate(data)
    {
        tracing::debug!(
            target: "filefacts::fileid",
            path = %path.display(),
            len = data.len(),
            nt_offset = header.nt_offset(),
            wiped = ?header.fields().iter().map(|f| f.name()).collect::<Vec<_>>(),
            "PE with wiped header magics"
        );
        return (
            Some(Detection::heuristic(&sniff, FileType::Pe).excuse_convention(&sniff)),
            None,
            None,
        );
    }
    let (detection, pe_key, xor_payload) = match known {
        Some(d) if d.file_type == FileType::Gif => {
            let pe_key = recover_repeating_xor_pe(data);
            let payload = pe_key.and_then(XorPayload::from_pe_key);
            (Some(d), pe_key, payload)
        }
        Some(d) if d.file_type == FileType::Data => {
            if let Some(pe_key) = recover_repeating_xor_pe(data) {
                (Some(d), Some(pe_key), XorPayload::from_pe_key(pe_key))
            } else {
                (Some(d), None, xor_recover::recover_generic(data))
            }
        }
        // A heavily zero-padded ELF XORed with an ASCII key (e.g. `Jv42`) can
        // read as mostly printable ASCII and trigger `text_document`; check
        // exact 1..=8-byte ELF headers (~15 ns) before accepting bare Text.
        // Also recover when a `.txt`-named file actually holds binary bytes
        // (`binary_not_source`), or when an unknown-extension file landed in
        // `named_text` with ASCII-only XOR gibberish (missing normal text
        // whitespace). Normal `.txt` prose never enters generic XOR recovery.
        Some(d) if d.file_type == FileType::Text => {
            if let Some(payload) = xor_recover::recover_elf_direct(data) {
                (
                    Some(Detection::named(FileType::Data, DetectionSource::Heuristic)),
                    None,
                    Some(payload),
                )
            } else if sniff.binary_not_source() {
                if let Some(pe_key) = recover_repeating_xor_pe(data) {
                    (
                        Some(Detection::named(FileType::Data, DetectionSource::Heuristic)),
                        Some(pe_key),
                        XorPayload::from_pe_key(pe_key),
                    )
                } else if let Some(payload) = xor_recover::recover_generic(data) {
                    (
                        Some(Detection::named(FileType::Data, DetectionSource::Heuristic)),
                        None,
                        Some(payload),
                    )
                } else {
                    (Some(d), None, None)
                }
            } else if !xor_recover::has_normal_text_whitespace(data)
                && let Some(payload) = xor_recover::recover_generic(data)
            {
                (
                    Some(Detection::named(FileType::Data, DetectionSource::Heuristic)),
                    None,
                    Some(payload),
                )
            } else {
                (Some(d), None, None)
            }
        }
        Some(d) => (Some(d), None, None),
        None => {
            if let Some(pe_key) = recover_repeating_xor_pe(data) {
                // An unrecognised extension (`.enc`) says nothing that opaque
                // data contradicts.
                (
                    Some(Detection::named(FileType::Data, DetectionSource::Heuristic)),
                    Some(pe_key),
                    XorPayload::from_pe_key(pe_key),
                )
            } else if let Some(payload) = xor_recover::recover_generic(data) {
                (
                    Some(Detection::named(FileType::Data, DetectionSource::Heuristic)),
                    None,
                    Some(payload),
                )
            } else {
                // Nothing recognised the file. A DOS COM in a store that names
                // files by hash has no `.com` to go on, and carved shellcode has
                // no name at all; Unknown is not analyzed, so the program shape
                // is the last word.
                (
                    headerless_program(&sniff).map(|ft| Detection::heuristic(&sniff, ft)),
                    None,
                    None,
                )
            }
        }
    };
    if let Some(payload) = xor_payload {
        tracing::debug!(
            target: "filefacts::fileid",
            key_len = payload.period(),
            offset = payload.offset(),
            payload_type = payload.file_type().label(),
            "repeating-XOR payload key recovered"
        );
    }
    (
        detection.map(|d| d.excuse_convention(&sniff)),
        pe_key,
        xor_payload,
    )
}

/// One identification rule: the verdict it reaches on the sniffed input, or
/// `None` to pass to the next.
type Rule = fn(&Sniff<'_>) -> Option<Detection>;

/// The rules [`identify`] tries, in priority order; the first verdict wins.
/// Each is named for the decision log.
const RULES: &[(&str, Rule)] = &[
    ("signature", signature),
    ("python_core_metadata", python_core_metadata),
    ("github_actions_workflow", github_actions_workflow),
    ("chrome_manifest", chrome_manifest),
    ("jest_snapshot", jest_snapshot),
    ("batch_polyglot", batch_polyglot),
    ("text_document", text_document),
    ("markdown_document", markdown_document),
    ("pod_document", pod_document),
    ("unmistakable_mark", unmistakable_mark),
    ("powershell_named_postscript", powershell_named_postscript),
    ("cmake", cmake),
    ("pyproject", pyproject),
    ("lua_after_long_literal", lua_after_long_literal),
    ("language_score", language_score),
    ("filename", filename),
    ("named_text", named_text),
    ("foreign_body", foreign_body),
    ("binary_unit_file", binary_unit_file),
    ("extension", extension),
];

/// A Lua script can put a large encoded literal before all of its scored
/// syntax. Read past that complete assignment before asking the language
/// scorer; a window cut inside a quoted string is not source code.
fn lua_after_long_literal(sniff: &Sniff<'_>) -> Option<Detection> {
    let body = sniff.data.trim_ascii_start();
    let rest = body.strip_prefix(b"local ")?;
    let first = *rest.first()?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    let name_len = rest
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
        .count();
    let rest = rest
        .get(name_len..)?
        .trim_ascii_start()
        .strip_prefix(b"=")?
        .trim_ascii_start();
    let quote = *rest.first()?;
    if !matches!(quote, b'\'' | b'"') {
        return None;
    }
    // An escaped quote belongs to the literal, not its end.
    let mut escaped = false;
    for (i, &byte) in rest.iter().enumerate().skip(1).take(4 << 20) {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == quote {
            if i < heuristics::SCAN_LIMIT {
                return None;
            }
            let tail = rest.get(i + 1..)?.trim_ascii_start();
            return (tail.starts_with(b"local function ")
                && heuristics::detect_from_content(tail) == Some(FileType::Lua))
            .then(|| Detection::heuristic(sniff, FileType::Lua));
        } else if matches!(byte, b'\r' | b'\n') {
            return None;
        }
    }
    None
}

/// A Core Metadata header describes the file even when its long description
/// contains prose that resembles a programming language. For suffixed artifact
/// names, require a checksum suffix and all three mandatory fields.
fn python_core_metadata(sniff: &Sniff<'_>) -> Option<Detection> {
    let name = sniff.path.file_name()?.to_str()?;
    let canonical_name =
        |base: &str| base.eq_ignore_ascii_case("METADATA") || base.eq_ignore_ascii_case("PKG-INFO");
    let checksum_suffixed = name.rsplit_once('.').is_some_and(|(base, suffix)| {
        canonical_name(base)
            && matches!(suffix.len(), 12 | 64)
            && suffix.bytes().all(|b| b.is_ascii_hexdigit())
    });
    if !canonical_name(name) && !checksum_suffixed {
        return None;
    }
    let head = sniff.data.get(..sniff.data.len().min(8192))?;
    let mut metadata_version = false;
    let mut package_name = false;
    let mut version = false;
    for raw in head.split(|b| *b == b'\n') {
        let line = std::str::from_utf8(raw).ok()?.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            continue;
        }
        let (key, value) = line.split_once(':')?;
        let value = value.trim();
        if key.eq_ignore_ascii_case("metadata-version") {
            metadata_version = value.split_once('.').is_some_and(|(major, minor)| {
                !major.is_empty()
                    && !minor.is_empty()
                    && major.bytes().all(|b| b.is_ascii_digit())
                    && minor.bytes().all(|b| b.is_ascii_digit())
            });
        } else if key.eq_ignore_ascii_case("name") {
            package_name = !value.is_empty();
        } else if key.eq_ignore_ascii_case("version") {
            version = !value.is_empty();
        }
    }
    (metadata_version && package_name && version)
        .then(|| Detection::named(FileType::PkgInfo, DetectionSource::Filename))
}

/// Everything [`identify`] recognises without key recovery.
fn detect_known(sniff: &Sniff<'_>) -> Option<Detection> {
    let (rule, detection) = RULES
        .iter()
        .find_map(|&(name, rule)| rule(sniff).map(|d| (name, d)))?;
    tracing::debug!(
        target: "filefacts::fileid",
        rule,
        path = %sniff.path.display(),
        len = sniff.data.len(),
        file_type = %detection.file_type,
        source = ?detection.source,
        extension = ?sniff.ext_type(),
        mismatch = detection.extension_mismatch(),
        "identified"
    );
    Some(detection)
}

/// Magic bytes, shebangs and structural markers, settled against the name
/// where the two are known to meet.
fn signature(sniff: &Sniff<'_>) -> Option<Detection> {
    let (file_type, source) = magic::detect_from_sniff(sniff)?;
    let ext_ft = sniff.ext_type();
    // A Go module manifest is recognised by its grammar under any name; under
    // its canonical one, the name is what identifies it.
    if file_type == FileType::GoMod
        && sniff
            .claim()
            .is_some_and(|c| c.by_name && c.file_type == FileType::GoMod)
    {
        return Some(Detection::named(FileType::GoMod, DetectionSource::Filename));
    }
    if file_type == FileType::Html && scripts::html_prefixed_batch(sniff.data) {
        return Some(Detection::heuristic(sniff, FileType::Batch));
    }
    // cmd.exe reports a markup line it cannot run and carries on, so under a
    // batch name the line grammar decides what the file is.
    if matches!(file_type, FileType::Html | FileType::Xml | FileType::Svg)
        && ext_ft == Some(FileType::Batch)
        && sniff.evidence().verdict() == Some(FileType::Batch)
    {
        return Some(Detection::named(
            FileType::Batch,
            DetectionSource::Heuristic,
        ));
    }
    // A `.php` / `.jsp` / `.asp` / `.cfm` page often opens with an HTML or
    // XML prologue. That prologue is magic for markup, but the extension is
    // what the server executes, and everything outside the page's code
    // delimiters is its output. Prefer it; the prologue is not a different
    // type.
    if matches!(file_type, FileType::Html | FileType::Xml | FileType::Svg)
        && let Some(ext_type) = ext_ft.filter(|ft| is_server_page(*ft))
    {
        return Some(Detection::named(ext_type, DetectionSource::Extension));
    }
    // A saved page can open with a doctype and still be the server page a
    // few lines later. The mark replaces that HTML prologue the same way it
    // replaces a `.txt` name.
    if file_type == FileType::Html
        && let Some(marked) = sniff.unmistakable().filter(|ft| is_server_page(*ft))
    {
        return Some(Detection::heuristic(sniff, marked));
    }
    if source == DetectionSource::Shebang {
        // A Perl script that re-executes itself under Perl from a shell
        // shebang is Perl, as its name says.
        if file_type == FileType::Shell
            && ext_ft == Some(FileType::Perl)
            && perl_shell_shim::recognized(sniff.data)
        {
            return Some(Detection::named(FileType::Perl, DetectionSource::Heuristic));
        }
        // Shebang juke: the shebang is a 12-byte string an attacker can
        // prepend to any file; the extension is what the user or loader
        // treats the file as. JavaScript `.js` carrying `#!/bin/bash` is a
        // textbook static-analysis evasion, so the extension is believed
        // and the shebang's claim is kept beside it.
        if let Some(ext_type) = ext_ft.filter(|&ext| shebang_jukes(file_type, ext)) {
            return Some(Detection {
                file_type: ext_type,
                source: DetectionSource::ExtensionOverridesShebang,
                ext_match: ExtensionMatch::ShebangClaimed(file_type),
            });
        }
        // Node, Deno and Bun all run TypeScript, so a JavaScript-runtime
        // shebang on a `.ts` file names the runtime, not another language.
        if file_type == FileType::JavaScript && ext_ft == Some(FileType::TypeScript) {
            return Some(Detection::found(sniff, FileType::TypeScript, source));
        }
    }
    Some(Detection::found(sniff, file_type, source))
}

/// The server-page types, whose sources open with markup by design.
const fn is_server_page(ft: FileType) -> bool {
    matches!(
        ft,
        FileType::Php | FileType::Jsp | FileType::Asp | FileType::Cfml
    )
}

/// A GitHub Actions workflow outside `.github/workflows/`: a YAML name and
/// top-level `on:` and `jobs:` keys.
fn github_actions_workflow(sniff: &Sniff<'_>) -> Option<Detection> {
    if !(ext::name_ends_with_ci(sniff.path, ".yml") || ext::name_ends_with_ci(sniff.path, ".yaml"))
    {
        return None;
    }

    let text = std::str::from_utf8(sniff.data.get(..16 * 1024).unwrap_or(sniff.data)).ok()?;

    let mut has_on = false;
    let mut has_jobs = false;
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with("---") || line.starts_with('#') {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }

        let Some((key, _)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim_matches(|c| c == '\'' || c == '"' || c == ' ');
        match key {
            "on" => has_on = true,
            "jobs" => has_jobs = true,
            _ => {}
        }
        if has_on && has_jobs {
            return Some(Detection::found(
                sniff,
                FileType::GithubActions,
                DetectionSource::Heuristic,
            ));
        }
    }
    None
}

/// A Chrome extension manifest: `manifest.json` carrying `manifest_version`
/// and at least one Chrome-specific key. The name alone is shared with web
/// app manifests and container image indexes.
fn chrome_manifest(sniff: &Sniff<'_>) -> Option<Detection> {
    let named = sniff
        .path
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("manifest.json"));
    let has = |key: &[u8]| memchr::memmem::find(sniff.data, key).is_some();
    (named
        && has(b"\"manifest_version\"")
        && (has(b"\"permissions\"")
            || has(b"\"content_scripts\"")
            || has(b"\"background\"")
            || has(b"\"host_permissions\"")))
    .then(|| Detection::found(sniff, FileType::ChromeManifest, DetectionSource::Filename))
}

/// Jest's `.snap` files are CommonJS exports of template strings. The
/// strings often contain HTML, which must not make the wrapper a page or
/// send a text snapshot to the SquashFS extractor. Real filesystem
/// signatures have already won.
fn jest_snapshot(sniff: &Sniff<'_>) -> Option<Detection> {
    let body = sniff.data.trim_ascii_start();
    (matches!(sniff.ext_type(), Some(FileType::Snap | FileType::SquashFs))
        && body.starts_with(b"// Jest Snapshot v")
        && body
            .split(|b| *b == b'\n')
            .skip(1)
            .find(|line| !line.trim_ascii().is_empty())
            .is_some_and(|line| line.trim_ascii_start().starts_with(b"exports[")))
    .then(|| Detection::heuristic(sniff, FileType::JavaScript))
}

/// A real batch prologue precedes the binary body in BAT/COM hybrids.
/// Registered suffixes must not discard the same content evidence that
/// identifies the hybrid under an unknown or prose suffix.
fn batch_polyglot(sniff: &Sniff<'_>) -> Option<Detection> {
    (scripts::bom_disguised_batch(sniff.data)
        || ((sniff.binary_not_source() || dos::looks_like_dos_com(sniff))
            && scripts::binary_batch_prologue(sniff)))
    .then(|| Detection::heuristic(sniff, FileType::Batch))
}

/// A document in one of the [`text_shapes::TEXT_SHAPES`]: data or prose that
/// quotes a language without being one.
fn text_document(sniff: &Sniff<'_>) -> Option<Detection> {
    let shape = text_shapes::shape_of(sniff)?;
    tracing::debug!(target: "filefacts::fileid", shape, "text document shape");
    Some(Detection::heuristic(sniff, FileType::Text))
}

/// A document's fenced examples are not its execution language. Content
/// stays first for scripts renamed `.md`; actual Markdown needs both a
/// leading heading and a complete fenced block before this applies.
fn markdown_document(sniff: &Sniff<'_>) -> Option<Detection> {
    // No interpreter runs an `.mdx` file, so its front matter marks a page
    // however its body opens (JSX components, indented examples).
    let mdx_page = sniff
        .path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("mdx"))
        && sniff.data.starts_with(b"---\n");
    (sniff.ext_type() == Some(FileType::Markdown)
        && (mdx_page || markdown::document_structure(sniff.data)))
    .then(|| Detection::named(FileType::Markdown, DetectionSource::Heuristic))
}

/// Perl's POD documentation is prose whose indented examples are often C
/// or Perl. A `.pod` file that opens with a POD command (`=pod`, `=head1`,
/// `=encoding`) is the document, whatever its examples score as.
fn pod_document(sniff: &Sniff<'_>) -> Option<Detection> {
    let named_pod = sniff
        .path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pod"));
    let opens_with_command = sniff
        .data
        .trim_ascii_start()
        .strip_prefix(b"=")
        .and_then(<[u8]>::first)
        .is_some_and(u8::is_ascii_alphabetic);
    (named_pod && opens_with_command)
        .then(|| Detection::named(FileType::Text, DetectionSource::Heuristic))
}

/// One unmistakable mark beats the language scorer. It replaces a name that
/// yields to it (`.txt`, `.dat`, a container without its signature, a page),
/// no name at all, and a language name whose body carries not one token of
/// that language. A language the scorer cannot read cannot be shown absent,
/// so its name stays what it says.
fn unmistakable_mark(sniff: &Sniff<'_>) -> Option<Detection> {
    let marked = sniff.unmistakable()?;
    let irc_script = matches!(marked, FileType::Mirc | FileType::IrcII);
    // Marks are text syntax; object code can hold their bytes by chance (a
    // column-zero `x:` and a tab-led line read as a make target and recipe).
    // IRC marks already check the script control-byte set through the parser.
    if !irc_script && sniff.binary_not_source() {
        return None;
    }
    sniff
        .claim()
        .is_none_or(|c| {
            c.file_type == marked
                || c.yields_to_mark()
                // Saved mIRC scripts use INI extensions.
                || (irc_script && c.file_type == FileType::Text)
                || (c.claims_language() && heuristics::lacks_language_evidence(c.file_type, sniff))
        })
        .then(|| Detection::heuristic(sniff, marked))
}

/// `.ps` is shared by PostScript and PowerShell. Every PostScript document
/// opens with `%!`; without it, a body that reads as PowerShell, or as a
/// command line that starts it, is what its bytes say.
fn powershell_named_postscript(sniff: &Sniff<'_>) -> Option<Detection> {
    let data = sniff.data;
    if sniff.ext_type() != Some(FileType::PostScript)
        || sniff.text().trim_ascii_start().starts_with(b"%!")
    {
        return None;
    }
    let script = sniff
        .scored_type()
        .filter(|ft| matches!(ft, FileType::PowerShell | FileType::Batch))
        .or_else(|| {
            heuristics::has_powershell_char_code_array(data).then_some(FileType::PowerShell)
        })?;
    Some(Detection::heuristic(sniff, script))
}

/// CMake embeds compiler probes and arbitrary quoted strings, which can
/// outscore its command syntax as Lua or C. When its mandated entry point or
/// module extension carries recognizable CMake commands, the interpreter's
/// type stands.
fn cmake(sniff: &Sniff<'_>) -> Option<Detection> {
    const COMMANDS: [&[u8]; 9] = [
        b"cmake_minimum_required",
        b"cmake_policy",
        b"project",
        b"add_library",
        b"add_executable",
        b"target_link_libraries",
        b"find_package",
        b"configure_file",
        b"add_custom_command",
    ];
    if sniff.ext_type() != Some(FileType::Cmake) {
        return None;
    }
    let data = sniff.data;
    data.get(..16384)
        .unwrap_or(data)
        .split(|b| *b == b'\n')
        .any(|line| {
            let line = line.trim_ascii_start();
            line.iter()
                .position(|b| *b == b'(')
                .and_then(|open| line.get(..open))
                .is_some_and(|name| {
                    let name = name.trim_ascii_end();
                    COMMANDS
                        .iter()
                        .any(|command| name.eq_ignore_ascii_case(command))
                })
        })
        .then(|| Detection::named(FileType::Cmake, DetectionSource::Heuristic))
}

/// Python project declarations re-collected without their mandated name.
/// The document is parsed and PEP 621-specific fields are required; a
/// generic `[project]` table or a quoted example is insufficient.
fn pyproject(sniff: &Sniff<'_>) -> Option<Detection> {
    let data = sniff.data;
    if !sniff
        .ext_type()
        .is_none_or(|ft| matches!(ft, FileType::Text | FileType::PyProjectToml))
        || data.len() > 1024 * 1024
        || memchr::memmem::find(data, b"[project]").is_none()
    {
        return None;
    }
    let table: toml::Table = std::str::from_utf8(data).ok()?.parse().ok()?;
    let project = table.get("project")?.as_table()?;
    (project.get("name").is_some_and(toml::Value::is_str)
        && project
            .get("requires-python")
            .is_some_and(toml::Value::is_str)
        && project
            .get("dependencies")
            .is_some_and(toml::Value::is_array))
    .then(|| Detection::heuristic(sniff, FileType::PyProjectToml))
}

/// The language scorer replaces a name that yields to it, or none.
/// Ordinary source extensions stay authoritative: keyword scoring is too
/// weak to override `.go`, `.js`, `.swift`.
fn language_score(sniff: &Sniff<'_>) -> Option<Detection> {
    if !sniff.claim().is_none_or(ext::Claim::yields_to_scorer) {
        return None;
    }
    let file_type = sniff.scored_type()?;
    // README examples score as JavaScript. Text that cannot even begin a
    // program is not a script renamed `.md`.
    if matches!(file_type, FileType::JavaScript | FileType::TypeScript)
        && (sniff.ext_type() == Some(FileType::Markdown) || is_bare_readme(sniff.path))
        && markdown::opens_as_prose(sniff.data)
    {
        return None;
    }
    // `# Title` is a comment to PowerShell and a heading in a README, where a
    // command or two may stand on lines of their own.
    if file_type == FileType::PowerShell
        && !sniff.evidence().conclusive(file_type)
        && (sniff.ext_type() == Some(FileType::Markdown) || is_bare_readme(sniff.path))
        && sniff.text().trim_ascii_start().starts_with(b"# ")
    {
        return None;
    }
    Some(Detection::heuristic(sniff, file_type))
}

/// A README with no extension is prose under the same rule as a Markdown one.
fn is_bare_readme(path: &std::path::Path) -> bool {
    path.file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("README"))
}

/// Content has had the first chance to identify the body. An exact filename
/// is the fallback when its bytes carry no stronger evidence.
fn filename(sniff: &Sniff<'_>) -> Option<Detection> {
    let claim = sniff.claim().filter(|c| c.by_name)?;
    Some(Detection::named(claim.file_type, DetectionSource::Filename))
}

/// Text under an unknown suffix, or with a matching UTF-16 byte-order mark.
/// A marked UTF-16 text stream can have no source-language tokens in the
/// sampled head and tail, including after single-file decompression.
/// A printable head is not enough: Core Data's `.omo` opens with 64 ASCII
/// bytes and is mostly NULs after them, so the body must not be binary.
fn named_text(sniff: &Sniff<'_>) -> Option<Detection> {
    let marked_utf16 = match sniff.data {
        [0xff, 0xfe, body @ ..] => {
            text::utf16_lanes(body.get(..heuristics::SCAN_LIMIT).unwrap_or(body))
                == Some(crate::bytes::Endian::Little)
        }
        [0xfe, 0xff, body @ ..] => {
            text::utf16_lanes(body.get(..heuristics::SCAN_LIMIT).unwrap_or(body))
                == Some(crate::bytes::Endian::Big)
        }
        _ => false,
    };
    (sniff.claim().is_none()
        && !sniff.data.is_empty()
        && (marked_utf16
            || (has_named_extension(sniff.path)
                && text::head_is_text(sniff.data)
                && !sniff.binary_not_source())))
    .then_some(Detection {
        file_type: FileType::Text,
        source: DetectionSource::Heuristic,
        ext_match: ExtensionMatch::Unknown,
    })
}

/// A language name on a body that is not that language: object code, a
/// page, or another language the line grammars and the scorer are sure of
/// while finding nothing of the claimed one. UTF-16 source is text here.
///
/// PHP copies whatever surrounds its tags to the output and runs what is
/// between them, so a `.php` file holding a tag is PHP however binary the
/// rest is; a few NULs in front would otherwise hide a web shell. `cmd.exe`
/// likewise reports a line it cannot run and carries on with the next.
fn foreign_body(sniff: &Sniff<'_>) -> Option<Detection> {
    let ext = sniff.claim().filter(|c| c.claims_language())?.file_type;
    let runs_anyway = match ext {
        FileType::Php => embedded_php::has_open_tag(sniff.data),
        FileType::Batch => scripts::batch_behind_binary(sniff.data),
        _ => false,
    };
    if runs_anyway {
        return None;
    }
    let found = if sniff.binary_not_source() {
        headerless_program(sniff).unwrap_or(FileType::Data)
    } else {
        heuristics::contradicts_extension(ext, sniff)?
    };
    Some(Detection::misnamed(found, ext))
}

/// A unit file and a desktop entry are text; a binary body under either
/// name is opaque data.
fn binary_unit_file(sniff: &Sniff<'_>) -> Option<Detection> {
    let ext = sniff
        .ext_type()
        .filter(|ft| matches!(ft, FileType::SystemdService | FileType::DesktopEntry))?;
    sniff
        .binary_not_source()
        .then_some(Detection::misnamed(FileType::Data, ext))
}

/// The extension fallback, once no content rule resolved and the name was
/// not a well-known one.
fn extension(sniff: &Sniff<'_>) -> Option<Detection> {
    let file_type = sniff.ext_type()?;
    let data = sniff.data;
    let misnamed = || Some(Detection::misnamed(unclaimed_body_type(sniff), file_type));
    // A format defined by its magic, whose magic the signature stage did not
    // find. The name is the only thing claiming it, and the bytes have
    // already said no.
    if !data.is_empty() && file_type.strength() == file_type::Strength::MagicDefined {
        return misnamed();
    }
    // OpenVMS command files and captures named after Internet hosts also
    // end in .com. A structured text body can resolve this ambiguity.
    if file_type == FileType::DosCom {
        let body = text::strip_utf8_bom(data).trim_ascii_start();
        if body.starts_with(b"$")
            && body
                .split(|&byte| byte == b'\n')
                .filter(|line| line.trim_ascii_start().starts_with(b"$"))
                .take(2)
                .count()
                == 2
            && text::control_bytes(body, text::Controls::Text) == 0
            && std::str::from_utf8(body).is_ok()
        {
            return Some(Detection::named(FileType::Text, DetectionSource::Heuristic));
        }
        if matches!(body.first(), Some(b'{' | b'['))
            && serde_json::from_slice::<serde::de::IgnoredAny>(body).is_ok()
        {
            return Some(Detection::named(FileType::Json, DetectionSource::Heuristic));
        }
        if data.len() > dos::DOS_COM_MAX_SIZE {
            return misnamed();
        }
    }
    // `.m` is shared by Objective-C, MATLAB and Mercury. Objective-C carries
    // directives the scorer knows (`#import`, `@interface`) or at least C
    // statement structure; text with neither is not Objective-C because of
    // its suffix.
    if file_type == FileType::ObjectiveC
        && !data.is_empty()
        && !heuristics::has_language_evidence(file_type, sniff)
        && !heuristics::looks_like_c_family(data)
        && !text::is_utf16_text(data)
    {
        return misnamed();
    }
    // A bitmap's header is decided by its signature. A `.dib` may leave out
    // the 14-byte file header and start at the info header; anything else
    // named `.bmp` is whatever its bytes are.
    if file_type == FileType::Bmp && !data.is_empty() && !magic::looks_like_dib_header(data) {
        return misnamed();
    }
    // Readers look for the `%PDF` header within a prefix of the body and
    // tolerate junk before it, which is why the name is otherwise trusted.
    // A body with no header anywhere opens in no reader; under a `.pdf` name
    // it is a lure (a base64 shortcut, a script) and is typed by its bytes.
    if file_type == FileType::Pdf
        && !data.is_empty()
        && memchr::memmem::find(data, b"%PDF").is_none()
    {
        return misnamed();
    }
    // An XML document opens with markup. Text that does not, and that reads as
    // a script, is that script saved under an `.xml` name.
    if file_type == FileType::Xml
        && !text::strip_utf8_bom(sniff.text())
            .trim_ascii_start()
            .starts_with(b"<")
        && let Some(script) = sniff.scored_type().filter(|ft| *ft != FileType::Text)
    {
        return Some(Detection::misnamed(script, file_type));
    }
    // JSON has a grammar: a body that cannot open a JSON value is no JSON a
    // parser reads, so under a `.json` name (a Lua or script sidecar) it is
    // typed by its bytes.
    if file_type == FileType::Json && !data.is_empty() && !opens_json_value(data) {
        return misnamed();
    }
    // Servers publish plain text under a compressed name: a `.json.gz` holding
    // the JSON itself. No stream of these codecs opens with clean text, bar
    // bzip2's printable `BZh`, so no decoder reads such a body and its bytes
    // type it. Anything else may be a damaged stream or one opening with a
    // zstd skippable frame, and keeps its name for the decoder to judge.
    if matches!(
        file_type,
        FileType::Gz | FileType::Bz2 | FileType::Xz | FileType::Zst
    ) && !data.is_empty()
        && text::head_is_text(data)
        && !data.starts_with(b"BZh")
    {
        // The name left once the codec's is dropped still says JSON.
        let json = sniff
            .path
            .file_stem()
            .and_then(|stem| ext::claim(Path::new(stem)))
            .is_some_and(|inner| inner.file_type == FileType::Json)
            && opens_json_value(data);
        return if json {
            Some(Detection::misnamed(FileType::Json, file_type))
        } else {
            misnamed()
        };
    }
    // Reaching this fallback means the body has no `<svg>` root, so the name
    // is not a reason to call it an image: `logo.svg` holding a script is the
    // script.
    if file_type == FileType::Svg {
        return misnamed();
    }
    // An HTML name requires markup in the body. The whole body is read: the
    // name is what licenses looking past a short prefix, so front-padding
    // cannot hide the page.
    if file_type == FileType::Html && !heuristics::looks_like_html(sniff.text()) {
        return None;
    }
    // A variant suffix after a dotted family name stands only when the
    // content names nothing; markup names a page.
    if sniff
        .claim()
        .is_some_and(|c| c.strength == file_type::Strength::Weak && c.claims_language())
        && heuristics::looks_like_html(sniff.text())
    {
        return Some(Detection::misnamed(FileType::Html, file_type));
    }
    // `.bin`/`.dat`/`.raw` say nothing about the content, and carved
    // programs routinely carry them. A program-shaped body under a generic
    // data name is the program.
    if file_type == FileType::Data
        && let Some(program) = headerless_program(sniff)
    {
        return Some(Detection::misnamed(program, FileType::Data));
    }
    Some(Detection::named(file_type, DetectionSource::Extension))
}

/// True when a path's trailing dot-segment is a named extension rather than
/// a version number or the final component of a dotted executable name.
///
/// `Path::extension` splits on the last dot, so `keyvault-keys@4.8.0` reports
/// an extension of `"0"`, `react-redux@7.1.25` reports `"25"`, and `python3.11`
/// reports `"11"`. Registry artifacts are routinely named this way — npm, crates
/// and gem tarballs are stored as `<name>@<semver>` with no suffix at all.
/// A run of digits claims nothing about a file's format, so it is not
/// something content can disagree with. The `.so.1.1` case has its own
/// handling in `ext::has_versioned_so_suffix`, which assigns the type.
///
/// An unregistered UpperCamelCase tail after a dotted stem is often a module
/// or executable name, such as `org.example.MyModule` or `us.zoom.ZoomDaemon`,
/// rather than a claim that the file has an unknown suffix. Known extensions
/// are resolved separately and still take precedence.
fn has_named_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    if ext.is_empty() || ext.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let dotted_camel_case_tail =
        path.file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| {
                stem.contains('.')
                    && ext.starts_with(|c: char| c.is_ascii_uppercase())
                    && ext.chars().any(|c| c.is_ascii_lowercase())
            });
    // The dots of a version number split a bare binary name, as in
    // `tool-v0.4.6-windows-x86_64`: that tail names no file type.
    let version_tail = ext.starts_with(|c: char| c.is_ascii_digit())
        && ext.contains('-')
        && path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| stem.ends_with(|c: char| c.is_ascii_digit()));
    !dotted_camel_case_tail && !version_tail
}

/// Recognize selected headerless or lightly structured programs when no
/// stronger format or filename rule has claimed the bytes.
fn headerless_program(sniff: &Sniff<'_>) -> Option<FileType> {
    if dos::looks_like_dos_com(sniff) {
        Some(FileType::DosCom)
    } else {
        headerless_binary(sniff.data)
    }
}

/// [`headerless_program`] once a DOS COM is ruled out: a known data shape
/// with no type of its own, a raw deflate stream holding a program, or
/// position-independent code.
fn headerless_binary(data: &[u8]) -> Option<FileType> {
    if let Some(shape) = data_shapes::shape_of(data) {
        tracing::debug!(target: "filefacts::fileid", shape, "known headerless data shape");
        Some(FileType::Data)
    } else if raw_deflate::holds_zlib_program(data) {
        Some(FileType::Zlib)
    } else if raw_deflate::holds_program(data) {
        Some(FileType::Deflate)
    } else if shellcode::detect(data).is_some() {
        Some(FileType::Shellcode)
    } else {
        None
    }
}

/// What a body is once its name has been ruled out: binary, a page, a
/// language the scorer recognises, or plain text.
/// Whether `data` starts the way a JSON document can: a value, after a BOM
/// and whitespace, or a comment, which JSONC files (`tsconfig.json`, editor
/// settings) open with. An empty or blank body is left to the name.
fn opens_json_value(data: &[u8]) -> bool {
    if text::is_utf16_text(data) {
        return true;
    }
    let body = text::strip_utf8_bom(data).trim_ascii_start();
    let keyword = |word: &[u8]| {
        body.strip_prefix(word).is_some_and(|rest| {
            rest.first()
                .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
        })
    };
    match body.first() {
        None => true,
        Some(b'{' | b'[' | b'"' | b'-' | b'/' | b'0'..=b'9') => true,
        Some(_) => keyword(b"true") || keyword(b"false") || keyword(b"null"),
    }
}

fn unclaimed_body_type(sniff: &Sniff<'_>) -> FileType {
    if dos::looks_like_dos_com(sniff) {
        FileType::DosCom
    } else if sniff.binary_not_source() {
        headerless_binary(sniff.data).unwrap_or(FileType::Data)
    } else if let Some(marked) = sniff.unmistakable() {
        marked
    } else if heuristics::looks_like_html(sniff.text()) {
        FileType::Html
    } else {
        sniff.scored_type().unwrap_or(FileType::Text)
    }
}

/// Detect file type from content alone: the signature stage (magic bytes,
/// shebangs and structural markers such as a `go.mod` directive), then the
/// headerless programs [`detect`] falls back to.
///
/// Does not consider file extensions or the language heuristics.
#[must_use]
pub fn detect_content(data: &[u8]) -> Option<Detection> {
    let sniff = Sniff::new(Path::new(""), data);
    magic::detect_from_sniff(&sniff)
        .map(|(file_type, source)| Detection::named(file_type, source))
        .or_else(|| {
            headerless_program(&sniff)
                .map(|file_type| Detection::named(file_type, DetectionSource::Heuristic))
        })
}

/// Whether [`FileId::from_bytes`] could report `data` as
/// [`FileType::Deflate`]: a raw deflate stream whose output opens with a
/// program or a script. Necessary, not sufficient, since a stronger rule may
/// claim the bytes first. It costs one bounded inflation, where
/// identification also attempts key recovery, so a caller that asks only
/// whether each of many decoded strings is raw deflate asks this first.
#[must_use]
pub fn may_be_raw_deflate(data: &[u8]) -> bool {
    raw_deflate::holds_program(data)
}

/// Detect file type from path/extension alone.
///
/// Does not examine file content.
#[must_use]
pub fn detect_path(path: &Path) -> Option<Detection> {
    ext::claim(path).map(|claim| {
        let source = if claim.by_name {
            DetectionSource::Filename
        } else {
            DetectionSource::Extension
        };
        Detection::named(claim.file_type, source)
    })
}

#[cfg(test)]
mod testutil;

#[cfg(test)]
mod tests;
