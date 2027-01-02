//! Per-format extractors.
//!
//! Each module here owns the extraction logic for one format family. The
//! contract is the same across all of them: take the source bytes and fill
//! the public output views with format-conventional facts. Extractors must
//! never read from the filesystem and must never panic on malformed input —
//! return [`crate::Error::Malformed`] instead.
//!
//! Dispatch to the right extractor happens in [`extract`], keyed off the
//! [`FileType`] produced by [`crate::fileid`].
//!
//! [`Values`]: crate::Values
//! [`Strings`]: crate::output::Strings
//! [`Metrics`]: crate::Metrics
//! [`FileType`]: crate::FileType

use crate::error::Error;
use crate::fileid::FileType;
use crate::output::{
    ArchiveMember, Errors, Metrics, Section, SliceSymbols, Strings, Symbols, Values,
};
use crate::value_key;

mod activemime;
mod ani;
mod apk_alpine;
mod apk_android;
mod ar;
pub(crate) mod archive_magic;
mod archive_stats;
mod asar;
mod axml;
mod binary_attribution;
pub(crate) mod bounded;
mod build_toolchain;
mod builder_paths;
mod bundler_lock;
pub(crate) mod cab;
mod carrier;
pub(crate) mod cfml;
pub(crate) mod chm;
mod class;
pub(crate) mod cms;
pub(crate) mod common;
mod containers;
mod core_metadata;
mod cpan_meta;
mod cpio;
mod crx;
mod cws;
mod deb;
mod desktop_entry;
mod dex;
mod dmg;
mod dotnet_bundle;
mod elf;
pub(crate) mod embedded;
pub(crate) mod embedded_php;
mod encoded;
mod exif;
mod font;
mod gem;
mod generic;
pub(crate) mod gguf;
mod go_buildinfo;
mod go_pclntab;
pub(crate) mod goblin_safe;
mod image4;
mod image_stats;
pub(crate) mod installer;
pub(crate) mod iso;
mod jar;
mod jar_signature;
mod jpeg;
pub(crate) mod jphp;
mod lnk;
mod macho;
mod markdown;
mod marshal;
mod maven_pom;
mod msbuild;
mod ne;
mod nib;
mod npm;
mod npm_facts;
mod npm_manifest;
mod nupkg;
mod oci;
mod ole2;
mod ooxml;
mod package_consistency;
mod pbxproj;
mod pdf;
mod pe;
pub(crate) mod people;
pub(crate) mod phar;
pub(crate) mod pickle;
mod pkg_arch;
mod pkgmeta;
mod plist_guard;
mod png;
mod png_stego;
pub(crate) mod pyarmor;
mod pyc;
mod python_sdist;
mod rar;
pub(crate) mod references;
mod registry;
pub(crate) mod rpa;
mod rpm;
mod rpyc;
mod rtf;
mod rust_crate;
pub(crate) mod scpt;
mod sevenz;
mod shell_payload;
mod shellcode;
pub(crate) mod source;
mod source_meta;
mod structured;
pub(crate) use structured::parse_yaml;
mod symbol_hashes;
pub(crate) mod systemd;
mod tar;
#[cfg(test)]
mod testutil;
mod udf;
mod upx;
mod vba;
pub(crate) mod vba_symbols;
mod vsix;
mod wasm;
mod whl;
mod xar;
mod xml;
mod xpi;
pub(crate) mod zip;

/// Mutable output collectors that every format extractor writes into.
/// Bundled to keep the [`extract`] dispatch signature manageable and
/// to give future extractors a single place to grow new views.
pub(crate) struct ExtractCtx<'a> {
    pub(crate) values: &'a mut Values,
    pub(crate) strings: &'a mut Strings,
    pub(crate) metrics: &'a mut Metrics,
    pub(crate) archive_members: &'a mut Vec<ArchiveMember>,
    pub(crate) sections: &'a mut Vec<Section>,
    pub(crate) symbols: &'a mut Symbols,
    /// What a universal Mach-O's slices import and export (see
    /// [`SliceSymbols`]). No other extractor writes it.
    pub(crate) slice_symbols: &'a mut SliceSymbols,
    pub(crate) errors: &'a mut Errors,
    /// End of the executable image in file offsets, for formats whose
    /// image extends past its last section (Mach-O `__LINKEDIT`, the ELF
    /// section-header table). The `binary.*overlay*` metrics count only
    /// bytes past both this and the last section. `None` = sections only.
    pub(crate) image_end: &'a mut Option<u64>,
    /// File basename, when known — lets format-agnostic types (e.g. Shell)
    /// dispatch on a recognized filename such as `PKGBUILD`.
    pub(crate) basename: Option<&'a str>,
    /// The repeating XOR key identification recovered (see
    /// [`crate::FileId::xor_pe_key`]), recorded as the `xor.*` facts.
    pub(crate) xor_pe_key: Option<stng::RepeatingXorKey>,
    /// Any repeating-XOR payload identification recovered (see
    /// [`crate::FileId::xor_payload`]), recorded as generic `xor.*` facts.
    pub(crate) xor_payload: Option<crate::fileid::XorPayload>,
    /// The searches of these bytes shared with a reader who may ask for
    /// them before extraction gets there (see [`Ahead`]).
    pub(crate) ahead: Option<&'a Ahead>,
}

/// Searches of a file's bytes that a reader may ask for before its
/// extraction gets to them ([`crate::ParsedFile::embedded_ahead`],
/// [`crate::ParsedFile::installer_ahead`]): whoever comes first searches,
/// and the other reads that result, so neither is run twice.
#[derive(Default)]
pub(crate) struct Ahead {
    /// The embedded-executable scan of the bytes.
    pub(crate) embedded: std::sync::OnceLock<Vec<embedded::EmbeddedBinary>>,
    /// The installers of a PE, told from every image of `embedded`.
    pub(crate) installer: std::sync::OnceLock<installer::Found>,
    /// What a compressed tar inflates to, where the caller that unpacks it
    /// shares its inflation ([`crate::ParsedFile::inflating`]).
    pub(crate) inflated: crate::inflated::Offered,
}

impl ExtractCtx<'_> {
    /// A shorter-lived copy of this context, for handing to one extractor
    /// while the dispatcher keeps its own for the cross-format passes that
    /// run afterwards.
    pub(crate) fn reborrow(&mut self) -> ExtractCtx<'_> {
        ExtractCtx {
            values: self.values,
            strings: self.strings,
            metrics: self.metrics,
            archive_members: self.archive_members,
            sections: self.sections,
            symbols: self.symbols,
            slice_symbols: self.slice_symbols,
            errors: self.errors,
            image_end: self.image_end,
            basename: self.basename,
            xor_pe_key: self.xor_pe_key,
            xor_payload: self.xor_payload,
            ahead: self.ahead,
        }
    }
}

/// Owned collectors behind an [`ExtractCtx`], for tests that drive one
/// extractor directly and then inspect what it wrote.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Sinks {
    pub(crate) values: Values,
    pub(crate) strings: Strings,
    pub(crate) metrics: Metrics,
    pub(crate) archive_members: Vec<ArchiveMember>,
    pub(crate) sections: Vec<Section>,
    pub(crate) symbols: Symbols,
    pub(crate) slice_symbols: SliceSymbols,
    pub(crate) errors: Errors,
    pub(crate) image_end: Option<u64>,
}

#[cfg(test)]
impl Sinks {
    /// A context over these collectors with default settings and no
    /// basename or XOR key.
    pub(crate) fn ctx(&mut self) -> ExtractCtx<'_> {
        ExtractCtx {
            values: &mut self.values,
            strings: &mut self.strings,
            metrics: &mut self.metrics,
            archive_members: &mut self.archive_members,
            sections: &mut self.sections,
            symbols: &mut self.symbols,
            slice_symbols: &mut self.slice_symbols,
            errors: &mut self.errors,
            image_end: &mut self.image_end,
            basename: None,
            xor_pe_key: None,
            xor_payload: None,
            ahead: None,
        }
    }
}

/// Run one container walker and emit the shared `media.*` facts.
///
/// Strings are extracted first: the masquerade case is exactly the one where
/// the strings are the evidence, and a caller decoding base64 blobs and URLs
/// hidden in the container reads them there.
fn media_container(
    bytes: &[u8],
    values: &mut Values,
    strings: &mut Strings,
    metrics: &mut Metrics,
    walk: fn(&[u8]) -> carrier::Coverage,
) {
    common::extract_binary_strings(bytes, strings, common::XorScan::No);
    let media = carrier::without_firefox_cache_metadata(bytes, values);
    let coverage = walk(media);
    carrier::emit(media, &coverage, values, metrics);
}

/// A ZIP-family package: open the container once, emit the generic archive
/// facts, then hand the same archive to the package's own layer. A
/// container the `zip` crate will not open even after repair still gets its
/// member listing from the raw central directory; the package layer, which
/// reads member contents, is then skipped.
fn zip_package<'a>(
    bytes: &'a [u8],
    mut ctx: ExtractCtx<'_>,
    package: impl FnOnce(&mut zip::Archive<'a>, ExtractCtx<'_>),
) -> Result<(), Error> {
    let walked = zip::open_and_walk(
        bytes,
        ctx.values,
        ctx.metrics,
        ctx.archive_members,
        ctx.errors,
    )?;
    if let Some(mut archive) = walked {
        package(&mut archive, ctx.reborrow());
    }
    Ok(())
}

/// Drive the right extractor for `file_type` and merge its output into
/// the public views. Unsupported types fall through to [`generic::extract`]
/// (which still records `file.size` and Shannon entropy).
pub(crate) fn extract(
    file_type: FileType,
    bytes: &[u8],
    tree_cache: Option<&source::TreeCache<'_>>,
    archive_text: bool,
    mut ctx: ExtractCtx<'_>,
) -> Result<(), Error> {
    // Every file gets the generic byte-level metrics, which no extractor
    // reads or writes. A model file's weights are gigabytes whose entropy
    // says nothing about the file, so it gets its size alone.
    if file_type == FileType::Gguf {
        generic::extract_size(bytes, ctx.metrics);
        return extract_format(file_type, bytes, tree_cache, archive_text, ctx);
    }
    if bytes.len() < ENTROPY_BESIDE_MIN_BYTES {
        generic::extract(bytes, ctx.metrics);
        return extract_format(file_type, bytes, tree_cache, archive_text, ctx);
    }
    // A large file's entropy pass runs beside its extractor: a 41 MB
    // library's was 60 ms its strings, structure and functions waited on.
    // The pass is one job, never a fan-out this thread would wait on: a
    // thread waiting on its own jobs takes another file's, and a long one
    // (a YARA scan) then holds this file's extraction up for its length.
    let ahead = std::sync::OnceLock::new();
    let result = rayon::in_place_scope(|scope| {
        scope.spawn(|_| {
            // Nothing else sets it.
            let _ = ahead.set(crate::scan::entropy::windowed(bytes));
        });
        extract_format(file_type, bytes, tree_cache, archive_text, ctx.reborrow())
    });
    let scan = ahead
        .into_inner()
        .unwrap_or_else(|| crate::scan::entropy::windowed(bytes));
    generic::record(bytes.len(), &scan, ctx.metrics);
    result
}

/// The size from which a file's entropy pass runs beside its extractor.
/// Below it the pass is done before a second thread could take it.
const ENTROPY_BESIDE_MIN_BYTES: usize = 4 * 1024 * 1024;

/// Run the extractor for `file_type`, then the string scan for a type whose
/// extractor produced no strings.
fn extract_format(
    file_type: FileType,
    bytes: &[u8],
    tree_cache: Option<&source::TreeCache<'_>>,
    archive_text: bool,
    mut ctx: ExtractCtx<'_>,
) -> Result<(), Error> {
    // What the caller inflates of this file, if it shares that: read from
    // here on, and no longer offered.
    let inflated = ctx.ahead.and_then(|ahead| ahead.inflated.begin());
    if let Some(key) = ctx.xor_pe_key {
        generic::extract_xor_pe(key, ctx.values, ctx.metrics);
    }
    if let Some(payload) = ctx.xor_payload {
        generic::extract_xor_payload(payload, ctx.values, ctx.metrics);
    }
    if ctx.basename.is_some_and(|name| {
        crate::package_context::has_named_reference_metadata(std::path::Path::new(name))
    }) {
        ctx.values.insert_key(
            value_key!("go_manifest.kind"),
            serde_json::json!(ctx.basename),
        );
    }

    // Archive-backed types carry their container decomposition (archive +
    // compression) as facts, so a consumer can route on the underlying
    // container — e.g. a `.gem`/`.whl`/`.crate` reports `tar`/`zip`/`tar`
    // here. Emitted centrally so every archive arm gets it; the codec for an
    // Arch `.pkg.tar.*` is resolved from the bytes. Non-archive types emit
    // nothing.
    let container = crate::fileid::container_of(file_type, bytes);
    if let Some(container) = container {
        ctx.values.insert_key(
            value_key!("archive.container.archive"),
            serde_json::Value::String(container.archive.label().into()),
        );
        ctx.values.insert_key(
            value_key!("archive.container.compression"),
            serde_json::Value::String(container.compression.label().into()),
        );
    }

    let result = match file_type {
        FileType::AppleScript => scpt::extract(bytes, ctx.reborrow()),
        FileType::Pe => pe::extract(bytes, ctx.reborrow()),
        FileType::Ne => ne::extract(bytes, ctx.symbols, ctx.metrics),
        FileType::Elf => {
            elf::extract(bytes, ctx.reborrow());
            Ok(())
        }
        FileType::Wasm => {
            wasm::extract(bytes, ctx.reborrow());
            Ok(())
        }
        FileType::MachO => {
            macho::extract(bytes, ctx.reborrow());
            Ok(())
        }
        // An APK is a zip: walk it for members, then read AndroidManifest.xml
        // and the v1 signature block for the android.* identity facts.
        FileType::ApkAndroid => zip_package(bytes, ctx.reborrow(), |archive, ctx| {
            apk_android::extract_from_archive(archive, ctx.values, ctx.metrics, ctx.errors);
        }),
        // A plain zip may be a source release: the walk's archive is probed
        // for a WordPress or autoconf identity.
        FileType::Zip => zip_package(bytes, ctx.reborrow(), |archive, ctx| {
            source_meta::probe_zip(archive, ctx.values);
        }),
        FileType::GoModule
        | FileType::Composer
        | FileType::Odf
        | FileType::Conda
        | FileType::Egg
        | FileType::Ipa => {
            // Zip-based packages (Android apk, conda, egg, ipa): the generic
            // archive walk surfaces their member listing and the identity
            // manifests inside (PKG-INFO, Info.plist, …).
            zip_package(bytes, ctx.reborrow(), |_, _| {})
        }
        FileType::Cab => cab::extract(bytes, ctx.values, ctx.metrics, ctx.archive_members),
        // RAR's headers hold the member table even when payloads are encrypted.
        // Metadata-only, matching CAB/7z: never decompress, never shell out.
        FileType::Rar => rar::extract(bytes, ctx.values, ctx.metrics, ctx.archive_members),
        // The inner `.nuspec` carries the nupkg.* NuGet publisher identity.
        FileType::Nupkg => zip_package(bytes, ctx.reborrow(), |archive, ctx| {
            nupkg::extract_from_archive(archive, ctx.values, ctx.errors);
        }),
        // The inner extension.vsixmanifest carries the vsix.identity.*
        // publisher/id/version triple.
        FileType::Vsix => zip_package(bytes, ctx.reborrow(), |archive, ctx| {
            vsix::extract_from_archive(archive, ctx.values, ctx.strings, ctx.metrics, ctx.errors);
        }),
        // CRX is a ZIP with a signed header prepended: walk the ZIP, then
        // decode the header for the public key and derived extension id.
        FileType::Crx => crx::extract(bytes, ctx.reborrow()),
        FileType::Asar => asar::extract(bytes, ctx.values, ctx.metrics, ctx.archive_members),
        FileType::Phar => phar::extract(bytes, ctx.values, ctx.metrics, ctx.archive_members),
        FileType::Cpio => cpio::extract(bytes, ctx.values, ctx.metrics, ctx.archive_members),
        FileType::StaticLib => {
            ar::extract(bytes, ctx.values, ctx.metrics, ctx.archive_members);
            Ok(())
        }
        FileType::Rpa => rpa::extract(bytes, ctx.values, ctx.metrics, ctx.archive_members),
        FileType::Rpyc => rpyc::extract(bytes, ctx.values, ctx.metrics),
        // The OOXML-specific `office.*` layer, then macros decompressed from
        // any `vbaProject.bin` member so `office.vba.modules[]` is populated
        // for OOXML, mirroring the OleDoc arm. A macro-free doc leaves it
        // unset; a project that is present but broken is recorded in
        // `errors`.
        FileType::Ooxml => zip_package(bytes, ctx.reborrow(), |archive, ctx| {
            ooxml::extract_from_archive(archive, ctx.values, ctx.metrics, ctx.errors);
            ooxml::extract_text(archive, ctx.values, ctx.strings);
            vba::extract_from_zip(archive, ctx.values, ctx.metrics, ctx.symbols, ctx.errors);
        }),
        // A compound file cfb cannot open still falls through to the byte
        // scan below: its streams are unreadable, its strings are not.
        FileType::OleDoc | FileType::Msi => {
            ole2::open(bytes, ctx.metrics, ctx.errors).map(|mut comp| {
                ole2::extract(&mut comp, ctx.values, ctx.metrics, ctx.errors);
                // VBA module source-text extraction. A doc without macros just
                // leaves `office.vba.*` unpopulated; a broken project is
                // recorded in `errors`. MSI rarely carries VBA; the call is
                // still cheap and keeps the OLE2 extract path uniform.
                vba::extract(&mut comp, ctx.values, ctx.metrics, ctx.symbols, ctx.errors);
            })
        }
        FileType::Jar => zip_package(bytes, ctx.reborrow(), |archive, ctx| {
            jar::extract_from_archive(archive, ctx.values, ctx.metrics, ctx.errors);
        }),
        // The XPI-specific signing-shape layer.
        FileType::Xpi => zip_package(bytes, ctx.reborrow(), |archive, ctx| {
            xpi::extract_from_archive(archive, ctx.values, ctx.errors);
        }),
        // The wheel-specific dist-info / RECORD layer.
        FileType::Whl => zip_package(bytes, ctx.reborrow(), |archive, ctx| {
            whl::extract_from_archive(
                archive,
                ctx.archive_members,
                ctx.values,
                ctx.metrics,
                ctx.errors,
            );
        }),
        // Plain and Gentoo binpkg tars are uncompressed — walked in full.
        // Gentoo's nested `metadata.tar.*`/`image.tar.*` identity isn't cheap
        // to reach, so it stops at the member listing for now. Compressed-tar
        // packages: format label only, like the other compressed-tar
        // variants; unpacking the members is the caller's.
        FileType::Tar
        | FileType::TarGz
        | FileType::TarBz2
        | FileType::TarXz
        | FileType::TarLzma
        | FileType::TarZst
        | FileType::GentooBinpkg
        | FileType::Hex
        | FileType::Pub
        | FileType::Cran
        | FileType::Cpan
        | FileType::Hackage
        | FileType::PkgFreebsd
        | FileType::Xbps => tar::extract(
            bytes,
            file_type,
            inflated.as_deref(),
            ctx.values,
            ctx.metrics,
            ctx.archive_members,
        ),
        // 7z's header holds the member table even when its payload streams
        // are encrypted. Keep this metadata-only, matching the ZIP/TAR
        // extractors: any recursive extraction is the caller's.
        FileType::SevenZ => sevenz::extract(bytes, ctx.values, ctx.metrics, ctx.archive_members),
        // An Alpine package is concatenated gzip streams, not a plain
        // `.tar.gz`, so the generic tar walk declines it. Read the control
        // segment for the apk.* publisher identity the way npm/crate/gem read
        // theirs; unpacking the members is the caller's.
        FileType::ApkAlpine => {
            apk_alpine::extract(bytes, ctx.values, ctx.metrics);
            Ok(())
        }
        // An Arch package's `.PKGINFO` lands in `pkg.*`, as a PKGBUILD's
        // fields do.
        FileType::PkgArch => {
            pkg_arch::extract(bytes, ctx.values);
            tar::extract(
                bytes,
                file_type,
                None,
                ctx.values,
                ctx.metrics,
                ctx.archive_members,
            )
        }
        // A Python sdist is a gzip tar: read `<root>/PKG-INFO` for the
        // python.* publisher identity, then list members (format label only).
        FileType::PythonSdist => python_sdist::extract(bytes, ctx.reborrow()),
        // An OCI/Docker image is an uncompressed tar: walk it for the member
        // listing, then read the image manifest for the oci.* identity facts.
        FileType::OciImage => {
            tar::extract(
                bytes,
                file_type,
                None,
                ctx.values,
                ctx.metrics,
                ctx.archive_members,
            )?;
            oci::extract(bytes, ctx.values, ctx.metrics, ctx.errors);
            Ok(())
        }
        // A Rust `.crate` is a gzipped tar: walk it, then read the embedded
        // `Cargo.toml` for the crate.* publisher identity.
        FileType::Crate => rust_crate::extract(bytes, ctx.reborrow()),
        // An npm package is a gzipped tar: walk it for the member listing,
        // then read `package/package.json` for the npm.* publisher identity.
        FileType::Npm => npm::extract(bytes, ctx.reborrow()),
        // A gem is an uncompressed `ustar` tar. Walk it for the generic
        // archive.* surface, then read the gzipped metadata member for the
        // gem.* identity facts (name/version/deps live only in `metadata.gz`).
        FileType::Gem => {
            tar::extract(
                bytes,
                file_type,
                None,
                ctx.values,
                ctx.metrics,
                ctx.archive_members,
            )?;
            gem::extract(bytes, ctx.values, ctx.metrics, ctx.errors);
            Ok(())
        }
        // Structured manifests parse their entire content into `values`
        // with the format-native key shape (the parsed JSON/YAML/TOML
        // tree, verbatim).
        FileType::PackageLockJson | FileType::PipfileLock | FileType::ComposerLock => {
            structured::extract_json(bytes, ctx.values, ctx.errors)
        }
        FileType::ChromeManifest => {
            structured::extract_manifest_json(bytes, ctx.values, ctx.errors)
        }
        FileType::ComposerJson => structured::extract_composer_json(bytes, ctx.values, ctx.errors),
        // A bare package.json: the same npm.* identity layer the tarball path
        // emits, then the verbatim JSON tree, from one parse.
        FileType::PackageJson => {
            if structured::manifest_fits(bytes, ctx.values)
                && let Some(manifest) = npm_manifest::parse(bytes)
            {
                npm_manifest::emit(&manifest, bytes, ctx.values, ctx.metrics);
                npm::dependency_imports(&manifest.doc, bytes, ctx.symbols);
                npm::emit(&manifest.doc, ctx.values, ctx.metrics);
                structured::merge_document(manifest.doc, ctx.values, ctx.errors);
            }
            Ok(())
        }
        FileType::Json => {
            encoded::extract_strings(bytes, ctx.values, ctx.metrics);
            structured::extract_generic_json(bytes, ctx.values, ctx.metrics, ctx.errors)
                .map(|()| cpan_meta::dependency_imports(bytes, ctx.values, ctx.symbols))
        }
        // gyp is Python-literal syntax: JSON in the common case, but real (and
        // hostile) manifests use trailing commas, `#` comments, single quotes,
        // and byte escapes that strict JSON rejects. extract_gyp parses JSON
        // first, then falls back to a tolerant Python-literal parse so value
        // paths like targets[*].sources[*] and a byte-escaped target `type`
        // still resolve instead of vanishing into a text/raw scan.
        FileType::Gyp => structured::extract_gyp(bytes, ctx.values, ctx.metrics, ctx.errors),
        FileType::VsixManifest => {
            vsix::extract(bytes, ctx.values, ctx.strings, ctx.metrics, ctx.errors);
            Ok(())
        }
        FileType::CargoToml => {
            structured::extract_toml(bytes, ctx.values, ctx.errors)?;
            let mode = match ctx.values.get("package.build") {
                Some(serde_json::Value::Bool(false)) => "disabled",
                Some(serde_json::Value::String(_)) => "custom",
                _ => "implicit",
            };
            ctx.values
                .insert_key(value_key!("cargo.build_mode"), serde_json::json!(mode));
            Ok(())
        }
        FileType::CargoLock | FileType::PoetryLock | FileType::PyProjectToml => {
            structured::extract_toml(bytes, ctx.values, ctx.errors)
        }
        FileType::GithubActions | FileType::PnpmLock => {
            structured::extract_yaml(bytes, ctx.values, ctx.errors)
        }
        FileType::Yaml => structured::extract_yaml(bytes, ctx.values, ctx.errors)
            .map(|()| cpan_meta::dependency_imports(bytes, ctx.values, ctx.symbols)),
        FileType::Plist => {
            structured::extract_plist(bytes, ctx.values, ctx.errors)?;
            structured::plist_entitlement_metrics(ctx.values, ctx.metrics);
            Ok(())
        }
        FileType::Nib => nib::extract(bytes, ctx.values, ctx.strings, ctx.metrics),
        FileType::Pbxproj => pbxproj::extract(bytes, ctx.reborrow()),
        FileType::PkgInfo => {
            structured::extract_pkginfo(bytes, ctx.values, ctx.metrics, ctx.errors)
        }
        FileType::SrcInfo => pkgmeta::extract_srcinfo(bytes, ctx.values),
        FileType::Registry => registry::extract(bytes, ctx.values, ctx.metrics),
        FileType::Chm => {
            chm::extract(bytes, ctx.reborrow());
            Ok(())
        }
        FileType::JavaClass => {
            class::extract(bytes, ctx.values, ctx.strings, ctx.metrics, ctx.symbols);
            Ok(())
        }
        FileType::Jpeg => {
            jpeg::extract(bytes, ctx.values, ctx.strings, ctx.metrics);
            Ok(())
        }
        FileType::Lnk => {
            lnk::extract(bytes, ctx.values, ctx.strings, ctx.metrics);
            Ok(())
        }
        FileType::Shellcode => {
            shellcode::extract(bytes, ctx.values, ctx.metrics);
            Ok(())
        }
        FileType::Pdf => {
            pdf::extract(bytes, ctx.values, ctx.strings, ctx.metrics);
            Ok(())
        }
        FileType::Pickle => {
            pickle::extract(bytes, ctx.values, ctx.strings, ctx.metrics, ctx.symbols);
            Ok(())
        }
        FileType::Gguf => {
            gguf::extract(bytes, ctx.values, ctx.metrics);
            Ok(())
        }
        FileType::Font => {
            font::extract(bytes, ctx.values, ctx.strings, ctx.metrics);
            Ok(())
        }
        // Media containers: walk the structure, then let carrier::emit turn
        // the coverage into the shared `media.*` facts. Strings are extracted
        // for all of them, which is what hands a caller the encoded payloads
        // a carrier hides.
        FileType::Wav | FileType::Webp | FileType::Avi => {
            media_container(
                bytes,
                ctx.values,
                ctx.strings,
                ctx.metrics,
                containers::riff,
            );
            Ok(())
        }
        FileType::Aiff => {
            media_container(bytes, ctx.values, ctx.strings, ctx.metrics, containers::iff);
            Ok(())
        }
        FileType::Mp3 => {
            media_container(bytes, ctx.values, ctx.strings, ctx.metrics, containers::mp3);
            Ok(())
        }
        FileType::Ogg => {
            media_container(bytes, ctx.values, ctx.strings, ctx.metrics, containers::ogg);
            Ok(())
        }
        FileType::Flac => {
            media_container(
                bytes,
                ctx.values,
                ctx.strings,
                ctx.metrics,
                containers::flac,
            );
            Ok(())
        }
        FileType::Matroska => {
            media_container(
                bytes,
                ctx.values,
                ctx.strings,
                ctx.metrics,
                containers::matroska,
            );
            Ok(())
        }
        FileType::Mp4 | FileType::Avif => {
            media_container(
                bytes,
                ctx.values,
                ctx.strings,
                ctx.metrics,
                containers::iso_bmff,
            );
            Ok(())
        }
        FileType::Ico => {
            media_container(bytes, ctx.values, ctx.strings, ctx.metrics, containers::ico);
            Ok(())
        }
        FileType::Gif => {
            media_container(bytes, ctx.values, ctx.strings, ctx.metrics, containers::gif);
            Ok(())
        }
        FileType::Bmp => {
            media_container(bytes, ctx.values, ctx.strings, ctx.metrics, containers::bmp);
            Ok(())
        }
        // SVG is XML text, so its strings come from the shared text fallback
        // below rather than a binary scan; only the container coverage is
        // added here.
        FileType::Svg => {
            carrier::emit(bytes, &containers::svg(bytes), ctx.values, ctx.metrics);
            encoded::extract_markup(bytes, ctx.values, ctx.metrics);
            Ok(())
        }
        FileType::Png => {
            png::extract(bytes, ctx.values, ctx.strings, ctx.metrics);
            Ok(())
        }
        FileType::PythonBytecode => {
            pyc::extract(bytes, ctx.reborrow());
            Ok(())
        }
        // A macOS installer package is a xar archive: its signer, from the
        // signatures over the TOC. Unpacking the members is the caller's.
        FileType::PkgMacos => {
            xar::extract(bytes, ctx.values, ctx.errors);
            Ok(())
        }
        FileType::Rpm => rpm::extract(bytes, ctx.reborrow()),
        FileType::Deb => deb::extract(bytes, ctx.values, ctx.metrics, ctx.errors),
        FileType::Dmg => dmg::extract(
            bytes,
            ctx.values,
            ctx.strings,
            ctx.metrics,
            ctx.archive_members,
        ),
        FileType::Iso => {
            iso::extract(bytes, ctx.values, ctx.metrics, ctx.archive_members);
            Ok(())
        }
        FileType::Rtf => {
            rtf::extract(bytes, ctx.values, ctx.strings, ctx.metrics);
            Ok(())
        }

        // Source-code extraction is delegated to the source dispatcher,
        // which routes to the appropriate tree-sitter grammar. Languages
        // filefacts doesn't yet support fall through to `extract_text_only`
        // below so they still get language-agnostic `text.*` metrics.
        FileType::JavaScript
        | FileType::TypeScript
        | FileType::Python
        | FileType::Go
        | FileType::Rust
        | FileType::Java
        | FileType::Php
        | FileType::Ruby
        | FileType::Lua
        | FileType::CSharp
        | FileType::C
        | FileType::Scala
        | FileType::ObjectiveC
        | FileType::Kotlin
        | FileType::Swift
        | FileType::PowerShell
        | FileType::Perl
        | FileType::Groovy
        | FileType::Zig
        | FileType::Elixir
        | FileType::Clojure
        | FileType::Batch
        | FileType::Makefile
        | FileType::Shell => {
            source::extract(
                bytes,
                tree_cache,
                ctx.values,
                ctx.strings,
                ctx.metrics,
                ctx.symbols,
            );
            if matches!(file_type, FileType::JavaScript | FileType::TypeScript) {
                source::embedded_sources::emit(bytes, tree_cache, ctx.values, ctx.errors);
            }
            if file_type == FileType::Perl {
                source::embedded_sources::perl::emit_foreign(
                    bytes, tree_cache, ctx.values, ctx.errors,
                );
            }
            // A PKGBUILD additionally gets its package-metadata fields lifted
            // into a pkg.* value tree so it can be compared field-for-field
            // against a sibling .SRCINFO.
            if file_type == FileType::Shell && ctx.basename == Some("PKGBUILD") {
                pkgmeta::extract_pkgbuild(bytes, ctx.values, ctx.errors);
            }
            if file_type == FileType::Shell {
                shell_payload::extract(bytes, ctx.values);
            }
            Ok(())
        }

        // Text-like languages without a tree-sitter binding in filefacts.
        // They still earn `text.*` metrics — pure byte/line analysis,
        // no AST required. A Windows registry export is a text script, not
        // package metadata: `text.*` metrics for the UTF-8 spellings, and the
        // shared string scan below for every encoding (`regedit` writes
        // UTF-16LE).
        FileType::Vbs | FileType::Jcl | FileType::Reg => {
            source::extract_text_only(bytes, ctx.metrics);
            Ok(())
        }

        // Markdown: extract identity-signal facts (first heading, GitHub
        // refs) for supply-chain impersonation detection. Plain text
        // metrics get layered on top.
        FileType::Markdown => {
            source::extract_text_only(bytes, ctx.metrics);
            markdown::extract(bytes, ctx.values);
            Ok(())
        }

        FileType::Ani => {
            ani::extract(bytes, ctx.values, ctx.metrics);
            Ok(())
        }
        FileType::Image4TrustCache => {
            image4::extract(bytes, ctx.values);
            Ok(())
        }
        FileType::DesktopEntry => {
            desktop_entry::extract(bytes, ctx.values, ctx.errors);
            Ok(())
        }
        FileType::SystemdService => {
            systemd::extract(bytes, ctx.values, ctx.errors);
            Ok(())
        }
        FileType::Dex => {
            dex::extract(bytes, ctx.symbols, &mut ctx.strings.literals, ctx.values);
            Ok(())
        }
        // A Windows document's element tree, or Android binary XML.
        FileType::Xml => {
            xml::extract(bytes, ctx.values, ctx.errors);
            // A Word 2003 XML document keeps its VBA project in a base64
            // ActiveMime part; decompress it as the OOXML and OLE2 arms do.
            vba::extract_from_activemime(bytes, ctx.values, ctx.metrics, ctx.symbols, ctx.errors);
            if axml::looks_like_axml(bytes) {
                axml::extract_values(bytes, ctx.values);
            }
            Ok(())
        }
        FileType::GemfileLock => {
            bundler_lock::extract(bytes, ctx.values);
            Ok(())
        }

        // Recognized, but nothing to extract here: bare compressed streams
        // (the caller decompresses them), package and disk images walked by
        // the caller, lockfiles and manifests read by the reference layer,
        // and text the source and string passes cover. The generic metrics
        // and the string scan below are the whole view.
        FileType::Data
        | FileType::Nrbf
        | FileType::FatBootSector
        | FileType::CertificateSignature
        | FileType::Gz
        | FileType::Bz2
        | FileType::Xz
        | FileType::Lzma
        | FileType::Zst
        | FileType::Deflate
        | FileType::Zlib
        | FileType::Beam
        | FileType::RequirementsTxt
        | FileType::YarnLock
        | FileType::GoMod
        | FileType::GoSum
        | FileType::Vhd
        | FileType::SquashFs
        | FileType::Snap
        | FileType::Flatpak
        | FileType::Cmake
        | FileType::Tiff
        | FileType::Jsp
        | FileType::Asp
        | FileType::Cfml
        | FileType::Tex
        | FileType::Yara
        | FileType::PostScript
        | FileType::Ics
        | FileType::Vcf
        | FileType::DosCom
        | FileType::Mirc
        | FileType::IrcII
        | FileType::Dockerfile
        | FileType::PgpSignature => Ok(()),

        // A HTML::Mason component or Template Toolkit page is markup or plain
        // text around blocks of Perl.
        FileType::Html | FileType::Text | FileType::Unknown => {
            source::embedded_sources::perl::emit_template(bytes, ctx.values, ctx.errors);
            Ok(())
        }
    };

    // filefacts is the single string-extraction authority. Binary formats
    // (PE/ELF/Mach-O and friends) already ran the stng scan; source and
    // unsupported text-like files still need a `strings(1)`-tier view, so run
    // the rich stng extraction here when the format handler produced none
    // (source files keep their tree-sitter `literals`/`comments` alongside).
    //
    // Structured manifests are excluded: their whole content is already in the
    // `values` tree, so byte-scanning the same bytes would only duplicate it as
    // noise. (Generic `Json`/`Gyp` are *not* structured-data here — when their
    // size-limited parse is skipped they legitimately fall through to a scan.)
    // Containers whose whole payload is one compressed stream (a plain
    // `.gz`/`.xz`/…, a gzip/xz/zstd tar and the packages built on one) are
    // skipped too: a byte scan of codec output is high-entropy noise at
    // 20-40 ms/MiB on the analyzer's calling thread, and every member is
    // scanned on its own once extracted. Zip-style containers are NOT
    // skipped: stored (uncompressed) entries and the central directory are
    // readable in place, and container-level string findings from them feed
    // the report-wide strip/rescue passes.
    let compressed_stream = matches!(
        file_type,
        FileType::Gz
            | FileType::Bz2
            | FileType::Xz
            | FileType::Lzma
            | FileType::Zst
            | FileType::Deflate
            | FileType::Zlib
    ) || container
        .is_some_and(|c| c.compression != crate::fileid::Compression::None);
    // A disk image that parsed has read the strings outside its compressed
    // chunks, few or none as they may be.
    let read_in_parts = file_type == FileType::Dmg && result.is_ok();
    // A model file is gigabytes of tensor weights: the header extractor read
    // the parts worth reading, and a byte scan of the weights is noise at
    // tens of milliseconds per MiB.
    let model_weights = file_type == FileType::Gguf;
    if archive_text
        && !file_type.is_structured_data()
        && !compressed_stream
        && !read_in_parts
        && !model_weights
        && ctx.strings.text.is_empty()
    {
        // This is the fallback path — everything without its own format
        // handler. stng's XOR auto-detect scan is expensive and FP-prone, so it
        // runs only for source/script that shows XOR intent (`^` operator or
        // the `xor` keyword). stng skips it on text of its own accord, so in
        // practice it reaches only a script carrying binary content — a
        // dropper with its payload appended. Such a script must carry its
        // decoder in the same file, so `has_xor_intent` keeps that detection
        // while sparing the chance anchor matches an appended blob invites.
        //
        // Nothing else here gets it. Archive containers are compressed and
        // high-entropy — any real XOR payload lives in a *member*, scanned on
        // its own — and the remaining unknown/text-like bytes have no decoder to
        // pair a payload with. The formats where XOR *is* a live technique
        // (ELF/PE/Mach-O) have their own handlers, which pass
        // [`common::XorScan::Yes`] explicitly.
        let xor = if file_type.is_source_code() && common::has_xor_intent(bytes) {
            common::XorScan::Yes
        } else {
            common::XorScan::No
        };
        common::extract_text_strings(bytes, ctx.strings, xor);
        // A compressed Flash movie (CWS) stores its strings past a zlib
        // stream. The raw bytes are codec noise; the movie is the text.
        if let Some(movie) = cws::movie(bytes) {
            common::extract_text_strings(&movie, ctx.strings, common::XorScan::No);
        }
    }

    // Builder home directories and usernames leaked into a native binary.
    if matches!(file_type, FileType::Pe | FileType::Elf | FileType::MachO) {
        let pdb_path = ctx
            .values
            .lookup(value_key!("pe.debug.pdb.path"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        builder_paths::emit(bytes, pdb_path.as_deref(), ctx.values);
    }

    // Whole executables carried inside a PE, an ELF (not a core dump, whose
    // memory naturally holds the images it ran) or an unidentified blob.
    let scans_embedded = match file_type {
        FileType::Pe => true,
        FileType::Elf => {
            ctx.values
                .lookup(value_key!("elf.type"))
                .and_then(serde_json::Value::as_str)
                != Some("core")
        }
        FileType::Data | FileType::Unknown => bytes.len() <= 32 << 20,
        _ => false,
    };
    if scans_embedded {
        let signature = (file_type == FileType::Pe)
            .then(|| pe_certificate_range(ctx.values, bytes.len()))
            .flatten();
        let scan = ctx.ahead.map(|ahead| &ahead.embedded);
        let embedded = embedded::emit(bytes, signature, scan, ctx.values, ctx.metrics);
        if file_type == FileType::Pe {
            // The shared search is told from every image of the scan: it is
            // this one's only when the certificate table held none of them.
            let whole = |scan: &std::sync::OnceLock<Vec<_>>| {
                scan.get().map(Vec::len) == Some(embedded.len())
            };
            let shared = ctx
                .ahead
                .filter(|ahead| whole(&ahead.embedded))
                .map(|ahead| &ahead.installer);
            installer::emit(bytes, &embedded, shared, ctx.values);
        } else if file_type == FileType::Elf {
            installer::emit_python_bundle(bytes, &embedded, ctx.values);
        }
    }
    // A macOS program built by PyInstaller or Nuitka carries the same
    // payload markers; Mach-O hosts are not scanned for embedded images.
    if file_type == FileType::MachO {
        installer::emit_python_bundle(bytes, &[], ctx.values);
    }
    // A .NET single-file bundle rides on its apphost: a PE, ELF or Mach-O.
    if matches!(file_type, FileType::Pe | FileType::Elf | FileType::MachO) {
        dotnet_bundle::emit(bytes, ctx.values);
    }

    // Cross-format binary attribution derived from the merged symbol
    // view (sanitizer instrumentation, FORTIFY_SOURCE wrappers).
    // Skipped silently when no symbols were collected.
    if !ctx.symbols.is_empty() {
        binary_attribution::emit(ctx.symbols, ctx.values);
    }

    // Interior source identity: a source archive (.tar.gz/.zip release) or a
    // bare plugin PHP that carries no ecosystem manifest, probed for a
    // WordPress plugin header or an autoconf AC_INIT. Self-gates by type,
    // reads only a bounded set of members; the normalizer folds `source.*`
    // in below.
    source_meta::extract(bytes, file_type, inflated.as_deref(), ctx.values);

    result
}

/// The file range of a PE's certificate table (its data directory entry
/// holds a file offset, not an RVA), from `pe.data_directories[]`.
fn pe_certificate_range(values: &Values, len: usize) -> Option<std::ops::Range<usize>> {
    let directories = values
        .lookup(value_key!("pe.data_directories"))?
        .as_array()?;
    let certificate = directories
        .iter()
        .find(|d| d.get("name").and_then(serde_json::Value::as_str) == Some("certificate"))?;
    let start = usize::try_from(certificate.get("rva")?.as_u64()?).ok()?;
    let size = usize::try_from(certificate.get("size")?.as_u64()?).ok()?;
    let end = start.checked_add(size)?;
    (start > 0 && size > 0 && end <= len).then_some(start..end)
}

#[cfg(test)]
mod tests;
