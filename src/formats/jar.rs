//! JAR / WAR / EAR / Spring Boot fat-jar extractor.
//!
//! Walks the zip central directory once and surfaces:
//!
//! - `jar.manifest.{manifest_version, main_class, created_by, built_by,
//!   build_jdk, build_jdk_spec, build_time, archiver_version,
//!   class_path, premain_class, agent_class, launcher_agent_class,
//!   boot_class_path, can_redefine_classes, can_retransform_classes,
//!   can_set_native_method_prefix, automatic_module_name, multi_release,
//!   add_exports, add_opens, enable_native_access, extension_name,
//!   implementation_*, specification_*, bundle_*, fragment_host,
//!   require_bundle, import_package, export_package, dynamic_import_package,
//!   require_capability, provide_capability, sealed, permissions,
//!   application_*, codebase, trusted_*, start_class, spring_boot_version,
//!   spring_boot_classes, spring_boot_lib}` —
//!   tracked headers from `META-INF/MANIFEST.MF` parsed with the
//!   JAR continuation-line convention (single-space prefix). Derived
//!   `section_count`, `entry_count`, `attribute_count`, `digest_count`,
//!   `digest_algorithms`, `class_path_count`, and `boot_class_path_count`
//!   describe the manifest's section structure.
//! - `jar.pom.{group_id, artifact_id, version}` — first
//!   `META-INF/maven/<g>/<a>/pom.properties` we find. A conflicting directory
//!   is reported in `jar.pom.coordinate_path_mismatch`.
//!   Embedded `pom.xml` files additionally supply direct dependency rows and
//!   explicit effective-model coverage gaps. XML parsing is bounded and offline.
//! - `jar.features[]` — presence flags (`signed`,
//!   `multi_release`, `native_libs`, `embedded_jars`, `services`,
//!   `java_agents`, `osgi_activator`).
//! - `jar.class_count`, `jar.entry_count`, `jar.embedded_jar_count`,
//!   `jar.signature_count`, `jar.signature_block_count`,
//!   `jar.native_lib_count`, `jar.service_count`, `jar.versioned_class_count`,
//!   and `jar.index_count` — flat counts also surfaced as `metrics.jar.*`.
//!
//! The generic archive walk (`archive.members[]`,
//! `archive.compression.*`) runs on the same ZIP handle before this
//! extractor layers JAR-specific facts on top.

use super::zip::JarSigning;
use crate::formats::bounded::MAX_MANIFEST_BYTES;
use crate::metric;
use serde_json::{Value as JsonValue, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek};

use crate::output::{Errors, Metrics, Stage, Values};
use crate::value_key;

/// `pom.properties` members read while looking for one with a `groupId`.
/// A jar shades a handful of Maven modules at most; each read costs up to
/// [`MAX_MANIFEST_BYTES`] of inflation, and a hostile jar can list any number
/// of them that never name a group.
const MAX_POM_READS: usize = 16;

/// Where a JAR keeps its manifest.
const MANIFEST: &str = "META-INF/MANIFEST.MF";

const TRACKED_HEADERS: &[(&str, &str)] = &[
    ("Manifest-Version", "manifest_version"),
    ("Main-Class", "main_class"),
    ("Created-By", "created_by"),
    ("Built-By", "built_by"),
    ("Build-Jdk", "build_jdk"),
    ("Build-Jdk-Spec", "build_jdk_spec"),
    ("Build-Time", "build_time"),
    ("Build-Date", "build_date"),
    ("Archiver-Version", "archiver_version"),
    ("Class-Path", "class_path"),
    ("Premain-Class", "premain_class"),
    ("Agent-Class", "agent_class"),
    ("Launcher-Agent-Class", "launcher_agent_class"),
    ("Boot-Class-Path", "boot_class_path"),
    ("Can-Redefine-Classes", "can_redefine_classes"),
    ("Can-Retransform-Classes", "can_retransform_classes"),
    (
        "Can-Set-Native-Method-Prefix",
        "can_set_native_method_prefix",
    ),
    ("Automatic-Module-Name", "automatic_module_name"),
    ("Multi-Release", "multi_release"),
    ("Add-Exports", "add_exports"),
    ("Add-Opens", "add_opens"),
    ("Enable-Native-Access", "enable_native_access"),
    ("Extension-Name", "extension_name"),
    ("Implementation-URL", "implementation_url"),
    ("Specification-URL", "specification_url"),
    ("Implementation-Title", "implementation_title"),
    ("Implementation-Version", "implementation_version"),
    ("Implementation-Vendor", "implementation_vendor"),
    ("Implementation-Vendor-Id", "implementation_vendor_id"),
    ("Implementation-Build", "implementation_build"),
    ("Implementation-Build-Date", "implementation_build_date"),
    ("Specification-Title", "specification_title"),
    ("Specification-Version", "specification_version"),
    ("Specification-Vendor", "specification_vendor"),
    ("Bundle-Name", "bundle_name"),
    ("Bundle-SymbolicName", "bundle_symbolic_name"),
    ("Bundle-Version", "bundle_version"),
    ("Bundle-Vendor", "bundle_vendor"),
    ("Bundle-ManifestVersion", "bundle_manifest_version"),
    ("Bundle-Activator", "bundle_activator"),
    ("Bundle-ActivationPolicy", "bundle_activation_policy"),
    ("Bundle-ClassPath", "bundle_class_path"),
    ("Bundle-NativeCode", "bundle_native_code"),
    (
        "Bundle-RequiredExecutionEnvironment",
        "bundle_required_execution_environment",
    ),
    ("Fragment-Host", "fragment_host"),
    ("Require-Bundle", "require_bundle"),
    ("Import-Package", "import_package"),
    ("Export-Package", "export_package"),
    ("DynamicImport-Package", "dynamic_import_package"),
    ("Require-Capability", "require_capability"),
    ("Provide-Capability", "provide_capability"),
    ("Sealed", "sealed"),
    ("Permissions", "permissions"),
    ("Application-Name", "application_name"),
    (
        "Application-Library-Allowable-Codebase",
        "application_library_allowable_codebase",
    ),
    ("Codebase", "codebase"),
    ("Trusted-Only", "trusted_only"),
    ("Trusted-Library", "trusted_library"),
    ("Start-Class", "start_class"),
    ("Spring-Boot-Version", "spring_boot_version"),
    ("Spring-Boot-Classes", "spring_boot_classes"),
    ("Spring-Boot-Lib", "spring_boot_lib"),
];

pub(super) fn extract_from_archive<R: Read + Seek>(
    zip: &mut ::zip::ZipArchive<R>,
    values: &mut Values,
    metrics: &mut Metrics,
    errors: &mut Errors,
) {
    let mut entry_count: u32 = 0;
    let mut class_count: u32 = 0;
    let mut signature_count: u32 = 0;
    let mut embedded_jar_count: u32 = 0;
    let mut native_lib_count: u32 = 0;
    let mut multi_release = false;
    let mut service_count: u32 = 0;
    let mut versioned_class_count: u32 = 0;
    let mut signature_block_count: u32 = 0;
    let mut index_count: u32 = 0;
    let mut manifest: Option<ManifestFacts> = None;
    let mut pom_group: Option<String> = None;
    let mut pom_artifact: Option<String> = None;
    let mut pom_version: Option<String> = None;
    let mut pom_coordinate_path_mismatch = None;
    let mut pom_reads = 0_usize;
    let mut pom_xml_names = BTreeSet::new();
    let mut pom_dependencies = Vec::new();
    let mut pom_dependency_gaps = Vec::new();
    // Duplicate central-directory entries all name the one member a by-name
    // read finds, so the manifest is read once however often it is listed.
    let mut manifest_read = false;

    // Names come from the central directory, so an entry that will not open
    // (encrypted, an unsupported method, a corrupt local header) is still
    // counted: an obfuscator that encrypts its classes hides their bodies,
    // not their number.
    let names: Vec<String> = zip
        .file_names()
        .filter_map(Result::ok)
        .map(std::borrow::Cow::into_owned)
        .collect();
    // The member the JVM reads as the manifest: the exact name, else the
    // first `META-INF/` member that upper-cases to it, as `JarFile` looks.
    let manifest_name = names
        .iter()
        .find(|n| *n == MANIFEST)
        .or_else(|| names.iter().find(|n| is_manifest_alias(n)))
        .cloned();

    for name in &names {
        if name.ends_with('/') {
            continue;
        }
        entry_count += 1;
        match name
            .rsplit('.')
            .next()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("class") => class_count += 1,
            Some("so" | "dll" | "dylib" | "jnilib") => native_lib_count += 1,
            Some("jar" | "war" | "ear") => {
                embedded_jar_count += 1;
            }
            _ => {}
        }
        match super::zip::jar_signing(name) {
            Some((JarSigning::SignatureFile, _)) => signature_count += 1,
            Some((JarSigning::SignatureBlock, _)) => signature_block_count += 1,
            None => {}
        }
        if name.starts_with("META-INF/versions/") {
            multi_release = true;
        }
        if name.starts_with("META-INF/services/") {
            service_count += 1;
        }
        // Class lookup is by exact name: `Foo.CLASS` is not a class file.
        if name.starts_with("META-INF/versions/")
            && name.rsplit_once('.').is_some_and(|(_, ext)| ext == "class")
        {
            versioned_class_count += 1;
        }
        if name == "META-INF/INDEX.LIST" {
            index_count += 1;
        }
        if manifest_name.as_ref() == Some(name) {
            if !manifest_read {
                manifest_read = true;
                if let Some(text) = read_text(zip, name, errors) {
                    manifest = parse_manifest(&text);
                }
            }
        } else if pom_group.is_none()
            && pom_reads < MAX_POM_READS
            && name.ends_with("/pom.properties")
        {
            pom_reads += 1;
            if let Some(text) = read_text(zip, name, errors) {
                let (mut group, mut artifact, mut version) = (None, None, None);
                for line in text.lines() {
                    let line = line.trim();
                    if let Some(v) = line.strip_prefix("groupId=") {
                        group = Some(v.trim());
                    } else if let Some(v) = line.strip_prefix("artifactId=") {
                        artifact = Some(v.trim());
                    } else if let Some(v) = line.strip_prefix("version=") {
                        version = Some(v.trim());
                    }
                }
                // Compare claims from this member. A shaded JAR can
                // legitimately contain several POMs with different coordinates.
                if let Some((directory_group, directory_artifact)) = name
                    .strip_prefix("META-INF/maven/")
                    .and_then(|path| path.strip_suffix("/pom.properties"))
                    .and_then(|path| path.split_once('/'))
                    .filter(|(group, artifact)| {
                        !group.is_empty() && !artifact.is_empty() && !artifact.contains('/')
                    })
                    && (group.is_some_and(|claim| !claim.is_empty() && claim != directory_group)
                        || artifact
                            .is_some_and(|claim| !claim.is_empty() && claim != directory_artifact))
                {
                    pom_coordinate_path_mismatch.get_or_insert(name.clone());
                }
                if let Some(group) = group {
                    pom_group = Some(group.to_owned());
                }
                if let Some(artifact) = artifact {
                    pom_artifact = Some(artifact.to_owned());
                }
                if let Some(version) = version {
                    pom_version = Some(version.to_owned());
                }
            }
        }
        if name.starts_with("META-INF/maven/")
            && name.ends_with("/pom.xml")
            && pom_xml_names.insert(name.clone())
        {
            if pom_xml_names.len() <= MAX_POM_READS {
                if let Some(text) = read_text(zip, name, errors) {
                    super::maven_pom::dependencies(
                        &text,
                        name,
                        &mut pom_dependencies,
                        &mut pom_dependency_gaps,
                    );
                } else {
                    pom_dependency_gaps.push(json!({"member": name, "reason": "POM XML could not be read within archive text limits"}));
                }
            } else if pom_xml_names.len() == MAX_POM_READS + 1 {
                pom_dependency_gaps
                    .push(json!({"member": name, "reason": "Embedded POM read limit reached"}));
            }
        }
    }

    if entry_count == 0 && manifest.as_ref().is_none_or(ManifestFacts::is_empty) {
        return;
    }

    // The space-separated entries of a path header.
    let path_count = |header: &str| {
        manifest
            .as_ref()
            .and_then(|m| m.headers.get(header))
            .map_or(0, |v| crate::bytes::sat_u32(v.split_whitespace().count()))
    };
    let class_path_count = path_count("class_path");
    let boot_class_path_count = path_count("boot_class_path");
    let has_java_agents = manifest_has_agent(manifest.as_ref());
    let has_osgi_activator = manifest
        .as_ref()
        .is_some_and(|m| m.headers.contains_key("bundle_activator"));

    if let Some(manifest) = manifest.as_ref() {
        let mut obj = serde_json::Map::new();
        for (&k, v) in &manifest.headers {
            obj.insert(k.into(), JsonValue::String(v.clone()));
        }
        if manifest.section_count > 0 {
            obj.insert("section_count".into(), json!(manifest.section_count));
        }
        if manifest.entry_count > 0 {
            obj.insert("entry_count".into(), json!(manifest.entry_count));
        }
        if manifest.attribute_count > 0 {
            obj.insert("attribute_count".into(), json!(manifest.attribute_count));
        }
        if manifest.digest_count > 0 {
            obj.insert("digest_count".into(), json!(manifest.digest_count));
            obj.insert(
                "digest_algorithms".into(),
                JsonValue::Array(
                    manifest
                        .digest_algorithms
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
        }
        if class_path_count > 0 {
            obj.insert("class_path_count".into(), json!(class_path_count));
        }
        if boot_class_path_count > 0 {
            obj.insert("boot_class_path_count".into(), json!(boot_class_path_count));
        }
        values.insert_key(value_key!("jar.manifest"), JsonValue::Object(obj));
    }
    if pom_group.is_some()
        || pom_artifact.is_some()
        || pom_version.is_some()
        || !pom_dependencies.is_empty()
        || !pom_dependency_gaps.is_empty()
        || pom_coordinate_path_mismatch.is_some()
    {
        let mut pom = serde_json::Map::new();
        if let Some(member) = pom_coordinate_path_mismatch {
            pom.insert("coordinate_path_mismatch".into(), JsonValue::String(member));
        }
        if let Some(g) = pom_group {
            pom.insert("group_id".into(), JsonValue::String(g));
        }
        if let Some(a) = pom_artifact {
            pom.insert("artifact_id".into(), JsonValue::String(a));
        }
        if let Some(v) = pom_version {
            pom.insert("version".into(), JsonValue::String(v));
        }
        if !pom_dependencies.is_empty() {
            pom.insert("dependencies".into(), JsonValue::Array(pom_dependencies));
        }
        if !pom_dependency_gaps.is_empty() {
            pom.insert(
                "dependency_gaps".into(),
                JsonValue::Array(pom_dependency_gaps),
            );
        }
        values.insert_key(value_key!("jar.pom"), JsonValue::Object(pom));
    }

    let features: Vec<JsonValue> = [
        (signature_count > 0, "signed"),
        (multi_release, "multi_release"),
        (native_lib_count > 0, "native_libs"),
        (embedded_jar_count > 0, "embedded_jars"),
        (service_count > 0, "services"),
        (has_java_agents, "java_agents"),
        (has_osgi_activator, "osgi_activator"),
    ]
    .into_iter()
    .filter(|&(present, _)| present)
    .map(|(_, feature)| JsonValue::from(feature))
    .collect();
    if !features.is_empty() {
        values.insert_key(value_key!("jar.features"), JsonValue::Array(features));
    }

    values.insert_key(value_key!("jar.entry_count"), json!(entry_count));
    values.insert_key(value_key!("jar.class_count"), json!(class_count));
    for (key, count) in [
        (value_key!("jar.embedded_jar_count"), embedded_jar_count),
        (value_key!("jar.signature_count"), signature_count),
        (
            value_key!("jar.signature_block_count"),
            signature_block_count,
        ),
        (value_key!("jar.native_lib_count"), native_lib_count),
        (value_key!("jar.service_count"), service_count),
        (
            value_key!("jar.versioned_class_count"),
            versioned_class_count,
        ),
        (value_key!("jar.index_count"), index_count),
    ] {
        if count > 0 {
            values.insert_key(key, json!(count));
        }
    }
    metrics.insert(metric!("jar.entry_count"), f64::from(entry_count));
    metrics.insert(metric!("jar.class_count"), f64::from(class_count));
    metrics.insert(
        metric!("jar.embedded_jar_count"),
        f64::from(embedded_jar_count),
    );
    metrics.insert(metric!("jar.signature_count"), f64::from(signature_count));
    metrics.insert(
        metric!("jar.signature_block_count"),
        f64::from(signature_block_count),
    );
    metrics.insert(metric!("jar.native_lib_count"), f64::from(native_lib_count));
    metrics.insert(metric!("jar.service_count"), f64::from(service_count));
    metrics.insert(
        metric!("jar.versioned_class_count"),
        f64::from(versioned_class_count),
    );
    metrics.insert(metric!("jar.index_count"), f64::from(index_count));
    if let Some(manifest) = manifest.as_ref() {
        metrics.insert(
            metric!("jar.manifest.entry_count"),
            f64::from(manifest.entry_count),
        );
        metrics.insert(
            metric!("jar.manifest.section_count"),
            f64::from(manifest.section_count),
        );
        metrics.insert(
            metric!("jar.manifest.attribute_count"),
            f64::from(manifest.attribute_count),
        );
        metrics.insert(
            metric!("jar.manifest.digest_count"),
            f64::from(manifest.digest_count),
        );
        metrics.insert(
            metric!("jar.manifest.class_path_count"),
            f64::from(class_path_count),
        );
        metrics.insert(
            metric!("jar.manifest.boot_class_path_count"),
            f64::from(boot_class_path_count),
        );
    }
}

/// Decompress an entry into a `String`, capped at `MAX_MANIFEST_BYTES`
/// of actual decompressed output. Trusting `entry.size()` alone is
/// unsafe — that value comes from the central-directory header and
/// can be spoofed by a zip bomb that claims a small uncompressed
/// length while inflating to gigabytes. Used for `MANIFEST.MF` and
/// `pom.properties`, both small text files in any legitimate JAR.
fn read_text<R: std::io::Read + std::io::Seek>(
    zip: &mut ::zip::ZipArchive<R>,
    name: &str,
    errors: &mut Errors,
) -> Option<String> {
    // Absent is normal; anything else stopped a member the JAR lists from
    // being read, and is worth stating.
    let buf = match super::zip::read_member(zip, name, MAX_MANIFEST_BYTES) {
        Ok(buf) => buf?,
        Err(e) => {
            errors.record_malformed(Stage::ZipParse, format!("{name}: {e}"));
            return None;
        }
    };
    String::from_utf8(buf)
        .map_err(|e| {
            errors.record_malformed(Stage::FormatExtract, format!("{name}: not UTF-8: {e}"))
        })
        .ok()
}

/// Whether `name`, not spelled exactly as [`MANIFEST`], is still the
/// manifest to `JarFile`: a `META-INF/` member (ASCII case-insensitively)
/// whose name upper-cases to it. The JVM runs the `Main-Class` such a
/// member names, so it is the manifest here too.
fn is_manifest_alias(name: &str) -> bool {
    name.get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("META-INF/"))
        && name.to_uppercase() == MANIFEST
}

/// Facts parsed from a `MANIFEST.MF` text body. The JAR manifest format wraps
/// long values onto continuation lines that start with a single space —
/// handled here so `Implementation-Title: A very long…` values survive intact.
#[derive(Debug, Default)]
struct ManifestFacts {
    /// Tracked header values by snake-case name.
    headers: BTreeMap<&'static str, String>,
    section_count: u32,
    entry_count: u32,
    attribute_count: u32,
    digest_count: u32,
    digest_algorithms: BTreeSet<String>,
}

impl ManifestFacts {
    fn is_empty(&self) -> bool {
        self.headers.is_empty()
            && self.section_count == 0
            && self.entry_count == 0
            && self.attribute_count == 0
            && self.digest_count == 0
    }
}

fn manifest_has_agent(manifest: Option<&ManifestFacts>) -> bool {
    manifest.is_some_and(|m| {
        [
            "premain_class",
            "agent_class",
            "launcher_agent_class",
            "boot_class_path",
            "can_redefine_classes",
            "can_retransform_classes",
            "can_set_native_method_prefix",
        ]
        .iter()
        .any(|key| m.headers.contains_key(*key))
    })
}

/// Parse a `MANIFEST.MF` text body into tracked headers and structural facts.
/// A non-main section is an entry when it carries a `Name:` attribute. Digest
/// attributes are counted and their algorithm names are retained, but
/// attacker-controlled entry names are deliberately not copied into values;
/// the generic archive member table already carries those names.
///
/// Lines end at CR, LF or CRLF, as `java.util.jar.Manifest` reads them. A
/// tracked header is taken from the main section, the one the JVM reads
/// `Main-Class`, `Premain-Class` and the rest from; an entry section only
/// supplies a header the main section lacks (a package's
/// `Implementation-Title`), and never overrides one.
fn parse_manifest(text: &str) -> Option<ManifestFacts> {
    let mut sections: Vec<Vec<String>> = Vec::new();
    let mut section: Vec<String> = Vec::new();
    let text = text.replace("\r\n", "\n");
    for line in text.split(['\r', '\n']) {
        if line.is_empty() {
            if !section.is_empty() {
                sections.push(std::mem::take(&mut section));
            }
            continue;
        }
        if let Some(stripped) = line.strip_prefix(' ')
            && let Some(last) = section.last_mut()
        {
            last.push_str(stripped);
            continue;
        }
        section.push(line.to_string());
    }
    if !section.is_empty() {
        sections.push(section);
    }

    if sections.is_empty() {
        return None;
    }

    let mut facts = ManifestFacts::default();
    // Tracked headers the main section set, which entry sections keep.
    let mut main_headers: BTreeSet<&'static str> = BTreeSet::new();
    facts.section_count = crate::bytes::sat_u32(sections.len().saturating_sub(1));
    for (section_index, section) in sections.into_iter().enumerate() {
        let mut named = false;
        for line in section {
            let Some((key, value)) = line.trim_end().split_once(':') else {
                continue;
            };
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            facts.attribute_count += 1;
            if key.eq_ignore_ascii_case("Name") {
                named = true;
            }
            // The key is attacker-chosen UTF-8: split with a checked boundary,
            // since `key.len() - 7` can land inside a multi-byte character.
            let digest_suffix = "-Digest";
            if let Some(split) = key
                .len()
                .checked_sub(digest_suffix.len())
                .filter(|&n| n > 0)
                && let Some((algorithm, suffix)) = key.split_at_checked(split)
                && suffix.eq_ignore_ascii_case(digest_suffix)
            {
                facts.digest_count += 1;
                facts
                    .digest_algorithms
                    .insert(algorithm.to_ascii_lowercase());
            }
            if let Some(&(_, snake)) = TRACKED_HEADERS
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                && (section_index == 0 || !main_headers.contains(snake))
            {
                facts.headers.insert(snake, value.to_string());
                if section_index == 0 {
                    main_headers.insert(snake);
                }
            }
        }
        if section_index > 0 && named {
            facts.entry_count += 1;
        }
    }
    Some(facts)
}

#[cfg(test)]
mod tests;
