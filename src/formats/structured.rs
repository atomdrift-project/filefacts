//! Extractors for structured-document formats.
//!
//! For these formats the file's content *is* the metadata. The parsed tree
//! lands in [`Values`] with no synthetic key-namespace prefix — `fileid`
//! already tells consumers which structured format they're looking at — but
//! beside, never over, what filefacts itself writes: see [`merge_document`].

use std::collections::{BTreeSet, HashSet};

use serde_json::{Map, Value as JsonValue};

use crate::error::Error;
use crate::metric;
use crate::output::{Errors, Metrics, Stage, Values};
use crate::value_key;

mod json;
mod plist;
mod toml;
mod yaml;

#[cfg(test)]
use plist::base64_encode;
pub(super) use yaml::parse_yaml;

/// Generic JSON payloads are common, sometimes huge, and not always worth
/// deserializing. Named manifests are capped by [`parse_manifest_json`]
/// instead; lockfiles use `extract_json` and are not capped.
pub(crate) const GENERIC_JSON_PARSE_LIMIT_BYTES: usize = 75 * 1024;

/// Record in `values` that a `len`-byte document was not parsed because it
/// is over `limit`.
fn record_parse_skipped(len: usize, limit: usize, values: &mut Values) {
    values.insert_key(value_key!("json.parse.skipped"), JsonValue::Bool(true));
    values.insert_key(
        value_key!("json.parse.reason"),
        JsonValue::String("size_limit".to_string()),
    );
    values.insert_key(
        value_key!("json.parse.limit_bytes"),
        JsonValue::Number((limit as u64).into()),
    );
    values.insert_key(
        value_key!("json.parse.size"),
        JsonValue::Number((len as u64).into()),
    );
}

/// Parse a named JSON manifest (`package.json`, `composer.json`, a browser
/// extension manifest) once. A manifest over
/// [`MAX_MANIFEST_BYTES`](super::bounded::MAX_MANIFEST_BYTES) is not parsed
/// and gets the same `json.parse.*` skip record as an oversized generic JSON
/// document: `Ok(None)`. The cap is the one the package-tarball readers use,
/// so a bare manifest and the same manifest inside its package agree.
pub(super) fn parse_manifest_json(
    bytes: &[u8],
    values: &mut Values,
) -> Result<Option<JsonValue>, Error> {
    if !manifest_fits(bytes, values) {
        return Ok(None);
    }
    serde_json::from_slice(bytes)
        .map(Some)
        .map_err(|e| Error::malformed_caused_by("json", e))
}

/// Whether a named manifest is within
/// [`MAX_MANIFEST_BYTES`](super::bounded::MAX_MANIFEST_BYTES); one over it
/// gets the `json.parse.*` skip record instead of a parse.
pub(super) fn manifest_fits(bytes: &[u8], values: &mut Values) -> bool {
    let limit = usize::try_from(super::bounded::MAX_MANIFEST_BYTES).unwrap_or(usize::MAX);
    if bytes.len() > limit {
        tracing::debug!(target: "filefacts::structured", len = bytes.len(), limit, "manifest over the parse cap; not parsed");
        record_parse_skipped(bytes.len(), limit, values);
        return false;
    }
    true
}

/// JSON with `//` and `/* */` comments and trailing commas, or `None`.
pub(super) fn parse_jsonc(bytes: &[u8]) -> Option<JsonValue> {
    json::parse_lenient(bytes, json::CommentStyle::Jsonc)
}

/// [`parse_manifest_json`], then merge the document into `values`.
pub(super) fn extract_manifest_json(
    bytes: &[u8],
    values: &mut Values,
    errors: &mut Errors,
) -> Result<(), Error> {
    if let Some(doc) = parse_manifest_json(bytes, values)? {
        merge_document(doc, values, errors);
    }
    Ok(())
}

/// Parse the bytes as JSON and merge the document into `values` (see
/// [`merge_document`]).
pub(super) fn extract_json(
    bytes: &[u8],
    values: &mut Values,
    errors: &mut Errors,
) -> Result<(), Error> {
    let parsed: JsonValue =
        serde_json::from_slice(bytes).map_err(|e| Error::malformed_caused_by("json", e))?;
    merge_document(parsed, values, errors);
    Ok(())
}

/// Composer shell bodies are executable script fields, unlike descriptive
/// JSON text or setuptools class-import declarations. Keep flows within one
/// command string; do not correlate independent handlers or events.
pub(super) fn extract_composer_json(
    bytes: &[u8],
    values: &mut Values,
    errors: &mut Errors,
) -> Result<(), Error> {
    extract_manifest_json(bytes, values, errors)?;
    let mut flows = Vec::new();
    if let Some(JsonValue::Object(scripts)) = values.get("scripts") {
        for (event, handlers) in scripts {
            // Lifecycle hooks applicable to install/update/autoload/create-project.
            if !matches!(
                event.as_str(),
                "pre-install-cmd"
                    | "post-install-cmd"
                    | "pre-update-cmd"
                    | "post-update-cmd"
                    | "pre-autoload-dump"
                    | "post-autoload-dump"
                    | "post-root-package-install"
                    | "post-create-project-cmd"
            ) {
                continue;
            }
            let handlers = match handlers {
                JsonValue::String(_) => std::slice::from_ref(handlers),
                JsonValue::Array(a) => a.as_slice(),
                _ => continue,
            };
            for (index, handler) in handlers.iter().enumerate() {
                let Some(body) = handler.as_str() else {
                    continue;
                };
                for mut flow in super::systemd::literal_shell_body_flows(body) {
                    if let Some(fields) = flow.as_object_mut() {
                        fields.insert("event".to_owned(), JsonValue::String(event.clone()));
                        fields.insert("handler_index".to_owned(), JsonValue::from(index));
                    }
                    flows.push(flow);
                }
            }
        }
    }
    values.insert_key(
        value_key!("composer.install_hook_flows"),
        JsonValue::Array(flows),
    );
    Ok(())
}

/// Parse a generic `.json` document if it is below the default parse cap.
/// Oversized files stay analyzable as text/raw content, but we avoid building
/// a potentially huge `serde_json::Value` tree.
pub(super) fn extract_generic_json(
    bytes: &[u8],
    values: &mut Values,
    metrics: &mut Metrics,
    errors: &mut Errors,
) -> Result<(), Error> {
    metrics.insert(
        metric!("json.parse_limit_bytes"),
        GENERIC_JSON_PARSE_LIMIT_BYTES as f64,
    );
    if bytes.len() > GENERIC_JSON_PARSE_LIMIT_BYTES {
        record_parse_skipped(bytes.len(), GENERIC_JSON_PARSE_LIMIT_BYTES, values);
        return Ok(());
    }

    metrics.insert(metric!("json.parsed_bytes"), bytes.len() as f64);
    if let Ok(parsed) = serde_json::from_slice::<JsonValue>(bytes) {
        merge_document(parsed, values, errors);
        return Ok(());
    }
    // JSON with comments. VS Code's own workspace files (`.vscode/tasks.json`,
    // `settings.json`, `launch.json`), `tsconfig.json` and most `.eslintrc`
    // variants are JSONC by specification: `//` and `/* */` comments and
    // trailing commas are legal there, and their consumers parse them fine.
    // A strict-only parse would drop the whole value tree for every such
    // file, so a folder-open task with a trailing comma would have no
    // `tasks[*].command` for any value path to read: a hidden autorun that
    // strict parsers miss. Fall back to the same tolerant parser gyp uses,
    // with JSONC comment syntax, and record that the fallback was needed: a
    // document that is not strict JSON is a fact worth keeping, without
    // losing the tree.
    match json::parse_lenient(bytes, json::CommentStyle::Jsonc) {
        Some(parsed) => {
            metrics.insert(metric!("json.parse_lenient"), 1.0);
            merge_document(parsed, values, errors);
            Ok(())
        }
        None => Err(Error::malformed("json", "not valid JSON or JSONC")),
    }
}

/// Parse a node-gyp build manifest (`binding.gyp`, `.gyp`, `.gypi`).
///
/// gyp is Python-literal syntax, JSON only in the common case. Real manifests
/// use trailing commas, `#` comments, and single quotes; hostile ones add
/// Python string escapes (`\xNN`, `\uNNNN`, `\U00NNNNNN`) so a byte-escaped
/// keyword like `"\x6e\x6f\x6e\x65"` reads as `"none"` only after decoding.
/// Parse as strict JSON first (fast, exact, unchanged behavior for the common
/// case), then fall back to a tolerant Python-literal parse so value paths like
/// `targets[*].sources[*]` and a concealed target `type` still resolve instead
/// of vanishing into a text/raw scan. `gyp.parse_lenient=1` marks a manifest
/// that needed the fallback — a diffable signal, since a build manifest that is
/// not even valid JSON is itself worth a second look.
pub(super) fn extract_gyp(
    bytes: &[u8],
    values: &mut Values,
    metrics: &mut Metrics,
    errors: &mut Errors,
) -> Result<(), Error> {
    metrics.insert(
        metric!("json.parse_limit_bytes"),
        GENERIC_JSON_PARSE_LIMIT_BYTES as f64,
    );
    if bytes.len() > GENERIC_JSON_PARSE_LIMIT_BYTES {
        record_parse_skipped(bytes.len(), GENERIC_JSON_PARSE_LIMIT_BYTES, values);
        return Ok(());
    }
    metrics.insert(metric!("json.parsed_bytes"), bytes.len() as f64);
    if let Ok(parsed) = serde_json::from_slice::<JsonValue>(bytes) {
        merge_document(parsed, values, errors);
        return Ok(());
    }
    match json::parse_lenient(bytes, json::CommentStyle::Python) {
        Some(parsed) => {
            metrics.insert(metric!("gyp.parse_lenient"), 1.0);
            merge_document(parsed, values, errors);
            Ok(())
        }
        None => Err(Error::malformed(
            "gyp",
            "not valid JSON or gyp Python-literal syntax",
        )),
    }
}

/// Parse the bytes as one YAML document; see [`parse_yaml`]. A stream of
/// several documents is malformed here, since the single-tree `Values` view
/// has no place for the others.
pub(super) fn extract_yaml(
    bytes: &[u8],
    values: &mut Values,
    errors: &mut Errors,
) -> Result<(), Error> {
    let mut json = parse_yaml(bytes)?;
    let melange = melange_owners(&mut json);
    merge_document(json, values, errors);
    // Derived after the merge, so a derived key always holds what was
    // derived, never a document field of the same name.
    if let Some(owners) = melange {
        owners.emit(values);
    }
    Ok(())
}

/// The GitHub owners a melange (Wolfi) build recipe names: those its source
/// steps (`git-checkout` repository, `fetch` uri) read from, and the one its
/// `update.github.identifier` tracks releases of. A recipe that builds from
/// one owner's repository while tracking another's releases has had its
/// source swapped for a fork.
struct MelangeOwners {
    checkout: Vec<String>,
    update: Option<String>,
}

impl MelangeOwners {
    fn emit(self, values: &mut Values) {
        if !self.checkout.is_empty() {
            values.insert_key(
                value_key!("melange.source_github_owners"),
                JsonValue::Array(self.checkout.into_iter().map(JsonValue::String).collect()),
            );
        }
        if let Some(owner) = self.update {
            values.insert_key(
                value_key!("melange.update_github_owner"),
                JsonValue::String(owner),
            );
        }
    }
}

/// [`MelangeOwners`] for a document shaped like a melange recipe (a
/// `package` mapping with a `name` and a `pipeline` sequence), with any
/// document-supplied root `melange` key removed so it cannot stand in for
/// the derived one. `None` for any other document.
fn melange_owners(json: &mut JsonValue) -> Option<MelangeOwners> {
    let root = json.as_object_mut()?;
    root.get("package")?.get("name")?.as_str()?;
    let pipeline = root.get("pipeline")?.as_array()?;
    let mut checkout = Vec::new();
    let mut seen = HashSet::new();
    for step in pipeline {
        let source = match step.get("uses").and_then(JsonValue::as_str) {
            Some("git-checkout") => "repository",
            Some("fetch") => "uri",
            _ => continue,
        };
        if let Some(owner) = step
            .get("with")
            .and_then(|with| with.get(source))
            .and_then(JsonValue::as_str)
            .and_then(super::pkgmeta::github_owner)
            && seen.insert(owner.clone())
        {
            checkout.push(owner);
        }
    }
    let update = root
        .get("update")
        .and_then(|update| update.get("github"))
        .and_then(|github| github.get("identifier"))
        .and_then(JsonValue::as_str)
        .and_then(|identifier| identifier.split_once('/'))
        .map(|(owner, _)| owner.trim().to_ascii_lowercase())
        .filter(|owner| !owner.is_empty() && !owner.contains('$'));
    root.remove("melange");
    Some(MelangeOwners { checkout, update })
}

/// Parse the bytes as one TOML document.
pub(super) fn extract_toml(
    bytes: &[u8],
    values: &mut Values,
    errors: &mut Errors,
) -> Result<(), Error> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| Error::malformed_with_source("toml", "input is not utf-8", e))?;
    let parsed: ::toml::Table =
        ::toml::from_str(text).map_err(|e| Error::malformed_caused_by("toml", e))?;
    merge_document(
        toml::toml_to_json(::toml::Value::Table(parsed)),
        values,
        errors,
    );
    Ok(())
}

/// Parse the bytes as an Apple Property List (XML, binary or ASCII form).
pub(super) fn extract_plist(
    bytes: &[u8],
    values: &mut Values,
    errors: &mut Errors,
) -> Result<(), Error> {
    let document = plist::parse_plist(bytes)?;
    // Set the envelope observation before merging untrusted document fields.
    // It is a framing fact, not verification of any signature or permissions.
    values.insert_key(
        value_key!("plist.cms_wrapped"),
        JsonValue::Bool(bytes.first() == Some(&0x30)),
    );
    merge_document(document, values, errors);
    Ok(())
}

/// Typed native entitlement requests. A declaration is not proof of a valid
/// signature, permission grant, bundle identity or an executed memory action.
pub(super) fn plist_entitlement_metrics(values: &Values, metrics: &mut Metrics) {
    // Preserve the extractor-owned envelope observation in the typed metric
    // view as well. Consumers that reparse raw document keys must not treat a
    // document-supplied plist.cms_wrapped field as evidence of CMS framing.
    let cms_wrapped = values.get("plist.cms_wrapped").and_then(JsonValue::as_bool) == Some(true);
    metrics.insert(
        metric!("plist.cms_wrapped"),
        f64::from(u8::from(cms_wrapped)),
    );
    for (key, field) in [
        (
            "com.apple.security.cs.allow-jit",
            metric!("plist.jit_entitlement_requested"),
        ),
        (
            "com.apple.security.cs.allow-unsigned-executable-memory",
            metric!("plist.unsigned_executable_memory_entitlement_requested"),
        ),
    ] {
        let requested = values.as_json().get(key).and_then(JsonValue::as_bool) == Some(true);
        metrics.insert(field, f64::from(u8::from(requested)));
    }
}

/// Parse a bare Python Core Metadata file (`PKG-INFO`, `METADATA`) with the
/// one Core Metadata parser. Every header lands under its lowercased name; a
/// header that repeats becomes an array of its values in file order.
pub(super) fn extract_pkginfo(
    bytes: &[u8],
    values: &mut Values,
    metrics: &mut Metrics,
    errors: &mut Errors,
) -> Result<(), Error> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| Error::malformed_with_source("pkginfo", "input is not utf-8", e))?;
    let headers = super::core_metadata::CoreMetadata::parse(text);
    super::package_consistency::core_metadata(&headers, None, metrics);
    let mut root: Map<String, JsonValue> = Map::new();
    for (key, value) in headers.fields {
        let value = JsonValue::String(value);
        match root.get_mut(&key) {
            None => {
                root.insert(key, value);
            }
            Some(JsonValue::Array(arr)) => arr.push(value),
            Some(existing) => {
                let prior = std::mem::replace(existing, JsonValue::Null);
                *existing = JsonValue::Array(vec![prior, value]);
            }
        }
    }
    merge_document(JsonValue::Object(root), values, errors);
    Ok(())
}

/// Roots filefacts writes for a structured document after its tree is
/// merged: the `npm.*` identity of a package.json, `cargo.build_mode`,
/// `composer.*` and the `json.parse.*` skip record. A document key naming one
/// would blend into those facts, so it is refused, as is a key naming a root
/// already written before the merge (`file.basename`).
///
/// Every other catalog root stays open to documents on purpose. Many are
/// ordinary words real manifests use at their top level: conda's `source`
/// and `build`, electron-builder's `build`, vercel's `pkg`, a JSON-RPC
/// `method`. Refusing them would discard facts to protect namespaces no
/// structured-document extractor writes.
const DERIVED_ROOTS: &[&str] = &["file", "npm", "cargo", "composer", "json"];

/// Merge a parsed document into `values`, beside whatever filefacts has
/// already written: an object's entries become root keys, and any other
/// document lands under `root`. A document key that names a reserved root
/// (one already present, or one of [`DERIVED_ROOTS`]) is dropped, and the
/// drop recorded in `errors`, so a document can neither erase nor forge
/// filefacts' own facts. A dotted key is judged by its first segment, since a
/// consumer that flattens the tree reads it as the path it spells.
pub(super) fn merge_document(doc: JsonValue, values: &mut Values, errors: &mut Errors) {
    let doc = match doc {
        JsonValue::Object(doc) => doc,
        other => {
            values.insert_key(value_key!("root"), other);
            return;
        }
    };
    let mut root = match std::mem::take(values).into_json() {
        JsonValue::Object(root) => root,
        _ => Map::new(),
    };
    let written: BTreeSet<String> = root.keys().cloned().collect();
    let reserved = |key: &str| {
        let first = key.split(['.', '[']).next().unwrap_or(key);
        DERIVED_ROOTS.contains(&first) || written.contains(first)
    };
    let mut dropped = Vec::new();
    for (key, value) in doc {
        if reserved(&key) {
            dropped.push(key);
        } else {
            root.insert(key, value);
        }
    }
    *values = Values::from_json(JsonValue::Object(root));
    if !dropped.is_empty() {
        tracing::debug!(
            target: "filefacts::structured",
            stage = "merge",
            keys = ?dropped,
            "document keys collide with filefacts-owned roots"
        );
        errors.record_fallback(
            Stage::FormatExtract,
            format!(
                "document keys {} name filefacts-owned roots; dropped",
                dropped.join(", ")
            ),
        );
    }
}

#[cfg(test)]
mod tests;
