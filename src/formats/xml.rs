//! Element trees for the XML documents Windows acts on when they are opened:
//! an MSBuild project, a Task Scheduler task, a Settings shortcut
//! (`.SettingContent-ms`), a library (`.library-ms`), a search connector
//! (`.searchConnector-ms`) and a Contacts card (`.contact`). Rules address
//! them by path (`PCSettings.SearchableContent.ApplicationInformation.DeepLink`,
//! `Task.Actions.Exec.Command`). Other XML is not parsed here: a tree of an
//! arbitrary document costs more than it tells.
use std::borrow::Cow;
use std::collections::HashSet;

use serde_json::{Map, Value as JsonValue};

use crate::output::{Errors, Stage, Values};

/// Local names of the root elements whose documents get a tree.
const TREE_ROOTS: &[&str] = &[
    "Project",
    "Task",
    "PCSettings",
    "libraryDescription",
    "searchConnectorDescription",
    "contact",
];

/// Elements nested deeper than this become `null`: the tree is built and
/// dropped recursively, and real documents sit far below it.
const MAX_TREE_DEPTH: usize = 256;

/// Document bytes parsed. Real documents are a few KiB, but padding costs an
/// author nothing and Windows opens the file all the same.
const MAX_DOCUMENT: usize = 64 << 20;
/// Nodes (elements, text runs, comments) parsed.
const MAX_NODES: u32 = 1 << 20;
/// Distinct namespace prefixes times namespace declarations. The parser
/// copies the bindings in scope at each element that declares one, so this
/// bounds the copies it holds.
const MAX_NAMESPACE_BINDINGS: usize = 1 << 25;

pub(super) fn extract(bytes: &[u8], values: &mut Values, errors: &mut Errors) {
    let text = decode(bytes.get(..MAX_DOCUMENT).unwrap_or(bytes));
    // Look at the root's name before building a tree of the whole document.
    // The prolog says nothing more, and the parser refuses a DOCTYPE, which
    // the programs that open these documents do not.
    let Some(document) = skip_prolog(&text) else {
        return;
    };
    if !root_name(document).is_some_and(|name| TREE_ROOTS.contains(&name)) {
        return;
    }
    if bytes.len() > MAX_DOCUMENT {
        errors.record_malformed(
            Stage::FormatExtract,
            format!("xml: document of {} bytes not parsed", bytes.len()),
        );
        return;
    }
    let mut declarations = 0usize;
    let prefixes: HashSet<&str> = document
        .split("xmlns")
        .skip(1)
        .inspect(|_| declarations += 1)
        .map(|rest| rest.split('=').next().unwrap_or_default().trim_end())
        .collect();
    if prefixes.len().saturating_mul(declarations) > MAX_NAMESPACE_BINDINGS {
        errors.record_malformed(
            Stage::FormatExtract,
            "xml: too many namespace declarations; document not parsed",
        );
        return;
    }
    let options = roxmltree::ParsingOptions {
        nodes_limit: MAX_NODES,
        ..Default::default()
    };
    let doc = match roxmltree::Document::parse_with_options(document, options) {
        Ok(doc) => doc,
        Err(err) => {
            errors.record_malformed(
                Stage::FormatExtract,
                format!("xml: document not parsed: {err}"),
            );
            return;
        }
    };
    let root = doc.root_element();
    if root.has_tag_name("Project") {
        super::msbuild::extract(root, values);
    }
    let mut tree = Map::new();
    tree.insert(root.tag_name().name().to_string(), element_tree(root, 0));
    super::structured::merge_document(JsonValue::Object(tree), values, errors);
}

/// The document as text: UTF-16 behind its byte-order mark, the encoding
/// `schtasks /xml` and Notepad write, or UTF-8. Any BOM is dropped. Bytes
/// that are not UTF-8 are read as Latin-1, so one stray accent, or a legacy
/// code page, does not hide a document whose markup is ASCII.
fn decode(bytes: &[u8]) -> Cow<'_, str> {
    let utf16 = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| unit(pair))
            .collect();
        Cow::Owned(String::from_utf16_lossy(&units))
    };
    if let Some(rest) = bytes.strip_prefix(b"\xFF\xFE") {
        return utf16(rest, u16::from_le_bytes);
    }
    if let Some(rest) = bytes.strip_prefix(b"\xFE\xFF") {
        return utf16(rest, u16::from_be_bytes);
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    std::str::from_utf8(bytes).map_or_else(
        |_| Cow::Owned(bytes.iter().copied().map(char::from).collect()),
        Cow::Borrowed,
    )
}

/// The text from the document element's start tag on: the declaration,
/// comments, processing instructions and a DOCTYPE are stepped over.
fn skip_prolog(text: &str) -> Option<&str> {
    let mut rest = text.trim_start();
    loop {
        let len = if rest.starts_with("<?") {
            rest.find("?>")? + 2
        } else if rest.starts_with("<!--") {
            rest.find("-->")? + 3
        } else if rest.starts_with("<!") {
            doctype_len(rest)?
        } else {
            return Some(rest);
        };
        rest = rest.get(len..)?.trim_start();
    }
}

/// The length of the DOCTYPE `text` starts with. A `>` in a quoted literal, a
/// comment or the `[...]` internal subset does not end it.
fn doctype_len(text: &str) -> Option<usize> {
    let mut in_subset = false;
    let mut at = 2;
    loop {
        let rest = text.get(at..)?;
        at += rest.find(['<', '>', '[', ']', '"', '\''])?;
        let rest = text.get(at..)?;
        at += if rest.starts_with("<!--") {
            rest.find("-->")? + 3
        } else if rest.starts_with("<?") {
            rest.find("?>")? + 2
        } else {
            match rest.chars().next()? {
                '>' if !in_subset => return Some(at + 1),
                quote @ ('"' | '\'') => rest.get(1..)?.find(quote)? + 2,
                '[' => {
                    in_subset = true;
                    1
                }
                ']' => {
                    in_subset = false;
                    1
                }
                _ => 1,
            }
        };
    }
}

/// The local name of the document element, read without parsing the document.
fn root_name(text: &str) -> Option<&str> {
    let name = skip_prolog(text)?
        .strip_prefix('<')?
        .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .next()?;
    name.rsplit(':').next()
}

/// An element as a value tree:
///
/// - attributes are `@`-prefixed keys, and a namespace declaration appears
///   as `@xmlns` / `@xmlns:<prefix>` only on the element that declares it;
/// - a child element is a key named for its local name, and siblings that
///   share a name become an array in document order;
/// - text (CDATA included) is the element's value when it has no attributes
///   or children, else its `_text` key. Comments and processing
///   instructions do not break it: `r<!-- -->un` reads `run`, as the
///   consumer that skips them reads it. Each run between child elements is
///   trimmed, and the runs are joined with spaces.
fn element_tree(node: roxmltree::Node<'_, '_>, depth: usize) -> JsonValue {
    if depth >= MAX_TREE_DEPTH {
        return JsonValue::Null;
    }
    let mut map = Map::new();
    for attr in node.attributes() {
        map.insert(
            format!("@{}", attr.name()),
            JsonValue::String(attr.value().to_string()),
        );
    }
    // An element that declares no namespace has its parent's whole list, which
    // is not worth reading again for each: its own markup says whether it
    // declares any. A binding is one object wherever it is in scope.
    let end = node
        .first_child()
        .map_or(node.range().end, |child| child.range().start);
    let markup = node.document().input_text().get(node.range().start..end);
    if markup.is_some_and(|markup| markup.contains("xmlns")) {
        let inherited: HashSet<_> = node
            .parent()
            .into_iter()
            .flat_map(|parent| parent.namespaces())
            .map(std::ptr::from_ref)
            .collect();
        for ns in node.namespaces() {
            if inherited.contains(&std::ptr::from_ref(ns)) {
                continue;
            }
            let key = ns
                .name()
                .map_or_else(|| "@xmlns".to_string(), |prefix| format!("@xmlns:{prefix}"));
            map.entry(key)
                .or_insert_with(|| JsonValue::String(ns.uri().to_string()));
        }
    }
    let mut runs: Vec<String> = Vec::new();
    let mut run = String::new();
    for child in node.children() {
        if child.is_element() {
            end_run(&mut run, &mut runs);
            let value = element_tree(child, depth + 1);
            match map.get_mut(child.tag_name().name()) {
                None => {
                    map.insert(child.tag_name().name().to_string(), value);
                }
                Some(JsonValue::Array(siblings)) => siblings.push(value),
                Some(existing) => {
                    let first = std::mem::replace(existing, JsonValue::Null);
                    *existing = JsonValue::Array(vec![first, value]);
                }
            }
        } else if child.is_text()
            && let Some(text) = child.text()
        {
            run.push_str(text);
        }
    }
    end_run(&mut run, &mut runs);
    if runs.is_empty() {
        return JsonValue::Object(map);
    }
    let text = JsonValue::String(runs.join(" "));
    if map.is_empty() {
        return text;
    }
    map.insert("_text".to_string(), text);
    JsonValue::Object(map)
}

/// Close the text run at a child element: keep it trimmed unless blank.
fn end_run(run: &mut String, runs: &mut Vec<String>) {
    let text = run.trim();
    if !text.is_empty() {
        runs.push(text.to_owned());
    }
    run.clear();
}

#[cfg(test)]
mod tests;
