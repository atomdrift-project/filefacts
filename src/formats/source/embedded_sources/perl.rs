//! Source a Perl distribution carries inside another file.
//!
//! - In a Perl file, the C, Python or other source given to an inline
//!   compiler: `use Inline C => q{…}` or a heredoc, `Inline->bind(C => …)`,
//!   the `__C__` sections after `__DATA__` that `Inline C => 'DATA'` reads,
//!   and the literal passed to FFI::TinyCC's `compile_string`. The compiler
//!   runs when the module is loaded, so this is the module's own code.
//! - In a template, the Perl of HTML::Mason's `<%init>`, `<%perl>` and
//!   similar blocks and of Template Toolkit's `[% PERL %]`.
use super::{record, record_cut};
use crate::Values;
use crate::formats::source::named_children;
use crate::formats::source::parse::TreeCache;
use crate::output::Errors;
use std::collections::HashMap;
use std::ops::Range;
use tree_sitter::Node;

/// The most sources located in one file.
const MAX_SOURCES: usize = 256;
/// Syntax nodes searched for inline source before giving up.
const MAX_NODES: usize = 1_000_000;
/// The shortest source worth analyzing on its own.
const MIN_SOURCE: usize = 8;

/// The type label of the language Inline calls `name`, in any case.
fn inline_language(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "c" | "cpp" | "c++" => Some("c"),
        "python" => Some("python"),
        "ruby" => Some("ruby"),
        "java" => Some("java"),
        "lua" => Some("lua"),
        "js" | "javascript" => Some("javascript"),
        "bash" => Some("shell"),
        _ => None,
    }
}

/// The named descendants of `root` in source order, up to [`MAX_NODES`] and
/// one more.
fn descendants(root: Node<'_>) -> Vec<Node<'_>> {
    let mut all = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if all.len() > MAX_NODES {
            break;
        }
        all.push(node);
        let mut children: Vec<_> = named_children(node).collect();
        children.reverse();
        stack.append(&mut children);
    }
    all
}

/// The byte range of each heredoc's body, by the id of the token that opens
/// it. Bodies follow the line in the order their tokens appear.
fn heredocs(all: &[Node<'_>]) -> HashMap<usize, (usize, usize)> {
    let tokens = all.iter().filter(|n| n.kind().ends_with("heredoc_token"));
    let contents = all.iter().filter(|n| n.kind() == "heredoc_content");
    tokens
        .zip(contents)
        .map(|(token, content)| {
            let end = named_children(*content)
                .find(|child| child.kind() == "heredoc_end")
                .map_or(content.end_byte(), |end| end.start_byte());
            (token.id(), (content.start_byte(), end))
        })
        .collect()
}

/// The byte range of the text `node` holds: between the quotes of a string
/// literal, or the body of the heredoc it opens.
fn body(node: Node<'_>, heredocs: &HashMap<usize, (usize, usize)>) -> Option<(usize, usize)> {
    match node.kind() {
        "string_literal" | "interpolated_string_literal" => {
            let content = node.child_by_field_name("content")?;
            Some((content.start_byte(), content.end_byte()))
        }
        "heredoc_token" | "command_heredoc_token" => heredocs.get(&node.id()).copied(),
        _ => None,
    }
}

/// The sources handed to Inline or FFI::TinyCC as literals.
///
/// Stops one past [`MAX_SOURCES`], so the caller sees that there are more.
fn inline_literals(all: &[Node<'_>], source: &str) -> Vec<(&'static str, usize, usize)> {
    let text = |node: Node<'_>| source.get(node.byte_range()).unwrap_or_default();
    let heredocs = heredocs(all);
    let mut out = Vec::new();
    for node in all {
        if out.len() > MAX_SOURCES {
            break;
        }
        let list = match node.kind() {
            "use_statement"
                if node
                    .child_by_field_name("module")
                    .is_some_and(|module| text(module) == "Inline") =>
            {
                // `use Inline C => …` or `use Inline (C => …)`.
                named_children(*node).find_map(|child| {
                    match child.kind() {
                        "parenthesized_expression" => child.named_child(0),
                        _ => Some(child),
                    }
                    .filter(|child| child.kind() == "list_expression")
                })
            }
            "method_call_expression" => {
                let arguments = node.child_by_field_name("arguments");
                match node.child_by_field_name("method").map(text) {
                    Some("bind")
                        if node
                            .child_by_field_name("invocant")
                            .is_some_and(|invocant| text(invocant) == "Inline") =>
                    {
                        arguments
                    }
                    Some("compile_string") => {
                        if let Some((start, end)) = arguments
                            .and_then(|a| body(a, &heredocs))
                            .filter(|(start, end)| end - start >= MIN_SOURCE)
                        {
                            out.push(("c", start, end - start));
                        }
                        None
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        let Some(list) = list else {
            continue;
        };
        let mut items = named_children(list);
        let (Some(language), Some(code)) = (items.next(), items.next()) else {
            continue;
        };
        let language = text(language).trim_matches(['\'', '"']);
        if let Some(label) = inline_language(language)
            && let Some((start, end)) = body(code, &heredocs)
            && end - start >= MIN_SOURCE
        {
            out.push((label, start, end - start));
        }
    }
    out
}

/// The `__LANGUAGE__` sections after `__DATA__` or `__END__` that Inline
/// compiles.
fn inline_data_sections(source: &str) -> Vec<(&'static str, usize, usize)> {
    let mut out = Vec::new();
    let mut in_data = false;
    let mut open: Option<(&'static str, usize)> = None;
    let mut offset = 0;
    for line in source.split_inclusive('\n') {
        let start = offset;
        offset += line.len();
        let Some(name) = line
            .trim_end()
            .strip_prefix("__")
            .and_then(|rest| rest.strip_suffix("__"))
        else {
            continue;
        };
        if matches!(name, "DATA" | "END") {
            in_data = true;
        }
        if !in_data {
            continue;
        }
        if let Some((label, from)) = open.take() {
            out.push((label, from, start - from));
        }
        open = inline_language(name).map(|label| (label, offset));
    }
    if let Some((label, from)) = open {
        out.push((label, from, source.len() - from));
    }
    out
}

/// Write `embedded.sources` for a Perl file.
pub(crate) fn emit_foreign(
    bytes: &[u8],
    tree_cache: Option<&TreeCache<'_>>,
    values: &mut Values,
    errors: &mut Errors,
) {
    let has = |word: &[u8]| memchr::memmem::find(bytes, word).is_some();
    let inline = has(b"Inline");
    if !inline && !has(b"compile_string") {
        return;
    }
    // The parsed text has the file's own offsets when it is as long: a byte
    // that is not UTF-8 is read as one other byte.
    let Some(cache) = tree_cache.filter(|cache| cache.source().len() == bytes.len()) else {
        return;
    };
    let nodes = descendants(cache.tree().root_node());
    let mut found = inline_literals(&nodes, cache.source());
    if inline {
        found.extend(inline_data_sections(cache.source()));
    }
    found.retain(|(_, _, size)| *size >= MIN_SOURCE);
    if found.len() > MAX_SOURCES || nodes.len() > MAX_NODES {
        record_cut(errors);
    }
    found.truncate(MAX_SOURCES);
    record(values, found);
}

/// Open and close tags of the template blocks whose whole body is Perl.
const TEMPLATE_BLOCKS: &[(&str, &str)] = &[
    ("<%perl>", "</%perl>"),
    ("<%init>", "</%init>"),
    ("<%once>", "</%once>"),
    ("<%shared>", "</%shared>"),
    ("<%cleanup>", "</%cleanup>"),
    ("<%filter>", "</%filter>"),
    ("<%class>", "</%class>"),
    ("[% PERL %]", "[% END %]"),
    ("[% RAWPERL %]", "[% END %]"),
];

/// The byte range of the next `tag` in `bytes` at or after `from`. Template
/// Toolkit allows any space inside a `[% … %]` tag, or none, and a
/// whitespace-control character (`[%- … -%]`) beside either `%`.
fn find_tag(bytes: &[u8], from: usize, tag: &str) -> Option<Range<usize>> {
    let Some(word) = tag.strip_prefix("[%").and_then(|t| t.strip_suffix("%]")) else {
        let start = from + memchr::memmem::find(bytes.get(from..)?, tag.as_bytes())?;
        return Some(start..start + tag.len());
    };
    let word = word.trim().as_bytes();
    let control = |b: &u8| b"-+=~".contains(b);
    memchr::memmem::find_iter(bytes.get(from..)?, "[%").find_map(|at| {
        let start = from + at;
        let inner = bytes.get(start + 2..)?;
        let rest = match inner {
            [first, rest @ ..] if control(first) => rest,
            _ => inner,
        };
        let rest = rest
            .trim_ascii_start()
            .strip_prefix(word)?
            .trim_ascii_start();
        let rest = match rest {
            [first, rest @ ..] if control(first) => rest,
            _ => rest,
        };
        let rest = rest.strip_prefix(b"%]")?;
        Some(start..bytes.len() - rest.len())
    })
}

/// Write `embedded.sources` for the Perl blocks of a template.
pub(crate) fn emit_template(bytes: &[u8], values: &mut Values, errors: &mut Errors) {
    if memchr::memchr(b'%', bytes).is_none() {
        return;
    }
    let mut found = Vec::new();
    for (open, close) in TEMPLATE_BLOCKS {
        let mut from = 0;
        while found.len() <= MAX_SOURCES
            && let Some(open) = find_tag(bytes, from, open)
            && let Some(close) = find_tag(bytes, open.end, close)
        {
            let size = close.start - open.end;
            if size >= MIN_SOURCE {
                found.push(("perl", open.end, size));
            }
            from = close.start;
        }
    }
    if found.len() > MAX_SOURCES {
        record_cut(errors);
        found.truncate(MAX_SOURCES);
    }
    record(values, found);
}

#[cfg(test)]
mod tests;
