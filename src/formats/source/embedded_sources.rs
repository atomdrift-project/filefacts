//! Source in another language that a file carries verbatim, located for the
//! caller to analyze as that language: `embedded.sources`, a list of
//! `{language, offset, size}` with byte offsets into the file. An anonymous
//! range of the file's own bytes; a source a format names (a VBA module, an
//! archive member) is not listed here.
//!
//! For a JavaScript or TypeScript file:
//!
//! - `php`: every `<?php … ?>` block. PHP's `include` runs each block in
//!   the raw bytes of the file it includes, whatever the host language makes
//!   of them: OpenX 2.8.10 hid `eval($_POST[…])` in a string literal of its
//!   bundled flowplayer and had PHP `require_once` it. Found in the bytes,
//!   so a file too large to parse is still searched. An escaped tag, as in
//!   `/<\?php/`, is not a tag to PHP.
//! - `csharp`: the body of the documented Edge.js comment convention. Read
//!   from the syntax tree, and only when the parsed text has the file's offsets.
//!
//! For a Perl file, the other-language source it hands a compiler, and for a
//! template, the Perl its tags hold: see [`mod@perl`].

use std::collections::HashMap;

use serde_json::{Value as JsonValue, json};
use tree_sitter::Node;

use super::TreeCache;
use crate::output::{DiagnosticKind, Errors, Stage, Values};
use crate::value_key;

pub(crate) mod perl;

/// Record `sources` (language, byte offset, byte size) as `embedded.sources`,
/// in offset order. Records nothing when there are none.
pub(crate) fn record(values: &mut Values, mut sources: Vec<(&'static str, usize, usize)>) {
    if sources.is_empty() {
        return;
    }
    sources.sort_by_key(|&(_, offset, _)| offset);
    let list = sources
        .into_iter()
        .map(|(language, offset, size)| json!({"language": language, "offset": offset, "size": size}))
        .collect();
    values.insert_key(value_key!("embedded.sources"), JsonValue::Array(list));
}

/// Report that a limit kept some embedded sources out of the list.
pub(super) fn record_cut(errors: &mut Errors) {
    errors.record(
        DiagnosticKind::Truncated,
        Stage::SourceExtract,
        "embedded.sources: limit reached; the file may carry more source than is listed",
    );
}

/// The most PHP blocks located in one file. The last one runs to the end of
/// the file, as PHP reads what follows a close tag, so no block is left out.
const MAX_PHP_BLOCKS: usize = 256;

/// Each PHP block in `bytes`, as `(offset, size)`: from its open tag through
/// its close tag, or to the end of the file when it has none, as PHP reads it.
fn php_blocks(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut from = 0;
    while out.len() < MAX_PHP_BLOCKS {
        let Some(start) = bytes.get(from..).and_then(php_open_tag).map(|i| from + i) else {
            break;
        };
        let end = if out.len() + 1 == MAX_PHP_BLOCKS {
            bytes.len()
        } else {
            php_block_end(bytes, start + 2).unwrap_or(bytes.len())
        };
        out.push((start, end - start));
        from = end;
    }
    out
}

/// Just past the `?>` that closes the block whose code starts at `from`: the
/// first one outside a string, heredoc or `/* */` comment. `None` when the
/// block runs to the end of the file, or a string holds an expression with
/// quotes of its own, whose end only a PHP parser finds.
fn php_block_end(bytes: &[u8], from: usize) -> Option<usize> {
    let past = |at: usize, needle: &[u8]| {
        memchr::memmem::find(bytes.get(at..)?, needle).map(|i| at + i + needle.len())
    };
    let mut at = from;
    loop {
        let rest = bytes.get(at..)?;
        at = match rest {
            [b'?', b'>', ..] => return Some(at + 2),
            [b'/', b'*', ..] => past(at + 2, b"*/")?,
            // `#[` opens an attribute, not a comment.
            [b'#', b'[', ..] => at + 2,
            [b'/', b'/', ..] | [b'#', ..] => {
                let line = memchr::memchr2(b'\n', b'\r', rest).unwrap_or(rest.len());
                let close = rest
                    .get(..line)
                    .and_then(|l| memchr::memmem::find(l, b"?>"));
                at + close.unwrap_or(line)
            }
            [b'<', b'<', b'<', ..] => php_heredoc_end(bytes, at + 3).unwrap_or(at + 3),
            [quote @ (b'\'' | b'"' | b'`'), ..] => php_string_end(bytes, at + 1, *quote)?,
            [_, ..] => at + 1,
            [] => return None,
        };
    }
}

/// Just past the `quote` that closes the string whose text starts at `from`.
fn php_string_end(bytes: &[u8], from: usize, quote: u8) -> Option<usize> {
    let mut at = from;
    loop {
        match bytes.get(at..)? {
            [b'\\', ..] => at += 2,
            [b, ..] if *b == quote => return Some(at + 1),
            [b'{', b'$', rest @ ..] | [b'$', b'{', rest @ ..] if quote != b'\'' => {
                let len = rest.iter().position(|b| b"}'\"`".contains(b))?;
                if rest.get(len) != Some(&b'}') {
                    return None;
                }
                at += 2 + len + 1;
            }
            [_, ..] => at += 1,
            [] => return None,
        }
    }
}

/// Just past the closing label of the heredoc or nowdoc whose `<<<` ends at
/// `from`; the end of the file when it never closes, and `None` when no
/// label follows.
fn php_heredoc_end(bytes: &[u8], from: usize) -> Option<usize> {
    let is_label = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_' || !b.is_ascii();
    let is_blank = |b: &u8| matches!(b, b' ' | b'\t');
    let open = bytes.get(from..)?;
    let skip = open.iter().take_while(|b| is_blank(b)).count();
    let quote = usize::from(matches!(open.get(skip), Some(b'\'' | b'"')));
    let label = open.get(skip + quote..)?;
    let label = label.get(..label.iter().take_while(|b| is_label(b)).count())?;
    if label.is_empty() {
        return None;
    }
    let mut at = from + skip + quote + label.len();
    while let Some(line) = memchr::memchr2(b'\n', b'\r', bytes.get(at..)?) {
        at += line + 1;
        let text = bytes.get(at..)?;
        let indent = text.iter().take_while(|b| is_blank(b)).count();
        if let Some(after) = text.get(indent..).and_then(|t| t.strip_prefix(label))
            && !after.first().is_some_and(is_label)
        {
            return Some(at + indent + label.len());
        }
    }
    Some(bytes.len())
}

/// The offset of the first tag PHP opens a block at: `<?php` in any case
/// followed by whitespace, or the echo tag `<?=` followed by the start of
/// an expression. Regex grammars such as Prism.js's `/<<?=?|<?=>/` carry
/// `<?=` before an operator byte, which would echo nothing.
fn php_open_tag(bytes: &[u8]) -> Option<usize> {
    memchr::memmem::find_iter(bytes, b"<?").find(|&i| {
        let rest = bytes.get(i + 2..).unwrap_or_default();
        match rest {
            [b'=', echoed @ ..] => {
                // `-$x`, `[f()][0]`: what a prefix operator applies to decides.
                let prefix = echoed.iter().take_while(|b| b"-+~[".contains(b)).count();
                let echoed = echoed.get(prefix..).unwrap_or_default();
                echoed.first().is_some_and(|next| {
                    next.is_ascii_alphanumeric()
                        || next.is_ascii_whitespace()
                        || !next.is_ascii()
                        || b"$_(\"'`\\@!".contains(next)
                }) || [&b"/*"[..], b"//", b"#", b"<<<"]
                    .iter()
                    .any(|start| echoed.starts_with(start))
            }
            [p, h, q, space, ..] => {
                [*p, *h, *q].eq_ignore_ascii_case(b"php") && space.is_ascii_whitespace()
            }
            _ => false,
        }
    })
}

fn text<'a>(n: Node<'_>, source: &'a str) -> Option<&'a str> {
    source.get(n.byte_range())
}

fn children(n: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = n.walk();
    n.named_children(&mut cursor).collect()
}

fn literal<'a>(n: Node<'_>, source: &'a str) -> Option<&'a str> {
    if n.kind() != "string" {
        return None;
    }
    let raw = text(n, source)?;
    let body = raw.get(1..raw.len().checked_sub(1)?)?;
    (!body.contains('\\')).then_some(body)
}

/// Syntax nodes read for Edge.js bodies before giving up.
const MAX_EDGE_NODES: usize = 1_000_000;

/// How often a name is written, and the first two places.
type Uses<'t> = (usize, [Option<Node<'t>>; 2]);

/// The C# bodies an Edge.js (`edge-js`, `electron-edge-js`) module passes as
/// `edge.func(function(){/* … */})`, as `(offset, size)` in `source`: the
/// documented comment convention, bound to the module's own `require`.
/// `None` when the file is too large to tell.
fn edge_csharp(root: Node<'_>, source: &str) -> Option<Vec<(usize, usize)>> {
    if !source.contains("edge-js") || !source.contains("func") {
        return Some(vec![]);
    }
    let mut declarations = Vec::new();
    let mut uses: HashMap<&str, Uses<'_>> = HashMap::new();
    let mut require_calls = 0usize;
    let mut cursor = root.walk();
    let mut nodes = 0usize;
    'walk: loop {
        nodes += 1;
        if nodes > MAX_EDGE_NODES {
            return None;
        }
        let node = cursor.node();
        match node.kind() {
            "variable_declarator" => declarations.push(node),
            "identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern" => {
                let (count, places) = uses.entry(text(node, source)?).or_default();
                if let Some(place) = places.get_mut(*count) {
                    *place = Some(node);
                }
                *count += 1;
            }
            "call_expression" => {
                require_calls +=
                    usize::from(node.child_by_field_name("function").is_some_and(|callee| {
                        callee.kind() == "identifier" && text(callee, source) == Some("require")
                    }));
            }
            _ => {}
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'walk;
            }
        }
    }
    // A lexically shadowed or escaped require is outside this recognizer.
    if uses
        .get("require")
        .is_none_or(|(count, _)| *count != require_calls)
    {
        return Some(vec![]);
    }
    let mut out = Vec::new();
    for declaration in declarations {
        let Some(binding) = declaration
            .child_by_field_name("name")
            .filter(|n| n.kind() == "identifier")
        else {
            continue;
        };
        let Some(name) = text(binding, source) else {
            continue;
        };
        let Some(value) = declaration
            .child_by_field_name("value")
            .filter(|n| n.kind() == "call_expression")
        else {
            continue;
        };
        if value
            .child_by_field_name("function")
            .and_then(|n| text(n, source))
            != Some("require")
        {
            continue;
        }
        let Some(args) = value.child_by_field_name("arguments") else {
            continue;
        };
        let args = children(args);
        if args.len() != 1
            || !args
                .first()
                .and_then(|n| literal(*n, source))
                .is_some_and(|s| matches!(s, "edge-js" | "electron-edge-js"))
        {
            continue;
        }
        // The binding itself and one use.
        let Some(&(2, [Some(first), Some(second)])) = uses.get(name) else {
            continue;
        };
        let receiver = if first.id() == binding.id() {
            second
        } else {
            first
        };
        let Some(member) = receiver.parent().filter(|n| {
            matches!(n.kind(), "member_expression" | "subscript_expression")
                && n.child_by_field_name("object") == Some(receiver)
        }) else {
            continue;
        };
        let key = member
            .child_by_field_name("property")
            .and_then(|n| text(n, source))
            .or_else(|| {
                member
                    .child_by_field_name("index")
                    .and_then(|n| literal(n, source))
            });
        if key != Some("func") {
            continue;
        }
        let Some(call) = member.parent().filter(|n| {
            n.kind() == "call_expression" && n.child_by_field_name("function") == Some(member)
        }) else {
            continue;
        };
        let Some(scope) = declaration.parent().and_then(|n| n.parent()) else {
            continue;
        };
        if receiver.start_byte() < declaration.end_byte()
            || receiver.end_byte() > scope.end_byte()
            || receiver.start_byte() < scope.start_byte()
        {
            continue;
        }
        let Some(args) = call.child_by_field_name("arguments") else {
            continue;
        };
        let args = children(args);
        let &[function] = args.as_slice() else {
            continue;
        };
        if function.kind() != "function_expression" {
            continue;
        }
        if !function
            .child_by_field_name("parameters")
            .is_some_and(|n| children(n).is_empty())
        {
            continue;
        }
        let Some(body) = function.child_by_field_name("body") else {
            continue;
        };
        let &[comment_node] = children(body).as_slice() else {
            continue;
        };
        if comment_node.kind() != "comment" {
            continue;
        }
        let Some(comment) = text(comment_node, source)
            .and_then(|s| s.strip_prefix("/*"))
            .and_then(|s| s.strip_suffix("*/"))
        else {
            continue;
        };
        if comment.len() < 64 || comment.len() > 1024 * 1024 {
            continue;
        }
        out.push((comment_node.start_byte() + 2, comment.len()));
    }
    Some(out)
}

/// Write `embedded.sources` for a JavaScript or TypeScript file.
pub(crate) fn emit(
    bytes: &[u8],
    tree_cache: Option<&TreeCache<'_>>,
    values: &mut Values,
    errors: &mut Errors,
) {
    let mut found: Vec<(&str, usize, usize)> = php_blocks(bytes)
        .into_iter()
        .map(|(offset, size)| ("php", offset, size))
        .collect();
    if let Some(cache) = tree_cache
        && cache.source().len() == bytes.len()
    {
        // The parsed text has the file's own offsets: a byte that is not
        // UTF-8 is read as one other byte.
        match edge_csharp(cache.tree().root_node(), cache.source()) {
            Some(bodies) => found.extend(
                bodies
                    .into_iter()
                    .map(|(offset, size)| ("csharp", offset, size)),
            ),
            None => record_cut(errors),
        }
    }
    record(values, found);
}

#[cfg(test)]
mod tests;
