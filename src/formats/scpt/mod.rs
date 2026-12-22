//! Compiled AppleScript facts, extracted without invoking OSA or AppleEvents.
//!
//! Literals and decoded constants share the normal literal view. Calls carry
//! byte offsets and only arguments established by the bytecode analysis.
//! Unsupported instructions are reported in `scpt.limits`; their absence
//! never establishes runtime reachability or a complete decompilation.

mod bytecode;
mod decode;
#[cfg(test)]
mod fixture;
mod parser;

use crate::formats::ExtractCtx;
use std::collections::BTreeSet;

use crate::Error;
use crate::metric;
use crate::output::{Arg, Literal, LiteralEncoding, LiteralMethod, Symbol};
use crate::value_key;
use parser::Value;
use serde_json::json;

const MAX_LITERAL_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const JXA_MAGIC: &[u8] = b"JsOsaDAS1.001.00";
const JXA_FOOTER: &[u8] = b"jscr\0\x01\0\x0c\xfa\xde\xde\xad";
const MAX_JXA_PLIST_BYTES: usize = 1024 * 1024;

fn extract_jxa(
    body: &[u8],
    values: &mut crate::Values,
    metrics: &mut crate::Metrics,
) -> Result<(), Error> {
    let body = body.strip_suffix(JXA_FOOTER).unwrap_or(body);
    if !body.starts_with(b"bplist00") || body.len() > MAX_JXA_PLIST_BYTES {
        return Err(Error::malformed(
            "scpt",
            "invalid or oversized compiled JXA plist",
        ));
    }
    let source = crate::formats::plist_guard::parse(body)
        .map_err(|err| err.into_error("scpt"))?
        .into_dictionary()
        .and_then(|mut plist| plist.remove("script"))
        .and_then(plist::Value::into_string)
        .ok_or_else(|| Error::malformed("scpt", "compiled JXA plist has no script"))?;
    metrics.insert(metric!("file.binary"), 1.0);
    values.insert_key(value_key!("scpt.jxa_source"), json!(source));
    Ok(())
}

struct TextReader {
    seen: BTreeSet<usize>,
    remaining: usize,
    limited: bool,
}

impl TextReader {
    fn new(budget: usize) -> Self {
        Self {
            seen: BTreeSet::new(),
            remaining: budget,
            limited: false,
        }
    }

    fn read(&mut self, parsed: &parser::Parsed, items: &[usize]) -> Option<(usize, String)> {
        if !matches!(items.len(), 1 | 2) {
            return None;
        }
        let id = *items.first()?;
        let node = parsed.nodes.get(id)?;
        // FAS-12 legacy text/style records have a child tagged 177. Only
        // untyped children of native Unicode vectors establish UTF-16BE here.
        let Value::Bytes { tag: None, data } = &node.value else {
            return None;
        };
        // Deduplicate before allocating or decoding, including failed decodes.
        if !self.seen.insert(id) || !data.len().is_multiple_of(2) {
            return None;
        }
        if data.len() > self.remaining {
            self.limited = true;
            return None;
        }
        self.remaining -= data.len();
        crate::bytes::utf16_strict(data, crate::bytes::Endian::Big).map(|text| (node.offset, text))
    }
}

/// Strip an optional leading `#!...` shebang line from a compiled script.
fn strip_shebang(bytes: &[u8]) -> &[u8] {
    match bytes.strip_prefix(b"#!") {
        Some(rest) => memchr::memchr(b'\n', rest)
            .and_then(|nl| rest.get(nl + 1..))
            .unwrap_or_default(),
        None => bytes,
    }
}

/// Whether `bytes` is a compiled JXA script (`JsOsaDAS...`), with or without
/// a leading `#!` shebang line.
pub(crate) fn is_jxa(bytes: &[u8]) -> bool {
    strip_shebang(bytes).starts_with(JXA_MAGIC)
}

/// Whether `bytes` is a compiled AppleScript (`.scpt`, a `Fasd` stream)
/// rather than source. A compiled script may carry a `#!/usr/bin/osascript`
/// line ahead of its magic.
fn is_compiled(bytes: &[u8]) -> bool {
    strip_shebang(bytes).starts_with(b"Fasd")
}

pub(super) fn extract(bytes: &[u8], ctx: ExtractCtx<'_>) -> Result<(), Error> {
    let ExtractCtx {
        values,
        strings,
        metrics,
        symbols,
        ..
    } = ctx;
    if let Some(body) = strip_shebang(bytes).strip_prefix(JXA_MAGIC) {
        return extract_jxa(body, values, metrics);
    }
    // Plaintext AppleScript retains the generic extraction path. A compiled
    // script may carry a `#!/usr/bin/osascript` line ahead of its magic; the
    // parser skips it, so only the gate needs to look past it.
    if !is_compiled(bytes) {
        return Ok(());
    }
    let parsed = parser::parse(bytes).map_err(|e| Error::malformed_caused_by("scpt", e))?;
    // A compiled script shares its type with AppleScript source; only a
    // successful parse, never the magic alone, says its bytes are not text.
    metrics.insert(metric!("file.binary"), 1.0);
    values.insert_key(value_key!("scpt.version"), json!(parsed.version));
    let mut seen_literals = BTreeSet::new();
    let mut text_reader = TextReader::new(MAX_LITERAL_BYTES);
    let mut imports = BTreeSet::new();
    for node in &parsed.nodes {
        match &node.value {
            Value::Event(name) if imports.insert(name.as_str()) => {
                symbols.push(Symbol::Import {
                    name: name.clone(),
                    alias: None,
                    library: Some("AppleEvents".into()),
                    offset: Some(node.offset as u64),
                    ordinal: None,
                });
            }
            Value::Vector {
                tag: Some(0xb1),
                items,
            } => {
                if let Some((offset, text)) = text_reader.read(&parsed, items)
                    && seen_literals.insert((offset, text.clone()))
                {
                    strings.literals.push(
                        Literal::new(text, offset as u64)
                            .with_method(LiteralMethod::ScptLiteral)
                            .with_encoding(LiteralEncoding::Utf16be),
                    );
                }
            }
            _ => {}
        }
    }
    let analysis = bytecode::analyze(&parsed);
    let handler_count = analysis.functions.len();
    let mut call_count = 0;
    let mut decoded_count = 0;
    let mut limitations = Vec::new();
    if let Some(reason) = &parsed.truncated {
        tracing::debug!(
            target: "filefacts::scpt",
            format = "scpt",
            stage = "parse",
            nodes = parsed.nodes.len(),
            reason = %reason,
            "compiled script walk stopped at a budget; keeping the nodes built so far",
        );
        limitations.push(json!({"reason": reason, "stage": "parse"}));
    }
    if text_reader.limited {
        tracing::debug!(
            target: "filefacts::scpt",
            format = "scpt",
            stage = "literals",
            budget = MAX_LITERAL_BYTES,
            "stored text budget reached; later text records were not decoded",
        );
        limitations.push(json!({"reason": "stored text work limit reached"}));
    }
    // The analysis is consumed: its owned names and recovered text move into
    // the symbol and literal views rather than being copied into them.
    for function in analysis.functions {
        for reason in function.limitations {
            limitations.push(json!({"handler": function.name, "reason": reason}));
        }
        symbols.push(Symbol::Function {
            name: function.name,
            offset: Some(function.offset as u64),
            complexity: None,
            callees: function
                .calls
                .iter()
                .map(|c| c.target.as_str())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(str::to_owned)
                .collect(),
        });
        for call in function.calls {
            call_count += 1;
            symbols.push(Symbol::Call {
                target: Some(call.target),
                offset: Some(call.offset as u64),
                args: call
                    .args
                    .into_iter()
                    .map(|arg| match arg {
                        bytecode::Argument::String(value) => Arg::String { value },
                        bytecode::Argument::Number(value) => Arg::Number {
                            text: value.to_string(),
                            value,
                            radix: 10,
                        },
                        bytecode::Argument::Bool(value) => Arg::Bool { value },
                        bytecode::Argument::Unknown => Arg::Expression,
                    })
                    .collect(),
            });
        }
        for decoded in function.decoded {
            if seen_literals.insert((decoded.offset, decoded.text.clone())) {
                decoded_count += 1;
                strings.literals.push(
                    Literal::new(decoded.text, decoded.offset as u64)
                        .with_method(LiteralMethod::ScptConstant),
                );
            }
        }
    }
    let (decoded, limited) = decode::recover(&mut strings.literals);
    decoded_count += decoded;
    if limited {
        tracing::debug!(
            target: "filefacts::scpt",
            format = "scpt",
            stage = "decode",
            "literal decode budget reached; later encoded literals were not decoded",
        );
        limitations.push(json!({"reason": "literal decode limit reached"}));
    }
    if analysis.admin_privileges {
        values.insert_key(value_key!("scpt.admin_privileges"), json!(true));
    }
    values.insert_key(value_key!("scpt.limits"), json!(limitations));
    metrics.insert(metric!("scpt.handler_count"), handler_count as f64);
    metrics.insert(metric!("scpt.call_count"), f64::from(call_count));
    metrics.insert(metric!("scpt.decoded_count"), decoded_count as f64);
    // Distinct Apple Events the script reaches for. The individual events are
    // already imports, but the count is what separates a one-shot dialog from
    // a script driving the shell, the loader and the delay timer at once.
    metrics.insert(metric!("scpt.event_count"), imports.len() as f64);
    // The walk stopped at one of the parser's ceilings. Worth its own metric
    // rather than living only in `scpt.limits` prose: a compiled AppleScript
    // built deep enough to exhaust a static parser is itself the signal, and
    // a rule should not have to parse the limits text to see it.
    metrics.insert(
        metric!("scpt.truncated"),
        f64::from(u8::from(parsed.truncated.is_some())),
    );
    Ok(())
}

#[cfg(test)]
mod tests;
