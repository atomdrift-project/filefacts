//! Document body text: `office.text`, and one literal per part.
//!
//! An OOXML package deflates its parts, so a byte scan of the file sees
//! none of the words a reader sees. This reads the parts that carry them:
//! Word's body, headers, footers, footnotes, endnotes and comments,
//! Excel's shared strings, and PowerPoint's slides and notes, in that
//! order, keeping the text runs (`w:t`, `a:t`, `t`) with a line per
//! paragraph (`w:p`, `a:p`) or shared string (`si`). Deleted runs
//! (`w:delText`) and field codes (`w:instrText`, read by the DDE scan) are
//! not text a reader sees, and are left out.

use std::io::{Read, Seek};

use super::{PartError, read_part};
use crate::output::{Literal, LiteralMethod, Strings, Values};
use crate::value_key;

/// Bytes kept of `office.text`.
const MAX_TEXT: usize = 64 << 10;
/// Bytes of text kept across the literals.
const MAX_LITERAL_TEXT: usize = 256 << 10;
/// Read cap for one part: a long document's body runs to megabytes.
const MAX_PART_BYTES: u64 = 16 << 20;
/// Inflated bytes read across every text part, a part refused at its cap
/// counting as the cap.
const MAX_TOTAL_BYTES: u64 = 32 << 20;
/// Parts read.
const MAX_PARTS: usize = 256;
/// Ancestors searched for a run's paragraph. Runs sit a few levels under
/// theirs; the bound keeps a deeply nested part linear.
const MAX_PARAGRAPH_DEPTH: usize = 64;

/// Where a reader's text lives, in reading order: (directory, file prefix).
const TEXT_PARTS: [(&str, &str); 9] = [
    ("word/", "document"),
    ("word/", "header"),
    ("word/", "footer"),
    ("word/", "footnotes"),
    ("word/", "endnotes"),
    ("word/", "comments"),
    ("xl/", "sharedstrings"),
    ("ppt/slides/", "slide"),
    ("ppt/notesslides/", "notesslide"),
];

/// The rank of a text part in [`TEXT_PARTS`] and its trailing number, or
/// `None` when `name` is not one. Part names compare case-insensitively.
fn rank(name: &str) -> Option<(usize, u64)> {
    let lower = name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".xml")?;
    TEXT_PARTS
        .iter()
        .enumerate()
        .find_map(|(i, (dir, prefix))| {
            let file = stem.strip_prefix(dir)?;
            let rest = file.strip_prefix(prefix)?;
            // `word/document.xml` / `slide12.xml`, not `word/documentx.xml`
            // or `ppt/slides/_rels/…`.
            rest.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| (i, rest.parse().unwrap_or(0)))
        })
}

/// The reader-visible text of one part, a line per paragraph.
fn part_text(xml: &str) -> Option<String> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let mut out = String::new();
    let mut line = String::new();
    let flush = |line: &mut String, out: &mut String| {
        let words: Vec<&str> = line.split_whitespace().collect();
        if !words.is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&words.join(" "));
        }
        line.clear();
    };
    // Document order; a run belongs to the paragraph (or shared string)
    // nearest above it, and a new one starts a new line.
    let mut paragraph = None;
    for node in doc.descendants().filter(roxmltree::Node::is_element) {
        let piece = match node.tag_name().name() {
            "t" => node.text().unwrap_or_default(),
            "tab" | "br" | "cr" => " ",
            _ => continue,
        };
        let owner = node
            .ancestors()
            .take(MAX_PARAGRAPH_DEPTH)
            .find(|a| matches!(a.tag_name().name(), "p" | "si"))
            .map(|a| a.id());
        if owner != paragraph {
            flush(&mut line, &mut out);
            paragraph = owner;
        }
        line.push_str(piece);
        if out.len() + line.len() >= MAX_LITERAL_TEXT {
            break;
        }
    }
    flush(&mut line, &mut out);
    Some(out)
}

pub(crate) fn extract<R: Read + Seek>(
    zip: &mut ::zip::ZipArchive<R>,
    values: &mut Values,
    strings: &mut Strings,
) {
    let mut parts: Vec<(usize, u64, String)> = zip
        .file_names()
        .filter_map(Result::ok)
        .take(crate::formats::bounded::MAX_ARCHIVE_MEMBERS)
        .filter_map(|name| {
            let (r, n) = rank(&name)?;
            Some((r, n, name.into_owned()))
        })
        .collect();
    parts.sort();
    parts.truncate(MAX_PARTS);

    let mut budget = MAX_TOTAL_BYTES;
    let mut kept = 0usize;
    let mut joined = String::new();
    for (_, _, name) in parts {
        if budget == 0 || kept >= MAX_LITERAL_TEXT {
            tracing::debug!(
                target: "filefacts::ooxml",
                stage = "text",
                part = name.as_str(),
                "text budget spent; later parts not read"
            );
            break;
        }
        let xml = match read_part(zip, &name, MAX_PART_BYTES.min(budget)) {
            Ok(Some(xml)) => xml,
            Ok(None) => continue,
            Err(e) => {
                budget = budget.saturating_sub(MAX_PART_BYTES);
                if let PartError::Unreadable(why) = e {
                    tracing::debug!(target: "filefacts::ooxml", stage = "text", part = name.as_str(), why, "part not read");
                }
                continue;
            }
        };
        budget = budget.saturating_sub(xml.len() as u64);
        let Some(text) = part_text(&xml).filter(|t| !t.is_empty()) else {
            continue;
        };
        kept += text.len();
        if joined.len() < MAX_TEXT {
            if !joined.is_empty() {
                joined.push('\n');
            }
            joined.push_str(&text);
        }
        strings
            .literals
            .push(Literal::new(text, 0).with_method(LiteralMethod::DocumentText));
    }
    if !joined.is_empty() {
        let mut end = joined.len().min(MAX_TEXT);
        while !joined.is_char_boundary(end) {
            end -= 1;
        }
        joined.truncate(end);
        values.insert_key(value_key!("office.text"), serde_json::Value::String(joined));
    }
}

#[cfg(test)]
mod tests;
