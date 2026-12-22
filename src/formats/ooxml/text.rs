//! Document body text: `office.text`, and one literal per part.
//!
//! An OOXML package deflates its parts, so a byte scan of the file sees
//! none of the words a reader sees. This reads the parts that carry them:
//! Word's body, headers, footers, footnotes, endnotes and comments,
//! Excel's shared strings, and PowerPoint's slides and notes, in that
//! order, keeping the text runs (`w:t`, `a:t`, `t`) with a line per
//! paragraph (`w:p`, `a:p`) or shared string (`si`). Deleted runs
//! (`w:delText`) and field codes (`w:instrText`, read by the DDE scan) are
//! not text a reader sees, and are left out. A part is known by the name
//! Office gives it or by its content type, since a package may keep its body
//! anywhere. Text the caps cut is recorded in `office.limits`.

use std::io::{Read, Seek};

use super::{PartError, parse_content_types, read_part};
use crate::formats::bounded::Limits;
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

/// Where a reader's text lives, in reading order: (directory, file prefix),
/// and the content type's (application, ending). The body's ending covers
/// documents and templates, with macros or without.
const TEXT_PARTS: [(&str, &str, &str, &str); 9] = [
    ("word/", "document", "word", ".main+xml"),
    ("word/", "header", "word", ".header+xml"),
    ("word/", "footer", "word", ".footer+xml"),
    ("word/", "footnotes", "word", ".footnotes+xml"),
    ("word/", "endnotes", "word", ".endnotes+xml"),
    ("word/", "comments", "word", ".comments+xml"),
    ("xl/", "sharedstrings", "spreadsheet", ".sharedstrings+xml"),
    ("ppt/slides/", "slide", "presentation", ".slide+xml"),
    (
        "ppt/notesslides/",
        "notesslide",
        "presentation",
        ".notesslide+xml",
    ),
];

/// The rank of a text part in [`TEXT_PARTS`] and its trailing number, or
/// `None` when neither `name` nor `content_type` says it is one. Both compare
/// case-insensitively.
fn rank(name: &str, content_type: Option<&str>) -> Option<(usize, u64)> {
    let lower = name.to_ascii_lowercase();
    let by_name = lower.strip_suffix(".xml").and_then(rank_by_name);
    if by_name.is_some() {
        return by_name;
    }
    let content_type = content_type?.to_ascii_lowercase();
    let rank = TEXT_PARTS.iter().position(|(_, _, application, ending)| {
        content_type.contains(application) && content_type.ends_with(ending)
    })?;
    let stem = lower
        .rsplit_once('.')
        .map_or(lower.as_str(), |(stem, _)| stem);
    let number = stem.trim_start_matches(|c: char| !c.is_ascii_digit());
    Some((rank, number.parse().unwrap_or(0)))
}

/// [`rank`] by the lowercased part name, its extension dropped.
fn rank_by_name(stem: &str) -> Option<(usize, u64)> {
    TEXT_PARTS
        .iter()
        .enumerate()
        .find_map(|(i, (dir, prefix, _, _))| {
            let file = stem.strip_prefix(dir)?;
            let rest = file.strip_prefix(prefix)?;
            // `word/document.xml` / `slide12.xml`, not `word/documentx.xml`
            // or `ppt/slides/_rels/…`.
            rest.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| (i, rest.parse().unwrap_or(0)))
        })
}

/// The reader-visible text of one part, a line per paragraph, and whether it
/// is all of it.
fn part_text(xml: &str) -> Option<(String, bool)> {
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
    let mut whole = true;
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
            whole = false;
            break;
        }
    }
    flush(&mut line, &mut out);
    Some((out, whole))
}

pub(crate) fn extract<R: Read + Seek>(
    zip: &mut ::zip::ZipArchive<R>,
    values: &mut Values,
    strings: &mut Strings,
) {
    let index = read_part(zip, "[Content_Types].xml", super::MAX_PART_BYTES)
        .ok()
        .flatten()
        .and_then(|xml| parse_content_types(&xml).ok())
        .unwrap_or_default();
    let mut parts: Vec<(usize, u64, String)> = zip
        .file_names()
        .filter_map(Result::ok)
        .take(crate::formats::bounded::MAX_ARCHIVE_MEMBERS)
        .filter_map(|name| {
            let (r, n) = rank(&name, index.content_type_for(&name))?;
            Some((r, n, name.into_owned()))
        })
        .collect();
    parts.sort();

    let mut limits = Limits::default();
    let total = parts.len();
    parts.truncate(MAX_PARTS);
    let mut unread = total - parts.len();
    let mut cut = 0usize;
    let mut budget = MAX_TOTAL_BYTES;
    let mut kept = 0usize;
    let mut joined = String::new();
    for (position, (_, _, name)) in parts.iter().enumerate() {
        if budget == 0 || kept >= MAX_LITERAL_TEXT {
            tracing::debug!(
                target: "filefacts::ooxml",
                stage = "text",
                part = name.as_str(),
                "text budget spent; later parts not read"
            );
            unread += parts.len() - position;
            break;
        }
        let xml = match read_part(zip, name, MAX_PART_BYTES.min(budget)) {
            Ok(Some(xml)) => xml,
            Ok(None) => continue,
            Err(e) => {
                budget = budget.saturating_sub(MAX_PART_BYTES);
                match e {
                    PartError::TooLarge => unread += 1,
                    PartError::Unreadable(why) => {
                        tracing::debug!(target: "filefacts::ooxml", stage = "text", part = name.as_str(), why, "part not read");
                    }
                }
                continue;
            }
        };
        budget = budget.saturating_sub(xml.len() as u64);
        let Some((text, whole)) = part_text(&xml).filter(|(t, _)| !t.is_empty()) else {
            continue;
        };
        cut += usize::from(!whole);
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
    if unread > 0 || cut > 0 {
        limits.push(
            "text-parts",
            format!("of {total} text part(s), {unread} not read and {cut} cut short"),
        );
    }
    if joined.len() > MAX_TEXT {
        limits.push(
            "text",
            format!("office.text holds the first {MAX_TEXT} bytes"),
        );
    }
    limits.emit(values, value_key!("office.limits"));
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
