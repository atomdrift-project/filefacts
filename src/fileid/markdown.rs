//! Bounded document-shape check for Markdown containing source examples.

const WINDOW: usize = 16 * 1024;

pub(super) fn document_structure(data: &[u8]) -> bool {
    let data = super::strip_utf8_bom(data);
    let head = data.get(..WINDOW).unwrap_or(data);
    let complete_head = if data.len() > WINDOW {
        head.iter()
            .rposition(|b| *b == b'\n')
            .map_or(&[][..], |i| head.get(..=i).unwrap_or_default())
    } else {
        head
    };
    if labeled_fences(complete_head) {
        return true;
    }
    if prose_fences(complete_head) {
        return true;
    }
    let mut lines = head.split(|b| *b == b'\n');
    let Some(mut first) = lines.find(|line| !line.trim_ascii().is_empty()) else {
        return false;
    };
    // REUSE/SPDX license headers precede the title as one-line HTML
    // comments; they are not part of the document's first block.
    while is_html_comment_line(first) || is_preamble_line(first) {
        let Some(next) = lines.find(|line| !line.trim_ascii().is_empty()) else {
            return false;
        };
        first = next;
    }
    // YAML front matter precedes the document heading in agent policies and
    // static-site pages. Its quoted examples are data, not source-language
    // evidence. Require mapping-shaped fields and a complete closing marker.
    if first.trim_ascii() == b"---" {
        let mut fields = 0;
        let mut closed = false;
        for line in lines.by_ref() {
            let trimmed = line.trim_ascii();
            if trimmed == b"---" || trimmed == b"..." {
                closed = fields > 0;
                break;
            }
            if trimmed.is_empty() || trimmed.starts_with(b"#") {
                continue;
            }
            if line.first().is_some_and(u8::is_ascii_whitespace) {
                continue;
            }
            let Some(colon) = trimmed.iter().position(|b| *b == b':') else {
                return false;
            };
            if colon == 0
                || !trimmed
                    .iter()
                    .take(colon)
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return false;
            }
            fields += 1;
        }
        if !closed {
            return false;
        }
        let Some(heading) = lines.find(|line| !line.trim_ascii().is_empty()) else {
            return false;
        };
        // Static-site and MDX pages take their title from the front matter
        // and open the body with a paragraph rather than a heading.
        let body = heading.as_ptr() as usize - head.as_ptr() as usize;
        if head.get(body..).is_some_and(prose_fences) {
            return true;
        }
        first = heading;
    }
    let document_start = first.as_ptr() as usize - head.as_ptr() as usize;
    let first = first.trim_ascii();
    let hashes = first.iter().take_while(|b| **b == b'#').count();
    let atx = (1..=6).contains(&hashes) && first.get(hashes).is_some_and(u8::is_ascii_whitespace);
    // GitHub READMEs often title the page with HTML to center a logo.
    let html_title = first.starts_with(b"<h1")
        && first
            .get(3)
            .is_some_and(|b| *b == b'>' || b.is_ascii_whitespace())
        && first.ends_with(b"</h1>");
    if !atx && !html_title {
        let Some(underline) = lines.next() else {
            return false;
        };
        let underline = underline.trim_ascii();
        let Some(&rule) = underline.first().filter(|b| matches!(b, b'=' | b'-')) else {
            return false;
        };
        if underline.len() < 3 || !underline.iter().all(|b| *b == rule) {
            return false;
        }
    }

    let mut fence = None;
    let mut prose_lines = 0;
    let mut in_list = false;
    for line in lines {
        // A truncated final line cannot establish a closing fence.
        if data.len() > WINDOW && line.as_ptr_range().end == head.as_ptr_range().end {
            break;
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let spaces = line.iter().take_while(|b| **b == b' ').count();
        let Some(line) = line.get(spaces..) else {
            continue;
        };
        // A document can use indented examples without any fenced blocks.
        // Several ordinary prose lines followed by another heading establish
        // document structure, provided the opening section is not source.
        if fence.is_none() && spaces == 0 {
            let trimmed = line.trim_ascii();
            let hashes = trimmed.iter().take_while(|b| **b == b'#').count();
            if (1..=6).contains(&hashes)
                && trimmed.get(hashes).is_some_and(u8::is_ascii_whitespace)
                && prose_lines >= 3
            {
                let before = line.as_ptr() as usize - head.as_ptr() as usize;
                if head.get(document_start..before).is_some_and(|prefix| {
                    !prefix.windows(3).any(|w| w == b"\"\"\"" || w == b"'''")
                        && super::heuristics::detect_from_content(&without_inline_code(prefix))
                            .is_none()
                }) {
                    return true;
                }
            }
            // A prose paragraph can begin with an emphasized label.
            if trimmed
                .iter()
                .find(|b| !matches!(b, b'*' | b'_'))
                .is_some_and(u8::is_ascii_alphabetic)
                && trimmed.iter().filter(|b| **b == b' ').count() >= 4
                && !trimmed.contains(&b'=')
                && !trimmed.contains(&b';')
                && !trimmed.contains(&b'{')
            {
                prose_lines += 1;
            }
        }
        if fence.is_none() && spaces <= 3 && !line.trim_ascii().is_empty() {
            in_list = list_item(line);
        }
        // Four spaces is an indented code block at the top level, but inside
        // a list item it is the item's content indent, and a fence there is
        // still a fence: READMEs indent every example under a numbered step
        // that way.
        let max_indent = if in_list { 7 } else { 3 };
        if spaces > max_indent {
            continue;
        }
        let Some(&marker) = line.first().filter(|b| matches!(b, b'`' | b'~')) else {
            continue;
        };
        let width = line.iter().take_while(|b| **b == marker).count();
        let info = line.get(width..).unwrap_or_default();
        if let Some((open_marker, open_width)) = fence {
            if marker == open_marker && width >= open_width && info.trim_ascii().is_empty() {
                return true;
            }
        } else if width >= 3 && (marker != b'`' || !info.contains(&b'`')) {
            // A Python comment can look like an ATX heading, followed by
            // executable source and a triple-quoted string with fence lines.
            // Source evidence before the examples must still win.
            let before = line.as_ptr() as usize - head.as_ptr() as usize;
            if head.get(document_start..before).is_none_or(|prefix| {
                super::heuristics::detect_from_content(&without_inline_code(prefix)).is_some()
            }) {
                return false;
            }
            fence = Some((marker, width));
        }
    }
    false
}

// Some tutorials begin directly with a paragraph rather than a title.
// Require a prose introduction and two complete fenced examples separated
// by more prose, so a source file quoting one example does not qualify.
fn prose_fences(head: &[u8]) -> bool {
    let mut lines = head.split(|b| *b == b'\n').map(|line| line.trim_ascii());
    // A README may open with a centred HTML logo block; it ends at a blank line.
    let mut in_html = false;
    let Some(first) = lines.find(|line| {
        in_html |= [&b"<p "[..], b"<p>", b"<div "]
            .iter()
            .any(|tag| line.starts_with(tag));
        if in_html {
            in_html = !line.is_empty();
            return false;
        }
        !line.is_empty() && !is_preamble_line(line)
    }) else {
        return false;
    };
    if !first.first().is_some_and(u8::is_ascii_alphabetic)
        || first
            .split(|b| b.is_ascii_whitespace())
            .filter(|s| !s.is_empty())
            .count()
            < 8
        || super::heuristics::detect_from_content(first).is_some()
    {
        return false;
    }
    let mut fence = None;
    let mut completed = 0;
    let mut prose_between = false;
    for line in lines {
        if let Some((marker, width)) = fence {
            let n = line.iter().take_while(|b| **b == marker).count();
            if n >= width && line.get(n..).unwrap_or_default().trim_ascii().is_empty() {
                fence = None;
                completed += 1;
                if completed >= 2 && prose_between {
                    return true;
                }
            }
        } else if let Some(&marker) = line.first().filter(|b| matches!(b, b'`' | b'~')) {
            let n = line.iter().take_while(|b| **b == marker).count();
            if n >= 3 && (marker != b'`' || !line.get(n..).unwrap_or_default().contains(&b'`')) {
                fence = Some((marker, n));
            }
        } else if !line.is_empty() {
            if completed == 0 && super::heuristics::detect_from_content(line).is_some() {
                return false;
            }
            // A bold or italic lead-in is prose too.
            if completed == 1
                && line
                    .iter()
                    .find(|b| !matches!(b, b'*' | b'_'))
                    .is_some_and(u8::is_ascii_alphabetic)
                && line.split(|b| *b == b' ').count() >= 5
            {
                prose_between = true;
            }
        }
    }
    false
}

// Inline examples in prose can resemble executable source to the language
// sniffer. Mask only complete single-backtick spans on one line; unmatched
// markers and multi-backtick constructs remain available as source evidence.
fn without_inline_code(data: &[u8]) -> Vec<u8> {
    let mut result = data.to_vec();
    let mut offset = 0;
    for line in data.split_inclusive(|b| *b == b'\n') {
        let mut i = 0;
        while i < line.len() {
            if line.get(i) != Some(&b'`') {
                i += 1;
                continue;
            }
            if line.get(i + 1) == Some(&b'`') {
                while line.get(i) == Some(&b'`') {
                    i += 1;
                }
                continue;
            }
            let Some(end) = line
                .get(i + 1..)
                .unwrap_or_default()
                .iter()
                .position(|b| *b == b'`')
            else {
                break;
            };
            let end = i + 1 + end;
            if line.get(end + 1) == Some(&b'`') {
                i = end + 2;
                continue;
            }
            if let Some(span) = result.get_mut(offset + i..=offset + end) {
                span.fill(b' ');
            }
            i = end + 1;
        }
        offset += line.len();
    }
    result
}

/// A catalog can start with labels and fenced values instead of a heading.
/// Require two complete fences and only labels between them, so a source file
/// that happens to quote a fence does not acquire a document identity.
fn labeled_fences(head: &[u8]) -> bool {
    let mut lines = head.split(|b| *b == b'\n').map(|line| line.trim_ascii());
    let Some(first) = lines.find(|line| !line.is_empty()) else {
        return false;
    };
    if !document_label(first) {
        return false;
    }
    let mut fence = None;
    let mut completed = 0;
    for line in lines {
        if let Some((marker, width)) = fence {
            let n = line.iter().take_while(|b| **b == marker).count();
            if n >= width && line.get(n..).unwrap_or_default().trim_ascii().is_empty() {
                fence = None;
                completed += 1;
                if completed >= 2 {
                    return true;
                }
            }
        } else if line.is_empty() || document_label(line) {
            continue;
        } else if let Some(&marker) = line.first().filter(|b| matches!(b, b'`' | b'~')) {
            let n = line.iter().take_while(|b| **b == marker).count();
            if n < 3 || (marker == b'`' && line.get(n..).unwrap_or_default().contains(&b'`')) {
                return false;
            }
            fence = Some((marker, n));
        } else {
            return false;
        }
    }
    false
}

fn document_label(line: &[u8]) -> bool {
    (3..=80).contains(&line.len())
        && line.first().is_some_and(u8::is_ascii_alphabetic)
        && line.split_last().is_some_and(|(last, rest)| {
            *last == b':'
                && rest.iter().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-' | b'(' | b')')
                })
        })
}

/// A bullet (`-`, `*`, `+`) or ordered (`1.`, `1)`) list marker followed by a
/// space. A line that starts anything else at the margin ends the list.
fn list_item(line: &[u8]) -> bool {
    let digits = line.iter().take_while(|b| b.is_ascii_digit()).count();
    let marker = match (digits, line.get(digits)) {
        (0, Some(b'-' | b'*' | b'+')) => 1,
        (1..=9, Some(b'.' | b')')) => digits + 1,
        _ => return false,
    };
    line.get(marker).is_some_and(|b| *b == b' ' || *b == b'\t')
}

#[cfg(test)]
mod tests;

fn is_html_comment_line(line: &[u8]) -> bool {
    let line = line.trim_ascii();
    line.starts_with(b"<!--") && line.ends_with(b"-->") && line.len() >= 7
}

/// Whether the first text line is a heading, an HTML title block or plain
/// words: none of these can begin a JavaScript program.
pub(super) fn opens_as_prose(data: &[u8]) -> bool {
    let data = super::strip_utf8_bom(data);
    let head = data.get(..WINDOW).unwrap_or(data);
    // An HTML comment block, such as a "generated file" notice, precedes the
    // title in many READMEs and may span several lines.
    let mut in_comment = false;
    let Some(first) = head
        .split(|b| *b == b'\n')
        .map(<[u8]>::trim_ascii)
        .find(|line| {
            if in_comment {
                in_comment = !line.ends_with(b"-->");
                return false;
            }
            in_comment = line.starts_with(b"<!--") && !line.windows(3).any(|w| w == b"-->");
            !(in_comment || line.is_empty() || is_html_comment_line(line) || is_preamble_line(line))
        })
    else {
        return false;
    };
    let hashes = first.iter().take_while(|b| **b == b'#').count();
    if (1..=6).contains(&hashes) {
        return first.get(hashes) == Some(&b' ');
    }
    // No statement opens with `>`, so a blockquote is prose.
    if first.starts_with(b"> ") {
        return true;
    }
    if [
        &b"<h1"[..],
        b"<h2",
        b"<h3",
        b"<p ",
        b"<p>",
        b"<div",
        b"<img ",
        b"<a href=",
    ]
    .iter()
    .any(|tag| first.starts_with(tag))
    {
        return true;
    }
    if has_prose_link(first) {
        return true;
    }
    // A title may open with a code-spanned name: "`name` - what it does".
    let text = first
        .strip_prefix(b"`")
        .and_then(|rest| {
            let end = rest.iter().position(|b| *b == b'`')?;
            rest.get(end + 1..)?.strip_prefix(b" - ")
        })
        .unwrap_or(first);
    // Two adjacent words are a syntax error unless one of them is a keyword.
    let mut words = text.split(|b| *b == b' ');
    let (Some(one), Some(two)) = (words.next(), words.next()) else {
        return false;
    };
    let word = |w: &[u8]| {
        w.first().is_some_and(u8::is_ascii_alphabetic)
            && w.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    };
    const BEFORE_OPERAND: [&[u8]; 20] = [
        b"abstract",
        b"async",
        b"await",
        b"case",
        b"class",
        b"const",
        b"declare",
        b"delete",
        b"enum",
        b"export",
        b"function",
        b"import",
        b"interface",
        b"let",
        b"new",
        b"return",
        b"throw",
        b"type",
        b"typeof",
        b"var",
    ];
    const AFTER_OPERAND: [&[u8]; 5] = [b"as", b"in", b"instanceof", b"of", b"satisfies"];
    word(one)
        && word(two)
        && !BEFORE_OPERAND.contains(&one)
        && !matches!(one, b"else" | b"namespace" | b"module" | b"void" | b"yield")
        && !AFTER_OPERAND.contains(&two)
}

/// A Markdown inline link to a web address or relative path. `(https:…)`,
/// `(../…)` and `(./…)` are syntax errors in JavaScript, unless a quote,
/// assignment, call or comment before it puts the link inside a string or
/// comment.
fn has_prose_link(line: &[u8]) -> bool {
    let targets: [&[u8]; 3] = [b"](http", b"](../", b"](./"];
    let Some(at) = (0..line.len()).find(|&i| {
        line.get(i..)
            .is_some_and(|rest| targets.iter().any(|t| rest.starts_with(t)))
    }) else {
        return false;
    };
    line.first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'[')
        && line.get(..at).is_some_and(|before| {
            !before
                .iter()
                .any(|b| matches!(b, b'"' | b'\'' | b'=' | b'(' | b'/'))
        })
}

/// Header furniture before the first text of a README: a logo or status badge,
/// the `<br>` between badge rows, and the link definitions they use.
fn is_preamble_line(line: &[u8]) -> bool {
    let line = line.trim_ascii();
    if line.starts_with(b"![") || line.starts_with(b"[![") || line.starts_with(b"[<img ") {
        return line.ends_with(b")") || line.ends_with(b"]");
    }
    if matches!(line, b"<br>" | b"<br/>" | b"<br />") {
        return true;
    }
    line.strip_prefix(b"[")
        .is_some_and(|rest| rest.windows(7).any(|w| w == b"]: http"))
}
