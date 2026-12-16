//! Language-agnostic text metrics.
//!
//! Emits `text.*` metrics derived purely from the byte stream — character
//! distribution, line statistics, whitespace forensics, escape-sequence
//! density, invisible-character stego signals. None of these need a
//! tree-sitter parse, so the helper runs on any source-text input.

use crate::metric;
use crate::output::{Metrics, Span, SpanBuilder};

/// Cap on the number of invisible-character runs reported. The count metric
/// is exact; the spans are a bounded sample for locating them.
const MAX_INVISIBLE_SPANS: usize = 64;

/// Emit `text.*` metrics computed from `content`.
///
/// Pure byte/character analysis: no AST required, language-agnostic.
/// Each metric is only written when its value is non-zero, which keeps the
/// flat metric map sparse: an absent metric reads as zero.
pub(super) fn emit(content: &str, metrics: &mut Metrics) {
    if content.is_empty() {
        return;
    }

    emit_byte_metrics(content.as_bytes(), metrics);
    emit_line_metrics(content, metrics);
    emit_char_metrics(content, metrics);
    emit_escape_metrics(content, metrics);
}

fn emit_byte_metrics(bytes: &[u8], metrics: &mut Metrics) {
    let total = bytes.len();
    if total == 0 {
        return;
    }

    let mut freq = [0u64; 256];
    let mut non_ascii = 0usize;
    let mut non_printable = 0usize;
    let mut null_count = 0u32;

    for &b in bytes {
        if let Some(count) = freq.get_mut(usize::from(b)) {
            *count += 1;
        }
        if b == 0 {
            null_count += 1;
        }
        if b > 127 {
            non_ascii += 1;
        }
        if (b < 32 && b != 9 && b != 10 && b != 13) || b == 127 {
            non_printable += 1;
        }
    }

    let unique_chars = crate::bytes::sat_u32(freq.iter().filter(|&&c| c > 0).count());
    let entropy = crate::scan::entropy::shannon_from_histogram(&freq, total);

    // Most common non-whitespace byte, with its count
    let most_common = freq
        .iter()
        .zip(0u8..=255)
        .filter(|&(&count, b)| count > 0 && !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        .max_by_key(|&(&count, _)| count)
        .map(|(&count, b)| (b, count));

    let most_common_ratio = most_common.map_or(0.0, |(_, count)| count as f64 / total as f64);

    if entropy > 0.0 {
        metrics.insert(metric!("text.char_entropy"), entropy);
    }
    if unique_chars > 0 {
        metrics.insert(metric!("text.unique_chars"), f64::from(unique_chars));
    }
    if let Some((c, _)) = most_common {
        metrics.insert(metric!("text.top_char"), f64::from(c));
        metrics.insert(
            metric!("text.top_char_null"),
            if c == 0 { 1.0 } else { 0.0 },
        );
    }
    if most_common_ratio > 0.0 {
        metrics.insert(metric!("text.top_char_ratio"), most_common_ratio);
    }
    if non_ascii > 0 {
        metrics.insert(
            metric!("text.non_ascii_ratio"),
            non_ascii as f64 / total as f64,
        );
    }
    if non_printable > 0 {
        metrics.insert(
            metric!("text.non_printable_ratio"),
            non_printable as f64 / total as f64,
        );
    }
    if null_count > 0 {
        metrics.insert(metric!("text.null_byte_count"), f64::from(null_count));
    }
}

fn emit_line_metrics(content: &str, metrics: &mut Metrics) {
    let mut total_lines = 0u32;
    let mut mean = 0.0f64;
    let mut m2 = 0.0f64;
    let mut max_line_length = 0u32;
    let mut lines_over_200 = 0u32;
    let mut lines_over_500 = 0u32;
    let mut lines_over_1000 = 0u32;
    let mut last_line_length = 0u32;
    let mut empty_lines = 0u32;
    let mut lines_with_tab_indent = 0u32;
    let mut lines_with_space_indent = 0u32;
    let mut trailing_whitespace_lines = 0u32;
    let mut mixed_trailing_whitespace_lines = 0u32;
    let mut max_inline_whitespace_run = 0u32;
    let mut ascii_art_lines = 0u32;

    for line in content.lines() {
        total_lines += 1;

        let len = crate::bytes::sat_u32(line.len());
        max_line_length = max_line_length.max(len);

        // Welford's online algorithm for variance.
        let len_f = f64::from(len);
        let count_f = f64::from(total_lines);
        let delta = len_f - mean;
        mean += delta / count_f;
        let delta2 = len_f - mean;
        m2 += delta * delta2;

        if len > 200 {
            lines_over_200 += 1;
        }
        if len > 500 {
            lines_over_500 += 1;
        }
        if len > 1000 {
            lines_over_1000 += 1;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            empty_lines += 1;
        } else {
            last_line_length = len;
        }

        if !line.is_empty() && line.ends_with(|c: char| c.is_whitespace()) {
            trailing_whitespace_lines += 1;
            if has_mixed_trailing_whitespace(line) {
                mixed_trailing_whitespace_lines += 1;
            }
        }

        let (has_tab_indent, has_space_indent, inline_ws_run) = scan_line_whitespace(line);
        if has_tab_indent {
            lines_with_tab_indent += 1;
        }
        if has_space_indent {
            lines_with_space_indent += 1;
        }
        max_inline_whitespace_run = max_inline_whitespace_run.max(inline_ws_run);

        if is_ascii_art_line(line) {
            ascii_art_lines += 1;
        }
    }

    if total_lines == 0 {
        return;
    }

    metrics.insert(metric!("text.lines"), f64::from(total_lines));
    metrics.insert(metric!("text.avg_line_length"), mean);
    // Locate the longest line (minified/obfuscated payload tell). Isolated pass
    // so the metric loop above is untouched; `split_inclusive('\n')` plus the
    // same `\r\n` strip `.lines()` performs makes the length match exactly, and
    // accumulating `raw.len()` (terminator included) gives the true byte offset.
    match longest_line_span(content, max_line_length) {
        Some(span) => metrics.insert_located(
            metric!("text.max_line_length"),
            f64::from(max_line_length),
            [span],
        ),
        None => metrics.insert(metric!("text.max_line_length"), f64::from(max_line_length)),
    }
    let stddev = (m2 / f64::from(total_lines)).sqrt();
    if stddev > 0.0 {
        metrics.insert(metric!("text.line_length_stddev"), stddev);
    }
    if lines_over_200 > 0 {
        metrics.insert(metric!("text.lines_over_200"), f64::from(lines_over_200));
    }
    if lines_over_500 > 0 {
        metrics.insert(metric!("text.lines_over_500"), f64::from(lines_over_500));
    }
    if lines_over_1000 > 0 {
        metrics.insert(metric!("text.lines_over_1000"), f64::from(lines_over_1000));
    }
    if last_line_length > 0 {
        metrics.insert(
            metric!("text.last_line_length"),
            f64::from(last_line_length),
        );
    }
    if empty_lines > 0 {
        metrics.insert(
            metric!("text.empty_line_ratio"),
            f64::from(empty_lines) / f64::from(total_lines),
        );
    }
    if lines_with_tab_indent > 0 && lines_with_space_indent > 0 {
        metrics.insert(metric!("text.mixed_indent"), 1.0);
    }
    if trailing_whitespace_lines > 0 {
        metrics.insert(
            metric!("text.trailing_whitespace_lines"),
            f64::from(trailing_whitespace_lines),
        );
    }
    if mixed_trailing_whitespace_lines > 0 {
        metrics.insert(
            metric!("text.mixed_trailing_whitespace_lines"),
            f64::from(mixed_trailing_whitespace_lines),
        );
    }
    if max_inline_whitespace_run > 0 {
        metrics.insert(
            metric!("text.max_whitespace_run"),
            f64::from(max_inline_whitespace_run),
        );
    }
    if ascii_art_lines > 0 {
        metrics.insert(metric!("text.ascii_art_lines"), f64::from(ascii_art_lines));
    }
}

fn emit_char_metrics(content: &str, metrics: &mut Metrics) {
    let mut whitespace_count = 0usize;
    let mut tabs = 0u32;
    let mut spaces = 0u32;
    let mut unusual_whitespace = 0u32;
    let mut invisible_chars = 0u32;
    let mut invisible_spans = SpanBuilder::with_cap(MAX_INVISIBLE_SPANS);
    let mut cur_invisible_run = 0u32;
    let mut max_invisible_run = 0u32;
    let mut bidi_override_chars = 0u32;
    let mut bidi_spans = SpanBuilder::with_cap(MAX_INVISIBLE_SPANS);
    let mut unicode_tag_chars = 0u32;
    let mut unicode_tag_spans = SpanBuilder::with_cap(MAX_INVISIBLE_SPANS);
    let mut vs_supplement_chars = 0u32;
    let mut vs_supplement_spans = SpanBuilder::with_cap(MAX_INVISIBLE_SPANS);
    let mut current_token_bytes = 0usize;
    let mut long_token_count = 0u32;
    let mut prev_char = None;
    let mut run_length = 0u32;
    let mut repeated_char_sequences = 0u32;
    let mut digits = 0usize;
    let mut alphanumeric = 0usize;
    let mut is_first_char = true;

    for (byte_pos, c) in content.char_indices() {
        if c.is_whitespace() {
            whitespace_count += 1;
            match c {
                '\t' => tabs += 1,
                ' ' => spaces += 1,
                _ => {}
            }
            if is_unusual_whitespace(c) {
                unusual_whitespace += 1;
            }
            if current_token_bytes > 100 {
                long_token_count += 1;
            }
            current_token_bytes = 0;
        } else {
            current_token_bytes += c.len_utf8();
        }

        // ASCII fast-path: skip all Unicode stego classification for normal
        // ASCII bytes (99%+ of code at 100M+ files/day).
        if !c.is_ascii() {
            let char_len = c.len_utf8() as u64;
            if is_bidi_override(c) {
                bidi_override_chars = bidi_override_chars.saturating_add(1);
                bidi_spans.push(byte_pos as u64, char_len);
            } else if is_unicode_tag(c) {
                unicode_tag_chars = unicode_tag_chars.saturating_add(1);
                unicode_tag_spans.push(byte_pos as u64, char_len);
            } else if is_vs_supplement(c) {
                vs_supplement_chars = vs_supplement_chars.saturating_add(1);
                vs_supplement_spans.push(byte_pos as u64, char_len);
            }

            if is_invisible_char(c, is_first_char) {
                invisible_chars = invisible_chars.saturating_add(1);
                cur_invisible_run = cur_invisible_run.saturating_add(1);
                max_invisible_run = max_invisible_run.max(cur_invisible_run);
                // Coalesce a contiguous run of invisible chars into one span (a
                // zero-width run is a single stego payload); the cap bounds runs.
                invisible_spans.push(byte_pos as u64, char_len);
            } else {
                cur_invisible_run = 0;
            }
        } else {
            cur_invisible_run = 0;
        }

        if c.is_ascii_digit() {
            digits += 1;
            alphanumeric += 1;
        } else if c.is_ascii_alphabetic() {
            alphanumeric += 1;
        }

        if Some(c) == prev_char {
            run_length += 1;
        } else {
            if run_length >= 10 {
                repeated_char_sequences += 1;
            }
            prev_char = Some(c);
            run_length = 1;
        }

        is_first_char = false;
    }

    if current_token_bytes > 100 {
        long_token_count += 1;
    }
    if run_length >= 10 {
        repeated_char_sequences += 1;
    }

    let total = content.len();
    if total == 0 {
        return;
    }
    if whitespace_count > 0 {
        metrics.insert(
            metric!("text.whitespace_ratio"),
            whitespace_count as f64 / total as f64,
        );
    }
    if tabs > 0 {
        metrics.insert(metric!("text.tab_count"), f64::from(tabs));
    }
    if spaces > 0 {
        metrics.insert(metric!("text.space_count"), f64::from(spaces));
    }
    if unusual_whitespace > 0 {
        metrics.insert(
            metric!("text.unusual_whitespace"),
            f64::from(unusual_whitespace),
        );
    }
    if invisible_chars > 0 {
        // Located: the byte positions of the hidden characters travel with the
        // count so a finding (Trojan Source / zero-width stego) points at them.
        metrics.insert_located(
            metric!("text.invisible_chars"),
            f64::from(invisible_chars),
            invisible_spans.into_spans(),
        );
    }
    if max_invisible_run > 0 {
        metrics.insert(
            metric!("text.max_invisible_run"),
            f64::from(max_invisible_run),
        );
    }
    if bidi_override_chars > 0 {
        metrics.insert_located(
            metric!("text.bidi_override_chars"),
            f64::from(bidi_override_chars),
            bidi_spans.into_spans(),
        );
    }
    if unicode_tag_chars > 0 {
        metrics.insert_located(
            metric!("text.unicode_tag_chars"),
            f64::from(unicode_tag_chars),
            unicode_tag_spans.into_spans(),
        );
    }
    if vs_supplement_chars > 0 {
        metrics.insert_located(
            metric!("text.vs_supplement_chars"),
            f64::from(vs_supplement_chars),
            vs_supplement_spans.into_spans(),
        );
    }
    if long_token_count > 0 {
        metrics.insert(
            metric!("text.long_token_count"),
            f64::from(long_token_count),
        );
    }
    if repeated_char_sequences > 0 {
        metrics.insert(
            metric!("text.repeated_char_sequences"),
            f64::from(repeated_char_sequences),
        );
    }
    if alphanumeric > 0 && digits > 0 {
        metrics.insert(
            metric!("text.digit_ratio"),
            digits as f64 / alphanumeric as f64,
        );
    }
}

fn emit_escape_metrics(content: &str, metrics: &mut Metrics) {
    let bytes = content.as_bytes();
    let len = bytes.len();
    if len == 0 {
        return;
    }
    let mut hex_count = 0u32;
    let mut unicode_count = 0u32;
    let mut octal_count = 0u32;
    let mut i = 0;

    while i < len {
        if let Some([b'\\', escape, tail @ ..]) = bytes.get(i..) {
            match escape {
                b'x' if matches!(tail, [high, low, ..]
                    if high.is_ascii_hexdigit() && low.is_ascii_hexdigit()) =>
                {
                    hex_count += 1;
                    i += 4;
                    continue;
                }
                b'u' if tail.len() >= 4 => {
                    unicode_count += 1;
                    i += 2;
                    continue;
                }
                b'U' if tail.len() >= 8 => {
                    unicode_count += 1;
                    i += 2;
                    continue;
                }
                b'0'..=b'7' => {
                    octal_count += 1;
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        i += 1;
    }

    if hex_count > 0 {
        metrics.insert(metric!("text.hex_escape_count"), f64::from(hex_count));
    }
    if unicode_count > 0 {
        metrics.insert(
            metric!("text.unicode_escape_count"),
            f64::from(unicode_count),
        );
    }
    if octal_count > 0 {
        metrics.insert(metric!("text.octal_escape_count"), f64::from(octal_count));
    }
    let total_escapes = hex_count + unicode_count + octal_count;
    if total_escapes > 0 {
        metrics.insert(
            metric!("text.escape_density"),
            (f64::from(total_escapes) / len as f64) * 100.0,
        );
    }
}

/// Byte span of the first line whose length equals `max_len`. `None` when
/// `max_len` is 0 (no non-empty line to point at). Mirrors `str::lines` line
/// boundaries — split on `\n`, strip a trailing `\r` — so the length compared
/// here matches the value the metric loop computed, while accumulating the
/// terminator-inclusive `raw.len()` yields the true line-start byte offset.
fn longest_line_span(content: &str, max_len: u32) -> Option<Span> {
    if max_len == 0 {
        return None;
    }
    let mut off = 0usize;
    for raw in content.split_inclusive('\n') {
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if crate::bytes::sat_u32(line.len()) == max_len {
            return Some(Span::new(off as u64, line.len() as u64));
        }
        off += raw.len();
    }
    None
}

fn scan_line_whitespace(line: &str) -> (bool, bool, u32) {
    let mut has_tab_indent = false;
    let mut has_space_indent = false;

    for c in line.chars() {
        if c == '\t' {
            has_tab_indent = true;
        } else if c == ' ' {
            has_space_indent = true;
        } else {
            break;
        }
    }

    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return (has_tab_indent, has_space_indent, 0);
    }

    let mut current_run = 0u32;
    let mut max_run = 0u32;
    for ch in trimmed.chars() {
        if ch == ' ' || ch == '\t' {
            current_run += 1;
        } else {
            max_run = max_run.max(current_run);
            current_run = 0;
        }
    }

    (has_tab_indent, has_space_indent, max_run)
}

fn is_unusual_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{00A0}' | '\u{2000}'..='\u{200B}' | '\u{202F}' | '\u{205F}' | '\u{3000}' | '\u{FEFF}'
    )
}

/// True when a line's trailing whitespace run has length >= 4 and mixes both
/// ASCII spaces and tabs — the signature of SNOW / binary whitespace stego,
/// distinct from ordinary single-kind trailing spaces left by an editor.
fn has_mixed_trailing_whitespace(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut len = 0usize;
    let mut has_space = false;
    let mut has_tab = false;
    for &b in bytes.iter().rev() {
        match b {
            b' ' => {
                has_space = true;
                len += 1;
            }
            b'\t' => {
                has_tab = true;
                len += 1;
            }
            _ => break,
        }
    }
    len >= 4 && has_space && has_tab
}

/// Trojan Source / directional override and isolate control characters.
#[inline]
fn is_bidi_override(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Unicode Tags block (U+E0001..=U+E007F), used for invisible ASCII smuggling.
#[inline]
fn is_unicode_tag(c: char) -> bool {
    matches!(c, '\u{E0001}'..='\u{E007F}')
}

/// Variation Selectors Supplement (U+E0100..=U+E01EF), used for byte smuggling.
#[inline]
fn is_vs_supplement(c: char) -> bool {
    matches!(c, '\u{E0100}'..='\u{E01EF}')
}

fn is_invisible_char(c: char, is_first_char: bool) -> bool {
    // A leading U+FEFF is a byte-order mark, not hidden text.
    if is_first_char && c == '\u{FEFF}' {
        return false;
    }
    matches!(
        c,
        '\u{FE00}'..='\u{FE0F}'
            | '\u{E0100}'..='\u{E01EF}'
            | '\u{E0001}'..='\u{E007F}'
            | '\u{200B}'..='\u{200D}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{3164}'
            | '\u{FEFF}'
    )
}

fn is_ascii_art_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.len() < 20 {
        return false;
    }

    let art_count = trimmed
        .bytes()
        .filter(|b| b"=-*#+|/\\_.".contains(b))
        .count();
    art_count as f64 / trimmed.len() as f64 > 0.7
}

#[cfg(test)]
mod tests;
