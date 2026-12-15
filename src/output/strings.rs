//! Extracted strings, split by extraction technique.
//!
//! Two peer collections at the top level:
//!
//! - [`Text`] — byte-scan output (printable ASCII / UTF-16LE runs).
//!   Mirrors what Unix `strings(1)` would produce, partitioned by
//!   encoding so consumers can pull one slice cheaply.
//! - [`Literals`] — parser-extracted language string literals
//!   (tree-sitter for source code, structured-format parser for
//!   JSON / YAML / TOML / etc.). The precise tier — no comment /
//!   code false positives.
//!
//! The two tiers have two row types, because they record different things:
//!
//! - [`Text`] rows are [`stng::ExtractedString`] (re-exported as
//!   `filefacts::stng`): the scanner's own record, with its typed
//!   [`stng::StringMethod`] and [`stng::StringKind`], and its exact source
//!   extent (`data_offset`, `data_len`, stack-string fragments).
//! - [`Literals`] and [`Comments`] rows are [`Literal`]: a parser-recovered
//!   value, its file offset, and how it was recovered when a parser did more
//!   than read a quoted string.
//!
//! Both carry `u64` file offsets. The *container* identifies the tier.

use serde::{Deserialize, Serialize};

use super::Span;

/// How a [`Literal`] was recovered, when more than reading a quoted string
/// out of a parse tree was involved.
///
/// Serialized as the kebab-case label (`"scpt-literal"`, `"nib-string"`,
/// `"scpt-base64"`, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum LiteralMethod {
    /// A string literal read from compiled AppleScript.
    ScptLiteral,
    /// A constant recovered from compiled AppleScript bytecode.
    ScptConstant,
    /// A base64 payload decoded out of an AppleScript literal.
    ScptBase64,
    /// An obfuscated base64 payload decoded out of an AppleScript literal.
    ScptBase64Obf,
    /// A hex payload decoded out of an AppleScript literal.
    ScptHex,
    /// A URL-encoded payload decoded out of an AppleScript literal.
    ScptUrl,
    /// A `\uXXXX`-escaped payload decoded out of an AppleScript literal.
    ScptUnicodeEscape,
    /// A base32 payload decoded out of an AppleScript literal.
    ScptBase32,
    /// A base85 payload decoded out of an AppleScript literal.
    ScptBase85,
    /// A ROT13-then-base64 payload decoded out of an AppleScript literal.
    ScptRot13Base64,
    /// A string from a compiled Interface Builder (`.nib`) archive.
    NibString,
    /// Text a document shows its reader, decoded from its own structure: a
    /// PDF page's text through its fonts, an OOXML document's body text.
    DocumentText,
    /// A string operand decoded from a Python pickle opcode stream.
    PickleString,
}

impl LiteralMethod {
    /// The serialized label, e.g. `"scpt-literal"`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ScptLiteral => "scpt-literal",
            Self::ScptConstant => "scpt-constant",
            Self::ScptBase64 => "scpt-base64",
            Self::ScptBase64Obf => "scpt-base64-obf",
            Self::ScptHex => "scpt-hex",
            Self::ScptUrl => "scpt-url",
            Self::ScptUnicodeEscape => "scpt-unicode-escape",
            Self::ScptBase32 => "scpt-base32",
            Self::ScptBase85 => "scpt-base85",
            Self::ScptRot13Base64 => "scpt-rot13-base64",
            Self::NibString => "nib-string",
            Self::DocumentText => "document-text",
            Self::PickleString => "pickle-string",
        }
    }
}

/// The encoding a [`Literal`]'s source bytes were stored in, when it is not
/// the file's own text encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum LiteralEncoding {
    /// UTF-8.
    Utf8,
    /// UTF-16, big-endian.
    Utf16be,
}

/// One parser-recovered string: a [`Literals`] or [`Comments`] row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Literal {
    /// The value, decoded to UTF-8. Named as stng's
    /// [`ExtractedString::value`](stng::ExtractedString) is, so every string
    /// view reads the same field.
    pub value: String,
    /// Byte offset in the analysed file where the value's source starts: a
    /// literal's opening quote, or a comment body's first character.
    pub offset: u64,
    /// How the value was recovered; `None` for a literal read straight out
    /// of a parse tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<LiteralMethod>,
    /// How the value's source bytes were encoded; `None` when they are in
    /// the file's own text encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<LiteralEncoding>,
}

impl Literal {
    /// A literal recovered at `offset` with no further annotation.
    #[must_use]
    pub fn new(value: impl Into<String>, offset: u64) -> Self {
        Self {
            value: value.into(),
            offset,
            method: None,
            encoding: None,
        }
    }

    /// Annotate how the value was recovered.
    #[must_use]
    pub fn with_method(mut self, method: LiteralMethod) -> Self {
        self.method = Some(method);
        self
    }

    /// Annotate how the value's source bytes were encoded.
    #[must_use]
    pub fn with_encoding(mut self, encoding: LiteralEncoding) -> Self {
        self.encoding = Some(encoding);
        self
    }
}

/// Producer-side row for the tree-sitter extractors, which locate nodes by
/// `usize` byte offset. Converted to a [`Literal`] on push; new producers
/// build a [`Literal`] directly.
#[derive(Debug)]
pub(crate) struct ExtractedString {
    pub(crate) value: String,
    pub(crate) offset: usize,
}

impl From<ExtractedString> for Literal {
    fn from(row: ExtractedString) -> Self {
        Self::new(row.value, row.offset as u64)
    }
}

/// Byte-scan extracted strings — the Unix `strings(1)` tier.
///
/// Partitioned by encoding so consumers can pull a single slice
/// cheaply. Within a partition, order matches the byte order of the
/// source — earlier bytes first.
///
/// Rows are the raw `stng::ExtractedString` (the single string-extraction
/// engine), retained typed so a consumer reads stng's
/// `StringKind`/`StringMethod` enums directly rather than re-parsing labels.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Text {
    /// All byte-scan rows, held as the shared `Arc` stng handed back so
    /// consumers borrow this allocation instead of cloning. ASCII and
    /// UTF-16LE are not separate buffers — the encoding split is a view
    /// ([`Text::ascii`] / [`Text::utf16le`]) over `rows`, which is also the
    /// serialized `{ascii, utf16le}` shape.
    rows: std::sync::Arc<[stng::ExtractedString]>,
    /// Rows the scan found past the per-file cap and did not keep.
    dropped: usize,
}

impl Text {
    /// Empty collection.
    pub fn new() -> Self {
        Self::default()
    }
    /// Wrap the shared rows stng produced (no copy).
    pub(crate) fn from_rows(rows: std::sync::Arc<[stng::ExtractedString]>) -> Self {
        Self { rows, dropped: 0 }
    }
    /// Keep the first `max` of `rows`, counting the rest as dropped.
    pub(crate) fn capped(mut rows: Vec<stng::ExtractedString>, max: usize) -> Self {
        let dropped = rows.len().saturating_sub(max);
        rows.truncate(max);
        Self {
            rows: rows.into(),
            dropped,
        }
    }
    /// Rows the scan found past the per-file cap and did not keep.
    pub(crate) fn dropped(&self) -> usize {
        self.dropped
    }
    /// Append rows extracted from somewhere other than the file's own bytes.
    ///
    /// Costs an allocation, because `rows` is a shared `Arc` slice that
    /// consumers borrow rather than copy. That is the right trade only where
    /// the extra rows cannot be had any other way -- text recovered from a
    /// decoded blob, whose plaintext does not exist anywhere in the file --
    /// so every other path keeps using [`Text::from_rows`] and stays copy-free.
    ///
    /// No more than `max` rows are held in all; the extra rows past that are
    /// counted as dropped.
    pub(crate) fn append_rows(&mut self, extra: &[stng::ExtractedString], max: usize) {
        let room = max.saturating_sub(self.rows.len());
        let kept = extra.get(..room).unwrap_or(extra);
        self.dropped = self.dropped.saturating_add(extra.len() - kept.len());
        if kept.is_empty() {
            return;
        }
        self.rows = self.rows.iter().chain(kept).cloned().collect();
    }
    /// Every run, both encodings, in extraction order.
    pub fn rows(&self) -> &[stng::ExtractedString] {
        &self.rows
    }
    /// Total run count across both encodings.
    pub fn len(&self) -> usize {
        self.rows.len()
    }
    /// True when no runs were extracted.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
    /// Iterate every run in (ascii, utf16le) order. Derived from the encoding
    /// views rather than the raw `rows` so the order is identical whether the
    /// rows came fresh from stng (offset-sorted, interleaved) or from the disk
    /// cache (deserialized ascii-then-utf16) — i.e. the cache stays transparent.
    pub fn iter(&self) -> impl Iterator<Item = &stng::ExtractedString> {
        self.ascii().chain(self.utf16le())
    }
    /// True for the UTF-16 extraction methods.
    fn is_utf16(method: stng::StringMethod) -> bool {
        matches!(
            method,
            stng::StringMethod::WideString
                | stng::StringMethod::Utf16LeDecode
                | stng::StringMethod::Utf16BeDecode
        )
    }
    /// Printable ASCII runs (view over `rows`).
    pub fn ascii(&self) -> impl Iterator<Item = &stng::ExtractedString> {
        self.rows.iter().filter(|s| !Self::is_utf16(s.method))
    }
    /// Printable UTF-16LE runs (view over `rows`).
    pub fn utf16le(&self) -> impl Iterator<Item = &stng::ExtractedString> {
        self.rows.iter().filter(|s| Self::is_utf16(s.method))
    }
}

// Serialize as the `{ascii, utf16le}` view over the shared rows; deserialize
// concatenates the two arrays back into one `Arc`, ascii first.
impl Serialize for Text {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let ascii: Vec<&stng::ExtractedString> = self.ascii().collect();
        let utf16le: Vec<&stng::ExtractedString> = self.utf16le().collect();
        let mut st = serializer.serialize_struct("Text", 2)?;
        st.serialize_field("ascii", &ascii)?;
        st.serialize_field("utf16le", &utf16le)?;
        st.end()
    }
}

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            #[serde(default)]
            ascii: Vec<stng::ExtractedString>,
            #[serde(default)]
            utf16le: Vec<stng::ExtractedString>,
        }
        let mut raw = Raw::deserialize(deserializer)?;
        raw.ascii.extend(raw.utf16le);
        Ok(Self::from_rows(raw.ascii.into()))
    }
}

/// Parser-extracted string literals — the precise tier.
///
/// Populated by tree-sitter (for source code) and structured-format
/// parsers (JSON/YAML/TOML/etc.). Distinct from [`Text`] because
/// these are language-defined literals, not byte-level printable
/// runs — no comment or code false positives.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Literals(Vec<Literal>);

impl Literals {
    /// Empty collection.
    pub fn new() -> Self {
        Self::default()
    }
    pub(crate) fn push(&mut self, lit: impl Into<Literal>) {
        self.0.push(lit.into());
    }
    /// Borrow the underlying slice.
    pub fn as_slice(&self) -> &[Literal] {
        &self.0
    }
    /// Iterate every recorded literal.
    pub fn iter(&self) -> std::slice::Iter<'_, Literal> {
        self.0.iter()
    }
    /// Number of literals recorded.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// True when no literals were recorded.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'a> IntoIterator for &'a Literals {
    type Item = &'a Literal;
    type IntoIter = std::slice::Iter<'a, Literal>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Source-code comment bodies — the comment-scoped tier.
///
/// Populated for source files from the language's comment style (the
/// same extraction that drives `comments.*` metrics). Distinct from
/// [`Text`] (which is a byte-level scan that mixes comments, code, and
/// strings) and [`Literals`] (string literals only): matching here can
/// never fire on a keyword that appears in code or a string, only in a
/// genuine comment — the lowest-false-positive home for "this keyword
/// is mentioned in a comment" rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Comments(Vec<Literal>);

impl Comments {
    /// Empty collection.
    pub fn new() -> Self {
        Self::default()
    }
    pub(crate) fn push(&mut self, c: impl Into<Literal>) {
        self.0.push(c.into());
    }
    /// Borrow the underlying slice.
    pub fn as_slice(&self) -> &[Literal] {
        &self.0
    }
    /// Iterate every recorded comment.
    pub fn iter(&self) -> std::slice::Iter<'_, Literal> {
        self.0.iter()
    }
    /// Number of comments recorded.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// True when no comments were recorded.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'a> IntoIterator for &'a Comments {
    type Item = &'a Literal;
    type IntoIter = std::slice::Iter<'a, Literal>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Internal extractor-facing bundle of [`Text`] + [`Literals`] +
/// [`Comments`].
///
/// Format extractors take `&mut Strings` so they can push to any
/// tier without juggling parameters. The bundle is *not* part of
/// the public schema — consumers read [`ParsedFile::text`],
/// [`ParsedFile::literals`], and [`ParsedFile::comments`] separately.
/// Its serialized form is the disk cache's.
///
/// [`ParsedFile::text`]: crate::ParsedFile::text
/// [`ParsedFile::literals`]: crate::ParsedFile::literals
/// [`ParsedFile::comments`]: crate::ParsedFile::comments
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct Strings {
    /// Cached as one list in extraction order: `Text`'s own serialized form
    /// groups the rows by encoding, which would hand a cached `open` the
    /// rows in another order than a fresh one.
    #[serde(with = "rows")]
    pub(crate) text: Text,
    pub(crate) literals: Literals,
    pub(crate) comments: Comments,
}

impl Strings {
    pub(crate) fn new() -> Self {
        Self::default()
    }
    pub(crate) fn len(&self) -> usize {
        self.text.len() + self.literals.len()
    }
    /// Each string paired with the source [`Span`] it was recovered from, in
    /// (text.ascii, text.utf16le, literals) order.
    ///
    /// The span's *offset* is correct for locating the string in the file: a
    /// `StackString` is synthesised from scattered instructions, so its bytes
    /// are not contiguous at `data_offset` — anchor at the first source
    /// fragment instead of claiming a bogus run.
    ///
    /// The span's *length* is the decoded value's byte length: exact for byte
    /// strings, an under-count for UTF-16LE / base64 (their encoded source is
    /// longer). That matches how the string-length metrics are defined and the
    /// rendered preview is capped regardless, so the approximation is bounded.
    pub(crate) fn text_spans(&self) -> impl Iterator<Item = (Span, &str)> {
        // stng records each string's exact source extent (encoded length,
        // fragments for stack strings); `source_spans` returns it correctly for
        // every encoding. Anchor at the first span — the largest interest for a
        // single-anchor metric — falling back to the raw offset only for the
        // degenerate empty-fragments case.
        let text = self.text.iter().map(|s| {
            let (off, len) = s
                .source_spans()
                .next()
                .unwrap_or((s.data_offset, s.value.len() as u64));
            (Span::new(off, len), s.value.as_str())
        });
        // The literals tier is already decoded and its source length isn't
        // tracked, so use the value length.
        let literals = self
            .literals
            .iter()
            .map(|s| (Span::new(s.offset, s.value.len() as u64), s.value.as_str()));
        text.chain(literals)
    }
}

/// Serde for [`Strings::text`]: the shared rows written as a sequence straight
/// from the borrowed slice, read back into a fresh `Arc`.
mod rows {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::Text;

    pub(super) fn serialize<S: Serializer>(text: &Text, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(text.rows.iter())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Text, D::Error> {
        Vec::<stng::ExtractedString>::deserialize(deserializer)
            .map(|rows| Text::from_rows(rows.into()))
    }
}

#[cfg(test)]
mod tests;
