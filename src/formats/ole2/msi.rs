//! MSI database tables (`msi.*`).
//!
//! A Windows Installer package is a compound file holding a small
//! relational database. Each table is one stream whose name is mangled
//! (pairs of name characters packed into one CJK-range code unit, the
//! table streams prefixed with U+4840); cell strings are indices into a
//! shared string pool (`_StringPool` + `_StringData`); rows are stored
//! column by column. `_Tables` names the tables and `_Columns` gives each
//! one's column names and types.
//!
//! The tables surfaced are the ones that say what an installer *runs* and
//! *drops*:
//!
//! - `msi.custom_actions[].{action, type, kind, flags, source,
//!   source_name, target}` — `CustomAction`, with the base type decoded
//!   (`exe-installed-file`, `vbscript-inline`, …) and `source_name` the
//!   real file name a `File` key or `Binary` row stands for.
//! - `msi.files[].{key, name, short_name, component, size, version}` —
//!   `File`, with the long name out of `SHORT~1.EXE|long name.exe`; the
//!   CAB members an installer carries are named by `key`.
//! - `msi.properties` — `Property` as a name → value object.
//! - `msi.binaries[]` — `Binary` row names (the `Binary.<name>` streams).
//! - `msi.install_execute_sequence[].{action, condition, sequence}`.
//! - `msi.registry[].{root, key, name, value}` — `Registry`.
//! - `msi.tables[]`, `msi.streams[]` — table names and the demangled names
//!   of the non-table streams (embedded cabinets, `Binary.*`).
//! - `msi.database` — codepage, string-reference width, non-table stream
//!   sizes, and standard or custom tables keyed by their database names.
//!   Table entries expose the stored column schema and decoded row values.
//! - `msi.signatures[]` — signer and signing-time evidence from the package's
//!   Authenticode CMS stream. The package digest is not recomputed here.
//! - `msi.limits[]` — coverage the caps cut short.
//!
//! The layout follows Wine's `dlls/msi` reader, the reference for the
//! undocumented on-disk format.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek};

use serde_json::{Map, Value as JsonValue, json};

use super::read_stream_data;
use crate::formats::bounded::Limits;
use crate::output::{Errors, Values};
use crate::value_key;

/// Read cap for one table or string-pool stream.
const MAX_TABLE_BYTES: u64 = 16 << 20;
/// Rows kept per surfaced table.
const MAX_ROWS: usize = 4096;
/// Bytes of cell text kept across the surfaced tables. Every cell may name
/// the same long string, so the text can far outgrow the pool; real packages
/// need a few MiB.
const MAX_TEXT: usize = 64 << 20;
/// Strings read from the pool. Real packages hold a few tens of thousands.
const MAX_STRINGS: usize = 1 << 20;
/// Columns per table: `_Columns` numbers them in an `i16`.
const MAX_COLUMNS: usize = 64;
/// Streams listed in `msi.streams`.
const MAX_STREAMS: usize = 1024;
const MAX_DATABASE_TABLES: usize = 512;
const MAX_DATABASE_READ_BYTES: u64 = 64 << 20;
const MAX_DATABASE_CELLS: usize = 128 * 1024;
const MAX_DATABASE_TEXT: usize = 8 << 20;
const MAX_SIGNATURE_BYTES: u64 = 1 << 20;

const COL_SIZE_MASK: i32 = 0xFF;
const COL_STRING: i32 = 0x0800;
const COL_NULLABLE: i32 = 0x1000;
const COL_VALID: i32 = 0x0100;
const COL_LOCALIZABLE: i32 = 0x0200;
const COL_KEY: i32 = 0x2000;

fn mime_char(v: u32) -> char {
    const ALPHABET: &[u8; 64] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
    match ALPHABET.get(v as usize) {
        Some(&b) => char::from(b),
        None => '_',
    }
}

/// The plain name of a mangled MSI stream: a table stream comes back
/// prefixed with `!`, as `msiinfo` and Wine print them.
pub(super) fn demangle(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for (i, ch) in name.chars().enumerate() {
        let c = ch as u32;
        match c {
            0x3800..=0x47FF => {
                let v = c - 0x3800;
                out.push(mime_char(v & 0x3F));
                out.push(mime_char((v >> 6) & 0x3F));
            }
            0x4800..=0x483F => out.push(mime_char(c - 0x4800)),
            // U+4840 marks a table stream.
            0x4840 if i == 0 => out.push('!'),
            _ => out.push(ch),
        }
    }
    out
}

/// One cell, decoded; its text stays in the string pool.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Cell<'p> {
    Null,
    Int(i64),
    Str(&'p str),
    Stream,
}

impl<'p> Cell<'p> {
    fn str(&self) -> Option<&'p str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
    fn int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }
    fn json(&self) -> JsonValue {
        match self {
            Self::Null | Self::Stream => JsonValue::Null,
            Self::Int(v) => json!(v),
            Self::Str(s) => json!(s),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ColumnKind {
    Str,
    Int2,
    Int4,
    /// A `Binary`-style column: a 2-byte marker for a separately stored stream.
    Stream,
}

impl ColumnKind {
    fn from_type(ty: i32) -> Self {
        if ty & !COL_NULLABLE == COL_STRING | COL_VALID {
            Self::Stream
        } else if ty & COL_STRING != 0 {
            Self::Str
        } else if ty & COL_SIZE_MASK == 4 {
            Self::Int4
        } else {
            Self::Int2
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Str => "string",
            Self::Int2 => "int16",
            Self::Int4 => "int32",
            Self::Stream => "stream",
        }
    }
}

struct Database<'p> {
    strings: &'p [String],
    long_refs: bool,
}

impl<'p> Database<'p> {
    fn width(&self, kind: ColumnKind) -> usize {
        match kind {
            ColumnKind::Str if self.long_refs => 3,
            ColumnKind::Int4 => 4,
            _ => 2,
        }
    }

    /// How many whole rows of `kinds` the table `body` holds.
    fn row_count(&self, body: &[u8], kinds: &[ColumnKind]) -> usize {
        let row_size: usize = kinds.iter().map(|&k| self.width(k)).sum();
        body.len().checked_div(row_size).unwrap_or(0)
    }

    /// The cells of row `row`, in a column-major `body` of `total` rows.
    fn row(
        &self,
        body: &[u8],
        kinds: &[ColumnKind],
        total: usize,
        row: usize,
    ) -> impl Iterator<Item = Cell<'p>> {
        let mut column = 0usize;
        kinds.iter().map(move |&kind| {
            let width = self.width(kind);
            let at = column + row * width;
            column += width * total;
            let raw = body.get(at..at + width).unwrap_or_default();
            let v = raw
                .iter()
                .rev()
                .fold(0u32, |acc, &b| acc << 8 | u32::from(b));
            match kind {
                ColumnKind::Str => v
                    .checked_sub(1)
                    .and_then(|i| self.strings.get(i as usize))
                    .map_or(Cell::Null, |s| Cell::Str(s)),
                ColumnKind::Stream if v == 0 => Cell::Null,
                ColumnKind::Stream => Cell::Stream,
                ColumnKind::Int2 | ColumnKind::Int4 if v == 0 => Cell::Null,
                ColumnKind::Int2 => Cell::Int(i64::from(v) - 0x8000),
                ColumnKind::Int4 => Cell::Int(i64::from((v ^ 0x8000_0000).cast_signed())),
            }
        })
    }

    /// The rows of table `name`: at most [`MAX_ROWS`], and no more than the
    /// `text` bytes left for cell text hold.
    fn rows(
        &self,
        name: &str,
        body: &[u8],
        kinds: &[ColumnKind],
        text: &mut usize,
        limits: &mut Limits,
    ) -> Vec<Vec<Cell<'p>>> {
        let total = self.row_count(body, kinds);
        let mut rows = Vec::new();
        for r in 0..total.min(MAX_ROWS) {
            let row: Vec<Cell<'p>> = self.row(body, kinds, total, r).collect();
            let len = row.iter().filter_map(Cell::str).map(str::len).sum();
            let Some(left) = text.checked_sub(len) else {
                limits.push(
                    "text-cap",
                    format!("table {name}: rows past the first {r} of {total} not read: over {MAX_TEXT} bytes of cell text"),
                );
                return rows;
            };
            *text = left;
            rows.push(row);
        }
        if total > MAX_ROWS {
            limits.push(
                "row-cap",
                format!("table {name}: rows past the first {MAX_ROWS} of {total} not read"),
            );
        }
        rows
    }
}

/// Decode the string pool: `_StringPool` holds the codepage and a
/// (length, refcount) pair per string, `_StringData` the bytes end to end.
/// A zero length with a nonzero refcount says the next pair carries a
/// length over 64 KiB.
fn string_pool(pool: &[u8], data: &[u8]) -> Option<(Vec<String>, bool)> {
    let header = u32::from_le_bytes(pool.get(..4)?.try_into().ok()?);
    let long_refs = header & 0x8000_0000 != 0;
    let utf8 = header & 0xFFFF == 65001;
    let mut strings = Vec::new();
    let mut at = 4usize;
    let mut offset = 0usize;
    let u16_at = |i: usize| -> Option<u32> {
        pool.get(i..)
            .and_then(<[u8]>::first_chunk::<2>)
            .map(|b| u32::from(u16::from_le_bytes(*b)))
    };
    while strings.len() < MAX_STRINGS {
        let (Some(mut len), Some(refs)) = (u16_at(at), u16_at(at + 2)) else {
            break;
        };
        at += 4;
        if len == 0 && refs != 0 {
            let Some(low) = u16_at(at) else { break };
            len = (refs << 16) | low;
            at += 4;
        }
        let len = len as usize;
        let raw = data
            .get(offset..offset.saturating_add(len))
            .unwrap_or_default();
        offset = offset.saturating_add(len);
        strings.push(decode_ansi(raw, utf8));
    }
    Some((strings, long_refs))
}

/// MSI strings are in the database codepage. UTF-8 passes through; other
/// codepages are read as Windows-1252, falling back to UTF-8 when the bytes
/// are valid UTF-8 (many generators write UTF-8 under a 1252 label).
fn decode_ansi(raw: &[u8], utf8: bool) -> String {
    if utf8 || raw.is_ascii() {
        return String::from_utf8_lossy(raw).into_owned();
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_owned();
    }
    raw.iter().map(|&b| cp1252_char(b)).collect()
}

/// One Windows-1252 byte as a char: Latin-1 except for 0x80..=0x9F.
fn cp1252_char(b: u8) -> char {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    match b {
        0x80..=0x9F => HIGH
            .get(usize::from(b - 0x80))
            .copied()
            .unwrap_or(char::REPLACEMENT_CHARACTER),
        _ => char::from(b),
    }
}

/// The decoded base type of a CustomAction (`Type & 0x3F`).
fn custom_action_kind(ty: i64) -> &'static str {
    match ty & 0x3F {
        1 => "dll-binary",
        2 => "exe-binary",
        5 => "jscript-binary",
        6 => "vbscript-binary",
        17 => "dll-installed-file",
        18 => "exe-installed-file",
        19 => "error",
        21 => "jscript-installed-file",
        22 => "vbscript-installed-file",
        34 => "exe-directory",
        35 => "set-directory",
        37 => "jscript-inline",
        38 => "vbscript-inline",
        50 => "exe-property",
        51 => "set-property",
        53 => "jscript-property",
        54 => "vbscript-property",
        7 | 23 | 39 => "nested-install",
        _ => "other",
    }
}

fn custom_action_flags(ty: i64) -> Vec<&'static str> {
    let mut flags = Vec::new();
    let deferred = ty & 0x400 != 0;
    if deferred {
        flags.push("deferred");
        if ty & 0x100 != 0 {
            flags.push("rollback");
        }
        if ty & 0x200 != 0 {
            flags.push("commit");
        }
        if ty & 0x800 != 0 {
            flags.push("no_impersonate");
        }
    }
    if ty & 0x40 != 0 {
        flags.push("ignore_exit_code");
    }
    if ty & 0x80 != 0 {
        flags.push("async");
    }
    if ty & 0x2000 != 0 {
        flags.push("hide_target");
    }
    flags
}

/// `SHORT~1.EXE|long name.exe` → (short, long); a name with no `|` is both.
fn split_file_name(name: &str) -> (&str, &str) {
    name.split_once('|').unwrap_or((name, name))
}

/// A table read whole: column names and decoded rows.
struct TableData<'p> {
    columns: Vec<&'p str>,
    rows: Vec<Vec<Cell<'p>>>,
}

type TableSchema<'p> = HashMap<&'p str, Vec<(i64, &'p str, i32)>>;

struct DatabaseBudget {
    cells: usize,
    text: usize,
}

/// Object streams are addressed by the table name and its primary-key values.
fn object_stream_name(
    table: &str,
    columns: &[(i64, &str, i32)],
    row: &[Cell<'_>],
) -> Option<String> {
    let mut stream = table.to_owned();
    let mut has_key = false;
    for ((_, _, ty), cell) in columns.iter().zip(row) {
        if ty & COL_KEY == 0 {
            continue;
        }
        has_key = true;
        stream.push('.');
        match cell {
            Cell::Str(value) if value.len() <= 256 => stream.push_str(value),
            Cell::Int(value) => stream.push_str(&value.to_string()),
            _ => return None,
        }
        if stream.len() > 256 {
            return None;
        }
    }
    has_key.then_some(stream)
}

impl Database<'_> {
    fn table_values(
        &self,
        table: &str,
        columns: &[(i64, &str, i32)],
        body: Option<&[u8]>,
        stream_sizes: &HashMap<&str, u64>,
        budget: &mut DatabaseBudget,
        limits: &mut Limits,
    ) -> JsonValue {
        let kinds: Vec<_> = columns
            .iter()
            .map(|column| ColumnKind::from_type(column.2))
            .collect();
        let schema: Vec<_> = columns
            .iter()
            .zip(&kinds)
            .map(|(&(number, name, ty), &kind)| {
                json!({
                    "name": name,
                    "number": number,
                    "type": ty,
                    "kind": kind.label(),
                    "storage_width": self.width(kind),
                    "nullable": ty & COL_NULLABLE != 0,
                    "primary_key": ty & COL_KEY != 0,
                    "localizable": ty & COL_LOCALIZABLE != 0,
                })
            })
            .collect();
        let mut info = Map::new();
        info.insert("columns".into(), json!(schema));
        let Some(body) = body else {
            return JsonValue::Object(info);
        };
        let row_width: usize = kinds.iter().map(|&kind| self.width(kind)).sum();
        let mut unique_names = HashSet::new();
        let valid_schema = columns
            .iter()
            .enumerate()
            .all(|(index, &(number, name, _))| {
                usize::try_from(number) == Ok(index + 1)
                    && unique_names.insert(name)
                    && name.len() <= 256
            });
        if row_width == 0 || !valid_schema || !body.len().is_multiple_of(row_width) {
            limits.push(
                "database-table-layout",
                format!("table {table}: invalid column or row layout"),
            );
            return JsonValue::Object(info);
        }
        let total = body.len() / row_width;
        let name_bytes: usize = columns.iter().map(|column| column.1.len()).sum();
        let mut rows = Vec::new();
        for index in 0..total.min(MAX_ROWS) {
            if budget.cells < columns.len() {
                break;
            }
            let row: Vec<_> = self.row(body, &kinds, total, index).collect();
            let stream = if row.contains(&Cell::Stream) {
                object_stream_name(table, columns, &row)
            } else {
                None
            };
            let text_bytes = name_bytes
                + row
                    .iter()
                    .map(|cell| match cell {
                        Cell::Str(value) => value.len(),
                        Cell::Stream => stream.as_ref().map_or(0, String::len),
                        _ => 0,
                    })
                    .sum::<usize>();
            let Some(remaining) = budget.text.checked_sub(text_bytes) else {
                break;
            };
            budget.text = remaining;
            budget.cells -= columns.len();
            let object: Map<String, JsonValue> = columns
                .iter()
                .zip(row)
                .map(|(&(_, name, _), cell)| {
                    let value = match cell {
                        Cell::Stream => match &stream {
                            Some(name) => {
                                json!({ "stream": name, "size": stream_sizes.get(name.as_str()) })
                            }
                            None => json!({ "stream": null }),
                        },
                        _ => cell.json(),
                    };
                    (name.to_owned(), value)
                })
                .collect();
            rows.push(JsonValue::Object(object));
        }
        if rows.len() < total {
            limits.push(
                "database-row-cap",
                format!("table {table}: exported {} of {total} rows", rows.len()),
            );
        }
        info.insert("row_count".into(), json!(total));
        info.insert("rows".into(), JsonValue::Array(rows));
        JsonValue::Object(info)
    }
}

impl<'p> TableData<'p> {
    fn col(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|&c| c == name)
    }
    /// Each row's cells for the named columns, in order; a missing column
    /// reads as null.
    fn select<'a, const N: usize>(
        &'a self,
        names: [&str; N],
    ) -> impl Iterator<Item = [&'a Cell<'p>; N]> + 'a {
        let idx = names.map(|n| self.col(n));
        self.rows
            .iter()
            .map(move |row| idx.map(|i| i.and_then(|i| row.get(i)).unwrap_or(&Cell::Null)))
    }
}

pub(super) fn extract<R: Read + Seek>(
    comp: &mut cfb::CompoundFile<R>,
    values: &mut Values,
    errors: &mut Errors,
) {
    // Root-level stream names, raw → demangled. MSI keeps everything at
    // the root. Not capped: `cfb` already holds every entry, and tables left
    // out behind a run of other streams would hide the whole database.
    let streams: HashMap<String, (String, u64)> = comp
        .read_root_storage()
        .filter(cfb::Entry::is_stream)
        .map(|e| (demangle(e.name()), (format!("/{}", e.name()), e.len())))
        .collect();
    let by_name: HashMap<&str, &str> = streams
        .iter()
        .map(|(name, (path, _))| (name.as_str(), path.as_str()))
        .collect();
    let (Some(pool_path), Some(data_path)) =
        (by_name.get("!_StringPool"), by_name.get("!_StringData"))
    else {
        return;
    };
    let mut limits = Limits::default();
    let mut read = |comp: &mut cfb::CompoundFile<R>, path: &str, limits: &mut Limits| {
        read_stream_data(comp, path, MAX_TABLE_BYTES, limits, errors)
    };
    let pool = read(comp, pool_path, &mut limits).unwrap_or_default();
    let data = read(comp, data_path, &mut limits).unwrap_or_default();
    let Some((strings, long_refs)) = string_pool(&pool, &data) else {
        return;
    };
    if strings.len() >= MAX_STRINGS {
        limits.push(
            "string-pool-cap",
            format!("strings past the first {MAX_STRINGS} not read"),
        );
    }
    let db = Database {
        strings: &strings,
        long_refs,
    };

    let mut text = MAX_TEXT;

    // `_Tables`: one string column naming each table.
    let tables: Vec<&str> = by_name
        .get("!_Tables")
        .and_then(|p| read(comp, p, &mut limits))
        .map(|body| db.rows("_Tables", &body, &[ColumnKind::Str], &mut text, &mut limits))
        .unwrap_or_default()
        .iter()
        .filter_map(|row| row.first()?.str())
        .collect();

    // `_Columns`: Table, Number, Name, Type. Not row-capped: every table's
    // schema is in it.
    let mut schema = TableSchema::new();
    if let Some(body) = by_name
        .get("!_Columns")
        .and_then(|p| read(comp, p, &mut limits))
    {
        let kinds = [
            ColumnKind::Str,
            ColumnKind::Int2,
            ColumnKind::Str,
            ColumnKind::Int2,
        ];
        let total = db.row_count(&body, &kinds);
        for r in 0..total {
            let mut row = db.row(&body, &kinds, total, r);
            if let (
                Some(Cell::Str(table)),
                Some(Cell::Int(n)),
                Some(Cell::Str(name)),
                Some(Cell::Int(ty)),
            ) = (row.next(), row.next(), row.next(), row.next())
            {
                let entry = schema.entry(table).or_default();
                if entry.len() < MAX_COLUMNS {
                    entry.push((n, name, i32::try_from(ty).unwrap_or(0)));
                }
            }
        }
        for cols in schema.values_mut() {
            cols.sort_by_key(|c| c.0);
        }
    }

    let mut load = |comp: &mut cfb::CompoundFile<R>, name: &str| -> Option<TableData<'_>> {
        let cols = schema.get(name)?;
        let body = read(comp, by_name.get(format!("!{name}").as_str())?, &mut limits)?;
        let kinds: Vec<ColumnKind> = cols.iter().map(|c| ColumnKind::from_type(c.2)).collect();
        Some(TableData {
            columns: cols.iter().map(|c| c.1).collect(),
            rows: db.rows(name, &body, &kinds, &mut text, &mut limits),
        })
    };

    // In order of what they say about the package: a table padded to spend
    // the text budget must not cost the actions it runs.
    let custom = load(comp, "CustomAction");
    let files = load(comp, "File");
    let binaries = load(comp, "Binary");
    let properties = load(comp, "Property");
    let sequence = load(comp, "InstallExecuteSequence");
    let registry = load(comp, "Registry");
    drop(load);

    let mut file_names: HashMap<&str, &str> = HashMap::new();
    if let Some(files) = &files {
        let mut out = Vec::new();
        for row in files.select(["File", "FileName", "Component_", "FileSize", "Version"]) {
            let Some(key) = row[0].str() else { continue };
            let mut obj = Map::new();
            obj.insert("key".into(), json!(key));
            if let Some(name) = row[1].str() {
                let (short, long) = split_file_name(name);
                file_names.insert(key, long);
                obj.insert("name".into(), json!(long));
                obj.insert("short_name".into(), json!(short));
            }
            if let Some(c) = row[2].str() {
                obj.insert("component".into(), json!(c));
            }
            if let Some(size) = row[3].int() {
                obj.insert("size".into(), json!(size));
            }
            if let Some(v) = row[4].str() {
                obj.insert("version".into(), json!(v));
            }
            out.push(JsonValue::Object(obj));
        }
        if !out.is_empty() {
            values.insert_key(value_key!("msi.files"), JsonValue::Array(out));
        }
    }

    let binary_names: Vec<&str> = binaries
        .as_ref()
        .map(|b| b.select(["Name"]).filter_map(|r| r[0].str()).collect())
        .unwrap_or_default();
    if !binary_names.is_empty() {
        values.insert_key(value_key!("msi.binaries"), json!(binary_names));
    }

    if let Some(custom) = &custom {
        let mut out = Vec::new();
        let mut unnamed = 0usize;
        for row in custom.select(["Action", "Type", "Source", "Target"]) {
            let Some(action) = row[0].str() else { continue };
            let ty = row[1].int().unwrap_or(0);
            let mut obj = Map::new();
            obj.insert("action".into(), json!(action));
            obj.insert("type".into(), json!(ty));
            obj.insert("kind".into(), json!(custom_action_kind(ty)));
            obj.insert("flags".into(), json!(custom_action_flags(ty)));
            if let Some(source) = row[2].str() {
                obj.insert("source".into(), json!(source));
                // Base types 17/18/21/22 run an installed File; 1/2/5/6 a
                // Binary row: name what the action really executes.
                let name = match ty & 0x3F {
                    17 | 18 | 21 | 22 => file_names.get(source).copied(),
                    1 | 2 | 5 | 6 => binary_names.contains(&source).then_some(source),
                    _ => None,
                };
                // Many actions may run one long-named file.
                if let Some(name) = name {
                    if let Some(left) = text.checked_sub(name.len()) {
                        text = left;
                        obj.insert("source_name".into(), json!(name));
                    } else {
                        unnamed += 1;
                    }
                }
            }
            if let Some(target) = row[3].str() {
                obj.insert("target".into(), json!(target));
            }
            out.push(JsonValue::Object(obj));
        }
        if unnamed > 0 {
            limits.push(
                "text-cap",
                format!("source_name left out of {unnamed} custom action(s)"),
            );
        }
        if !out.is_empty() {
            values.insert_key(value_key!("msi.custom_actions"), JsonValue::Array(out));
        }
    }

    if let Some(properties) = &properties {
        let obj: Map<String, JsonValue> = properties
            .select(["Property", "Value"])
            .filter_map(|r| Some((r[0].str()?.to_owned(), r[1].json())))
            .collect();
        if !obj.is_empty() {
            values.insert_key(value_key!("msi.properties"), JsonValue::Object(obj));
        }
    }

    if let Some(sequence) = &sequence {
        let out: Vec<JsonValue> = sequence
            .select(["Action", "Condition", "Sequence"])
            .filter_map(|r| {
                let mut obj = Map::new();
                obj.insert("action".into(), json!(r[0].str()?));
                if let Some(c) = r[1].str() {
                    obj.insert("condition".into(), json!(c));
                }
                obj.insert("sequence".into(), r[2].json());
                Some(JsonValue::Object(obj))
            })
            .collect();
        if !out.is_empty() {
            values.insert_key(
                value_key!("msi.install_execute_sequence"),
                JsonValue::Array(out),
            );
        }
    }

    if let Some(registry) = &registry {
        let out: Vec<JsonValue> = registry
            .select(["Root", "Key", "Name", "Value"])
            .filter_map(|r| {
                let root = match r[0].int()? {
                    -1 => "HKMU",
                    0 => "HKCR",
                    1 => "HKCU",
                    2 => "HKLM",
                    3 => "HKU",
                    _ => "?",
                };
                let mut obj = Map::new();
                obj.insert("root".into(), json!(root));
                obj.insert("key".into(), json!(r[1].str()?));
                for (field, cell) in [("name", r[2]), ("value", r[3])] {
                    if let Some(s) = cell.str() {
                        obj.insert(field.into(), json!(s));
                    }
                }
                Some(JsonValue::Object(obj))
            })
            .collect();
        if !out.is_empty() {
            values.insert_key(value_key!("msi.registry"), JsonValue::Array(out));
        }
    }

    if !tables.is_empty() {
        values.insert_key(value_key!("msi.tables"), json!(tables));
    }
    let mut stream_names: Vec<&str> = by_name
        .keys()
        .filter(|n| !n.starts_with('!') && !n.starts_with(['\u{1}', '\u{5}']))
        .copied()
        .collect();
    stream_names.sort_unstable();
    if stream_names.len() > MAX_STREAMS {
        limits.push(
            "stream-list-cap",
            format!(
                "streams past the first {MAX_STREAMS} of {} not listed",
                stream_names.len()
            ),
        );
        stream_names.truncate(MAX_STREAMS);
    }
    if !stream_names.is_empty() {
        values.insert_key(value_key!("msi.streams"), json!(stream_names));
    }

    let mut table_names: Vec<_> = schema.keys().copied().collect();
    table_names.sort_unstable();
    if table_names.len() > MAX_DATABASE_TABLES {
        limits.push(
            "database-table-cap",
            format!(
                "exporting the first {MAX_DATABASE_TABLES} of {} table schemas",
                table_names.len()
            ),
        );
        table_names.truncate(MAX_DATABASE_TABLES);
    }
    let stream_sizes: HashMap<_, _> = streams
        .iter()
        .filter(|(name, _)| !name.starts_with('!'))
        .map(|(name, (_, size))| (name.as_str(), *size))
        .collect();
    let mut database_tables = Map::new();
    let mut budget = DatabaseBudget {
        cells: MAX_DATABASE_CELLS,
        text: MAX_DATABASE_TEXT,
    };
    let mut read_bytes = MAX_DATABASE_READ_BYTES;
    for name in table_names {
        if name.len() > 256 {
            continue;
        }
        let Some(columns) = schema.get(name) else {
            continue;
        };
        let body = match streams.get(format!("!{name}").as_str()) {
            Some((path, size)) if *size <= read_bytes && *size <= MAX_TABLE_BYTES => {
                read_bytes -= *size;
                read(comp, path, &mut limits)
            }
            Some(_) => {
                limits.push(
                    "database-read-cap",
                    format!("table {name}: stream exceeds the database read budget or table limit"),
                );
                None
            }
            None if tables.contains(&name) => Some(Vec::new()),
            None => None,
        };
        let entry = db.table_values(
            name,
            columns,
            body.as_deref(),
            &stream_sizes,
            &mut budget,
            &mut limits,
        );
        database_tables.insert(name.to_owned(), entry);
    }
    let database_streams: Map<String, JsonValue> = stream_names
        .into_iter()
        .filter_map(|name| Some((name.to_owned(), json!(stream_sizes.get(name)?))))
        .collect();
    let codepage = pool
        .first_chunk::<2>()
        .map(|bytes| u16::from_le_bytes(*bytes));
    values.insert_key(
        value_key!("msi.database"),
        json!({
            "codepage": codepage,
            "string_reference_width": db.width(ColumnKind::Str),
            "tables": database_tables,
            "streams": database_streams,
        }),
    );
    if let Some(path) = by_name.get("\x05DigitalSignature")
        && let Some(blob) = read_stream_data(comp, path, MAX_SIGNATURE_BYTES, &mut limits, errors)
        && let Some(signature) = crate::formats::cms::der_element(&blob)
            .and_then(crate::formats::cms::parse_unbound_cms_blob)
    {
        values.insert_key(
            value_key!("msi.signatures"),
            JsonValue::Array(vec![signature.to_json()]),
        );
    }
    limits.emit(values, value_key!("msi.limits"));
}

#[cfg(test)]
mod tests;
