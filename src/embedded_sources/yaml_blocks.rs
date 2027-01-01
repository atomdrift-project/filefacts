//! Code held as text in a YAML document: a Kubernetes ConfigMap's `run.py`, a
//! Tekton step's `script`, a Lambda's inline `ZipFile`, a Nuclei template's
//! `code` block.
//!
//! Most schemas are read alike. A value of several lines is code when its
//! `#!` line says so, when the schema names its language beside it
//! (`command: [python]`, a key `run.sh`), or when its content does.
//!
//! A Nuclei template is read by its schema instead, since only the schema
//! tells the blocks the scanner runs on its own host from the payloads it
//! sends to a target, which are text in some language too.
//!
//! An Atomic Red Team definition lists commands that nothing in it runs, and
//! yields none.
//!
//! Each block is a layer of its document ([`Origin::Script`]), so rules can
//! join what the code does with what the document says about it.

use std::borrow::Cow;
use std::collections::HashSet;
use std::path::Path;

use memchr::memmem;
use serde_json::{Map, Value};

use super::{EmbeddedSource, Origin, ScriptScope, escape_pointer};
use crate::FileType;
use crate::fileid;

/// Most blocks read from one document. Each costs a search of the document for
/// its offset, and a consumer that reads fewer can tell there were more.
const MAX_BLOCKS: usize = 256;

/// Keys beside a block that name the program reading it.
const INTERPRETER_KEYS: [&str; 7] = [
    "engine",
    "shell",
    "interpreter",
    "command",
    "entrypoint",
    "executable",
    "runtime",
];

/// Keys beside a block that name the file it is written to.
const FILE_NAME_KEYS: [&str; 4] = ["path", "dest", "filename", "file"];

/// Keys whose text is for people, whatever it quotes or is named beside it.
const PROSE_KEYS: [&str; 8] = [
    "comment",
    "description",
    "details",
    "help",
    "message",
    "name",
    "notes",
    "summary",
];

/// The code blocks of the YAML document `root`, parsed from `host`.
pub(super) fn blocks<'a>(root: &'a Value, host: &[u8]) -> Vec<EmbeddedSource<'a>> {
    let mut found = Blocks {
        host,
        taken: HashSet::new(),
        out: Vec::new(),
    };
    match root.as_object() {
        Some(map) if is_atomic_test_catalog(map) => {}
        Some(map) if is_nuclei_template(map) => found.nuclei(map),
        _ => found.walk(root),
    }
    found.out
}

/// The documents of a YAML stream, each with its offset; none when the file
/// holds only one. A `---` in the first column starts a document wherever it
/// stands, block scalars included.
pub(super) fn documents(host: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut starts: Vec<usize> = memmem::find_iter(host, b"\n---")
        .map(|at| at + 1)
        .filter(|at| host.get(at + 3).is_none_or(u8::is_ascii_whitespace))
        .collect();
    if !starts.is_empty() {
        starts.insert(0, 0);
    }
    let ends: Vec<usize> = starts.iter().skip(1).copied().chain([host.len()]).collect();
    starts
        .into_iter()
        .zip(ends)
        .filter_map(move |(start, end)| Some((start, host.get(start..end)?)))
}

/// The fields the Nuclei engine requires of every template.
fn is_nuclei_template(root: &Map<String, Value>) -> bool {
    root.get("id").is_some_and(Value::is_string)
        && root.get("info").is_some_and(|info| {
            ["name", "author", "severity"]
                .iter()
                .all(|key| info.get(key).is_some())
        })
}

/// An Atomic Red Team definition: a catalog of attack commands for a test
/// runner to pick from, not a program. Any other key at the root may belong to
/// a schema that does run its blocks, so it rules this out. `file` is the
/// record of the file's name, which no document can write.
fn is_atomic_test_catalog(root: &Map<String, Value>) -> bool {
    const KEYS: [&str; 4] = ["atomic_tests", "attack_technique", "display_name", "file"];
    root.contains_key("atomic_tests") && root.keys().all(|key| KEYS.contains(&key.as_str()))
}

struct Blocks<'a, 'h> {
    host: &'h [u8],
    /// Offsets already given to a block: two that open alike stay apart.
    taken: HashSet<usize>,
    out: Vec<EmbeddedSource<'a>>,
}

impl<'a> Blocks<'a, '_> {
    /// What a Nuclei template runs on the scanner's host: `code` sources, and
    /// the JavaScript of `javascript` blocks, pre-conditions and the flow.
    fn nuclei(&mut self, template: &'a Map<String, Value>) {
        let javascript = Some(FileType::JavaScript);
        for section in ["code", "javascript"] {
            let requests = template.get(section).and_then(Value::as_array);
            for (index, request) in requests.into_iter().flatten().enumerate() {
                for key in ["init", "pre-condition", "code"] {
                    if let Some(text) = request.get(key).and_then(Value::as_str) {
                        self.push(format!("/{section}/{index}/{key}"), text, javascript);
                    }
                }
                if let Some(text) = request.get("source").and_then(Value::as_str) {
                    // An engine nothing here reads stays an unknown language.
                    let language = written_language(text)
                        .or_else(|| request.get("engine").and_then(interpreter));
                    self.push(format!("/{section}/{index}/source"), text, language);
                }
            }
        }
        if let Some(text) = template.get("flow").and_then(Value::as_str) {
            self.push("/flow".to_owned(), text, javascript);
        }
    }

    /// Every value of several lines whose language is known. The parser
    /// bounds the depth of the tree.
    fn walk(&mut self, root: &'a Value) {
        let mut pending = vec![(root, String::new(), None)];
        while let Some((value, pointer, around)) = pending.pop() {
            match value {
                Value::Object(map) => {
                    let beside = language_beside(map).or(around);
                    // `Runtime: python3.12` sits above `Code: {ZipFile: …}`.
                    let below = field(map, "runtime").and_then(interpreter);
                    for (key, value) in map {
                        let prose = PROSE_KEYS.iter().any(|name| key.eq_ignore_ascii_case(name));
                        if prose && value.is_string() {
                            continue;
                        }
                        let pointer = format!("{pointer}/{}", escape_pointer(key));
                        let hint = language_of_key(key).or(beside);
                        match value {
                            Value::Object(_) => pending.push((value, pointer, below)),
                            _ => pending.push((value, pointer, hint)),
                        }
                    }
                }
                Value::Array(items) => {
                    // `command: ["/bin/sh", "-c", "…"]`
                    let hint = interpreter(value).or(around);
                    for (index, item) in items.iter().enumerate() {
                        let hint = hint.filter(|_| !item.is_object());
                        pending.push((item, format!("{pointer}/{index}"), hint));
                    }
                }
                Value::String(text) if text.trim().contains('\n') => {
                    let language = shebang(text).or(around).or_else(|| written_language(text));
                    if language.is_some() {
                        self.push(pointer, text, language);
                    }
                }
                _ => {}
            }
        }
    }

    fn push(&mut self, pointer: String, text: &'a str, file_type: Option<FileType>) {
        if text.trim().is_empty() || self.out.len() >= MAX_BLOCKS {
            return;
        }
        let offset = self.locate(text);
        self.out.push(EmbeddedSource {
            pointer,
            source: Cow::Borrowed(text),
            file_type,
            origin: Origin::Script {
                offset,
                scope: ScriptScope::Classic,
                // Indentation is removed from every line of a block scalar.
                aligned: false,
            },
        });
    }

    /// Where the block starts in the host: its first line, at a place no
    /// other block has. A first line spelled with escapes is not found as
    /// written, and gets the first free offset instead.
    fn locate(&mut self, text: &str) -> usize {
        let line = text.trim_start().lines().next().unwrap_or_default();
        let at = memmem::find_iter(self.host, line.trim_end())
            .find(|at| !self.taken.contains(at))
            .or_else(|| (0..=self.taken.len()).find(|at| !self.taken.contains(at)))
            .unwrap_or_default();
        self.taken.insert(at);
        at
    }
}

/// The value of `key`, whose first letter CloudFormation capitalizes.
fn field<'v>(map: &'v Map<String, Value>, key: &str) -> Option<&'v Value> {
    map.iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value)
}

/// The language the fields of `map` give the text beside them.
fn language_beside(map: &Map<String, Value>) -> Option<FileType> {
    let program = || {
        INTERPRETER_KEYS
            .iter()
            .find_map(|key| interpreter(field(map, key)?))
    };
    let file = || {
        FILE_NAME_KEYS
            .iter()
            .find_map(|key| language_of_file_name(field(map, key)?.as_str()?))
    };
    program().or_else(file)
}

/// `run.py`, or a module that runs its text: `shell`, `ansible.builtin.shell`.
fn language_of_key(key: &str) -> Option<FileType> {
    let module = key.rsplit('.').next().unwrap_or(key);
    language_of_file_name(key)
        .or_else(|| language_of_program(module.strip_prefix("win_").unwrap_or(module)))
}

fn language_of_file_name(name: &str) -> Option<FileType> {
    fileid::detect_path(Path::new(name))
        .map(|detection| detection.file_type)
        .filter(FileType::is_source_code)
}

/// The language of the first known program in a value: `python3`, `bash -e`,
/// `[/bin/sh, -c]`. Text of several lines is a script, not a program.
fn interpreter(value: &Value) -> Option<FileType> {
    match value {
        Value::String(command) if !command.trim().contains('\n') => command
            .split_whitespace()
            .next()
            .and_then(language_of_program),
        Value::Array(words) => words
            .iter()
            .filter(|word| word.is_string())
            .find_map(interpreter),
        _ => None,
    }
}

/// The language a program reads, by the names a `#!` line may use and the
/// short ones schemas use instead.
fn language_of_program(name: &str) -> Option<FileType> {
    let name = name.to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    match name {
        "shell" => Some(FileType::Shell),
        "py" => Some(FileType::Python),
        "js" | "javascript" => Some(FileType::JavaScript),
        "ts" | "typescript" => Some(FileType::TypeScript),
        "rb" => Some(FileType::Ruby),
        "go" | "golang" => Some(FileType::Go),
        // `nodejs20.x`, as Lambda names its runtimes.
        _ => shebang(&format!("#!{}", name.trim_end_matches(".x"))),
    }
}

fn shebang(text: &str) -> Option<FileType> {
    fileid::detect_shebang(text.trim_start().as_bytes())
        .map(|(file_type, _)| file_type)
        .filter(FileType::is_source_code)
}

/// The language `text` is written in, by its content alone. Markdown that
/// fences a snippet is writing about code.
fn written_language(text: &str) -> Option<FileType> {
    if text
        .lines()
        .any(|line| line.trim_start().starts_with("```"))
    {
        return None;
    }
    Some(fileid::file_type(Path::new("content"), text.as_bytes())).filter(FileType::is_source_code)
}
