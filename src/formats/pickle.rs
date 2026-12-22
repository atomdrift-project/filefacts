//! Python pickle extractor.
//!
//! Pickle is the canonical Python supply-chain RCE vector — the
//! opcode stream itself is the signal (REDUCE / BUILD / INST /
//! GLOBAL / STACK_GLOBAL all expose attacker-controlled code paths).
//! This extractor walks the opcode stream without executing it,
//! recording:
//!
//! - `pickle.protocol` — PROTO byte (0..5).
//! - `pickle.modules[]` — distinct `(module)` names from GLOBAL and
//!   statically resolved STACK_GLOBAL / import / getattr / sys.modules operands,
//!   as Python imports them (a protocol 0–2 `__builtin__` is `builtins`).
//! - `pickle.globals[]` — resolved `module.attr` callable names.
//! - `pickle.opcodes[]` — sorted set of opcode names seen.
//! - `pickle.dangerous_opcodes[]` — Pike-style flag array of
//!   the canonical-RCE opcode family (`reduce`, `build`, `inst`,
//!   `obj`, `newobj`, `newobj_ex`, `stack_global`, `global`,
//!   `persid`, `binpersid`, `ext1`, `ext2`, `ext4`).
//! - Clean string operands in `strings.literals` (`LiteralMethod::PickleString`),
//!   exact byte offsets on `Symbol::Import`, `Symbol::Call` facts for REDUCE /
//!   INST / OBJ / NEWOBJ / NEWOBJ_EX / BUILD invocations, and
//!   [`embedded_sources`] for code/command strings (including bounded
//!   zlib/gzip/lzma/base64-decoded payloads) passed to known execution callables.
//! - `pickle.limits[]` — where a bound cut the walk short, so what it missed
//!   is unknown rather than absent.

use crate::FileType;
use crate::embedded_sources::{EmbeddedSource, Origin, ScriptScope};
use crate::formats::bounded::{Limits, OnError, inflate_capped, xz_decoder};
use crate::formats::common::{XorScan, extract_binary_strings, put_str};
use crate::metric;
use crate::output::{
    Arg as SymbolArg, Literal, LiteralMethod, Metrics, Strings, Symbol, Symbols, Values,
};
use crate::value_key;
use base64::Engine as _;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use serde_json::Value as JsonValue;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

mod compat;
pub(crate) mod ops;

use ops::{Arg, Op};

/// Cap on opcode-stream bytes scanned, not counting the contents of bytes
/// operands, which are stepped over: array data in front of a payload does
/// not hide it. The cap guards against pathological model files.
const MAX_BYTES_SCANNED: usize = 8 * 1024 * 1024;

/// Maximum concatenated pickle streams walked when subsequent streams open
/// with an explicit `PROTO 2..=5` header.
const MAX_CONCAT_STREAMS: usize = 8;

/// Cap on parsed string literals emitted into `strings.literals`.
const MAX_LITERALS: usize = 8192;
/// Cap on cumulative bytes of parsed string literals.
const MAX_LITERAL_BYTES: usize = 2 * 1024 * 1024;

/// Cap on synthesized/unescaped strings kept in the VM arena.
const MAX_OWNED_STRINGS: usize = 1 << 18;
/// Cap on cumulative bytes of synthesized strings in the VM arena. Unescaped
/// operands are not charged: they are no longer than the scan.
const MAX_OWNED_BYTES: usize = 1024 * 1024;
/// Maximum length of a single string produced by `operator.add` / `join` / decode.
const MAX_SYNTH_STRING_LEN: usize = 256 * 1024;

/// Cap on owned byte buffers (decompressed / base64-decoded payloads) in the VM arena.
const MAX_OWNED_BLOBS: usize = 128;
/// Cap on cumulative bytes of owned byte buffers in the VM arena.
const MAX_OWNED_BLOB_BYTES: usize = 1024 * 1024;
/// Maximum bytes produced by a single decompress/decode operation.
const MAX_DECODE_OUTPUT: usize = 256 * 1024;

/// Cap on tuples and lists, and separately on dicts, tracked by the VM.
const MAX_CONTAINERS: usize = 1 << 18;
/// Cap on elements retained per sequence container.
const MAX_CONTAINER_ITEMS: usize = 16;
/// Cap on elements retained across every sequence container.
const MAX_SEQ_ITEMS_TOTAL: usize = 1 << 20;
/// Cap on memo entries.
const MAX_MEMO: usize = 1 << 20;
/// The dict keys BUILD and NEWOBJ_EX look up; other entries are not kept.
const DICT_KEYS: [&str; 3] = ["args", "__setstate__", "__reduce__"];

/// Longest module or attribute name of a callable that is evaluated or
/// recorded as a call. Each call copies the name.
const MAX_NAME_BYTES: usize = 1024;
/// Bytes evaluated calls may read and decode in one walk. A memoized argument
/// costs two opcode bytes to pass again, so the scan cap alone does not bound
/// the work. A decoder is charged [`MAX_DECODE_OUTPUT`] whatever it yields.
const MAX_EVAL_BYTES: usize = 64 * 1024 * 1024;

/// Cap on `Symbol::Call` facts emitted per pickle.
const MAX_CALLS: usize = 1024;
/// Cap on a single call argument string copied into `Symbol::Call`.
const MAX_CALL_ARG_BYTES: usize = 64 * 1024;

/// Cap on embedded code/command leaves emitted from a pickle.
const MAX_EMBEDDED_SOURCES: usize = 32;
/// Cap on total bytes across embedded code/command leaves.
const MAX_EMBEDDED_BYTES: usize = 1024 * 1024;
/// Minimum length of an embedded code/command string worth carving.
const MIN_EMBEDDED_LEN: usize = 4;

/// Identifier for deduplicating STACK_GLOBAL operands without copying strings.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum TextId {
    Borrowed(usize),
    Owned(usize),
}

/// A text operand on the pickle stack, borrowed from the scan when unmodified
/// or stored in `PickleStack::owned_strings` when unescaped/synthesized.
#[derive(Clone, Copy)]
enum TextRef<'a> {
    Borrowed {
        at: usize,
        text: &'a str,
        aligned: bool,
    },
    Owned {
        at: usize,
        id: usize,
        aligned: bool,
    },
}

impl<'a> TextRef<'a> {
    fn id(self) -> TextId {
        match self {
            Self::Borrowed { at, .. } => TextId::Borrowed(at),
            Self::Owned { id, .. } => TextId::Owned(id),
        }
    }

    fn at(self) -> usize {
        match self {
            Self::Borrowed { at, .. } | Self::Owned { at, .. } => at,
        }
    }

    fn aligned(self) -> bool {
        match self {
            Self::Borrowed { aligned, .. } | Self::Owned { aligned, .. } => aligned,
        }
    }
}

/// A byte buffer operand on the pickle stack (zero-copy when borrowed from
/// `BINBYTES`/`SHORT_BINBYTES`/`BINBYTES8`/`BYTEARRAY8`).
#[derive(Clone, Copy)]
enum BytesRef<'a> {
    Borrowed { at: usize, data: &'a [u8] },
    Owned { at: usize, id: usize },
}

impl<'a> BytesRef<'a> {
    fn at(self) -> usize {
        match self {
            Self::Borrowed { at, .. } | Self::Owned { at, .. } => at,
        }
    }
}

/// A resolved `module.attr` callable reference on the pickle stack.
#[derive(Clone, Copy)]
struct GlobalRef<'a> {
    module: TextRef<'a>,
    attr: TextRef<'a>,
}

/// A pickle stack entry (all variants are `Copy` so DUP and memo GET are O(1)).
#[derive(Clone, Copy)]
enum StackValue<'a> {
    Text(TextRef<'a>),
    Bytes(BytesRef<'a>),
    Int(i64),
    Bool(bool),
    NoneVal,
    /// The callable a GLOBAL, STACK_GLOBAL, or static getattr resolved.
    Global(GlobalRef<'a>),
    /// A module returned by `builtins.__import__`, `importlib.import_module`,
    /// or `operator.getitem(sys.modules, name)`.
    Module(TextRef<'a>),
    /// An `operator.attrgetter(name)` callable.
    AttrGetter(TextRef<'a>),
    /// An `operator.methodcaller(name, *bound_args)` callable.
    MethodCaller {
        name: TextRef<'a>,
        args_seq: usize,
    },
    /// A `functools.partial(global, *bound_args)` callable.
    Partial {
        func: GlobalRef<'a>,
        args_seq: usize,
    },
    /// An object whose `__setstate__` or `__reduce__` was overwritten via BUILD.
    CustomSetState(GlobalRef<'a>),
    /// A file handle returned by `builtins.open(path, ...)` / `io.open(path, ...)`.
    FileHandle(TextRef<'a>),
    /// A bounded tuple or list stored in `PickleStack::containers`.
    Seq(usize),
    /// A bounded dict stored in `PickleStack::dicts`.
    Dict(usize),
    Other,
    Mark,
}

/// Captured executable payload candidate for [`embedded_sources`].
struct ExtractedSource<'a> {
    text: Cow<'a, str>,
    offset: usize,
    aligned: bool,
    file_type: FileType,
}

/// Minimal inert pickle VM used to resolve STACK_GLOBAL operands, call
/// arguments, bounded decoders/decompressors, and static attribute/method
/// gadgets without executing any Python code.
#[derive(Default)]
struct PickleStack<'a> {
    values: Vec<StackValue<'a>>,
    memo: HashMap<usize, StackValue<'a>>,
    /// Unescaped or synthesized strings referenced by `TextRef::Owned`.
    owned_strings: Vec<String>,
    owned_bytes: usize,
    /// Decoded/decompressed byte buffers referenced by `BytesRef::Owned`.
    owned_blobs: Vec<Vec<u8>>,
    owned_blob_bytes: usize,
    /// Bounded tuple/list contents referenced by `StackValue::Seq`.
    containers: Vec<Vec<StackValue<'a>>>,
    /// Bounded dict contents referenced by `StackValue::Dict`.
    dicts: Vec<Vec<(&'static str, StackValue<'a>)>>,
    /// Elements held by `containers`.
    seq_items_total: usize,
    /// Bytes charged against [`MAX_EVAL_BYTES`].
    eval_bytes: usize,
    /// Bounds hit, as `(stage, reason)`; a set, since each can recur.
    limits: BTreeSet<(&'static str, &'static str)>,
    /// `(module, attr)` pairs already considered for recording.
    resolved: HashSet<(TextId, TextId)>,
    /// Bytes of the pairs admitted so far.
    resolved_bytes: usize,
}

impl<'a> PickleStack<'a> {
    fn pop(&mut self) -> StackValue<'a> {
        self.values.pop().unwrap_or(StackValue::Other)
    }

    /// Remove everything through the topmost MARK, returning the first `keep`
    /// values above it.
    fn pop_through_mark(&mut self, keep: usize) -> Vec<StackValue<'a>> {
        let mark = self
            .values
            .iter()
            .rposition(|value| matches!(value, StackValue::Mark));
        let above = mark.map_or(0, |mark| mark + 1);
        let items = self.values.iter().skip(above).take(keep).copied().collect();
        self.values.truncate(mark.unwrap_or(0));
        items
    }

    fn memo_put(&mut self, index: usize) {
        let Some(&value) = self.values.last() else {
            return;
        };
        if self.memo.len() < MAX_MEMO || self.memo.contains_key(&index) {
            self.memo.insert(index, value);
        } else {
            self.limits.insert(("memo", "memo entries past the cap"));
        }
    }

    /// Charge `bytes` of evaluation work, or refuse it once
    /// [`MAX_EVAL_BYTES`] are spent.
    fn spend(&mut self, bytes: usize) -> bool {
        let total = self.eval_bytes.saturating_add(bytes);
        if total > MAX_EVAL_BYTES {
            self.limits.insert((
                "calls",
                "evaluation budget spent; later calls lack arguments",
            ));
            return false;
        }
        self.eval_bytes = total;
        true
    }

    /// Whether every one of `names` is short enough to resolve.
    fn resolvable(&mut self, names: &[TextRef<'a>]) -> bool {
        let short = names
            .iter()
            .all(|name| self.text_str(*name).len() <= MAX_NAME_BYTES);
        if !short {
            self.limits.insert((
                "names",
                "a callable with an overlong name was not evaluated",
            ));
        }
        short
    }

    /// Text and bytes in `args` and in the sequences directly inside it.
    fn arg_bytes(&self, args: &[StackValue<'a>]) -> usize {
        let scalar = |value: &StackValue<'a>| match *value {
            StackValue::Text(text) | StackValue::FileHandle(text) => self.text_str(text).len(),
            StackValue::Bytes(blob) => self.bytes_slice(blob).len(),
            _ => 0,
        };
        args.iter()
            .map(|arg| scalar(arg) + self.seq_items(*arg).iter().map(scalar).sum::<usize>())
            .sum()
    }

    fn text_str<'s>(&'s self, text: TextRef<'a>) -> &'s str
    where
        'a: 's,
    {
        match text {
            TextRef::Borrowed { text, .. } => text,
            TextRef::Owned { id, .. } => self.owned_strings.get(id).map_or("", String::as_str),
        }
    }

    fn text_cow(&self, text: TextRef<'a>) -> Cow<'a, str> {
        match text {
            TextRef::Borrowed { text, .. } => Cow::Borrowed(text),
            TextRef::Owned { id, .. } => {
                Cow::Owned(self.owned_strings.get(id).cloned().unwrap_or_default())
            }
        }
    }

    fn bytes_slice<'s>(&'s self, blob: BytesRef<'a>) -> &'s [u8]
    where
        'a: 's,
    {
        match blob {
            BytesRef::Borrowed { data, .. } => data,
            BytesRef::Owned { id, .. } => self.owned_blobs.get(id).map_or(&[], Vec::as_slice),
        }
    }

    /// Keep the unescaped text of a string operand.
    fn intern_operand(&mut self, at: usize, text: String, aligned: bool) -> Option<TextRef<'a>> {
        if self.owned_strings.len() >= MAX_OWNED_STRINGS {
            self.limits
                .insert(("strings", "decoded strings past the cap"));
            return None;
        }
        let id = self.owned_strings.len();
        self.owned_strings.push(text);
        Some(TextRef::Owned { at, id, aligned })
    }

    /// Keep a string an evaluated call produced.
    fn intern_owned(&mut self, at: usize, text: String, aligned: bool) -> Option<TextRef<'a>> {
        let total = self.owned_bytes.saturating_add(text.len());
        if total > MAX_OWNED_BYTES {
            self.limits
                .insert(("strings", "synthesized string bytes past the cap"));
            return None;
        }
        self.owned_bytes = total;
        self.intern_operand(at, text, aligned)
    }

    /// Run a bounded decoder over a text or bytes argument and keep its output.
    fn decode_blob(
        &mut self,
        input: StackValue<'a>,
        decode: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
    ) -> Option<StackValue<'a>> {
        let at = match input {
            StackValue::Bytes(blob) => blob.at(),
            StackValue::Text(text) => text.at(),
            _ => return None,
        };
        if self.owned_blobs.len() >= MAX_OWNED_BLOBS || !self.spend(MAX_DECODE_OUTPUT) {
            self.limits
                .insert(("decode", "decoded payloads past the cap"));
            return None;
        }
        let raw = match input {
            StackValue::Bytes(blob) => self.bytes_slice(blob),
            StackValue::Text(text) => self.text_str(text).as_bytes(),
            _ => return None,
        };
        let Some(data) = decode(raw) else {
            self.limits
                .insert(("decode", "a payload was malformed or too large to decode"));
            return None;
        };
        let total = self.owned_blob_bytes.saturating_add(data.len());
        if total > MAX_OWNED_BLOB_BYTES {
            self.limits
                .insert(("decode", "decoded payloads past the cap"));
            return None;
        }
        let id = self.owned_blobs.len();
        self.owned_blob_bytes = total;
        self.owned_blobs.push(data);
        Some(StackValue::Bytes(BytesRef::Owned { at, id }))
    }

    fn push_seq(&mut self, mut items: Vec<StackValue<'a>>) -> StackValue<'a> {
        items.truncate(MAX_CONTAINER_ITEMS);
        let total = self.seq_items_total + items.len();
        if self.containers.len() >= MAX_CONTAINERS || total > MAX_SEQ_ITEMS_TOTAL {
            self.limits
                .insert(("containers", "tuples and lists past the cap"));
            return StackValue::Other;
        }
        self.seq_items_total = total;
        let id = self.containers.len();
        self.containers.push(items);
        StackValue::Seq(id)
    }

    /// Append `items` to the list on top of the stack.
    fn extend_top_seq(&mut self, items: &[StackValue<'a>]) {
        if let Some(&StackValue::Seq(id)) = self.values.last()
            && let Some(seq) = self.containers.get_mut(id)
        {
            let room = MAX_CONTAINER_ITEMS.saturating_sub(seq.len());
            let kept = items.get(..room).unwrap_or(items);
            if self.seq_items_total + kept.len() > MAX_SEQ_ITEMS_TOTAL {
                self.limits
                    .insert(("containers", "tuples and lists past the cap"));
                return;
            }
            self.seq_items_total += kept.len();
            seq.extend_from_slice(kept);
        }
    }

    fn seq_items(&self, val: StackValue<'a>) -> &[StackValue<'a>] {
        match val {
            StackValue::Seq(id) => self.containers.get(id).map_or(&[], Vec::as_slice),
            _ => &[],
        }
    }

    fn push_dict(&mut self) -> StackValue<'a> {
        if self.dicts.len() >= MAX_CONTAINERS {
            self.limits.insert(("containers", "dicts past the cap"));
            return StackValue::Other;
        }
        let id = self.dicts.len();
        self.dicts.push(Vec::new());
        StackValue::Dict(id)
    }

    /// Store the alternating keys and values of `items` in the dict on top of
    /// the stack, as far as they name one of [`DICT_KEYS`]. The last value of
    /// a repeated key wins, as in Python.
    fn extend_top_dict(&mut self, items: &[StackValue<'a>]) {
        let Some(&StackValue::Dict(id)) = self.values.last() else {
            return;
        };
        for &[key, value] in items.as_chunks::<2>().0 {
            let StackValue::Text(key) = key else {
                continue;
            };
            let name = self.text_str(key);
            if let Some(name) = DICT_KEYS.into_iter().find(|known| *known == name)
                && let Some(dict) = self.dicts.get_mut(id)
            {
                dict.retain(|(known, _)| *known != name);
                dict.push((name, value));
            }
        }
    }

    fn dict_get(&self, val: StackValue<'a>, key: &str) -> Option<StackValue<'a>> {
        let StackValue::Dict(id) = val else {
            return None;
        };
        let entries = self.dicts.get(id)?;
        entries.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
    }

    /// Whether the resolved pair `module` and `attr` should be recorded.
    fn admit_global(&mut self, module: TextRef<'a>, attr: TextRef<'a>) -> bool {
        if !self.resolved.insert((module.id(), attr.id())) {
            return false;
        }
        let added = self.text_str(module).len() + self.text_str(attr).len();
        let total = self.resolved_bytes.saturating_add(added);
        if total > MAX_BYTES_SCANNED {
            self.limits.insert(("names", "resolved names past the cap"));
            return false;
        }
        self.resolved_bytes = total;
        true
    }
}

/// Accumulated state while walking one pickle file.
struct WalkState<'a, 'out> {
    protocol: Option<u8>,
    modules: BTreeSet<String>,
    /// Fully-qualified `module.attr` -> first byte offset where declared.
    globals: BTreeMap<String, usize>,
    opcodes: BTreeSet<&'static str>,
    stack: PickleStack<'a>,
    literals: Option<&'out mut crate::output::Literals>,
    literal_count: usize,
    literal_bytes: usize,
    calls: Option<&'out mut Symbols>,
    call_count: usize,
    embedded: Option<&'out mut Vec<ExtractedSource<'a>>>,
    embedded_bytes: usize,
}

impl<'a, 'out> WalkState<'a, 'out> {
    fn new(
        literals: Option<&'out mut crate::output::Literals>,
        calls: Option<&'out mut Symbols>,
        embedded: Option<&'out mut Vec<ExtractedSource<'a>>>,
    ) -> Self {
        Self {
            protocol: None,
            modules: BTreeSet::new(),
            globals: BTreeMap::new(),
            opcodes: BTreeSet::new(),
            stack: PickleStack::default(),
            literals,
            literal_count: 0,
            literal_bytes: 0,
            calls,
            call_count: 0,
            embedded,
            embedded_bytes: 0,
        }
    }

    fn record_literal(&mut self, text: &str, data_offset: usize) {
        let Some(literals) = self.literals.as_deref_mut() else {
            return;
        };
        if text.is_empty() {
            return;
        }
        if self.literal_count >= MAX_LITERALS
            || self.literal_bytes.saturating_add(text.len()) > MAX_LITERAL_BYTES
        {
            self.stack
                .limits
                .insert(("literals", "string operands past the cap"));
            return;
        }
        self.literal_count += 1;
        self.literal_bytes += text.len();
        literals
            .push(Literal::new(text, data_offset as u64).with_method(LiteralMethod::PickleString));
    }

    fn record_module_name(&mut self, module: &str) {
        if !module.is_empty() {
            self.modules.insert(module.to_owned());
        }
    }

    fn record_global(&mut self, module: &str, attr: &str, at: usize) -> (String, String) {
        let (module, attr) = compat::find_class(self.protocol, module, attr);
        self.record_module_name(module);
        if is_pickle_ident(module) && is_pickle_ident(attr) {
            self.globals.entry(format!("{module}.{attr}")).or_insert(at);
        }
        (module.to_owned(), attr.to_owned())
    }

    /// Record a call, charging its arguments to the evaluation budget.
    /// Returns whether the budget covers evaluating it; once it does not, the
    /// call is recorded without its arguments.
    fn record_call(
        &mut self,
        module: &str,
        attr: &str,
        args: &[StackValue<'a>],
        at: usize,
    ) -> bool {
        let affordable = self.stack.spend(self.stack.arg_bytes(args));
        if !is_pickle_ident(module) || !is_pickle_ident(attr) {
            return affordable;
        }
        let args = if affordable { args } else { &[] };
        let target = format!("{module}.{attr}");
        if let Some(symbols) = self.calls.as_deref_mut() {
            if self.call_count < MAX_CALLS {
                self.call_count += 1;
                let converted: Vec<SymbolArg> = args
                    .iter()
                    .take(MAX_CONTAINER_ITEMS)
                    .map(|val| stack_value_to_arg(&self.stack, *val))
                    .collect();
                symbols.push(Symbol::Call {
                    target: Some(target.clone()),
                    args: converted,
                    offset: Some(at as u64),
                });
            } else {
                self.stack.limits.insert(("calls", "calls past the cap"));
            }
        }
        self.maybe_record_embedded(&target, args);
        affordable
    }

    fn maybe_record_embedded(&mut self, target: &str, args: &[StackValue<'a>]) {
        let Some(embedded) = self.embedded.as_deref_mut() else {
            return;
        };
        if embedded.len() >= MAX_EMBEDDED_SOURCES {
            return;
        }
        let Some(first) = args.first().copied() else {
            return;
        };

        let candidate =
            if is_python_exec_target(target) {
                match first {
                    StackValue::Text(t) => Some((
                        self.stack.text_cow(t),
                        t.at(),
                        t.aligned(),
                        FileType::Python,
                    )),
                    StackValue::Bytes(b) => std::str::from_utf8(self.stack.bytes_slice(b))
                        .ok()
                        .map(|s| (Cow::Owned(s.to_owned()), b.at(), false, FileType::Python)),
                    _ => None,
                }
            } else if is_shell_exec_target(target) {
                match first {
                    StackValue::Text(t) => {
                        let s = self.stack.text_str(t);
                        let ft = classify_command_file_type(target, s);
                        Some((self.stack.text_cow(t), t.at(), t.aligned(), ft))
                    }
                    StackValue::Bytes(b) => std::str::from_utf8(self.stack.bytes_slice(b))
                        .ok()
                        .map(|s| {
                            let ft = classify_command_file_type(target, s);
                            (Cow::Owned(s.to_owned()), b.at(), false, ft)
                        }),
                    StackValue::Seq(_) => {
                        let items = self.stack.seq_items(first);
                        extract_argv_source(&self.stack, items)
                    }
                    _ => None,
                }
            } else {
                None
            };

        let Some((text, offset, aligned, file_type)) = candidate else {
            return;
        };
        if text.len() < MIN_EMBEDDED_LEN
            || self.embedded_bytes.saturating_add(text.len()) > MAX_EMBEDDED_BYTES
        {
            return;
        }
        if embedded
            .iter()
            .any(|e| e.offset == offset && e.file_type == file_type && e.text == text)
        {
            return;
        }
        self.embedded_bytes += text.len();
        embedded.push(ExtractedSource {
            text,
            offset,
            aligned,
            file_type,
        });
    }
}

pub(super) fn extract(
    bytes: &[u8],
    values: &mut Values,
    strings: &mut Strings,
    metrics: &mut Metrics,
    symbols: &mut Symbols,
) {
    extract_binary_strings(bytes, strings, XorScan::No);
    if bytes.is_empty() {
        return;
    }
    let mut state = WalkState::new(Some(&mut strings.literals), Some(symbols), None);
    walk_streams(bytes, &mut state);

    if state.opcodes.is_empty() && state.modules.is_empty() && state.protocol.is_none() {
        return;
    }

    let mut limits = Limits::default();
    for (stage, reason) in std::mem::take(&mut state.stack.limits) {
        limits.push(stage, reason);
    }
    limits.emit(values, value_key!("pickle.limits"));

    if let Some(protocol) = state.protocol {
        metrics.insert(metric!("pickle.protocol"), f64::from(protocol));
        put_str(values, value_key!("pickle.protocol"), protocol.to_string());
    }
    if !state.modules.is_empty() {
        values.insert_key(
            value_key!("pickle.modules"),
            JsonValue::Array(state.modules.into_iter().map(JsonValue::String).collect()),
        );
    }
    // Each resolved callable is what unpickling imports: `os.system` from `os`.
    if let Some(symbols) = state.calls.as_deref_mut() {
        for (global, &offset) in &state.globals {
            symbols.push(Symbol::Import {
                name: global.clone(),
                library: global
                    .rsplit_once('.')
                    .map(|(module, _)| module.to_string()),
                offset: Some(offset as u64),
                ordinal: None,
                alias: None,
            });
        }
    }
    if !state.globals.is_empty() {
        values.insert_key(
            value_key!("pickle.globals"),
            JsonValue::Array(state.globals.into_keys().map(JsonValue::String).collect()),
        );
    }
    if !state.opcodes.is_empty() {
        let dangerous: Vec<JsonValue> = state
            .opcodes
            .iter()
            .filter(|name| is_dangerous(name))
            .map(|name| JsonValue::String(name.to_ascii_lowercase()))
            .collect();
        if !dangerous.is_empty() {
            values.insert_key(
                value_key!("pickle.dangerous_opcodes"),
                JsonValue::Array(dangerous),
            );
        }
        values.insert_key(
            value_key!("pickle.opcodes"),
            JsonValue::Array(
                state
                    .opcodes
                    .into_iter()
                    .map(|s| JsonValue::String(s.into()))
                    .collect(),
            ),
        );
    }
}

/// Code or command strings passed to executable callables (`os.system`,
/// `subprocess.*`, `builtins.exec`, `builtins.eval`, etc.) in a pickle
/// opcode stream. Ordinary pickled data strings are never emitted.
pub(crate) fn embedded_sources(bytes: &[u8]) -> Vec<EmbeddedSource<'_>> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut extracted = Vec::new();
    let mut state = WalkState::new(None, None, Some(&mut extracted));
    walk_streams(bytes, &mut state);
    extracted
        .into_iter()
        .enumerate()
        .map(|(idx, item)| EmbeddedSource {
            pointer: format!("/pickle/calls/{idx}/arg0"),
            source: item.text,
            file_type: Some(item.file_type),
            origin: Origin::Script {
                offset: item.offset,
                scope: ScriptScope::Classic,
                aligned: item.aligned,
            },
        })
        .collect()
}

fn walk_streams<'a>(scan: &'a [u8], state: &mut WalkState<'a, '_>) {
    // NumPy `.npy` object arrays (`|O` dtype) store a standard pickle stream
    // immediately after the `.npy` header.
    let npy_start = crate::fileid::npy_pickle_offset(scan);
    // The legacy torch container begins with a fixed magic integer and
    // serialization version, then carries three more pickles before raw
    // storage bytes. A damaged legacy torch magic header (matching the 10-byte
    // LONG1 framing shape without the valid magic) stops after stream 1.
    let torch_legacy = npy_start.is_none() && crate::fileid::torch_protocol2_legacy_header(scan);
    let corrupt_torch_magic =
        npy_start.is_none() && !torch_legacy && matches!(scan, [0x80, 2, 0x8a, 0x0a, ..]);
    let mut streams_left = if torch_legacy {
        5
    } else if corrupt_torch_magic {
        1
    } else {
        MAX_CONCAT_STREAMS
    };
    let mut i = npy_start.unwrap_or(0);
    let mut scanned = 0usize;
    while let Ok((op, next)) = ops::decode(scan, i) {
        // Unsupported PROTO operands are not protocol declarations.
        if matches!(op.arg, Arg::Int(p) if op.code == 0x80 && p > 5) {
            break;
        }
        if let Some(name) = ops::name(op.code) {
            state.opcodes.insert(name);
        }
        apply_side_effects(&op, i, state);
        let skipped = decode_bytes_operand(&op, i).map_or(0, |(data, _)| data.len());
        scanned += next - i - skipped;
        i = next;
        if scanned > MAX_BYTES_SCANNED {
            state
                .stack
                .limits
                .insert(("opcodes", "opcode stream past the scan cap"));
            break;
        }
        if op.code == b'.' {
            streams_left -= 1;
            if streams_left == 0 {
                break;
            }
            // Budgets and the limits hit belong to the file, not one stream.
            state.stack = PickleStack {
                eval_bytes: state.stack.eval_bytes,
                resolved_bytes: state.stack.resolved_bytes,
                limits: std::mem::take(&mut state.stack.limits),
                ..PickleStack::default()
            };
            if torch_legacy {
                // This bounded legacy variant uses protocol-2 headers for every
                // pickle; a corrupt next frame is not a raw-storage opcode scan.
                if scan.get(i..i + 2) != Some(&[0x80, 2]) {
                    break;
                }
            } else {
                // Only continue into a concatenated stream when it opens with
                // an explicit valid PROTO 2..=5 header (raw trailing bytes
                // without a protocol header are never scanned as opcodes).
                let next_hdr = scan.get(i..i + 2);
                if !matches!(next_hdr, Some([0x80, 2..=5])) {
                    break;
                }
            }
        }
    }

    if streams_left > 0 && i < scan.len() {
        tracing::debug!(
            target: "filefacts::pickle",
            stage = "opcodes",
            offset = i,
            len = scan.len(),
            "opcode scan stopped at an unknown opcode or a truncated operand"
        );
    }
}

/// Opcode names that grant attacker-controlled code execution
/// (`REDUCE` invokes a callable; `BUILD` calls `__setstate__`;
/// `INST` / `OBJ` / `NEWOBJ` / `NEWOBJ_EX` construct objects;
/// `GLOBAL` / `STACK_GLOBAL` resolve callables; `PERSID` /
/// `BINPERSID` and `EXT*` jump through registries).
fn is_dangerous(name: &str) -> bool {
    matches!(
        name,
        "REDUCE"
            | "BUILD"
            | "INST"
            | "OBJ"
            | "NEWOBJ"
            | "NEWOBJ_EX"
            | "GLOBAL"
            | "STACK_GLOBAL"
            | "PERSID"
            | "BINPERSID"
            | "EXT1"
            | "EXT2"
            | "EXT4"
    )
}

/// Callables whose first string/bytes argument is Python source code.
fn is_python_exec_target(target: &str) -> bool {
    matches!(
        target,
        "builtins.exec"
            | "__builtin__.exec"
            | "builtins.eval"
            | "__builtin__.eval"
            | "builtins.compile"
            | "__builtin__.compile"
            | "timeit.timeit"
            | "cProfile.run"
            | "profile.run"
            | "pdb.run"
            | "runpy._run_code"
            | "code.InteractiveInterpreter"
            | "code.InteractiveConsole"
            | "code.compile_command"
            | "doctest.debug_script"
            | "doctest.debug_src"
            | "bdb.Bdb.run"
            | "bdb.Bdb.runeval"
            | "bdb.Bdb.runctx"
            | "trace.Trace.run"
            | "trace.Trace.runctx"
            | "pandas.eval"
    )
}

/// Callables whose first argument is an OS command string or argv sequence.
fn is_shell_exec_target(target: &str) -> bool {
    matches!(
        target,
        "os.system"
            | "os.popen"
            | "os.startfile"
            | "posix.system"
            | "posix.popen"
            | "nt.system"
            | "nt.popen"
            | "nt.startfile"
            | "subprocess.getoutput"
            | "subprocess.getstatusoutput"
            | "subprocess.Popen"
            | "subprocess.call"
            | "subprocess.run"
            | "subprocess.check_output"
            | "subprocess.check_call"
            | "commands.getoutput"
            | "commands.getstatusoutput"
            | "pty.spawn"
            | "asyncio.create_subprocess_shell"
            | "asyncio.create_subprocess_exec"
            | "IPython.utils.process.system"
            | "IPython.utils.process.getoutput"
            | "_osx_support._read_output"
            | "platform.popen"
            | "uuid._get_command_stdout"
    )
}

/// Route a command string passed to an OS command callable to the right
/// interpreter file type (`PowerShell`, `Batch`, or `Shell`).
fn classify_command_file_type(target: &str, cmd: &str) -> FileType {
    if matches!(target, "nt.system" | "nt.popen" | "nt.startfile") {
        return FileType::Batch;
    }
    let trimmed = cmd.trim_start();
    let first_word = trimmed
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\''))
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        first_word.as_str(),
        "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe"
    ) {
        return FileType::PowerShell;
    }
    if matches!(first_word.as_str(), "cmd" | "cmd.exe") {
        return FileType::Batch;
    }
    FileType::Shell
}

/// Python-identifier shape (allowing dotted submodules), matching the gate
/// used when forming `module.attr` callable references.
pub(crate) fn is_pickle_ident(s: &str) -> bool {
    !s.is_empty()
        && s.is_ascii()
        && s.chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
        && s.starts_with(|c: char| c.is_alphabetic() || c == '_')
}

/// Extract a command or inline code body from an argv sequence like
/// `["/bin/sh", "-c", "curl ..."]` or `["python3", "-c", "import ..."]`.
fn extract_argv_source<'a>(
    stack: &PickleStack<'a>,
    items: &[StackValue<'a>],
) -> Option<(Cow<'a, str>, usize, bool, FileType)> {
    let mut texts: Vec<TextRef<'a>> = Vec::with_capacity(items.len());
    for item in items {
        let StackValue::Text(t) = *item else {
            return None;
        };
        texts.push(t);
    }
    let first = *texts.first()?;
    let prog = stack
        .text_str(first)
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if let [_, flag_ref, body, ..] = texts.as_slice() {
        let flag = stack.text_str(*flag_ref).to_ascii_lowercase();
        let body = *body;
        if matches!(
            prog.as_str(),
            "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash"
        ) && flag == "-c"
        {
            return Some((
                stack.text_cow(body),
                body.at(),
                body.aligned(),
                FileType::Shell,
            ));
        }
        if prog.starts_with("python") && flag == "-c" {
            return Some((
                stack.text_cow(body),
                body.at(),
                body.aligned(),
                FileType::Python,
            ));
        }
        if matches!(
            prog.as_str(),
            "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe"
        ) && matches!(flag.as_str(), "-c" | "-command")
        {
            return Some((
                stack.text_cow(body),
                body.at(),
                body.aligned(),
                FileType::PowerShell,
            ));
        }
        if matches!(prog.as_str(), "cmd" | "cmd.exe") && flag == "/c" {
            return Some((
                stack.text_cow(body),
                body.at(),
                body.aligned(),
                FileType::Batch,
            ));
        }
    }
    if texts.len() >= 2 {
        let joined: String = texts
            .iter()
            .map(|t| stack.text_str(*t))
            .collect::<Vec<_>>()
            .join(" ");
        let ft = classify_command_file_type("", &joined);
        return Some((Cow::Owned(joined), first.at(), false, ft));
    }
    None
}

/// Convert a VM stack value into a `filefacts::Symbol::Call` argument.
fn stack_value_to_arg<'a>(stack: &PickleStack<'a>, val: StackValue<'a>) -> SymbolArg {
    match val {
        StackValue::Text(t) => SymbolArg::String {
            value: truncate_utf8(stack.text_str(t), MAX_CALL_ARG_BYTES),
        },
        StackValue::Bytes(b) => match std::str::from_utf8(stack.bytes_slice(b)) {
            Ok(s) => SymbolArg::String {
                value: truncate_utf8(s, MAX_CALL_ARG_BYTES),
            },
            Err(_) => SymbolArg::Expression,
        },
        StackValue::Int(n) => SymbolArg::Number {
            text: n.to_string(),
            value: n,
            radix: 10,
        },
        StackValue::Bool(b) => SymbolArg::Bool { value: b },
        StackValue::NoneVal => SymbolArg::Null,
        StackValue::Global(g) => SymbolArg::Identifier {
            name: format!(
                "{}.{}",
                truncate_utf8(stack.text_str(g.module), MAX_NAME_BYTES),
                truncate_utf8(stack.text_str(g.attr), MAX_NAME_BYTES)
            ),
        },
        StackValue::Module(m) => SymbolArg::Identifier {
            name: truncate_utf8(stack.text_str(m), MAX_NAME_BYTES),
        },
        StackValue::FileHandle(p) => SymbolArg::String {
            value: truncate_utf8(stack.text_str(p), MAX_CALL_ARG_BYTES),
        },
        StackValue::Seq(_) => SymbolArg::Array,
        StackValue::Dict(_) => SymbolArg::Object,
        StackValue::AttrGetter(_)
        | StackValue::MethodCaller { .. }
        | StackValue::Partial { .. }
        | StackValue::CustomSetState(_)
        | StackValue::Other
        | StackValue::Mark => SymbolArg::Expression,
    }
}

fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) && end > 0 {
        end -= 1;
    }
    s.get(..end).unwrap_or("").to_owned()
}

/// Decode a pickle string operand, returning `(decoded_text, payload_offset, aligned)`.
fn decode_string_operand<'a>(op: &Op<'a>, op_offset: usize) -> Option<(Cow<'a, str>, usize, bool)> {
    match (op.code, op.arg) {
        // 1-byte opcode + 1-byte length
        (0x8C | b'U', Arg::Bytes(bytes)) => {
            let text = std::str::from_utf8(bytes).ok()?;
            Some((Cow::Borrowed(text), op_offset + 2, true))
        }
        // 1-byte opcode + 4-byte length
        (b'X' | b'T', Arg::Bytes(bytes)) => {
            let text = std::str::from_utf8(bytes).ok()?;
            Some((Cow::Borrowed(text), op_offset + 5, true))
        }
        // 1-byte opcode + 8-byte length
        (0x8D, Arg::Bytes(bytes)) => {
            let text = std::str::from_utf8(bytes).ok()?;
            Some((Cow::Borrowed(text), op_offset + 9, true))
        }
        // Protocol 0 UNICODE: raw_unicode_escape line
        (b'V', Arg::Line(bytes)) => {
            let raw = std::str::from_utf8(bytes).ok()?;
            let (decoded, changed) = decode_raw_unicode_escape(raw);
            Some((decoded, op_offset + 1, !changed))
        }
        // Protocol 0 STRING: Python repr-quoted line
        (b'S', Arg::Line(bytes)) => {
            let raw = std::str::from_utf8(bytes).ok()?;
            let (decoded, quote_shift, changed) = decode_python_repr_string(raw)?;
            Some((decoded, op_offset + 1 + quote_shift, !changed))
        }
        _ => None,
    }
}

/// Decode a pickle bytes operand (`BINBYTES`, `SHORT_BINBYTES`, `BINBYTES8`, `BYTEARRAY8`).
fn decode_bytes_operand<'a>(op: &Op<'a>, op_offset: usize) -> Option<(&'a [u8], usize)> {
    match (op.code, op.arg) {
        (b'C', Arg::Bytes(bytes)) => Some((bytes, op_offset + 2)),
        (b'B', Arg::Bytes(bytes)) => Some((bytes, op_offset + 5)),
        (0x8E | 0x96, Arg::Bytes(bytes)) => Some((bytes, op_offset + 9)),
        _ => None,
    }
}

/// Decode Python protocol-0 `UNICODE` (`raw_unicode_escape`) escapes like `\u000a`.
fn decode_raw_unicode_escape(raw: &str) -> (Cow<'_, str>, bool) {
    if !raw.contains('\\') {
        return (Cow::Borrowed(raw), false);
    }
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut changed = false;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'\\')
            && let Some(&next_byte) = bytes.get(i + 1)
        {
            match next_byte {
                b'u' if i + 6 <= bytes.len() => {
                    if let Some(hex) = raw.get(i + 2..i + 6)
                        && let Some(ch) = parse_hex_char(hex)
                    {
                        out.push(ch);
                        i += 6;
                        changed = true;
                        continue;
                    }
                }
                b'U' if i + 10 <= bytes.len() => {
                    if let Some(hex) = raw.get(i + 2..i + 10)
                        && let Some(ch) = parse_hex_char(hex)
                    {
                        out.push(ch);
                        i += 10;
                        changed = true;
                        continue;
                    }
                }
                b'\\' => {
                    out.push('\\');
                    i += 2;
                    changed = true;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(ch) = raw.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    if changed {
        (Cow::Owned(out), true)
    } else {
        (Cow::Borrowed(raw), false)
    }
}

/// Decode a Python protocol-0 `STRING` repr literal (`'...'` or `"..."`).
fn decode_python_repr_string(raw: &str) -> Option<(Cow<'_, str>, usize, bool)> {
    let quote = raw.as_bytes().first().copied()?;
    if !matches!(quote, b'\'' | b'"') || raw.len() < 2 || raw.as_bytes().last() != Some(&quote) {
        return None;
    }
    let inner = raw.get(1..raw.len() - 1)?;
    if !inner.contains('\\') {
        return Some((Cow::Borrowed(inner), 1, false));
    }
    let mut out = String::with_capacity(inner.len());
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'\\')
            && let Some(&next_byte) = bytes.get(i + 1)
        {
            let simple = match next_byte {
                b'n' => Some('\n'),
                b'r' => Some('\r'),
                b't' => Some('\t'),
                b'a' => Some('\x07'),
                b'b' => Some('\x08'),
                b'v' => Some('\x0b'),
                b'f' => Some('\x0c'),
                b'\\' | b'\'' | b'"' => Some(char::from(next_byte)),
                _ => None,
            };
            if let Some(ch) = simple {
                out.push(ch);
                i += 2;
                continue;
            }
            match next_byte {
                // One to three octal digits, of which the low byte counts.
                b'0'..=b'7' => {
                    let digits = bytes.iter().skip(i + 1).take(3);
                    let (mut code, mut len) = (0u32, 0usize);
                    for digit in digits.take_while(|b| matches!(b, b'0'..=b'7')) {
                        code = code * 8 + u32::from(digit - b'0');
                        len += 1;
                    }
                    let [low, ..] = code.to_le_bytes();
                    out.push(char::from(low));
                    i += 1 + len;
                    continue;
                }
                b'x' if i + 4 <= bytes.len() => {
                    if let Some(hex) = inner.get(i + 2..i + 4)
                        && let Some(ch) = parse_hex_char(hex)
                    {
                        out.push(ch);
                        i += 4;
                        continue;
                    }
                }
                _ => {}
            }
        }
        if let Some(ch) = inner.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    Some((Cow::Owned(out), 1, true))
}

/// A decimal line as Python's `int()` reads it: surrounding whitespace and
/// digit-group underscores allowed. With `prefixed`, a `0x`, `0o`, `0b` or
/// C-style leading `0` picks the base, as the C unpickler does for INT.
fn parse_python_int(line: &[u8], prefixed: bool) -> Option<i64> {
    let text = std::str::from_utf8(line).ok()?.trim().replace('_', "");
    let (sign, digits) = match text.strip_prefix('-') {
        Some(digits) => ("-", digits),
        None => ("", text.strip_prefix('+').unwrap_or(&text)),
    };
    let (radix, digits) = match digits.as_bytes() {
        [b'0', b'x' | b'X', ..] if prefixed => (16, digits.get(2..)?),
        [b'0', b'o' | b'O', ..] if prefixed => (8, digits.get(2..)?),
        [b'0', b'b' | b'B', ..] if prefixed => (2, digits.get(2..)?),
        [b'0', _, ..] if prefixed => (8, digits),
        _ => (10, digits),
    };
    i64::from_str_radix(&format!("{sign}{digits}"), radix).ok()
}

/// The value of a LONG1/LONG4 operand: little-endian two's complement of any
/// width. `None` past 64 bits.
fn parse_long(bytes: &[u8]) -> Option<i64> {
    let fill = match bytes.last() {
        Some(high) if high & 0x80 != 0 => 0xFF,
        _ => 0,
    };
    let mut wide = [fill; 8];
    wide.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(i64::from_le_bytes(wide))
}

fn parse_hex_char(hex: &str) -> Option<char> {
    let cp = u32::from_str_radix(hex, 16).ok()?;
    char::from_u32(cp)
}

/// Bounded zlib/deflate/gzip decompression following Python `zlib.decompress` `wbits`.
fn decompress_zlib(data: &[u8], wbits: Option<i64>) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() > MAX_DECODE_OUTPUT {
        return None;
    }
    let cap = MAX_DECODE_OUTPUT as u64;
    let res = match wbits {
        Some(w) if w < 0 => inflate_capped(DeflateDecoder::new(data), cap, OnError::Discard).ok(),
        Some(w) if w >= 32 => inflate_capped(ZlibDecoder::new(data), cap, OnError::Discard)
            .ok()
            .or_else(|| inflate_capped(GzDecoder::new(data), cap, OnError::Discard).ok()),
        Some(w) if w >= 16 => inflate_capped(GzDecoder::new(data), cap, OnError::Discard).ok(),
        _ => inflate_capped(ZlibDecoder::new(data), cap, OnError::Discard).ok(),
    }?;
    (!res.truncated && !res.bytes.is_empty()).then_some(res.bytes)
}

/// Bounded gzip decompression (`gzip.decompress`).
fn decompress_gzip(data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() > MAX_DECODE_OUTPUT {
        return None;
    }
    let res = inflate_capped(
        GzDecoder::new(data),
        MAX_DECODE_OUTPUT as u64,
        OnError::Discard,
    )
    .ok()?;
    (!res.truncated && !res.bytes.is_empty()).then_some(res.bytes)
}

/// Bounded XZ/LZMA decompression (`lzma.decompress`).
fn decompress_xz(data: &[u8]) -> Option<Vec<u8>> {
    if !data.starts_with(b"\xFD7zXZ\x00") || data.len() > MAX_DECODE_OUTPUT {
        return None;
    }
    let res = inflate_capped(xz_decoder(data), MAX_DECODE_OUTPUT as u64, OnError::Discard).ok()?;
    (!res.truncated && !res.bytes.is_empty()).then_some(res.bytes)
}

/// Bounded Base64 decoding (standard or URL-safe, stripping ASCII whitespace).
fn decode_base64_bytes(input: &[u8], urlsafe: bool) -> Option<Vec<u8>> {
    if input.is_empty() || input.len() > MAX_DECODE_OUTPUT * 2 {
        return None;
    }
    let cleaned: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let decoded = if urlsafe {
        base64::engine::general_purpose::URL_SAFE
            .decode(&cleaned)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&cleaned))
            .ok()?
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(&cleaned)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&cleaned))
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&cleaned))
            .ok()?
    };
    (decoded.len() <= MAX_DECODE_OUTPUT).then_some(decoded)
}

/// Bounded hexadecimal decoding (`binascii.unhexlify`, `bytes.fromhex`, `base64.b16decode`).
fn decode_hex_bytes(input: &[u8]) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty()
        || !cleaned.len().is_multiple_of(2)
        || cleaned.len() / 2 > MAX_DECODE_OUTPUT
    {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).ok()?;
        let byte = u8::from_str_radix(s, 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

/// Known stdlib constant strings used in pickle character-indexing gadgets.
fn known_string_constant(module: &str, attr: &str) -> Option<&'static str> {
    if module != "string" {
        return None;
    }
    match attr {
        "ascii_lowercase" => Some("abcdefghijklmnopqrstuvwxyz"),
        "ascii_uppercase" => Some("ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
        "ascii_letters" => Some("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"),
        "digits" => Some("0123456789"),
        "hexdigits" => Some("0123456789abcdefABCDEF"),
        "punctuation" => Some("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"),
        "printable" => Some(
            "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ \t\n\r\x0b\x0c",
        ),
        _ => None,
    }
}

/// Bounded ROT13 helper for `codecs.decode(s, 'rot_13')`.
fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => char::from_u32(u32::from(c) + 13).unwrap_or(c),
            'n'..='z' | 'N'..='Z' => char::from_u32(u32::from(c) - 13).unwrap_or(c),
            _ => c,
        })
        .collect()
}

/// The text a Unicode-string opcode pushes (used by `renpy_pycode_sources`).
fn unicode_operand<'a>(op: &Op<'a>) -> Option<&'a str> {
    match (op.code, op.arg) {
        (0x8C | b'X' | 0x8D, Arg::Bytes(bytes)) | (b'V', Arg::Line(bytes)) => {
            std::str::from_utf8(bytes).ok()
        }
        _ => None,
    }
}

/// GLOBAL's and INST's module and attribute.
fn inline_global<'a>(op: &Op<'a>) -> Option<(&'a str, &'a str)> {
    let Arg::Lines(module, attr) = op.arg else {
        return None;
    };
    Some((
        std::str::from_utf8(module).ok()?,
        std::str::from_utf8(attr).ok()?,
    ))
}

/// How far [`renpy_pycode_sources`] is into one `PyCode` construction.
#[derive(Clone, Copy)]
enum PyCodeWalk<'a> {
    Idle,
    /// GLOBAL (or a memo GET of) `renpy.ast.PyCode`.
    Global,
    /// NEWOBJ or NEWOBJ_EX built the object.
    Constructed,
    /// The state tuple's MARK.
    StateTuple,
    /// The state version, 1.
    Version,
    /// The source string, waiting for BUILD.
    Source(&'a str),
}

/// Recover source stored by Ren'Py's `renpy.ast.PyCode.__getstate__` without
/// constructing the pickled object. The supported shape is a GLOBAL PyCode,
/// NEWOBJ, then a state tuple beginning `(1, source, ...)`, applied by BUILD.
/// Ordinary dialogue strings elsewhere in the pickle are never promoted to
/// executable Python source. Unsupported object layouts simply yield nothing.
pub(crate) fn renpy_pycode_sources(bytes: &[u8]) -> Vec<String> {
    const MAX_SOURCE_BYTES: usize = 1024 * 1024;
    const MAX_SOURCE_COUNT: usize = 100;
    const MAX_WALK_OPCODES: usize = 128;
    let scan = bytes.get(..MAX_BYTES_SCANNED).unwrap_or(bytes);
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut walk = PyCodeWalk::Idle;
    let mut age = 0usize;
    let mut state = WalkState::new(None, None, None);
    while let Ok((decoded, next)) = ops::decode(scan, pos) {
        let op = decoded.code;
        if !matches!(walk, PyCodeWalk::Idle) {
            age += 1;
            if age > MAX_WALK_OPCODES {
                walk = PyCodeWalk::Idle;
            }
        }
        apply_side_effects(&decoded, pos, &mut state);
        // GLOBAL, STACK_GLOBAL and the memo GETs each push one value, so
        // the top is what this opcode resolved.
        let pycode_global = matches!(op, b'c' | 0x93 | b'g' | b'h' | b'j')
            && matches!(
                state.stack.values.last(),
                Some(StackValue::Global(g))
                    if state.stack.text_str(g.module) == "renpy.ast"
                        && state.stack.text_str(g.attr) == "PyCode"
            );
        walk = match walk {
            PyCodeWalk::Idle if pycode_global => {
                age = 0;
                PyCodeWalk::Global
            }
            PyCodeWalk::Global if matches!(op, 0x81 | 0x92) => PyCodeWalk::Constructed,
            PyCodeWalk::Global if !matches!(op, b'q' | b'r' | 0x94 | b')') => PyCodeWalk::Idle,
            PyCodeWalk::Constructed if op == b'(' => PyCodeWalk::StateTuple,
            PyCodeWalk::Constructed if !matches!(op, b'q' | b'r' | 0x94) => PyCodeWalk::Idle,
            PyCodeWalk::StateTuple if matches!(op, b'K' | b'J') && decoded.arg == Arg::Int(1) => {
                PyCodeWalk::Version
            }
            PyCodeWalk::Version => unicode_operand(&decoded)
                .filter(|source| !source.is_empty() && source.len() <= MAX_SOURCE_BYTES)
                .map_or(PyCodeWalk::Idle, PyCodeWalk::Source),
            PyCodeWalk::Source(source) if op == b'b' => {
                if !out.iter().any(|existing| existing == source) {
                    out.push(source.to_owned());
                    if out.len() >= MAX_SOURCE_COUNT {
                        break;
                    }
                }
                PyCodeWalk::Idle
            }
            unchanged => unchanged,
        };
        pos = next;
        if op == b'.' {
            break;
        }
    }
    out
}

/// Evaluate a bounded, inert callable invocation (`REDUCE`, `NEWOBJ`, `BUILD`
/// `__setstate__`, `MethodCaller`, `Partial`).
fn eval_call<'a>(
    func: StackValue<'a>,
    args: &[StackValue<'a>],
    at: usize,
    state: &mut WalkState<'a, '_>,
) -> StackValue<'a> {
    match func {
        StackValue::Global(g) => {
            if !state.stack.resolvable(&[g.module, g.attr]) {
                return StackValue::Other;
            }
            let raw_mod = state.stack.text_str(g.module).to_owned();
            let raw_attr = state.stack.text_str(g.attr).to_owned();
            let (norm_mod, norm_attr) = compat::find_class(state.protocol, &raw_mod, &raw_attr);
            let module = norm_mod.to_owned();
            let attr = norm_attr.to_owned();
            if !state.record_call(&module, &attr, args, at) {
                return StackValue::Other;
            }

            match (module.as_str(), attr.as_str(), args) {
                // `operator.add(str_a, str_b)` -> concatenated string
                ("operator", "add", [StackValue::Text(a), StackValue::Text(b)]) => {
                    let sa = state.stack.text_str(*a);
                    let sb = state.stack.text_str(*b);
                    if sa.len() + sb.len() <= MAX_SYNTH_STRING_LEN {
                        let combined = format!("{sa}{sb}");
                        if let Some(t) = state.stack.intern_owned(a.at(), combined, false) {
                            return StackValue::Text(t);
                        }
                    }
                }
                // `operator.getitem(sys.modules, mod_name)` -> Module
                ("operator", "getitem", [StackValue::Global(cg), StackValue::Text(mod_ref)])
                    if state.stack.text_str(cg.module) == "sys"
                        && state.stack.text_str(cg.attr) == "modules" =>
                {
                    let name = state.stack.text_str(*mod_ref).to_owned();
                    if is_pickle_ident(&name) {
                        state.record_module_name(&name);
                        return StackValue::Module(*mod_ref);
                    }
                }
                // `operator.getitem(seq_or_const, idx)` -> single-char string
                ("operator", "getitem", [container, StackValue::Int(idx)]) => {
                    let source_str: Option<(&str, usize)> = match *container {
                        StackValue::Text(t) => Some((state.stack.text_str(t), t.at())),
                        StackValue::Global(cg) => {
                            let cm = state.stack.text_str(cg.module);
                            let ca = state.stack.text_str(cg.attr);
                            known_string_constant(cm, ca).map(|s| (s, cg.module.at()))
                        }
                        _ => None,
                    };
                    if let Some((s, origin_at)) = source_str
                        && let Ok(len) = i64::try_from(s.chars().count())
                    {
                        let resolved_idx = if *idx < 0 { len + *idx } else { *idx };
                        if let Ok(u) = usize::try_from(resolved_idx)
                            && let Some(ch) = s.chars().nth(u)
                            && let Some(t) =
                                state.stack.intern_owned(origin_at, ch.to_string(), false)
                        {
                            return StackValue::Text(t);
                        }
                    }
                }
                // `builtins.chr(codepoint)` -> 1-char string
                ("builtins" | "__builtin__", "chr", [StackValue::Int(cp)]) => {
                    if let Ok(u) = u32::try_from(*cp)
                        && let Some(ch) = char::from_u32(u)
                        && let Some(t) = state.stack.intern_owned(at, ch.to_string(), false)
                    {
                        return StackValue::Text(t);
                    }
                }
                // `builtins.__import__(mod)` / `importlib.import_module(mod)` -> Module
                ("builtins" | "__builtin__", "__import__", [StackValue::Text(m), ..])
                | ("importlib", "import_module", [StackValue::Text(m), ..]) => {
                    let name = state.stack.text_str(*m).to_owned();
                    if is_pickle_ident(&name) {
                        state.record_module_name(&name);
                        return StackValue::Module(*m);
                    }
                }
                // `builtins.open(path, ...)` / `io.open(path, ...)` -> FileHandle
                ("builtins" | "__builtin__" | "io", "open", [StackValue::Text(path), ..]) => {
                    return StackValue::FileHandle(*path);
                }
                // `builtins.getattr(module_or_global, attr)` -> Global
                (
                    "builtins" | "__builtin__",
                    "getattr",
                    [target_obj, StackValue::Text(attr_ref), ..],
                ) => {
                    let mod_ref = match *target_obj {
                        StackValue::Module(m) => Some(m),
                        StackValue::Global(pg) if state.stack.resolvable(&[pg.module, pg.attr]) => {
                            let combined = format!(
                                "{}.{}",
                                state.stack.text_str(pg.module),
                                state.stack.text_str(pg.attr)
                            );
                            state.stack.intern_owned(pg.module.at(), combined, false)
                        }
                        _ => None,
                    };
                    if let Some(m_ref) = mod_ref
                        && state.stack.resolvable(&[m_ref, *attr_ref])
                    {
                        let mod_name = state.stack.text_str(m_ref).to_owned();
                        let attr_name = state.stack.text_str(*attr_ref).to_owned();
                        if is_pickle_ident(&mod_name) && is_pickle_ident(&attr_name) {
                            if state.stack.admit_global(m_ref, *attr_ref) {
                                state.record_global(&mod_name, &attr_name, at);
                            }
                            return StackValue::Global(GlobalRef {
                                module: m_ref,
                                attr: *attr_ref,
                            });
                        }
                    }
                }
                // `operator.attrgetter(attr)` -> AttrGetter
                ("operator", "attrgetter", [StackValue::Text(a)]) => {
                    return StackValue::AttrGetter(*a);
                }
                // `operator.methodcaller(name, *bound_args)` -> MethodCaller
                ("operator", "methodcaller", [StackValue::Text(name), rest @ ..]) => {
                    if let StackValue::Seq(args_seq) = state.stack.push_seq(rest.to_vec()) {
                        return StackValue::MethodCaller {
                            name: *name,
                            args_seq,
                        };
                    }
                }
                // `functools.partial(global, *bound_args)` -> Partial
                ("functools", "partial", [StackValue::Global(fg), rest @ ..]) => {
                    if let StackValue::Seq(args_seq) = state.stack.push_seq(rest.to_vec()) {
                        return StackValue::Partial {
                            func: *fg,
                            args_seq,
                        };
                    }
                }
                // `zlib.decompress(data[, wbits])` -> Bytes
                ("zlib", "decompress", [data_val, rest @ ..]) => {
                    let wbits = rest.first().and_then(|v| match *v {
                        StackValue::Int(w) => Some(w),
                        _ => None,
                    });
                    if let Some(blob) = state
                        .stack
                        .decode_blob(*data_val, |raw| decompress_zlib(raw, wbits))
                    {
                        return blob;
                    }
                }
                // `gzip.decompress(data)` -> Bytes
                ("gzip", "decompress", [data_val, ..]) => {
                    if let Some(blob) = state.stack.decode_blob(*data_val, decompress_gzip) {
                        return blob;
                    }
                }
                // `lzma.decompress(data)` -> Bytes
                ("lzma", "decompress", [data_val, ..]) => {
                    if let Some(blob) = state.stack.decode_blob(*data_val, decompress_xz) {
                        return blob;
                    }
                }
                // `base64.b64decode` / `urlsafe_b64decode` / `standard_b64decode` / `binascii.a2b_base64`
                (
                    "base64",
                    b_attr @ ("b64decode" | "standard_b64decode" | "urlsafe_b64decode"),
                    [data_val, ..],
                )
                | ("binascii", b_attr @ "a2b_base64", [data_val, ..]) => {
                    let urlsafe = b_attr == "urlsafe_b64decode";
                    if let Some(blob) = state
                        .stack
                        .decode_blob(*data_val, |raw| decode_base64_bytes(raw, urlsafe))
                    {
                        return blob;
                    }
                }
                // `base64.b16decode` / `binascii.unhexlify` / `a2b_hex` / `bytes.fromhex`
                ("base64", "b16decode", [data_val, ..])
                | ("binascii", "unhexlify" | "a2b_hex", [data_val, ..])
                | ("builtins" | "__builtin__", "bytes.fromhex", [data_val, ..]) => {
                    if let Some(blob) = state.stack.decode_blob(*data_val, decode_hex_bytes) {
                        return blob;
                    }
                }
                // `codecs.decode(data, encoding)` -> Text or Bytes
                ("codecs", "decode", [data_val, StackValue::Text(enc), ..]) => {
                    let enc_name = state.stack.text_str(*enc).to_ascii_lowercase();
                    match enc_name.as_str() {
                        "rot_13" | "rot13" => {
                            if let StackValue::Text(s) = *data_val {
                                let raw = state.stack.text_str(s);
                                if raw.len() <= MAX_SYNTH_STRING_LEN {
                                    let decoded = rot13(raw);
                                    if let Some(t) =
                                        state.stack.intern_owned(s.at(), decoded, false)
                                    {
                                        return StackValue::Text(t);
                                    }
                                }
                            }
                        }
                        "base64" | "base64_codec" => {
                            if let Some(blob) = state
                                .stack
                                .decode_blob(*data_val, |raw| decode_base64_bytes(raw, false))
                            {
                                return blob;
                            }
                        }
                        "hex" | "hex_codec" => {
                            if let Some(blob) = state.stack.decode_blob(*data_val, decode_hex_bytes)
                            {
                                return blob;
                            }
                        }
                        "zlib" | "zip" => {
                            if let Some(blob) = state
                                .stack
                                .decode_blob(*data_val, |raw| decompress_zlib(raw, None))
                            {
                                return blob;
                            }
                        }
                        "utf-8" | "utf8" | "utf_8" | "ascii" | "latin-1" | "latin1" => {
                            if let StackValue::Bytes(b) = *data_val
                                && let Ok(s) = std::str::from_utf8(state.stack.bytes_slice(b))
                                && s.len() <= MAX_SYNTH_STRING_LEN
                                && let Some(t) =
                                    state.stack.intern_owned(b.at(), s.to_owned(), false)
                            {
                                return StackValue::Text(t);
                            }
                        }
                        _ => {}
                    }
                }
                // `builtins.bytes.decode(bytes_val)` -> Text
                ("builtins" | "__builtin__", "bytes.decode", [StackValue::Bytes(b), ..]) => {
                    if let Ok(s) = std::str::from_utf8(state.stack.bytes_slice(*b))
                        && s.len() <= MAX_SYNTH_STRING_LEN
                        && let Some(t) = state.stack.intern_owned(b.at(), s.to_owned(), false)
                    {
                        return StackValue::Text(t);
                    }
                }
                _ => {}
            }
            StackValue::Other
        }
        // `operator.attrgetter(attr)(module)` -> Global
        StackValue::AttrGetter(attr_ref) => {
            if let [StackValue::Module(m_ref)] = args
                && state.stack.resolvable(&[*m_ref, attr_ref])
            {
                let mod_name = state.stack.text_str(*m_ref).to_owned();
                let attr_name = state.stack.text_str(attr_ref).to_owned();
                if is_pickle_ident(&mod_name) && is_pickle_ident(&attr_name) {
                    if state.stack.admit_global(*m_ref, attr_ref) {
                        state.record_global(&mod_name, &attr_name, at);
                    }
                    return StackValue::Global(GlobalRef {
                        module: *m_ref,
                        attr: attr_ref,
                    });
                }
            }
            StackValue::Other
        }
        // `operator.methodcaller(name, *bound_args)(obj)`
        StackValue::MethodCaller { name, args_seq } => {
            let bound = state.stack.seq_items(StackValue::Seq(args_seq)).to_vec();
            let work = state.stack.arg_bytes(&bound) + state.stack.arg_bytes(args);
            if !state.stack.resolvable(&[name]) || !state.stack.spend(work) {
                return StackValue::Other;
            }
            let method_name = state.stack.text_str(name).to_owned();
            if let [receiver] = args {
                match *receiver {
                    StackValue::Module(m_ref) if state.stack.resolvable(&[m_ref]) => {
                        let mod_name = state.stack.text_str(m_ref).to_owned();
                        if is_pickle_ident(&mod_name) && is_pickle_ident(&method_name) {
                            if state.stack.admit_global(m_ref, name) {
                                state.record_global(&mod_name, &method_name, at);
                            }
                            let g = GlobalRef {
                                module: m_ref,
                                attr: name,
                            };
                            return eval_call(StackValue::Global(g), &bound, at, state);
                        }
                    }
                    StackValue::Bytes(b) if method_name == "decode" => {
                        if let Ok(s) = std::str::from_utf8(state.stack.bytes_slice(b))
                            && s.len() <= MAX_SYNTH_STRING_LEN
                            && let Some(t) = state.stack.intern_owned(b.at(), s.to_owned(), false)
                        {
                            return StackValue::Text(t);
                        }
                    }
                    StackValue::Text(sep) if method_name == "join" => {
                        if let [seq_val @ StackValue::Seq(_)] = bound.as_slice() {
                            let sep_str = state.stack.text_str(sep);
                            let items = state.stack.seq_items(*seq_val);
                            let mut combined = String::new();
                            let mut ok = !items.is_empty();
                            for (idx, item) in items.iter().enumerate() {
                                let StackValue::Text(part) = *item else {
                                    ok = false;
                                    break;
                                };
                                let part_str = state.stack.text_str(part);
                                if idx > 0 {
                                    combined.push_str(sep_str);
                                }
                                if combined.len() + part_str.len() > MAX_SYNTH_STRING_LEN {
                                    ok = false;
                                    break;
                                }
                                combined.push_str(part_str);
                            }
                            if ok
                                && let Some(t) = state.stack.intern_owned(sep.at(), combined, false)
                            {
                                return StackValue::Text(t);
                            }
                        }
                    }
                    StackValue::FileHandle(path) if is_pickle_ident(&method_name) => {
                        let mut call_args = vec![StackValue::Text(path)];
                        call_args.extend(bound);
                        state.record_call("builtins.open", &method_name, &call_args, at);
                    }
                    StackValue::Global(g)
                        if is_pickle_ident(&method_name)
                            && state.stack.resolvable(&[g.module, g.attr]) =>
                    {
                        let owner = format!(
                            "{}.{}",
                            state.stack.text_str(g.module),
                            state.stack.text_str(g.attr)
                        );
                        state.record_call(&owner, &method_name, &bound, at);
                    }
                    _ => {}
                }
            }
            StackValue::Other
        }
        // `functools.partial(func, *bound_args)(*call_args)`
        StackValue::Partial { func, args_seq } => {
            let mut combined = state.stack.seq_items(StackValue::Seq(args_seq)).to_vec();
            for item in args {
                if combined.len() >= MAX_CONTAINER_ITEMS {
                    break;
                }
                combined.push(*item);
            }
            eval_call(StackValue::Global(func), &combined, at, state)
        }
        _ => StackValue::Other,
    }
}

/// Extract a dict from `BUILD` state (either `dict` directly or `(state, slotstate_dict)`).
fn build_state_dict<'a>(
    stack: &PickleStack<'a>,
    state_val: StackValue<'a>,
) -> Option<StackValue<'a>> {
    match state_val {
        StackValue::Dict(_) => Some(state_val),
        StackValue::Seq(_) => {
            let items = stack.seq_items(state_val);
            items
                .get(1)
                .copied()
                .filter(|v| matches!(v, StackValue::Dict(_)))
                .or_else(|| {
                    items
                        .first()
                        .copied()
                        .filter(|v| matches!(v, StackValue::Dict(_)))
                })
        }
        _ => None,
    }
}

/// Model one opcode's effect on the stack, recording literals, globals, and calls.
/// `i` is the opcode's offset, which names the operands it pushes.
fn apply_side_effects<'a>(op: &Op<'a>, i: usize, state: &mut WalkState<'a, '_>) {
    let index = match op.arg {
        Arg::Int(n) => usize::try_from(n).ok(),
        // A decimal memo index on a text line.
        Arg::Line(line) if matches!(op.code, b'g' | b'p') => {
            parse_python_int(line, false).and_then(|n| usize::try_from(n).ok())
        }
        _ => None,
    };
    match op.code {
        0x80 => {
            // PROTO's operand is one byte, so it always narrows.
            if let Arg::Int(p) = op.arg {
                state.protocol = u8::try_from(p).ok();
            }
        }
        b'c' => {
            let global = inline_global(op);
            if let Some((module, attr)) = global {
                state.record_global(module, attr, i);
                state.stack.values.push(StackValue::Global(GlobalRef {
                    module: TextRef::Borrowed {
                        at: i + 1,
                        text: module,
                        aligned: true,
                    },
                    attr: TextRef::Borrowed {
                        at: i + 1 + module.len() + 1,
                        text: attr,
                        aligned: true,
                    },
                }));
            } else {
                state.stack.values.push(StackValue::Other);
            }
        }
        // All 7 pickle string opcodes: SHORT_BINUNICODE, BINUNICODE,
        // BINUNICODE8, UNICODE, SHORT_BINSTRING, BINSTRING, STRING.
        0x8C | b'X' | 0x8D | b'V' | b'U' | b'T' | b'S' => {
            if let Some((text, data_offset, aligned)) = decode_string_operand(op, i) {
                state.record_literal(&text, data_offset);
                let val = match text {
                    Cow::Borrowed(s) => StackValue::Text(TextRef::Borrowed {
                        at: data_offset,
                        text: s,
                        aligned,
                    }),
                    Cow::Owned(s) => state
                        .stack
                        .intern_operand(data_offset, s, aligned)
                        .map_or(StackValue::Other, StackValue::Text),
                };
                state.stack.values.push(val);
            } else {
                state.stack.values.push(StackValue::Other);
            }
        }
        // Raw byte operands: BINBYTES, SHORT_BINBYTES, BINBYTES8, BYTEARRAY8.
        b'B' | b'C' | 0x8E | 0x96 => {
            let val = decode_bytes_operand(op, i).map_or(StackValue::Other, |(data, at)| {
                StackValue::Bytes(BytesRef::Borrowed { at, data })
            });
            state.stack.values.push(val);
        }
        // Integer / boolean / None literals.
        b'K' | b'M' => {
            if let Arg::Int(n) = op.arg
                && let Ok(v) = i64::try_from(n)
            {
                state.stack.values.push(StackValue::Int(v));
            } else {
                state.stack.values.push(StackValue::Other);
            }
        }
        b'J' => {
            if let Arg::Int(n) = op.arg
                && let Ok(u) = u32::try_from(n)
            {
                state
                    .stack
                    .values
                    .push(StackValue::Int(i64::from(u.cast_signed())));
            } else {
                state.stack.values.push(StackValue::Other);
            }
        }
        b'I' => {
            let val = match op.arg {
                Arg::Line(b"01") => StackValue::Bool(true),
                Arg::Line(b"00") => StackValue::Bool(false),
                Arg::Line(line) => {
                    parse_python_int(line, true).map_or(StackValue::Other, StackValue::Int)
                }
                _ => StackValue::Other,
            };
            state.stack.values.push(val);
        }
        b'L' => {
            let val = match op.arg {
                Arg::Line(line) => {
                    let digits = line.strip_suffix(b"L").unwrap_or(line);
                    parse_python_int(digits, true).map_or(StackValue::Other, StackValue::Int)
                }
                _ => StackValue::Other,
            };
            state.stack.values.push(val);
        }
        0x8A | 0x8B => {
            let val = match op.arg {
                Arg::Bytes(bytes) => parse_long(bytes).map_or(StackValue::Other, StackValue::Int),
                _ => StackValue::Other,
            };
            state.stack.values.push(val);
        }
        0x88 => state.stack.values.push(StackValue::Bool(true)),
        0x89 => state.stack.values.push(StackValue::Bool(false)),
        b'N' => state.stack.values.push(StackValue::NoneVal),
        b'(' => state.stack.values.push(StackValue::Mark),
        b'0' => {
            state.stack.pop();
        }
        b'1' => {
            let _ = state.stack.pop_through_mark(0);
        }
        b'2' => {
            if let Some(&value) = state.stack.values.last() {
                state.stack.values.push(value);
            }
        }
        // PUT, BINPUT, LONG_BINPUT.
        b'p'..=b'r' => {
            if let Some(index) = index {
                state.stack.memo_put(index);
            }
        }
        0x94 => state.stack.memo_put(state.stack.memo.len()),
        b'h' | b'j' | b'g' => {
            let value = index.and_then(|index| state.stack.memo.get(&index).copied());
            state.stack.values.push(value.unwrap_or(StackValue::Other));
        }
        0x93 => {
            let attr = state.stack.pop();
            let module = state.stack.pop();
            let resolved = match (module, attr) {
                (StackValue::Text(module), StackValue::Text(attr)) => {
                    if state.stack.admit_global(module, attr) {
                        let m = state.stack.text_str(module).to_owned();
                        let a = state.stack.text_str(attr).to_owned();
                        state.record_global(&m, &a, i);
                    }
                    StackValue::Global(GlobalRef { module, attr })
                }
                _ => StackValue::Other,
            };
            state.stack.values.push(resolved);
        }
        // Remaining scalars, extension-registry results and out-of-band buffers.
        b'F' | b'G' | 0x82 | 0x83 | 0x84 | 0x97 | b'P' => {
            state.stack.values.push(StackValue::Other)
        }
        // Empty tuples and lists.
        b')' | b']' => {
            let seq = state.stack.push_seq(Vec::new());
            state.stack.values.push(seq);
        }
        // Empty dict.
        b'}' => {
            let dict = state.stack.push_dict();
            state.stack.values.push(dict);
        }
        // Empty set.
        0x8F => state.stack.values.push(StackValue::Other),
        // MARK-delimited tuple and list constructors.
        b't' | b'l' => {
            let items = state.stack.pop_through_mark(MAX_CONTAINER_ITEMS);
            let seq = state.stack.push_seq(items);
            state.stack.values.push(seq);
        }
        // MARK-delimited dict constructor.
        b'd' => {
            let items = state.stack.pop_through_mark(usize::MAX);
            let dict = state.stack.push_dict();
            state.stack.values.push(dict);
            state.stack.extend_top_dict(&items);
        }
        // MARK-delimited frozenset constructor.
        0x91 => {
            let _ = state.stack.pop_through_mark(0);
            state.stack.values.push(StackValue::Other);
        }
        // List APPEND / APPENDS retain the list on the stack.
        b'a' => {
            let item = state.stack.pop();
            state.stack.extend_top_seq(&[item]);
        }
        b'e' => {
            let items = state.stack.pop_through_mark(MAX_CONTAINER_ITEMS);
            state.stack.extend_top_seq(&items);
        }
        // Dict SETITEMS / set ADDITEMS consume through MARK and retain container.
        b'u' => {
            let items = state.stack.pop_through_mark(usize::MAX);
            state.stack.extend_top_dict(&items);
        }
        0x90 => {
            let _ = state.stack.pop_through_mark(0);
        }
        // Dict SETITEM consumes key and value and retains dict.
        b's' => {
            let val = state.stack.pop();
            let key = state.stack.pop();
            state.stack.extend_top_dict(&[key, val]);
        }
        // Fixed-arity tuples.
        0x85 => {
            let a = state.stack.pop();
            let seq = state.stack.push_seq(vec![a]);
            state.stack.values.push(seq);
        }
        0x86 => {
            let b = state.stack.pop();
            let a = state.stack.pop();
            let seq = state.stack.push_seq(vec![a, b]);
            state.stack.values.push(seq);
        }
        0x87 => {
            let c = state.stack.pop();
            let b = state.stack.pop();
            let a = state.stack.pop();
            let seq = state.stack.push_seq(vec![a, b, c]);
            state.stack.values.push(seq);
        }
        // REDUCE: callable(args).
        b'R' => {
            let args_val = state.stack.pop();
            let func = state.stack.pop();
            let args = state.stack.seq_items(args_val).to_vec();
            let result = eval_call(func, &args, i, state);
            state.stack.values.push(result);
        }
        // NEWOBJ: cls.__new__(cls, *args).
        0x81 => {
            let args_val = state.stack.pop();
            let cls = state.stack.pop();
            let args = state.stack.seq_items(args_val).to_vec();
            let result = eval_call(cls, &args, i, state);
            state.stack.values.push(result);
        }
        // NEWOBJ_EX: cls.__new__(cls, *args, **kwargs).
        0x92 => {
            let kwargs = state.stack.pop();
            let args_val = state.stack.pop();
            let cls = state.stack.pop();
            let mut args = state.stack.seq_items(args_val).to_vec();
            if args.is_empty()
                && let Some(kw_args) = state.stack.dict_get(kwargs, "args")
            {
                args.push(kw_args);
            }
            let result = eval_call(cls, &args, i, state);
            state.stack.values.push(result);
        }
        // BUILD: obj.__setstate__(state) or attribute assignment via (None, slotstate).
        b'b' => {
            let state_val = state.stack.pop();
            if let Some(&obj) = state.stack.values.last() {
                if let StackValue::CustomSetState(g) = obj {
                    let _ = eval_call(StackValue::Global(g), &[state_val], i, state);
                } else if let Some(dict) = build_state_dict(&state.stack, state_val)
                    && let Some(StackValue::Global(g)) = state
                        .stack
                        .dict_get(dict, "__setstate__")
                        .or_else(|| state.stack.dict_get(dict, "__reduce__"))
                    && let Some(top) = state.stack.values.last_mut()
                {
                    *top = StackValue::CustomSetState(g);
                }
            }
        }
        b'i' => {
            let args = state.stack.pop_through_mark(MAX_CONTAINER_ITEMS);
            if let Some((module, attr)) = inline_global(op) {
                let (norm_mod, norm_attr) = state.record_global(module, attr, i);
                state.record_call(&norm_mod, &norm_attr, &args, i);
            }
            state.stack.values.push(StackValue::Other);
        }
        b'o' => {
            // The callable, then its arguments.
            let mut items = state.stack.pop_through_mark(MAX_CONTAINER_ITEMS + 1);
            if !items.is_empty() {
                let func = items.remove(0);
                let _ = eval_call(func, &items, i, state);
            }
            state.stack.values.push(StackValue::Other);
        }
        b'Q' => {
            state.stack.pop();
            state.stack.values.push(StackValue::Other);
        }
        // PROTO, FRAME, STOP and READONLY_BUFFER have no modeled stack effect.
        _ => {}
    }
}

#[cfg(test)]
mod tests;
