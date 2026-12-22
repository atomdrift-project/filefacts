//! Tree-sitter symbol collection that emits unified [`Symbol`] facts.
//!
//! [`State`] collects during the shared walk ([`super::visit`]); [`finish`]
//! then pushes, in source order:
//!
//! - one [`Symbol::Call`] per call site,
//! - one [`Symbol::Bind`] per static assignment,
//! - one [`Symbol::Export`] per CommonJS export name (JavaScript/TypeScript),
//! - one [`Symbol::Member`] per unique dotted member-access chain.
//!
//! Numeric tally features are written into the caller's [`Metrics`]
//! map as `ast.*` keys. Counts and depths live there, not on the
//! symbol records.
//!
//! The walker is driven by the [`LangConfig`] passed in: its node-kind and
//! field tables decide what is a call, a member access, a literal or an
//! argument, and its methods resolve each call's callee and argument list. A
//! few grammar quirks the tables cannot express are handled here, keyed on
//! [`Lang`]:
//!
//! - Bash: a command whose name starts with `-` records no call.
//! - Perl: a leaf `function` node and a plain `$scalar` receiver are static
//!   names; a method chosen at run time (`$obj->$m()`) is not.
//! - Rust: a `scoped_identifier` (`a::b`) is already a static path, and a
//!   `&x` argument is shaped as `x`.
//! - Zig: positional arguments are the call's named children after the callee.
//!
//! The node kinds the shape detectors below look for (function definitions,
//! loops, assignments, subscripts) are matched across all grammars at once.

use crate::metric;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

use tree_sitter::{Node, TreeCursor};

use crate::output::{Arg, ArgShape, Metrics, Symbol, Symbols};

use super::decode_string_literal;
use super::langs::{Lang, LangConfig};
use super::visit::{self, NodeIds, Visit};

/// Hard cap on AST recursion depth.
///
/// tree-sitter trees can be arbitrarily deep on generated or adversarial
/// source (thousands of nested brackets, binary expressions, etc.). The
/// walk itself is iterative, but the shape detectors and chain resolution
/// below are bounded by depth, so the walk passes no node below this depth
/// to [`State::visit`]. Real source is rarely more
/// than a few dozen levels deep; anything past this is machine-generated and
/// yields no useful symbols. `ast.max_depth` saturates at this value, which is itself
/// a usable "pathologically nested" signal.
pub(super) const MAX_AST_DEPTH: u32 = 1000;

/// Bytes of member paths a file may record: four per source byte, and at
/// least 1 MiB. Every prefix of a chain is a member of its own, so a chain
/// of `n` links records about `n / 2` copies of itself; real chains are a
/// few links deep and stay far below this, while one hundreds of links deep
/// would otherwise multiply the source a hundredfold. Past the budget no
/// new member is recorded and `ast.members_capped` is set.
fn member_byte_budget(source_len: usize) -> usize {
    source_len.saturating_mul(4).max(1 << 20)
}

/// Walk `root` for this module alone and emit its symbols and metrics. The
/// extraction walk in `super::extract` normally collects the [`State`] along
/// with everything else; this is the path when it did not.
pub(super) fn walk(
    root: Node<'_>,
    source: &str,
    config: &'static LangConfig,
    symbols_out: &mut Symbols,
    metrics: &mut Metrics,
) {
    let mut collectors = visit::Collectors {
        ast: Some(State::default()),
        identifiers: Some(visit::Identifiers::default()),
        ..visit::Collectors::default()
    };
    visit::walk(root, source, config, &mut collectors);
    if let Some(mut state) = collectors.ast {
        if let Some(identifiers) = collectors.identifiers {
            state.add_identifiers(&identifiers.found);
        }
        finish(state, config, symbols_out, metrics);
    }
}

/// Emit what a walk collected into `state`: its symbols, then the `ast.*`
/// metrics.
pub(super) fn finish(
    state: State,
    config: &LangConfig,
    symbols_out: &mut Symbols,
    metrics: &mut Metrics,
) {
    // Drain the per-symbol-kind buffers into the unified Symbols view.
    let call_count = state.calls.len() as u64;
    let member_count = state.members.len() as u64;
    // Classify each call's command-name target (obfuscated vs dynamic) before
    // the buffer is drained into `symbols_out`.
    super::call_target_metrics::emit(&state.calls, config.lang, metrics);
    for c in state.calls {
        symbols_out.push(c);
    }
    // CommonJS members: set on `exports`/`module.exports` directly, or
    // through a local alias of either.
    let mut exports = state.exports;
    if config.lang.is_ecmascript() {
        for bind in &state.binds {
            let Symbol::Bind { target, offset, .. } = bind else {
                continue;
            };
            let member = ["module.exports.", "exports."]
                .iter()
                .find_map(|root| target.strip_prefix(root))
                .or_else(|| {
                    let (root, member) = target.split_once('.')?;
                    state.export_aliases.contains(root).then_some(member)
                });
            if let Some(member) = member
                && !member.is_empty()
                && !member.contains('.')
            {
                exports.entry(member.to_owned()).or_insert(*offset);
            }
        }
    }
    for b in state.binds {
        symbols_out.push(b);
    }
    for (name, offset) in exports {
        symbols_out.push(Symbol::Export {
            name,
            offset: Some(offset),
            ordinal: None,
            forward_to: None,
        });
    }
    for (path, offset) in state.members {
        symbols_out.push(Symbol::Member {
            path,
            offset: Some(offset),
        });
    }
    for (name, offset) in state.identifiers {
        symbols_out.push(Symbol::Identifier {
            name,
            offset: Some(offset),
        });
    }

    if state.members_capped {
        metrics.insert(metric!("ast.members_capped"), 1.0);
        tracing::debug!(
            target: "filefacts::source",
            lang = config.name(),
            members = member_count,
            len = state.member_bytes,
            "member path budget spent; later member paths omitted"
        );
    }
    metrics.insert(metric!("ast.node_count"), state.node_count as f64);
    metrics.insert(metric!("ast.max_depth"), f64::from(state.max_depth));
    // Reaching the recursion cap means the tree (and any member/concat/subscript
    // chain inside it) was truncated — deeper nodes were not analysed. A
    // pathologically deep tree is itself a generated/obfuscated-source signal,
    // so surface it as a metric *and* warn once: an operator seeing a flood of
    // these knows the inputs are hostile-shaped.
    if state.max_depth >= MAX_AST_DEPTH {
        metrics.insert(metric!("ast.depth_capped"), 1.0);
        tracing::warn!(
            lang = config.name(),
            node_count = state.node_count,
            max_depth = state.max_depth,
            cap = MAX_AST_DEPTH,
            "AST walk hit the recursion depth cap; deeper nodes and chains were \
             truncated (generated or adversarial source)",
        );
    }
    metrics.insert(metric!("ast.call_count"), call_count as f64);
    if member_count > 0 {
        metrics.insert(metric!("ast.member_count"), member_count as f64);
    }
    // A concatenation chain of one term is no chain.
    if state.max_string_concat_chain > 1 {
        metrics.insert(
            metric!("ast.max_concat_chain"),
            f64::from(state.max_string_concat_chain),
        );
    }
    // Counts and maxima, each emitted only when nonzero. `ast.sequence_count`
    // follows the node-kind-count convention (cf. `ast.member_count` from
    // `member_expression`).
    for (key, value) in [
        (
            metric!("ast.max_member_depth"),
            state.max_member_chain_depth,
        ),
        (
            metric!("ast.max_array_length"),
            state.max_array_literal_length,
        ),
        (
            metric!("ast.max_numeric_array"),
            state.max_numeric_array_length,
        ),
        (metric!("ast.sequence_count"), state.sequence_expr_count),
        (
            metric!("ast.identity_function_count"),
            state.identity_fn_count,
        ),
        (
            metric!("ast.string_return_function_count"),
            state.string_return_fn_count,
        ),
        (metric!("ast.xor_mod_loop_count"), state.xor_mod_loop_count),
        (
            metric!("ast.max_numeric_sequence"),
            state.max_numeric_sequence_length,
        ),
        (
            metric!("ast.const_return_function_count"),
            state.const_return_fn_count,
        ),
        (metric!("ast.self_compare_count"), state.self_compare_count),
        (
            metric!("ast.infinite_loop_count"),
            state.infinite_loop_count,
        ),
        (
            metric!("ast.this_subscript_count"),
            state.this_subscript_count,
        ),
        (
            metric!("ast.delete_subscript_count"),
            state.delete_subscript_count,
        ),
    ] {
        if value > 0 {
            metrics.insert(key, f64::from(value));
        }
    }

    // Per-operator counts: `ast.op.<name>` (e.g. `ast.op.xor`). Raw integer
    // counts keyed by the canonical operator name; matched O(1) via
    // `type: metrics, field: 'ast.op.xor', min: N`.
    for (op, count) in &state.op_counts {
        metrics.insert(crate::ast_op(op), f64::from(*count));
    }
    // Per-operator density: `ast.op_density.<name>` = count / node_count. A
    // scale-invariant signal that an operator dominates the parse tree
    // (e.g. an obfuscated array packed with `number - number` subtractions),
    // independent of file size — unlike the raw count, which simply grows
    // with the file. Emitted only when there is a node to divide by.
    if state.node_count > 0 {
        let nodes = state.node_count as f64;
        for (op, count) in &state.op_counts {
            metrics.insert(crate::ast_op_density(op), f64::from(*count) / nodes);
        }
    }

    // Scale-invariant companions to the string-return and const-return
    // counts: the fraction of all functions with that shape. A
    // substitution-table decoder is almost entirely single
    // `return "<literal>"` functions, and opaque-padding obfuscation makes
    // most functions parameterless constant returns; a large hand-written
    // module has a handful of each, diluted by many real functions, so the
    // ratio separates them where the raw count cannot.
    for (key, count) in [
        (
            metric!("ast.string_return_function_ratio"),
            state.string_return_fn_count,
        ),
        (
            metric!("ast.const_return_function_ratio"),
            state.const_return_fn_count,
        ),
    ] {
        if state.function_count > 0 && count > 0 {
            metrics.insert(key, f64::from(count) / f64::from(state.function_count));
        }
    }
}

/// Canonical, language-agnostic name for an operator token, or `None` for
/// tokens that aren't meaningful operators (assignment `=`, separators, …).
/// Normalizes per-grammar spellings to one semantic name so density metrics
/// (`ast.op.xor`, `ast.op.sub`, …) are key-safe and consistent across
/// languages — JS `^`, Python `^`, and PowerShell `-bxor` all become `xor`.
/// Compound assignments fold to their base op (`^=` → `xor`).
fn canonical_op(tok: &str) -> Option<&'static str> {
    Some(match tok {
        // bitwise
        "^" | "^=" | "-bxor" => "xor",
        "&" | "&=" | "-band" => "band",
        "|" | "|=" | "-bor" => "bor",
        "~" | "-bnot" => "bnot",
        "<<" | "<<=" | "-shl" => "shl",
        ">>" | ">>=" | "-shr" => "shr",
        ">>>" | ">>>=" => "ushr",
        // arithmetic
        "+" | "+=" => "add",
        "-" | "-=" => "sub",
        "*" | "*=" => "mul",
        "/" | "/=" => "div",
        "%" | "%=" | "-mod" => "mod",
        "**" | "**=" => "pow",
        "//" | "//=" => "floordiv",
        // comparison
        "==" | "===" | "-eq" => "eq",
        "!=" | "!==" | "<>" | "-ne" => "ne",
        "<" | "-lt" => "lt",
        ">" | "-gt" => "gt",
        "<=" | "-le" => "le",
        ">=" | "-ge" => "ge",
        // logical
        "&&" | "and" | "-and" => "land",
        "||" | "or" | "-or" => "lor",
        "!" | "not" | "-not" => "lnot",
        // string / collection
        "." | ".=" => "concat", // PHP string concatenation
        "-join" => "join",
        "-split" => "split",
        "-match" => "match",
        "-replace" => "replace",
        "??" | "??=" => "coalesce",
        _ => return None,
    })
}

/// True when `node`'s subtree (within `depth` levels) contains a `%` (modulo)
/// operator — used to recognize the rolling-XOR decode shape `a[i] ^ b[i % n]`
/// when called on the enclosing `^` binary node. Bounded depth keeps it O(1)
/// amortized over the walk.
fn subtree_has_mod(node: Node<'_>, source: &str, depth: u32) -> bool {
    if depth == 0 {
        return false;
    }
    if let Some(op) = node.child_by_field_name("operator")
        && let Ok(t) = op.utf8_text(source.as_bytes())
        && canonical_op(t) == Some("mod")
    {
        return true;
    }
    let mut cur = node.walk();
    node.named_children(&mut cur)
        .any(|child| subtree_has_mod(child, source, depth - 1))
}

/// The only kinds [`is_infinite_loop`] can accept.
pub(super) const INFINITE_LOOP_KINDS: &[&str] = &[
    "for_statement",
    "while_statement",
    "while",
    "while_modifier",
    "do_statement",
];

/// True when `node` is a function whose entire body is `return <ident>` and
/// `<ident>` names one of the function's own parameters — the identity-proxy
/// obfuscation shape (`function(x){ return x }`, `lambda x: x`). The
/// param↔return backreference is why a regex can't express this.
fn is_identity_function(node: Node<'_>, source: &str) -> bool {
    let bytes = source.as_bytes();
    // Collect parameter identifier names.
    let Some(params) = node.child_by_field_name("parameters") else {
        return false;
    };
    let mut pcur = params.walk();
    let param_names: Vec<&str> = params
        .named_children(&mut pcur)
        .filter_map(|p| {
            let id = if p.kind() == "identifier" {
                p
            } else {
                p.named_child(0)?
            };
            id.utf8_text(bytes)
                .ok()
                .filter(|_| id.kind() == "identifier")
        })
        .collect();
    if param_names.is_empty() {
        return false;
    }
    // The body must be (or wrap) a single `return <identifier>`.
    let Some(body) = node.child_by_field_name("body") else {
        return false;
    };
    let returned = returned_identifier(body, bytes);
    returned.is_some_and(|r| param_names.contains(&r))
}

/// The argument node of a block body's lone `return <expr>`, if the block
/// holds exactly one non-comment statement and it is a `return` carrying an
/// argument. `None` otherwise. Comments don't count toward the statement total,
/// so a documented one-liner still qualifies. This single-return shape is what
/// the obfuscation-decoder detectors below all key on.
fn sole_return_argument(body: Node<'_>) -> Option<Node<'_>> {
    // Exactly one non-comment statement, and it must be a `return` carrying an
    // argument — a second statement, zero statements, or a non-return all
    // disqualify (the second `next()` short-circuits multi-statement bodies).
    let mut cur = body.walk();
    let mut stmts = body
        .named_children(&mut cur)
        .filter(|c| c.kind() != "comment");
    let stmt = stmts.next()?;
    if stmts.next().is_some() || stmt.kind() != "return_statement" {
        return None;
    }
    let mut rcur = stmt.walk();
    stmt.named_children(&mut rcur).next()
}

/// The single identifier returned by a function body, if the body is exactly
/// one `return <identifier>` (JS `{ return x }` / arrow `x` / Python `return x`).
fn returned_identifier<'a>(body: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    // Arrow-function expression body: the body *is* the identifier.
    if body.kind() == "identifier" {
        return body.utf8_text(bytes).ok();
    }
    // Block body: a lone `return <identifier>`.
    let arg = sole_return_argument(body)?;
    if arg.kind() == "identifier" {
        arg.utf8_text(bytes).ok()
    } else {
        None
    }
}

/// True when `node` is a function whose entire body is a single
/// `return <string-literal>` (or an arrow whose expression body is a string).
/// The substitution-table obfuscation shape — decoder functions that just
/// return a fixed string — replaces tree-sitter `(function_declaration body:
/// (statement_block (return_statement (string))))` queries.
fn is_string_return_function(node: Node<'_>) -> bool {
    let Some(body) = node.child_by_field_name("body") else {
        return false;
    };
    // Arrow expression body: the body *is* the string.
    if is_static_string_literal(body) {
        return true;
    }
    // Block body: a lone `return <string-literal>`.
    sole_return_argument(body).is_some_and(is_static_string_literal)
}

/// A function that returns a **static** string literal is the substitution-table
/// obfuscation shape. An interpolated template (`` `https://…${id}` ``) is a
/// *computed* value — a URL builder, not a decoder table entry — so a template
/// carrying any `${…}` substitution does not count.
fn is_static_string_literal(node: Node<'_>) -> bool {
    match node.kind() {
        "string" | "raw_string" => true,
        "template_string" | "template_literal" => {
            let mut cur = node.walk();
            !node
                .named_children(&mut cur)
                .any(|c| c.kind() == "template_substitution")
        }
        _ => false,
    }
}

/// A single literal value or bare identifier — the only things a
/// constant-return padding helper hands back.
fn is_literal_or_identifier(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "number"
            | "integer"
            | "float"
            | "string"
            | "raw_string"
            | "true"
            | "false"
            | "null"
            | "True"
            | "False"
            | "None"
            | "none"
            | "nil"
            | "identifier"
    )
}

/// True when `node` is a **parameterless** function whose entire body is a
/// single `return <literal-or-identifier>` (or an arrow whose expression body
/// is such). The dead-code / opaque padding shape — many of these in one file
/// dilute static and ML analysis. Parameterless distinguishes it from an
/// identity proxy (`function(x){ return x }`).
fn is_const_return_function(node: Node<'_>) -> bool {
    // Parameterless: a `parameters`/`formal_parameters` node with no named
    // children. Python's `lambda: 0` has no parameter list at all, while a
    // JS `x => 0` keeps its lone parameter under `parameter` instead.
    let parameterless = match node.child_by_field_name("parameters") {
        Some(params) => params.named_child_count() == 0,
        None => node.kind() == "lambda",
    };
    if !parameterless {
        return false;
    }
    let Some(body) = node.child_by_field_name("body") else {
        return false;
    };
    // Arrow expression body: the body *is* the literal/identifier.
    if is_literal_or_identifier(body) {
        return true;
    }
    // Block body: a lone `return <literal/identifier>`.
    sole_return_argument(body).is_some_and(is_literal_or_identifier)
}

/// True when `node` is a loop with a literally-true condition: `while true`,
/// `while (1)`, `while (!![])`, or a C-style `for (;;)`. Recognized across
/// grammars by inspecting the condition text (parens/whitespace stripped) — a
/// node-scoped check, so a bare `while true` in prose or a comment never fires.
fn is_infinite_loop(node: Node<'_>, source: &str) -> bool {
    let kind = node.kind();
    let bytes = source.as_bytes();
    // C-style `for (;;)`: a for_statement with neither condition nor update.
    if kind == "for_statement"
        && node.child_by_field_name("condition").is_none()
        && node.child_by_field_name("initializer").is_none()
        && node.child_by_field_name("update").is_none()
    {
        // Only C-style fors have these fields; for-in/for-of lack them too, so
        // require the literal `for (;;)`/`for(;;)` spelling to avoid those.
        return node.utf8_text(bytes).is_ok_and(|t| {
            t.chars()
                .take(12)
                .filter(|c| !c.is_whitespace())
                .take(7)
                .eq("for(;;)".chars())
        });
    }
    if !matches!(
        kind,
        "while_statement" | "while" | "while_modifier" | "do_statement"
    ) {
        return false;
    }
    let cond = node
        .child_by_field_name("condition")
        .or_else(|| node.named_child(0));
    let Some(cond) = cond else { return false };
    let Ok(text) = cond.utf8_text(bytes) else {
        return false;
    };
    // Strip whitespace and one layer of wrapping parens.
    let mut t = text.trim();
    while let Some(inner) = t.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        t = inner.trim();
    }
    matches!(t, "true" | "True" | "1" | "!![]" | "!0" | "1==1" | "1===1")
}

/// What one walk collects for [`finish`].
#[derive(Default)]
pub(super) struct State {
    calls: Vec<Symbol>,
    binds: Vec<Symbol>,
    /// CommonJS export names, each with the offset of its first assignment:
    /// members set on `exports`, `module.exports`, or a local alias of either,
    /// and the keys of an object literal assigned to `module.exports`.
    exports: BTreeMap<String, u64>,
    /// Locals bound to the CommonJS export object (`var es = exports`,
    /// `module.exports = api`), so `es.flatmap = …` reads as the export it is.
    export_aliases: HashSet<String>,
    members: BTreeMap<String, u64>,
    /// Bytes of the paths in `members`; see [`member_byte_budget`].
    member_bytes: usize,
    /// A member was left out because `member_bytes` reached its budget.
    members_capped: bool,
    /// Ids of member/subscript nodes inside a chain whose outermost node
    /// already recorded their paths; the walk skips each as it passes.
    resolved_links: HashSet<usize>,
    /// Every chain resolved so far, so the calls and members inside one are
    /// resolved from it rather than by walking the chain again.
    spines: Vec<Spine>,
    /// Node id → its spine in `spines` and joint index, for every joint
    /// whose [`Fate`] is known.
    joints: HashMap<usize, (usize, usize)>,
    /// Leaf identifier names, each with its first byte offset: variable
    /// references, parameter names, type names, call targets and so on, so
    /// naming-pattern rules (`c2_server`, `BackdoorListener`, `xmrig`) can
    /// match `type: name, kind: identifier`. Filled from the shared walk's
    /// [`visit::Identifiers`].
    identifiers: BTreeMap<String, u64>,
    /// Per-operator occurrence counts keyed by canonical name (`xor` → 12,
    /// `mod` → 3, …), tallied during the single existing walk. Emitted as
    /// `ast.op.<name>` metrics so density rules match O(1) via `type: metrics`
    /// with no per-occurrence facts — the lowest-overhead operator-density form.
    op_counts: BTreeMap<&'static str, u32>,
    node_count: u64,
    max_depth: u32,
    max_member_chain_depth: u32,
    max_string_concat_chain: u32,
    max_array_literal_length: u32,
    /// Max length of an all-numeric-literal array
    /// (`ast.max_numeric_array`).
    max_numeric_array_length: u32,
    /// Count of statement-level comma sequences (`a, b, c;`) — a density
    /// signal for comma-sequence obfuscation (`ast.sequence_expression_count`).
    sequence_expr_count: u32,
    /// Count of identity-proxy functions (`function(x){ return x }`) — the
    /// backreference (return == param) can't be expressed in a regex, so the
    /// walker checks it here and exposes only the count
    /// (`ast.identity_function_count`).
    identity_fn_count: u32,
    /// Count of functions whose entire body is `return <string-literal>` —
    /// the substitution-table obfuscation shape (`ast.string_return_function_count`).
    string_return_fn_count: u32,
    /// Count of `^` expressions whose operand subtree contains a `%` — the
    /// rolling-XOR decode shape `data[i] ^ key[i % n]` (`ast.xor_mod_loop_count`).
    xor_mod_loop_count: u32,
    /// Max count of numeric literals in a comma `sequence_expression`
    /// (`(1, 2, 3)`) — comma-constant obfuscation
    /// (`ast.max_numeric_sequence`).
    max_numeric_sequence_length: u32,
    /// Count of parameterless functions whose body is a single
    /// `return <literal>` — dead-code / opaque padding helpers
    /// (`ast.const_return_function_count`).
    const_return_fn_count: u32,
    /// Count of all function-definition nodes (declarations, expressions,
    /// arrows, methods, lambdas) — the denominator for the const-return /
    /// string-return *ratio* metrics. A raw count of decoder/padding helpers
    /// grows with file size; the obfuscation signal is the *fraction* of a
    /// file's functions that take that shape, so density beats count.
    function_count: u32,
    /// Count of binary expressions whose left and right operands are textually
    /// identical (`5 - 5`, `x === x`) — the useless-arithmetic / opaque-predicate
    /// shape (`#eq? @left @right`, a backreference no regex expresses). Excludes
    /// `!=`/`!==`/`<>` since `x !== x` is the legitimate NaN test
    /// (`ast.self_compare_count`).
    self_compare_count: u32,
    /// Count of loops with a literally-true condition (`while true`,
    /// `while (1)`, `for (;;)`) — infinite-loop obfuscation/rotators, matched
    /// on the loop node so it never fires on prose (`ast.infinite_loop_count`).
    infinite_loop_count: u32,
    /// Count of JavaScript/TypeScript computed accesses on `this`
    /// (`this[k]`, `this?.[k]`) -- read from the tree, so code quoted in a
    /// string or comment never counts (`ast.this_subscript_count`).
    this_subscript_count: u32,
    /// Count of JavaScript/TypeScript `delete` of a computed property
    /// (`delete o[k]`), comments between the tokens included
    /// (`ast.delete_subscript_count`).
    delete_subscript_count: u32,
}

impl State {
    /// Record the leaf identifiers a walk found, in source order.
    pub(super) fn add_identifiers(&mut self, found: &[(&str, usize)]) {
        for &(name, offset) in found {
            // Most names repeat; copy only the first sighting.
            if !self.identifiers.contains_key(name) {
                self.identifiers.insert(name.to_owned(), offset as u64);
            }
        }
    }

    /// Record `visit`'s node. The walk passes every node down to
    /// [`MAX_AST_DEPTH`] in pre-order, left to right; a node at the cap only
    /// counts, and nothing below it is passed.
    pub(super) fn visit<'t>(
        &mut self,
        visit: &Visit<'t>,
        source: &str,
        config: &LangConfig,
        ids: &NodeIds,
        scratch: &mut TreeCursor<'t>,
    ) {
        let node = visit.node;
        let kind = visit.kind_id;
        let depth = visit.depth;
        self.node_count += 1;
        if depth > self.max_depth {
            self.max_depth = depth;
        }
        // Stop before a pathologically deep tree overflows the stack.
        if depth >= MAX_AST_DEPTH {
            return;
        }

        // A member chain resolves once, at its outermost node, which also
        // records every static prefix on its receiver side (`a.b` of
        // `a.b.c`). The walk still descends through the chain for the calls
        // and literals inside it, but does not resolve those prefixes again.
        // Subscript-with-string-index (`obj["constructor"]`) folds into the
        // same path, so a JS sandbox-escape pattern like
        // `obj["constructor"]["constructor"]("...")` lands as a member chain
        // instead of dropping out as a dynamic access.
        if ids.member_or_subscript.contains(kind) {
            if !self.resolved_links.remove(&node.id()) {
                self.record_member_chain(node, source, config, depth);
            }
            if config.lang.is_ecmascript()
                && node.kind() == "subscript_expression"
                && node
                    .child_by_field_name("object")
                    .is_some_and(|object| object.kind() == "this")
            {
                self.this_subscript_count += 1;
            }
        }

        if ids.call.contains(kind) {
            self.record_call(node, source, config, scratch);
        }

        if ids.assignment.contains(kind) {
            self.record_assignment(node, source, config);
        }

        if ids.array.contains(kind) {
            let len = u32::try_from(node.named_child_count()).unwrap_or(u32::MAX);
            if len > self.max_array_literal_length {
                self.max_array_literal_length = len;
            }
            // Numeric-array length: arrays whose elements are *all* numeric
            // literals — the byte-packing obfuscation shape (`[112,97,121,...]`),
            // distinct from a generic long array of mixed/string data. Lets
            // `ast.max_numeric_array` keeps that specificity that a plain
            // array-length metric would lose.
            if len >= 2 {
                let all_numeric = node
                    .named_children(scratch)
                    .all(|c| ids.number.contains(c.kind_id()));
                if all_numeric && len > self.max_numeric_array_length {
                    self.max_numeric_array_length = len;
                }
            }
        }

        // Operator density: tally the `operator` token of any node that has
        // one (binary expressions, augmented assignments, unary ops across all
        // grammars), normalized to a canonical semantic name (`^` → `xor`,
        // PowerShell `-bxor` → `xor`, …). Counted inline in this single walk
        // and emitted as `ast.op.<name>` metrics — language-agnostic, key-safe,
        // O(1) to match, no per-occurrence facts.
        let op_node = ids
            .operator_field
            .and_then(|field| node.child_by_field_id(field));
        if let Some(op_node) = op_node
            && let Ok(op) = op_node.utf8_text(source.as_bytes())
        {
            if op == "delete"
                && config.lang.is_ecmascript()
                && node
                    .child_by_field_name("argument")
                    .is_some_and(|argument| argument.kind() == "subscript_expression")
            {
                self.delete_subscript_count += 1;
            }
            if let Some(name) = canonical_op(op) {
                *self.op_counts.entry(name).or_insert(0) += 1;
                // Rolling-XOR decode shape: an `^` whose operand subtree
                // contains a `%` (cyclic key index, `data[i] ^ key[i % n]`).
                // Recognized across JS / Python / Go without a per-language
                // query; emitted as `ast.xor_mod_loop_count`.
                if name == "xor" && subtree_has_mod(node, source, 6) {
                    self.xor_mod_loop_count += 1;
                }
            }
            // Self-compare: identical left/right operands (`5 - 5`,
            // `x === x`) — useless arithmetic / opaque predicate. Skip the
            // NaN idiom `x !== x` (`ne` maps inequality ops to one name).
            if !matches!(op, "!=" | "!==" | "<>") {
                let field = |id: Option<u16>| id.and_then(|id| node.child_by_field_id(id));
                if let (Some(l), Some(r)) = (field(ids.left_field), field(ids.right_field))
                    && let (Ok(lt), Ok(rt)) = (
                        l.utf8_text(source.as_bytes()),
                        r.utf8_text(source.as_bytes()),
                    )
                    && lt == rt
                    && !lt.is_empty()
                {
                    self.self_compare_count += 1;
                }
            }
        }

        // Statement-level comma sequences (`a, b, c;`) — density signal for
        // comma-sequence obfuscation.
        if ids.sequence.contains(kind) {
            self.sequence_expr_count += 1;
            // All-numeric comma sequence (`(1, 2, 3, …)`) — comma-constant
            // obfuscation. Mirror the numeric-array shape: count the numeric
            // members when every member is a numeric literal.
            let mut members = 0usize;
            let mut all_numeric = true;
            for member in node.named_children(scratch) {
                members += 1;
                all_numeric &= ids.number.contains(member.kind_id());
            }
            if members >= 2 && all_numeric {
                let len = u32::try_from(members).unwrap_or(u32::MAX);
                if len > self.max_numeric_sequence_length {
                    self.max_numeric_sequence_length = len;
                }
            }
        }

        if visit.named && ids.function.contains(kind) {
            // Tally every function-definition node so the const/string-return
            // shapes can be reported as a fraction of all functions, not a raw
            // count that simply grows with the file.
            self.function_count += 1;

            // Identity-proxy functions (`function(x){ return x }`): the return
            // must reference the *same* identifier as a parameter — a
            // backreference no regex can express, so check it here.
            if is_identity_function(node, source) {
                self.identity_fn_count += 1;
            }

            // String-return functions (`function(){ return "..." }`): a
            // function whose entire body is a single `return <string-literal>`.
            // Many of these in one file is the substitution-table obfuscation
            // shape (decoder functions that just hand back a fixed string).
            if is_string_return_function(node) {
                self.string_return_fn_count += 1;
            }

            // Constant-return padding functions (`function(){ return 0 }` /
            // `function(){ return "x" }` with no parameters): dead-code/opaque
            // padding. Parameterless distinguishes it from an identity proxy.
            if is_const_return_function(node) {
                self.const_return_fn_count += 1;
            }
        }

        // Infinite loops with a literally-true condition (`while true`,
        // `while (1)`, `for (;;)`). Node-scoped so a bare `while true` in prose
        // or a comment never matches.
        if ids.infinite_loop_candidate.contains(kind) && is_infinite_loop(node, source) {
            self.infinite_loop_count += 1;
        }

        // String concatenation chains: `a + b + c + ...` builds
        // left-leaning nested binary expressions in every grammar we
        // support. Measure the chain length once, at the *outermost* node
        // (the one whose parent isn't also a binary expression); the walk
        // still visits the inner links, which are not roots.
        if ids.binary_op.contains(kind)
            && op_node.is_some_and(|op| op.kind() == "+")
            && !visit
                .parent_kind_id
                .is_some_and(|parent| ids.binary_op.contains(parent))
        {
            let len = string_concat_chain_length(node, config);
            if len > self.max_string_concat_chain {
                self.max_string_concat_chain = len;
            }
        }
    }

    /// The spine holding `node` and its joint index there, resolving the
    /// chain rooted at `node` unless an earlier chain already settled it.
    fn spine(&mut self, node: Node<'_>, source: &str, config: &LangConfig) -> (usize, usize) {
        if let Some(&(spine, joint)) = self.joints.get(&node.id()) {
            return (spine, joint);
        }
        let spine = Spine::new(node, source, config, SPINE_DEPTH);
        let index = self.spines.len();
        for (joint, j) in spine.joints.iter().enumerate() {
            if !matches!(j.fate, Fate::Unknown) {
                self.joints.insert(j.id, (index, joint));
            }
        }
        self.spines.push(spine);
        (index, 0)
    }

    /// [`static_dotted_chain`] through the spines already resolved.
    fn static_path(&mut self, node: Node<'_>, source: &str, config: &LangConfig) -> Option<String> {
        let (spine, joint) = self.spine(node, source, config);
        self.spines.get(spine)?.path(joint).map(str::to_string)
    }

    /// Record the static path of the chain rooted at `node`, at walk depth
    /// `depth`, and of each member/subscript prefix inside it.
    fn record_member_chain(
        &mut self,
        node: Node<'_>,
        source: &str,
        config: &LangConfig,
        depth: u32,
    ) {
        let (spine, first) = self.spine(node, source, config);
        let Some(spine) = self.spines.get(spine) else {
            return;
        };
        let Some(path) = spine.path(first) else {
            return;
        };
        // Every prefix has fewer links than the full path.
        let depth_n = u32::try_from(path.matches('.').count()).unwrap_or(u32::MAX) + 1;
        if depth_n > self.max_member_chain_depth {
            self.max_member_chain_depth = depth_n;
        }
        for (level, link) in spine.joints.iter().skip(first).enumerate() {
            let Some(len) = link.member_len else {
                continue;
            };
            let level = u32::try_from(level).unwrap_or(u32::MAX);
            // The walk never reaches a link past the depth cap, so it gets no
            // member of its own.
            if depth.saturating_add(level) >= MAX_AST_DEPTH {
                continue;
            }
            if level > 0 {
                self.resolved_links.insert(link.id);
            }
            if self.members_capped {
                continue;
            }
            // A path seen more than once keeps its first offset in source
            // order, whichever chain reached it first.
            let Some(prefix) = spine.path.get(..len) else {
                continue;
            };
            match self.members.get_mut(prefix) {
                Some(offset) => *offset = (*offset).min(link.offset),
                None if self.member_bytes.saturating_add(prefix.len())
                    > member_byte_budget(source.len()) =>
                {
                    self.members_capped = true;
                }
                None => {
                    self.member_bytes += prefix.len();
                    self.members.insert(prefix.to_string(), link.offset);
                }
            }
        }
    }

    /// `scratch` iterates the arguments, so no cursor is allocated per call.
    fn record_call<'t>(
        &mut self,
        node: Node<'t>,
        source: &str,
        config: &LangConfig,
        scratch: &mut TreeCursor<'t>,
    ) {
        if config.lang == Lang::Kotlin
            && let Some(parent) = node.parent()
            && parent.kind() == "call_expression"
            && config.call_head(parent).id() == node.id()
        {
            // The outer trailing-lambda call records these arguments once.
            return;
        }
        if !config.is_call(node) {
            return;
        }
        // A quoted word continued without a separator remains one shell word.
        // tree-sitter-bash can report the next quoted fragment as a command
        // when the word is an assignment value, creating a spurious call.
        let callee = config.callee(node).or_else(|| node.named_child(0));
        if config.lang == Lang::Bash
            && let Some(callee) = callee
            && let Some(prefix) = source.as_bytes().get(..callee.start_byte())
            && (prefix.ends_with(b"'\\\n") || prefix.ends_with(b"\"\\\n"))
            && follows_quoted_word(callee)
        {
            return;
        }

        // Ruby stores the receiver beside the method name, rather than inside
        // the callee field. Preserve it: logger.system is not Kernel.system,
        // and a dynamically selected receiver must not become bare `system`.
        let target = if config.lang == Lang::Ruby && node.child_by_field_name("receiver").is_some()
        {
            self.static_path(node, source, config)
        } else {
            callee.and_then(|c| self.static_path(c, source, config))
        };
        // A Bash "command" whose name starts with `-` is an option word, not a
        // program, so it records no call.
        if config.lang == Lang::Bash && target.as_deref().is_some_and(|t| t.starts_with('-')) {
            return;
        }

        let mut args: Vec<Arg> = config
            .arguments(node)
            .into_iter()
            .map(|arg| build_arg(arg, source, config))
            .collect();
        if config.lang == Lang::Kotlin {
            // A trailing lambda is an additional argument owned by this call,
            // not the value_arguments of a nested call in the lambda body.
            for child in node.named_children(scratch) {
                if child.kind() == "annotated_lambda" {
                    args.push(Arg::Function);
                }
            }
        }

        self.calls.push(Symbol::Call {
            target,
            args,
            offset: Some(node.start_byte() as u64),
        });
    }

    fn record_assignment(&mut self, node: Node<'_>, source: &str, config: &LangConfig) {
        let Some(target_node) = assignment_target(node) else {
            return;
        };
        let Some(value_node) = assignment_value(node) else {
            return;
        };
        let Some(target) = self.static_path(target_node, source, config) else {
            return;
        };
        let offset = target_node.start_byte() as u64;
        if config.lang.is_ecmascript() {
            self.record_commonjs_export(&target, value_node, source, offset);
        }
        self.binds.push(Symbol::Bind {
            target,
            shape: arg_shape(value_node, config),
            offset,
        });
    }

    /// Record what a JS/TS assignment says about the CommonJS export object:
    /// a local that aliases it (`var es = exports`, `module.exports = api`),
    /// or the keys of an object literal assigned to it. Members set on it
    /// (`es.flatmap = …`) are read from the binds once the whole file is
    /// seen, so an alias bound after its members (`api.x = …; module.exports
    /// = api`) still counts.
    fn record_commonjs_export(&mut self, target: &str, value: Node<'_>, source: &str, offset: u64) {
        if !target.contains('.') && binds_export_object(value, source) {
            self.export_aliases.insert(target.to_owned());
        } else if is_export_object(target) {
            match value.kind() {
                "identifier" => {
                    if let Some(local) = source.get(value.byte_range()) {
                        self.export_aliases.insert(local.to_owned());
                    }
                }
                "object" => {
                    for name in object_keys(value, source) {
                        self.exports.entry(name).or_insert(offset);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Whether `path` names the CommonJS export object itself.
fn is_export_object(path: &str) -> bool {
    matches!(path, "exports" | "module.exports")
}

/// Whether an assigned value is the CommonJS export object: `exports`,
/// `module.exports`, or a chained assignment that sets one of them
/// (`module.exports = {…}` in `var es = module.exports = {…}`).
fn binds_export_object(mut value: Node<'_>, source: &str) -> bool {
    let text = |node: Node<'_>| source.get(node.byte_range()).unwrap_or_default();
    loop {
        if is_export_object(text(value)) {
            return true;
        }
        if value.kind() != "assignment_expression" {
            return false;
        }
        let (Some(left), Some(right)) = (assignment_target(value), assignment_value(value)) else {
            return false;
        };
        if is_export_object(text(left)) {
            return true;
        }
        value = right;
    }
}

/// The static keys of a JS object literal: `a` and `b` of `{ a, b: c,
/// 'd': e }`, and named methods. Computed keys and spreads have no static
/// name.
fn object_keys(object: Node<'_>, source: &str) -> Vec<String> {
    let mut cursor = object.walk();
    object
        .named_children(&mut cursor)
        .filter_map(|entry| match entry.kind() {
            "shorthand_property_identifier" => Some(entry),
            "pair" => entry.child_by_field_name("key"),
            "method_definition" => entry.child_by_field_name("name"),
            _ => None,
        })
        .filter_map(|key| {
            let text = source.get(key.byte_range())?;
            match key.kind() {
                "property_identifier" | "shorthand_property_identifier" | "identifier" => {
                    Some(text.to_owned())
                }
                "string" => Some(text.trim_matches(['"', '\'']).to_owned()),
                _ => None,
            }
        })
        .filter(|name| !name.is_empty())
        .collect()
}

fn arg_shape(node: Node<'_>, config: &LangConfig) -> ArgShape {
    let k = node.kind();
    // Ruby and Kotlin share node kinds between literal and interpolated
    // strings. Real grammar interpolation must not become a fixed command;
    // escaped markers and Ruby single-quoted #{...} remain literals.
    if matches!(config.lang, Lang::Ruby | Lang::Kotlin) && config.string_kinds.contains(&k) {
        let mut cursor = node.walk();
        if node
            .named_children(&mut cursor)
            .any(|child| child.kind() == "interpolation")
        {
            return ArgShape::Template;
        }
    }
    if config.string_kinds.contains(&k) {
        ArgShape::String
    } else if config.number_kinds.contains(&k) {
        ArgShape::Number
    } else if config.bool_kinds.contains(&k) {
        ArgShape::Bool
    } else if config.null_kinds.contains(&k) {
        ArgShape::Null
    } else if config.identifier_kinds.contains(&k) {
        ArgShape::Identifier
    } else if config.object_kinds.contains(&k) {
        ArgShape::Object
    } else if config.array_kinds.contains(&k) {
        ArgShape::Array
    } else if config.function_kinds.contains(&k) {
        ArgShape::Function
    } else if config.template_kinds.contains(&k) {
        ArgShape::Template
    } else if config.call_kinds.contains(&k) {
        ArgShape::Call
    } else {
        ArgShape::Expression
    }
}

/// Whether the token before `callee` ends at the quote of a `'…'\` line, so
/// that the backslash continues a word. A comment that ends the same way
/// holds the backslash itself and continues nothing.
fn follows_quoted_word(callee: Node<'_>) -> bool {
    let mut node = callee;
    let mut before = loop {
        if let Some(sibling) = node.prev_sibling() {
            break sibling;
        }
        let Some(parent) = node.parent() else {
            return false;
        };
        node = parent;
    };
    while let Some(last) = before
        .child_count()
        .checked_sub(1)
        .and_then(|last| before.child(last))
    {
        before = last;
    }
    before.end_byte() + b"\\\n".len() == callee.start_byte()
}

/// Build an [`Arg`] for a single argument-position node, capturing the
/// literal value when the shape is a value-carrying kind (String,
/// Number, Identifier, Bool, Template).
///
/// Falls back to the shape-only [`Arg::Object`] / `Array` / `Function`
/// / `Call` / `Expression` variants when the argument has no
/// statically-recoverable value.
pub(super) fn build_arg(node: Node<'_>, source: &str, config: &LangConfig) -> Arg {
    if config.lang == Lang::Kotlin && node.kind() == "value_argument" {
        // Named and spread arguments do not establish positional parameter
        // values. Keep their slot unresolved rather than borrowing a name or
        // treating an expanded array as one literal command argument.
        let mut cursor = node.walk();
        if node
            .children(&mut cursor)
            .any(|child| matches!(child.kind(), "=" | "*"))
        {
            return Arg::Expression;
        }
        let mut cursor = node.walk();
        return node
            .named_children(&mut cursor)
            .find(|child| !child.is_extra())
            .map_or(Arg::Expression, |inner| build_arg(inner, source, config));
    }
    // A shell word can concatenate unquoted and quoted literal pieces,
    // e.g. --header='value' or --url="https://host/path". Preserve those
    // static values; expansions and unsupported escapes stay expressions.
    if config.lang == Lang::Bash && node.kind() == "concatenation" {
        return static_shell_word(node, source, 0)
            .map_or(Arg::Expression, |value| Arg::String { value });
    }
    // Constant JS/TS string additions have an exact argument value too.
    // Never coerce numbers, evaluate calls, resolve names or retain a prefix
    // when any part is unknown. This is an iterative, bounded data transform.
    if config.lang.is_ecmascript()
        && matches!(
            node.kind(),
            "binary_expression" | "parenthesized_expression"
        )
    {
        return static_js_string(node, source, config)
            .map_or(Arg::Expression, |value| Arg::String { value });
    }
    // PHP (and a few other grammars) wrap each call argument in an `argument`
    // node whose child is the real expression, and PHP double-quoted strings
    // are `encapsed_string` wrapping a `string_content`. Without unwrapping,
    // every PHP arg would classify as `Expression` and its string/number value
    // would be lost — so `arg: { kind: string, ... }` rules could never match.
    // Descend through these wrappers to the inner value before shaping.
    let mut node = node;
    while (node.kind() == "argument"
        || (config.lang == Lang::Rust && node.kind() == "reference_expression"))
        && let Some(inner) = node.named_child(0)
    {
        node = inner;
    }
    // PHP double-quoted strings are `encapsed_string` (quoted, so `decode`
    // works) but aren't in `string_kinds`, so shape them as String directly.
    if node.kind() == "encapsed_string" {
        return decode_string_literal(node, source, config)
            .map_or(Arg::Expression, |value| Arg::String { value });
    }
    // The command of `qx{…}` is the text between the delimiters, without the
    // quotes a string literal has.
    if config.lang == Lang::Perl && node.kind() == "string_content" {
        let value = node
            .utf8_text(source.as_bytes())
            .map(str::to_string)
            .unwrap_or_default();
        return if super::named_children(node).any(|part| part.kind() != "escape_sequence") {
            Arg::Template { value }
        } else {
            Arg::String { value }
        };
    }
    match arg_shape(node, config) {
        ArgShape::String => decode_string_literal(node, source, config)
            .map_or(Arg::Expression, |value| Arg::String { value }),
        ArgShape::Number => match parse_numeric_literal_node(node, source, config) {
            Some((text, value, radix)) => Arg::Number { text, value, radix },
            None => Arg::Expression,
        },
        ArgShape::Identifier => match node.utf8_text(source.as_bytes()).ok() {
            Some(name) if !name.is_empty() => Arg::Identifier {
                name: name.to_string(),
            },
            _ => Arg::Expression,
        },
        ArgShape::Bool => Arg::Bool {
            value: matches!(
                node.utf8_text(source.as_bytes()).unwrap_or(""),
                "true" | "True" | "yes" | "on"
            ),
        },
        ArgShape::Template => Arg::Template {
            value: node
                .utf8_text(source.as_bytes())
                .map(str::to_string)
                .unwrap_or_default(),
        },
        ArgShape::Null => Arg::Null,
        ArgShape::Object => Arg::Object,
        ArgShape::Array => Arg::Array,
        ArgShape::Function => Arg::Function,
        ArgShape::Call => Arg::Call,
        ArgShape::Expression => Arg::Expression,
    }
}

/// Resolve only literal-string additions and grouping, with no JS execution.
fn static_js_string(node: Node<'_>, source: &str, config: &LangConfig) -> Option<String> {
    const MAX_BYTES: usize = 16_384;
    const MAX_NODES: usize = 256;
    let mut stack = vec![node];
    let mut visited = 0;
    let mut value = String::new();
    while let Some(node) = stack.pop() {
        visited += 1;
        if visited > MAX_NODES {
            return None;
        }
        match node.kind() {
            "string" => {
                // Bound the source allocation before decoding escape syntax.
                if node.end_byte().checked_sub(node.start_byte())? > MAX_BYTES * 6 + 2 {
                    return None;
                }
                if !supported_js_literal(node.utf8_text(source.as_bytes()).ok()?) {
                    return None;
                }
                let part = decode_string_literal(node, source, config)?;
                if value.len().checked_add(part.len())? > MAX_BYTES {
                    return None;
                }
                value.push_str(&part);
            }
            "binary_expression" => {
                let operator = node.child_by_field_name("operator")?;
                if operator.utf8_text(source.as_bytes()).ok()? != "+" {
                    return None;
                }
                stack.push(node.child_by_field_name("right")?);
                stack.push(node.child_by_field_name("left")?);
            }
            "parenthesized_expression" => {
                let mut cursor = node.walk();
                let mut children = node
                    .named_children(&mut cursor)
                    .filter(|child| !child.is_extra());
                let child = children.next()?;
                if children.next().is_some() {
                    return None;
                }
                stack.push(child);
            }
            _ => return None,
        }
    }
    Some(value)
}

/// The shared escape decoder preserves unsupported forms and includes a few
/// non-JS escapes. Such forms cannot establish an exact folded JS value.
fn supported_js_literal(raw: &str) -> bool {
    let Some(body) = raw.get(1..raw.len().saturating_sub(1)) else {
        return false;
    };
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if matches!(c, '\n' | '\r') {
            return false;
        }
        if c != '\\' {
            continue;
        }
        match chars.next() {
            Some(
                '\\' | '\'' | '"' | '`' | '/' | '$' | 'b' | 'f' | 'n' | 'r' | 't' | 'v' | '\n',
            ) => {}
            Some('0') if !chars.peek().is_some_and(char::is_ascii_digit) => {}
            Some('x') => {
                if !(0..2).all(|_| chars.next().is_some_and(|c| c.is_ascii_hexdigit())) {
                    return false;
                }
            }
            Some('u') => {
                let braced = chars.peek() == Some(&'{');
                if braced {
                    chars.next();
                }
                let mut value = 0u32;
                let mut count = 0;
                while count < if braced { 6 } else { 4 } {
                    let Some(digit) = chars.peek().and_then(|c| c.to_digit(16)) else {
                        break;
                    };
                    chars.next();
                    value = value * 16 + digit;
                    count += 1;
                }
                if (braced && (count == 0 || chars.next() != Some('}')))
                    || (!braced && count != 4)
                    || char::from_u32(value).is_none()
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn static_shell_word(node: Node<'_>, source: &str, depth: usize) -> Option<String> {
    if depth > 32 {
        return None;
    }
    let raw = node.utf8_text(source.as_bytes()).ok()?;
    match node.kind() {
        "word" if !raw.contains(['$', '`', '\\']) => Some(raw.to_owned()),
        "raw_string" => Some(raw.strip_prefix('\'')?.strip_suffix('\'')?.to_owned()),
        "string" if !raw.contains(['$', '`', '\\']) => {
            Some(raw.strip_prefix('"')?.strip_suffix('"')?.to_owned())
        }
        "concatenation" => {
            let mut value = String::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                value.push_str(&static_shell_word(child, source, depth + 1)?);
            }
            Some(value)
        }
        _ => None,
    }
}

/// Parse a numeric-literal node into `(source_text, value, radix)`.
/// Recognises `0x` / `0o` / `0b` prefixes; strips digit separators
/// and integer suffixes. Returns `None` for floats / unparseable.
fn parse_numeric_literal_node(
    node: Node<'_>,
    source: &str,
    config: &LangConfig,
) -> Option<(String, i64, u32)> {
    let text = node.utf8_text(source.as_bytes()).ok()?;
    if text.contains('.') {
        return None;
    }
    let (rest, radix) = if let Some(s) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
    {
        (s, 16u32)
    } else if let Some(s) = text.strip_prefix("0o").or_else(|| text.strip_prefix("0O")) {
        (s, 8u32)
    } else if let Some(s) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
        (s, 2u32)
    } else if config.lang == Lang::Go
        && text.starts_with('0')
        && text.as_bytes().get(1).is_some_and(u8::is_ascii_digit)
    {
        // Go retains the leading-zero octal spelling (0755), alongside 0o755.
        // Other languages, including Rust, give leading zeroes different semantics.
        (text, 8u32)
    } else {
        (text, 10u32)
    };
    if config.lang == Lang::Go && !rest.chars().all(|c| c.is_digit(radix) || c == '_') {
        return None;
    }
    let cleaned: String = rest
        .chars()
        .take_while(|c| c.is_digit(radix) || *c == '_')
        .filter(|c| *c != '_')
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let value = i64::from_str_radix(&cleaned, radix).ok()?;
    Some((text.to_owned(), value, radix))
}

/// Resolve a callee or member-access node into its static dotted path,
/// `a.b.c`. Returns `None` for any chain that contains a non-static
/// element (computed property, call result, parenthesised expression
/// other than the leftmost root, …), or that reaches [`MAX_AST_DEPTH`]
/// below `node`.
///
/// **String-subscript normalisation:** `obj["constructor"]` and
/// `obj['constructor']` (computed access with a string-literal index)
/// fold into `obj.constructor` so member-chain rules catch the canonical
/// JS sandbox-escape pattern. Numeric or identifier indices stay
/// computed (returns `None` for that path) since their values aren't
/// statically resolvable to a property name.
pub(super) fn static_dotted_chain(
    node: Node<'_>,
    source: &str,
    config: &LangConfig,
) -> Option<String> {
    // Only `node`'s own path is wanted, which no joint past the cap changes.
    let spine = Spine::new(node, source, config, MAX_AST_DEPTH);
    spine.path(0).map(str::to_string)
}

/// Depth units [`State`] has [`Spine::new`] descend before it stops. Twice
/// the cap, so a descent that stops settles the first [`MAX_AST_DEPTH`] units
/// of its joints as past the cap, and a joint below them is resolved by its
/// own descent.
const SPINE_DEPTH: u32 = 2 * MAX_AST_DEPTH;

/// What one node of a chain adds to the path of the receiver below it.
enum Part<'s> {
    /// The chain's static root name.
    Root(Cow<'s, str>),
    /// `.name` after the receiver: a member's property, or the key of a
    /// string subscript.
    Field(Cow<'s, str>),
    /// A call in receiver position contributes the name of what it called,
    /// and nothing else: `open(p).read()` is `open.read`.
    ///
    /// No `()` is appended: the outermost call is named from its callee
    /// without parens, so `platform.system()` is `platform.system`, and a
    /// call in receiver position must read the same way for one call to
    /// have one spelling wherever it sits.
    ///
    /// Without the parens a symbol is one thing everywhere: a dotted path of
    /// identifiers, the same shape a stripped binary's symbol table yields.
    Call,
    /// A syntactic wrapper that preserves the selected callee's name.
    Transparent,
    /// Not static: a computed key, an empty or runtime-chosen name, an
    /// unknown node kind.
    Dynamic,
}

/// What `node` adds to its receiver's path ([`Part`]), the receiver to
/// continue down to, and the depth units that step costs.
fn part<'t>(
    node: Node<'t>,
    source: &'t str,
    config: &LangConfig,
) -> (Part<'t>, Option<Node<'t>>, u32) {
    const DYNAMIC: (Part<'static>, Option<Node<'static>>, u32) = (Part::Dynamic, None, 0);
    let root = |name: Option<&'t str>| {
        (
            name.map_or(Part::Dynamic, |name| Part::Root(Cow::Borrowed(name))),
            None,
            0,
        )
    };
    let text = || node.utf8_text(source.as_bytes()).ok();
    let kind = node.kind();
    if config.lang.is_ecmascript()
        && matches!(kind, "parenthesized_expression" | "sequence_expression")
    {
        let mut children = super::named_children(node).filter(|child| !child.is_extra());
        if kind == "parenthesized_expression" {
            if let Some(inner) = children.next()
                && children.next().is_none()
                && matches!(
                    inner.kind(),
                    "sequence_expression" | "parenthesized_expression"
                )
            {
                return (Part::Transparent, Some(inner), 1);
            }
        } else if kind == "sequence_expression" {
            // Compiler-emitted `(0, object.method)(...)` calls select the
            // right-hand function without binding its receiver. A numeric
            // prefix has no side effects; its spelling/value is irrelevant.
            // Retain the outer call offset and argument list. Other comma
            // expressions and computed names remain unresolved.
            if let (Some(prefix), Some(callee), None) =
                (children.next(), children.next(), children.next())
                && prefix.kind() == "number"
                && (config.identifier_kinds.contains(&callee.kind())
                    || config.member_kinds.contains(&callee.kind())
                    || SUBSCRIPT_KINDS.contains(&callee.kind()))
            {
                return (Part::Transparent, Some(callee), 1);
            }
        }
    }
    if config.lang == Lang::Rust && kind == "scoped_identifier" {
        return root(text());
    }
    if config.lang == Lang::Ruby && kind == "scope_resolution" {
        // Ruby namespaces are constant paths, not a runtime receiver which
        // happens to offer the same method. Keep Net::HTTP and ::Kernel;
        // computed scopes remain unresolved.
        return root(text().filter(|path| {
            path.strip_prefix("::")
                .unwrap_or(path)
                .split("::")
                .all(|part| {
                    let mut chars = part.chars();
                    chars.next().is_some_and(char::is_uppercase)
                        && chars.all(|c| c.is_alphanumeric() || c == '_')
                })
        }));
    }
    if config.lang == Lang::Cpp && matches!(kind, "qualified_identifier" | "template_function") {
        return root(text());
    }
    // Perl aliases both bareword callees and builtin names to `function`.
    // A leaf is a static name; non-leaf forms can dereference a code variable
    // (`&$callback`) and must remain unresolved rather than becoming symbols.
    if config.lang == Lang::Perl && kind == "function" && node.named_child_count() == 0 {
        return root(text());
    }
    // Perl's operators that run code or a command are named by their keyword,
    // and `qx{…}` and backticks both by `qx`.
    if config.lang == Lang::Perl {
        match kind {
            "eval_expression" | "require_expression" => {
                return root(
                    node.child(0)
                        .and_then(|word| word.utf8_text(source.as_bytes()).ok()),
                );
            }
            "command_string" => return root(Some("qx")),
            _ => {}
        }
    }
    // A simple Perl scalar is a lexical receiver spelling, not a resolved
    // runtime type. Dereferences and computed variable names stay unknown.
    if config.lang == Lang::Perl && kind == "scalar" {
        let plain = node.named_child(0).is_some_and(|name| {
            name.kind() == "varname"
                && name.named_child_count() == 0
                && name.utf8_text(source.as_bytes()).is_ok_and(|value| {
                    !value.is_empty()
                        && value
                            .chars()
                            .all(|c| c.is_alphanumeric() || c == '_' || c == ':')
                })
        });
        return root(if plain { text() } else { None });
    }
    if config.identifier_kinds.contains(&kind) {
        if matches!(config.lang, Lang::JavaScript | Lang::TypeScript)
            && let Some(name) = text().filter(|name| name.contains('\\'))
        {
            return (
                Part::Root(Cow::Owned(super::escapes::decode(name))),
                None,
                0,
            );
        }
        return root(text());
    }
    if config.member_kinds.contains(&kind) {
        let (Some(object), Some(prop)) = (
            node.child_by_field_name(config.member_object_field),
            config.member_property(node),
        ) else {
            return DYNAMIC;
        };
        // `$receiver->$method(...)` has a scalar child inside `method`;
        // unlike a bareword method, its name is chosen at runtime.
        if config.lang == Lang::Perl && prop.named_child_count() != 0 {
            return DYNAMIC;
        }
        let name = prop
            .utf8_text(source.as_bytes())
            .ok()
            .filter(|name| !name.is_empty());
        let part = name.map_or(Part::Dynamic, |name| {
            if matches!(config.lang, Lang::JavaScript | Lang::TypeScript) && name.contains('\\') {
                Part::Field(Cow::Owned(super::escapes::decode(name)))
            } else {
                Part::Field(Cow::Borrowed(name))
            }
        });
        return (part, Some(object), 1);
    }
    if SUBSCRIPT_KINDS.contains(&kind) {
        // First named child is the object; second is the index expression.
        let (Some(object), Some(index)) = (node.named_child(0), node.named_child(1)) else {
            return DYNAMIC;
        };
        if !config.string_kinds.contains(&index.kind()) {
            return DYNAMIC;
        }
        // Conservative: only fold string indices whose content looks like an
        // identifier (alphanumeric + underscore, no leading digit). Skips
        // `"foo bar"` or `"123"` that wouldn't be valid as dotted property
        // access in any language we care about.
        let key = decode_string_literal(index, source, config).filter(|key| {
            let mut chars = key.chars();
            chars.next().is_some_and(|c| c.is_alphabetic() || c == '_')
                && chars.all(|c| c.is_alphanumeric() || c == '_')
        });
        let part = key.map_or(Part::Dynamic, |key| Part::Field(Cow::Owned(key)));
        // The fold costs a depth level of its own, so a folded subscript
        // chain reaches the depth cap where an unfolded one would.
        return (part, Some(object), 2);
    }
    if config.call_kinds.contains(&kind) {
        let callee = node
            .child_by_field_name(config.callee_field)
            .or_else(|| node.named_child(0));
        return match callee {
            Some(callee) => (Part::Call, Some(callee), 1),
            None => DYNAMIC,
        };
    }
    // Constructor type names: Java `type_identifier` / `scoped_type_identifier`
    // (`new ProcessBuilder()`, `new java.io.File()`) and similar type-name
    // nodes aren't in `identifier_kinds`, so a `new X()` callee resolved here
    // would otherwise drop to `None`. The node text is already the
    // (possibly dotted) type name, so emit it directly — this is what makes
    // `new ProcessBuilder(...)` a `kind: call` fact with target `ProcessBuilder`.
    // `qualified_name` covers C# `new System.Random()` — its text is the
    // already-dotted type name.
    if kind.ends_with("type_identifier") || kind == "qualified_name" {
        return root(text().filter(|name| !name.is_empty()));
    }
    DYNAMIC
}

/// Whether resolving a [`Joint`]'s own chain yields a static path.
#[derive(Clone, Copy)]
enum Fate {
    /// Static, with a path of this length.
    Static(usize),
    /// Not static: a dynamic part at or below the joint, or a chain reaching
    /// [`MAX_AST_DEPTH`] below it.
    Dynamic,
    /// Below where the descent stopped; the joint needs its own descent.
    Unknown,
}

/// One node on a chain's receiver spine.
struct Joint {
    id: usize,
    offset: u64,
    /// The path length once this joint's part is appended, a prefix of
    /// [`Spine::path`], when the joint is a member access or folded subscript
    /// and every part from the root up to it is static.
    member_len: Option<usize>,
    fate: Fate,
}

/// The receiver spine of a chain (`a.b().c` → `.c`, `b()`, `.b`, `a`),
/// outermost first, resolved once from its root up, so every joint's own path
/// is known without walking the chain again. Resolving each call and member
/// of a chain on its own walked the rest of the chain each time, quadratic in
/// its length: 500 chains of 900 calls took ten minutes. Iterative, so a
/// chain of any length costs no stack.
struct Spine {
    /// The path of the outermost static joint; each joint's path is a prefix.
    path: String,
    joints: Vec<Joint>,
}

impl Spine {
    /// Resolve the chain rooted at `top`, descending at most `limit` depth
    /// units, which must be at least [`MAX_AST_DEPTH`].
    fn new(top: Node<'_>, source: &str, config: &LangConfig, limit: u32) -> Self {
        // Each joint with its depth units below `top`, down to the root, the
        // first part with nothing below it, or `limit`.
        let mut parts = Vec::new();
        let mut depth = 0u32;
        let mut next = Some(top);
        while let Some(node) = next {
            if depth > limit {
                break;
            }
            let (part, receiver, cost) = part(node, source, config);
            parts.push((node, depth, part));
            next = receiver;
            depth = depth.saturating_add(cost);
        }
        // A stopped descent has no root to build a path from, and its last
        // part lies at least `depth` units below `top`.
        let stopped = next.is_some();
        let bottom = parts.last().map_or(0, |&(_, depth, _)| depth);
        let mut path = String::new();
        let mut joints = Vec::with_capacity(parts.len());
        let mut ok = !stopped;
        let mut dynamic = false;
        for (node, at, part) in parts.into_iter().rev() {
            let link = matches!(part, Part::Field(_));
            dynamic |= matches!(part, Part::Dynamic);
            ok = ok
                && match part {
                    Part::Root(name) => {
                        path.push_str(&name);
                        true
                    }
                    Part::Field(name) => {
                        path.push('.');
                        path.push_str(&name);
                        true
                    }
                    Part::Call | Part::Transparent => true,
                    Part::Dynamic => false,
                };
            let fate = if stopped {
                if dynamic || depth - at >= MAX_AST_DEPTH {
                    Fate::Dynamic
                } else {
                    Fate::Unknown
                }
            } else if ok && bottom - at < MAX_AST_DEPTH {
                Fate::Static(path.len())
            } else {
                Fate::Dynamic
            };
            joints.push(Joint {
                id: node.id(),
                offset: node.start_byte() as u64,
                member_len: (link && ok).then_some(path.len()),
                fate,
            });
        }
        joints.reverse();
        Self { path, joints }
    }

    /// The static path of joint `index`'s own chain.
    fn path(&self, index: usize) -> Option<&str> {
        match self.joints.get(index)?.fate {
            Fate::Static(len) => self.path.get(..len),
            Fate::Dynamic | Fate::Unknown => None,
        }
    }
}

/// Tree-sitter node kinds for subscript / index access across our
/// grammars. Generic enough to avoid per-language config: every
/// supported source language uses one of these stem names for
/// `obj[idx]`-style access.
pub(super) const SUBSCRIPT_KINDS: &[&str] = &[
    "subscript_expression",
    "subscript",
    "index_expression",
    "element_access_expression",
];

/// Node kinds that bind a value to a target, recorded as `Symbol::Bind`.
pub(super) const ASSIGNMENT_KINDS: &[&str] = &[
    "assignment",
    "let_declaration",
    "assignment_expression",
    "augmented_assignment",
    "assignment_statement",
    "variable_declarator",
    "variable_assignment",
    "operator_assignment",
    "global_variable",
];

fn assignment_target(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("left")
        .or_else(|| node.child_by_field_name("name"))
        .or_else(|| node.child_by_field_name("pattern"))
        .or_else(|| node.child_by_field_name("variable"))
}

fn assignment_value(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("right")
        .or_else(|| node.child_by_field_name("value"))
}

fn string_concat_chain_length(node: Node<'_>, config: &LangConfig) -> u32 {
    // Count leaves under a nested `+` chain. The chain looks like
    // `(a + b) + c + d` → BinaryExpr(BinaryExpr(BinaryExpr(a, b), c), d).
    fn descend(node: Node<'_>, config: &LangConfig, acc: &mut u32, depth: u32) {
        // A `+` chain of N terms nests N deep; stop at the shared cap so a
        // pathological `a+b+c+…` (thousands of terms) can't overflow the stack
        // before the walk's depth guard applies. The length saturates, which is
        // all `ast.max_concat_chain` needs.
        if depth >= MAX_AST_DEPTH {
            return;
        }
        if config.binary_op_kinds.contains(&node.kind()) {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                descend(child, config, acc, depth + 1);
            }
        } else {
            *acc += 1;
        }
    }
    let mut acc = 0;
    descend(node, config, &mut acc, 0);
    acc
}

#[cfg(test)]
mod tests;
