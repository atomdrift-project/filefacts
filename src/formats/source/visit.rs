//! One read-only traversal of a source tree, shared by every collector that
//! only needs to look at each node once: literals, comments, identifiers,
//! function metrics, the symbol walk ([`super::ast_walk`]), Rust items, the
//! payload-flow index, and the per-language command and import facts.
//! [`walk`] visits each node once, depth first, left to right, and hands it
//! to whichever collectors are enabled, on entry and again on exit.
//!
//! Three things keep a traversal of their own. The surface queries
//! ([`super::QueryKind`]) run in tree-sitter's query cursor. The two flow
//! analyses ([`super::payload_flow`], [`super::value_flow`]) evaluate
//! expressions recursively under step budgets, value flow lazily when the
//! flow view is read. The Batch line grammars ([`super::batch_lines`]) read
//! lines, not the tree.
//!
//! Node kinds are compared as grammar symbol ids ([`NodeIds`]): `Node::kind`
//! measures and validates a C string on every call.

use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroU16;
use std::sync::OnceLock;

use tree_sitter::{Language, Node, TreeCursor};

use crate::output::ExtractedString;

use super::ast_walk::{self, MAX_AST_DEPTH};
use super::langs::{Lang, LangConfig};
use super::{
    batch_commands, function_metrics, payload_flow, python_module_calls, runtime_imports,
    rust_syntax, shell_fifo,
};

/// A set of node kinds as grammar symbol ids. Built from kind names by
/// checking every symbol of the grammar, so membership agrees exactly with
/// comparing `Node::kind` against the names: `Node::kind_id` is the public
/// symbol behind that name, and a name used for both a named and an anonymous
/// node (Python's `lambda`) matches both, as the string comparison did.
pub(super) struct KindSet(Box<[u64]>);

impl KindSet {
    fn new(language: &Language, kinds: &[&str]) -> Self {
        Self::matching(language, |_, name| kinds.contains(&name))
    }

    /// Every kind of `language` that `keep` accepts, by id and name.
    fn matching(language: &Language, keep: impl Fn(u16, &str) -> bool) -> Self {
        let count = language.node_kind_count();
        let mut bits = vec![0u64; count.div_ceil(64)];
        for id in 0..count {
            let Ok(id) = u16::try_from(id) else { break };
            if language
                .node_kind_for_id(id)
                .is_some_and(|name| keep(id, name))
                && let Some(word) = bits.get_mut(usize::from(id) / 64)
            {
                *word |= 1 << (id % 64);
            }
        }
        Self(bits.into_boxed_slice())
    }

    #[inline]
    pub(super) fn contains(&self, id: u16) -> bool {
        self.0
            .get(usize::from(id) / 64)
            .is_some_and(|word| word >> (id % 64) & 1 == 1)
    }
}

/// The node kinds and fields a language's collectors test on every node,
/// resolved once per language.
pub(super) struct NodeIds {
    pub(super) string: KindSet,
    pub(super) identifier: KindSet,
    pub(super) call: KindSet,
    pub(super) member_or_subscript: KindSet,
    pub(super) assignment: KindSet,
    pub(super) array: KindSet,
    pub(super) number: KindSet,
    pub(super) binary_op: KindSet,
    /// [`LangConfig::function_kinds`].
    pub(super) function: KindSet,
    pub(super) infinite_loop_candidate: KindSet,
    pub(super) sequence: KindSet,
    pub(super) variable_declarator: KindSet,
    pub(super) python_import: KindSet,
    pub(super) attribute_item: KindSet,
    pub(super) use_declaration: KindSet,
    /// Rust items whose kind [`rust_syntax::Items`] reads: functions and
    /// modules.
    pub(super) rust_item: KindSet,
    pub(super) batch_command: KindSet,
    /// Comment nodes: every named kind with `comment` in its name
    /// (`comment`, `line_comment`, `block_comment`, `multiline_comment`,
    /// `html_comment`, …). The grammar has already told comments from the
    /// strings, regexes and heredocs around them.
    comment: KindSet,
    generic_token: KindSet,
    command_elements: KindSet,
    pub(super) operator_field: Option<u16>,
    pub(super) left_field: Option<u16>,
    pub(super) right_field: Option<u16>,
    pub(super) surface: Option<SurfaceIds>,
}

/// Pre-resolved kind and field ids for direct surface collection inside
/// [`walk`] on the core package languages, replacing 2–3 separate
/// `QueryCursor` passes with O(1) `kind_id` checks.
pub(super) struct SurfaceIds {
    lang: Lang,
    name_field: Option<u16>,
    name_field_nz: Option<NonZeroU16>,
    type_field: Option<u16>,
    source_field: Option<u16>,
    function_field: Option<u16>,
    arguments_field: Option<u16>,
    module_name_field: Option<u16>,
    fn_decl: Option<u16>,
    method_decl: Option<u16>,
    gen_fn_decl: Option<u16>,
    type_spec: Option<u16>,
    class_decl: Option<u16>,
    iface_decl: Option<u16>,
    struct_item: Option<u16>,
    enum_item: Option<u16>,
    trait_item: Option<u16>,
    import_stmt: Option<u16>,
    import_from_stmt: Option<u16>,
    call_expr: Option<u16>,
    ident: Option<u16>,
    field_ident: Option<u16>,
    prop_ident: Option<u16>,
    type_ident: Option<u16>,
    struct_type: Option<u16>,
    interface_type: Option<u16>,
    aliased_import: Option<u16>,
    dotted_name: Option<u16>,
    relative_import: Option<u16>,
    string_kind: Option<u16>,
    import_kw: Option<u16>,
    arguments: Option<u16>,
    comment: Option<u16>,
}

impl SurfaceIds {
    fn new(lang: Lang, language: &Language) -> Option<Self> {
        if !matches!(
            lang,
            Lang::Go | Lang::Rust | Lang::Python | Lang::JavaScript | Lang::TypeScript
        ) {
            return None;
        }
        let k = |name: &str| {
            NonZeroU16::new(language.id_for_node_kind(name, true))
                .or_else(|| NonZeroU16::new(language.id_for_node_kind(name, false)))
                .map(u16::from)
        };
        let f = |name: &str| language.field_id_for_name(name).map(u16::from);
        Some(Self {
            lang,
            name_field: f("name"),
            name_field_nz: language.field_id_for_name("name"),
            type_field: f("type"),
            source_field: f("source"),
            function_field: f("function"),
            arguments_field: f("arguments"),
            module_name_field: f("module_name"),
            fn_decl: match lang {
                Lang::Go | Lang::JavaScript | Lang::TypeScript => k("function_declaration"),
                Lang::Rust => k("function_item"),
                Lang::Python => k("function_definition"),
                _ => None,
            },
            method_decl: match lang {
                Lang::Go => k("method_declaration"),
                Lang::JavaScript | Lang::TypeScript => k("method_definition"),
                _ => None,
            },
            gen_fn_decl: (lang == Lang::JavaScript)
                .then(|| k("generator_function_declaration"))
                .flatten(),
            type_spec: (lang == Lang::Go).then(|| k("type_spec")).flatten(),
            class_decl: match lang {
                Lang::Python => k("class_definition"),
                Lang::JavaScript | Lang::TypeScript => k("class_declaration"),
                _ => None,
            },
            iface_decl: (lang == Lang::TypeScript)
                .then(|| k("interface_declaration"))
                .flatten(),
            struct_item: (lang == Lang::Rust).then(|| k("struct_item")).flatten(),
            enum_item: (lang == Lang::Rust).then(|| k("enum_item")).flatten(),
            trait_item: (lang == Lang::Rust).then(|| k("trait_item")).flatten(),
            import_stmt: matches!(lang, Lang::Python | Lang::JavaScript | Lang::TypeScript)
                .then(|| k("import_statement"))
                .flatten(),
            import_from_stmt: (lang == Lang::Python)
                .then(|| k("import_from_statement"))
                .flatten(),
            call_expr: matches!(lang, Lang::JavaScript | Lang::TypeScript)
                .then(|| k("call_expression"))
                .flatten(),
            ident: k("identifier"),
            field_ident: (lang == Lang::Go).then(|| k("field_identifier")).flatten(),
            prop_ident: matches!(lang, Lang::JavaScript | Lang::TypeScript)
                .then(|| k("property_identifier"))
                .flatten(),
            type_ident: matches!(lang, Lang::Go | Lang::Rust | Lang::TypeScript)
                .then(|| k("type_identifier"))
                .flatten(),
            struct_type: (lang == Lang::Go).then(|| k("struct_type")).flatten(),
            interface_type: (lang == Lang::Go).then(|| k("interface_type")).flatten(),
            aliased_import: (lang == Lang::Python)
                .then(|| k("aliased_import"))
                .flatten(),
            dotted_name: (lang == Lang::Python).then(|| k("dotted_name")).flatten(),
            relative_import: (lang == Lang::Python)
                .then(|| k("relative_import"))
                .flatten(),
            string_kind: matches!(lang, Lang::JavaScript | Lang::TypeScript)
                .then(|| k("string"))
                .flatten(),
            import_kw: matches!(lang, Lang::JavaScript | Lang::TypeScript)
                .then(|| k("import"))
                .flatten(),
            arguments: matches!(lang, Lang::JavaScript | Lang::TypeScript)
                .then(|| k("arguments"))
                .flatten(),
            comment: matches!(lang, Lang::JavaScript | Lang::TypeScript)
                .then(|| k("comment"))
                .flatten(),
        })
    }
}

impl NodeIds {
    fn new(config: &LangConfig) -> Self {
        let language = (config.language)();
        let set = |kinds: &[&str]| KindSet::new(&language, kinds);
        let field = |name: &str| language.field_id_for_name(name).map(u16::from);
        let member_or_subscript: Vec<&str> = config
            .member_kinds
            .iter()
            .chain(ast_walk::SUBSCRIPT_KINDS)
            .copied()
            .collect();
        Self {
            string: set(config.string_kinds),
            identifier: set(config.identifier_kinds),
            call: set(config.call_kinds),
            member_or_subscript: set(&member_or_subscript),
            assignment: set(ast_walk::ASSIGNMENT_KINDS),
            array: set(config.array_kinds),
            number: set(config.number_kinds),
            binary_op: set(config.binary_op_kinds),
            function: set(config.function_kinds),
            infinite_loop_candidate: set(ast_walk::INFINITE_LOOP_KINDS),
            sequence: set(&["sequence_expression"]),
            variable_declarator: set(&["variable_declarator"]),
            python_import: set(&["import_statement", "import_from_statement"]),
            attribute_item: set(&["attribute_item"]),
            use_declaration: set(&["use_declaration"]),
            rust_item: set(&["function_item", "mod_item"]),
            batch_command: set(&["cmd"]),
            comment: KindSet::matching(&language, |id, name| {
                language.node_kind_is_named(id) && name.contains("comment")
            }),
            generic_token: set(&["generic_token"]),
            command_elements: set(&["command_elements"]),
            operator_field: field("operator"),
            left_field: field("left"),
            right_field: field("right"),
            surface: SurfaceIds::new(config.lang, &language),
        }
    }
}

/// One node as the walk reaches it.
#[derive(Clone, Copy)]
pub(super) struct Visit<'t> {
    pub(super) node: Node<'t>,
    pub(super) kind_id: u16,
    pub(super) named: bool,
    /// Distance from the root, which is at depth 0.
    pub(super) depth: u32,
    /// The parent's kind id; `None` at the root.
    pub(super) parent_kind_id: Option<u16>,
}

/// What a source file's extraction needs from the one walk. A collector left
/// `None` costs nothing.
#[derive(Default)]
pub(super) struct Collectors<'t> {
    pub(super) comments: Option<Comments<'t>>,
    pub(super) literals: Option<Literals>,
    pub(super) identifiers: Option<Identifiers<'t>>,
    pub(super) functions: Option<function_metrics::Collector<'t>>,
    pub(super) ast: Option<ast_walk::State>,
    /// Entered before `payload`, which skips the test-only items it finds.
    pub(super) rust: Option<rust_syntax::Items>,
    pub(super) payload: Option<payload_flow::Collector<'t>>,
    pub(super) batch_commands: Option<batch_commands::Collector>,
    pub(super) runtime_imports: Option<runtime_imports::Collector>,
    pub(super) python: Option<python_module_calls::Collector<'t>>,
    pub(super) shell: Option<shell_fifo::Collector<'t>>,
    pub(super) surface: Option<Surface>,
}

/// Visit every node under `root` once, depth first, left to right, and pass
/// it to each enabled collector. Iterative, so tree depth is bounded only by
/// memory; collectors that need one keep their own depth caps.
pub(super) fn walk<'t>(
    root: Node<'t>,
    source: &'t str,
    config: &'static LangConfig,
    collectors: &mut Collectors<'t>,
) {
    // The [`NodeIds`] for each language, built on first use.
    static IDS: [OnceLock<NodeIds>; Lang::COUNT] = [const { OnceLock::new() }; Lang::COUNT];
    let ids = IDS
        .get(config.lang as usize)
        .expect("`Lang::COUNT` covers every `Lang`")
        .get_or_init(|| NodeIds::new(config));
    let mut cursor = root.walk();
    // For collectors that look at a node's children: reset onto each node in
    // turn, so the walk allocates no cursor per node.
    let mut scratch = root.walk();
    // The open ancestors of the cursor's node, root first.
    let mut open: Vec<Visit<'t>> = Vec::new();
    let mut walk = Walk {
        source,
        config,
        ids,
        scratch: &mut scratch,
        collectors,
    };
    walk.enter(root, &mut open);
    loop {
        if cursor.goto_first_child() {
            let node = cursor.node();
            if !node.is_named() && node.child_count() == 0 {
                walk.visit_anonymous(u32::try_from(open.len()).unwrap_or(u32::MAX));
            } else {
                walk.enter(node, &mut open);
                continue;
            }
        } else if let Some(visit) = open.pop() {
            walk.collectors.exit(&visit);
        }
        loop {
            if cursor.goto_next_sibling() {
                let node = cursor.node();
                if !node.is_named() && node.child_count() == 0 {
                    walk.visit_anonymous(u32::try_from(open.len()).unwrap_or(u32::MAX));
                    continue;
                }
                walk.enter(node, &mut open);
                break;
            }
            if !cursor.goto_parent() {
                return;
            }
            if let Some(visit) = open.pop() {
                walk.collectors.exit(&visit);
            }
        }
    }
}

/// The state [`walk`] threads through every node.
struct Walk<'w, 't> {
    source: &'t str,
    config: &'static LangConfig,
    ids: &'static NodeIds,
    scratch: &'w mut TreeCursor<'t>,
    collectors: &'w mut Collectors<'t>,
}

impl<'t> Walk<'_, 't> {
    #[inline]
    fn visit_anonymous(&mut self, depth: u32) {
        if let Some(functions) = &mut self.collectors.functions {
            functions.note_depth(depth);
        }
        if depth <= MAX_AST_DEPTH
            && let Some(ast) = &mut self.collectors.ast
        {
            ast.visit_anonymous(depth);
        }
    }

    fn enter(&mut self, node: Node<'t>, open: &mut Vec<Visit<'t>>) {
        let visit = Visit {
            node,
            kind_id: node.kind_id(),
            named: node.is_named(),
            depth: u32::try_from(open.len()).unwrap_or(u32::MAX),
            parent_kind_id: open.last().map(|parent| parent.kind_id),
        };
        self.collectors
            .enter(&visit, self.source, self.config, self.ids, self.scratch);
        open.push(visit);
    }
}

impl<'t> Collectors<'t> {
    fn enter(
        &mut self,
        visit: &Visit<'t>,
        source: &'t str,
        config: &LangConfig,
        ids: &NodeIds,
        scratch: &mut TreeCursor<'t>,
    ) {
        if let Some(comments) = &mut self.comments {
            comments.enter(visit, source, ids);
        }
        if let Some(literals) = &mut self.literals {
            literals.enter(visit, source, config, ids);
        }
        if let Some(identifiers) = &mut self.identifiers {
            identifiers.enter(visit, source, ids);
        }
        if let Some(functions) = &mut self.functions {
            functions.enter(visit, source, ids);
        }
        if visit.depth <= MAX_AST_DEPTH
            && let Some(ast) = &mut self.ast
        {
            ast.visit(visit, source, config, ids, scratch);
        }
        if let Some(rust) = &mut self.rust {
            rust.enter(visit, source, ids);
        }
        if let Some(payload) = &mut self.payload {
            payload.enter(visit, ids, self.rust.as_ref().map(|rust| &rust.test_only));
        }
        if let Some(commands) = &mut self.batch_commands {
            commands.enter(visit, source, ids);
        }
        if let Some(imports) = &mut self.runtime_imports {
            imports.enter(visit, source);
        }
        if let Some(python) = &mut self.python {
            python.enter(visit, source);
        }
        if let Some(shell) = &mut self.shell {
            shell.enter(visit, source);
        }
        if let Some(surface) = &mut self.surface
            && let Some(sids) = &ids.surface
        {
            surface.enter(visit, source, sids, scratch);
        }
    }

    fn exit(&mut self, visit: &Visit<'t>) {
        if let Some(comments) = &mut self.comments {
            comments.exit(visit);
        }
        if let Some(literals) = &mut self.literals {
            literals.exit(visit);
        }
        if let Some(functions) = &mut self.functions {
            functions.exit(visit);
        }
        if let Some(rust) = &mut self.rust {
            rust.exit();
        }
        if let Some(payload) = &mut self.payload {
            payload.exit();
        }
    }
}

/// The literal tier, in source order: every string-kind node not inside
/// another, and on PowerShell, host/path-shaped bareword command arguments.
#[derive(Default)]
pub(super) struct Literals {
    pub(super) found: Vec<ExtractedString>,
    /// Depth of the string node being skipped through: a literal's own
    /// children are not literals.
    inside: Option<u32>,
}

impl Literals {
    fn enter(&mut self, visit: &Visit<'_>, source: &str, config: &LangConfig, ids: &NodeIds) {
        if self.inside.is_some() {
            return;
        }
        if ids.string.contains(visit.kind_id) {
            self.inside = Some(visit.depth);
            // Unquoted forms (heredoc bodies, Perl `q{…}`, Lua `[[…]]`) have
            // no quotes to strip, so this tier keeps their text.
            if let Some(text) = super::decode_string_literal(visit.node, source, config)
                .or_else(|| super::unquoted_literal(visit.node, source).map(str::to_string))
            {
                self.found.push(ExtractedString {
                    value: text,
                    offset: visit.node.start_byte(),
                });
            }
            return;
        }
        // PowerShell command arguments are often unquoted barewords. The
        // grammar exposes `cdn.example/path` as a generic token rather than a
        // string literal, even though the command receives it as a string.
        // Promote only host/path-shaped tokens that are direct command
        // elements; ordinary identifiers and dotted member names stay out of
        // the precise literal tier.
        if config.lang == Lang::PowerShell
            && ids.generic_token.contains(visit.kind_id)
            && visit
                .parent_kind_id
                .is_some_and(|parent| ids.command_elements.contains(parent))
        {
            let text = super::text(visit.node, source);
            if super::looks_like_protocolless_url(text) {
                self.found.push(ExtractedString {
                    value: text.to_string(),
                    offset: visit.node.start_byte(),
                });
            }
        }
    }

    fn exit(&mut self, visit: &Visit<'_>) {
        if self.inside == Some(visit.depth) {
            self.inside = None;
        }
    }
}

/// Every outermost comment node's text and start offset, in source order,
/// for [`super::comment_metrics`]. A comment's own children (Rust's doc
/// markers, a grammar's `comment_content`) are not comments of their own.
#[derive(Default)]
pub(super) struct Comments<'t> {
    pub(super) found: Vec<(usize, &'t str)>,
    /// Depth of the comment node being skipped through.
    inside: Option<u32>,
}

impl<'t> Comments<'t> {
    fn enter(&mut self, visit: &Visit<'t>, source: &'t str, ids: &NodeIds) {
        if self.inside.is_none() && ids.comment.contains(visit.kind_id) {
            self.inside = Some(visit.depth);
            if let Some(text) = source.get(visit.node.byte_range()) {
                let start = visit.node.start_byte();
                if text.starts_with('#') && text.contains('\n') {
                    let mut offset = start;
                    for line in text.split('\n') {
                        let body = line.trim_start_matches([' ', '\t']);
                        self.found.push((offset + line.len() - body.len(), body));
                        offset += line.len() + 1;
                    }
                } else {
                    self.found.push((start, text));
                }
            }
        }
    }

    fn exit(&mut self, visit: &Visit<'t>) {
        if self.inside == Some(visit.depth) {
            self.inside = None;
        }
    }
}

/// Every leaf identifier's text, repeats included, in source order, for
/// [`super::identifier_metrics`] and the symbol walk's
/// [`Symbol::Identifier`](crate::Symbol::Identifier) facts. A leaf has no
/// named children: qualified wrappers (`os.path`, Bash `command_name`) are
/// left to the member and call facts, and the summed text of every leaf is
/// at most the source's size.
#[derive(Default)]
pub(super) struct Identifiers<'t> {
    pub(super) found: Vec<(&'t str, usize)>,
}

impl<'t> Identifiers<'t> {
    fn enter(&mut self, visit: &Visit<'t>, source: &'t str, ids: &NodeIds) {
        if ids.identifier.contains(visit.kind_id) && visit.node.named_child_count() == 0 {
            let text = super::text(visit.node, source);
            if !text.is_empty() {
                self.found.push((text, visit.node.start_byte()));
            }
        }
    }
}

/// Direct surface collector for Go, Rust, Python, JavaScript, and TypeScript.
/// Mirrors `collect_query` for `Imports`, `Functions`, and `Classes` inside the
/// shared [`walk`] pass so those languages avoid 2–3 separate `QueryCursor`
/// traversals of the tree.
#[derive(Default)]
pub(super) struct Surface {
    imports_seen: BTreeMap<(String, Option<String>), u64>,
    imports_libraries: HashMap<u64, String>,
    imports_limited: bool,
    functions_seen: BTreeMap<(String, Option<String>), u64>,
    functions_limited: bool,
    classes_seen: BTreeMap<(String, Option<String>), u64>,
    classes_limited: bool,
}

impl Surface {
    pub(super) const fn supports(lang: Lang) -> bool {
        matches!(
            lang,
            Lang::Go | Lang::Rust | Lang::Python | Lang::JavaScript | Lang::TypeScript
        )
    }

    pub(super) fn into_collections(
        self,
    ) -> (
        super::QueryCollection,
        super::QueryCollection,
        super::QueryCollection,
    ) {
        let imports = super::QueryCollection {
            items: self
                .imports_seen
                .into_iter()
                .map(|((name, _), offset)| (name, offset))
                .collect(),
            libraries: self.imports_libraries,
            timed_out: false,
            match_limited: false,
            output_limited: self.imports_limited,
        };
        let functions = super::QueryCollection {
            items: self
                .functions_seen
                .into_iter()
                .map(|((name, _), offset)| (name, offset))
                .collect(),
            libraries: HashMap::new(),
            timed_out: false,
            match_limited: false,
            output_limited: self.functions_limited,
        };
        let classes = super::QueryCollection {
            items: self
                .classes_seen
                .into_iter()
                .map(|((name, _), offset)| (name, offset))
                .collect(),
            libraries: HashMap::new(),
            timed_out: false,
            match_limited: false,
            output_limited: self.classes_limited,
        };
        (imports, functions, classes)
    }

    fn record_simple(
        seen: &mut BTreeMap<(String, Option<String>), u64>,
        limited: &mut bool,
        node: Node<'_>,
        source: &str,
    ) {
        if *limited {
            return;
        }
        let cleaned = super::strip_quotes(super::text(node, source));
        if cleaned.is_empty() {
            return;
        }
        seen.entry((cleaned.to_owned(), None))
            .or_insert(node.start_byte() as u64);
        if seen.len() >= super::SOURCE_QUERY_OUTPUT_LIMIT {
            *limited = true;
        }
    }

    fn record_import(&mut self, node: Node<'_>, source: &str) {
        if self.imports_limited {
            return;
        }
        let cleaned = super::strip_quotes(super::text(node, source));
        if cleaned.is_empty() {
            return;
        }
        let offset = node.start_byte() as u64;
        let library = super::python_import_library(node, source);
        if let Some(lib) = &library {
            self.imports_libraries.insert(offset, lib.clone());
        }
        let key = (super::import_name(node, cleaned, source), library);
        self.imports_seen.entry(key).or_insert(offset);
        if self.imports_seen.len() >= super::SOURCE_QUERY_OUTPUT_LIMIT {
            self.imports_limited = true;
        }
    }

    fn enter<'t>(
        &mut self,
        visit: &Visit<'t>,
        source: &str,
        ids: &SurfaceIds,
        scratch: &mut TreeCursor<'t>,
    ) {
        if !visit.named
            || visit.depth > super::SOURCE_QUERY_MAX_START_DEPTH
            || visit.node.start_byte() >= super::SOURCE_QUERY_BYTE_LIMIT
        {
            return;
        }
        let kid = Some(visit.kind_id);
        let node = visit.node;

        match ids.lang {
            Lang::Go => {
                if kid == ids.fn_decl {
                    if let Some(fid) = ids.name_field
                        && let Some(name) = node.child_by_field_id(fid)
                        && Some(name.kind_id()) == ids.ident
                    {
                        Self::record_simple(
                            &mut self.functions_seen,
                            &mut self.functions_limited,
                            name,
                            source,
                        );
                    }
                } else if kid == ids.method_decl {
                    if let Some(fid) = ids.name_field
                        && let Some(name) = node.child_by_field_id(fid)
                        && Some(name.kind_id()) == ids.field_ident
                    {
                        Self::record_simple(
                            &mut self.functions_seen,
                            &mut self.functions_limited,
                            name,
                            source,
                        );
                    }
                } else if kid == ids.type_spec
                    && let (Some(nf), Some(tf)) = (ids.name_field, ids.type_field)
                    && let (Some(name), Some(ty)) =
                        (node.child_by_field_id(nf), node.child_by_field_id(tf))
                    && Some(name.kind_id()) == ids.type_ident
                    && (Some(ty.kind_id()) == ids.struct_type
                        || Some(ty.kind_id()) == ids.interface_type)
                {
                    Self::record_simple(
                        &mut self.classes_seen,
                        &mut self.classes_limited,
                        name,
                        source,
                    );
                }
            }
            Lang::Rust => {
                if kid == ids.fn_decl {
                    if let Some(fid) = ids.name_field
                        && let Some(name) = node.child_by_field_id(fid)
                        && Some(name.kind_id()) == ids.ident
                    {
                        Self::record_simple(
                            &mut self.functions_seen,
                            &mut self.functions_limited,
                            name,
                            source,
                        );
                    }
                } else if (kid == ids.struct_item || kid == ids.enum_item || kid == ids.trait_item)
                    && let Some(fid) = ids.name_field
                    && let Some(name) = node.child_by_field_id(fid)
                    && Some(name.kind_id()) == ids.type_ident
                {
                    Self::record_simple(
                        &mut self.classes_seen,
                        &mut self.classes_limited,
                        name,
                        source,
                    );
                }
            }
            Lang::Python => {
                if kid == ids.fn_decl {
                    if let Some(fid) = ids.name_field
                        && let Some(name) = node.child_by_field_id(fid)
                        && Some(name.kind_id()) == ids.ident
                    {
                        Self::record_simple(
                            &mut self.functions_seen,
                            &mut self.functions_limited,
                            name,
                            source,
                        );
                    }
                } else if kid == ids.class_decl {
                    if let Some(fid) = ids.name_field
                        && let Some(name) = node.child_by_field_id(fid)
                        && Some(name.kind_id()) == ids.ident
                    {
                        Self::record_simple(
                            &mut self.classes_seen,
                            &mut self.classes_limited,
                            name,
                            source,
                        );
                    }
                } else if kid == ids.import_stmt {
                    if !node.has_error()
                        && let Some(fid) = ids.name_field_nz
                    {
                        for child in node.children_by_field_id(fid, scratch) {
                            let ck = Some(child.kind_id());
                            if ck == ids.aliased_import || ck == ids.dotted_name {
                                self.record_import(child, source);
                            }
                        }
                    }
                } else if kid == ids.import_from_stmt {
                    if let Some(mf) = ids.module_name_field
                        && let Some(module) = node.child_by_field_id(mf)
                    {
                        let mk = Some(module.kind_id());
                        if mk == ids.dotted_name || mk == ids.relative_import {
                            self.record_import(module, source);
                        }
                    }
                    if let Some(nf) = ids.name_field_nz {
                        for child in node.children_by_field_id(nf, scratch) {
                            let ck = Some(child.kind_id());
                            if ck == ids.aliased_import || ck == ids.dotted_name {
                                self.record_import(child, source);
                            }
                        }
                    }
                }
            }
            Lang::JavaScript | Lang::TypeScript => {
                if kid == ids.fn_decl || kid == ids.gen_fn_decl {
                    if let Some(fid) = ids.name_field
                        && let Some(name) = node.child_by_field_id(fid)
                        && Some(name.kind_id()) == ids.ident
                    {
                        Self::record_simple(
                            &mut self.functions_seen,
                            &mut self.functions_limited,
                            name,
                            source,
                        );
                    }
                } else if kid == ids.method_decl {
                    if let Some(fid) = ids.name_field
                        && let Some(name) = node.child_by_field_id(fid)
                        && Some(name.kind_id()) == ids.prop_ident
                    {
                        Self::record_simple(
                            &mut self.functions_seen,
                            &mut self.functions_limited,
                            name,
                            source,
                        );
                    }
                } else if kid == ids.class_decl || kid == ids.iface_decl {
                    let want = if ids.lang == Lang::JavaScript {
                        ids.ident
                    } else {
                        ids.type_ident
                    };
                    if let Some(fid) = ids.name_field
                        && let Some(name) = node.child_by_field_id(fid)
                        && Some(name.kind_id()) == want
                    {
                        Self::record_simple(
                            &mut self.classes_seen,
                            &mut self.classes_limited,
                            name,
                            source,
                        );
                    }
                } else if kid == ids.import_stmt {
                    if !node.has_error()
                        && let Some(sf) = ids.source_field
                        && let Some(src) = node.child_by_field_id(sf)
                        && Some(src.kind_id()) == ids.string_kind
                    {
                        self.record_import(src, source);
                    }
                } else if kid == ids.call_expr
                    && let (Some(ff), Some(af)) = (ids.function_field, ids.arguments_field)
                    && let (Some(func), Some(args)) =
                        (node.child_by_field_id(ff), node.child_by_field_id(af))
                    && Some(args.kind_id()) == ids.arguments
                {
                    let fk = Some(func.kind_id());
                    if fk == ids.import_kw {
                        scratch.reset(args);
                        if scratch.goto_first_child() {
                            loop {
                                let child = scratch.node();
                                if child.is_named() {
                                    let ck = Some(child.kind_id());
                                    if ck == ids.comment {
                                        if !scratch.goto_next_sibling() {
                                            break;
                                        }
                                        continue;
                                    }
                                    if ck == ids.string_kind {
                                        self.record_import(child, source);
                                    }
                                    break;
                                }
                                if !scratch.goto_next_sibling() {
                                    break;
                                }
                            }
                        }
                    } else if fk == ids.ident && super::text(func, source) == "require" {
                        scratch.reset(args);
                        if scratch.goto_first_child() {
                            loop {
                                let child = scratch.node();
                                if child.is_named() && Some(child.kind_id()) == ids.string_kind {
                                    self.record_import(child, source);
                                }
                                if !scratch.goto_next_sibling() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
