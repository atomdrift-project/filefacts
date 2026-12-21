//! Per-language configuration for tree-sitter extractors.
//!
//! Every supported source language declares one [`LangConfig`] entry
//! covering three concerns:
//!
//! 1. **Grammar binding** — the `tree_sitter::Language` constructor.
//! 2. **Surface extraction** — tree-sitter queries for imports,
//!    function-definition names, and class-definition names. These
//!    feed the typed imports/functions views.
//! 3. **AST walk** — node-kind names and field names the
//!    AST walker uses to project the tree into
//!    `ast.calls`, `ast.members`, and `ast.call_strings`.
//!
//! Adding a language is an entry here, a [`Lang`] variant, and a Cargo
//! dependency. Code that matches on [`Lang`] exhaustively then fails to
//! compile until it says what the new language does.

use std::sync::OnceLock;

use tree_sitter::Query;

use crate::fileid::FileType;

/// A source language with a tree-sitter grammar: one variant per
/// [`LangConfig`]. Per-language behaviour and tables are keyed on this, never
/// on the label string, so adding a language makes every exhaustive `match`
/// on it a compile error until the new language is decided for.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum Lang {
    JavaScript,
    TypeScript,
    Python,
    Go,
    Rust,
    Java,
    Bash,
    Ruby,
    Lua,
    CSharp,
    C,
    Scala,
    ObjC,
    Kotlin,
    Swift,
    PowerShell,
    Php,
    Perl,
    Groovy,
    Zig,
    Elixir,
    Makefile,
    Clojure,
    Cpp,
    Batch,
}

impl Lang {
    /// Number of variants, for tables indexed by `lang as usize`.
    pub(super) const COUNT: usize = 25;

    /// Stable label exposed under `values.source.language` and as the flow
    /// view's `language`. Rule authors match on these strings, so they must
    /// never change.
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Python => "python",
            Self::Go => "go",
            Self::Rust => "rust",
            Self::Java => "java",
            Self::Bash => "bash",
            Self::Ruby => "ruby",
            Self::Lua => "lua",
            Self::CSharp => "csharp",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Scala => "scala",
            Self::ObjC => "objc",
            Self::Kotlin => "kotlin",
            Self::Swift => "swift",
            Self::PowerShell => "powershell",
            Self::Php => "php",
            Self::Perl => "perl",
            Self::Groovy => "groovy",
            Self::Zig => "zig",
            Self::Elixir => "elixir",
            Self::Makefile => "makefile",
            Self::Clojure => "clojure",
            Self::Batch => "batch",
        }
    }

    /// The file type this language's grammar parses; [`config_for`] resolves
    /// it back to the language's [`LangConfig`].
    pub(super) const fn file_type(self) -> FileType {
        match self {
            Self::JavaScript => FileType::JavaScript,
            Self::TypeScript => FileType::TypeScript,
            Self::Python => FileType::Python,
            Self::Go => FileType::Go,
            Self::Rust => FileType::Rust,
            Self::Java => FileType::Java,
            Self::Bash => FileType::Shell,
            Self::Ruby => FileType::Ruby,
            Self::Lua => FileType::Lua,
            Self::CSharp => FileType::CSharp,
            Self::C | Self::Cpp => FileType::C,
            Self::Scala => FileType::Scala,
            Self::ObjC => FileType::ObjectiveC,
            Self::Kotlin => FileType::Kotlin,
            Self::Swift => FileType::Swift,
            Self::PowerShell => FileType::PowerShell,
            Self::Php => FileType::Php,
            Self::Perl => FileType::Perl,
            Self::Groovy => FileType::Groovy,
            Self::Zig => FileType::Zig,
            Self::Elixir => FileType::Elixir,
            Self::Makefile => FileType::Makefile,
            Self::Clojure => FileType::Clojure,
            Self::Batch => FileType::Batch,
        }
    }

    /// JavaScript or TypeScript, which share one runtime model (`process.env`,
    /// `fetch`, module-level execution).
    pub(super) const fn is_ecmascript(self) -> bool {
        matches!(self, Self::JavaScript | Self::TypeScript)
    }
}

// `Lang::COUNT` sizes tables indexed by `lang as usize`; `Batch` is last.
const _: () = assert!(Lang::Batch as usize + 1 == Lang::COUNT);

/// Configuration for one source language.
pub(super) struct LangConfig {
    /// The language this entry configures; its [`Lang::name`] is the label
    /// exposed under `values.source.language`.
    pub(super) lang: Lang,
    /// Grammar constructor. Called once per parse.
    pub(super) language: fn() -> tree_sitter::Language,

    // ------------------------------------------------------------------
    // Surface-extraction queries
    // ------------------------------------------------------------------
    pub(super) string_kinds: &'static [&'static str],
    /// How [`Self::string_kinds`] nodes spell their delimiters and escapes.
    pub(super) strings: StringSyntax,
    pub(super) import_query: &'static str,
    pub(super) function_query: &'static str,
    pub(super) class_query: &'static str,
    /// The three queries above, compiled on first use. See [`LangConfig::query`].
    compiled: CompiledQueries,

    // ------------------------------------------------------------------
    // AST-walk node-kind sets and field names
    // ------------------------------------------------------------------
    /// Node-kind names that are call expressions.
    pub(super) call_kinds: &'static [&'static str],
    /// Field name on a call-expression node that holds the callee.
    pub(super) callee_field: &'static str,
    /// Field name on a call-expression node that holds the argument
    /// list, or each argument under [`ArgumentSyntax::Repeated`].
    pub(super) arguments_field: &'static str,
    /// Where a call's arguments sit; see [`LangConfig::arguments`].
    pub(super) argument_syntax: ArgumentSyntax,
    /// Node-kind names for dotted member-access expressions.
    pub(super) member_kinds: &'static [&'static str],
    /// Field on a member-access node that holds the object (`a` in
    /// `a.b`).
    pub(super) member_object_field: &'static str,
    /// Field on a member-access node that holds the property (`b` in
    /// `a.b`).
    pub(super) member_property_field: &'static str,
    /// Node-kind names for identifiers.
    pub(super) identifier_kinds: &'static [&'static str],
    /// Node-kind names for numeric literals.
    pub(super) number_kinds: &'static [&'static str],
    /// Node-kind names for boolean literals.
    pub(super) bool_kinds: &'static [&'static str],
    /// Node-kind names for null / nil / None literals.
    pub(super) null_kinds: &'static [&'static str],
    /// Node-kind names for object / map / dict / struct literals.
    pub(super) object_kinds: &'static [&'static str],
    /// Node-kind names for array / list / slice literals.
    pub(super) array_kinds: &'static [&'static str],
    /// Node-kind names for everything that defines a function body in this
    /// language: declarations, methods, constructors, lambdas, closures and
    /// blocks. The one table function metrics, the symbol walk's shape
    /// detectors, call-argument shapes ([`crate::ArgShape::Function`]) and
    /// both flow analyses read.
    pub(super) function_kinds: &'static [&'static str],
    /// Node-kind names for template / formatted / interpolated strings.
    pub(super) template_kinds: &'static [&'static str],
    /// Node-kind names for binary-operator expressions.
    pub(super) binary_op_kinds: &'static [&'static str],
    /// A function body's final expression is its return value (Rust), so
    /// both flow analyses count it among the returns.
    pub(super) tail_returns: bool,
    /// A block's declarations end with it (`let`, `const`, `:=` and C-family
    /// locals), so both flow analyses restore outer bindings after one.
    pub(super) block_scoped: bool,
}

/// How a language spells string literals: which prefixes, quote runs and
/// escapes [`super::literal::decode_string_literal`] resolves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StringSyntax {
    /// `"…"`, `'…'` or `` `…` ``, single or triple quoted, with optional
    /// `b`/`r`/`f`/`u` prefixes; `r` or a raw node kind means raw.
    Quoted,
    /// Kotlin and Scala: triple quotes are raw; Scala interpolator prefixes.
    RawTriple,
    /// Swift: `#"…"#` raw literals and indentation-stripped `"""` blocks.
    Hashed,
    /// Rust: `b`/`c` prefixes and `r#"…"#` raw literals.
    Rust,
    /// C#: `@` verbatim, `$` interpolated, `"""` raw literals, `u8`.
    CSharp,
    /// C, C++ and Objective-C: encoding prefixes, `@`, `R"d(…)d"`.
    C,
    /// Lua: long brackets and decimal escapes.
    Lua,
    /// Elixir: heredocs with their closing-line margin.
    Elixir,
}

/// Where a call's arguments sit in its syntax.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ArgumentSyntax {
    /// One child, the [`LangConfig::arguments_field`] or the language's
    /// argument-list node, whose named children are the arguments.
    List,
    /// The [`LangConfig::arguments_field`] repeated once per argument (a Bash
    /// command's words).
    Repeated,
    /// Every named child of the call after its callee (Zig, whose grammar
    /// has no argument-list node).
    AfterCallee,
}

/// One of a language's surface-extraction queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum QueryKind {
    Imports,
    Functions,
    Classes,
}

impl QueryKind {
    #[cfg(test)]
    const ALL: [Self; 3] = [Self::Imports, Self::Functions, Self::Classes];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Imports => "imports",
            Self::Functions => "functions",
            Self::Classes => "classes",
        }
    }
}

/// Compile-once slots for one language's queries. `Query::new` parses the
/// S-expression and builds matcher state, so each query is compiled for the
/// first file that needs it and shared by every later one. A slot holds `None`
/// when its query failed to compile.
struct CompiledQueries {
    imports: OnceLock<Option<Query>>,
    functions: OnceLock<Option<Query>>,
    classes: OnceLock<Option<Query>>,
}

impl CompiledQueries {
    const fn new() -> Self {
        Self {
            imports: OnceLock::new(),
            functions: OnceLock::new(),
            classes: OnceLock::new(),
        }
    }
}

impl LangConfig {
    /// The language's stable label, [`Lang::name`].
    pub(super) const fn name(&self) -> &'static str {
        self.lang.name()
    }

    fn query_source(&self, kind: QueryKind) -> &'static str {
        match kind {
            QueryKind::Imports => self.import_query,
            QueryKind::Functions => self.function_query,
            QueryKind::Classes => self.class_query,
        }
    }

    /// Whether `node` is one of [`Self::function_kinds`]. Named only:
    /// Python's `lambda` keyword token shares its kind name with the
    /// expression it starts.
    pub(super) fn is_function(&self, node: tree_sitter::Node<'_>) -> bool {
        node.is_named() && self.function_kinds.contains(&node.kind())
    }

    /// The compiled `kind` query, or `None` when the language has none.
    ///
    /// A query that fails to compile (typically after a grammar bump renamed
    /// a node) is also `None`, so that language's imports, functions or
    /// classes go missing. That is logged once here, and the
    /// `every_language_query_compiles` test turns it into a build failure.
    pub(super) fn query(&'static self, kind: QueryKind) -> Option<&'static Query> {
        let slot = match kind {
            QueryKind::Imports => &self.compiled.imports,
            QueryKind::Functions => &self.compiled.functions,
            QueryKind::Classes => &self.compiled.classes,
        };
        slot.get_or_init(|| {
            let source = self.query_source(kind);
            if source.is_empty() {
                return None;
            }
            Query::new(&(self.language)(), source)
                .inspect_err(|error| {
                    tracing::error!(
                        language = self.name(),
                        query = kind.label(),
                        %error,
                        "tree-sitter query failed to compile; its symbols will be missing"
                    );
                })
                .ok()
        })
        .as_ref()
    }

    /// Whether `node`, whose kind is one of [`Self::call_kinds`], is a call.
    /// Perl spells exception handling `eval { … }` and loading a module
    /// `require Name`; only `eval EXPR`, `do FILE` and `require EXPR` run
    /// what a value holds.
    pub(super) fn is_call(&self, node: tree_sitter::Node<'_>) -> bool {
        self.call_kinds.contains(&node.kind())
            && (self.lang != Lang::Perl
                || match node.kind() {
                    "eval_expression" => node.named_child(0).is_some_and(|n| n.kind() != "block"),
                    "require_expression" => {
                        node.named_child(0).is_some_and(|n| n.kind() != "bareword")
                    }
                    _ => true,
                })
    }

    /// The callee of `call`, for both symbol and value-flow extraction: its
    /// `callee_field` child. Perl's `method_call_expression` keeps receiver
    /// and method on the call node itself (its first child is only the
    /// receiver), and its operators that run code have no callee node, so
    /// there the call is its own callee.
    pub(super) fn callee<'tree>(
        &self,
        call: tree_sitter::Node<'tree>,
    ) -> Option<tree_sitter::Node<'tree>> {
        if self.lang == Lang::Perl
            && matches!(
                call.kind(),
                "method_call_expression"
                    | "eval_expression"
                    | "require_expression"
                    | "command_string"
            )
        {
            return Some(call);
        }
        if self.lang == Lang::Kotlin {
            return self.call_head(call).named_child(0);
        }
        call.child_by_field_name(self.callee_field)
    }

    /// Lua distinguishes `object:method` from `object.field` in its grammar.
    /// Both retain an explicit receiver and a static member name; argument
    /// indexes continue to describe source-written arguments (not implicit self).
    pub(super) fn member_property<'tree>(
        &self,
        node: tree_sitter::Node<'tree>,
    ) -> Option<tree_sitter::Node<'tree>> {
        let field = if self.lang == Lang::Lua && node.kind() == "method_index_expression" {
            "method"
        } else {
            self.member_property_field
        };
        node.child_by_field_name(field)
    }

    /// The Kotlin grammar wraps `f(x) { lambda }` in an outer call whose
    /// first child is `f(x)`. It is one invocation, unlike `(f(x))(y)`.
    pub(super) fn call_head<'tree>(
        &self,
        call: tree_sitter::Node<'tree>,
    ) -> tree_sitter::Node<'tree> {
        if self.lang != Lang::Kotlin {
            return call;
        }
        let mut cursor = call.walk();
        let lambda = call
            .named_children(&mut cursor)
            .any(|n| n.kind() == "annotated_lambda");
        let mut cursor = call.walk();
        let own_args = call
            .named_children(&mut cursor)
            .any(|n| n.kind() == "value_arguments");
        if lambda
            && !own_args
            && let Some(inner) = call.named_child(0)
            && inner.kind() == "call_expression"
        {
            let mut cursor = inner.walk();
            if inner
                .named_children(&mut cursor)
                .any(|n| n.kind() == "value_arguments")
            {
                return inner;
            }
        }
        call
    }

    /// The argument nodes of `call`, in source order, for both symbol and
    /// value-flow extraction. Under [`ArgumentSyntax::List`], Perl's
    /// arguments field holds the expression itself unless it is a
    /// comma-separated `list_expression`, whose children are the arguments.
    pub(super) fn arguments<'tree>(
        &self,
        call: tree_sitter::Node<'tree>,
    ) -> Vec<tree_sitter::Node<'tree>> {
        let mut cursor = call.walk();
        if self.lang == Lang::Perl {
            match call.kind() {
                "command_string" => {
                    return call.child_by_field_name("content").into_iter().collect();
                }
                "eval_expression" | "require_expression" => {
                    let mut operand = call.named_child(0);
                    while let Some(node) = operand
                        && matches!(node.kind(), "filename" | "parenthesized_expression")
                        && let Some(inner) = node.named_child(0)
                    {
                        operand = Some(inner);
                    }
                    return operand.into_iter().collect();
                }
                _ => {}
            }
        }
        match self.argument_syntax {
            ArgumentSyntax::Repeated => call
                .children_by_field_name(self.arguments_field, &mut cursor)
                .collect(),
            ArgumentSyntax::AfterCallee => {
                let callee = self.callee(call).or_else(|| call.named_child(0));
                call.named_children(&mut cursor)
                    .filter(|arg| Some(arg.id()) != callee.map(|c| c.id()))
                    .collect()
            }
            ArgumentSyntax::List => match self.argument_list(call) {
                None => Vec::new(),
                Some(list) if self.lang == Lang::Perl && list.kind() != "list_expression" => {
                    vec![list]
                }
                Some(list) => list
                    .named_children(&mut cursor)
                    .filter(|arg| arg.kind() != "command_argument_sep" && !arg.is_extra())
                    .collect(),
            },
        }
    }

    /// Locate a call's argument list for both symbol and value-flow extraction.
    /// Elixir and Kotlin use immediate named argument-list children, not fields.
    /// Do not search descendants: a nested call or do-block owns its own args.
    pub(super) fn argument_list<'tree>(
        &self,
        node: tree_sitter::Node<'tree>,
    ) -> Option<tree_sitter::Node<'tree>> {
        let node = self.call_head(node);
        node.child_by_field_name(self.arguments_field).or_else(|| {
            let kind = match self.lang {
                Lang::Elixir => "arguments",
                Lang::Kotlin => "value_arguments",
                _ => return None,
            };
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .find(|child| child.kind() == kind)
        })
    }
}

/// Every language configuration, one per [`Lang`].
static ALL: [&LangConfig; Lang::COUNT] = [
    &JAVASCRIPT,
    &TYPESCRIPT,
    &PYTHON,
    &GO,
    &RUST,
    &JAVA,
    &BASH,
    &RUBY,
    &LUA,
    &CSHARP,
    &C,
    &SCALA,
    &OBJC,
    &KOTLIN,
    &SWIFT,
    &POWERSHELL,
    &PHP,
    &PERL,
    &GROOVY,
    &ZIG,
    &ELIXIR,
    &MAKEFILE,
    &CLOJURE,
    &CPP,
    &BATCH,
];

/// The configuration for `file_type`, or `None` when it has no grammar.
pub(super) fn config_for(file_type: FileType) -> Option<&'static LangConfig> {
    ALL.into_iter()
        .find(|config| config.lang.file_type() == file_type)
}

pub(super) fn config_named(name: &str) -> Option<&'static LangConfig> {
    ALL.into_iter().find(|config| config.name() == name)
}

/// The file type whose language is labelled `name` ([`Lang::name`]).
#[cfg(test)]
pub(super) fn file_type_named(name: &str) -> Option<FileType> {
    config_named(name).map(|config| config.lang.file_type())
}

static JAVASCRIPT: LangConfig = LangConfig {
    lang: Lang::JavaScript,
    language: || tree_sitter_javascript::LANGUAGE.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &["string", "template_string"],
    import_query: r#"
        (import_statement source: (string) @import)
        (call_expression
            function: (import)
            arguments: [
                (arguments . (string) @import)
                (arguments . (comment)+ . (string) @import)])
        (call_expression
            function: (identifier) @_fn
            arguments: (arguments (string) @import)
            (#eq? @_fn "require"))
    "#,
    function_query: r"
        (function_declaration name: (identifier) @fn)
        (method_definition name: (property_identifier) @fn)
        (generator_function_declaration name: (identifier) @fn)
    ",
    class_query: r"
        (class_declaration name: (identifier) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["call_expression", "new_expression"],
    callee_field: "function",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["member_expression"],
    member_object_field: "object",
    member_property_field: "property",
    identifier_kinds: &[
        "identifier",
        "property_identifier",
        "shorthand_property_identifier",
    ],
    number_kinds: &["number"],
    bool_kinds: &["true", "false"],
    null_kinds: &["null", "undefined"],
    object_kinds: &["object"],
    array_kinds: &["array"],
    function_kinds: &[
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "arrow_function",
        "method_definition",
    ],
    template_kinds: &["template_string"],
    binary_op_kinds: &["binary_expression"],
    tail_returns: false,
    block_scoped: true,
};

static TYPESCRIPT: LangConfig = LangConfig {
    lang: Lang::TypeScript,
    language: || tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &["string", "template_string"],
    import_query: r#"
        (import_statement source: (string) @import)
        (call_expression
            function: (import)
            arguments: [
                (arguments . (string) @import)
                (arguments . (comment)+ . (string) @import)])
        (call_expression
            function: (identifier) @_fn
            arguments: (arguments (string) @import)
            (#eq? @_fn "require"))
    "#,
    function_query: r"
        (function_declaration name: (identifier) @fn)
        (method_definition name: (property_identifier) @fn)
    ",
    class_query: r"
        (class_declaration name: (type_identifier) @class)
        (interface_declaration name: (type_identifier) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["call_expression", "new_expression"],
    callee_field: "function",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["member_expression"],
    member_object_field: "object",
    member_property_field: "property",
    identifier_kinds: &["identifier", "property_identifier", "type_identifier"],
    number_kinds: &["number"],
    bool_kinds: &["true", "false"],
    null_kinds: &["null", "undefined"],
    object_kinds: &["object"],
    array_kinds: &["array"],
    function_kinds: &[
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "arrow_function",
        "method_definition",
    ],
    template_kinds: &["template_string"],
    binary_op_kinds: &["binary_expression"],
    tail_returns: false,
    block_scoped: true,
};

static PYTHON: LangConfig = LangConfig {
    lang: Lang::Python,
    language: || tree_sitter_python::LANGUAGE.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &["string"],
    import_query: r"
        (import_statement name: (aliased_import) @import)
        (import_statement name: (dotted_name) @import)
        (import_from_statement module_name: (dotted_name) @import)
        (import_from_statement module_name: (relative_import) @import)
        (import_from_statement name: (aliased_import) @import)
        (import_from_statement name: (dotted_name) @import)
    ",
    function_query: r"
        (function_definition name: (identifier) @fn)
    ",
    class_query: r"
        (class_definition name: (identifier) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["call"],
    callee_field: "function",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["attribute"],
    member_object_field: "object",
    member_property_field: "attribute",
    identifier_kinds: &["identifier"],
    number_kinds: &["integer", "float"],
    bool_kinds: &["true", "false"],
    null_kinds: &["none"],
    object_kinds: &["dictionary"],
    array_kinds: &["list", "tuple", "set"],
    function_kinds: &["function_definition", "lambda"],
    template_kinds: &["string"],
    binary_op_kinds: &["binary_operator"],
    tail_returns: false,
    block_scoped: false,
};

static GO: LangConfig = LangConfig {
    lang: Lang::Go,
    language: || tree_sitter_go::LANGUAGE.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &["interpreted_string_literal", "raw_string_literal"],
    import_query: r"
        (import_spec path: (interpreted_string_literal) @import)
    ",
    function_query: r"
        (function_declaration name: (identifier) @fn)
        (method_declaration name: (field_identifier) @fn)
    ",
    class_query: r"
        (type_spec name: (type_identifier) @class type: (struct_type))
        (type_spec name: (type_identifier) @class type: (interface_type))
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["call_expression"],
    callee_field: "function",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["selector_expression"],
    member_object_field: "operand",
    member_property_field: "field",
    identifier_kinds: &[
        "identifier",
        "field_identifier",
        "type_identifier",
        "package_identifier",
    ],
    number_kinds: &["int_literal", "float_literal", "imaginary_literal"],
    bool_kinds: &["true", "false"],
    null_kinds: &["nil"],
    object_kinds: &["composite_literal"],
    array_kinds: &["composite_literal"],
    function_kinds: &["function_declaration", "method_declaration", "func_literal"],
    template_kinds: &[],
    binary_op_kinds: &["binary_expression"],
    tail_returns: false,
    block_scoped: true,
};

static RUST: LangConfig = LangConfig {
    lang: Lang::Rust,
    language: || tree_sitter_rust::LANGUAGE.into(),
    strings: StringSyntax::Rust,
    string_kinds: &["string_literal", "raw_string_literal"],
    import_query: r"
        (use_declaration argument: (scoped_identifier path: (identifier) @import))
        (use_declaration argument: (identifier) @import)
    ",
    function_query: r"
        (function_item name: (identifier) @fn)
    ",
    class_query: r"
        (struct_item name: (type_identifier) @class)
        (enum_item name: (type_identifier) @class)
        (trait_item name: (type_identifier) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["call_expression"],
    callee_field: "function",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["field_expression"],
    member_object_field: "value",
    member_property_field: "field",
    identifier_kinds: &["identifier", "field_identifier", "type_identifier"],
    number_kinds: &["integer_literal", "float_literal"],
    bool_kinds: &["boolean_literal"],
    null_kinds: &[],
    object_kinds: &["struct_expression"],
    array_kinds: &["array_expression"],
    function_kinds: &["function_item", "closure_expression"],
    template_kinds: &[],
    binary_op_kinds: &["binary_expression"],
    tail_returns: true,
    block_scoped: true,
};

static JAVA: LangConfig = LangConfig {
    lang: Lang::Java,
    language: || tree_sitter_java::LANGUAGE.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &["string_literal"],
    import_query: r"
        (import_declaration (scoped_identifier) @import)
        (import_declaration (identifier) @import)
    ",
    function_query: r"
        (method_declaration name: (identifier) @fn)
        (constructor_declaration name: (identifier) @fn)
    ",
    class_query: r"
        (class_declaration name: (identifier) @class)
        (interface_declaration name: (identifier) @class)
        (enum_declaration name: (identifier) @class)
        (record_declaration name: (identifier) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["method_invocation", "object_creation_expression"],
    callee_field: "name",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["field_access"],
    member_object_field: "object",
    member_property_field: "field",
    identifier_kinds: &["identifier"],
    number_kinds: &[
        "decimal_integer_literal",
        "hex_integer_literal",
        "decimal_floating_point_literal",
    ],
    bool_kinds: &["true", "false"],
    null_kinds: &["null_literal"],
    object_kinds: &[],
    array_kinds: &["array_initializer"],
    function_kinds: &[
        "method_declaration",
        "constructor_declaration",
        "compact_constructor_declaration",
        "lambda_expression",
    ],
    template_kinds: &[],
    binary_op_kinds: &["binary_expression"],
    tail_returns: false,
    block_scoped: true,
};

static BASH: LangConfig = LangConfig {
    lang: Lang::Bash,
    language: || tree_sitter_bash::LANGUAGE.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &["string", "raw_string"],
    import_query: r#"
        (command
            name: (command_name) @_cmd
            argument: [(word) (string) (raw_string)] @import
            (#match? @_cmd "^(source|\\.)$"))
    "#,
    function_query: r"
        (function_definition name: (word) @fn)
    ",
    class_query: "",
    compiled: CompiledQueries::new(),
    call_kinds: &["command"],
    callee_field: "name",
    arguments_field: "argument",
    argument_syntax: ArgumentSyntax::Repeated,
    member_kinds: &[],
    member_object_field: "",
    member_property_field: "",
    identifier_kinds: &["command_name", "word", "variable_name"],
    number_kinds: &["number"],
    bool_kinds: &[],
    null_kinds: &[],
    object_kinds: &[],
    array_kinds: &["array"],
    function_kinds: &["function_definition"],
    template_kinds: &[],
    binary_op_kinds: &[],
    tail_returns: false,
    block_scoped: false,
};

static RUBY: LangConfig = LangConfig {
    lang: Lang::Ruby,
    language: || tree_sitter_ruby::LANGUAGE.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &["string", "string_array", "symbol_array", "heredoc_body"],
    import_query: r#"
        (call
            method: (identifier) @_fn
            arguments: (argument_list (string (string_content) @import))
            (#match? @_fn "^(require|require_relative|load|autoload)$"))
    "#,
    function_query: r"
        (method name: (identifier) @fn)
        (singleton_method name: (identifier) @fn)
    ",
    class_query: r"
        (class name: (constant) @class)
        (module name: (constant) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["call"],
    callee_field: "method",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["call"],
    member_object_field: "receiver",
    member_property_field: "method",
    identifier_kinds: &[
        "identifier",
        "constant",
        "instance_variable",
        "class_variable",
    ],
    number_kinds: &["integer", "float"],
    bool_kinds: &["true", "false"],
    null_kinds: &["nil"],
    object_kinds: &["hash"],
    array_kinds: &["array"],
    function_kinds: &["method", "singleton_method", "lambda", "block", "do_block"],
    template_kinds: &["string"],
    binary_op_kinds: &["binary"],
    tail_returns: false,
    block_scoped: false,
};

static LUA: LangConfig = LangConfig {
    lang: Lang::Lua,
    language: || tree_sitter_lua::LANGUAGE.into(),
    strings: StringSyntax::Lua,
    string_kinds: &["string"],
    import_query: r#"
        (function_call
            name: (identifier) @_fn
            arguments: (arguments (string (string_content) @import))
            (#eq? @_fn "require"))
    "#,
    function_query: r"
        (function_declaration name: (identifier) @fn)
        (function_declaration name: (dot_index_expression field: (identifier) @fn))
    ",
    class_query: "",
    compiled: CompiledQueries::new(),
    call_kinds: &["function_call"],
    callee_field: "name",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["dot_index_expression", "method_index_expression"],
    member_object_field: "table",
    member_property_field: "field",
    identifier_kinds: &["identifier"],
    number_kinds: &["number"],
    bool_kinds: &["true", "false"],
    null_kinds: &["nil"],
    object_kinds: &["table_constructor"],
    array_kinds: &["table_constructor"],
    function_kinds: &["function_declaration", "function_definition"],
    template_kinds: &[],
    binary_op_kinds: &["binary_expression"],
    tail_returns: false,
    block_scoped: false,
};

static CSHARP: LangConfig = LangConfig {
    lang: Lang::CSharp,
    language: || tree_sitter_c_sharp::LANGUAGE.into(),
    strings: StringSyntax::CSharp,
    string_kinds: &[
        "string_literal",
        "verbatim_string_literal",
        "raw_string_literal",
        "interpolated_string_expression",
    ],
    import_query: r"
        (using_directive (identifier) @import)
        (using_directive (qualified_name) @import)
    ",
    function_query: r"
        (method_declaration name: (identifier) @fn)
        (constructor_declaration name: (identifier) @fn)
        (local_function_statement name: (identifier) @fn)
    ",
    class_query: r"
        (class_declaration name: (identifier) @class)
        (interface_declaration name: (identifier) @class)
        (struct_declaration name: (identifier) @class)
        (record_declaration name: (identifier) @class)
        (enum_declaration name: (identifier) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["invocation_expression", "object_creation_expression"],
    callee_field: "function",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["member_access_expression"],
    member_object_field: "expression",
    member_property_field: "name",
    identifier_kinds: &["identifier"],
    number_kinds: &["integer_literal", "real_literal"],
    bool_kinds: &["boolean_literal"],
    null_kinds: &["null_literal"],
    object_kinds: &[
        "anonymous_object_creation_expression",
        "initializer_expression",
    ],
    array_kinds: &[
        "array_creation_expression",
        "implicit_array_creation_expression",
    ],
    function_kinds: &[
        "method_declaration",
        "constructor_declaration",
        "local_function_statement",
        "lambda_expression",
        "anonymous_method_expression",
    ],
    template_kinds: &["interpolated_string_expression"],
    binary_op_kinds: &["binary_expression"],
    tail_returns: false,
    block_scoped: true,
};

static C: LangConfig = LangConfig {
    lang: Lang::C,
    language: || tree_sitter_c::LANGUAGE.into(),
    strings: StringSyntax::C,
    string_kinds: &["string_literal"],
    import_query: r"
        (preproc_include path: (system_lib_string) @import)
        (preproc_include path: (string_literal) @import)
    ",
    function_query: r"
        (function_definition
            declarator: (function_declarator declarator: (identifier) @fn))
        (function_definition
            declarator: (pointer_declarator
                declarator: (function_declarator declarator: (identifier) @fn)))
    ",
    class_query: r"
        (struct_specifier name: (type_identifier) @class)
        (union_specifier name: (type_identifier) @class)
        (enum_specifier name: (type_identifier) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["call_expression"],
    callee_field: "function",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    // C has no `a.b` member-access node-kind separate from struct-field
    // dereferences (`field_expression`) but field-access is only one
    // dotted-form so we wire it up:
    member_kinds: &["field_expression"],
    member_object_field: "argument",
    member_property_field: "field",
    identifier_kinds: &["identifier", "field_identifier", "type_identifier"],
    number_kinds: &["number_literal"],
    bool_kinds: &["true", "false"],
    null_kinds: &["null"],
    object_kinds: &["initializer_list"],
    array_kinds: &["initializer_list"],
    function_kinds: &["function_definition"],
    template_kinds: &[],
    binary_op_kinds: &["binary_expression"],
    tail_returns: false,
    block_scoped: true,
};

/// C++ shares the external C-family file type while publishing its actual
/// parser dialect as source.language=cpp.
pub(super) static CPP: LangConfig = LangConfig {
    lang: Lang::Cpp,
    language: || tree_sitter_cpp::LANGUAGE.into(),
    strings: StringSyntax::C,
    string_kinds: &["string_literal", "raw_string_literal"],
    function_query: r"
        (function_definition
            declarator: (function_declarator declarator: (identifier) @fn))
        (function_definition
            declarator: (pointer_declarator
                declarator: (function_declarator declarator: (identifier) @fn)))
        (function_definition
            declarator: (function_declarator
                declarator: (qualified_identifier name: (identifier) @fn)))
    ",
    class_query: r"
        (struct_specifier name: (type_identifier) @class)
        (union_specifier name: (type_identifier) @class)
        (enum_specifier name: (type_identifier) @class)
        (class_specifier name: (type_identifier) @class)
    ",
    compiled: CompiledQueries::new(),
    function_kinds: &["function_definition", "lambda_expression"],
    block_scoped: true,
    ..C
};

static SCALA: LangConfig = LangConfig {
    lang: Lang::Scala,
    language: || tree_sitter_scala::LANGUAGE.into(),
    strings: StringSyntax::RawTriple,
    string_kinds: &["string", "interpolated_string_expression"],
    import_query: r"
        (import_declaration (identifier) @import)
    ",
    function_query: r"
        (function_definition name: (identifier) @fn)
    ",
    class_query: r"
        (class_definition name: (identifier) @class)
        (object_definition name: (identifier) @class)
        (trait_definition name: (identifier) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["call_expression"],
    callee_field: "function",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["field_expression"],
    member_object_field: "value",
    member_property_field: "field",
    identifier_kinds: &["identifier", "type_identifier"],
    number_kinds: &["integer_literal", "floating_point_literal"],
    bool_kinds: &["boolean_literal"],
    null_kinds: &["null_literal"],
    object_kinds: &[],
    array_kinds: &[],
    function_kinds: &["function_definition", "lambda_expression"],
    template_kinds: &["interpolated_string_expression"],
    binary_op_kinds: &["infix_expression"],
    tail_returns: false,
    block_scoped: false,
};

static OBJC: LangConfig = LangConfig {
    lang: Lang::ObjC,
    language: || tree_sitter_objc::LANGUAGE.into(),
    strings: StringSyntax::C,
    string_kinds: &["string_literal"],
    import_query: r"
        (preproc_include path: (system_lib_string) @import)
        (preproc_include path: (string_literal) @import)
    ",
    function_query: r"
        (function_definition
            declarator: (function_declarator declarator: (identifier) @fn))
        (method_definition (identifier) @fn)
    ",
    class_query: r"
        (class_interface (identifier) @class)
        (class_implementation (identifier) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["call_expression", "message_expression"],
    callee_field: "function",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["field_expression"],
    member_object_field: "argument",
    member_property_field: "field",
    identifier_kinds: &["identifier", "field_identifier", "type_identifier"],
    number_kinds: &["number_literal"],
    bool_kinds: &["true", "false"],
    null_kinds: &["null", "nil"],
    object_kinds: &["dictionary_literal", "initializer_list"],
    array_kinds: &["array_literal", "initializer_list"],
    function_kinds: &["function_definition", "method_definition", "block_literal"],
    template_kinds: &[],
    binary_op_kinds: &["binary_expression"],
    tail_returns: false,
    block_scoped: false,
};

static KOTLIN: LangConfig = LangConfig {
    lang: Lang::Kotlin,
    language: || tree_sitter_kotlin_ng::LANGUAGE.into(),
    strings: StringSyntax::RawTriple,
    string_kinds: &[
        "string_literal",
        "multiline_string_literal",
        "character_literal",
    ],
    import_query: r"
        (import (qualified_identifier) @import)
    ",
    function_query: r"
        (function_declaration name: (identifier) @fn)
    ",
    class_query: r"
        (class_declaration name: (identifier) @class)
        (object_declaration name: (identifier) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["call_expression"],
    callee_field: "",
    arguments_field: "",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["navigation_expression"],
    member_object_field: "",
    member_property_field: "",
    identifier_kinds: &["identifier", "simple_identifier"],
    number_kinds: &["number_literal", "real_literal"],
    bool_kinds: &["boolean_literal"],
    null_kinds: &["null_literal"],
    object_kinds: &[],
    array_kinds: &[],
    function_kinds: &[
        "function_declaration",
        "secondary_constructor",
        "anonymous_function",
        "lambda_literal",
    ],
    template_kinds: &["string_literal"],
    binary_op_kinds: &["binary_expression", "infix_expression"],
    tail_returns: false,
    block_scoped: false,
};

static SWIFT: LangConfig = LangConfig {
    lang: Lang::Swift,
    language: || tree_sitter_swift::LANGUAGE.into(),
    strings: StringSyntax::Hashed,
    string_kinds: &[
        "line_string_literal",
        "multi_line_string_literal",
        "raw_string_literal",
    ],
    import_query: r"
        (import_declaration (identifier) @import)
    ",
    function_query: r#"
        (function_declaration name: (simple_identifier) @fn)
        (init_declaration "init" @fn)
    "#,
    class_query: r"
        (class_declaration name: (type_identifier) @class)
        (protocol_declaration name: (type_identifier) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["call_expression"],
    callee_field: "",
    arguments_field: "",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["navigation_expression"],
    member_object_field: "target",
    member_property_field: "suffix",
    identifier_kinds: &["simple_identifier", "type_identifier"],
    number_kinds: &["integer_literal", "real_literal", "hex_literal"],
    bool_kinds: &["boolean_literal"],
    null_kinds: &["nil"],
    object_kinds: &["dictionary_literal"],
    array_kinds: &["array_literal"],
    function_kinds: &["function_declaration", "lambda_literal"],
    template_kinds: &["line_string_literal"],
    binary_op_kinds: &[
        "additive_expression",
        "multiplicative_expression",
        "comparison_expression",
    ],
    tail_returns: false,
    block_scoped: false,
};

static POWERSHELL: LangConfig = LangConfig {
    lang: Lang::PowerShell,
    language: || tree_sitter_powershell::LANGUAGE.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &[
        "string_literal",
        "expandable_string_literal",
        "verbatim_string_characters",
    ],
    // PowerShell loads modules via the `Import-Module` cmdlet and
    // dot-sources scripts via the `.` invocation operator. The grammar
    // models a cmdlet invocation as a `command` node where
    // `command_name` carries the cmdlet name and `command_elements`
    // holds the arguments.
    import_query: r#"
        (command
            command_name: (command_name) @_cmd
            command_elements: (command_elements) @import
            (#match? @_cmd "^(Import-Module|Add-PSSnapin|Using)$"))
    "#,
    function_query: r"
        (function_statement (function_name) @fn)
    ",
    class_query: r"
        (class_statement (simple_name) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["command"],
    callee_field: "command_name",
    arguments_field: "command_elements",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &[],
    member_object_field: "",
    member_property_field: "",
    identifier_kinds: &["variable", "simple_name", "generic_token", "command_name"],
    number_kinds: &["integer_literal", "real_literal", "decimal_integer_literal"],
    bool_kinds: &[],
    null_kinds: &[],
    object_kinds: &["hash_literal_expression"],
    array_kinds: &["array_expression", "array_literal_expression"],
    function_kinds: &[
        "function_statement",
        "class_method_definition",
        "script_block_expression",
    ],
    template_kinds: &["expandable_string_literal"],
    binary_op_kinds: &[
        "additive_expression",
        "multiplicative_expression",
        "comparison_expression",
    ],
    tail_returns: false,
    block_scoped: false,
};

static PHP: LangConfig = LangConfig {
    lang: Lang::Php,
    language: || tree_sitter_php::LANGUAGE_PHP.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &["string", "string_content", "heredoc_body"],
    import_query: r"
        (namespace_use_clause (qualified_name) @import)
        (namespace_use_clause (name) @import)
        (require_expression (string) @import)
        (require_once_expression (string) @import)
        (include_expression (string) @import)
        (include_once_expression (string) @import)
    ",
    function_query: r"
        (function_definition name: (name) @fn)
        (method_declaration name: (name) @fn)
    ",
    class_query: r"
        (class_declaration name: (name) @class)
        (interface_declaration name: (name) @class)
        (trait_declaration name: (name) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &[
        "function_call_expression",
        "member_call_expression",
        "scoped_call_expression",
    ],
    callee_field: "function",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["member_access_expression"],
    member_object_field: "object",
    member_property_field: "name",
    identifier_kinds: &["name", "variable_name"],
    number_kinds: &["integer", "float"],
    bool_kinds: &["boolean"],
    null_kinds: &["null"],
    object_kinds: &["array_creation_expression"],
    array_kinds: &["array_creation_expression"],
    function_kinds: &[
        "function_definition",
        "method_declaration",
        "anonymous_function",
        "arrow_function",
    ],
    template_kinds: &[],
    binary_op_kinds: &["binary_expression"],
    tail_returns: false,
    block_scoped: false,
};

static PERL: LangConfig = LangConfig {
    lang: Lang::Perl,
    language: || ts_parser_perl::LANGUAGE.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &[
        "string_literal",
        "interpolated_string_literal",
        "heredoc_content",
    ],
    import_query: r"
        (use_statement (package) @import)
        (require_expression (bareword) @import)
    ",
    function_query: r"
        (subroutine_declaration_statement name: (bareword) @fn)
    ",
    class_query: r"
        (package_statement (package) @class)
        (class_statement (package) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &[
        "function_call_expression",
        // The Perl grammar uses this for ordinary calls without parentheses.
        // It has the same function/arguments fields as a parenthesized call.
        "ambiguous_function_call_expression",
        "method_call_expression",
        // Operators that run code or a command. `LangConfig::is_call` leaves
        // out the block and bareword forms of the first two.
        "eval_expression",
        "require_expression",
        "command_string",
    ],
    callee_field: "function",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["method_call_expression"],
    member_object_field: "invocant",
    member_property_field: "method",
    identifier_kinds: &[
        "scalar_variable",
        "array_variable",
        "hash_variable",
        "bareword",
    ],
    number_kinds: &["number"],
    bool_kinds: &["boolean"],
    null_kinds: &["undef_expression"],
    object_kinds: &["anonymous_hash_expression", "hash"],
    array_kinds: &["anonymous_array_expression", "array"],
    function_kinds: &[
        "subroutine_declaration_statement",
        "method_declaration_statement",
        "anonymous_subroutine_expression",
        "anonymous_method_expression",
    ],
    template_kinds: &["interpolated_string_literal"],
    binary_op_kinds: &["binary_expression"],
    tail_returns: true,
    block_scoped: false,
};

static GROOVY: LangConfig = LangConfig {
    lang: Lang::Groovy,
    language: || tree_sitter_groovy::LANGUAGE.into(),
    strings: StringSyntax::Quoted,
    // This grammar retains Java's node name for Groovy single-quoted
    // strings. Their contents are string values, including multi-byte text.
    string_kinds: &["string_literal", "character_literal"],
    import_query: r"
        (import_declaration (scoped_identifier) @import)
        (import_declaration (identifier) @import)
    ",
    function_query: r"
        (method_declaration name: (identifier) @fn)
        (function_definition name: (identifier) @fn)
    ",
    class_query: r"
        (class_declaration name: (identifier) @class)
    ",
    compiled: CompiledQueries::new(),
    call_kinds: &["method_invocation", "juxt_function_call"],
    callee_field: "name",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["method_invocation"],
    member_object_field: "object",
    member_property_field: "name",
    identifier_kinds: &["identifier"],
    number_kinds: &[
        "decimal_integer_literal",
        "hex_integer_literal",
        "decimal_floating_point_literal",
    ],
    bool_kinds: &["true", "false"],
    null_kinds: &["null_literal"],
    object_kinds: &["map"],
    array_kinds: &["list", "array_literal"],
    function_kinds: &[
        "function_definition",
        "method_declaration",
        "constructor_declaration",
        "closure",
        "lambda_expression",
    ],
    template_kinds: &["string_interpolation"],
    binary_op_kinds: &["binary_expression"],
    tail_returns: false,
    block_scoped: false,
};

static ZIG: LangConfig = LangConfig {
    lang: Lang::Zig,
    language: || tree_sitter_zig::LANGUAGE.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &["string", "multiline_string"],
    import_query: r#"
        (builtin_function
            (builtin_identifier) @_fn
            (arguments (string (string_content) @import))
            (#any-of? @_fn "@import" "@cImport"))
    "#,
    function_query: r"
        (function_declaration name: (identifier) @fn)
    ",
    class_query: "",
    compiled: CompiledQueries::new(),
    call_kinds: &["call_expression"],
    callee_field: "function",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::AfterCallee,
    member_kinds: &["field_expression"],
    member_object_field: "object",
    // tree-sitter-zig names the right-hand side of a field expression
    // `member` (not `field`, which is used by several other grammars).
    // Keeping this aligned with node-types.json is what lets static call
    // targets such as `ch.txtFields` and member chains surface in facts.
    member_property_field: "member",
    identifier_kinds: &["identifier", "builtin_identifier"],
    number_kinds: &["integer", "float"],
    // Zig uses a single `boolean` node kind for both true and false.
    bool_kinds: &["boolean"],
    null_kinds: &["null"],
    object_kinds: &["struct_initializer", "anonymous_struct_initializer"],
    array_kinds: &[],
    function_kinds: &["function_declaration"],
    template_kinds: &[],
    binary_op_kinds: &["binary_expression"],
    tail_returns: false,
    block_scoped: false,
};

static ELIXIR: LangConfig = LangConfig {
    lang: Lang::Elixir,
    language: || tree_sitter_elixir::LANGUAGE.into(),
    strings: StringSyntax::Elixir,
    string_kinds: &["string", "charlist"],
    import_query: r#"
        (call
            target: (identifier) @_fn
            (arguments (alias) @import)
            (#any-of? @_fn "alias" "import" "require" "use"))
    "#,
    function_query: r#"
        (call
            target: (identifier) @_fn
            (arguments (call target: (identifier) @fn))
            (#any-of? @_fn "def" "defp" "defmacro" "defmacrop"))
    "#,
    class_query: r#"
        (call
            target: (identifier) @_fn
            (arguments (alias) @class)
            (#eq? @_fn "defmodule"))
    "#,
    compiled: CompiledQueries::new(),
    call_kinds: &["call"],
    callee_field: "target",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &["dot"],
    member_object_field: "left",
    member_property_field: "right",
    identifier_kinds: &["identifier", "alias", "atom"],
    number_kinds: &["integer", "float"],
    bool_kinds: &["boolean"],
    null_kinds: &["nil"],
    object_kinds: &["map", "struct"],
    array_kinds: &["list", "tuple"],
    function_kinds: &["anonymous_function"],
    template_kinds: &["interpolation"],
    binary_op_kinds: &["binary_operator"],
    tail_returns: false,
    block_scoped: false,
};

static MAKEFILE: LangConfig = LangConfig {
    lang: Lang::Makefile,
    language: || tree_sitter_make::LANGUAGE.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &["string"],
    import_query: r"
        (include_directive (list (word) @import))
    ",
    // Rules in Make are the closest analogue to "functions" — the
    // target name(s) of each rule.
    function_query: r"
        (rule (targets (word) @fn))
    ",
    class_query: "",
    compiled: CompiledQueries::new(),
    call_kinds: &["function_call", "shell_function"],
    callee_field: "function",
    arguments_field: "arguments",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &[],
    member_object_field: "",
    member_property_field: "",
    identifier_kinds: &["word", "variable_reference"],
    number_kinds: &[],
    bool_kinds: &[],
    null_kinds: &[],
    object_kinds: &[],
    array_kinds: &["list"],
    function_kinds: &[],
    template_kinds: &[],
    binary_op_kinds: &[],
    tail_returns: false,
    block_scoped: false,
};

// Clojure / ClojureScript / EDN (Lisp). The grammar is S-expression based:
// every call/special-form is a `list_lit` with positional children (no named
// callee/arguments fields), so call-name extraction doesn't apply, but strings
// (`str_lit`), symbols (`sym_lit`), literals, and the AST shape are all
// recovered — which is what trait matching needs. `;` line comments.
static CLOJURE: LangConfig = LangConfig {
    lang: Lang::Clojure,
    language: || tree_sitter_clojure::LANGUAGE.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &["str_lit", "regex_lit"],
    import_query: "",
    function_query: "",
    class_query: "",
    compiled: CompiledQueries::new(),
    call_kinds: &["list_lit"],
    callee_field: "",
    arguments_field: "",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &[],
    member_object_field: "",
    member_property_field: "",
    identifier_kinds: &["sym_lit"],
    number_kinds: &["num_lit"],
    bool_kinds: &["bool_lit"],
    null_kinds: &["nil_lit"],
    object_kinds: &["map_lit", "ns_map_lit"],
    array_kinds: &["vec_lit"],
    function_kinds: &["anon_fn_lit"],
    template_kinds: &[],
    binary_op_kinds: &[],
    tail_returns: false,
    block_scoped: false,
};

// Windows Batch / CMD. Commands are `cmd` statements (no C-like callee/argument
// fields), but command names, variables, strings, and integers are recovered.
// `REM` / `::` line comments.
static BATCH: LangConfig = LangConfig {
    lang: Lang::Batch,
    language: || tree_sitter_batch::LANGUAGE.into(),
    strings: StringSyntax::Quoted,
    string_kinds: &["string"],
    import_query: "",
    function_query: "",
    class_query: "",
    compiled: CompiledQueries::new(),
    call_kinds: &["cmd", "call_stmt", "macro_invocation"],
    callee_field: "",
    arguments_field: "",
    argument_syntax: ArgumentSyntax::List,
    member_kinds: &[],
    member_object_field: "",
    member_property_field: "",
    identifier_kinds: &["command_name", "variable_name", "variable_reference"],
    number_kinds: &["integer"],
    bool_kinds: &[],
    null_kinds: &[],
    object_kinds: &[],
    array_kinds: &[],
    function_kinds: &[],
    template_kinds: &[],
    binary_op_kinds: &[],
    tail_returns: false,
    block_scoped: false,
};

#[cfg(test)]
mod tests;
