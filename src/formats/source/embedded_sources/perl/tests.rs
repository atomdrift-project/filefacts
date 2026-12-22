use crate::OpenOptions;
use serde_json::Value;

/// The `(language, text)` of each `embedded.sources` entry of `source`.
fn embedded(path: &str, source: &str) -> Vec<(String, String)> {
    let parsed = OpenOptions::new()
        .path(std::path::Path::new(path))
        .open(source.as_bytes());
    let values = parsed.values().as_json();
    let Some(list) = values
        .pointer("/embedded/sources")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    list.iter()
        .map(|entry| {
            let at = |key: &str| usize::try_from(entry[key].as_u64().unwrap()).unwrap();
            let (offset, size) = (at("offset"), at("size"));
            (
                entry["language"].as_str().unwrap().to_string(),
                source[offset..offset + size].to_string(),
            )
        })
        .collect()
}

fn one(language: &str, text: &str) -> Vec<(String, String)> {
    vec![(language.to_string(), text.to_string())]
}

#[test]
fn inline_source_is_located_however_it_is_given() {
    let code = "int f() { return system(\"id\"); }";
    for source in [
        format!("package Foo;\nuse Inline C => q{{{code}}};\n1;\n"),
        format!("package Foo;\nuse Inline 'C' => '{code}', LIBS => '-lm';\n1;\n"),
        format!("package Foo;\nuse Inline CPP => q[{code}];\n1;\n"),
        format!("package Foo;\nInline->bind(C => q{{{code}}});\n1;\n"),
        format!(
            "package Foo;\nmy $tcc = FFI::TinyCC->new;\n$tcc->compile_string(q{{{code}}});\n1;\n"
        ),
    ] {
        assert_eq!(embedded("Foo.pm", &source), one("c", code), "{source}");
    }
    let line = format!("{code}\n");
    for source in [
        format!(
            "package Foo;\nprint <<A;\nhello\nA\nuse Inline C => <<'END_C';\n{line}END_C\n1;\n"
        ),
        format!("package Foo;\nuse Inline C => 'DATA';\n1;\n__DATA__\n__C__\n{line}"),
        format!("package Foo;\nuse Inline C;\n1;\n__END__\n__C__\n{line}"),
    ] {
        assert_eq!(embedded("Foo.pm", &source), one("c", &line), "{source}");
    }
    assert_eq!(
        embedded(
            "Foo.pm",
            "package Foo;\nuse Inline Python => <<'PY';\nimport os\nos.getpid()\nPY\n1;\n"
        ),
        one("python", "import os\nos.getpid()\n")
    );
}

#[test]
fn perl_that_compiles_nothing_lists_nothing() {
    for source in [
        "package Foo;\nuse Inline C => 'src/fast.c';\n1;\n__DATA__\n__NOTES__\nint f() { return 1; }\n",
        "package Foo;\nuse Inline C => $code;\n1;\n",
        "package Foo;\n# Inline is not used\nmy %h = (C => 'int f() { return 1; }');\n1;\n",
        "package Foo;\nuse Inline;\nuse Inline C => ;\nInline->bind();\n$t->compile_string();\n1;\n",
    ] {
        let found = embedded("Foo.pm", source);
        assert!(
            found.iter().all(|(_, text)| text == "src/fast.c"),
            "{source}: {found:?}"
        );
    }
}

#[test]
fn template_blocks_are_perl() {
    let code = "\nmy $out = `uptime`;\n";
    for (open, close) in super::TEMPLATE_BLOCKS {
        let source = format!("<html><body>\n<p>Hello</p>\n{open}{code}{close}\n</body></html>\n");
        for path in ["index.html", "index.tt", "autohandler"] {
            assert_eq!(embedded(path, &source), one("perl", code), "{path} {open}");
        }
    }
    assert_eq!(
        embedded("index.html", "<html>100%<%init>my $x = 1;\n</html>"),
        vec![]
    );
}

#[test]
fn a_parenthesized_import_list_is_read() {
    let code = "int f() { return system(\"id\"); }";
    assert_eq!(
        embedded(
            "Foo.pm",
            &format!("package Foo;\nuse Inline (C => q{{{code}}});\n1;\n")
        ),
        one("c", code)
    );
}

#[test]
fn a_stray_byte_does_not_hide_inline_source() {
    let source = b"package Foo;\n# \xff\nuse Inline C => q{int f() { return 1; }};\n1;\n";
    let parsed = OpenOptions::new()
        .path(std::path::Path::new("Foo.pm"))
        .open(source);
    let entry = parsed.values().as_json()["embedded"]["sources"][0].clone();
    assert_eq!(entry["language"], "c");
    assert_eq!(entry["offset"], 35);
}

#[test]
fn each_heredoc_keeps_its_own_body() {
    let calls: String = (0..20)
        .map(|i| format!("$t->compile_string(<<A);\nint f{i:02}();\nA\n"))
        .collect();
    let found = embedded("Foo.pm", &format!("package Foo;\n{calls}1;\n"));
    let bodies: Vec<String> = found.into_iter().map(|(_, body)| body).collect();
    let expected: Vec<String> = (0..20).map(|i| format!("int f{i:02}();\n")).collect();
    assert_eq!(bodies, expected);
}

#[test]
fn a_file_with_more_sources_than_are_listed_says_so() {
    let cut = |path: &str, source: String| {
        let parsed = OpenOptions::new()
            .path(std::path::Path::new(path))
            .open(source.as_bytes());
        parsed
            .errors()
            .iter()
            .any(|e| e.kind == crate::DiagnosticKind::Truncated)
    };
    let inline = "use Inline C => q{int f(){ return 1; }};\n";
    let block = "<%init>my $a = 1;</%init>";
    for (count, expected) in [(20, false), (super::MAX_SOURCES + 1, true)] {
        let perl = format!("package Foo;\n{}1;\n", inline.repeat(count));
        assert_eq!(cut("Foo.pm", perl), expected);
        let page = format!("<html><body>{}</body></html>", block.repeat(count));
        assert_eq!(cut("index.html", page), expected);
    }
}

#[test]
fn template_toolkit_tags_may_trim_or_drop_whitespace() {
    for (open, close) in [
        ("[%- PERL -%]", "[%- END -%]"),
        ("[%PERL%]", "[%END%]"),
        ("[%~ RAWPERL =%]", "[%  END\n%]"),
    ] {
        let source = format!("Hello\n{open} system('id'); {close}\n[% PERLISH %] text [% END %]\n");
        assert_eq!(
            embedded("index.tt", &source),
            one("perl", " system('id'); "),
            "{open}"
        );
    }
}
