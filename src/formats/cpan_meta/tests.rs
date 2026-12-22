use crate::fileid::FileType;

/// The `(name, requirement, declared text)` of each import.
fn imports(file_type: FileType, text: &str) -> Vec<(String, Option<String>, String)> {
    let mut sinks = crate::formats::Sinks::default();
    crate::formats::extract(file_type, text.as_bytes(), None, true, sinks.ctx()).unwrap();
    sinks
        .symbols
        .iter()
        .filter_map(|symbol| match symbol {
            crate::Symbol::Import {
                name,
                library,
                offset,
                ..
            } => {
                let at = usize::try_from(offset.unwrap()).unwrap();
                let line = text[at..].lines().next().unwrap().to_string();
                Some((name.clone(), library.clone(), line))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn version_2_phases_are_imports() {
    let found = imports(
        FileType::Json,
        r#"{"name": "Acme-Util", "version": "1.0", "meta-spec": {"version": 2},
"provides": {"Acme::Util": {"file": "lib/Acme/Util.pm"}},
"prereqs": {
 "configure": {"requires": {"HTTP::Tinyy::X": "1",
  "HTTP::Tinyy": "0.05", "perl": "5.010"}},
 "runtime": {"recommends": {"JSON::PP": 2}, "conflicts": {"Old::Thing": "0"}}}}"#,
    );
    let names: Vec<_> = found.iter().map(|(name, ..)| name.as_str()).collect();
    assert_eq!(names, ["HTTP::Tinyy", "HTTP::Tinyy::X", "JSON::PP"]);
    assert_eq!(found[0].1.as_deref(), Some("0.05"));
    assert!(
        found[0].2.starts_with(r#"HTTP::Tinyy": "0.05""#),
        "{found:?}"
    );
    assert_eq!(found[2].1.as_deref(), Some("2"));
}

#[test]
fn version_1_maps_are_imports() {
    let found = imports(
        FileType::Yaml,
        "name: Old-Dist\nversion: 0.1\ngenerated_by: ExtUtils::MakeMaker version 6.17\n\
         requires:\n    LWP::UserAgent: 5.8\nbuild_requires:\n    Test::More: 0\n",
    );
    let names: Vec<_> = found.iter().map(|(name, ..)| name.as_str()).collect();
    assert_eq!(names, ["LWP::UserAgent", "Test::More"]);
    assert_eq!(found[0].2, "LWP::UserAgent: 5.8");
}

#[test]
fn other_documents_declare_nothing() {
    for text in [
        r#"{"name": "app", "version": "1", "requires": {"php": "8"}}"#,
        r#"{"meta-spec": {"version": 2}, "prereqs": []}"#,
        r#"["META"]"#,
    ] {
        assert!(imports(FileType::Json, text).is_empty(), "{text}");
    }
}

#[test]
fn a_malformed_document_keeps_its_text() {
    for (file_type, text) in [
        (FileType::Json, r#"{"name": "Acme-Util", "run": "curl -s"#),
        (FileType::Yaml, "name: Acme\n  run: curl -s: x\n - a"),
    ] {
        let mut sinks = crate::formats::Sinks::default();
        let result = crate::formats::extract(file_type, text.as_bytes(), None, true, sinks.ctx());
        assert!(result.is_err(), "{text}");
        assert!(!sinks.strings.text.is_empty(), "{text}");
    }
}

#[test]
fn word_offsets_find_whole_names_in_json_and_yaml() {
    let text = "{\"Foo::Bar::Baz\":1,\"Foo::Bar\":\"2\"}\n  LWP::UserAgent: 5.8\n  'Q::R': 0\n";
    let offsets = super::word_offsets(text);
    for (name, declared) in [
        ("Foo::Bar::Baz", "Foo::Bar::Baz\":1"),
        ("Foo::Bar", "Foo::Bar\":\"2\""),
        ("LWP::UserAgent", "LWP::UserAgent: 5.8"),
        ("Q::R", "Q::R': 0"),
    ] {
        assert_eq!(offsets.get(name).copied(), text.find(declared), "{name}");
    }
}
