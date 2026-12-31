use super::*;

/// Slots resolve through keyed lookups — a direct pointer, a relative
/// relocation, and a GLOB_DAT through the symbol index — and the output
/// stops at the cap however many slots the section declares.
#[test]
fn init_array_slots_resolve_by_key_and_stop_at_the_cap() {
    let mut relocs = HashMap::new();
    let reloc = |kind, addend, sym_idx| InitReloc {
        addend,
        sym_idx,
        kind,
    };
    relocs.insert(0x1008, reloc(RelocKind::Relative, 0x500, 0));
    relocs.insert(0x1010, reloc(RelocKind::GlobDat, 0, 7));
    let index = DynsymAddressIndex {
        by_addr: HashMap::from([(0x400, "ctor"), (0x500, "reloc_ctor"), (0x600, "glob")]),
        by_index: HashMap::from([(7, 0x600)]),
    };
    let mut slots = 0x400_u64.to_le_bytes().to_vec();
    slots.extend([0; 16]);
    let mut names = NameBudget::new(1 << 20);
    let entries = init_array_entries(0x1000, &slots, &relocs, &index, &mut names);
    assert_eq!(
        entries,
        [
            serde_json::json!({"addr": "0x400", "symbol": "ctor"}),
            serde_json::json!({"addr": "0x500", "symbol": "reloc_ctor", "reloc": "relative"}),
            serde_json::json!({"addr": "0x600", "symbol": "glob", "reloc": "glob_dat"}),
        ]
    );

    let many = vec![0u8; (MAX_INIT_ARRAY_SLOTS + 100) * 8];
    let entries = init_array_entries(0x1000, &many, &relocs, &index, &mut names);
    assert_eq!(entries.len(), MAX_INIT_ARRAY_SLOTS);
}

#[test]
fn init_array_calls_are_grouped_by_resolved_address() {
    use binform::{Dest, Function, Recovery, Ref, RefKind, Value};

    let call = |from, to| Ref::new(from, Dest::Code(to), RefKind::Call);
    let function = |entry, refs| {
        let mut result = Function::default();
        result.entry = entry;
        result.refs = refs;
        result
    };
    let mut recovery = Recovery::default();
    recovery.functions = vec![
        function(0x400, vec![call(0x408, 0x9000), call(0x410, 0x9000)]),
        function(0x500, vec![call(0x508, 0x9008)]),
        function(0x600, vec![call(0x608, 0x9010)]),
        function(
            0x700,
            std::iter::repeat_n(call(0x700, 0xFFFF), 128)
                .chain([call(0x710, 0x9010)])
                .collect(),
        ),
    ];
    let functions = crate::functions::Functions {
        recovery,
        targets: HashMap::from([
            (0x9000, "first".into()),
            (0x9008, "second".into()),
            (0x9010, "ordinary".into()),
        ]),
        call_args: HashMap::from([(
            0x408,
            vec![
                Value::Unknown,
                Value::Mem {
                    addr: Some(0x7000),
                    bytes: b"literal\0".iter().copied().map(Some).collect(),
                },
            ],
        )]),
        go_calls: Vec::new(),
    };
    let key = value_key!("elf.init_array");
    let mut values = Values::default();
    values.insert_key(
        key,
        serde_json::json!([
            {"addr": "0x400"}, {"addr": "0x500"}, {"addr": "0x700"}, {"addr": "0x800"}
        ]),
    );

    init_array_calls(&functions, &mut values);

    assert_eq!(
        values.lookup(key),
        Some(&serde_json::json!([
            {
                "addr": "0x400",
                "callees": ["first"],
                "call_literals": [{"target": "first", "index": 1, "value": "literal"}]
            },
            {"addr": "0x500", "callees": ["second"]},
            {"addr": "0x700"},
            {"addr": "0x800"}
        ])),
    );
}
