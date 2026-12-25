use super::*;

fn function(entry: u64, blocks: u32, refs: Vec<binform::Ref>) -> binform::Function {
    let mut function = binform::Function::default();
    function.entry = entry;
    function.size = 16;
    function.blocks = blocks;
    function.complexity = 1;
    function.refs = refs;
    function
}

fn recovery(functions: Vec<binform::Function>) -> binform::Recovery {
    let mut recovery = binform::Recovery::default();
    recovery.functions = functions;
    recovery.code = 100;
    recovery.covered = 100;
    recovery
}

#[test]
fn calls_are_named_by_import_symbol_or_address() {
    let call = |from, to| binform::Ref::new(from, binform::Dest::Code(to), binform::RefKind::Call);
    let mut named = function(0x2000, 1, Vec::new());
    named.name = Some("helper".into());
    let caller = function(
        0x1000,
        2,
        vec![
            call(0x1004, 0x2000),
            call(0x1008, 0x3000),
            call(0x100c, 0x9000),
            call(0x1010, 0x7777),
        ],
    );
    let functions = Functions {
        recovery: recovery(vec![caller, named, function(0x3000, 1, Vec::new())]),
        targets: HashMap::from([(0x9000, "connect".to_string())]),
        call_args: HashMap::new(),
    };
    let mut symbols = crate::Symbols::default();
    let mut metrics = Metrics::default();
    assert_eq!(functions.apply(&mut symbols, &mut metrics), 3);
    let first = symbols.iter().next().and_then(|s| match s {
        crate::output::Symbol::Function { name, callees, .. } => {
            Some((name.clone(), callees.clone()))
        }
        _ => None,
    });
    assert_eq!(
        first,
        Some((
            "fcn.00001000".to_string(),
            vec![
                "helper".to_string(),
                "fcn.00003000".to_string(),
                "connect".to_string()
            ]
        ))
    );
    assert_eq!(
        metrics.lookup(&metric!("binary.leaf_function_count")),
        Some(2.0)
    );
    assert_eq!(
        metrics.lookup(&metric!("binary.tiny_function_count")),
        Some(2.0)
    );
}

fn sized(entry: u64, size: u64) -> binform::Function {
    let mut function = function(entry, 1, Vec::new());
    function.size = size;
    function
}

/// Build a minimal static x86-64 ELF64 containing `code` at VA `0x400100`.
fn mini_x64_elf(code: &[u8]) -> Vec<u8> {
    let ehdr_sz = 64usize;
    let phdr_sz = 56usize;
    let text_off = 0x100usize;
    let base = 0x400000u64;
    let mut buf = vec![0u8; text_off + code.len()];
    buf[text_off..text_off + code.len()].copy_from_slice(code);
    let end = buf.len() as u64;
    // ELF64 header (ET_EXEC=2, EM_X86_64=62)
    buf[0..16].copy_from_slice(b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&62u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&(base + text_off as u64).to_le_bytes());
    buf[32..40].copy_from_slice(&(ehdr_sz as u64).to_le_bytes());
    buf[52..54].copy_from_slice(&(ehdr_sz as u16).to_le_bytes());
    buf[54..56].copy_from_slice(&(phdr_sz as u16).to_le_bytes());
    buf[56..58].copy_from_slice(&1u16.to_le_bytes());
    // Single PT_LOAD RWX segment
    let p = ehdr_sz;
    buf[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[p + 4..p + 8].copy_from_slice(&7u32.to_le_bytes());
    buf[p + 16..p + 24].copy_from_slice(&base.to_le_bytes());
    buf[p + 24..p + 32].copy_from_slice(&base.to_le_bytes());
    buf[p + 32..p + 40].copy_from_slice(&end.to_le_bytes());
    buf[p + 40..p + 48].copy_from_slice(&end.to_le_bytes());
    buf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    buf
}

/// Static variadic `syscall(nr, a0, ...)` trampoline (`mov eax, edi; mov rdi, rsi; syscall; ret`)
/// and static thin fixed wrapper (`mov eax, 9; syscall; ret`) both propagate the
/// caller's constant syscall number and arguments into `SyscallFact`.
#[test]
fn static_variadic_and_fixed_syscall_wrappers_propagate_caller_args() {
    // 0x00: main:
    //   edi = 321 (bpf), esi = 5 (BPF_PROG_LOAD); call +0x20 (trampoline at 0x30)
    //   edx = 7 (PROT_RWX), r10d = 0x22 (MAP_ANON|MAP_PRIVATE); call +0x21 (mmap wrapper at 0x40)
    //   ret
    let mut code = vec![0x90u8; 0x50];
    let main_bytes: &[u8] = &[
        0xbf, 0x41, 0x01, 0x00, 0x00, // 0x00: mov edi, 321
        0xbe, 0x05, 0x00, 0x00, 0x00, // 0x05: mov esi, 5
        0xe8, 0x21, 0x00, 0x00, 0x00, // 0x0a: call 0x30
        0xba, 0x07, 0x00, 0x00, 0x00, // 0x0f: mov edx, 7 (C arg2 = prot)
        0xb9, 0x22, 0x00, 0x00, 0x00, // 0x14: mov ecx, 0x22 (C arg3 = flags)
        0xe8, 0x22, 0x00, 0x00, 0x00, // 0x19: call 0x40
        0xc3, // 0x1e: ret
    ];
    code[0x00..main_bytes.len()].copy_from_slice(main_bytes);
    // 0x30: variadic syscall trampoline: mov eax, edi; mov rdi, rsi; syscall; ret
    let tramp: &[u8] = &[0x89, 0xf8, 0x48, 0x89, 0xf7, 0x0f, 0x05, 0xc3];
    code[0x30..0x30 + tramp.len()].copy_from_slice(tramp);
    // 0x40: fixed thin mmap wrapper: mov eax, 9; syscall; ret
    let mmap_wrap: &[u8] = &[0xb8, 0x09, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3];
    code[0x40..0x40 + mmap_wrap.len()].copy_from_slice(mmap_wrap);

    let elf = mini_x64_elf(&code);
    let bin = binform::parse(&elf).expect("parse synthetic elf");
    let native = recover(Some(&bin), &[]).expect("recover native");

    let bpf = native
        .syscalls
        .iter()
        .find(|f| f.name == Some("bpf") && f.via == Some("syscall"))
        .expect("variadic bpf syscall recovered");
    assert_eq!(bpf.args.first(), Some(&binform::Value::Int(5)));

    let mmap = native
        .syscalls
        .iter()
        .find(|f| f.name == Some("mmap") && f.via == Some("wrapper"))
        .expect("thin mmap wrapper recovered with caller args");
    assert_eq!(mmap.args.get(2), Some(&binform::Value::Int(7)));
    assert_eq!(mmap.args.get(3), Some(&binform::Value::Int(0x22)));
}

/// Extents that run on through shared tails sum to many times the code;
/// binform's call walk costs that sum in time and in call records, so past
/// the factor each function is walked only up to the next one's entry.
#[test]
fn overlapping_extents_are_walked_to_the_next_entry() {
    let mut tails = recovery(vec![
        sized(0x1000, 0x30_0000),
        sized(0x1100, 0x20_0000),
        sized(0x1200, 0x100),
    ]);
    tails.code = 0x300;
    let sizes =
        |view: &binform::Recovery| view.functions.iter().map(|f| f.size).collect::<Vec<_>>();
    assert_eq!(walkable(&mut tails, sizes), [0x100, 0x100, 0x100]);
    assert_eq!(sizes(&tails), [0x30_0000, 0x20_0000, 0x100]);

    // Extents within the factor are walked as recovered.
    let mut ordinary = recovery(vec![sized(0x1000, 0x40), sized(0x1030, 0x20)]);
    assert_eq!(walkable(&mut ordinary, sizes), [0x40, 0x20]);
}

/// Naming every function's calls at once gives what naming them one function
/// after another does, and a budget that cannot cover every name is spent in
/// that order.
#[test]
fn symbols_built_at_once_match_symbols_built_in_turn() {
    let call = |from, to| binform::Ref::new(from, binform::Dest::Code(to), binform::RefKind::Call);
    let jump = |from, to| binform::Ref::new(from, binform::Dest::Code(to), binform::RefKind::Jump);
    // Entries on both sides of eight hexadecimal digits, where the
    // anonymous name grows.
    let entry = |i: u64| 0x1000 + i * 0x0400_0000;
    let count = 300_u64;
    let listed: Vec<binform::Function> = (0..count)
        .map(|i| {
            let refs = (0..i % 7)
                .flat_map(|j| {
                    let from = entry(i) + 4 * j;
                    let to = entry((i * 31 + j * 17) % (count + 40));
                    [
                        call(from, to),
                        jump(from + 1, to),
                        call(from + 2, 0x9000 + j),
                    ]
                })
                .collect();
            let mut function = function(entry(i), 1, refs);
            function.name = match i % 5 {
                0 => Some(format!("named_{i}")),
                1 => Some(String::new()),
                _ => None,
            };
            function
        })
        .collect();
    let functions = Functions {
        recovery: recovery(listed),
        targets: HashMap::from([
            (0x9000, "connect".to_string()),
            (0x9002, String::new()),
            (0x9003, "execve".to_string()),
        ]),
        call_args: HashMap::from([(entry(3), vec![binform::Value::Int(7)])]),
    };
    for to in (0..count + 40).map(entry).chain(0x9000..0x9008) {
        assert_eq!(
            functions.target_len(to),
            functions.target(to).map(|name| name.len()),
            "{to:#x}"
        );
    }
    let in_turn = |budget: usize, seed: &crate::Symbols| {
        let (mut symbols, mut metrics) = (seed.clone(), Metrics::default());
        let functions_wanted = !crate::formats::common::has_functions(&symbols);
        let calls_wanted = symbols
            .iter_kind(crate::output::SymbolKind::Call)
            .next()
            .is_none();
        let added = functions.apply_in_turn(
            &mut symbols,
            &mut metrics,
            budget,
            functions_wanted,
            calls_wanted,
        );
        (added, symbols, metrics)
    };
    let within = |budget: usize, seed: &crate::Symbols| {
        let (mut symbols, mut metrics) = (seed.clone(), Metrics::default());
        let added = functions.apply_within(&mut symbols, &mut metrics, budget);
        (added, symbols, metrics)
    };
    let empty = crate::Symbols::default();
    let unbounded = in_turn(usize::MAX, &empty);
    assert_eq!(unbounded.0, 300);
    let mut refused = 0;
    for budget in (0..40).chain((40..30_000).step_by(211)).chain([usize::MAX]) {
        let expected = in_turn(budget, &empty);
        assert_eq!(within(budget, &empty), expected, "budget {budget}");
        refused += usize::from(expected != unbounded);
    }
    // Budgets on both sides of what every name takes were tried.
    assert!(refused > 40 && refused < 180, "{refused}");
    // A view the format parser filled is left as it is.
    let mut with_call = crate::Symbols::default();
    with_call.push(crate::output::Symbol::Call {
        target: None,
        args: Vec::new(),
        offset: Some(1),
    });
    assert_eq!(
        within(usize::MAX, &with_call),
        in_turn(usize::MAX, &with_call)
    );
    assert_eq!(within(usize::MAX, &with_call).1.len(), 301);
}
