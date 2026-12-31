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
        go_calls: Vec::new(),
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

/// A static musl wrapper ends in `mov rdi, rax; call __syscall_ret`, and a
/// variadic one (`syscall`, `prctl`) first spills every argument register,
/// past the size of a plain wrapper. Neither hides the caller's arguments.
#[test]
fn variadic_wrappers_that_set_errno_propagate_caller_args() {
    let mut code = vec![0x90u8; 0x400];
    let mut put = |at: usize, bytes: &[u8]| code[at..at + bytes.len()].copy_from_slice(bytes);
    // main: syscall(319, 5); prctl(4, 0); work(6); ret
    put(
        0x00,
        &[
            0xbf, 0x3f, 0x01, 0x00, 0x00, // 0x00: mov edi, 319 (memfd_create)
            0xbe, 0x05, 0x00, 0x00, 0x00, // 0x05: mov esi, 5
            0xe8, 0x31, 0x00, 0x00, 0x00, // 0x0a: call 0x40
            0xbf, 0x04, 0x00, 0x00, 0x00, // 0x0f: mov edi, 4 (PR_SET_DUMPABLE)
            0x31, 0xf6, // 0x14: xor esi, esi
            0xe8, 0xe5, 0x01, 0x00, 0x00, // 0x16: call 0x200
            0xbf, 0x06, 0x00, 0x00, 0x00, // 0x1b: mov edi, 6
            0xe8, 0xdb, 0x02, 0x00, 0x00, // 0x20: call 0x300
            0xc3, // 0x25: ret
        ],
    );
    // 0x40, 0x14b bytes: the register spill is NOPs here.
    // mov eax, edi; mov rdi, rsi; syscall; mov rdi, rax; call 0x3f0; ret
    put(
        0x17e,
        &[
            0x89, 0xf8, 0x48, 0x89, 0xf7, 0x0f, 0x05, 0x48, 0x89, 0xc7, 0xe8, 0x63, 0x02, 0x00,
            0x00, 0xc3,
        ],
    );
    // 0x200, 0xe0 bytes: mov eax, 157; syscall; mov rdi, rax; call 0x3f0; ret
    put(
        0x2d0,
        &[
            0xb8, 0x9d, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x89, 0xc7, 0xe8, 0x11, 0x01, 0x00,
            0x00, 0xc3,
        ],
    );
    // 0x300: a function that closes a file and goes on to other work.
    // mov eax, 3; syscall; nop * 9; call 0x3f0; ret
    put(0x300, &[0xb8, 0x03, 0x00, 0x00, 0x00, 0x0f, 0x05]);
    put(0x310, &[0xe8, 0xdb, 0x00, 0x00, 0x00, 0xc3]);
    // 0x3f0: __syscall_ret
    put(0x3f0, &[0x48, 0x89, 0xf8, 0xc3]);

    let elf = mini_x64_elf(&code);
    let bin = binform::parse(&elf).expect("parse synthetic elf");
    let native = recover(Some(&bin), &[]).expect("recover native");
    let site = |name: &str| {
        native
            .syscalls
            .iter()
            .find(|f| f.name == Some(name) && f.via.is_some())
    };

    let memfd = site("memfd_create").expect("variadic syscall() call recovered");
    assert_eq!(memfd.via, Some("syscall"));
    assert_eq!(memfd.args.first(), Some(&binform::Value::Int(5)));
    let prctl = site("prctl").expect("variadic prctl() call recovered");
    assert_eq!(prctl.via, Some("wrapper"));
    assert_eq!(prctl.args.first(), Some(&binform::Value::Int(4)));
    assert_eq!(prctl.args.get(1), Some(&binform::Value::Int(0)));
    assert!(site("close").is_none(), "a working function is no wrapper");
}

/// The same wrappers on `AArch64`, where musl's `syscall()` and `prctl()` spill
/// their registers and then branch to `__syscall_ret` right after the `svc`.
#[test]
fn aarch64_wrappers_that_set_errno_propagate_caller_args() {
    const NOP: u32 = 0xd503_201f;
    const RET: u32 = 0xd65f_03c0;
    const SVC: u32 = 0xd400_0001;
    let mut words = [NOP; 0x100];
    let mut put =
        |at: usize, code: &[u32]| words[at / 4..at / 4 + code.len()].copy_from_slice(code);
    // main: syscall(279, 5); prctl(4, 0); ret
    put(
        0x00,
        &[
            0x5280_22e0, // 0x00: mov w0, 279 (memfd_create)
            0x5280_00a1, // 0x04: mov w1, 5
            0x9400_000e, // 0x08: bl 0x40
            0x5280_0080, // 0x0c: mov w0, 4 (PR_SET_DUMPABLE)
            0x5280_0001, // 0x10: mov w1, 0
            0x9400_007b, // 0x14: bl 0x200
            RET,
        ],
    );
    // 0x40, 0x144 bytes: mov x8, x0; mov x0, x1; svc 0; bl 0x3f0; ret
    put(0x170, &[0xaa00_03e8, 0xaa01_03e0, SVC, 0x9400_009d, RET]);
    // 0x200, 0xe0 bytes: mov w8, 167; svc 0; bl 0x3f0; ret
    put(0x2d0, &[0x5280_14e8, SVC, 0x9400_0046, RET]);
    // 0x3f0: __syscall_ret
    put(0x3f0, &[RET]);
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();

    let mut elf = mini_x64_elf(&code);
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // e_machine = EM_AARCH64
    let bin = binform::parse(&elf).expect("parse synthetic elf");
    let native = recover(Some(&bin), &[]).expect("recover native");
    let site = |name: &str| {
        native
            .syscalls
            .iter()
            .find(|f| f.name == Some(name) && f.via.is_some())
    };

    let memfd = site("memfd_create").expect("variadic syscall() call recovered");
    assert_eq!(memfd.via, Some("syscall"));
    assert_eq!(memfd.args.first(), Some(&binform::Value::Int(5)));
    let prctl = site("prctl").expect("variadic prctl() call recovered");
    assert_eq!(prctl.via, Some("wrapper"));
    assert_eq!(prctl.args.first(), Some(&binform::Value::Int(4)));
    assert_eq!(prctl.args.get(1), Some(&binform::Value::Int(0)));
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
        go_calls: Vec::new(),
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

/// The readable text of an argument, or its number.
fn shown(value: &binform::Value) -> String {
    match value {
        binform::Value::Int(n) => n.to_string(),
        value => call_argument_text(value).unwrap_or_else(|| "?".into()),
    }
}

/// Go's strings run into each other: each keeps the length passed with it,
/// and those of a slice on the stack follow the other arguments.
#[test]
fn go_arguments_are_cut_at_their_lengths() {
    use binform::Value;
    // At 0x400100, `chattr`, `+i` and a path, with nothing between them.
    let elf = mini_x64_elf(b"chattr+i/etc/resolv.conf\xff\xfe");
    let image = binform::parse(&elf).expect("parse synthetic elf");
    let at = |addr| Value::Mem {
        addr: Some(addr),
        bytes: Vec::new(),
    };
    let slice = |strings: &[(u64, u64)]| Value::Mem {
        addr: None,
        bytes: strings
            .iter()
            .flat_map(|&(at, len)| [at, len])
            .flat_map(u64::to_le_bytes)
            .map(Some)
            .collect(),
    };
    let read = |args: &[Value]| {
        go_arguments(&image, args).map(|args| args.iter().map(shown).collect::<Vec<_>>())
    };
    assert_eq!(
        read(&[
            at(0x40_0100),
            Value::Int(6),
            slice(&[(0x40_0106, 2), (0x40_0108, 16)]),
            Value::Int(2),
            Value::Int(2),
        ]),
        Some(
            [
                "chattr",
                "6",
                "?",
                "2",
                "2",
                "+i",
                "2",
                "/etc/resolv.conf",
                "16"
            ]
            .map(String::from)
            .to_vec()
        ),
    );
    // No text: a number, bytes that are not printable, a length past the
    // end of the file, and a pointer whose length is not known.
    assert_eq!(read(&[Value::Int(6)]), None);
    assert_eq!(read(&[at(0x40_0118), Value::Int(2)]), None);
    assert_eq!(read(&[at(0x40_0100), Value::Int(200)]), None);
    assert_eq!(read(&[at(0x40_0100), Value::Unknown]), None);
    assert_eq!(read(&[slice(&[(0x10, 2)]), Value::Int(1)]), None);
}

/// Go implants for Linux, macOS and Windows, two of them garbled: the facts
/// carry what their calls pass.
#[test]
fn go_specimens_report_the_text_their_calls_pass() {
    let calls = |rel: &str| -> Option<Vec<(String, Vec<crate::output::Arg>)>> {
        let bytes = crate::test_corpus::sample(rel)?;
        let parsed = crate::open(&bytes);
        let calls = parsed.symbols().iter().filter_map(|symbol| match symbol {
            crate::output::Symbol::Call { target, args, .. } => {
                Some((target.clone().unwrap_or_default(), args.clone()))
            }
            _ => None,
        });
        Some(calls.collect())
    };
    let is = |arg: &crate::output::Arg, text: &str| matches!(arg, crate::output::Arg::String { value } if value == text);
    if let Some(calls) = calls("elf/god_implant.elf.zst") {
        assert!(calls.iter().any(|(target, args)| {
            target == "os/exec.Command" && is(&args[0], "sh") && args.iter().any(|a| is(a, "-c"))
        }));
        assert!(
            calls
                .iter()
                .any(|(target, args)| target == "main.xd" && is(&args[0], "3a0be9b4"))
        );
    }
    if let Some(calls) = calls("macho/minirat_arm64.macho.zst") {
        assert!(calls.iter().any(|(target, args)| {
            target == "os/exec.Command" && is(&args[0], "sh") && args.iter().any(|a| is(a, "-c"))
        }));
    }
    for garbled in [
        "elf/garble_cron_watchdog.elf.zst",
        "pe/garble_signed_loader.exe.zst",
    ] {
        let Some(calls) = calls(garbled) else {
            continue;
        };
        let text = "unknown pc";
        assert!(
            calls
                .iter()
                .any(|(_, args)| args.iter().any(|a| is(a, text))),
            "{garbled}"
        );
    }
}
