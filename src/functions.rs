//! Functions recovered from machine code, and the symbols and metrics they
//! yield on a binary whose format parser found no function inventory.
//!
//! [`binform`] recovers them in-process from the layout each format
//! extractor reads once (`formats::common::read_layout`), the same layout
//! its section, import and export views come from. Everything downstream —
//! the `binary.*` metrics, the typed function and call views, the PE
//! API-hash correlation — reads one [`Functions`] value.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};

use rayon::iter::{
    IndexedParallelIterator as _, IntoParallelIterator as _, IntoParallelRefIterator as _,
    ParallelIterator as _,
};

use crate::metric;
use crate::output::Metrics;

/// The disk-cache key's part for function recovery. Bump it whenever the
/// binform commit in Cargo.lock, or what filefacts takes from it, changes:
/// either changes what a cached extraction holds.
pub(crate) const POLICY: &str = "binform=v15";

/// Recovered functions, and names for the call targets that are no
/// recovered function (an import's slot or stub).
#[derive(Clone, Debug, Default)]
pub(crate) struct Functions {
    pub(crate) recovery: binform::Recovery,
    pub(crate) targets: HashMap<u64, String>,
    /// Constant arguments binform tracked at calls to imports and direct
    /// calls, keyed by call instruction address. Syscall sites carry theirs
    /// in [`SyscallFact`]; this gives `setsockopt(fd, 282, 1, ...)` through
    /// libc the same visibility.
    pub(crate) call_args: CallArgs,
    /// The calls in Go code that pass text, as (call, target) addresses in
    /// order; `call_args` has what they pass. See [`go_calls`].
    pub(crate) go_calls: Vec<(u64, u64)>,
}

/// What calls pass, by the address of the call.
type CallArgs = HashMap<u64, Vec<binform::Value>>;

/// Cap on call sites whose arguments are kept; binform already bounds its walk.
const MAX_CALL_ARG_SITES: usize = 16_384;

/// binform's answer for one file: its functions and the syscall sites it
/// found.
#[derive(Clone, Debug, Default)]
pub(crate) struct Native {
    pub(crate) functions: Functions,
    /// Syscall sites, resolved while the `binform::Binary` was in scope.
    pub(crate) syscalls: Vec<SyscallFact>,
    /// The instruction set, for labelling the syscall table a number was
    /// resolved against.
    pub(crate) arch: Option<binform::Arch>,
}

/// One syscall site: a raw `syscall`/`svc` instruction, or a call to the libc
/// `syscall()` wrapper with a constant number (`via = Some("syscall")`). The
/// name is resolved against the binary's architecture. For a known socketcall
/// operation, the record keeps the kernel syscall number and carries the
/// operation name and its unpacked arguments. Each argument is a constant or
/// a pointer with the bytes behind it.
#[derive(Clone, Debug)]
pub(crate) struct SyscallFact {
    pub(crate) addr: u64,
    pub(crate) number: u64,
    pub(crate) name: Option<&'static str>,
    pub(crate) via: Option<&'static str>,
    pub(crate) args: Vec<binform::Value>,
}

/// binform's answer for the binary `image` is the layout of: the functions
/// of an instruction set it decodes (none otherwise). `None` when binform
/// could not read the file at all, and so there is no layout. A recovery its
/// work budget cut short still holds every function found within it, which
/// is kept. The functions `stated` (a table of the binary's own, such as
/// Go's pclntab) are taken as given.
pub(crate) fn recover(
    image: Option<&binform::Binary<'_>>,
    stated: &[std::ops::Range<u64>],
) -> Option<Native> {
    let Some(image) = image else {
        count(&STATS.unreadable);
        return None;
    };
    // A panic here would otherwise discard every other fact about the file.
    let mut recovery = match crate::panic_guard::catch_infallible(|| {
        // Functions the binary states are read in a line, which leaves
        // little to sweep.
        if !stated.is_empty() {
            return binform::recover_stated(image, &binform::Limits::DEFAULT, stated);
        }
        // The recovery of a large binary offers its linear sweep in pieces,
        // a few ahead of where it is, and idle workers take them: it waits
        // for none but one being swept as it gets there. The scope ends
        // after the exploration, long after the last piece, so its wait
        // steals no other file's work. A small binary has no pieces and no
        // scope.
        let ahead = binform::Presweep::new(image, &binform::Limits::DEFAULT);
        if ahead.pieces() == 0 {
            return ahead.recover(|_| ());
        }
        rayon::in_place_scope(|scope| {
            let ahead = &ahead;
            ahead.recover(|piece| scope.spawn(move |_| ahead.sweep(piece)))
        })
    }) {
        Ok(recovery) => recovery,
        Err(panic) => {
            tracing::warn!(%panic, "binform function recovery panicked; functions skipped");
            count(&STATS.panicked);
            return None;
        }
    };
    if image.arch().is_none() {
        count(&STATS.layout_only);
    } else if recovery.truncated {
        count(&STATS.truncated);
    } else {
        count(&STATS.recovered);
    }
    // Reading every reference of every function for the few that call
    // through a slot took one thread 0.4 s on a 148 MB Go binary; the
    // functions are read at once and the slots kept in their order, so a
    // slot is still named by its first call.
    let slots: Vec<(u64, &str)> = recovery
        .functions
        .par_iter()
        .with_min_len(FUNCTIONS_PER_JOB)
        .flat_map_iter(|function| {
            function.refs.iter().filter_map(|r| match r.to {
                binform::Dest::Slot { addr, .. } if r.kind == binform::RefKind::Call => {
                    Some((addr, recovery.name(image, r.to)?))
                }
                _ => None,
            })
        })
        .collect();
    let mut targets = HashMap::new();
    for (addr, name) in slots {
        targets.entry(addr).or_insert_with(|| name.to_owned());
    }
    let (syscalls, call_args, go_calls) = syscall_facts(image, &mut recovery);
    Some(Native {
        functions: Functions {
            recovery,
            targets,
            call_args,
            go_calls,
        },
        syscalls,
        arch: image.arch(),
    })
}

/// Functions from which the call walk is handed to the pool in pieces: a
/// Go library's 70,000 are walked in 0.14 s by one thread, last of all that
/// is read from the file, while the threads that read the rest sit idle.
const SPREAD_CALLS_FROM: usize = 8192;

/// Project binform's call sites into syscall facts, while the `Binary` is in
/// scope to resolve numbers to names: a raw `syscall`/`svc` instruction, and a
/// call to the libc `syscall()` wrapper whose number argument is constant.
fn syscall_facts(
    image: &binform::Binary<'_>,
    recovery: &mut binform::Recovery,
) -> (Vec<SyscallFact>, CallArgs, Vec<(u64, u64)>) {
    use binform::{Target, Value};
    let calls = walkable(recovery, |view| {
        if view.functions.len() < SPREAD_CALLS_FROM {
            return binform::calls(image, view);
        }
        binform::calls_in_pieces(image, view, |pieces, walk| {
            (0..pieces).into_par_iter().for_each(walk);
        })
    });
    // Statically linked binaries reach syscalls either through thin fixed-number
    // wrappers (`mov eax, 42; syscall`) or through a variadic trampoline
    // (`syscall(nr, a0, ...)`, Go `Syscall6`), where the arguments (sockaddr,
    // PROT_RWX, O_TMPFILE, BPF_PROG_LOAD, ...) live at the *caller's* `call`.
    let go = image.go_code();
    let connect = image.syscall_number("connect");
    let sites = syscall_sites(&calls);
    let fixed_wrappers = fixed_syscall_wrappers(recovery, &calls, &sites, connect);
    let variadic_wrappers = variadic_syscall_wrappers(recovery, &calls, &sites);
    let mut facts = Vec::new();
    let mut call_args = HashMap::new();
    let go_calls = go_calls(image, &calls, &mut call_args);
    let mut room = MAX_CALL_ARG_SITES;
    for call in calls {
        if matches!(call.target, Target::Import(_) | Target::Addr(_))
            && room > 0
            && !go.contains(&call.addr)
            && call.args.iter().any(|a| !matches!(a, Value::Unknown))
        {
            room = room.saturating_sub(1);
            call_args.insert(call.addr, call.args.clone());
        }
        let import = |index: usize| image.imports().get(index).map(|i| i.name.as_str());
        let (number, name, via, args) = match call.target {
            Target::Syscall(Some(number)) => (number, image.syscall(number), None, call.args),
            Target::Socketcall { number, operation } => (
                number,
                operation.or(Some("socketcall")),
                Some("socketcall"),
                call.args,
            ),
            // A direct call to a thin fixed-syscall wrapper (project with the
            // caller's arguments: sockaddr, flags, etc.) or a static variadic
            // `syscall(nr, a0, ...)` / Go `Syscall6` trampoline whose first
            // argument is a constant valid Linux syscall number for this arch.
            Target::Addr(to) => {
                if let Some(&number) = fixed_wrappers.get(&to) {
                    (number, image.syscall(number), Some("wrapper"), call.args)
                } else if variadic_wrappers.contains(&to) {
                    let Some(Value::Int(number)) = call.args.first() else {
                        continue;
                    };
                    let number = *number;
                    let Some(name) = image.syscall(number) else {
                        continue;
                    };
                    let args = call.args.into_iter().skip(1).collect();
                    (number, Some(name), Some("syscall"), args)
                } else {
                    continue;
                }
            }
            // A libc `syscall(number, a0, a1, …)` call: the number is the
            // first C argument, the rest are the syscall's arguments.
            Target::Import(index) if import(index) == Some("syscall") => {
                let Some(Value::Int(number)) = call.args.first() else {
                    continue;
                };
                let number = *number;
                let args = call.args.into_iter().skip(1).collect();
                (number, image.syscall(number), Some("syscall"), args)
            }
            // A libc `connect(fd, sockaddr, len)` call: the socket syscall it
            // issues, so its `sockaddr` argument decodes the same as a direct
            // `connect`. The number is the arch's, for a uniform record.
            Target::Import(index) if import(index) == Some("connect") => (
                connect.unwrap_or_default(),
                Some("connect"),
                Some("connect"),
                call.args,
            ),
            _ => continue,
        };
        facts.push(SyscallFact {
            addr: call.addr,
            number,
            name,
            via,
            args,
        });
    }
    (facts, call_args, go_calls)
}

/// The calls in Go code that pass text, at most [`MAX_CALL_ARG_SITES`], and
/// what each passes, into `call_args`. They are the last ones, since Go links
/// `main` after the packages it imports. Nothing else in a Go binary's
/// hundreds of thousands of calls is worth a fact, and a binary without Go
/// code has none to look at.
fn go_calls(
    image: &binform::Binary<'_>,
    calls: &[binform::Call],
    call_args: &mut CallArgs,
) -> Vec<(u64, u64)> {
    let code = image.go_code();
    let first = calls.partition_point(|call| call.addr < code.start);
    let last = calls.partition_point(|call| call.addr < code.end);
    let mut found: Vec<(u64, u64)> = calls
        .get(first..last)
        .unwrap_or_default()
        .iter()
        .rev()
        .filter_map(|call| {
            let binform::Target::Addr(to) = call.target else {
                return None;
            };
            call_args.insert(call.addr, go_arguments(image, &call.args)?);
            Some((call.addr, to))
        })
        .take(MAX_CALL_ARG_SITES)
        .collect();
    found.reverse();
    found
}

/// `args` as Go passes them, `None` when none is text. A string is a pointer
/// and a length, and keeps only its own bytes: Go packs strings together with
/// nothing between them. A slice is a pointer, a length and a capacity; the
/// strings of one built on the stack, as `exec.Command(name, "-c", script)`
/// builds its arguments, follow the other arguments, each with its length.
fn go_arguments(
    image: &binform::Binary<'_>,
    args: &[binform::Value],
) -> Option<Vec<binform::Value>> {
    use binform::Value;
    if !args.iter().any(|arg| matches!(arg, Value::Mem { .. })) {
        return None;
    }
    let mut found = Vec::new();
    let mut elements = Vec::new();
    let mut text = false;
    for (i, arg) in args.iter().enumerate() {
        let next = args.get(i.saturating_add(1));
        found.push(match (arg, next) {
            (Value::Mem { addr: Some(at), .. }, Some(Value::Int(len))) => {
                let string = go_string(image, *at, *len);
                text |= string.is_some();
                string.unwrap_or(Value::Unknown)
            }
            (Value::Mem { addr: None, bytes }, Some(Value::Int(len))) => {
                let len = usize::try_from(*len).unwrap_or(usize::MAX);
                let word = |half: &[Option<u8>]| {
                    let bytes: Option<Vec<u8>> = half.iter().copied().collect();
                    Some(u64::from_le_bytes(bytes?.try_into().ok()?))
                };
                for string in bytes.as_chunks::<16>().0.iter().take(len) {
                    let (at, len) = string.split_at(8);
                    if let (Some(at), Some(len)) = (word(at), word(len))
                        && let Some(string) = go_string(image, at, len)
                    {
                        elements.extend([string, Value::Int(len)]);
                    }
                }
                Value::Unknown
            }
            (Value::Int(n), _) => Value::Int(*n),
            _ => Value::Unknown,
        });
    }
    text |= !elements.is_empty();
    found.append(&mut elements);
    text.then_some(found)
}

/// The printable string of `len` bytes at `at`, cut at [`MAX_GO_TEXT`].
fn go_string(image: &binform::Binary<'_>, at: u64, len: u64) -> Option<binform::Value> {
    let len = usize::try_from(len).ok().filter(|&len| len > 0)?;
    let bytes = image.bytes_at(at)?.get(..len.min(MAX_GO_TEXT))?;
    let printable = |b: &u8| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7e);
    bytes.iter().all(printable).then(|| binform::Value::Mem {
        addr: Some(at),
        bytes: bytes.iter().map(|&b| Some(b)).collect(),
    })
}

/// Go states a string's length, so its text need not stop where the bytes
/// behind any other pointer do. Long enough for a command line or a URL.
const MAX_GO_TEXT: usize = 256;

/// Past this many times the code, recovered function extents are clipped
/// for the call walk; see [`walkable`].
const MAX_WALK_FACTOR: u64 = 2;

/// `recovery` as binform's call walk should see it. The walk reads each
/// function linearly over its whole extent, and extents that run on through
/// tails other functions share can sum to a thousand times the code (an x86
/// ELF), costing that sum in time and in call records. Past
/// [`MAX_WALK_FACTOR`], each function is walked only up to the next one's
/// entry, whose own walk covers the code that follows.
fn walkable<T>(recovery: &mut binform::Recovery, walk: impl FnOnce(&binform::Recovery) -> T) -> T {
    let extent = recovery
        .functions
        .iter()
        .fold(0_u64, |sum, function| sum.saturating_add(function.size));
    if extent <= recovery.code.saturating_mul(MAX_WALK_FACTOR) {
        return walk(recovery);
    }
    tracing::debug!(
        target: "filefacts::functions",
        extent,
        code = recovery.code,
        "function extents overlap; call walk clipped at each next entry"
    );
    // Only extents change. Keep the names, references and decoded instruction
    // ranges in place, then restore the original sizes for wrapper detection.
    let mut saved = Vec::new();
    let mut functions = recovery.functions.iter_mut().enumerate().rev();
    if let Some((_, last)) = functions.next() {
        let mut next_entry = last.entry;
        for (i, function) in functions {
            if let Some(gap) = next_entry.checked_sub(function.entry)
                && gap < function.size
            {
                saved.push((i, function.size));
                function.size = gap;
            }
            next_entry = function.entry;
        }
    }
    let result = walk(recovery);
    for (i, size) in saved {
        if let Some(function) = recovery.functions.get_mut(i) {
            function.size = size;
        }
    }
    result
}

/// The addresses of the syscall instructions among `calls`, in their order,
/// which is by address.
///
/// A syscall wrapper holds one, and few functions do: finding each small
/// function's calls among a 148 MB Go binary's million, to learn that it
/// makes no syscall, took the two searches below 0.1 s.
fn syscall_sites(calls: &[binform::Call]) -> Vec<u64> {
    let syscalls = calls
        .iter()
        .filter(|call| matches!(call.target, binform::Target::Syscall(_)));
    syscalls.map(|call| call.addr).collect()
}

/// Whether one of `sites`, which are in order, lies in `entry..end`.
fn any_within(sites: &[u64], entry: u64, end: u64) -> bool {
    let from = sites.partition_point(|&site| site < entry);
    sites.get(from).is_some_and(|&site| site < end)
}

/// The largest plain syscall wrapper: a leaf that loads registers and traps.
const MAX_LEAF_WRAPPER_SIZE: u64 = 192;

/// Whether `call` is how a static libc wrapper returns: `mov rdi, rax; call
/// __syscall_ret` directly after the syscall at `site`, to set `errno`. It
/// runs once the arguments are used, so it says nothing against the function
/// being a wrapper. Other work after a syscall does not start this close.
fn converts_errno(call: &binform::Call, site: Option<u64>) -> bool {
    const MAX_GAP: u64 = 8;
    matches!(call.target, binform::Target::Addr(_))
        && site
            .and_then(|site| call.addr.checked_sub(site))
            .is_some_and(|gap| gap <= MAX_GAP)
}

/// Map thin fixed-syscall wrapper entries to the syscall number they issue.
/// `connect` keeps its 512-byte budget (for glibc's cancellation path); other
/// thin wrappers require `size <= 192` and no outgoing calls so ordinary helper
/// functions never claim unrelated callers. One that only [`converts_errno`]
/// may be larger: a variadic wrapper (musl's `prctl`) spills every argument
/// register first.
fn fixed_syscall_wrappers(
    recovery: &binform::Recovery,
    calls: &[binform::Call],
    sites: &[u64],
    connect: Option<u64>,
) -> HashMap<u64, u64> {
    use binform::Target;
    const MAX_CONNECT_WRAPPER_SIZE: u64 = 512;
    const MAX_ERRNO_WRAPPER_SIZE: u64 = 256;

    let mut wrappers = HashMap::new();
    for function in &recovery.functions {
        if function.size == 0 || function.size > MAX_CONNECT_WRAPPER_SIZE {
            continue;
        }
        let end = function.entry.saturating_add(function.size);
        if !any_within(sites, function.entry, end) {
            continue;
        }
        let first = calls.partition_point(|c| c.addr < function.entry);
        let last = calls.partition_point(|c| c.addr < end);
        let Some(fn_calls) = calls.get(first..last) else {
            continue;
        };
        let mut nr: Option<u64> = None;
        let mut site = None;
        let mut ambiguous = false;
        let mut has_call = false;
        let mut sets_errno = false;
        for call in fn_calls {
            match call.target {
                Target::Syscall(Some(n)) => {
                    site = Some(call.addr);
                    match nr {
                        None => nr = Some(n),
                        Some(prev) if prev == n => {}
                        Some(_) => {
                            ambiguous = true;
                            break;
                        }
                    }
                }
                Target::Syscall(None) => {
                    ambiguous = true;
                    break;
                }
                _ if converts_errno(call, site) => sets_errno = true,
                Target::Addr(_) | Target::Import(_) | Target::Unknown => has_call = true,
                _ => {}
            }
        }
        let Some(number) = nr else {
            continue;
        };
        if ambiguous {
            continue;
        }
        let is_connect = connect == Some(number);
        let budget = if sets_errno {
            MAX_ERRNO_WRAPPER_SIZE
        } else {
            MAX_LEAF_WRAPPER_SIZE
        };
        if is_connect || (function.size <= budget && !has_call) {
            wrappers.insert(function.entry, number);
        }
    }
    wrappers
}

/// Find small leaf/tail-jump variadic syscall trampolines (`syscall(nr, ...)`,
/// Go `runtime/internal/syscall.Syscall6`): `size <= 192`, contains at least
/// one `Target::Syscall(None)` (number comes from a parameter register), no
/// fixed-number syscalls, and no outgoing calls. musl's C `syscall()` reads
/// its arguments back through a `va_list`, which takes some 400 bytes; that
/// size is allowed one that only [`converts_errno`].
fn variadic_syscall_wrappers(
    recovery: &binform::Recovery,
    calls: &[binform::Call],
    sites: &[u64],
) -> HashSet<u64> {
    use binform::Target;
    const MAX_ERRNO_TRAMPOLINE_SIZE: u64 = 512;

    let mut wrappers = HashSet::new();
    for function in &recovery.functions {
        if function.size == 0 || function.size > MAX_ERRNO_TRAMPOLINE_SIZE {
            continue;
        }
        let end = function.entry.saturating_add(function.size);
        if !any_within(sites, function.entry, end) {
            continue;
        }
        let first = calls.partition_point(|c| c.addr < function.entry);
        let last = calls.partition_point(|c| c.addr < end);
        let Some(fn_calls) = calls.get(first..last) else {
            continue;
        };
        let mut site = None;
        let mut sets_errno = false;
        let mut disqualified = false;
        for call in fn_calls {
            match call.target {
                Target::Syscall(None) => site = Some(call.addr),
                _ if converts_errno(call, site) => sets_errno = true,
                Target::Syscall(Some(_))
                | Target::Addr(_)
                | Target::Import(_)
                | Target::Unknown => {
                    disqualified = true;
                    break;
                }
                _ => {}
            }
        }
        let fits = sets_errno || function.size <= MAX_LEAF_WRAPPER_SIZE;
        if site.is_some() && fits && !disqualified {
            wrappers.insert(function.entry);
        }
    }
    wrappers
}

/// Upper bound on the function-name bytes [`Functions::apply`] copies to
/// name call targets. Every call site naming one function copies that
/// function's name, which the analysed binary chooses, so a long symbol
/// called from a million sites would otherwise copy gigabytes. Call targets
/// past the budget stay unnamed.
pub(crate) const MAX_RESOLVED_NAME_BYTES: usize = 64 * 1024 * 1024;

/// The name a function without a symbol goes by: `fcn.<entry in hex>`, a
/// stable spelling traits match on.
fn anonymous(entry: u64) -> String {
    format!("fcn.{entry:08x}")
}

/// The length of [`anonymous`]'s name for `entry`: the prefix and at least
/// eight hexadecimal digits.
fn anonymous_len(entry: u64) -> usize {
    let digits = entry.bit_width().div_ceil(4).max(8);
    "fcn.".len() + digits as usize
}

impl Functions {
    /// Function ranges as `(entry_va, size)`, for correlating native
    /// byte-pattern facts with their containing functions.
    pub(crate) fn ranges(&self) -> Vec<(u64, u64)> {
        self.recovery
            .functions
            .iter()
            .map(|function| (function.entry, function.size))
            .collect()
    }

    /// Direct calls as `(caller_entry_va, callsite_va, target_va)`.
    pub(crate) fn call_edges(&self) -> Vec<(u64, u64, u64)> {
        self.recovery
            .functions
            .iter()
            .flat_map(|function| {
                function
                    .refs
                    .iter()
                    .filter(|r| r.kind == binform::RefKind::Call)
                    .map(move |r| (function.entry, r.from, r.addr()))
            })
            .collect()
    }

    /// Named direct calls made by the recovered function at `entry`, with
    /// the argument values already tracked at each call site.
    pub(crate) fn named_calls(
        &self,
        entry: u64,
        reference_limit: usize,
    ) -> impl Iterator<Item = (&str, &[binform::Value])> {
        self.recovery
            .function(entry)
            .into_iter()
            .flat_map(|function| &function.refs)
            .take(reference_limit)
            .filter(|r| r.kind == binform::RefKind::Call)
            .filter_map(|r| {
                let target = r.addr();
                let name = self
                    .targets
                    .get(&target)
                    .map(String::as_str)
                    .or_else(|| self.recovery.function(target)?.name.as_deref())?;
                let args = self.call_args.get(&r.from).map_or(&[][..], Vec::as_slice);
                Some((name, args))
            })
    }

    /// The name of what a call to `to` reaches, if it is known.
    fn target(&self, to: u64) -> Option<String> {
        if let Some(name) = self.targets.get(&to) {
            return Some(name.clone());
        }
        let function = self.recovery.function(to)?;
        Some(function.name.clone().unwrap_or_else(|| anonymous(to)))
    }

    /// The length of [`target`](Self::target)'s name, without building it.
    fn target_len(&self, to: u64) -> Option<usize> {
        if let Some(name) = self.targets.get(&to) {
            return Some(name.len());
        }
        let function = self.recovery.function(to)?;
        Some(match &function.name {
            Some(name) => name.len(),
            None => anonymous_len(to),
        })
    }

    /// Push the functions and their calls into the typed views, and emit the
    /// `binary.*` function metrics. Fills only views the format parser left
    /// empty. Returns how many functions it added.
    pub(crate) fn apply(&self, symbols: &mut crate::Symbols, metrics: &mut Metrics) -> u32 {
        self.apply_within(symbols, metrics, MAX_RESOLVED_NAME_BYTES)
    }

    /// [`apply`](Self::apply), copying at most `budget` bytes of names.
    fn apply_within(
        &self,
        symbols: &mut crate::Symbols,
        metrics: &mut Metrics,
        budget: usize,
    ) -> u32 {
        use crate::output::SymbolKind;
        let functions = &self.recovery.functions;
        let name_functions =
            !crate::formats::common::has_functions(symbols) && !functions.is_empty();
        let name_calls = symbols.iter_kind(SymbolKind::Call).next().is_none();
        // Each view names every call once. When the budget covers all of
        // them no name is refused, so no function's symbols depend on the
        // ones before it and all can be built at once. One thread took
        // 0.9 s over the 148 MB Go binary that motivated this, with the
        // rest of the scan waiting on it.
        let call_names = |function: &binform::Function| {
            function
                .refs
                .iter()
                .filter(|r| r.kind == binform::RefKind::Call)
                .filter_map(|r| self.target_len(r.addr()))
                .fold(0_usize, usize::saturating_add)
        };
        let per_view = functions
            .par_iter()
            .with_min_len(FUNCTIONS_PER_JOB)
            .map(call_names)
            .reduce(|| 0, usize::saturating_add);
        let views = usize::from(name_functions) + usize::from(name_calls);
        if per_view.saturating_mul(views) > budget {
            return self.apply_in_turn(symbols, metrics, budget, name_functions, name_calls);
        }
        let mut added = 0_u32;
        if name_functions {
            symbols.par_extend(
                functions
                    .par_iter()
                    .with_min_len(FUNCTIONS_PER_JOB)
                    .map(|function| function_symbol(function, |to| self.target(to))),
            );
            added = u32::try_from(functions.len()).unwrap_or(u32::MAX);
            emit_metrics(functions, metrics);
        }
        if name_calls {
            symbols.par_extend(
                functions
                    .par_iter()
                    .with_min_len(FUNCTIONS_PER_JOB)
                    .flat_map_iter(|function| {
                        function
                            .refs
                            .iter()
                            .filter(|r| r.kind == binform::RefKind::Call)
                            .map(|r| self.call_symbol(r, self.target(r.addr())))
                    }),
            );
        }
        added
    }

    /// [`apply_within`](Self::apply_within) one function after another, for
    /// when the budget runs out part of the way: which names it still
    /// covers depends on every name copied before.
    fn apply_in_turn(
        &self,
        symbols: &mut crate::Symbols,
        metrics: &mut Metrics,
        mut budget: usize,
        name_functions: bool,
        name_calls: bool,
    ) -> u32 {
        let functions = &self.recovery.functions;
        let mut resolve = |to: u64| -> Option<String> {
            let name = self.target(to)?;
            budget = budget.checked_sub(name.len())?;
            Some(name)
        };
        let mut added = 0_u32;
        if name_functions {
            for function in functions {
                symbols.push(function_symbol(function, &mut resolve));
                added = added.saturating_add(1);
            }
            emit_metrics(functions, metrics);
        }
        if name_calls {
            for function in functions {
                for r in &function.refs {
                    if r.kind == binform::RefKind::Call {
                        symbols.push(self.call_symbol(r, resolve(r.addr())));
                    }
                }
            }
        }
        added
    }

    /// Push the calls that pass text into the typed Call view of a Go binary,
    /// whose function inventory its own table supplied.
    pub(crate) fn apply_go_calls(&self, symbols: &mut crate::Symbols) {
        let mut budget = MAX_RESOLVED_NAME_BYTES;
        for &(from, to) in &self.go_calls {
            let Some(target) = self.target(to) else {
                continue;
            };
            let Some(left) = budget.checked_sub(target.len()) else {
                break;
            };
            budget = left;
            symbols.push(crate::output::Symbol::Call {
                target: Some(target),
                args: self
                    .call_args
                    .get(&from)
                    .map(|values| call_arguments(values))
                    .unwrap_or_default(),
                offset: Some(from),
            });
        }
    }

    /// The direct call `r`, in the same typed Call view source formats use.
    /// Jumps and branches describe control flow inside a function, not an
    /// invocation, and are left out by the callers.
    fn call_symbol(&self, r: &binform::Ref, target: Option<String>) -> crate::output::Symbol {
        crate::output::Symbol::Call {
            target,
            args: self
                .call_args
                .get(&r.from)
                .map(|values| call_arguments(values))
                .unwrap_or_default(),
            offset: Some(r.from),
        }
    }
}

/// Fewest functions worth a job of their own: naming one is a few hash
/// lookups and short copies.
const FUNCTIONS_PER_JOB: usize = 64;

/// `function` and the callees `resolve` names.
fn function_symbol(
    function: &binform::Function,
    resolve: impl FnMut(u64) -> Option<String>,
) -> crate::output::Symbol {
    let callees: Vec<String> = function
        .refs
        .iter()
        .filter(|r| r.kind == binform::RefKind::Call)
        .map(binform::Ref::addr)
        .filter_map(resolve)
        .filter(|name| !name.is_empty())
        .collect();
    crate::output::Symbol::Function {
        name: function
            .name
            .clone()
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| anonymous(function.entry)),
        offset: Some(function.entry),
        complexity: Some(function.complexity),
        callees,
    }
}

/// binform's tracked argument values as the typed `Arg` view: constants as
/// numbers, pointers to readable text as strings, anything unresolved as an
/// opaque expression so positions line up with the call's parameters.
pub(crate) fn call_argument_text(value: &binform::Value) -> Option<String> {
    let binform::Value::Mem { bytes, .. } = value else {
        return None;
    };
    let text: Vec<u8> = bytes
        .iter()
        .map_while(|b| b.filter(|b| (0x20..0x7f).contains(b)))
        .collect();
    String::from_utf8(text).ok().filter(|s| !s.is_empty())
}

fn call_arguments(values: &[binform::Value]) -> Vec<crate::output::Arg> {
    use crate::output::Arg;
    values
        .iter()
        .map(|value| match value {
            binform::Value::Int(n) => Arg::Number {
                text: n.to_string(),
                value: i64::try_from(*n).unwrap_or(i64::MAX),
                radix: 10,
            },
            binform::Value::Mem { .. } => {
                call_argument_text(value).map_or(Arg::Expression, |value| Arg::String { value })
            }
            binform::Value::Unknown => Arg::Expression,
            _ => Arg::Expression,
        })
        .collect()
}

/// Complexity, basic-block and function-shape aggregates: signals a format
/// parser cannot produce on a stripped binary. `functions.count` is emitted
/// cross-format by `lib.rs::extract_all`, not here.
fn emit_metrics(functions: &[binform::Function], metrics: &mut Metrics) {
    let n = functions.len() as f64;
    let complexity: u64 = functions.iter().map(|f| u64::from(f.complexity)).sum();
    let max = functions.iter().map(|f| f.complexity).max().unwrap_or(0);
    metrics.insert(metric!("binary.avg_complexity"), complexity as f64 / n);
    metrics.insert(metric!("binary.max_complexity"), f64::from(max));
    let blocks: u64 = functions.iter().map(|f| u64::from(f.blocks)).sum();
    metrics.insert(metric!("binary.avg_basic_blocks"), blocks as f64 / n);
    metrics.insert(metric!("binary.basic_block_count"), blocks as f64);
    // Detection traits target the tails: a backdoor can add one huge
    // function to a sea of tiny ones; obfuscators produce seas of one-block
    // dispatch handlers; leaf-heavy ratios indicate flattened control flow.
    // 50 blocks is the usual floor of a non-trivial CFG; a leaf makes no
    // calls (its jumps and branches are its own control flow).
    let huge = functions.iter().filter(|f| f.blocks >= 50).count();
    let tiny = functions.iter().filter(|f| f.blocks == 1).count();
    let leaf = functions
        .iter()
        .filter(|f| f.refs.iter().all(|r| r.kind != binform::RefKind::Call))
        .count();
    metrics.insert(metric!("binary.huge_function_count"), huge as f64);
    metrics.insert(metric!("binary.tiny_function_count"), tiny as f64);
    metrics.insert(metric!("binary.leaf_function_count"), leaf as f64);
}

/// How each recovery ended, process-wide.
#[derive(Debug)]
struct Counters {
    recovered: AtomicU64,
    truncated: AtomicU64,
    layout_only: AtomicU64,
    unreadable: AtomicU64,
    panicked: AtomicU64,
}

static STATS: Counters = Counters {
    recovered: AtomicU64::new(0),
    truncated: AtomicU64::new(0),
    layout_only: AtomicU64::new(0),
    unreadable: AtomicU64::new(0),
    panicked: AtomicU64::new(0),
};

fn count(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// How the function recoveries in this process have ended, counted since it
/// started: for a host's telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecoveryStats {
    /// Recoveries that decoded the image's instruction set to completion.
    pub recovered: u64,
    /// Recoveries cut short by a work limit.
    pub truncated: u64,
    /// Images whose layout was read but whose instruction set is not decoded.
    pub layout_only: u64,
    /// Images whose layout could not be read.
    pub unreadable: u64,
    /// Recoveries abandoned because binform panicked.
    pub panicked: u64,
}

/// How the binform function recoveries in this process have ended so far,
/// for a host's telemetry.
#[must_use]
pub fn recovery_stats() -> RecoveryStats {
    RecoveryStats {
        recovered: STATS.recovered.load(Ordering::Relaxed),
        truncated: STATS.truncated.load(Ordering::Relaxed),
        layout_only: STATS.layout_only.load(Ordering::Relaxed),
        unreadable: STATS.unreadable.load(Ordering::Relaxed),
        panicked: STATS.panicked.load(Ordering::Relaxed),
    }
}

#[cfg(test)]
mod tests;
