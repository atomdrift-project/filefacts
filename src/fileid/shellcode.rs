//! Headerless x86 / x86-64 position-independent code.
//!
//! Raw code carved out of a loader or dropped as a stage has no magic, so
//! without this it is [`FileType::Unknown`](super::FileType::Unknown), which no
//! rule walks. Position-independent code must learn its own address before it
//! can decode or relocate itself, and the idioms that do so ("GetPC") sit at
//! the very first bytes. Three are recognised, each by a handful of byte reads:
//!
//! - **call/pop** — `E8 rel32` at offset 0 whose target, inside the file,
//!   is `pop reg`. The pushed return address is the blob's own base.
//! - **jmp/call/pop** — `EB rel8` forward onto `E8 rel32` that calls back
//!   to just past the `jmp`, where `pop reg` collects the address after the
//!   call.
//! - A leading `cld` (`FC`) may precede the call, which may also skip over
//!   stored bytes onto a jmp/call/pop stub. It adds one fixed byte to the odds
//!   below, so it only lowers them.
//! - **FPU environment** — an x87 instruction, then `fnstenv [esp-0Ch]`
//!   (`D9 74 24 F4`), then `pop reg`: the saved FPU instruction pointer
//!   lands on the stack top.
//!
//! x86-64 code needs no GetPC: it addresses its own data RIP-relative. What it
//! cannot avoid is finding the Windows loader without an import table, and the
//! one encoding for that is a fourth anchor, searched in the first
//! [`PEB_WINDOW`] bytes rather than at the head:
//!
//! - **PEB read** — `mov r64, gs:[0x60]` (`65 48|4C 8B /r 25 60 00 00 00`,
//!   ModRM selecting an absolute disp32), the start of every PEB walk.
//!
//! A whole program with its headers cut off need do none of this near its
//! start: a loader that already knows the layout places it and jumps in. What
//! gives it away is its body:
//!
//! - **Shared calls** — the file opens with instructions (past the zeros an
//!   erased PE header leaves), and many `E8 rel32` calls in it reach an address
//!   that another call also reaches. Each call stores its own distance to the
//!   target, so two agree only where something laid them out as code.
//!
//! False-positive budget, for uniformly random bytes of length `L` (the worst
//! realistic case: ciphertext and compressed data are what reach this stage):
//!
//! - call/pop: `P(E8) · P(0 ≤ rel32 < L) · P(pop)` = `1/256 · L/2³² · ~1/32`
//!   ≈ `L / 3.5·10¹³`. A 4 MiB blob: 1.2·10⁻⁷; a 64 KiB one: 1.8·10⁻⁹.
//! - jmp/call/pop: `1/256 · 1/2 · 1/256 · ≤130/2³² · ~1/32` ≈ 10⁻¹⁵.
//! - FPU: the four-byte anchor alone is `29 / 2³²` ≈ 7·10⁻⁹ before the x87
//!   and `pop` requirements.
//! - PEB read: nine bytes with 16 accepted spellings, `16 / 2⁷²` per offset,
//!   ≈ 3·10⁻¹⁵ over the whole window.
//! - Shared calls: a 4 MiB blob holds 16,384 `E8` bytes, of which about 8 land
//!   in the file at all and none is expected to share its target. Sixteen
//!   must, and a quarter of all `E8` bytes. A table of the integer 1000
//!   (`E8 03 00 00`) shares none either: equal distances from different places
//!   reach different addresses.
//!
//! Requiring a trailing `jmp reg` (common in SGN output) would buy little
//! against those odds and would miss every encoder that does not end that way,
//! so it is not required. Structured files are safer still: this runs only
//! when magic, names and text heuristics have all declined, and text cannot
//! pass the call/pop test — a UTF-8 lead `E8` is followed by continuation
//! bytes that put rel32 far past any real file size.

/// Smaller blobs are left alone: at this size a GetPC stub would have almost
/// nothing to locate, and tiny sidecar files are the likeliest chance matches.
const MIN_SIZE: usize = 32;

/// Window at the head of the file searched for the FPU idiom. Encoders put a
/// key load and a counter setup around it, never much more.
const FPU_WINDOW: usize = 32;

/// How far past `fnstenv` the `pop` may sit (a counter setup can intervene).
const FPU_POP_REACH: usize = 8;

/// `fnstenv [esp-0Ch]`.
const FNSTENV_ESP_M12: [u8; 4] = [0xD9, 0x74, 0x24, 0xF4];

/// Leading bytes searched for the PEB read. The resolver of a compiled
/// stager sits with its code, ahead of any appended payload.
const PEB_WINDOW: usize = 1 << 20;

/// SIB `[disp32]` and the PEB's offset in the x86-64 TEB, which end
/// `mov r64, gs:[0x60]`.
const PEB_DISP32: [u8; 5] = [0x25, 0x60, 0x00, 0x00, 0x00];

/// Leading bytes searched for calls that share a target.
const CALL_WINDOW: usize = 4 << 20;

/// Calls that must reach an address another call reaches, and the share of
/// all `E8` bytes they must make up, as a divisor. Compiled code runs near a
/// half; the rest are immediates and calls to a function called once.
const MIN_SHARED_CALLS: usize = 16;
const SHARED_CALL_SHARE: usize = 4;

/// How many zeros may lead the code: the header page of a mapped PE.
const ERASED_HEADER: usize = 0x1000;

/// How a blob locates itself or the loader (a GetPC idiom at its head, or an
/// x86-64 PEB read), or that its calls show it to be a program's code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GetPc {
    CallPop,
    JmpCallPop,
    FpuEnv,
    PebGs,
    SharedCalls,
}

impl GetPc {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::CallPop => "call_pop",
            Self::JmpCallPop => "jmp_call_pop",
            Self::FpuEnv => "fpu_env",
            Self::PebGs => "peb_gs",
            Self::SharedCalls => "shared_calls",
        }
    }
}

/// Best guess at the instruction set. A guess: 32- and 64-bit x86 share most
/// encodings, and only a REX prefix settles it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arch {
    X86,
    X86_64,
}

impl Arch {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
        }
    }
}

/// A recognised blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shellcode {
    pub(crate) getpc: GetPc,
    /// Offset of the `pop` that receives the address, of the PEB read, or of
    /// the first instruction.
    pub(crate) offset: usize,
    pub(crate) arch: Arch,
}

impl Shellcode {
    /// The same find, made `by` bytes further into the file.
    const fn shifted(mut self, by: usize) -> Self {
        self.offset += by;
        self
    }
}

/// Recognise headerless x86 / x86-64 code by its opening GetPC idiom, an
/// x86-64 PEB read, or calls that share their targets.
pub(crate) fn detect(data: &[u8]) -> Option<Shellcode> {
    if data.len() < MIN_SIZE {
        return None;
    }
    call_pop(data)
        .or_else(|| jmp_call_pop(data))
        .or_else(|| cld_prefixed(data))
        .or_else(|| fpu_env(data))
        .or_else(|| peb_gs(data))
        .or_else(|| shared_calls(data))
}

/// `cld` ahead of the GetPC call, the opening Metasploit and Cobalt Strike
/// stubs share. The call lands on a `pop`, or skips a key or length stored in
/// the code and lands on a jmp/call/pop decoder.
fn cld_prefixed(data: &[u8]) -> Option<Shellcode> {
    let [0xFC, body @ ..] = data else {
        return None;
    };
    if let Some(sc) = call_pop(body) {
        return Some(sc.shifted(1));
    }
    let [0xE8, ..] = body else {
        return None;
    };
    let target = usize::try_from(rel32(body, 1)?).ok()?.checked_add(5)?;
    jmp_call_pop(body.get(target..)?).map(|sc| sc.shifted(target + 1))
}

/// `E8 rel32` at 0 onto an in-file `pop reg` with code after it.
fn call_pop(data: &[u8]) -> Option<Shellcode> {
    let [0xE8, ..] = data else {
        return None;
    };
    let rel = usize::try_from(rel32(data, 1)?).ok()?;
    let target = rel.checked_add(5)?;
    let rex = pop_at(data, target)?;
    Some(Shellcode {
        getpc: GetPc::CallPop,
        offset: target,
        arch: arch(data, rex, &[5, target]),
    })
}

/// `EB rel8` forward onto `E8 rel32` that calls back between the two, where
/// `pop reg` sits.
fn jmp_call_pop(data: &[u8]) -> Option<Shellcode> {
    let &[0xEB, rel8, ..] = data else {
        return None;
    };
    let call = 2 + usize::try_from(rel8.cast_signed()).ok()?;
    if *data.get(call)? != 0xE8 {
        return None;
    }
    let back = usize::try_from(rel32(data, call + 1)?.checked_neg()?).ok()?;
    let target = (call + 5).checked_sub(back)?;
    if !(2..call).contains(&target) {
        return None;
    }
    let rex = pop_at(data, target)?;
    Some(Shellcode {
        getpc: GetPc::JmpCallPop,
        offset: target,
        arch: arch(data, rex, &[target]),
    })
}

/// An x87 instruction, `fnstenv [esp-0Ch]`, then `pop reg`, all near the head.
/// The idiom is 32-bit: the saved instruction pointer is four bytes wide.
fn fpu_env(data: &[u8]) -> Option<Shellcode> {
    let head = data.get(..FPU_WINDOW)?;
    let env = head.windows(4).position(|w| w == FNSTENV_ESP_M12)?;
    // Register-form x87 op (escape D8–DF, ModRM ≥ C0) before the store, so
    // the FPU instruction pointer it saves is set.
    let fpu_set = head
        .get(..env)?
        .windows(2)
        .any(|w| matches!(w, &[0xD8..=0xDF, 0xC0..=0xFF]));
    if !fpu_set {
        return None;
    }
    let after = env + FNSTENV_ESP_M12.len();
    let pop = after
        + data
            .get(after..)?
            .iter()
            .take(FPU_POP_REACH)
            .position(|b| (0x58..=0x5F).contains(b))?;
    Some(Shellcode {
        getpc: GetPc::FpuEnv,
        offset: pop,
        arch: Arch::X86,
    })
}

/// `mov r64, gs:[0x60]` in the first [`PEB_WINDOW`] bytes: segment override,
/// REX.W (optionally REX.R), `mov r64, r/m64`, and a ModRM with mod 00 and
/// r/m 100 so the SIB `25` selects a bare disp32.
fn peb_gs(data: &[u8]) -> Option<Shellcode> {
    let window = data.get(..PEB_WINDOW).unwrap_or(data);
    let offset = memchr::memmem::find_iter(window, &PEB_DISP32).find_map(|at| {
        let start = at.checked_sub(4)?;
        matches!(
            window.get(start..at)?,
            &[0x65, 0x48 | 0x4C, 0x8B, modrm] if modrm & 0xC7 == 0x04
        )
        .then_some(start)
    })?;
    Some(Shellcode {
        getpc: GetPc::PebGs,
        offset,
        arch: Arch::X86_64,
    })
}

/// Code at the head, and `E8 rel32` calls throughout that reach the same
/// addresses as one another.
fn shared_calls(data: &[u8]) -> Option<Shellcode> {
    let window = data.get(..CALL_WINDOW).unwrap_or(data);
    let start = window
        .iter()
        .take(ERASED_HEADER + 1)
        .position(|&b| b != 0)?;
    if !opens_with_code(window.get(start..)?) {
        return None;
    }
    let mut opcodes = 0;
    let mut targets: Vec<usize> = memchr::memchr_iter(0xE8, window)
        .inspect(|_| opcodes += 1)
        .filter_map(|at| {
            let next = at.checked_add(5)?;
            let distance = isize::try_from(rel32(window, at + 1)?).ok()?;
            next.checked_add_signed(distance)
                .filter(|&target| target < window.len())
        })
        .collect();
    targets.sort_unstable();
    let shared: usize = targets
        .chunk_by(|a, b| a == b)
        .map(<[usize]>::len)
        .filter(|&calls| calls > 1)
        .sum();
    (shared >= MIN_SHARED_CALLS && shared * SHARED_CALL_SHARE >= opcodes).then(|| Shellcode {
        getpc: GetPc::SharedCalls,
        offset: start,
        arch: arch(data, false, &[start]),
    })
}

/// Whether `code` starts with a run of instructions a program would, read as
/// 64-bit or 32-bit code.
fn opens_with_code(code: &[u8]) -> bool {
    use iced_x86::{Decoder, DecoderOptions};
    const INSTRUCTIONS: usize = 6;
    const REACH: usize = 96;
    let head = code.get(..REACH).unwrap_or(code);
    [64, 32].into_iter().any(|bitness| {
        let run = Decoder::new(bitness, head, DecoderOptions::NONE)
            .iter()
            .take(INSTRUCTIONS)
            .take_while(|ins| {
                let at = crate::bytes::sat_usize(ins.ip());
                !ins.is_invalid()
                    && !ins.is_privileged()
                    && head
                        .get(at..)
                        .is_some_and(|rest| !rest.starts_with(&[0, 0]))
            })
            .count();
        run == INSTRUCTIONS
    })
}

/// Little-endian signed 32-bit displacement at `at`.
fn rel32(data: &[u8], at: usize) -> Option<i32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(i32::from_le_bytes(bytes.try_into().ok()?))
}

/// `pop reg` at `at` with at least one byte of code after it. Returns whether
/// it carried a REX prefix (`41 58`–`41 5F`, `pop r8`–`pop r15`), which only
/// 64-bit code can mean.
fn pop_at(data: &[u8], at: usize) -> Option<bool> {
    let is_pop = |b: &u8| (0x58..=0x5F).contains(b);
    let (rex, len) = match data.get(at..)? {
        [0x41, b, ..] if is_pop(b) => (true, 2),
        [b, ..] if is_pop(b) => (false, 1),
        _ => return None,
    };
    (at + len < data.len()).then_some(rex)
}

/// 64-bit when the `pop` is REX-prefixed, or when a REX.W instruction opens
/// the code at any of `starts`, decoded a few instructions in 64-bit mode.
/// In 64-bit mode `48`–`4F` can only be a REX.W prefix; 32-bit code rarely
/// opens an instruction with `dec` on those registers.
fn arch(data: &[u8], pop_rex: bool, starts: &[usize]) -> Arch {
    use iced_x86::{Decoder, DecoderOptions};
    const INSTRUCTIONS: usize = 8;
    const REACH: usize = 64;
    let rex_w = |start: usize| {
        let code = data.get(start..).unwrap_or_default();
        let code = code.get(..REACH).unwrap_or(code);
        Decoder::new(64, code, DecoderOptions::NONE)
            .iter()
            .take(INSTRUCTIONS)
            .take_while(|ins| !ins.is_invalid())
            .any(|ins| {
                code.get(crate::bytes::sat_usize(ins.ip()))
                    .is_some_and(|b| (0x48..=0x4F).contains(b))
            })
    };
    if pop_rex || starts.iter().any(|&s| rex_w(s)) {
        Arch::X86_64
    } else {
        Arch::X86
    }
}

#[cfg(test)]
mod tests;
