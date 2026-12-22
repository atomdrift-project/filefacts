//! Register-agnostic PE loader and timing-evasion mechanics recovered with
//! `iced_x86` over executable sections.
//!
//! These are structural/instruction-shape observations, not verdicts:
//! - `pe.tsc_spin_loop_count` — `rdtsc`/`rdtscp` inside a backward threshold
//!   comparison loop (any registers).
//! - `pe.kuser_shared_data_read_count` — distinct `KUSER_SHARED_DATA` timing
//!   addresses (`0x7ffe0004`, `0x7ffe0008`, `0x7ffe0014`, `0x7ffe0320`,
//!   `0x7ffe0324`) referenced in executable code.
//! - `pe.large_busy_loop_count` — tight call-free, store-free decrement loops
//!   initialized with a large immediate (`>= 0x0400_0000`), used to burn
//!   sandbox time budgets.
//! - `pe.code_ref_high_entropy_data_count` / `pe.code_ref_high_entropy_data_rvas`
//!   — executable instructions pointing into high-entropy (`>= 7.4`) islands
//!   embedded inside low-entropy (`<= 5.5`) non-executable sections.
//!   `pe.limits` records a scan for them cut short.
//! - `pe.rwx_handoff_site_count` — indirect register jump (`jmp reg`) preceded
//!   by either an RWX constant setup (`0x1000` + `0x40` + call) or a tight
//!   memory copy loop.

use std::collections::{BTreeSet, VecDeque};

use goblin::pe::PE;
use goblin::pe::header::{COFF_MACHINE_X86, COFF_MACHINE_X86_64};
use goblin::pe::section_table::IMAGE_SCN_MEM_EXECUTE;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use serde_json::Value as JsonValue;

use crate::bytes::sat_usize;
use crate::formats::bounded::Limits;
use crate::metric;
use crate::output::{Metrics, Values};
use crate::value_key;

/// Cap total executable bytes disassembled per PE so scanning stays fast even
/// on massive binaries.
const MAX_CODE_BYTES: usize = 2 * 1024 * 1024;

/// Sliding instruction history kept for backward-loop and handoff matching.
const WINDOW_SIZE: usize = 64;

/// Block size used to find high-entropy islands inside low-entropy sections.
const ISLAND_BLOCK_BYTES: usize = 1024;

/// Minimum contiguous high-entropy island size to qualify as a hidden stage.
const MIN_ISLAND_BYTES: u32 = 8192;

/// Minimum non-executable section size to scan for embedded high-entropy islands.
const MIN_CARRIER_SECTION_BYTES: usize = 32 * 1024;

/// Maximum non-executable bytes scanned per section for high-entropy islands
/// (samples evenly if larger? No — scanning 4 KiB blocks is ~15 ms for 40 MiB,
/// cap at 64 MiB).
const MAX_CARRIER_SECTION_BYTES: usize = 64 * 1024 * 1024;

/// Maximum target RVAs recorded in `pe.code_ref_high_entropy_data_rvas`.
const MAX_RECORDED_RVAS: usize = 16;

/// Well-known `KUSER_SHARED_DATA` timing field virtual addresses on Windows.
const KUSER_TIMING_ADDRS: [u64; 5] = [
    0x7ffe_0004, // TickCountMultiplier
    0x7ffe_0008, // InterruptTime
    0x7ffe_0014, // SystemTime
    0x7ffe_0320, // TickCount.LowPart / TickCountQuad
    0x7ffe_0324, // TickCount.High1Time
];

/// Extract register-agnostic timing-stall, hidden-stage reference, and
/// shellcode-handoff facts from executable sections of `pe`.
pub(super) fn extract(pe: &PE<'_>, bytes: &[u8], values: &mut Values, metrics: &mut Metrics) {
    let bitness = match pe.header.coff_header.machine {
        COFF_MACHINE_X86_64 => 64,
        COFF_MACHINE_X86 => 32,
        _ => return,
    };

    let mut limits = Limits::default();
    let islands = find_high_entropy_islands(pe, bytes, &mut limits);
    limits.emit(values, value_key!("pe.limits"));

    let mut tsc_spin_loops = 0_u32;
    let mut kuser_addrs: BTreeSet<u64> = BTreeSet::new();
    let mut large_busy_loops = 0_u32;
    let mut rwx_handoffs = 0_u32;
    let mut high_ent_ref_rvas: BTreeSet<u32> = BTreeSet::new();

    let mut budget = MAX_CODE_BYTES;
    let mut window: VecDeque<Instruction> = VecDeque::with_capacity(WINDOW_SIZE + 1);

    for sec in &pe.sections {
        if sec.characteristics & IMAGE_SCN_MEM_EXECUTE == 0 || sec.size_of_raw_data == 0 {
            continue;
        }
        if budget == 0 {
            break;
        }
        let off = sat_usize(sec.pointer_to_raw_data);
        let len = sat_usize(sec.size_of_raw_data).min(budget);
        let Some(code) = bytes.get(off..).and_then(|s| s.get(..len.min(s.len()))) else {
            continue;
        };
        budget = budget.saturating_sub(code.len());

        let base_va = pe.image_base.saturating_add(u64::from(sec.virtual_address));
        let mut decoder = Decoder::with_ip(bitness, code, base_va, DecoderOptions::NONE);
        window.clear();

        while decoder.can_decode() {
            let inst = decoder.decode();
            if inst.is_invalid() {
                window.clear();
                continue;
            }

            // 1. KUSER_SHARED_DATA timing reads (immediate or direct absolute mem).
            collect_kuser_timing(&inst, &mut kuser_addrs);

            // 2. Executable code referencing a high-entropy island in a low-entropy section.
            if !islands.is_empty()
                && let Some(target_rva) = data_reference_rva(&inst, pe.image_base, bitness)
                && rva_hits_island(target_rva, &islands)
            {
                high_ent_ref_rvas.insert(target_rva);
            }

            // Push into sliding window before backward-looking pattern checks.
            if window.len() == WINDOW_SIZE {
                window.pop_front();
            }
            window.push_back(inst);

            // 3. Backward conditional branch checks: TSC spin loop & large busy loop.
            if inst.flow_control() == FlowControl::ConditionalBranch
                && let Some(target_ip) = near_branch_target(&inst)
                && target_ip < inst.ip()
            {
                let span = inst.ip().saturating_sub(target_ip);
                if span <= 64 && is_tsc_spin_loop(&window, target_ip) {
                    tsc_spin_loops = tsc_spin_loops.saturating_add(1);
                }
                if span <= 24 && is_large_busy_loop(&window, target_ip) {
                    large_busy_loops = large_busy_loops.saturating_add(1);
                }
            }

            // 4. Indirect register jump (`jmp reg`) preceded by RWX setup or copy loop.
            if inst.mnemonic() == Mnemonic::Jmp
                && inst.op0_kind() == OpKind::Register
                && is_gpr(inst.op0_register())
                && has_preceding_rwx_or_copy_handoff(&window)
            {
                rwx_handoffs = rwx_handoffs.saturating_add(1);
            }
        }
    }

    if tsc_spin_loops > 0 {
        metrics.insert(metric!("pe.tsc_spin_loop_count"), f64::from(tsc_spin_loops));
    }
    if !kuser_addrs.is_empty() {
        metrics.insert(
            metric!("pe.kuser_shared_data_read_count"),
            kuser_addrs.len() as f64,
        );
    }
    if large_busy_loops > 0 {
        metrics.insert(
            metric!("pe.large_busy_loop_count"),
            f64::from(large_busy_loops),
        );
    }
    if rwx_handoffs > 0 {
        metrics.insert(
            metric!("pe.rwx_handoff_site_count"),
            f64::from(rwx_handoffs),
        );
    }
    if !high_ent_ref_rvas.is_empty() {
        metrics.insert(
            metric!("pe.code_ref_high_entropy_data_count"),
            high_ent_ref_rvas.len() as f64,
        );
        let rvas: Vec<JsonValue> = high_ent_ref_rvas
            .into_iter()
            .take(MAX_RECORDED_RVAS)
            .map(|rva| JsonValue::from(u64::from(rva)))
            .collect();
        values.insert_key(
            value_key!("pe.code_ref_high_entropy_data_rvas"),
            JsonValue::Array(rvas),
        );
    }
}

/// RVA intervals `[start, end)` of high-entropy (`>= 7.4`) block runs
/// embedded inside low-entropy (`<= 5.5`) non-executable PE sections, sorted
/// and disjoint. Each starts one block before its first dense aligned block,
/// so an unaligned stage header (e.g. a 32-byte decryptor stub right ahead of
/// the encrypted payload) still matches.
fn find_high_entropy_islands(pe: &PE<'_>, bytes: &[u8], limits: &mut Limits) -> Vec<(u32, u32)> {
    let mut islands = Vec::new();
    // Honest sections are disjoint slices of the file, so twice its length
    // never runs out; sections all claiming the same bytes do.
    let mut budget = bytes.len().saturating_mul(2);
    for sec in &pe.sections {
        if sec.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 {
            continue;
        }
        let raw_len = sat_usize(sec.size_of_raw_data);
        if raw_len < MIN_CARRIER_SECTION_BYTES {
            continue;
        }
        let off = sat_usize(sec.pointer_to_raw_data);
        let scan_len = raw_len.min(MAX_CARRIER_SECTION_BYTES);
        let Some(data) = bytes
            .get(off..)
            .and_then(|s| s.get(..scan_len.min(s.len())))
        else {
            continue;
        };
        let Some(left) = budget.checked_sub(data.len()) else {
            limits.push(
                "high-entropy-scan",
                "sections overlap: some not searched for high-entropy islands",
            );
            break;
        };
        budget = left;
        if shannon_entropy(data) > 5.5 {
            continue;
        }
        let base_rva = sec.virtual_address;
        let mut run_start: Option<u32> = None;
        let mut run_end: u32 = 0;
        for (idx, block) in data.chunks(ISLAND_BLOCK_BYTES).enumerate() {
            if block.len() < ISLAND_BLOCK_BYTES {
                break;
            }
            let block_offset =
                u32::try_from(idx.saturating_mul(ISLAND_BLOCK_BYTES)).unwrap_or(u32::MAX);
            let block_rva = base_rva.saturating_add(block_offset);
            if shannon_entropy(block) >= 7.4 {
                if run_start.is_none() {
                    run_start = Some(block_rva);
                }
                let block_len = u32::try_from(ISLAND_BLOCK_BYTES).unwrap_or(u32::MAX);
                run_end = block_rva.saturating_add(block_len);
            } else if let Some(start) = run_start.take()
                && run_end.saturating_sub(start) >= MIN_ISLAND_BYTES
            {
                islands.push((start, run_end));
            }
        }
        if let Some(start) = run_start
            && run_end.saturating_sub(start) >= MIN_ISLAND_BYTES
        {
            islands.push((start, run_end));
        }
    }
    let lead = u32::try_from(ISLAND_BLOCK_BYTES).unwrap_or(u32::MAX);
    for island in &mut islands {
        island.0 = island.0.saturating_sub(lead);
    }
    islands.sort_unstable();
    islands.dedup_by(|next, kept| {
        let joined = next.0 <= kept.1;
        if joined {
            kept.1 = kept.1.max(next.1);
        }
        joined
    });
    islands
}

/// Whether `rva` lies in one of the sorted, disjoint `islands`. Asked once
/// per data reference in the code, so it must not walk them all.
fn rva_hits_island(rva: u32, islands: &[(u32, u32)]) -> bool {
    islands
        .partition_point(|&(start, _)| start <= rva)
        .checked_sub(1)
        .and_then(|i| islands.get(i))
        .is_some_and(|&(_, end)| rva < end)
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0_u32; 256];
    for &b in data {
        if let Some(slot) = counts.get_mut(usize::from(b)) {
            *slot = slot.saturating_add(1);
        }
    }
    let len = data.len() as f64;
    let mut ent = 0.0_f64;
    for c in counts {
        if c > 0 {
            let p = f64::from(c) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn collect_kuser_timing(inst: &Instruction, out: &mut BTreeSet<u64>) {
    for op in 0..inst.op_count() {
        let candidate = match inst.op_kind(op) {
            OpKind::Immediate32 => Some(u64::from(inst.immediate32())),
            OpKind::Immediate32to64 => Some(inst.immediate32to64().cast_unsigned()),
            OpKind::Immediate64 => Some(inst.immediate64()),
            OpKind::Memory
                if inst.memory_base() == Register::None
                    && inst.memory_index() == Register::None =>
            {
                Some(inst.memory_displacement64())
            }
            _ => None,
        };
        if let Some(addr) = candidate
            && KUSER_TIMING_ADDRS.contains(&addr)
        {
            out.insert(addr);
        }
    }
}

fn data_reference_rva(inst: &Instruction, image_base: u64, bitness: u32) -> Option<u32> {
    if !matches!(inst.mnemonic(), Mnemonic::Lea | Mnemonic::Mov) {
        return None;
    }
    let va = if inst.is_ip_rel_memory_operand() {
        Some(inst.ip_rel_memory_address())
    } else if bitness == 32 && inst.op_count() >= 2 && inst.op1_kind() == OpKind::Immediate32 {
        Some(u64::from(inst.immediate32()))
    } else if bitness == 64 && inst.op_count() >= 2 && inst.op1_kind() == OpKind::Immediate64 {
        Some(inst.immediate64())
    } else {
        None
    }?;
    u32::try_from(va.checked_sub(image_base)?).ok()
}

fn near_branch_target(inst: &Instruction) -> Option<u64> {
    match inst.op0_kind() {
        OpKind::NearBranch64 => Some(inst.near_branch64()),
        OpKind::NearBranch32 => Some(u64::from(inst.near_branch32())),
        OpKind::NearBranch16 => Some(u64::from(inst.near_branch16())),
        _ => None,
    }
}

fn is_tsc_spin_loop(window: &VecDeque<Instruction>, target_ip: u64) -> bool {
    let mut saw_tsc = false;
    let mut saw_sub = false;
    let mut saw_cmp = false;
    // Inspect instructions inside the backward loop body (from `target_ip` up
    // to the conditional branch at the back of `window`).
    for inst in window.iter().rev().skip(1).take(14) {
        if inst.ip() < target_ip {
            break;
        }
        match inst.mnemonic() {
            Mnemonic::Rdtsc | Mnemonic::Rdtscp => saw_tsc = true,
            Mnemonic::Sub => saw_sub = true,
            Mnemonic::Cmp => saw_cmp = true,
            _ => {}
        }
    }
    saw_tsc && saw_sub && saw_cmp
}

fn is_large_busy_loop(window: &VecDeque<Instruction>, target_ip: u64) -> bool {
    let mut body_insns = 0_usize;
    let mut saw_dec = false;
    let mut loop_start_idx: Option<usize> = None;

    for (rev_idx, inst) in window.iter().enumerate().rev().skip(1) {
        if inst.ip() < target_ip {
            loop_start_idx = Some(rev_idx);
            break;
        }
        body_insns += 1;
        if body_insns > 6 {
            return false;
        }
        if matches!(
            inst.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            return false;
        }
        // Reject loops that write to memory (real data-processing loops).
        if inst.op_count() >= 1 && inst.op0_kind() == OpKind::Memory {
            return false;
        }
        match inst.mnemonic() {
            Mnemonic::Dec => saw_dec = true,
            Mnemonic::Sub
                if inst.op_count() >= 2
                    && matches!(
                        inst.op1_kind(),
                        OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate8to64
                    ) =>
            {
                saw_dec = true;
            }
            Mnemonic::Lea if inst.memory_displacement64() == u64::MAX => {
                // `lea reg, [reg - 1]`
                saw_dec = true;
            }
            _ => {}
        }
    }
    if !saw_dec || body_insns == 0 {
        return false;
    }

    // Look up to 6 instructions before the loop target for a large immediate
    // counter initialization (`>= 0x0400_0000`, e.g. `0x4e8a0c3` or `0x419c1282`).
    let Some(before_idx) = loop_start_idx else {
        return false;
    };
    let start = before_idx.saturating_sub(5);
    window.range(start..=before_idx).any(|inst| {
        if inst.mnemonic() != Mnemonic::Mov || inst.op_count() < 2 {
            return false;
        }
        let imm = match inst.op1_kind() {
            OpKind::Immediate32 => Some(u64::from(inst.immediate32())),
            OpKind::Immediate32to64 => Some(inst.immediate32to64().cast_unsigned()),
            OpKind::Immediate64 => Some(inst.immediate64()),
            _ => None,
        };
        imm.is_some_and(|v| (0x0400_0000..=0x7eff_ffff).contains(&v) && !v.is_power_of_two())
    })
}

fn has_preceding_rwx_or_copy_handoff(window: &VecDeque<Instruction>) -> bool {
    let mut saw_1000 = false;
    let mut saw_40 = false;
    let mut saw_call = false;
    let mut saw_copy_loop = false;

    // 1. Scan up to 48 instructions before `jmp reg` for RWX constant setup + call.
    for inst in window.iter().rev().skip(1).take(48) {
        if matches!(
            inst.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            saw_call = true;
        }
        if sets_constant(inst, 0x1000, 12) {
            saw_1000 = true;
        }
        if sets_constant(inst, 0x40, 6) {
            saw_40 = true;
        }
        if matches!(
            inst.mnemonic(),
            Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq
        ) && inst.has_rep_prefix()
        {
            saw_copy_loop = true;
        }
    }
    if saw_1000 && saw_40 && saw_call {
        return true;
    }

    // 2. Check for a tight call-free memory copy loop within 16 instructions of `jmp reg`.
    let len = window.len();
    let scan_from = len.saturating_sub(17);
    for idx in scan_from..len.saturating_sub(1) {
        let Some(br) = window.get(idx) else {
            continue;
        };
        if !matches!(
            br.flow_control(),
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
        ) {
            continue;
        }
        let Some(target_ip) = near_branch_target(br) else {
            continue;
        };
        if target_ip >= br.ip() || br.ip().saturating_sub(target_ip) > 64 {
            continue;
        }
        let mut has_load = false;
        let mut has_store = false;
        let mut has_call = false;
        for j in (0..idx).rev() {
            let Some(inner) = window.get(j) else {
                break;
            };
            if inner.ip() < target_ip {
                break;
            }
            if matches!(
                inner.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) {
                has_call = true;
                break;
            }
            if matches!(
                inner.mnemonic(),
                Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq
            ) {
                has_load = true;
            }
            if matches!(
                inner.mnemonic(),
                Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq
            ) {
                has_store = true;
            }
            if inner.op_count() >= 2 && inner.op1_kind() == OpKind::Memory {
                has_load = true;
            }
            if inner.op_count() >= 1 && inner.op0_kind() == OpKind::Memory {
                has_store = true;
            }
        }
        if has_load && has_store && !has_call {
            saw_copy_loop = true;
            break;
        }
    }
    saw_copy_loop
}

/// Whether `inst` constructs `value` directly (`mov`/`or`/`lea`) or via `bts reg, bit_index`.
fn sets_constant(inst: &Instruction, value: u64, bit_index: u32) -> bool {
    if inst.mnemonic() == Mnemonic::Bts && inst.op_count() >= 2 {
        let bit = match inst.op1_kind() {
            OpKind::Immediate8 => Some(u32::from(inst.immediate8())),
            _ => None,
        };
        return bit == Some(bit_index);
    }
    if matches!(inst.mnemonic(), Mnemonic::Mov | Mnemonic::Or) && inst.op_count() >= 2 {
        let imm = match inst.op1_kind() {
            OpKind::Immediate8 => Some(u64::from(inst.immediate8())),
            OpKind::Immediate8to32 => Some(u64::from(inst.immediate8to32().cast_unsigned())),
            OpKind::Immediate8to64 => Some(inst.immediate8to64().cast_unsigned()),
            OpKind::Immediate32 => Some(u64::from(inst.immediate32())),
            OpKind::Immediate32to64 => Some(inst.immediate32to64().cast_unsigned()),
            OpKind::Immediate64 => Some(inst.immediate64()),
            _ => None,
        };
        if imm == Some(value) {
            return true;
        }
    }
    inst.mnemonic() == Mnemonic::Lea && inst.memory_displacement64() == value
}

fn is_gpr(reg: Register) -> bool {
    reg.is_gpr32() || reg.is_gpr64()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::formats::pe::tests::pe_with_overlapping_sections;

    #[test]
    fn detects_rdtsc_and_rdtscp_spin_loops_across_registers() {
        // rdtsc; shl rdx, 32; or rax, rdx; sub rax, rbx; cmp rax, rdi; jb -16
        let code: &[u8] = &[
            0x0F, 0x31, // rdtsc
            0x48, 0xC1, 0xE2, 0x20, // shl rdx, 0x20
            0x48, 0x0B, 0xC2, // or rax, rdx
            0x48, 0x2B, 0xC3, // sub rax, rbx
            0x48, 0x3B, 0xC7, // cmp rax, rdi
            0x72, 0xEE, // jb start
        ];
        let mut decoder = Decoder::with_ip(64, code, 0x0001_4000_1000, DecoderOptions::NONE);
        let mut window = VecDeque::new();
        let mut matched = false;
        while decoder.can_decode() {
            let inst = decoder.decode();
            window.push_back(inst);
            if inst.flow_control() == FlowControl::ConditionalBranch
                && let Some(target) = near_branch_target(&inst)
                && target < inst.ip()
                && is_tsc_spin_loop(&window, target)
            {
                matched = true;
            }
        }
        assert!(matched, "expected register-agnostic rdtsc spin loop match");
    }

    #[test]
    fn detects_large_busy_loop() {
        // mov r9, 0x04e8a0c3; xor rcx, rcx; lea r9, [r9-1]; test r9, r9; jnz -9
        let code: &[u8] = &[
            0x49, 0xC7, 0xC1, 0xC3, 0xA0, 0xE8, 0x04, // mov r9, 0x4e8a0c3
            0x48, 0x33, 0xC9, // xor rcx, rcx
            0x4D, 0x8D, 0x49, 0xFF, // lea r9, [r9-1]
            0x4D, 0x85, 0xC9, // test r9, r9
            0x75, 0xF7, // jnz lea
        ];
        let mut decoder = Decoder::with_ip(64, code, 0x0001_4000_1000, DecoderOptions::NONE);
        let mut window = VecDeque::new();
        let mut matched = false;
        while decoder.can_decode() {
            let inst = decoder.decode();
            window.push_back(inst);
            if inst.flow_control() == FlowControl::ConditionalBranch
                && let Some(target) = near_branch_target(&inst)
                && target < inst.ip()
                && is_large_busy_loop(&window, target)
            {
                matched = true;
            }
        }
        assert!(matched, "expected large busy loop match");
    }

    #[test]
    fn detects_rwx_setup_and_copy_loop_jmp_reg() {
        // mov r8d, 0x1000; mov r9d, 0x40; call [rip+0]; movzx ecx,[rcx]; mov [rdx],cl; jmp rax
        let code: &[u8] = &[
            0x41, 0xB8, 0x00, 0x10, 0x00, 0x00, // mov r8d, 0x1000
            0x41, 0xB9, 0x40, 0x00, 0x00, 0x00, // mov r9d, 0x40
            0xFF, 0x15, 0x00, 0x00, 0x00, 0x00, // call [rip+0]
            0xFF, 0xE0, // jmp rax
        ];
        let mut decoder = Decoder::with_ip(64, code, 0x0001_4000_2000, DecoderOptions::NONE);
        let mut window = VecDeque::new();
        let mut matched = false;
        while decoder.can_decode() {
            let inst = decoder.decode();
            window.push_back(inst);
            if inst.mnemonic() == Mnemonic::Jmp
                && inst.op0_kind() == OpKind::Register
                && has_preceding_rwx_or_copy_handoff(&window)
            {
                matched = true;
            }
        }
        assert!(matched, "expected RWX + call + jmp rax handoff match");
    }

    #[test]
    fn clean_pe_fixture_emits_no_loader_mechanics() {
        let bytes = std::fs::read("tests/fixtures/test.exe").expect("test.exe fixture");
        let mut out = crate::formats::Sinks::default();
        crate::formats::pe::extract(&bytes, out.ctx()).expect("extract clean PE");
        for key in [
            "pe.tsc_spin_loop_count",
            "pe.kuser_shared_data_read_count",
            "pe.large_busy_loop_count",
            "pe.rwx_handoff_site_count",
            "pe.code_ref_high_entropy_data_count",
            "pe.entry_point_outside_pdata",
            "pe.entry_branch_outside_pdata",
        ] {
            assert_eq!(
                out.metrics.get(key),
                None,
                "clean fixture unexpectedly emitted {key}"
            );
        }
    }

    #[test]
    fn synthetic_copycat_pe_triggers_loader_metrics_with_alternate_registers() {
        // Build a minimal valid PE32+ (x86-64) with `.text` (RVA 0x1000, raw 0x400)
        // and `.data` (RVA 0x2000, raw 0x800, 64 KiB low-entropy padding + 10 KiB
        // high-entropy island at RVA 0x8000).
        let text_rva = 0x1000_u32;
        let data_rva = 0x2000_u32;
        let island_off_in_data = 0x6000_usize; // RVA 0x8000
        let island_rva = data_rva + island_off_in_data as u32;

        let mut text = Vec::new();
        // 1. Alternate-register RDTSCP spin loop: rdtscp; shl rdx, 32; or rax, rdx; sub rax, r12; cmp rax, r13; jb -17
        text.extend_from_slice(&[
            0x0F, 0x01, 0xF9, // rdtscp
            0x48, 0xC1, 0xE2, 0x20, // shl rdx, 32
            0x48, 0x0B, 0xC2, // or rax, rdx
            0x4C, 0x29, 0xE0, // sub rax, r12
            0x4C, 0x39, 0xE8, // cmp rax, r13
            0x72, 0xED, // jb rdtscp
        ]);
        // 2. KUSER_SHARED_DATA timing reads (InterruptTime 0x7ffe0008 and TickCount 0x7ffe0320)
        text.extend_from_slice(&[
            0xB8, 0x08, 0x00, 0xFE, 0x7F, // mov eax, 0x7ffe0008
            0xBA, 0x20, 0x03, 0xFE, 0x7F, // mov edx, 0x7ffe0320
        ]);
        // 3. Large non-power-of-two busy loop using r10
        text.extend_from_slice(&[
            0x49, 0xC7, 0xC2, 0x56, 0x34, 0x12, 0x05, // mov r10, 0x05123456
            0x49, 0xFF, 0xCA, // dec r10
            0x75, 0xFB, // jnz dec
        ]);
        // 4. RIP-relative LEA into high-entropy island in `.data` (RVA 0x8000)
        let lea_pos = text.len();
        let next_rva = text_rva + lea_pos as u32 + 7;
        let disp = island_rva.wrapping_sub(next_rva).cast_signed();
        text.extend_from_slice(&[0x48, 0x8D, 0x35]); // lea rsi, [rip+disp32]
        text.extend_from_slice(&disp.to_le_bytes());
        // 5. BTS-encoded RWX constants + call + jmp r11 handoff
        text.extend_from_slice(&[
            0x41, 0x0F, 0xBA, 0xE8, 0x0C, // bts r8d, 12 (0x1000)
            0x41, 0x0F, 0xBA, 0xE9, 0x06, // bts r9d, 6  (0x40)
            0xFF, 0x15, 0x00, 0x00, 0x00, 0x00, // call [rip+0]
            0x41, 0xFF, 0xE3, // jmp r11
            0xC3, // ret
        ]);
        text.resize(0x400, 0x90);

        // Low-entropy `.data` (64 KiB ASCII prose/padding) containing a 10 KiB
        // pseudo-random high-entropy island at +0x6000.
        let mut data = vec![b'A'; 0x1_0000];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for slot in &mut data[island_off_in_data..island_off_in_data + 0x2800] {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *slot = (state & 0xFF) as u8;
        }

        // Assemble minimal valid PE32+ image.
        let mut pe = vec![0_u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes()); // x86-64
        pe[0x86..0x88].copy_from_slice(&2_u16.to_le_bytes()); // 2 sections
        pe[0x94..0x96].copy_from_slice(&0xF0_u16.to_le_bytes()); // SizeOfOptionalHeader
        pe[0x96..0x98].copy_from_slice(&0x0022_u16.to_le_bytes()); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
        let opt = 0x98;
        pe[opt..opt + 2].copy_from_slice(&0x20B_u16.to_le_bytes()); // PE32+
        pe[opt + 4..opt + 8].copy_from_slice(&0x400_u32.to_le_bytes()); // SizeOfCode
        pe[opt + 8..opt + 12].copy_from_slice(&0x400_u32.to_le_bytes()); // SizeOfInitializedData (stale vs 64 KiB!)
        pe[opt + 16..opt + 20].copy_from_slice(&text_rva.to_le_bytes()); // AddressOfEntryPoint
        pe[opt + 24..opt + 32].copy_from_slice(&0x0001_4000_0000_u64.to_le_bytes()); // ImageBase
        pe[opt + 32..opt + 36].copy_from_slice(&0x1000_u32.to_le_bytes()); // SectionAlignment
        pe[opt + 36..opt + 40].copy_from_slice(&0x200_u32.to_le_bytes()); // FileAlignment
        pe[opt + 56..opt + 60].copy_from_slice(&0x2_0000_u32.to_le_bytes()); // SizeOfImage
        pe[opt + 60..opt + 64].copy_from_slice(&0x400_u32.to_le_bytes()); // SizeOfHeaders
        pe[opt + 108..opt + 112].copy_from_slice(&16_u32.to_le_bytes()); // NumberOfRvaAndSizes

        let sec0 = opt + 0xF0;
        pe[sec0..sec0 + 5].copy_from_slice(b".text");
        pe[sec0 + 8..sec0 + 12].copy_from_slice(&0x400_u32.to_le_bytes());
        pe[sec0 + 12..sec0 + 16].copy_from_slice(&text_rva.to_le_bytes());
        pe[sec0 + 16..sec0 + 20].copy_from_slice(&0x400_u32.to_le_bytes());
        pe[sec0 + 20..sec0 + 24].copy_from_slice(&0x400_u32.to_le_bytes());
        pe[sec0 + 36..sec0 + 40].copy_from_slice(&0x6000_0020_u32.to_le_bytes()); // CNT_CODE | EXEC | READ

        let sec1 = sec0 + 40;
        pe[sec1..sec1 + 5].copy_from_slice(b".data");
        pe[sec1 + 8..sec1 + 12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        pe[sec1 + 12..sec1 + 16].copy_from_slice(&data_rva.to_le_bytes());
        pe[sec1 + 16..sec1 + 20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        pe[sec1 + 20..sec1 + 24].copy_from_slice(&0x800_u32.to_le_bytes());
        pe[sec1 + 36..sec1 + 40].copy_from_slice(&0xC000_0040_u32.to_le_bytes()); // CNT_INIT_DATA | READ | WRITE

        pe.extend_from_slice(&text);
        pe.extend_from_slice(&data);

        let mut out = crate::formats::Sinks::default();
        crate::formats::pe::extract(&pe, out.ctx()).expect("extract synthetic copycat PE");
        assert_eq!(out.metrics.get("pe.tsc_spin_loop_count"), Some(1.0));
        assert_eq!(
            out.metrics.get("pe.kuser_shared_data_read_count"),
            Some(2.0)
        );
        assert_eq!(out.metrics.get("pe.large_busy_loop_count"), Some(1.0));
        assert_eq!(out.metrics.get("pe.rwx_handoff_site_count"), Some(1.0));
        assert_eq!(
            out.metrics.get("pe.code_ref_high_entropy_data_count"),
            Some(1.0)
        );
        assert_eq!(
            out.values
                .lookup(value_key!("pe.code_ref_high_entropy_data_rvas")),
            Some(&serde_json::json!([island_rva]))
        );
        assert!(
            out.metrics
                .get("pe.init_data_size_header_ratio")
                .is_some_and(|r| r >= 60.0),
            "expected bloated init_data_size_header_ratio"
        );
    }

    #[test]
    fn trojanized_tencent_meeting_specimen_emits_all_loader_and_header_facts() {
        let Some(bytes) =
            crate::test_corpus::sample("pe/trojanized_tencent_meeting_loader.exe.zst")
        else {
            return;
        };
        let mut out = crate::formats::Sinks::default();
        crate::formats::pe::extract(&bytes, out.ctx()).expect("extract real trojanized PE");

        assert!(
            out.metrics
                .get("pe.init_data_size_header_ratio")
                .is_some_and(|r| r > 100.0),
            "expected >100x init_data header drift, got {:?}",
            out.metrics.get("pe.init_data_size_header_ratio")
        );
        assert!(
            out.metrics
                .get("pe.code_size_header_ratio")
                .is_some_and(|r| r > 1.05),
            "expected >1.05x code header drift, got {:?}",
            out.metrics.get("pe.code_size_header_ratio")
        );
        assert_eq!(out.metrics.get("pe.entry_branch_outside_pdata"), Some(1.0));
        assert_eq!(
            out.values
                .lookup(value_key!("pe.entry_branch_outside_pdata")),
            Some(&serde_json::json!(true))
        );
        assert!(
            out.metrics
                .get("pe.tsc_spin_loop_count")
                .is_some_and(|v| v >= 1.0)
        );
        assert!(
            out.metrics
                .get("pe.kuser_shared_data_read_count")
                .is_some_and(|v| v >= 2.0)
        );
        assert!(
            out.metrics
                .get("pe.large_busy_loop_count")
                .is_some_and(|v| v >= 1.0)
        );
        assert!(
            out.metrics
                .get("pe.rwx_handoff_site_count")
                .is_some_and(|v| v >= 1.0)
        );
        assert!(
            out.metrics
                .get("pe.code_ref_high_entropy_data_count")
                .is_some_and(|v| v >= 1.0)
        );
        // The Stage 1 encrypted shellcode begins at `.data` RVA 0x3170d (202509).
        let rvas = out
            .values
            .lookup(value_key!("pe.code_ref_high_entropy_data_rvas"))
            .and_then(serde_json::Value::as_array)
            .expect("code_ref_high_entropy_data_rvas");
        assert!(
            rvas.iter().any(|v| v.as_u64() == Some(0x3_170d)),
            "expected RVA 0x3170d in {rvas:?}"
        );
    }

    /// Sections that all claim the same bytes are not each scanned, and the cut
    /// is reported.
    #[test]
    fn overlapping_sections_share_one_scan_budget() {
        let run = |count| {
            let mut bytes = pe_with_overlapping_sections(count, 128 * 1024);
            // A dense run in an otherwise empty section: one island.
            for (i, b) in bytes[64 * 1024..80 * 1024].iter_mut().enumerate() {
                *b = (i % 251) as u8;
            }
            let pe = PE::parse(&bytes).unwrap();
            let mut limits = Limits::default();
            let islands = find_high_entropy_islands(&pe, &bytes, &mut limits);
            let mut values = Values::new();
            limits.emit(&mut values, value_key!("pe.limits"));
            (islands, values.get("pe.limits").is_some())
        };
        let base = 0x1000 + 64 * 1024;
        let island = vec![(base - 1024, base + 16 * 1024)];
        assert_eq!(run(1), (island.clone(), false));
        // Sections at one address give one merged island.
        assert_eq!(run(2), (island.clone(), false));
        assert_eq!(run(90), (island, true));
    }

    #[test]
    fn island_lookup_matches_the_interval_bounds() {
        let islands = [(10, 20), (30, 40)];
        for (rva, hit) in [
            (0, false),
            (9, false),
            (10, true),
            (19, true),
            (20, false),
            (30, true),
            (39, true),
            (40, false),
        ] {
            assert_eq!(rva_hits_island(rva, &islands), hit, "{rva}");
        }
        assert!(!rva_hits_island(5, &[]));
    }
}
