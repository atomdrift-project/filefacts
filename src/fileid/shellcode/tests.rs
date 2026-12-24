use super::*;

/// `head` followed by NOP padding to `len` bytes.
fn blob(head: &[u8], len: usize) -> Vec<u8> {
    let mut v = head.to_vec();
    v.resize(len, 0x90);
    v
}

#[test]
fn call_pop_next_instruction() {
    // call $+5; pop eax
    let sc = detect(&blob(&[0xE8, 0, 0, 0, 0, 0x58], 64)).expect("call/pop");
    assert_eq!(sc.getpc, GetPc::CallPop);
    assert_eq!(sc.offset, 5);
    assert_eq!(sc.arch, Arch::X86);
}

#[test]
fn call_pop_far_target_rex_pop_is_x86_64() {
    let mut data = blob(&[0xE8, 0x2B, 0, 0, 0], 64);
    data[0x30] = 0x41; // pop r10
    data[0x31] = 0x5A;
    let sc = detect(&data).expect("call/pop");
    assert_eq!(sc.offset, 0x30);
    assert_eq!(sc.arch, Arch::X86_64);
}

#[test]
fn call_pop_rex_w_body_is_x86_64() {
    // call → pop rdx; body at 5 opens with `not rax` (48 F7 D0).
    let mut data = blob(&[0xE8, 0x2B, 0, 0, 0, 0x48, 0xF7, 0xD0], 64);
    data[0x30] = 0x5A;
    assert_eq!(detect(&data).expect("call/pop").arch, Arch::X86_64);
}

#[test]
fn call_pop_rejects_bad_targets() {
    // Target is not a pop.
    assert_eq!(detect(&blob(&[0xE8, 0, 0, 0, 0, 0x90], 64)), None);
    // Target past end of file.
    let mut data = blob(&[0xE8, 0x40, 0, 0, 0], 64);
    data[63] = 0x58;
    assert_eq!(detect(&data), None);
    // Pop is the last byte: nothing follows it.
    let mut data = blob(&[0xE8, 0x3A, 0, 0, 0], 64);
    data[63] = 0x58;
    assert_eq!(detect(&data), None);
    // Backward call from offset 0 leaves the file.
    assert_eq!(detect(&blob(&[0xE8, 0xF0, 0xFF, 0xFF, 0xFF], 64)), None);
}

#[test]
fn jmp_call_pop() {
    // jmp +0x10 → call back to offset 2, where pop esi sits.
    let mut data = blob(&[0xEB, 0x10, 0x5E], 64);
    let call = 0x12;
    data[call] = 0xE8;
    let back = -((call + 5 - 2) as i32);
    data[call + 1..call + 5].copy_from_slice(&back.to_le_bytes());
    let sc = detect(&data).expect("jmp/call/pop");
    assert_eq!(sc.getpc, GetPc::JmpCallPop);
    assert_eq!(sc.offset, 2);
}

#[test]
fn jmp_call_pop_rejects_mismatches() {
    let mut data = blob(&[0xEB, 0x10, 0x5E], 64);
    data[0x12] = 0xE8;
    // Forward call instead of back.
    data[0x13..0x17].copy_from_slice(&4i32.to_le_bytes());
    assert_eq!(detect(&data), None);
    // Backward call past the jmp.
    data[0x13..0x17].copy_from_slice(&(-0x20i32).to_le_bytes());
    assert_eq!(detect(&data), None);
    // Backward jmp.
    assert_eq!(detect(&blob(&[0xEB, 0xFE, 0x5E], 64)), None);
}

#[test]
fn fpu_env() {
    // fcmovbe st,st1; mov edx,imm32; fnstenv [esp-0Ch]; pop esi
    let head = [0xDA, 0xC1, 0xBA, 1, 2, 3, 4, 0xD9, 0x74, 0x24, 0xF4, 0x5E];
    let sc = detect(&blob(&head, 64)).expect("fpu");
    assert_eq!(sc.getpc, GetPc::FpuEnv);
    assert_eq!(sc.offset, 11);
    assert_eq!(sc.arch, Arch::X86);
}

#[test]
fn fpu_env_needs_x87_op_and_pop() {
    // No preceding x87 instruction.
    let head = [0xBA, 1, 2, 3, 4, 0xD9, 0x74, 0x24, 0xF4, 0x5E];
    assert_eq!(detect(&blob(&head, 64)), None);
    // No pop within reach.
    let head = [0xDA, 0xC1, 0xD9, 0x74, 0x24, 0xF4];
    assert_eq!(detect(&blob(&head, 64)), None);
}

#[test]
fn peb_gs_read_is_x86_64() {
    // jmp rel32 over int3 padding, then `mov rax, gs:[0x60]` deep in the body.
    let mut data = blob(&[0xE9, 3, 0, 0, 0, 0xCC, 0xCC, 0xCC], 0x200);
    data[0x180..0x189].copy_from_slice(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0, 0, 0]);
    let sc = detect(&data).expect("peb read");
    assert_eq!(sc.getpc, GetPc::PebGs);
    assert_eq!(sc.offset, 0x180);
    assert_eq!(sc.arch, Arch::X86_64);
    // `mov r12, gs:[0x60]` carries REX.R.
    data[0x181] = 0x4C;
    data[0x183] = 0x24;
    assert_eq!(detect(&data).map(|sc| sc.getpc), Some(GetPc::PebGs));
}

#[test]
fn peb_gs_rejects_near_misses() {
    let read = |bytes: &[u8]| {
        let mut data = blob(&[], 0x100);
        data[0x40..0x40 + bytes.len()].copy_from_slice(bytes);
        detect(&data)
    };
    // gs:[0x30] is the TEB self-pointer, not the PEB.
    assert_eq!(read(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0, 0, 0]), None);
    // No segment override: an ordinary absolute load.
    assert_eq!(read(&[0x90, 0x48, 0x8B, 0x04, 0x25, 0x60, 0, 0, 0]), None);
    // Register-indirect ModRM (mod 01) is not a bare disp32.
    assert_eq!(read(&[0x65, 0x48, 0x8B, 0x44, 0x25, 0x60, 0, 0, 0]), None);
    // Disp32 truncated by the end of the file.
    let mut data = blob(&[], 0x40);
    data[0x3A..].copy_from_slice(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60]);
    assert_eq!(detect(&data), None);
}

#[test]
fn peb_gs_outside_window_is_ignored() {
    let mut data = blob(&[], PEB_WINDOW + 0x40);
    data[PEB_WINDOW..PEB_WINDOW + 9]
        .copy_from_slice(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0, 0, 0]);
    assert_eq!(detect(&data), None);
}

#[test]
fn too_small() {
    assert_eq!(detect(&blob(&[0xE8, 0, 0, 0, 0, 0x58], MIN_SIZE - 1)), None);
    assert!(detect(&blob(&[0xE8, 0, 0, 0, 0, 0x58], MIN_SIZE)).is_some());
}

#[test]
fn utf8_text_is_not_call_pop() {
    // A CJK character's E8 lead is followed by continuation bytes.
    let text = "译文译文译文译文译文译文译文译文译文译文".as_bytes();
    assert_eq!(detect(text), None);
}

#[test]
fn cld_before_the_getpc_call_is_still_getpc() {
    // cld; call $+5; pop eax
    let sc = detect(&blob(&[0xFC, 0xE8, 0, 0, 0, 0, 0x58], 64)).expect("cld + call/pop");
    assert_eq!(sc.getpc, GetPc::CallPop);
    assert_eq!(sc.offset, 6);
    // cld; call over a data word onto a jmp/call/pop decoder stub.
    let mut data = blob(&[0xFC, 0xE8, 4, 0, 0, 0, 1, 2, 3, 4], 64);
    data[10..13].copy_from_slice(&[0xEB, 0x10, 0x5E]);
    let call = 10 + 0x12;
    data[call] = 0xE8;
    let back = -((call + 5 - 12) as i32);
    data[call + 1..call + 5].copy_from_slice(&back.to_le_bytes());
    let sc = detect(&data).expect("cld + call over data + jmp/call/pop");
    assert_eq!(sc.getpc, GetPc::JmpCallPop);
    assert_eq!(sc.offset, 12);
    // A `cld` with no GetPC behind it is not code.
    assert_eq!(detect(&blob(&[0xFC, 0x90, 0x90], 64)), None);
}

/// A program's code with no header: `functions` small functions, then a body
/// that calls each of them `calls` times.
fn headerless_program(functions: usize, calls: usize) -> Vec<u8> {
    // push rsi; push rdi; sub rsp,28h; mov rsi,rcx; mov rcx,[rcx]; xor eax,eax;
    // add rsp,28h; pop rdi; pop rsi; ret
    const FUNCTION: [u8; 21] = [
        0x56, 0x57, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0xF1, 0x48, 0x8B, 0x09, 0x33, 0xC0, 0x48,
        0x83, 0xC4, 0x28, 0x5F, 0x5E, 0xC3,
    ];
    let mut code = FUNCTION.repeat(functions);
    for call in 0..functions * calls {
        let target = i32::try_from(call % functions * FUNCTION.len()).expect("small");
        let next = i32::try_from(code.len() + 5).expect("small");
        code.push(0xE8);
        code.extend((target - next).to_le_bytes());
        code.extend([0x85, 0xC0]); // test eax,eax
    }
    code
}

#[test]
fn a_program_without_its_headers_is_code() {
    let code = headerless_program(8, 4);
    let sc = detect(&code).expect("shared calls");
    assert_eq!(sc.getpc, GetPc::SharedCalls);
    assert_eq!((sc.offset, sc.arch), (0, Arch::X86_64));

    // The header page of a mapped image, wiped.
    let mut wiped = vec![0; 0x1000];
    wiped.extend(&code);
    assert_eq!(detect(&wiped).expect("shared calls").offset, 0x1000);
}

#[test]
fn calls_that_share_no_target_prove_nothing() {
    // Every function called once.
    assert_eq!(detect(&headerless_program(64, 1)), None);
    // Too few to tell.
    assert_eq!(detect(&headerless_program(4, 3)), None);
    // A table of the integer 1000 after something that decodes.
    let mut table = headerless_program(1, 0);
    table.extend([0xE8, 0x03, 0, 0].repeat(4096));
    assert_eq!(detect(&table), None);
}

#[test]
fn code_inside_other_data_is_not_a_headerless_program() {
    // The same code behind a header of some other format.
    let mut container = b"RSRC\x01\x00\x00\x00\xFF\xFF\xFF\xFF".to_vec();
    container.extend(headerless_program(8, 4));
    assert_eq!(detect(&container), None);
    // Or a small part of something that merely holds `E8` bytes.
    let mut mostly_data = headerless_program(8, 4);
    mostly_data.extend([0xE8, 0xFF, 0xFF, 0x7F].repeat(512));
    assert_eq!(detect(&mostly_data), None);
}
