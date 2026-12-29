//! AOT 原生运行时：直接用 x86-64 机器码内嵌最小运行时，不链接任何 C/Rust 运行库。
//!
//! 能力（全部有界，避免 AI 生成代码引发内存破坏）：
//! - kernel32.dll：GetStdHandle / WriteFile / ExitProcess
//! - 有界字符串表（MAX_STR 槽）与有界 arena（ARENA_SIZE 字节）
//! - i64 → 十进制、bool/unit → 文本、字符串拼接、UTF-8 字符计数、字典序比较
//! - 调用栈深度上限 MAX_DEPTH、整数溢出与除零时输出中文诊断并退出

use crate::bc::{Const, Func};
use crate::opcode::OP_PUSH_CONST;
use crate::pe::{PeBuilder, DATA_RVA, IAT_EXIT_PROCESS, IAT_GET_STD_HANDLE, IAT_WRITE_FILE};
use crate::x64::*;

pub const MAX_STR: i64 = 512;
pub const ARENA_SIZE: i64 = 65536;
pub const MAX_DEPTH: i32 = 2048;

/// g_globals 结构体内的字节偏移（连续 5 个 u64）。
pub const OFF_STDOUT: i8 = 0;
pub const OFF_STDERR: i8 = 8;
pub const OFF_DEPTH: i8 = 16;
pub const OFF_COUNT: i8 = 24;
pub const OFF_USED: i8 = 32;

/// 预置字符串 ID。
pub const STR_TRUE: i64 = 0;
pub const STR_FALSE: i64 = 1;
pub const STR_UNIT: i64 = 2;
pub const STR_ZERO: i64 = 3;
pub const STR_NEWLINE: i64 = 4;

pub struct RuntimeLayout {
    pub globals_off: usize,
    pub str_ptrs_off: usize,
    pub str_lens_off: usize,
    pub arena_off: usize,
    pub num_buf_end_off: usize,
    pub written_off: usize,
    pub nl_off: usize,
    pub space_off: usize,
    /// 静态预置字符串数量（需要在 rt_start 中按实际 image base 重定位）
    pub static_str_count: usize,
    /// 常量池下标 → 字符串 ID（仅 OP_PUSH_CONST 的 Str 常量有值）
    pub const_str_ids: Vec<Option<i64>>,
    pub msg_overflow: (usize, i64),
    pub msg_div0: (usize, i64),
    pub msg_depth: (usize, i64),
    pub msg_str_cap: (usize, i64),
    pub msg_arena_cap: (usize, i64),
}

#[derive(Clone, Copy, Default)]
pub struct RuntimeLabels {
    pub start: usize,
    pub write: usize,
    pub panic_fn: usize,
    pub to_str: usize,
    pub i64_to_str: usize,
    pub str_new: usize,
    pub cat: usize,
    pub str_cmp: usize,
    pub str_len: usize,
    pub print: usize,
    pub enter: usize,
    pub leave: usize,
    pub panic_overflow: usize,
    pub panic_div0: usize,
    pub panic_depth: usize,
    pub panic_str_cap: usize,
    pub panic_arena_cap: usize,
    /// rt_start 中 `call main` 的 rel32 字段位置（pe.text 内），由外层回填。
    pub main_call_patch: usize,
}

impl RuntimeLayout {
    pub fn new(pe: &mut PeBuilder, consts: &[Const], funcs: &[Func]) -> Result<Self, String> {
        let mut strs: Vec<Vec<u8>> = vec![
            b"true".to_vec(), b"false".to_vec(), b"unit".to_vec(),
            b"0".to_vec(), b"\n".to_vec(),
        ];
        let mut const_str_ids = vec![None; consts.len()];
        for f in funcs {
            for ins in &f.code {
                if ins.op == OP_PUSH_CONST {
                    if let Some(Const::Str(s)) = consts.get(ins.b as usize) {
                        let id = strs.len() as i64;
                        const_str_ids[ins.b as usize] = Some(id);
                        strs.push(s.as_bytes().to_vec());
                    }
                }
            }
        }
        if strs.len() as i64 > MAX_STR {
            return Err(format!("字符串常量 {} 个超过原生运行时上限 {}", strs.len(), MAX_STR));
        }

        let globals_off = pe.add_u64_slot();
        for _ in 0..4 { pe.add_u64_slot(); }
        // 静态字符串已占用 ID 0..N，运行时新建字符串必须从 N 起编号，避免覆盖静态表项。
        let count_off = globals_off + OFF_COUNT as usize;
        pe.data[count_off..count_off + 8].copy_from_slice(&(strs.len() as u64).to_le_bytes());
        let str_ptrs_off = pe.align_data(8);
        for _ in 0..MAX_STR { pe.add_u64_slot(); }
        let str_lens_off = pe.align_data(8);
        for _ in 0..MAX_STR { pe.add_u64_slot(); }
        let arena_off = pe.add_data(&vec![0u8; ARENA_SIZE as usize]);
        let num_buf_end_off = pe.add_data(&[0u8; 32]) + 32;
        let written_off = pe.add_u64_slot();

        // 静态字符串直接指向 .data，不占 arena；指针与长度在构造期填好。
        let mut nl_off = 0;
        for (id, bytes) in strs.iter().enumerate() {
            let off = pe.add_data(bytes);
            if id as i64 == STR_NEWLINE { nl_off = off; }
            let ptr_off = str_ptrs_off + id * 8;
            let len_off = str_lens_off + id * 8;
            pe.data[ptr_off..ptr_off + 8].copy_from_slice(&((DATA_RVA + off) as u64).to_le_bytes());
            pe.data[len_off..len_off + 8].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        }

        let msg_overflow = add_msg(pe, "运行时错误：整数溢出");
        let msg_div0 = add_msg(pe, "运行时错误：除数为零");
        let msg_depth = add_msg(pe, "运行时错误：调用栈过深（上限 2048 层）");
        let msg_str_cap = add_msg(pe, "运行时错误：字符串数量超过上限");
        let msg_arena_cap = add_msg(pe, "运行时错误：字符串缓冲区超过上限");
        let space_off = add_msg(pe, " ").0;

        Ok(Self {
            globals_off, str_ptrs_off, str_lens_off, arena_off,
            num_buf_end_off, written_off, nl_off, space_off,
            static_str_count: strs.len(), const_str_ids,
            msg_overflow, msg_div0, msg_depth, msg_str_cap, msg_arena_cap,
        })
    }
}

fn add_msg(pe: &mut PeBuilder, s: &str) -> (usize, i64) {
    let off = pe.add_data(s.as_bytes());
    (off, s.as_bytes().len() as i64)
}

// ---- RIP 相对地址回填（DATA_RVA 固定，故可在发出指令时立即计算） ----

pub fn lea_data(a: &mut Asm, base: usize, pe: &PeBuilder, dst: u8, off: usize) {
    let p = a.lea_r_rip(dst);
    write_disp(a, pe, base + p, pe.data_rva(off));
}

#[allow(dead_code)]
pub fn load_data_rax(a: &mut Asm, base: usize, pe: &PeBuilder, off: usize) {
    let p = a.mov_r_rip(RAX);
    write_disp(a, pe, base + p, pe.data_rva(off));
}

#[allow(dead_code)]
pub fn store_data_rax(a: &mut Asm, base: usize, pe: &PeBuilder, off: usize) {
    let p = a.store_rax_rip();
    write_disp(a, pe, base + p, pe.data_rva(off));
}

pub fn call_iat(a: &mut Asm, base: usize, pe: &PeBuilder, idx: usize) {
    let p = a.call_rip();
    write_disp(a, pe, base + p, pe.data_rva(pe.iat_offset(idx)));
}

fn write_disp(a: &mut Asm, pe: &PeBuilder, abs_patch: usize, target_rva: usize) {
    let from_rva = pe.text_rva(abs_patch + 4);
    let rel = (target_rva as i64 - from_rva as i64) as i32;
    let local = a.buf.len() - 4;
    a.buf[local..local + 4].copy_from_slice(&rel.to_le_bytes());
}

/// 运行时 helper 的逻辑标签；所有内部调用统一延迟到全部标签确定后再回填，
/// 避免前向调用时 label 仍为 0 而被错填成 PE 入口。
#[derive(Clone, Copy)]
enum RtLabel {
    Write, PanicFn, ToStr, I64ToStr, StrNew,
}

impl RtLabel {
    fn offset(self, l: &RuntimeLabels) -> usize {
        match self {
            RtLabel::Write => l.write,
            RtLabel::PanicFn => l.panic_fn,
            RtLabel::ToStr => l.to_str,
            RtLabel::I64ToStr => l.i64_to_str,
            RtLabel::StrNew => l.str_new,
        }
    }
}

/// 生成全部运行时 helper 与 panic stub，返回入口偏移表。
pub fn emit_runtime(pe: &mut PeBuilder, rt: &RuntimeLayout) -> RuntimeLabels {
    let base = pe.text.len();
    let mut a = Asm::new();
    let mut l = RuntimeLabels::default();
    let mut fixups: Vec<(usize, RtLabel)> = Vec::new();

    // 发出内部 call 并记录目标标签，函数末尾统一回填。
    macro_rules! rcall {
        ($target:expr) => {{
            let p = a.call_rel32();
            fixups.push((p, $target));
        }};
    }

    macro_rules! panic_stub {
        ($field:ident, $tag:expr, $msg:expr) => {{
            l.$field = base + a.pos();
            lea_data(&mut a, base, pe, RCX, $msg.0);
            a.mov_r_imm32(RDX, $msg.1 as i32);
            rcall!($tag);
        }};
    }

    // ---- rt_start：PE 入口 ----
    l.start = base + a.pos();
    a.and_rsp_16();
    // PE 启用 ASLR，静态字符串表里存的是相对映像基址的 RVA；
    // 启动时计算实际 image_base 并重定位这些指针，代码本身仍全部 RIP 相对、无需重定位节。
    lea_data(&mut a, base, pe, R10, rt.globals_off);
    a.mov_r_imm64(RAX, (DATA_RVA + rt.globals_off) as u64);
    a.sub_rr(R10, RAX); // r10 = image_base
    if rt.static_str_count > 0 {
        lea_data(&mut a, base, pe, R11, rt.str_ptrs_off);
        a.xor_r32_r32(R12, R12);
        let loop_pos = a.pos();
        a.mov_r_imm64(RAX, rt.static_str_count as u64);
        a.cmp_rr(R12, RAX);
        let j_done = a.jcc_rel32(CC_AE);
        a.add_mem_indexed_r(R11, R12, 3, R10); // str_ptrs[i] += image_base
        a.inc_r(R12);
        let p = a.jmp_rel32();
        a.patch_rel32(p, loop_pos as i64 - base as i64);
        let here = a.pos();
        a.patch_rel32(j_done, here as i64 - base as i64);
    }
    a.sub_rsp(32); // Win64 shadow space
    a.mov_r_imm32(RCX, -11); // STD_OUTPUT_HANDLE
    call_iat(&mut a, base, pe, IAT_GET_STD_HANDLE);
    lea_data(&mut a, base, pe, R10, rt.globals_off);
    a.mov_mem_r(R10, OFF_STDOUT as i32, RAX);
    a.mov_r_imm32(RCX, -12); // STD_ERROR_HANDLE
    call_iat(&mut a, base, pe, IAT_GET_STD_HANDLE);
    a.mov_mem_r(R10, OFF_STDERR as i32, RAX);
    let p = a.call_rel32();
    l.main_call_patch = base + p; // call main，外层回填
    a.xor_r32_r32(RCX, RCX);
    call_iat(&mut a, base, pe, IAT_EXIT_PROCESS);

    // ---- rt_write(rcx=handle, rdx=ptr, r8=len) ----
    l.write = base + a.pos();
    a.sub_rsp(40);
    a.xor_r32_r32(R9, R9);
    lea_data(&mut a, base, pe, RAX, rt.written_off);
    a.mov_rr(R9, RAX);          // 参数4: lpNumberOfBytesWritten
    a.xor_r32_r32(R10, R10);
    a.store_rsp(R10, 32);       // 参数5: lpOverlapped = NULL
    call_iat(&mut a, base, pe, IAT_WRITE_FILE);
    a.add_rsp(40);
    a.ret();

    // ---- rt_panic(rcx=msg_ptr, rdx=msg_len) ----
    l.panic_fn = base + a.pos();
    a.sub_rsp(40);
    a.mov_rr(R8, RDX);
    a.mov_rr(R10, RCX);
    lea_data(&mut a, base, pe, R11, rt.globals_off);
    a.op_mem_disp8(0x8B, RCX, R11, OFF_STDERR);
    a.mov_rr(RDX, R10);
    rcall!(RtLabel::Write);
    lea_data(&mut a, base, pe, RDX, rt.nl_off);
    a.mov_r_imm32(R8, 1);
    lea_data(&mut a, base, pe, R11, rt.globals_off);
    a.op_mem_disp8(0x8B, RCX, R11, OFF_STDERR);
    rcall!(RtLabel::Write);
    a.mov_r_imm32(RCX, 1);
    call_iat(&mut a, base, pe, IAT_EXIT_PROCESS);

    panic_stub!(panic_overflow, RtLabel::PanicFn, rt.msg_overflow);
    panic_stub!(panic_div0, RtLabel::PanicFn, rt.msg_div0);
    panic_stub!(panic_depth, RtLabel::PanicFn, rt.msg_depth);
    panic_stub!(panic_str_cap, RtLabel::PanicFn, rt.msg_str_cap);
    panic_stub!(panic_arena_cap, RtLabel::PanicFn, rt.msg_arena_cap);

    // ---- rt_enter / rt_leave：调用栈深度保护 ----
    l.enter = base + a.pos();
    a.sub_rsp(8);
    lea_data(&mut a, base, pe, R11, rt.globals_off);
    a.op_group_mem_disp8(0xFF, 0, R11, OFF_DEPTH, None); // inc qword [r11+16]
    a.cmp_mem_disp8_imm32(R11, OFF_DEPTH, MAX_DEPTH);
    let p = a.jcc_rel32(CC_A);
    a.patch_rel32(p, l.panic_depth as i64 - base as i64);
    a.add_rsp(8);
    a.ret();

    l.leave = base + a.pos();
    lea_data(&mut a, base, pe, R11, rt.globals_off);
    a.op_group_mem_disp8(0xFF, 1, R11, OFF_DEPTH, None); // dec qword [r11+16]
    a.ret();

    // ---- rt_to_str(rcx=tag, rdx=val) -> rax=str_id ----
    l.to_str = base + a.pos();
    a.sub_rsp(8);
    a.test_rr(RCX, RCX);
    let j = a.jcc_rel32(CC_NE);
    a.mov_rr(RCX, RDX);
    rcall!(RtLabel::I64ToStr);
    a.add_rsp(8);
    a.ret();
    let here = a.pos(); a.patch_rel32(j, here as i64 - base as i64);

    a.cmp_r_imm32(RCX, 1);
    let j = a.jcc_rel32(CC_NE);
    a.test_rr(RDX, RDX);
    let jt = a.jcc_rel32(CC_E);
    a.mov_r_imm64(RAX, STR_TRUE as u64);
    a.add_rsp(8); a.ret();
    let here = a.pos(); a.patch_rel32(jt, here as i64 - base as i64);
    a.mov_r_imm64(RAX, STR_FALSE as u64);
    a.add_rsp(8); a.ret();
    let here = a.pos(); a.patch_rel32(j, here as i64 - base as i64);

    a.cmp_r_imm32(RCX, 3);
    let j = a.jcc_rel32(CC_NE);
    a.mov_r_imm64(RAX, STR_UNIT as u64);
    a.add_rsp(8); a.ret();
    let here = a.pos(); a.patch_rel32(j, here as i64 - base as i64);
    a.mov_rr(RAX, RDX);
    a.add_rsp(8); a.ret();

    // ---- rt_i64_to_str(rcx=val) -> rax=str_id ----
    l.i64_to_str = base + a.pos();
    a.test_rr(RCX, RCX);
    let j = a.jcc_rel32(CC_NE);
    a.mov_r_imm64(RAX, STR_ZERO as u64);
    a.ret();
    let here = a.pos(); a.patch_rel32(j, here as i64 - base as i64);
    a.push(RBX);
    a.push(RSI);
    a.push(RDI);
    a.sub_rsp(32);
    lea_data(&mut a, base, pe, RSI, rt.num_buf_end_off);
    a.mov_rr(RAX, RCX);
    a.xor_r32_r32(RBX, RBX); // 负号标志
    a.test_rr(RAX, RAX);
    let j = a.jcc_rel32(CC_GE);
    a.neg_r(RAX);
    a.mov_r32_imm32(RBX, 1);
    let here = a.pos(); a.patch_rel32(j, here as i64 - base as i64);
    a.mov_r_imm64(R11, 10);
    let loop_pos = a.pos();
    a.xor_r32_r32(RDX, RDX);
    a.div_r(R11);
    a.add_r8_imm8(RDX, b'0');
    a.dec_r(RSI);
    a.store_m8_r(RSI, 0, RDX);
    a.test_rr(RAX, RAX);
    let j = a.jcc_rel32(CC_NE);
    a.patch_rel32(j, loop_pos as i64 - base as i64);
    a.test_r32_r32(RBX, RBX);
    let j = a.jcc_rel32(CC_E);
    a.dec_r(RSI);
    a.mov_m8_imm(RSI, b'-');
    let here = a.pos(); a.patch_rel32(j, here as i64 - base as i64);
    a.mov_rr(RCX, RSI);
    lea_data(&mut a, base, pe, RAX, rt.num_buf_end_off);
    a.sub_rr(RAX, RSI);
    a.mov_rr(RDX, RAX);
    rcall!(RtLabel::StrNew);
    a.add_rsp(32);
    a.pop(RDI);
    a.pop(RSI);
    a.pop(RBX);
    a.ret();

    // ---- rt_str_new(rcx=ptr, rdx=len) -> rax=str_id ----
    l.str_new = base + a.pos();
    a.push(RBX);
    a.push(R12);
    a.sub_rsp(40);
    lea_data(&mut a, base, pe, R11, rt.globals_off);
    a.op_mem_disp8(0x8B, R12, R11, OFF_COUNT);
    a.cmp_r_imm32(R12, MAX_STR as i32);
    let p = a.jcc_rel32(CC_AE); a.patch_rel32(p, l.panic_str_cap as i64 - base as i64);
    a.op_mem_disp8(0x8B, RAX, R11, OFF_USED);
    a.mov_rr(RBX, RDX);
    a.add_rr(RAX, RBX);
    a.cmp_r_imm32(RAX, ARENA_SIZE as i32);
    let p = a.jcc_rel32(CC_A); a.patch_rel32(p, l.panic_arena_cap as i64 - base as i64);
    lea_data(&mut a, base, pe, RDI, rt.arena_off);
    a.op_mem_disp8(0x8B, R10, R11, OFF_USED);
    a.add_rr(RDI, R10);
    a.store_rsp(RDI, 32); // rep_movsb 会推进 rdi，先保存字符串起始地址
    a.mov_rr(RSI, RCX);
    a.mov_rr(RCX, RBX);
    a.rep_movsb();
    a.op_mem_disp8(0x89, RAX, R11, OFF_USED);
    lea_data(&mut a, base, pe, R10, rt.str_ptrs_off);
    a.load_rsp(RDX, 32);
    a.store_indexed(R10, R12, 3, RDX);
    lea_data(&mut a, base, pe, R10, rt.str_lens_off);
    a.store_indexed(R10, R12, 3, RBX);
    lea_data(&mut a, base, pe, R11, rt.globals_off);
    a.op_group_mem_disp8(0xFF, 0, R11, OFF_COUNT, None);
    a.mov_rr(RAX, R12);
    a.add_rsp(40);
    a.pop(R12);
    a.pop(RBX);
    a.ret();

    // ---- rt_cat(rcx=tag_l, rdx=val_l, r8=tag_r, r9=val_r) -> rax=str_id ----
    l.cat = base + a.pos();
    a.push(RBX);
    a.push(R12);
    a.push(R13);
    a.push(R14);
    a.push(R15);
    a.sub_rsp(64);
    a.store_rsp(R8, 32);
    a.store_rsp(R9, 40);
    rcall!(RtLabel::ToStr);
    a.store_rsp(RAX, 48); // id_l
    a.load_rsp(RCX, 32);
    a.load_rsp(RDX, 40);
    rcall!(RtLabel::ToStr);
    a.load_rsp(R12, 48);  // id_l
    a.mov_rr(R13, RAX);   // id_r
    lea_data(&mut a, base, pe, R10, rt.str_ptrs_off);
    a.load_indexed(RBX, R10, R12, 3); // ptr_l
    lea_data(&mut a, base, pe, R10, rt.str_lens_off);
    a.load_indexed(R14, R10, R12, 3); // len_l
    lea_data(&mut a, base, pe, R10, rt.str_ptrs_off);
    a.load_indexed(RSI, R10, R13, 3); // ptr_r
    lea_data(&mut a, base, pe, R10, rt.str_lens_off);
    a.load_indexed(R15, R10, R13, 3); // len_r

    lea_data(&mut a, base, pe, R11, rt.globals_off);
    a.op_mem_disp8(0x8B, R12, R11, OFF_COUNT); // 新 id
    a.cmp_r_imm32(R12, MAX_STR as i32);
    let p = a.jcc_rel32(CC_AE); a.patch_rel32(p, l.panic_str_cap as i64 - base as i64);
    a.op_mem_disp8(0x8B, RAX, R11, OFF_USED);
    a.add_rr(RAX, R14);
    let p = a.jcc_rel32(CC_O); a.patch_rel32(p, l.panic_arena_cap as i64 - base as i64);
    a.add_rr(RAX, R15);
    let p = a.jcc_rel32(CC_O); a.patch_rel32(p, l.panic_arena_cap as i64 - base as i64);
    a.cmp_r_imm32(RAX, ARENA_SIZE as i32);
    let p = a.jcc_rel32(CC_A); a.patch_rel32(p, l.panic_arena_cap as i64 - base as i64);
    a.mov_rr(R13, RAX); // 新 used
    lea_data(&mut a, base, pe, RDI, rt.arena_off);
    a.op_mem_disp8(0x8B, R10, R11, OFF_USED);
    a.add_rr(RDI, R10);
    a.store_rsp(RDI, 56); // dst
    a.mov_rr(RDX, RSI);   // 暂存 ptr_r
    a.mov_rr(RSI, RBX);
    a.mov_rr(RCX, R14);
    a.rep_movsb();
    a.mov_rr(RSI, RDX);
    a.mov_rr(RCX, R15);
    a.rep_movsb();
    lea_data(&mut a, base, pe, R10, rt.str_ptrs_off);
    a.load_rsp(RDX, 56);
    a.store_indexed(R10, R12, 3, RDX);
    lea_data(&mut a, base, pe, R10, rt.str_lens_off);
    a.mov_rr(RDX, R14);
    a.add_rr(RDX, R15);
    a.store_indexed(R10, R12, 3, RDX);
    lea_data(&mut a, base, pe, R11, rt.globals_off);
    a.op_mem_disp8(0x89, R13, R11, OFF_USED);
    a.op_group_mem_disp8(0xFF, 0, R11, OFF_COUNT, None);
    a.mov_rr(RAX, R12);
    a.add_rsp(64);
    a.pop(R15);
    a.pop(R14);
    a.pop(R13);
    a.pop(R12);
    a.pop(RBX);
    a.ret();

    // ---- rt_str_cmp(rcx=id_l, rdx=id_r) -> rax (-1 / 0 / 1) ----
    l.str_cmp = base + a.pos();
    a.push(R12);
    a.push(R13);
    a.mov_rr(RAX, RCX);
    lea_data(&mut a, base, pe, R10, rt.str_ptrs_off);
    a.load_indexed(RSI, R10, RAX, 3);
    lea_data(&mut a, base, pe, R10, rt.str_lens_off);
    a.load_indexed(R12, R10, RAX, 3);
    a.mov_rr(RAX, RDX);
    lea_data(&mut a, base, pe, R10, rt.str_ptrs_off);
    a.load_indexed(RDI, R10, RAX, 3);
    lea_data(&mut a, base, pe, R10, rt.str_lens_off);
    a.load_indexed(R13, R10, RAX, 3);
    a.xor_rr(R8, R8); // 索引
    let loop_pos = a.pos();
    a.cmp_rr(R8, R12); // cmp r8, r12
    let j = a.jcc_rel32(CC_AE);
    a.cmp_rr(R8, R13); // cmp r8, r13
    let j2 = a.jcc_rel32(CC_AE);
    a.loadzx_byte_indexed(R9, RSI, R8);
    a.loadzx_byte_indexed(R10, RDI, R8);
    a.cmp_rr(R9, R10);
    let jg = a.jcc_rel32(CC_A);
    let jl = a.jcc_rel32(CC_B);
    a.inc_r(R8);
    let p = a.jmp_rel32(); a.patch_rel32(p, loop_pos as i64 - base as i64);
    let min_done = a.pos();
    a.patch_rel32(j, min_done as i64 - base as i64);
    a.patch_rel32(j2, min_done as i64 - base as i64);
    a.cmp_rr(R12, R13);
    let jg2 = a.jcc_rel32(CC_A);
    let jl2 = a.jcc_rel32(CC_B);
    let p = a.jmp_rel32(); // 长度相等 → 0
    let l_pos = a.pos();
    a.patch_rel32(jg, l_pos as i64 - base as i64);
    a.patch_rel32(jg2, l_pos as i64 - base as i64);
    a.mov_r_imm64(RAX, 1);
    a.pop(R13); a.pop(R12); a.ret();
    let l_neg = a.pos();
    a.patch_rel32(jl, l_neg as i64 - base as i64);
    a.patch_rel32(jl2, l_neg as i64 - base as i64);
    a.mov_r_imm64(RAX, u64::MAX); // -1
    a.pop(R13); a.pop(R12); a.ret();
    let l_zero = a.pos();
    a.patch_rel32(p, l_zero as i64 - base as i64);
    a.xor_rr(RAX, RAX);
    a.pop(R13); a.pop(R12); a.ret();

    // ---- rt_str_len(rcx=id) -> rax（UTF-8 字符数） ----
    l.str_len = base + a.pos();
    a.push(R12);
    a.mov_rr(RAX, RCX);
    lea_data(&mut a, base, pe, R10, rt.str_ptrs_off);
    a.load_indexed(RSI, R10, RAX, 3);
    lea_data(&mut a, base, pe, R10, rt.str_lens_off);
    a.load_indexed(R12, R10, RAX, 3);
    a.xor_rr(RAX, RAX);         // 字符数
    a.xor_rr(R8, R8); // 字节索引
    let loop_pos = a.pos();
    a.cmp_rr(R8, R12); // cmp r8, r12
    let j_done = a.jcc_rel32(CC_AE);
    a.loadzx_byte_indexed(R9, RSI, R8);
    a.and_r8_imm8(R9, 0xC0);
    a.cmp_r_imm32(R9, 0x80);
    let j_skip = a.jcc_rel32(CC_E);
    a.inc_r(RAX);
    let here = a.pos(); a.patch_rel32(j_skip, here as i64 - base as i64);
    a.inc_r(R8);
    let p = a.jmp_rel32(); a.patch_rel32(p, loop_pos as i64 - base as i64);
    let here = a.pos(); a.patch_rel32(j_done, here as i64 - base as i64);
    a.pop(R12);
    a.ret();

    // ---- rt_print(rcx=tag, rdx=val, r8=nl) ----
    l.print = base + a.pos();
    a.sub_rsp(40);
    a.store_rsp(R8, 32);
    rcall!(RtLabel::ToStr);
    a.mov_rr(R10, RAX);
    lea_data(&mut a, base, pe, R11, rt.str_ptrs_off);
    a.load_indexed(RDX, R11, R10, 3);
    lea_data(&mut a, base, pe, R11, rt.str_lens_off);
    a.load_indexed(R8, R11, R10, 3);
    lea_data(&mut a, base, pe, R11, rt.globals_off);
    a.op_mem_disp8(0x8B, RCX, R11, OFF_STDOUT);
    rcall!(RtLabel::Write);
    a.cmp_rsp_imm32(32, 0);
    let j = a.jcc_rel32(CC_E);
    lea_data(&mut a, base, pe, RDX, rt.nl_off);
    a.mov_r_imm32(R8, 1);
    lea_data(&mut a, base, pe, R11, rt.globals_off);
    a.op_mem_disp8(0x8B, RCX, R11, OFF_STDOUT);
    rcall!(RtLabel::Write);
    let here = a.pos(); a.patch_rel32(j, here as i64 - base as i64);
    a.add_rsp(40);
    a.ret();

    for (patch, target) in fixups {
        a.patch_rel32(patch, target.offset(&l) as i64 - base as i64);
    }
    pe.text.extend_from_slice(&a.buf);
    l
}
