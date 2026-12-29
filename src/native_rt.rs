//! AOT 原生运行时：直接内嵌最小运行时机器码，不链接任何 C/Rust 运行库。
//!
//! 全部代码通过 `MachineCode` 抽象接口生成，x86-64 与 AArch64 共享同一份逻辑。
//! 能力（全部有界，避免 AI 生成代码引发内存破坏）：
//! - OS 原语由 `target::TargetAbi` 提供（Windows: kernel32.dll，Linux: 直接 syscall）
//! - 有界字符串表（MAX_STR 槽）与有界 arena（ARENA_SIZE 字节）
//! - i64 → 十进制、bool/unit → 文本、字符串拼接、UTF-8 字符计数、字典序比较
//! - 调用栈深度上限 MAX_DEPTH、整数溢出与除零时输出中文诊断并退出

use crate::bc::{Const, Func};
use crate::mc::{MachineCode, Cond, A0, A1, A2, A3, RET, T0, T1, T2, T3, T4, T5, T6, T7, T8};
use crate::opcode::OP_PUSH_CONST;
use crate::target::{lea_data, Image, TargetAbi};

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
    /// rt_start 中 `call main` 的分支占位位置（img.text 内），由外层回填。
    pub main_call_patch: usize,
}

impl RuntimeLayout {
    pub fn new<I: Image>(img: &mut I, consts: &[Const], funcs: &[Func]) -> Result<Self, String> {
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
            return Err(format!("{} string constants exceed native runtime limit {}", strs.len(), MAX_STR));
        }

        let globals_off = img.add_u64_slot();
        for _ in 0..4 { img.add_u64_slot(); }
        // 静态字符串已占用 ID 0..N，运行时新建字符串必须从 N 起编号，避免覆盖静态表项。
        let count_off = globals_off + OFF_COUNT as usize;
        img.data_mut()[count_off..count_off + 8].copy_from_slice(&(strs.len() as u64).to_le_bytes());
        let str_ptrs_off = img.align_data(8);
        for _ in 0..MAX_STR { img.add_u64_slot(); }
        let str_lens_off = img.align_data(8);
        for _ in 0..MAX_STR { img.add_u64_slot(); }
        let arena_off = img.add_data(&vec![0u8; ARENA_SIZE as usize]);
        let num_buf_end_off = img.add_data(&[0u8; 32]) + 32;
        let written_off = img.add_u64_slot();

        // 静态字符串直接指向 .data，不占 arena；指针与长度在构造期填好。
        let mut nl_off = 0;
        for (id, bytes) in strs.iter().enumerate() {
            let off = img.add_data(bytes);
            if id as i64 == STR_NEWLINE { nl_off = off; }
            let ptr_off = str_ptrs_off + id * 8;
            let len_off = str_lens_off + id * 8;
            let ptr_rva = (img.data_base() + off) as u64;
            img.data_mut()[ptr_off..ptr_off + 8].copy_from_slice(&ptr_rva.to_le_bytes());
            img.data_mut()[len_off..len_off + 8].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        }

        let msg_overflow = add_msg(img, "runtime error: integer overflow");
        let msg_div0 = add_msg(img, "runtime error: division by zero");
        let msg_depth = add_msg(img, "runtime error: call stack too deep (limit 2048)");
        let msg_str_cap = add_msg(img, "runtime error: string count exceeds limit");
        let msg_arena_cap = add_msg(img, "runtime error: string buffer exceeds limit");
        let space_off = add_msg(img, " ").0;

        Ok(Self {
            globals_off, str_ptrs_off, str_lens_off, arena_off,
            num_buf_end_off, written_off, nl_off, space_off,
            static_str_count: strs.len(), const_str_ids,
            msg_overflow, msg_div0, msg_depth, msg_str_cap, msg_arena_cap,
        })
    }
}

fn add_msg<I: Image>(img: &mut I, s: &str) -> (usize, i64) {
    let off = img.add_data(s.as_bytes());
    (off, s.as_bytes().len() as i64)
}

/// 运行时 helper 的逻辑标签；所有内部调用统一延迟到全部标签确定后再回填，
/// 避免前向调用时 label 仍为 0 而被错填成入口。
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
pub fn emit_runtime<I: Image, A: TargetAbi, M: MachineCode>(
    img: &mut I, rt: &RuntimeLayout, abi: &A,
) -> RuntimeLabels {
    let base = img.text().len();
    let mut a = M::new();
    let mut l = RuntimeLabels::default();
    let mut fixups: Vec<(usize, RtLabel)> = Vec::new();

    // 发出内部 call 并记录目标标签，函数末尾统一回填。
    macro_rules! rcall {
        ($target:expr) => {{
            let p = a.call();
            fixups.push((p, $target));
        }};
    }

    macro_rules! panic_stub {
        ($field:ident, $tag:expr, $msg:expr) => {{
            l.$field = base + a.pos();
            lea_data(&mut a, base, img, A0, $msg.0);
            a.mov_imm32(A1, $msg.1 as i32);
            rcall!($tag);
        }};
    }

    // ---- rt_start：OS 入口 ----
    l.start = base + a.pos();
    abi.emit_start_prologue(&mut a, base, img, rt);
    abi.emit_before_main_call(&mut a, base, img, rt);
    l.main_call_patch = base + a.call(); // call main，外层回填
    abi.emit_start_epilogue(&mut a, base, img, rt);

    // ---- rt_write(A0=handle/fd, A1=ptr, A2=len) ----
    l.write = base + a.pos();
    abi.emit_write(&mut a, base, img, rt);

    // ---- rt_panic(A0=msg_ptr, A1=msg_len) ----
    l.panic_fn = base + a.pos();
    a.sub_sp(40);
    a.mov_rr(A2, A1);
    a.mov_rr(T0, A0);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(A0, T1, OFF_STDERR as i32);
    a.mov_rr(A1, T0);
    rcall!(RtLabel::Write);
    lea_data(&mut a, base, img, A1, rt.nl_off);
    a.mov_imm32(A2, 1);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(A0, T1, OFF_STDERR as i32);
    rcall!(RtLabel::Write);
    abi.emit_exit_panic(&mut a, base, img, rt);

    panic_stub!(panic_overflow, RtLabel::PanicFn, rt.msg_overflow);
    panic_stub!(panic_div0, RtLabel::PanicFn, rt.msg_div0);
    panic_stub!(panic_depth, RtLabel::PanicFn, rt.msg_depth);
    panic_stub!(panic_str_cap, RtLabel::PanicFn, rt.msg_str_cap);
    panic_stub!(panic_arena_cap, RtLabel::PanicFn, rt.msg_arena_cap);

    // ---- rt_enter / rt_leave：调用栈深度保护 ----
    l.enter = base + a.pos();
    a.sub_sp(8);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.inc_mem_disp8(T1, OFF_DEPTH);
    a.cmp_mem_disp8_imm32(T1, OFF_DEPTH, MAX_DEPTH);
    let p = a.jcc(Cond::Ugt);
    a.patch_branch(p, l.panic_depth as i64 - base as i64);
    a.add_sp(8);
    a.ret();

    l.leave = base + a.pos();
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.dec_mem_disp8(T1, OFF_DEPTH);
    a.ret();

    // ---- rt_to_str(A0=tag, A1=val) -> RET=str_id ----
    l.to_str = base + a.pos();
    a.sub_sp(8);
    a.test_rr(A0, A0);
    let j = a.jcc(Cond::Ne);
    a.mov_rr(A0, A1);
    rcall!(RtLabel::I64ToStr);
    a.add_sp(8);
    a.ret();
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);

    a.cmp_imm(A0, 1);
    let j = a.jcc(Cond::Ne);
    a.test_rr(A1, A1);
    let jt = a.jcc(Cond::Eq);
    a.mov_imm64(RET, STR_TRUE as u64);
    a.add_sp(8); a.ret();
    let here = a.pos(); a.patch_branch(jt, here as i64 - base as i64);
    a.mov_imm64(RET, STR_FALSE as u64);
    a.add_sp(8); a.ret();
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);

    a.cmp_imm(A0, 3);
    let j = a.jcc(Cond::Ne);
    a.mov_imm64(RET, STR_UNIT as u64);
    a.add_sp(8); a.ret();
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);
    a.mov_rr(RET, A1);
    a.add_sp(8); a.ret();

    // ---- rt_i64_to_str(A0=val) -> RET=str_id ----
    l.i64_to_str = base + a.pos();
    a.test_rr(A0, A0);
    let j = a.jcc(Cond::Ne);
    a.mov_imm64(RET, STR_ZERO as u64);
    a.ret();
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);
    a.push(T4);
    a.push(T5);
    a.push(T6);
    a.sub_sp(32);
    lea_data(&mut a, base, img, T5, rt.num_buf_end_off);
    a.mov_rr(RET, A0);
    a.clear_r(T4); // 负号标志
    a.test_rr(RET, RET);
    let j = a.jcc(Cond::Ge);
    a.neg_r(RET);
    a.mov_imm32(T4, 1);
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);
    a.mov_imm32(T1, 10);
    let loop_pos = a.pos();
    a.clear_r(A1);
    a.div_u(RET, T1, RET, A1);
    a.add_u8_imm8(A1, b'0');
    a.dec_r(T5);
    a.store_byte(T5, 0, A1);
    a.test_rr(RET, RET);
    let j = a.jcc(Cond::Ne);
    a.patch_branch(j, loop_pos as i64 - base as i64);
    a.test_rr(T4, T4);
    let j = a.jcc(Cond::Eq);
    a.dec_r(T5);
    a.store_byte_imm(T5, b'-');
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);
    a.mov_rr(A0, T5);
    lea_data(&mut a, base, img, RET, rt.num_buf_end_off);
    a.sub_rr(RET, T5);
    a.mov_rr(A1, RET);
    rcall!(RtLabel::StrNew);
    a.add_sp(32);
    a.pop(T6);
    a.pop(T5);
    a.pop(T4);
    a.ret();

    // ---- rt_str_new(A0=ptr, A1=len) -> RET=str_id ----
    l.str_new = base + a.pos();
    a.push(T4);
    a.push(T2);
    a.sub_sp(40);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(T2, T1, OFF_COUNT as i32);
    a.cmp_imm(T2, MAX_STR as i32);
    let p = a.jcc(Cond::Ugt); a.patch_branch(p, l.panic_str_cap as i64 - base as i64);
    a.load_base(RET, T1, OFF_USED as i32);
    a.mov_rr(T4, A1);
    a.add_rr(RET, T4);
    a.cmp_imm(RET, ARENA_SIZE as i32);
    let p = a.jcc(Cond::Ugt); a.patch_branch(p, l.panic_arena_cap as i64 - base as i64);
    lea_data(&mut a, base, img, T6, rt.arena_off);
    a.load_base(T0, T1, OFF_USED as i32);
    a.add_rr(T6, T0);
    a.store_sp(32, T6); // 保存字符串起始地址
    a.mov_rr(T5, A0);
    a.mov_rr(A0, T4);
    a.copy_bytes(T6, T5, T4);
    a.store_base(T1, OFF_USED as i32, RET);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_sp(A1, 32);
    a.store_indexed(T0, T2, 3, A1);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.store_indexed(T0, T2, 3, T4);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.inc_mem_disp8(T1, OFF_COUNT);
    a.mov_rr(RET, T2);
    a.add_sp(40);
    a.pop(T2);
    a.pop(T4);
    a.ret();

    // ---- rt_cat(A0=tag_l, A1=val_l, A2=tag_r, A3=val_r) -> RET=str_id ----
    l.cat = base + a.pos();
    a.push(T4);
    a.push(T2);
    a.push(T3);
    a.push(T7);
    a.push(T8);
    a.sub_sp(64);
    a.store_sp(32, A2);
    a.store_sp(40, A3);
    rcall!(RtLabel::ToStr);
    a.store_sp(48, RET); // id_l
    a.load_sp(A0, 32);
    a.load_sp(A1, 40);
    rcall!(RtLabel::ToStr);
    a.load_sp(T2, 48);  // id_l
    a.mov_rr(T3, RET);  // id_r
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T4, T0, T2, 3); // ptr_l
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T7, T0, T2, 3); // len_l
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, T3, 3); // ptr_r
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T8, T0, T3, 3); // len_r

    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(T2, T1, OFF_COUNT as i32); // 新 id
    a.cmp_imm(T2, MAX_STR as i32);
    let p = a.jcc(Cond::Ugt); a.patch_branch(p, l.panic_str_cap as i64 - base as i64);
    a.load_base(RET, T1, OFF_USED as i32);
    a.add_rr(RET, T7);
    let p = a.jcc(Cond::Vs); a.patch_branch(p, l.panic_arena_cap as i64 - base as i64);
    a.add_rr(RET, T8);
    let p = a.jcc(Cond::Vs); a.patch_branch(p, l.panic_arena_cap as i64 - base as i64);
    a.cmp_imm(RET, ARENA_SIZE as i32);
    let p = a.jcc(Cond::Ugt); a.patch_branch(p, l.panic_arena_cap as i64 - base as i64);
    a.mov_rr(T3, RET); // 新 used
    lea_data(&mut a, base, img, T6, rt.arena_off);
    a.load_base(T0, T1, OFF_USED as i32);
    a.add_rr(T6, T0);
    a.store_sp(56, T6); // dst
    a.mov_rr(A1, T5);   // 暂存 ptr_r
    a.mov_rr(T5, T4);
    a.mov_rr(A0, T7);
    a.copy_bytes(T6, T5, T7);
    a.add_rr(T6, T7); // 推进目标指针，衔接第二段拷贝（x64 rep_movsb 原先自动推进 rdi）
    a.mov_rr(T5, A1);
    a.mov_rr(A0, T8);
    a.copy_bytes(T6, T5, T8);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_sp(A1, 56);
    a.store_indexed(T0, T2, 3, A1);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.mov_rr(A1, T7);
    a.add_rr(A1, T8);
    a.store_indexed(T0, T2, 3, A1);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.store_base(T1, OFF_USED as i32, T3);
    a.inc_mem_disp8(T1, OFF_COUNT);
    a.mov_rr(RET, T2);
    a.add_sp(64);
    a.pop(T8);
    a.pop(T7);
    a.pop(T3);
    a.pop(T2);
    a.pop(T4);
    a.ret();

    // ---- rt_str_cmp(A0=id_l, A1=id_r) -> RET (-1 / 0 / 1) ----
    l.str_cmp = base + a.pos();
    a.push(T2);
    a.push(T3);
    a.mov_rr(RET, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, RET, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, RET, 3);
    a.mov_rr(RET, A1);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T6, T0, RET, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T3, T0, RET, 3);
    a.clear_r(A2); // 索引
    let loop_pos = a.pos();
    a.cmp_rr(A2, T2);
    let j = a.jcc(Cond::Uge);
    a.cmp_rr(A2, T3);
    let j2 = a.jcc(Cond::Uge);
    a.loadzx_byte_indexed(A3, T5, A2);
    a.loadzx_byte_indexed(T0, T6, A2);
    a.cmp_rr(A3, T0);
    let jg = a.jcc(Cond::Ugt);
    let jl = a.jcc(Cond::Ult);
    a.inc_r(A2);
    let p = a.jmp(); a.patch_branch(p, loop_pos as i64 - base as i64);
    let min_done = a.pos();
    a.patch_branch(j, min_done as i64 - base as i64);
    a.patch_branch(j2, min_done as i64 - base as i64);
    a.cmp_rr(T2, T3);
    let jg2 = a.jcc(Cond::Ugt);
    let jl2 = a.jcc(Cond::Ult);
    let p = a.jmp(); // 长度相等 → 0
    let l_pos = a.pos();
    a.patch_branch(jg, l_pos as i64 - base as i64);
    a.patch_branch(jg2, l_pos as i64 - base as i64);
    a.mov_imm64(RET, 1);
    a.pop(T3); a.pop(T2); a.ret();
    let l_neg = a.pos();
    a.patch_branch(jl, l_neg as i64 - base as i64);
    a.patch_branch(jl2, l_neg as i64 - base as i64);
    a.mov_imm64(RET, u64::MAX); // -1
    a.pop(T3); a.pop(T2); a.ret();
    let l_zero = a.pos();
    a.patch_branch(p, l_zero as i64 - base as i64);
    a.clear_r(RET);
    a.pop(T3); a.pop(T2); a.ret();

    // ---- rt_str_len(A0=id) -> RET（UTF-8 字符数） ----
    l.str_len = base + a.pos();
    a.push(T2);
    a.mov_rr(RET, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, RET, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, RET, 3);
    a.clear_r(RET);    // 字符数
    a.clear_r(A2);     // 字节索引
    let loop_pos = a.pos();
    a.cmp_rr(A2, T2);
    let j_done = a.jcc(Cond::Uge);
    a.loadzx_byte_indexed(A3, T5, A2);
    a.and_u8_imm8(A3, 0xC0);
    a.cmp_imm(A3, 0x80);
    let j_skip = a.jcc(Cond::Eq);
    a.inc_r(RET);
    let here = a.pos(); a.patch_branch(j_skip, here as i64 - base as i64);
    a.inc_r(A2);
    let p = a.jmp(); a.patch_branch(p, loop_pos as i64 - base as i64);
    let here = a.pos(); a.patch_branch(j_done, here as i64 - base as i64);
    a.pop(T2);
    a.ret();

    // ---- rt_print(A0=tag, A1=val, A2=nl) ----
    l.print = base + a.pos();
    a.sub_sp(40);
    a.store_sp(32, A2);
    rcall!(RtLabel::ToStr);
    a.mov_rr(T0, RET);
    lea_data(&mut a, base, img, T1, rt.str_ptrs_off);
    a.load_indexed(A1, T1, T0, 3);
    lea_data(&mut a, base, img, T1, rt.str_lens_off);
    a.load_indexed(A2, T1, T0, 3);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(A0, T1, OFF_STDOUT as i32);
    rcall!(RtLabel::Write);
    a.cmp_mem_disp8_imm32(crate::mc::SP, 32, 0);
    let j = a.jcc(Cond::Eq);
    lea_data(&mut a, base, img, A1, rt.nl_off);
    a.mov_imm32(A2, 1);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(A0, T1, OFF_STDOUT as i32);
    rcall!(RtLabel::Write);
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);
    a.add_sp(40);
    a.ret();

    for (patch, target) in fixups {
        a.patch_branch(patch, target.offset(&l) as i64 - base as i64);
    }
    img.text_mut().extend_from_slice(a.buf());
    l
}
