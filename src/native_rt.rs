//! AOT 原生运行时：直接内嵌最小运行时机器码，不链接任何 C/Rust 运行库。
//!
//! 全部代码通过 `MachineCode` 抽象接口生成，x86-64 与 AArch64 共享同一份逻辑。
//! 能力（全部有界，避免 AI 生成代码引发内存破坏）：
//! - OS 原语由 `target::TargetAbi` 提供（Windows: kernel32.dll，Linux: 直接 syscall）
//! - 有界字符串表（按目标配置槽位数）与有界 arena（mmap/VirtualAlloc 按需分配）
//! - i64 → 十进制、bool/unit → 文本、字符串拼接、UTF-8 字符计数、字典序比较
//! - 调用栈深度上限 MAX_DEPTH、整数溢出与除零时输出中文诊断并退出

use crate::bc::{Const, Func};
use crate::mc::{MachineCode, Cond, A0, A1, A2, A3, RET, SP, T0, T1, T2, T3, T4, T5, T6, T7, T8};
use crate::opcode::{OP_PUSH_CONST, OP_MAKE_LIST, OP_MAKE_FUNC};
use crate::target::{lea_data, Image, TargetAbi};

pub const MAX_STR: i64 = 65536;
/// 裸机目标使用较小的字符串表，避免镜像体积过大。
pub const MAX_STR_BARE: i64 = 4096;
/// POSIX 虚拟内存保留上限：mmap 只保留地址空间，物理页在写入时按需提交。
pub const ARENA_RESERVE: u64 = 16 * 1024 * 1024 * 1024;
/// Windows 的 VirtualAlloc 是立即提交语义，保留可稳定提交的 2 GiB 上限。
pub const ARENA_WIN_SIZE: u64 = 2145000000;
/// 裸机等无 mmap/VirtualAlloc 目标使用的静态 arena 回退大小。
pub const ARENA_STATIC_SIZE: u64 = 64 * 1024;
pub const JSON_INT_CACHE: usize = 65536;
pub const MAX_DEPTH: i32 = 2048;

/// g_globals 结构体内的字节偏移（连续 5 个 u64）。
pub const OFF_STDOUT: i8 = 0;
pub const OFF_STDERR: i8 = 8;
pub const OFF_DEPTH: i8 = 16;
pub const OFF_COUNT: i8 = 24;
pub const OFF_USED: i8 = 32;
pub const OFF_JSON_CUR: i8 = 40;
pub const OFF_JSON_END: i8 = 48;
pub const OFF_JSON_BUF: i8 = 56;
pub const OFF_JSON_LEN: i8 = 64;
pub const OFF_ENVP: i8 = 72;
pub const OFF_ENV_MAP: i8 = 80;
pub const OFF_ARGC: i8 = 88;
pub const OFF_ARGV: i8 = 96;
pub const OFF_TASK_COUNT: i8 = 104;
pub const OFF_CHANNEL_COUNT: i8 = 112;
pub const OFF_IMAGE_BASE: i8 = 120;
pub const OFF_TASK_ENTRY_OFFSET: i16 = 128;
/// 当前实际可用的 arena 容量（字节），由各平台 `emit_arena_init` 写入。
pub const OFF_ARENA_CAP: i16 = 136;
/// 字符串表实际槽位数，由 `RuntimeLayout::new` 按目标写入。
pub const OFF_STR_LIMIT: i16 = 144;
/// P1：区域栈当前深度（`region_used` / `region_count` 索引）。
pub const OFF_REGION_SP: i16 = 152;
/// P1：区域栈最大深度（作用域嵌套上限）。
pub const REGION_DEPTH: i64 = 4096;

/// 预置字符串 ID。
pub const STR_TRUE: i64 = 0;
pub const STR_FALSE: i64 = 1;
pub const STR_UNIT: i64 = 2;
pub const STR_ZERO: i64 = 3;
pub const STR_NEWLINE: i64 = 4;
pub const STR_NULL: i64 = 13;
pub const STR_JSON: i64 = 14;
pub const STR_LBRACKET: i64 = 15;
pub const STR_RBRACKET: i64 = 16;
pub const STR_LBRACE: i64 = 17;
pub const STR_RBRACE: i64 = 18;
pub const STR_COMMA: i64 = 19;
pub const STR_COLON: i64 = 20;
pub const STR_COMMA_SPACE: i64 = 21;
pub const STR_COLON_SPACE: i64 = 22;
pub const STR_BYTES_PREFIX: i64 = 23;
pub const STR_GT: i64 = 24;

const SHA_K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];

fn sha_mask32<M: MachineCode>(a: &mut M, reg: u8) {
    a.mov_imm64(T0, 0x1_0000_0000);
    a.div_u(reg, T0, T1, reg);
}

fn sha_rotr32<M: MachineCode>(a: &mut M, n: u32) {
    a.mov_rr(T5, T6);
    a.mov_imm64(T0, 1u64 << n);
    a.div_u(T5, T0, T4, T3);
    a.mov_imm64(T0, 1u64 << (32 - n));
    a.imul_rr(T5, T0);
    sha_mask32(a, T5);
    a.add_rr(T4, T5);
    a.mov_rr(T7, T4);
}

fn sha_load_w<M: MachineCode>(a: &mut M, k: i32, dst: u8) {
    a.load_base(T0, SP, 680);
    a.mov_imm32(T1, k);
    a.sub_rr(T0, T1);
    a.mov_imm32(T4, 8);
    a.imul_rr(T0, T4);
    a.mov_rr(T4, SP);
    a.add_rr(T4, T0);
    a.load_base(dst, T4, 0);
}

fn hex_nibble<M: MachineCode>(a: &mut M, reg: u8, bad: i64) {    a.cmp_imm(reg, b'0' as i32);
    let lt0 = a.jcc(Cond::Lt);
    a.patch_branch(lt0, bad);
    a.cmp_imm(reg, b'9' as i32);
    let d0 = a.jcc(Cond::Le);
    a.cmp_imm(reg, b'a' as i32);
    let lt_a = a.jcc(Cond::Lt);
    a.cmp_imm(reg, b'f' as i32);
    let df = a.jcc(Cond::Le);
    let bad1 = a.jmp();
    a.patch_branch(bad1, bad);
    let upper = a.pos();
    a.patch_branch(lt_a, upper as i64);
    a.cmp_imm(reg, b'A' as i32);
    let lt_upper = a.jcc(Cond::Lt);
    a.patch_branch(lt_upper, bad);
    a.cmp_imm(reg, b'F' as i32);
    let dupper = a.jcc(Cond::Le);
    let bad2 = a.jmp();
    a.patch_branch(bad2, bad);
    let d0_pos = a.pos();
    a.patch_branch(d0, d0_pos as i64);
    a.mov_imm32(T2, b'0' as i32);
    a.sub_rr(reg, T2);
    let j0 = a.jmp();
    let df_pos = a.pos();
    a.patch_branch(df, df_pos as i64);
    a.mov_imm32(T2, b'a' as i32);
    a.sub_rr(reg, T2);
    a.mov_imm32(T2, 10);
    a.add_rr(reg, T2);
    let j1 = a.jmp();
    let dupper_pos = a.pos();
    a.patch_branch(dupper, dupper_pos as i64);
    a.mov_imm32(T2, b'A' as i32);
    a.sub_rr(reg, T2);
    a.mov_imm32(T2, 10);
    a.add_rr(reg, T2);
    let j2 = a.jmp();
    let done = a.pos();
    a.patch_branch(j0, done as i64);
    a.patch_branch(j1, done as i64);
    a.patch_branch(j2, done as i64);
}

fn b64_char<M: MachineCode>(a: &mut M, reg: u8) {
    a.cmp_imm(reg, 26);
    let lt26 = a.jcc(Cond::Lt);
    a.cmp_imm(reg, 52);
    let lt52 = a.jcc(Cond::Lt);
    a.cmp_imm(reg, 62);
    let lt62 = a.jcc(Cond::Lt);
    a.cmp_imm(reg, 62);
    let eq62 = a.jcc(Cond::Eq);
    a.mov_imm32(reg, b'/' as i32);
    let jslash = a.jmp();
    let plus_pos = a.pos();
    a.patch_branch(eq62, plus_pos as i64);
    a.mov_imm32(reg, b'+' as i32);
    let jplus = a.jmp();
    let up_pos = a.pos();
    a.patch_branch(lt26, up_pos as i64);
    a.mov_imm32(T0, b'A' as i32);
    a.add_rr(reg, T0);
    let jup = a.jmp();
    let lo_pos = a.pos();
    a.patch_branch(lt52, lo_pos as i64);
    a.mov_imm32(T0, b'a' as i32 - 26);
    a.add_rr(reg, T0);
    let jlo = a.jmp();
    let dig_pos = a.pos();
    a.patch_branch(lt62, dig_pos as i64);
    a.mov_imm32(T0, b'0' as i32 - 52);
    a.add_rr(reg, T0);
    let jdig = a.jmp();
    let done = a.pos();
    a.patch_branch(jslash, done as i64);
    a.patch_branch(jplus, done as i64);
    a.patch_branch(jup, done as i64);
    a.patch_branch(jlo, done as i64);
    a.patch_branch(jdig, done as i64);
}

fn b64_value<M: MachineCode>(a: &mut M, reg: u8, bad: i64) {
    a.cmp_imm(reg, b'+' as i32);
    let d_plus = a.jcc(Cond::Eq);
    a.cmp_imm(reg, b'/' as i32);
    let d_slash = a.jcc(Cond::Eq);
    a.cmp_imm(reg, b'0' as i32);
    let lt_0 = a.jcc(Cond::Lt);
    a.patch_branch(lt_0, bad);
    a.cmp_imm(reg, b'9' as i32);
    let d_digit = a.jcc(Cond::Le);
    a.cmp_imm(reg, b'A' as i32);
    let lt_upper_a = a.jcc(Cond::Lt);
    a.patch_branch(lt_upper_a, bad);
    a.cmp_imm(reg, b'Z' as i32);
    let d_upper = a.jcc(Cond::Le);
    a.cmp_imm(reg, b'a' as i32);
    let lt_a = a.jcc(Cond::Lt);
    a.patch_branch(lt_a, bad);
    a.cmp_imm(reg, b'z' as i32);
    let d_lower = a.jcc(Cond::Le);
    let bad_tail = a.jmp();
    a.patch_branch(bad_tail, bad);
    let plus_pos = a.pos();
    a.patch_branch(d_plus, plus_pos as i64);
    a.mov_imm32(reg, 62);
    let j_plus = a.jmp();
    let slash_pos = a.pos();
    a.patch_branch(d_slash, slash_pos as i64);
    a.mov_imm32(reg, 63);
    let j_slash = a.jmp();
    let digit_pos = a.pos();
    a.patch_branch(d_digit, digit_pos as i64);
    a.mov_imm32(T0, b'0' as i32);
    a.sub_rr(reg, T0);
    a.mov_imm32(T0, 52);
    a.add_rr(reg, T0);
    let j_digit = a.jmp();
    let upper_pos = a.pos();
    a.patch_branch(d_upper, upper_pos as i64);
    a.mov_imm32(T0, b'A' as i32);
    a.sub_rr(reg, T0);
    let j_upper = a.jmp();
    let lower_pos = a.pos();
    a.patch_branch(d_lower, lower_pos as i64);
    a.mov_imm32(T0, b'a' as i32);
    a.sub_rr(reg, T0);
    a.mov_imm32(T0, 26);
    a.add_rr(reg, T0);
    let j_lower = a.jmp();
    let done = a.pos();
    a.patch_branch(j_plus, done as i64);
    a.patch_branch(j_slash, done as i64);
    a.patch_branch(j_digit, done as i64);
    a.patch_branch(j_upper, done as i64);
    a.patch_branch(j_lower, done as i64);
}

fn rand_shr_to_t1<M: MachineCode>(a: &mut M, src: u8, n: u32) {
    a.mov_imm64(T0, 1u64 << n);
    a.div_u(src, T0, T1, T2);
}

fn rand_rotl<M: MachineCode>(a: &mut M, reg: u8, n: u32, scratch: u8) {
    a.mov_rr(scratch, reg);
    a.mov_imm64(T0, 1u64 << n);
    a.imul_rr(scratch, T0);
    a.mov_imm64(T0, 1u64 << (64 - n));
    a.div_u(reg, T0, reg, T1);
    a.add_rr(reg, scratch);
}

pub struct RuntimeLayout {    pub globals_off: usize,
    pub str_ptrs_off: usize,
    pub str_lens_off: usize,
    /// 每个字符串 id 的可写容量（字节）：bytes/list 扩容时原地复用，避免 O(n^2) 复制。
    pub str_caps_off: usize,
    pub arena_off: usize,
    /// 静态 arena 回退（裸机等无 mmap/VirtualAlloc 的目标）。
    pub arena_static_off: usize,
    /// 小整数 json cell 缓存表（`JSON_INT_CACHE` 个 id）。
    pub json_int_cache_off: usize,
    pub json_str_cache_off: usize,
    pub num_buf_end_off: usize,
    pub written_off: usize,
    pub nl_off: usize,
    pub space_off: usize,
    /// 静态预置字符串数量（需要在 rt_start 中按实际 image base 重定位）
    pub static_str_count: usize,
    /// 常量池下标 → 字符串 ID（仅 OP_PUSH_CONST 的 Str 常量有值）
    pub const_str_ids: Vec<Option<i64>>,
    pub list_ids: Vec<i64>,
    /// 启动时需要写入 .bss 字符串表的静态条目：(id, .data 偏移, 长度)
    pub static_init: Vec<(usize, usize, usize)>,
    pub sha_k_off: usize,
    pub rand_state_off: usize,
    pub rand_testing_off: usize,
    pub input_buf_off: usize,
    pub input_len_off: usize,
    /// P12-2：`io::read_exact(n)` 的定长读取缓冲区（.bss，64 KB）。
    pub io_exact_buf_off: usize,
    pub fs_path_off: usize,
    pub file_buf_off: usize,
    pub dir_buf_off: usize,
    pub user_globals_off: usize,
    pub task_results_off: usize,
    pub channel_read_off: usize,
    pub channel_len_off: usize,
    pub channel_buf_off: usize,
    pub channel_lock_off: usize,
    pub task_func_ids_off: usize,
    pub task_args_off: usize,
    pub task_done_off: usize,
    pub thread_stacks_off: usize,
    pub func_entries_off: usize,
    pub func_name_ids: Vec<i64>,
    pub msg_overflow: (usize, i64),
    pub msg_div0: (usize, i64),
    pub msg_depth: (usize, i64),
    pub msg_str_cap: (usize, i64),
    pub msg_arena_cap: (usize, i64),
    pub msg_assert: (usize, i64),
    pub msg_invalid: (usize, i64),
    pub msg_task_missing: (usize, i64),
    pub msg_task_joined: (usize, i64),
    /// P1：区域栈（used / count 两张并行数组，按深度索引）。
    pub region_used_off: usize,
    pub region_count_off: usize,
}

#[derive(Clone, Copy, Default)]
pub struct RuntimeLabels {
    pub start: usize,
    pub write: usize,
    pub panic_fn: usize,
    pub to_str: usize,
    pub i64_to_str: usize,
    pub str_new: usize,
    pub copy_str: usize,
    pub cstr: usize,
    pub cat: usize,
    pub str_cmp: usize,
    pub str_starts_with: usize,
    pub str_ends_with: usize,
    pub str_find: usize,
    pub str_trim: usize,
    pub utf8_space_len: usize,
    pub str_ord: usize,
    pub str_chr: usize,
    pub str_to_int: usize,
    pub str_join: usize,
    pub str_split: usize,
    pub str_chars: usize,
    pub opt_make: usize,
    pub opt_tag: usize,
    pub opt_value: usize,
    pub str_slice: usize,
    pub str_case: usize,
    pub bytes_len: usize,
    pub bytes_display: usize,
    pub bytes_to_str: usize,
    pub bytes_get: usize,
    pub bytes_slice: usize,
    pub bytes_set: usize,
    pub bytes_push: usize,
    pub list_len: usize,
    pub list_concat: usize,
    pub list_get: usize,
    pub list_set: usize,
    pub list_pack: usize,
    pub list_push: usize,
    pub list_pop: usize,
    pub range_make: usize,
    pub str_eq: usize,
    pub map_new: usize,
    pub map_find: usize,
    pub map_get: usize,
    pub map_set: usize,
    pub map_has: usize,
    pub map_len: usize,
    pub map_keys: usize,
    pub list_display: usize,
    pub map_display: usize,
    pub map_del: usize,
    pub json_parse: usize,
    pub json_index: usize,
    pub json_index_dyn: usize,
    pub json_len: usize,
    pub json_display: usize,
    pub json_make: usize,
    pub json_int: usize,
    pub json_str: usize,
    pub json_convert: usize,
    pub json_from_list: usize,
    pub json_from_map: usize,
    pub json_set: usize,
    pub json_add: usize,
    pub json_sub: usize,
    pub json_mul: usize,
    pub json_div: usize,
    pub json_mod: usize,
    pub json_neg: usize,
    pub json_eq: usize,
    pub json_cmp: usize,
    pub json_truthy: usize,
    pub json_slice: usize,
    pub json_to_int: usize,
    pub json_keys: usize,
    pub json_has: usize,
    pub json_del: usize,
    pub json_push: usize,
    pub json_pop: usize,
    pub json_set_dyn: usize,
    pub json_skip_ws: usize,
    pub json_parse_value: usize,
    pub json_parse_string: usize,
    pub json_parse_number: usize,
    pub json_parse_array: usize,
    pub json_parse_object: usize,
    pub json_put_byte: usize,
    pub json_put_cp: usize,
    pub json_stringify: usize,
    pub json_quote: usize,
    pub json_cat: usize,
    pub json_put_ctrl: usize,
    pub now_ms: usize,
    pub now_sec: usize,
    pub sleep_ms: usize,
    pub format_utc: usize,
    pub cwd: usize,
    pub arena_used: usize,
    pub env_get: usize,
    pub env_set: usize,
    pub env_all: usize,
    pub fnv1a: usize,
    pub sha256: usize,
    pub hex_encode: usize,
    pub hex_decode: usize,
    pub base64_encode: usize,
    pub base64_decode: usize,
    pub os_random: usize,
    pub os_read: usize,
    pub os_fs_exists: usize,
    pub os_fs_mkdir: usize,
    pub os_fs_remove: usize,
    pub os_fs_read_file: usize,
    pub os_fs_write_file: usize,
    pub os_fs_list_dir: usize,
    pub fs_path: usize,
    pub fs_exists: usize,
    pub fs_mkdir: usize,
    pub fs_remove: usize,
    pub fs_read: usize,
    pub fs_write: usize,
    pub fs_list_dir: usize,
    pub testing_seed: usize,
    pub rand_fill: usize,
    pub rand_next: usize,
    pub rand_int: usize,
    pub rand_bytes: usize,
    pub rand_shuffle: usize,
    pub rand_pick: usize,
    pub io_input: usize,
    pub io_read_exact: usize,
    pub io_args: usize,
    pub str_len: usize,
    pub print: usize,
    pub enter: usize,
    pub leave: usize,
    pub panic_overflow: usize,
    pub panic_div0: usize,
    pub panic_depth: usize,
    pub panic_str_cap: usize,
    pub panic_arena_cap: usize,
    pub panic_assert: usize,
    pub panic_invalid: usize,
    pub panic_task_missing: usize,
    pub panic_task_joined: usize,
    pub task_store: usize,
    pub task_alloc: usize,
    pub task_launch: usize,
    pub task_entry: usize,
    pub task_spawn_func: usize,
    pub task_wait_all: usize,
    pub task_join: usize,
    pub task_chan: usize,
    pub task_send: usize,
    pub task_recv: usize,
    /// P1：区域栈进入 / 退出。
    pub region_enter: usize,
    pub region_exit: usize,
    /// P1-4a：调用者预留的返回值槽（str/bytes 直接写入区域 mark 处）。
    pub promote_str: usize,
    pub promote: usize,
    /// rt_start 中 `call main` 的分支占位位置（img.text 内），由外层回填。
    pub main_call_patch: usize,
    /// rt_start 中 `call $init` 的分支占位位置，由外层回填。
    pub init_call_patch: usize,
    /// 无全局初始化时使用的空函数入口。
    pub init_noop: usize,
}

impl RuntimeLayout {
    pub fn new<I: Image>(img: &mut I, consts: &[Const], funcs: &[Func], global_count: usize, str_limit: i64) -> Result<Self, String> {
        let mut strs: Vec<Vec<u8>> = vec![
            b"true".to_vec(), b"false".to_vec(), b"unit".to_vec(),
            b"0".to_vec(), b"\n".to_vec(),
            b"int".to_vec(), b"bool".to_vec(), b"str".to_vec(), b"bytes".to_vec(), b"list".to_vec(),
            b"option".to_vec(), b"result".to_vec(), b"map".to_vec(), b"null".to_vec(), b"json".to_vec(),
            b"[".to_vec(), b"]".to_vec(), b"{".to_vec(), b"}".to_vec(),
            b",".to_vec(), b":".to_vec(), b", ".to_vec(), b": ".to_vec(),
            b"<bytes:".to_vec(), b">".to_vec(),
        ];
        let mut const_str_ids = vec![None; consts.len()];
        for f in funcs {
            for ins in &f.code {
                if ins.op == OP_PUSH_CONST || ins.op == OP_MAKE_FUNC {
                    if let Some(Const::Str(s)) = consts.get(ins.b as usize) {
                        let id = strs.len() as i64;
                        const_str_ids[ins.b as usize] = Some(id);
                        strs.push(s.as_bytes().to_vec());
                    }
                }
            }
        }
        let mut func_name_ids = Vec::with_capacity(funcs.len());
        for f in funcs {
            let existing = strs.iter().position(|s| s.as_slice() == f.name.as_bytes());
            let id = match existing {
                Some(pos) => pos as i64,
                None => {
                    let id = strs.len() as i64;
                    if id >= str_limit {
                        return Err("function name table exceeds native runtime string limit".to_string());
                    }
                    strs.push(f.name.as_bytes().to_vec());
                    id
                }
            };
            func_name_ids.push(id);
        }
        let base_count = strs.len();
        let mut list_ids = Vec::new();
        let mut list_sizes = Vec::new();
        for f in funcs {
            for ins in &f.code {
                if ins.op == OP_MAKE_LIST {
                    let id = (base_count + list_ids.len()) as i64;
                    if id >= str_limit {
                        return Err("static array slot exceeds native runtime string table limit".to_string());
                    }
                    list_ids.push(id);
                    list_sizes.push(ins.c as usize);
                }
            }
        }
        let total_count = base_count + list_ids.len();
        if total_count as i64 > str_limit {
            return Err(format!("{} static strings exceed native runtime limit {}", total_count, str_limit));
        }

        let str_table = str_limit as usize;
        let globals_off = img.add_u64_slot();
        for _ in 0..19 { img.add_u64_slot(); }
        // 静态字符串已占用 ID 0..N，运行时新建字符串必须从 N 起编号，避免覆盖静态表项。
        let count_off = globals_off + OFF_COUNT as usize;
        img.data_mut()[count_off..count_off + 8].copy_from_slice(&(total_count as u64).to_le_bytes());
        let limit_off = globals_off + OFF_STR_LIMIT as usize;
        img.data_mut()[limit_off..limit_off + 8].copy_from_slice(&(str_limit as u64).to_le_bytes());
        let arena_off = img.add_u64_slot();
        let num_buf_end_off = img.add_data(&[0u8; 32]) + 32;
        let written_off = img.add_u64_slot();
        let mut k_bytes = Vec::new();
        for c in SHA_K.iter() {
            k_bytes.extend_from_slice(&(*c as u64).to_le_bytes());
        }
        let sha_k_off = img.add_data(&k_bytes);
        let rand_testing_off = img.add_u64_slot();
        let input_len_off = img.add_u64_slot();
        let channel_lock_off = img.add_u64_slot();
        let func_entries_off = img.add_data(&vec![0u8; funcs.len().max(1) * 8]);

        // 静态字符串直接指向 .data，不占 arena；指针与长度在启动时由运行时写入 .bss 字符串表。
        let mut nl_off = 0;
        let mut static_init: Vec<(usize, usize, usize)> = Vec::new();
        for (id, bytes) in strs.iter().enumerate() {
            let off = img.add_data(bytes);
            if id as i64 == STR_NEWLINE { nl_off = off; }
            static_init.push((id, off, bytes.len()));
        }
        for (i, size) in list_sizes.iter().enumerate() {
            let id = list_ids[i] as usize;
            let off = img.add_data(&vec![0u8; size * 8]);
            static_init.push((id, off, size * 8));
        }

        let msg_overflow = add_msg(img, "runtime error: integer overflow");
        let msg_div0 = add_msg(img, "runtime error: division by zero");
        let msg_depth = add_msg(img, "runtime error: call stack too deep (limit 2048)");
        let msg_str_cap = add_msg(img, "runtime error: string count exceeds limit");
        let msg_arena_cap = add_msg(img, "runtime error: string buffer exceeds limit");
        let msg_assert = add_msg(img, "runtime error: assertion failed");
        let msg_invalid = add_msg(img, "runtime error: invalid argument");
        let msg_task_missing = add_msg(img, "runtime error: task function not found");
        let msg_task_joined = add_msg(img, "runtime error: task already joined");
        let space_off = add_msg(img, " ").0;

        // 零初始化的大表放在 .bss（不占文件体积）：必须安排在所有 .data 之后。
        let str_ptrs_off = img.add_bss(str_table * 8);
        let str_lens_off = img.add_bss(str_table * 8);
        let str_caps_off = img.add_bss(str_table * 8);
        let arena_static_off = img.add_bss(64 * 1024);
        let json_int_cache_off = img.add_bss(JSON_INT_CACHE * 8);
        let json_str_cache_off = img.add_bss(str_table * 8);
        let rand_state_off = img.add_bss(32);
        let input_buf_off = img.add_bss(4096);
        let io_exact_buf_off = img.add_bss(65536);
        let fs_path_off = img.add_bss(4096);
        let file_buf_off = img.add_bss(32768);
        let dir_buf_off = img.add_bss(4096);
        let region_used_off = img.add_bss((REGION_DEPTH as usize) * 8);
        let region_count_off = img.add_bss((REGION_DEPTH as usize) * 8);
        let user_globals_off = img.add_bss(global_count * 8);
        let task_results_off = img.add_bss(64 * 8);
        let channel_read_off = img.add_bss(16 * 8);
        let channel_len_off = img.add_bss(16 * 8);
        let channel_buf_off = img.add_bss(16 * 64 * 8);
        let task_func_ids_off = img.add_bss(64 * 8);
        let task_args_off = img.add_bss(64 * 6 * 8);
        let task_done_off = img.add_bss(64 * 8);
        let thread_stacks_off = img.add_bss(8 * 65536);

        Ok(Self {
            globals_off, str_ptrs_off, str_lens_off, str_caps_off, arena_off, arena_static_off,
            json_int_cache_off, json_str_cache_off,
            num_buf_end_off, written_off, nl_off, space_off,
            static_str_count: total_count, const_str_ids, list_ids,
            static_init,
            sha_k_off,
            rand_state_off,
            rand_testing_off,
            input_buf_off,
            input_len_off,
            io_exact_buf_off,
            fs_path_off,
            file_buf_off,
            dir_buf_off,
            user_globals_off,
            task_results_off,
            channel_read_off,
            channel_len_off,
            channel_buf_off,
            channel_lock_off,
            task_func_ids_off,
            task_args_off,
            task_done_off,
            thread_stacks_off,
            func_entries_off,
            func_name_ids,
            msg_overflow, msg_div0, msg_depth, msg_str_cap, msg_arena_cap, msg_assert, msg_invalid,
            msg_task_missing,
            msg_task_joined,
            region_used_off,
            region_count_off,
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
    Write, PanicFn, ToStr, I64ToStr, StrNew, Cat, StrFind, BytesLen, BytesDisplay, Utf8SpaceLen, BytesSlice, ListPush,
    StrEq, StrCmp, StrChars, MapFind, MapNew, MapGet, MapSet, MapLen, MapKeys,
    ListGet, ListSet, ListLen, ListDisplay, RangeMake, MapDisplay,
    JsonMake, JsonInt, JsonStr, JsonFromList, JsonFromMap, JsonSkipWs, JsonParseValue, JsonParseString, JsonParseNumber,
    JsonIndexDyn, JsonIndex, JsonKeys, JsonHas, JsonDel, JsonPush, JsonSetDyn, JsonSet,
    JsonParseArray, JsonParseObject, JsonDisplay, JsonPutByte, JsonPutCp,
    JsonStringify, JsonQuote, JsonCat, JsonPutCtrl, NowMs, OsRandom, OsRead, OsFsExists, OsFsMkdir, OsFsRemove, OsFsReadFile, OsFsWriteFile, OsFsListDir, FsPath, RandFill, RandNext, RandInt, TaskWaitAll,
    StrLen, StrToInt,
}

impl RtLabel {
    fn offset(self, l: &RuntimeLabels) -> usize {
        match self {
            RtLabel::Write => l.write,
            RtLabel::PanicFn => l.panic_fn,
            RtLabel::ToStr => l.to_str,
            RtLabel::I64ToStr => l.i64_to_str,
            RtLabel::StrNew => l.str_new,
            RtLabel::Cat => l.cat,
            RtLabel::StrFind => l.str_find,
            RtLabel::BytesLen => l.bytes_len,
            RtLabel::BytesDisplay => l.bytes_display,
            RtLabel::Utf8SpaceLen => l.utf8_space_len,
            RtLabel::BytesSlice => l.bytes_slice,
            RtLabel::ListPush => l.list_push,
            RtLabel::StrEq => l.str_eq,
            RtLabel::StrCmp => l.str_cmp,
            RtLabel::StrChars => l.str_chars,
            RtLabel::MapFind => l.map_find,
            RtLabel::MapNew => l.map_new,
            RtLabel::MapGet => l.map_get,
            RtLabel::MapSet => l.map_set,
            RtLabel::MapLen => l.map_len,
            RtLabel::MapKeys => l.map_keys,
            RtLabel::ListGet => l.list_get,
            RtLabel::ListSet => l.list_set,
            RtLabel::ListLen => l.list_len,
            RtLabel::ListDisplay => l.list_display,
            RtLabel::MapDisplay => l.map_display,
            RtLabel::RangeMake => l.range_make,
            RtLabel::JsonMake => l.json_make,
            RtLabel::JsonInt => l.json_int,
            RtLabel::JsonStr => l.json_str,
            RtLabel::JsonFromList => l.json_from_list,
            RtLabel::JsonFromMap => l.json_from_map,
            RtLabel::JsonIndexDyn => l.json_index_dyn,
            RtLabel::JsonIndex => l.json_index,
            RtLabel::JsonKeys => l.json_keys,
            RtLabel::JsonHas => l.json_has,
            RtLabel::JsonDel => l.json_del,
            RtLabel::JsonPush => l.json_push,
            RtLabel::JsonSetDyn => l.json_set_dyn,
            RtLabel::JsonSet => l.json_set,
            RtLabel::JsonSkipWs => l.json_skip_ws,
            RtLabel::JsonParseValue => l.json_parse_value,
            RtLabel::JsonParseString => l.json_parse_string,
            RtLabel::JsonParseNumber => l.json_parse_number,
            RtLabel::JsonParseArray => l.json_parse_array,
            RtLabel::JsonParseObject => l.json_parse_object,
            RtLabel::JsonDisplay => l.json_display,
            RtLabel::OsRandom => l.os_random,
            RtLabel::OsRead => l.os_read,
            RtLabel::OsFsExists => l.os_fs_exists,
            RtLabel::OsFsMkdir => l.os_fs_mkdir,
            RtLabel::OsFsRemove => l.os_fs_remove,
            RtLabel::OsFsReadFile => l.os_fs_read_file,
            RtLabel::OsFsWriteFile => l.os_fs_write_file,
            RtLabel::OsFsListDir => l.os_fs_list_dir,
            RtLabel::FsPath => l.fs_path,
            RtLabel::RandFill => l.rand_fill,
            RtLabel::RandNext => l.rand_next,
            RtLabel::RandInt => l.rand_int,
            RtLabel::TaskWaitAll => l.task_wait_all,
            RtLabel::JsonPutByte => l.json_put_byte,
            RtLabel::JsonPutCp => l.json_put_cp,
            RtLabel::NowMs => l.now_ms,
            RtLabel::JsonStringify => l.json_stringify,
            RtLabel::JsonQuote => l.json_quote,
            RtLabel::JsonCat => l.json_cat,
            RtLabel::JsonPutCtrl => l.json_put_ctrl,
            RtLabel::StrLen => l.str_len,
            RtLabel::StrToInt => l.str_to_int,
        }
    }
}

/// P0-2：访问字符串表前校验 `id < count`，越界跳转到 `panic_invalid`。
#[inline]
fn guard_id<M: MachineCode, I: Image>(
    a: &mut M, base: usize, img: &I, rt: &RuntimeLayout, id: u8, scratch: u8, panic: usize,
) {
    lea_data(a, base, img, scratch, rt.globals_off);
    a.load_base(scratch, scratch, OFF_COUNT as i32);
    a.cmp_rr(id, scratch);
    let bad = a.jcc(Cond::Uge);
    a.patch_branch(bad, panic as i64 - base as i64);
}

/// 生成全部运行时 helper 与 panic stub，返回入口偏移表。
/// 把静态字符串/列表条目写入 `.bss` 中的字符串表（在 rt_start 中、main 之前执行）。
fn emit_static_str_init<M: MachineCode, I: Image>(a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
    for &(id, off, len) in &rt.static_init {
        lea_data(a, base, img, T0, off);
        lea_data(a, base, img, T1, rt.str_ptrs_off + id * 8);
        a.store_base(T1, 0, T0);
        a.mov_imm32(T0, len as i32);
        lea_data(a, base, img, T1, rt.str_lens_off + id * 8);
        a.store_base(T1, 0, T0);
    }
}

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
    abi.emit_arena_init(&mut a, base, img, rt);
    emit_static_str_init(&mut a, base, img, rt);
    abi.emit_before_main_call(&mut a, base, img, rt);
    l.init_call_patch = base + a.call();
    l.main_call_patch = base + a.call(); // call main，外层回填
    let wait_all_patch = a.call();
    fixups.push((wait_all_patch, RtLabel::TaskWaitAll));
    abi.emit_start_epilogue(&mut a, base, img, rt);
    l.init_noop = base + a.pos();
    a.ret();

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
    panic_stub!(panic_assert, RtLabel::PanicFn, rt.msg_assert);
    panic_stub!(panic_invalid, RtLabel::PanicFn, rt.msg_invalid);
    panic_stub!(panic_task_missing, RtLabel::PanicFn, rt.msg_task_missing);
    panic_stub!(panic_task_joined, RtLabel::PanicFn, rt.msg_task_joined);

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

    // ---- rt_region_enter / rt_region_exit：区域栈（(used, count) mark/restore） ----
    l.region_enter = base + a.pos();
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(T0, T1, OFF_REGION_SP as i32);
    a.cmp_imm(T0, REGION_DEPTH as i32);
    let region_full = a.jcc(Cond::Uge);
    a.patch_branch(region_full, l.panic_invalid as i64 - base as i64);
    lea_data(&mut a, base, img, T2, rt.region_used_off);
    a.load_base(T3, T1, OFF_USED as i32);
    a.store_indexed(T2, T0, 3, T3);
    lea_data(&mut a, base, img, T2, rt.region_count_off);
    a.load_base(T3, T1, OFF_COUNT as i32);
    a.store_indexed(T2, T0, 3, T3);
    a.mov_imm32(T4, 1);
    a.add_rr(T0, T4);
    a.store_base(T1, OFF_REGION_SP as i32, T0);
    a.ret();

    l.region_exit = base + a.pos();
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(T0, T1, OFF_REGION_SP as i32);
    a.test_rr(T0, T0);
    let region_under = a.jcc(Cond::Eq);
    a.patch_branch(region_under, l.panic_invalid as i64 - base as i64);
    a.mov_imm32(T4, 1);
    a.sub_rr(T0, T4);
    lea_data(&mut a, base, img, T2, rt.region_used_off);
    a.load_indexed(T3, T2, T0, 3);
    a.store_base(T1, OFF_USED as i32, T3);
    lea_data(&mut a, base, img, T2, rt.region_count_off);
    a.load_indexed(T3, T2, T0, 3);
    a.store_base(T1, OFF_COUNT as i32, T3);
    a.store_base(T1, OFF_REGION_SP as i32, T0);
    a.ret();

    // ---- rt_promote_str(A0=id)：把返回值复制进调用者预留的返回值槽（区域 mark 处）并弹栈 ----
    l.promote_str = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(T0, T1, OFF_REGION_SP as i32);
    a.test_rr(T0, T0);
    let promote_under = a.jcc(Cond::Eq);
    a.patch_branch(promote_under, l.panic_invalid as i64 - base as i64);
    a.mov_imm32(T4, 1);
    a.sub_rr(T0, T4);
    lea_data(&mut a, base, img, T2, rt.region_used_off);
    a.load_indexed(T3, T2, T0, 3);
    lea_data(&mut a, base, img, T2, rt.region_count_off);
    a.load_indexed(T5, T2, T0, 3);
    lea_data(&mut a, base, img, T2, rt.str_ptrs_off);
    a.load_indexed(T6, T2, A0, 3);
    lea_data(&mut a, base, img, T2, rt.str_lens_off);
    a.load_indexed(T8, T2, A0, 3);
    lea_data(&mut a, base, img, T2, rt.arena_off);
    a.load_base(T7, T2, 0);
    a.add_rr(T7, T3);
    a.copy_bytes(T7, T6, T8);
    lea_data(&mut a, base, img, T2, rt.str_ptrs_off);
    a.store_indexed(T2, T5, 3, T7);
    lea_data(&mut a, base, img, T2, rt.str_lens_off);
    a.store_indexed(T2, T5, 3, T8);
    lea_data(&mut a, base, img, T2, rt.str_caps_off);
    a.clear_r(T4);
    a.store_indexed(T2, T5, 3, T4);
    a.mov_rr(RET, T5);
    a.mov_imm32(T4, 1);
    a.add_rr(T5, T4);
    a.add_rr(T3, T8);
    a.store_base(T1, OFF_USED as i32, T3);
    a.store_base(T1, OFF_COUNT as i32, T5);
    a.store_base(T1, OFF_REGION_SP as i32, T0);
    a.ret();

    // ---- rt_promote(A0=id)：把对象复制到 arena 尾部并推进当前区域 mark（区域退出时不被回收） ----
    l.promote = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(T0, T1, OFF_REGION_SP as i32);
    a.test_rr(T0, T0);
    let promote_no_region = a.jcc(Cond::Eq);
    a.mov_rr(RET, A0);
    a.ret();
    let promote_no_region_pos = a.pos();
    a.patch_branch(promote_no_region, promote_no_region_pos as i64);
    a.mov_imm32(T4, 1);
    a.sub_rr(T0, T4);
    a.load_base(T3, T1, OFF_USED as i32);
    a.load_base(T5, T1, OFF_COUNT as i32);
    lea_data(&mut a, base, img, T2, rt.str_ptrs_off);
    a.load_indexed(T6, T2, A0, 3);
    lea_data(&mut a, base, img, T2, rt.str_lens_off);
    a.load_indexed(T8, T2, A0, 3);
    lea_data(&mut a, base, img, T2, rt.arena_off);
    a.load_base(T7, T2, 0);
    a.add_rr(T7, T3);
    a.copy_bytes(T7, T6, T8);
    lea_data(&mut a, base, img, T2, rt.str_ptrs_off);
    a.store_indexed(T2, T5, 3, T7);
    lea_data(&mut a, base, img, T2, rt.str_lens_off);
    a.store_indexed(T2, T5, 3, T8);
    lea_data(&mut a, base, img, T2, rt.str_caps_off);
    a.clear_r(T4);
    a.store_indexed(T2, T5, 3, T4);
    a.mov_rr(RET, T5);
    a.mov_imm32(T4, 1);
    a.add_rr(T5, T4);
    a.add_rr(T3, T8);
    a.store_base(T1, OFF_USED as i32, T3);
    a.store_base(T1, OFF_COUNT as i32, T5);
    lea_data(&mut a, base, img, T2, rt.region_used_off);
    a.store_indexed(T2, T0, 3, T3);
    lea_data(&mut a, base, img, T2, rt.region_count_off);
    a.store_indexed(T2, T0, 3, T5);
    a.ret();

    // ---- rt_arena_used -> RET=arena 已用字节数（测试/自省） ----
    l.arena_used = base + a.pos();
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(RET, T1, OFF_USED as i32);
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

    a.cmp_imm(A0, 4);
    let j = a.jcc(Cond::Ne);
    a.mov_rr(A0, A1);
    rcall!(RtLabel::BytesDisplay);
    a.add_sp(8);
    a.ret();
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);

    a.cmp_imm(A0, 5);
    let j = a.jcc(Cond::Ne);
    a.mov_rr(A0, A1);
    a.mov_imm32(A1, 5);
    rcall!(RtLabel::ListDisplay);
    a.add_sp(8);
    a.ret();
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);

    a.cmp_imm(A0, 6);
    let j = a.jcc(Cond::Ne);
    a.mov_rr(A0, A1);
    a.mov_imm32(A1, 6);
    rcall!(RtLabel::ListDisplay);
    a.add_sp(8);
    a.ret();
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);

    a.cmp_imm(A0, 7);
    let j = a.jcc(Cond::Ne);
    a.mov_rr(A0, A1);
    a.mov_imm32(A1, 7);
    rcall!(RtLabel::ListDisplay);
    a.add_sp(8);
    a.ret();
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);

    a.cmp_imm(A0, 12);
    let j = a.jcc(Cond::Ne);
    a.mov_rr(A0, A1);
    a.mov_imm32(A1, 12);
    rcall!(RtLabel::MapDisplay);
    a.add_sp(8);
    a.ret();
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);

    a.cmp_imm(A0, 13);
    let j = a.jcc(Cond::Ne);
    a.mov_rr(A0, A1);
    a.mov_imm32(A1, 13);
    rcall!(RtLabel::MapDisplay);
    a.add_sp(8);
    a.ret();
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);

    a.cmp_imm(A0, 14);
    let j = a.jcc(Cond::Ne);
    a.mov_rr(A0, A1);
    rcall!(RtLabel::JsonDisplay);
    a.add_sp(8);
    a.ret();
    let here = a.pos(); a.patch_branch(j, here as i64 - base as i64);

    a.cmp_imm(A0, 15);
    let j = a.jcc(Cond::Ne);
    a.mov_imm32(A0, 4);
    a.mov_rr(A1, A1);
    rcall!(RtLabel::JsonMake);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::JsonStringify);
    a.add_sp(8);
    a.ret();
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
    a.load_base(T0, T1, OFF_STR_LIMIT as i32);
    a.cmp_rr(T2, T0);
    let p = a.jcc(Cond::Ugt); a.patch_branch(p, l.panic_str_cap as i64 - base as i64);
    a.load_base(RET, T1, OFF_USED as i32);
    a.mov_rr(T4, A1);
    a.add_rr(RET, T4);
    a.load_base(T0, T1, OFF_ARENA_CAP as i32);
    a.cmp_rr(RET, T0);
    let p = a.jcc(Cond::Ugt); a.patch_branch(p, l.panic_arena_cap as i64 - base as i64);
    lea_data(&mut a, base, img, T6, rt.arena_off);
    a.load_base(T6, T6, 0);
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

    // ---- rt_copy_str(A0=id) -> RET 复制后的新字符串 id ----
    l.copy_str = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(24);
    a.store_sp(0, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, A0, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, A0, 3);
    a.mov_rr(A0, T5);
    a.mov_rr(A1, T2);
    rcall!(RtLabel::StrNew);
    a.add_sp(24);
    a.ret();

    // ---- rt_cstr(A0=id) -> RET 指向 NUL 结尾 C 串的 arena 指针（FFI 字符串参数） ----
    l.cstr = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, A0, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, A0, 3);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(T3, T1, OFF_USED as i32);
    a.mov_rr(T6, T3);
    a.add_rr(T6, T2);
    a.mov_imm32(T4, 1);
    a.add_rr(T6, T4);
    a.load_base(T7, T1, OFF_ARENA_CAP as i32);
    a.cmp_rr(T6, T7);
    let p = a.jcc(Cond::Ugt);
    a.patch_branch(p, l.panic_arena_cap as i64 - base as i64);
    lea_data(&mut a, base, img, T8, rt.arena_off);
    a.load_base(T8, T8, 0);
    a.add_rr(T8, T3);
    a.copy_bytes(T8, T5, T2);
    a.mov_rr(RET, T8);
    a.add_rr(T8, T2);
    a.clear_r(T0);
    a.store_byte(T8, 0, T0);
    a.store_base(T1, OFF_USED as i32, T6);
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
    a.load_base(T0, T1, OFF_STR_LIMIT as i32);
    a.cmp_rr(T2, T0);
    let p = a.jcc(Cond::Ugt); a.patch_branch(p, l.panic_str_cap as i64 - base as i64);
    a.load_base(RET, T1, OFF_USED as i32);
    a.add_rr(RET, T7);
    let p = a.jcc(Cond::Vs); a.patch_branch(p, l.panic_arena_cap as i64 - base as i64);
    a.add_rr(RET, T8);
    let p = a.jcc(Cond::Vs); a.patch_branch(p, l.panic_arena_cap as i64 - base as i64);
    a.load_base(T0, T1, OFF_ARENA_CAP as i32);
    a.cmp_rr(RET, T0);
    let p = a.jcc(Cond::Ugt); a.patch_branch(p, l.panic_arena_cap as i64 - base as i64);
    a.mov_rr(T3, RET); // 新 used
    lea_data(&mut a, base, img, T6, rt.arena_off);
    a.load_base(T6, T6, 0);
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
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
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

    // ---- rt_str_starts_with(A0=id, A1=prefix) -> RET (0/1) ----
    l.str_starts_with = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
    a.push(T2);
    a.push(T3);
    a.push(T5);
    a.push(T6);
    a.mov_rr(RET, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, RET, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, RET, 3);
    a.mov_rr(RET, A1);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T3, T0, RET, 3);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T6, T0, RET, 3);
    a.cmp_rr(T3, T2);
    let too_long = a.jcc(Cond::Ugt);
    a.clear_r(A2);
    let loop_pos = a.pos();
    a.cmp_rr(A2, T3);
    let done = a.jcc(Cond::Uge);
    a.loadzx_byte_indexed(A3, T5, A2);
    a.loadzx_byte_indexed(T0, T6, A2);
    a.cmp_rr(A3, T0);
    let neq = a.jcc(Cond::Ne);
    a.inc_r(A2);
    let p = a.jmp();
    a.patch_branch(p, loop_pos as i64 - base as i64);
    let loop_done = a.pos();
    a.patch_branch(done, loop_done as i64 - base as i64);
    a.mov_imm64(RET, 1);
    a.pop(T6); a.pop(T5); a.pop(T3); a.pop(T2); a.ret();
    let l_false = a.pos();
    a.patch_branch(too_long, l_false as i64 - base as i64);
    a.patch_branch(neq, l_false as i64 - base as i64);
    a.clear_r(RET);
    a.pop(T6); a.pop(T5); a.pop(T3); a.pop(T2); a.ret();

    // ---- rt_str_ends_with(A0=id, A1=suffix) -> RET (0/1) ----
    l.str_ends_with = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
    a.push(T2);
    a.push(T3);
    a.push(T5);
    a.push(T6);
    a.mov_rr(RET, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, RET, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, RET, 3);
    a.mov_rr(RET, A1);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T3, T0, RET, 3);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T6, T0, RET, 3);
    a.cmp_rr(T3, T2);
    let too_long = a.jcc(Cond::Ugt);
    a.mov_rr(T4, T2);
    a.sub_rr(T4, T3);
    a.clear_r(A2);
    let loop_pos = a.pos();
    a.cmp_rr(A2, T3);
    let done = a.jcc(Cond::Uge);
    a.mov_rr(A3, A2);
    a.add_rr(A3, T4);
    a.loadzx_byte_indexed(T0, T5, A3);
    a.loadzx_byte_indexed(T1, T6, A2);
    a.cmp_rr(T0, T1);
    let neq = a.jcc(Cond::Ne);
    a.inc_r(A2);
    let p = a.jmp();
    a.patch_branch(p, loop_pos as i64 - base as i64);
    let loop_done = a.pos();
    a.patch_branch(done, loop_done as i64 - base as i64);
    a.mov_imm64(RET, 1);
    a.pop(T6); a.pop(T5); a.pop(T3); a.pop(T2); a.ret();
    let l_false = a.pos();
    a.patch_branch(too_long, l_false as i64 - base as i64);
    a.patch_branch(neq, l_false as i64 - base as i64);
    a.clear_r(RET);
    a.pop(T6); a.pop(T5); a.pop(T3); a.pop(T2); a.ret();

    // ---- rt_str_find(A0=haystack, A1=needle) -> RET (byte offset or -1) ----
    l.str_find = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
    a.push(T2);
    a.push(T3);
    a.push(T4);
    a.push(T5);
    a.push(T6);
    a.mov_rr(RET, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, RET, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, RET, 3);
    a.mov_rr(RET, A1);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T3, T0, RET, 3);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T6, T0, RET, 3);
    a.cmp_rr(T3, T2);
    let too_long = a.jcc(Cond::Ugt);
    a.test_rr(T3, T3);
    let empty = a.jcc(Cond::Eq);
    a.mov_rr(T4, T2);
    a.sub_rr(T4, T3);
    a.clear_r(A2);
    let outer = a.pos();
    a.cmp_rr(A2, T4);
    let outer_done = a.jcc(Cond::Ugt);
    a.clear_r(A3);
    let inner = a.pos();
    a.cmp_rr(A3, T3);
    let inner_done = a.jcc(Cond::Uge);
    a.mov_rr(T0, A2);
    a.add_rr(T0, A3);
    a.loadzx_byte_indexed(T1, T5, T0);
    a.loadzx_byte_indexed(T0, T6, A3);
    a.cmp_rr(T1, T0);
    let mismatch = a.jcc(Cond::Ne);
    a.inc_r(A3);
    let p_inner = a.jmp();
    a.patch_branch(p_inner, inner as i64 - base as i64);
    let found = a.pos();
    a.patch_branch(inner_done, found as i64 - base as i64);
    a.mov_rr(RET, A2);
    let found_done = a.jmp();
    let mismatch_lbl = a.pos();
    a.patch_branch(mismatch, mismatch_lbl as i64 - base as i64);
    a.inc_r(A2);
    let p_outer = a.jmp();
    a.patch_branch(p_outer, outer as i64 - base as i64);
    let not_found = a.pos();
    a.patch_branch(outer_done, not_found as i64 - base as i64);
    a.patch_branch(too_long, not_found as i64 - base as i64);
    a.mov_imm64(RET, u64::MAX);
    let not_found_done = a.jmp();
    let empty_lbl = a.pos();
    a.patch_branch(empty, empty_lbl as i64 - base as i64);
    a.clear_r(RET);
    let done = a.pos();
    a.patch_branch(found_done, done as i64 - base as i64);
    a.patch_branch(not_found_done, done as i64 - base as i64);
    a.pop(T6); a.pop(T5); a.pop(T4); a.pop(T3); a.pop(T2); a.ret();

    // ---- rt_utf8_space_len(A0=ptr, A1=remaining) -> RET 空白字符字节数或 0 ----
    l.utf8_space_len = base + a.pos();
    a.push(T2);
    a.push(T3);
    a.push(T4);
    a.mov_rr(T1, A0);
    a.load_u8(T3, T1, 0);
    a.mov_imm32(T2, 1);
    a.mov_imm32(T4, 0x80);
    a.cmp_rr(T3, T4);
    let usl_ascii = a.jcc(Cond::Ult);
    a.mov_imm32(T4, 0xE0);
    a.cmp_rr(T3, T4);
    let usl_two = a.jcc(Cond::Ult);
    a.mov_imm32(T4, 0xF0);
    a.cmp_rr(T3, T4);
    let usl_three = a.jcc(Cond::Ult);
    a.mov_imm32(T0, 0x07);
    a.and_rr(T3, T0);
    a.mov_imm32(T0, 262144);
    a.imul_rr(T3, T0);
    a.load_u8(T0, T1, 1);
    a.mov_imm32(T4, 0x3F);
    a.and_rr(T0, T4);
    a.mov_imm32(T4, 4096);
    a.imul_rr(T0, T4);
    a.add_rr(T3, T0);
    a.load_u8(T0, T1, 2);
    a.mov_imm32(T4, 0x3F);
    a.and_rr(T0, T4);
    a.mov_imm32(T4, 64);
    a.imul_rr(T0, T4);
    a.add_rr(T3, T0);
    a.load_u8(T0, T1, 3);
    a.mov_imm32(T4, 0x3F);
    a.and_rr(T0, T4);
    a.add_rr(T3, T0);
    a.mov_imm32(T2, 4);
    let usl_decode_done = a.jmp();
    let usl_ascii_pos = a.pos();
    a.patch_branch(usl_ascii, usl_ascii_pos as i64);
    a.mov_imm32(T2, 1);
    let usl_ascii_done = a.jmp();
    let usl_two_pos = a.pos();
    a.patch_branch(usl_two, usl_two_pos as i64);
    a.mov_imm32(T0, 0x1F);
    a.and_rr(T3, T0);
    a.mov_imm32(T0, 64);
    a.imul_rr(T3, T0);
    a.load_u8(T0, T1, 1);
    a.mov_imm32(T4, 0x3F);
    a.and_rr(T0, T4);
    a.add_rr(T3, T0);
    a.mov_imm32(T2, 2);
    let usl_two_done = a.jmp();
    let usl_three_pos = a.pos();
    a.patch_branch(usl_three, usl_three_pos as i64);
    a.mov_imm32(T0, 0x0F);
    a.and_rr(T3, T0);
    a.mov_imm32(T0, 4096);
    a.imul_rr(T3, T0);
    a.load_u8(T0, T1, 1);
    a.mov_imm32(T4, 0x3F);
    a.and_rr(T0, T4);
    a.mov_imm32(T4, 64);
    a.imul_rr(T0, T4);
    a.add_rr(T3, T0);
    a.load_u8(T0, T1, 2);
    a.mov_imm32(T4, 0x3F);
    a.and_rr(T0, T4);
    a.add_rr(T3, T0);
    a.mov_imm32(T2, 3);
    let usl_decode_pos = a.pos();
    a.patch_branch(usl_decode_done, usl_decode_pos as i64);
    a.patch_branch(usl_ascii_done, usl_decode_pos as i64);
    a.patch_branch(usl_two_done, usl_decode_pos as i64);

    let space_cps: [i32; 25] = [
        0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680,
        0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006,
        0x2007, 0x2008, 0x2009, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000,
    ];
    let mut usl_hits = Vec::new();
    for cp in space_cps {
        a.cmp_imm(T3, cp);
        usl_hits.push(a.jcc(Cond::Eq));
    }
    let usl_miss = a.jmp();
    let usl_hit_pos = a.pos();
    for p in usl_hits {
        a.patch_branch(p, usl_hit_pos as i64);
    }
    a.mov_rr(RET, T2);
    let usl_hit_done = a.jmp();
    let usl_miss_pos = a.pos();
    a.patch_branch(usl_miss, usl_miss_pos as i64);
    a.clear_r(RET);
    let usl_done_pos = a.pos();
    a.patch_branch(usl_hit_done, usl_done_pos as i64);
    a.pop(T4);
    a.pop(T3);
    a.pop(T2);
    a.ret();

    // ---- rt_str_trim(A0=id) -> RET=new string id ----
    l.str_trim = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(64);
    a.store_sp(0, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, A0, 3);
    a.store_sp(8, T5);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, A0, 3);
    a.store_sp(16, T2);
    a.clear_r(T0);
    a.store_sp(24, T0);
    let trim_start_loop = a.pos();
    a.load_sp(T3, 24);
    a.load_sp(T4, 16);
    a.cmp_rr(T3, T4);
    let trim_start_done = a.jcc(Cond::Uge);
    a.load_sp(T5, 8);
    a.add_rr(T5, T3);
    a.mov_rr(A0, T5);
    a.mov_rr(A1, T4);
    a.sub_rr(A1, T3);
    rcall!(RtLabel::Utf8SpaceLen);
    a.test_rr(RET, RET);
    let trim_start_stop = a.jcc(Cond::Eq);
    a.load_sp(T3, 24);
    a.add_rr(T3, RET);
    a.store_sp(24, T3);
    let trim_start_back = a.jmp();
    a.patch_branch(trim_start_back, trim_start_loop as i64);
    let trim_start_end = a.pos();
    a.patch_branch(trim_start_done, trim_start_end as i64);
    a.patch_branch(trim_start_stop, trim_start_end as i64);
    a.load_sp(T0, 16);
    a.store_sp(32, T0);
    let trim_end_loop = a.pos();
    a.load_sp(T3, 24);
    a.load_sp(T4, 32);
    a.cmp_rr(T3, T4);
    let trim_end_done = a.jcc(Cond::Uge);
    a.mov_rr(T4, T4);
    a.mov_imm32(T0, 1);
    a.sub_rr(T4, T0);
    let trim_prev = a.pos();
    a.load_sp(T3, 24);
    a.cmp_rr(T4, T3);
    let trim_prev_done = a.jcc(Cond::Ule);
    a.load_sp(T5, 8);
    a.add_rr(T5, T4);
    a.load_u8(T0, T5, 0);
    a.mov_imm32(T1, 0xC0);
    a.and_rr(T0, T1);
    a.cmp_imm(T0, 0x80);
    let trim_prev_break = a.jcc(Cond::Ne);
    a.mov_imm32(T0, 1);
    a.sub_rr(T4, T0);
    let trim_prev_back = a.jmp();
    a.patch_branch(trim_prev_back, trim_prev as i64);
    let trim_prev_done_pos = a.pos();
    a.patch_branch(trim_prev_done, trim_prev_done_pos as i64);
    a.patch_branch(trim_prev_break, trim_prev_done_pos as i64);
    a.load_sp(T5, 8);
    a.add_rr(T5, T4);
    a.mov_rr(A0, T5);
    a.load_sp(A1, 32);
    a.sub_rr(A1, T4);
    rcall!(RtLabel::Utf8SpaceLen);
    a.test_rr(RET, RET);
    let trim_end_stop = a.jcc(Cond::Eq);
    a.store_sp(32, T4);
    let trim_end_back = a.jmp();
    a.patch_branch(trim_end_back, trim_end_loop as i64);
    let trim_end_end = a.pos();
    a.patch_branch(trim_end_done, trim_end_end as i64);
    a.patch_branch(trim_end_stop, trim_end_end as i64);
    a.load_sp(T5, 8);
    a.load_sp(T3, 24);
    a.add_rr(T5, T3);
    a.load_sp(T4, 32);
    a.sub_rr(T4, T3);
    a.mov_rr(A0, T5);
    a.mov_rr(A1, T4);
    rcall!(RtLabel::StrNew);
    a.add_sp(64);
    a.ret();

    // ---- rt_str_ord(A0=id) -> RET first Unicode code point ----
    l.str_ord = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.push(T2);
    a.push(T3);
    a.push(T5);
    a.push(T6);
    a.mov_rr(RET, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, RET, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, RET, 3);
    a.cmp_imm(T2, 0);
    let empty = a.jcc(Cond::Eq);
    a.patch_branch(empty, l.panic_invalid as i64 - base as i64);
    a.clear_r(A2);
    a.loadzx_byte_indexed(T1, T5, A2);
    a.cmp_imm(T1, 0x80);
    let ascii = a.jcc(Cond::Ult);
    a.mov_rr(T3, T1);
    a.mov_imm32(T4, 0xE0);
    a.and_rr(T3, T4);
    a.cmp_imm(T3, 0xC0);
    let is2 = a.jcc(Cond::Eq);
    a.mov_rr(T3, T1);
    a.mov_imm32(T4, 0xF0);
    a.and_rr(T3, T4);
    a.cmp_imm(T3, 0xE0);
    let is3 = a.jcc(Cond::Eq);
    a.mov_rr(T3, T1);
    a.mov_imm32(T4, 0xF8);
    a.and_rr(T3, T4);
    a.cmp_imm(T3, 0xF0);
    let is4 = a.jcc(Cond::Eq);
    let invalid = a.jmp();
    a.patch_branch(invalid, l.panic_invalid as i64 - base as i64);
    let l_ascii = a.pos();
    a.patch_branch(ascii, l_ascii as i64 - base as i64);
    a.mov_rr(RET, T1);
    let done1 = a.jmp();
    let l_two = a.pos();
    a.patch_branch(is2, l_two as i64 - base as i64);
    a.mov_rr(T3, T1);
    a.mov_imm32(T4, 0x1F);
    a.and_rr(T3, T4);
    a.mov_imm32(T4, 64);
    a.imul_rr(T3, T4);
    a.mov_imm32(A2, 1);
    a.loadzx_byte_indexed(T4, T5, A2);
    a.mov_imm32(T6, 0x3F);
    a.and_rr(T4, T6);
    a.add_rr(T3, T4);
    a.mov_rr(RET, T3);
    let done2 = a.jmp();
    let l_three = a.pos();
    a.patch_branch(is3, l_three as i64 - base as i64);
    a.mov_rr(T3, T1);
    a.mov_imm32(T4, 0x0F);
    a.and_rr(T3, T4);
    a.mov_imm32(T4, 4096);
    a.imul_rr(T3, T4);
    a.mov_imm32(A2, 1);
    a.loadzx_byte_indexed(T4, T5, A2);
    a.mov_imm32(T6, 0x3F);
    a.and_rr(T4, T6);
    a.mov_imm32(T6, 64);
    a.imul_rr(T4, T6);
    a.add_rr(T3, T4);
    a.mov_imm32(A2, 2);
    a.loadzx_byte_indexed(T4, T5, A2);
    a.mov_imm32(T6, 0x3F);
    a.and_rr(T4, T6);
    a.add_rr(T3, T4);
    a.mov_rr(RET, T3);
    let done3 = a.jmp();
    let l_four = a.pos();
    a.patch_branch(is4, l_four as i64 - base as i64);
    a.mov_rr(T3, T1);
    a.mov_imm32(T4, 0x07);
    a.and_rr(T3, T4);
    a.mov_imm32(T4, 262144);
    a.imul_rr(T3, T4);
    a.mov_imm32(A2, 1);
    a.loadzx_byte_indexed(T4, T5, A2);
    a.mov_imm32(T6, 0x3F);
    a.and_rr(T4, T6);
    a.mov_imm32(T6, 4096);
    a.imul_rr(T4, T6);
    a.add_rr(T3, T4);
    a.mov_imm32(A2, 2);
    a.loadzx_byte_indexed(T4, T5, A2);
    a.mov_imm32(T6, 0x3F);
    a.and_rr(T4, T6);
    a.mov_imm32(T6, 64);
    a.imul_rr(T4, T6);
    a.add_rr(T3, T4);
    a.mov_imm32(A2, 3);
    a.loadzx_byte_indexed(T4, T5, A2);
    a.mov_imm32(T6, 0x3F);
    a.and_rr(T4, T6);
    a.add_rr(T3, T4);
    a.mov_rr(RET, T3);
    let done4 = a.jmp();
    let done = a.pos();
    a.patch_branch(done1, done as i64 - base as i64);
    a.patch_branch(done2, done as i64 - base as i64);
    a.patch_branch(done3, done as i64 - base as i64);
    a.patch_branch(done4, done as i64 - base as i64);
    a.pop(T6); a.pop(T5); a.pop(T3); a.pop(T2); a.ret();

    // ---- rt_str_chr(A0=code point) -> RET new string id ----
    l.str_chr = base + a.pos();
    a.mov_rr(A3, A0);
    a.test_rr(A3, A3);
    let neg = a.jcc(Cond::Lt);
    a.patch_branch(neg, l.panic_invalid as i64 - base as i64);
    a.mov_imm64(T0, 0x10FFFF);
    a.cmp_rr(A3, T0);
    let over = a.jcc(Cond::Gt);
    a.patch_branch(over, l.panic_invalid as i64 - base as i64);
    a.sub_sp(16);
    a.cmp_imm(A3, 0x80);
    let one = a.jcc(Cond::Ult);
    a.cmp_imm(A3, 0x800);
    let two = a.jcc(Cond::Ult);
    a.cmp_imm(A3, 0x10000);
    let three = a.jcc(Cond::Ult);
    let four_jmp = a.jmp();
    let one_lbl = a.pos();
    a.patch_branch(one, one_lbl as i64 - base as i64);
    a.store_byte(SP, 0, A3);
    a.mov_imm32(A1, 1);
    let j1 = a.jmp();
    let two_lbl = a.pos();
    a.patch_branch(two, two_lbl as i64 - base as i64);
    a.mov_imm32(T0, 64);
    a.div_s(A3, T0, T4, T5);
    a.mov_imm32(T0, 0xC0);
    a.add_rr(T0, T4);
    a.store_byte(SP, 0, T0);
    a.mov_imm32(T0, 0x80);
    a.add_rr(T0, T5);
    a.store_byte(SP, 1, T0);
    a.mov_imm32(A1, 2);
    let j2 = a.jmp();
    let three_lbl = a.pos();
    a.patch_branch(three, three_lbl as i64 - base as i64);
    a.mov_imm32(T0, 4096);
    a.div_s(A3, T0, T4, T5);
    a.mov_imm32(T0, 0xE0);
    a.add_rr(T0, T4);
    a.store_byte(SP, 0, T0);
    a.mov_imm32(T0, 64);
    a.div_s(T5, T0, T6, T7);
    a.mov_imm32(T0, 0x80);
    a.add_rr(T0, T6);
    a.store_byte(SP, 1, T0);
    a.mov_imm32(T0, 0x80);
    a.add_rr(T0, T7);
    a.store_byte(SP, 2, T0);
    a.mov_imm32(A1, 3);
    let j3 = a.jmp();
    let four_lbl = a.pos();
    a.patch_branch(four_jmp, four_lbl as i64 - base as i64);
    a.mov_imm32(T0, 262144);
    a.div_s(A3, T0, T4, T5);
    a.mov_imm32(T0, 0xF0);
    a.add_rr(T0, T4);
    a.store_byte(SP, 0, T0);
    a.mov_imm32(T0, 4096);
    a.div_s(T5, T0, T6, T7);
    a.mov_imm32(T0, 0x80);
    a.add_rr(T0, T6);
    a.store_byte(SP, 1, T0);
    a.mov_imm32(T0, 64);
    a.div_s(T7, T0, T6, T4);
    a.mov_imm32(T0, 0x80);
    a.add_rr(T0, T6);
    a.store_byte(SP, 2, T0);
    a.mov_imm32(T0, 0x80);
    a.add_rr(T0, T4);
    a.store_byte(SP, 3, T0);
    a.mov_imm32(A1, 4);
    let j4 = a.jmp();
    let done = a.pos();
    a.patch_branch(j1, done as i64 - base as i64);
    a.patch_branch(j2, done as i64 - base as i64);
    a.patch_branch(j3, done as i64 - base as i64);
    a.patch_branch(j4, done as i64 - base as i64);
    a.mov_rr(A0, SP);
    rcall!(RtLabel::StrNew);
    a.add_sp(16);
    a.ret();

    // ---- rt_str_to_int(A0=id) -> RET int ----
    l.str_to_int = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(RET, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, RET, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, RET, 3);
    a.cmp_imm(T2, 0);
    let empty = a.jcc(Cond::Eq);
    a.patch_branch(empty, l.panic_invalid as i64 - base as i64);
    a.clear_r(T3);
    a.clear_r(T4);
    a.clear_r(RET);
    a.loadzx_byte_indexed(T0, T5, T3);
    a.cmp_imm(T0, 45);
    let is_minus = a.jcc(Cond::Eq);
    a.cmp_imm(T0, 43);
    let is_plus = a.jcc(Cond::Eq);
    let no_sign = a.jmp();
    let minus_lbl = a.pos();
    a.patch_branch(is_minus, minus_lbl as i64 - base as i64);
    a.mov_imm32(T4, 1);
    a.mov_imm32(T3, 1);
    let minus_done = a.jmp();
    let plus_lbl = a.pos();
    a.patch_branch(is_plus, plus_lbl as i64 - base as i64);
    a.mov_imm32(T3, 1);
    let plus_done = a.jmp();
    let after_sign = a.pos();
    a.patch_branch(no_sign, after_sign as i64 - base as i64);
    a.patch_branch(minus_done, after_sign as i64 - base as i64);
    a.patch_branch(plus_done, after_sign as i64 - base as i64);
    let parse_loop = a.pos();
    a.cmp_rr(T3, T2);
    let parse_done = a.jcc(Cond::Uge);
    a.loadzx_byte_indexed(T0, T5, T3);
    a.cmp_imm(T0, 48);
    let bad_lo = a.jcc(Cond::Lt);
    a.patch_branch(bad_lo, l.panic_invalid as i64 - base as i64);
    a.cmp_imm(T0, 57);
    let bad_hi = a.jcc(Cond::Gt);
    a.patch_branch(bad_hi, l.panic_invalid as i64 - base as i64);
    a.mov_imm32(T6, 48);
    a.sub_rr(T0, T6);
    a.mov_rr(T1, T0);
    a.mov_imm32(T6, 10);
    let p_mul = a.imul_checked(RET, T6);
    a.patch_branch(p_mul, l.panic_overflow as i64 - base as i64);
    let p_add = a.add_checked(RET, T1);
    a.patch_branch(p_add, l.panic_overflow as i64 - base as i64);
    a.inc_r(T3);
    let back = a.jmp();
    a.patch_branch(back, parse_loop as i64 - base as i64);
    let after_parse = a.pos();
    a.patch_branch(parse_done, after_parse as i64 - base as i64);
    a.test_rr(T4, T4);
    let no_negate = a.jcc(Cond::Eq);
    let p_neg = a.neg_checked(RET);
    a.patch_branch(p_neg, l.panic_overflow as i64 - base as i64);
    let after_neg = a.pos();
    a.patch_branch(no_negate, after_neg as i64 - base as i64);
    a.ret();

    // ---- rt_str_join(A0=list_id, A1=sep_id) -> RET new id ----
    l.str_join = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
    a.sub_sp(48);
    a.mov_rr(T1, A0);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T1, 3);
    a.mov_imm32(T0, 8);
    a.div_s(T2, T0, T3, T4);
    a.test_rr(T3, T3);
    let empty = a.jcc(Cond::Eq);
    a.mov_rr(T1, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, T1, 3);
    a.store_sp(0, T5);
    a.store_sp(8, T3);
    a.store_sp(16, A1);
    a.load_base(T5, T5, 0);
    a.store_sp(24, T5);
    a.mov_imm32(T0, 1);
    a.store_sp(32, T0);
    let join_loop = a.pos();
    a.load_sp(T0, 32);
    a.load_sp(T1, 8);
    a.cmp_rr(T0, T1);
    let join_done = a.jcc(Cond::Uge);
    a.load_sp(T2, 0);
    a.load_sp(T0, 32);
    a.mov_imm32(T3, 8);
    a.imul_rr(T0, T3);
    a.add_rr(T2, T0);
    a.load_base(T4, T2, 0);
    a.store_sp(40, T4);
    a.mov_imm32(A0, 2);
    a.load_sp(A1, 24);
    a.mov_imm32(A2, 2);
    a.load_sp(A3, 16);
    rcall!(RtLabel::Cat);
    a.store_sp(24, RET);
    a.mov_imm32(A0, 2);
    a.load_sp(A1, 24);
    a.mov_imm32(A2, 2);
    a.load_sp(A3, 40);
    rcall!(RtLabel::Cat);
    a.store_sp(24, RET);
    a.load_sp(T0, 32);
    a.mov_imm32(T1, 1);
    a.add_rr(T0, T1);
    a.store_sp(32, T0);
    let join_back = a.jmp();
    a.patch_branch(join_back, join_loop as i64 - base as i64);
    let join_after = a.pos();
    a.patch_branch(join_done, join_after as i64 - base as i64);
    a.load_sp(RET, 24);
    a.add_sp(48);
    a.ret();
    let join_empty = a.pos();
    a.patch_branch(empty, join_empty as i64 - base as i64);
    a.mov_rr(A0, SP);
    a.mov_imm64(A1, 0);
    rcall!(RtLabel::StrNew);
    a.add_sp(48);
    a.ret();

    // ---- rt_str_split(A0=id, A1=sep) -> RET list id ----
    l.str_split = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
    a.sub_sp(64);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    a.mov_rr(T1, A0);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T1, 3);
    a.store_sp(16, T2);
    a.mov_rr(T1, A1);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T1, 3);
    a.store_sp(24, T2);
    a.test_rr(T2, T2);
    let empty_sep = a.jcc(Cond::Eq);
    a.mov_rr(A0, SP);
    a.mov_imm64(A1, 0);
    rcall!(RtLabel::StrNew);
    a.store_sp(40, RET);
    a.clear_r(T0);
    a.store_sp(32, T0);
    let split_loop = a.pos();
    a.load_sp(A0, 0);
    a.load_sp(A1, 32);
    a.load_sp(A2, 16);
    rcall!(RtLabel::BytesSlice);
    a.mov_rr(T1, RET);
    a.store_sp(48, T1);
    a.load_sp(A0, 48);
    a.load_sp(A1, 8);
    rcall!(RtLabel::StrFind);
    a.store_sp(56, RET);
    a.test_rr(RET, RET);
    let no_more = a.jcc(Cond::Lt);
    a.load_sp(A0, 48);
    a.mov_imm64(A1, 0);
    a.load_sp(A2, 56);
    rcall!(RtLabel::BytesSlice);
    a.mov_rr(A1, RET);
    a.load_sp(A0, 40);
    rcall!(RtLabel::ListPush);
    a.load_sp(T0, 32);
    a.load_sp(T1, 56);
    a.add_rr(T0, T1);
    a.load_sp(T1, 24);
    a.add_rr(T0, T1);
    a.store_sp(32, T0);
    let split_back = a.jmp();
    a.patch_branch(split_back, split_loop as i64 - base as i64);
    let split_no_more = a.pos();
    a.patch_branch(no_more, split_no_more as i64 - base as i64);
    a.load_sp(A2, 16);
    a.load_sp(T0, 32);
    a.sub_rr(A2, T0);
    a.load_sp(A0, 48);
    a.mov_imm64(A1, 0);
    rcall!(RtLabel::BytesSlice);
    a.mov_rr(A1, RET);
    a.load_sp(A0, 40);
    rcall!(RtLabel::ListPush);
    a.load_sp(RET, 40);
    a.add_sp(64);
    a.ret();
    let split_empty_sep_pos = a.pos();
    a.patch_branch(empty_sep, split_empty_sep_pos as i64);
    a.load_sp(A0, 0);
    rcall!(RtLabel::StrChars);
    a.add_sp(64);
    a.ret();

    // ---- rt_str_chars(A0=id) -> RET 字符串列表 id ----
    l.str_chars = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(64);
    a.store_sp(0, A0);
    a.mov_rr(A0, SP);
    a.mov_imm64(A1, 0);
    rcall!(RtLabel::StrNew);
    a.store_sp(8, RET);
    a.load_sp(T1, 0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T4, T0, T1, 3);
    a.store_sp(16, T4);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T1, 3);
    a.store_sp(24, T2);
    a.clear_r(T3);
    a.store_sp(32, T3);
    let chars_loop = a.pos();
    a.load_sp(T3, 32);
    a.load_sp(T2, 24);
    a.cmp_rr(T3, T2);
    let chars_done = a.jcc(Cond::Uge);
    a.load_sp(T4, 16);
    a.mov_rr(T5, T4);
    a.add_rr(T5, T3);
    a.load_u8(T6, T5, 0);
    a.mov_imm32(T7, 1);
    a.cmp_imm(T6, 0x80);
    let chars_ge2 = a.jcc(Cond::Uge);
    let chars_step1 = a.jmp();
    let chars_ge2_pos = a.pos();
    a.patch_branch(chars_ge2, chars_ge2_pos as i64);
    a.mov_imm32(T7, 2);
    a.cmp_imm(T6, 0xE0);
    let chars_ge3 = a.jcc(Cond::Uge);
    let chars_step2 = a.jmp();
    let chars_ge3_pos = a.pos();
    a.patch_branch(chars_ge3, chars_ge3_pos as i64);
    a.mov_imm32(T7, 3);
    a.cmp_imm(T6, 0xF0);
    let chars_ge4 = a.jcc(Cond::Uge);
    let chars_step3 = a.jmp();
    let chars_ge4_pos = a.pos();
    a.patch_branch(chars_ge4, chars_ge4_pos as i64);
    a.mov_imm32(T7, 4);
    let chars_step_ready = a.pos();
    a.patch_branch(chars_step1, chars_step_ready as i64);
    a.patch_branch(chars_step2, chars_step_ready as i64);
    a.patch_branch(chars_step3, chars_step_ready as i64);
    a.store_sp(40, T7);
    a.load_sp(A0, 0);
    a.load_sp(A1, 32);
    a.mov_rr(A2, A1);
    a.add_rr(A2, T7);
    rcall!(RtLabel::BytesSlice);
    a.mov_rr(A1, RET);
    a.load_sp(A0, 8);
    rcall!(RtLabel::ListPush);
    a.load_sp(T3, 32);
    a.load_sp(T7, 40);
    a.add_rr(T3, T7);
    a.store_sp(32, T3);
    let chars_back = a.jmp();
    a.patch_branch(chars_back, chars_loop as i64);
    let chars_end = a.pos();
    a.patch_branch(chars_done, chars_end as i64);
    a.load_sp(RET, 8);
    a.add_sp(64);
    a.ret();

    // ---- option/result pair helpers ----
    l.opt_make = base + a.pos();
    a.sub_sp(16);
    a.store_base(SP, 0, A0);
    a.store_base(SP, 8, A1);
    a.mov_rr(A0, SP);
    a.mov_imm64(A1, 16);
    rcall!(RtLabel::StrNew);
    a.add_sp(16);
    a.ret();

    l.opt_tag = base + a.pos();
    a.mov_rr(RET, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, RET, 3);
    a.load_base(RET, T5, 0);
    a.ret();

    l.opt_value = base + a.pos();
    a.mov_rr(RET, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, RET, 3);
    a.load_base(RET, T5, 8);
    a.ret();

    // ---- rt_str_slice(A0=id, A1=start, A2=end) -> RET new string id ----
    l.str_slice = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(RET, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, RET, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, RET, 3);
    a.test_rr(A1, A1);
    let start_ok = a.jcc(Cond::Ge);
    a.clear_r(A1);
    let after_start = a.pos();
    a.patch_branch(start_ok, after_start as i64 - base as i64);
    a.test_rr(A2, A2);
    let end_positive = a.jcc(Cond::Ge);
    a.clear_r(A2);
    let after_end_negative = a.pos();
    a.patch_branch(end_positive, after_end_negative as i64 - base as i64);
    a.cmp_rr(A2, T2);
    let end_ok = a.jcc(Cond::Ule);
    a.mov_rr(A2, T2);
    let after_end = a.pos();
    a.patch_branch(end_ok, after_end as i64 - base as i64);
    a.cmp_rr(A1, A2);
    let order_ok = a.jcc(Cond::Ule);
    a.mov_rr(A1, A2);
    let after_order = a.pos();
    a.patch_branch(order_ok, after_order as i64 - base as i64);
    a.clear_r(T3);
    a.clear_r(A3);
    a.mov_rr(T4, T2);
    a.clear_r(T6);
    a.clear_r(T7);
    let loop_pos = a.pos();
    a.cmp_rr(T6, A1);
    let not_start = a.jcc(Cond::Ne);
    a.mov_rr(T3, T7);
    a.mov_imm32(A3, 1);
    let after_start_set = a.pos();
    a.patch_branch(not_start, after_start_set as i64 - base as i64);
    a.cmp_rr(T6, A2);
    let at_end = a.jcc(Cond::Eq);
    a.cmp_rr(T7, T2);
    let loop_done = a.jcc(Cond::Uge);
    a.loadzx_byte_indexed(T0, T5, T7);
    a.mov_imm32(T1, 1);
    a.cmp_imm(T0, 0xC0);
    let ge2 = a.jcc(Cond::Ge);
    let jstep1 = a.jmp();
    let l2 = a.pos();
    a.patch_branch(ge2, l2 as i64 - base as i64);
    a.mov_imm32(T1, 2);
    a.cmp_imm(T0, 0xE0);
    let ge3 = a.jcc(Cond::Ge);
    let jstep2 = a.jmp();
    let l3 = a.pos();
    a.patch_branch(ge3, l3 as i64 - base as i64);
    a.mov_imm32(T1, 3);
    a.cmp_imm(T0, 0xF0);
    let ge4 = a.jcc(Cond::Ge);
    let jstep3 = a.jmp();
    let l4 = a.pos();
    a.patch_branch(ge4, l4 as i64 - base as i64);
    a.mov_imm32(T1, 4);
    let step_done = a.pos();
    a.patch_branch(jstep1, step_done as i64 - base as i64);
    a.patch_branch(jstep2, step_done as i64 - base as i64);
    a.patch_branch(jstep3, step_done as i64 - base as i64);
    a.add_rr(T7, T1);
    a.inc_r(T6);
    let back = a.jmp();
    a.patch_branch(back, loop_pos as i64 - base as i64);
    let l_at_end = a.pos();
    a.patch_branch(at_end, l_at_end as i64 - base as i64);
    a.mov_rr(T4, T7);
    let jdone1 = a.jmp();
    let l_loop_done = a.pos();
    a.patch_branch(loop_done, l_loop_done as i64 - base as i64);
    a.test_rr(A3, A3);
    let loop_start_seen = a.jcc(Cond::Ne);
    a.mov_rr(T3, T7);
    let loop_start_checked = a.pos();
    a.patch_branch(loop_start_seen, loop_start_checked as i64);
    a.mov_rr(T4, T7);
    let jdone2 = a.jmp();
    let done = a.pos();
    a.patch_branch(jdone1, done as i64 - base as i64);
    a.patch_branch(jdone2, done as i64 - base as i64);
    a.cmp_rr(T3, T4);
    let len_ok = a.jcc(Cond::Ule);
    a.mov_rr(T4, T3);
    let after_len = a.pos();
    a.patch_branch(len_ok, after_len as i64 - base as i64);
    a.mov_rr(A0, T5);
    a.add_rr(A0, T3);
    a.mov_rr(A1, T4);
    a.sub_rr(A1, T3);
    rcall!(RtLabel::StrNew);
    a.ret();

    // ---- rt_str_case(A0=id, A1=upper?) -> RET new string id ----
    l.str_case = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A1);
    a.mov_rr(RET, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, RET, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, RET, 3);
    a.mov_rr(A0, T5);
    a.mov_rr(A1, T2);
    rcall!(RtLabel::StrNew);
    a.mov_rr(T6, RET);
    a.mov_rr(RET, T6);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, RET, 3);
    a.clear_r(T3);
    let case_loop = a.pos();
    a.cmp_rr(T3, T2);
    let case_done = a.jcc(Cond::Uge);
    a.loadzx_byte_indexed(T0, T5, T3);
    a.test_rr(T7, T7);
    let lower_path = a.jcc(Cond::Eq);
    a.cmp_imm(T0, 97);
    let skip_a = a.jcc(Cond::Lt);
    a.cmp_imm(T0, 122);
    let skip_b = a.jcc(Cond::Gt);
    a.mov_imm32(T4, 32);
    a.sub_rr(T0, T4);
    let after_upper = a.pos();
    a.patch_branch(skip_a, after_upper as i64 - base as i64);
    a.patch_branch(skip_b, after_upper as i64 - base as i64);
    let to_store = a.jmp();
    let l_lower = a.pos();
    a.patch_branch(lower_path, l_lower as i64 - base as i64);
    a.cmp_imm(T0, 65);
    let skip_c = a.jcc(Cond::Lt);
    a.cmp_imm(T0, 90);
    let skip_d = a.jcc(Cond::Gt);
    a.mov_imm32(T4, 32);
    a.add_rr(T0, T4);
    let after_lower = a.pos();
    a.patch_branch(skip_c, after_lower as i64 - base as i64);
    a.patch_branch(skip_d, after_lower as i64 - base as i64);
    let l_store = a.pos();
    a.patch_branch(to_store, l_store as i64 - base as i64);
    a.mov_rr(T4, T5);
    a.add_rr(T4, T3);
    a.store_byte(T4, 0, T0);
    a.inc_r(T3);
    let back = a.jmp();
    a.patch_branch(back, case_loop as i64 - base as i64);
    let l_done = a.pos();
    a.patch_branch(case_done, l_done as i64 - base as i64);
    a.mov_rr(RET, T6);
    a.ret();

    // ---- rt_bytes_len(A0=id) -> RET byte length ----
    l.bytes_len = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T1, A0);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(RET, T0, T1, 3);
    a.ret();

    // ---- rt_bytes_display(A0=id) -> RET "<bytes:n>" 字符串 id ----
    l.bytes_display = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(32);
    rcall!(RtLabel::BytesLen);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::I64ToStr);
    a.store_sp(8, RET);
    a.mov_imm32(A0, 2);
    a.mov_imm64(A1, STR_BYTES_PREFIX as u64);
    a.mov_imm32(A2, 2);
    a.load_sp(A3, 8);
    rcall!(RtLabel::Cat);
    a.store_sp(8, RET);
    a.mov_imm32(A0, 2);
    a.load_sp(A1, 8);
    a.mov_imm32(A2, 2);
    a.mov_imm64(A3, STR_GT as u64);
    rcall!(RtLabel::Cat);
    a.add_sp(32);
    a.ret();

    // ---- rt_bytes_to_str(A0=id) -> RET 合法 UTF-8 字符串 id（非法字节替换） ----
    l.bytes_to_str = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(80);
    a.store_sp(0, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, A0, 3);
    a.store_sp(8, T5);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, A0, 3);
    a.store_sp(16, T2);
    a.mov_rr(T0, T2);
    a.mov_imm32(T1, 3);
    a.imul_rr(T0, T1);
    a.cmp_imm(T0, 32768);
    let bts_cap = a.jcc(Cond::Gt);
    a.patch_branch(bts_cap, l.panic_arena_cap as i64 - base as i64);
    a.clear_r(T0);
    a.store_sp(24, T0);
    a.store_sp(32, T0);
    let mut bts_valid_jumps: Vec<usize> = Vec::new();
    let mut bts_invalid_jumps: Vec<usize> = Vec::new();

    let bts_loop = a.pos();
    a.load_sp(T3, 24);
    a.load_sp(T4, 16);
    a.cmp_rr(T3, T4);
    let bts_done = a.jcc(Cond::Uge);
    a.load_sp(T5, 8);
    a.add_rr(T5, T3);
    a.load_u8(T0, T5, 0);
    a.store_sp(40, T0);
    a.cmp_imm(T0, 0x80);
    let bts_ascii = a.jcc(Cond::Ult);
    a.cmp_imm(T0, 0xC2);
    let bts_at_least_c2 = a.jcc(Cond::Uge);
    a.mov_imm32(A2, 1);
    bts_invalid_jumps.push(a.jmp());
    let bts_c2_pos = a.pos();
    a.patch_branch(bts_at_least_c2, bts_c2_pos as i64);
    a.cmp_imm(T0, 0xE0);
    let bts_two = a.jcc(Cond::Ult);
    a.cmp_imm(T0, 0xF0);
    let bts_three = a.jcc(Cond::Ult);
    a.cmp_imm(T0, 0xF5);
    let bts_four = a.jcc(Cond::Ult);
    a.mov_imm32(A2, 1);
    bts_invalid_jumps.push(a.jmp());

    let bts_ascii_pos = a.pos();
    a.patch_branch(bts_ascii, bts_ascii_pos as i64);
    a.mov_imm32(A2, 1);
    bts_valid_jumps.push(a.jmp());

    let bts_two_pos = a.pos();
    a.patch_branch(bts_two, bts_two_pos as i64);
    a.load_sp(T3, 24);
    a.mov_rr(T4, T3);
    a.inc_r(T4);
    a.load_sp(T5, 16);
    a.cmp_rr(T4, T5);
    let bts_two_missing = a.jcc(Cond::Uge);
    a.load_sp(T5, 8);
    a.add_rr(T5, T4);
    a.load_u8(T6, T5, 0);
    a.mov_rr(T0, T6);
    a.mov_imm32(T1, 0xC0);
    a.and_rr(T0, T1);
    a.cmp_imm(T0, 0x80);
    let bts_two_bad = a.jcc(Cond::Ne);
    a.mov_imm32(A2, 2);
    bts_valid_jumps.push(a.jmp());
    let bts_two_bad_pos = a.pos();
    a.patch_branch(bts_two_missing, bts_two_bad_pos as i64);
    a.patch_branch(bts_two_bad, bts_two_bad_pos as i64);
    a.mov_imm32(A2, 1);
    bts_invalid_jumps.push(a.jmp());

    let bts_three_pos = a.pos();
    a.patch_branch(bts_three, bts_three_pos as i64);
    a.load_sp(T3, 24);
    a.mov_rr(T4, T3);
    a.inc_r(T4);
    a.load_sp(T5, 16);
    a.cmp_rr(T4, T5);
    let bts_three_missing = a.jcc(Cond::Uge);
    a.load_sp(T5, 8);
    a.add_rr(T5, T4);
    a.load_u8(T6, T5, 0);
    a.mov_rr(T0, T6);
    a.mov_imm32(T1, 0xC0);
    a.and_rr(T0, T1);
    a.cmp_imm(T0, 0x80);
    let bts_three_b1_bad = a.jcc(Cond::Ne);
    a.load_sp(T7, 40);
    a.cmp_imm(T7, 0xE0);
    let bts_three_not_e0 = a.jcc(Cond::Ne);
    a.cmp_imm(T6, 0xA0);
    let bts_three_e0_bad = a.jcc(Cond::Lt);
    let bts_three_e0_done = a.pos();
    a.patch_branch(bts_three_not_e0, bts_three_e0_done as i64);
    a.load_sp(T7, 40);
    a.cmp_imm(T7, 0xED);
    let bts_three_not_ed = a.jcc(Cond::Ne);
    a.cmp_imm(T6, 0x9F);
    let bts_three_ed_bad = a.jcc(Cond::Gt);
    let bts_three_b1_ok = a.pos();
    a.patch_branch(bts_three_not_ed, bts_three_b1_ok as i64);
    a.mov_rr(T4, T3);
    a.mov_imm32(T0, 2);
    a.add_rr(T4, T0);
    a.load_sp(T5, 16);
    a.cmp_rr(T4, T5);
    let bts_three_b2_missing = a.jcc(Cond::Uge);
    a.load_sp(T5, 8);
    a.add_rr(T5, T4);
    a.load_u8(T6, T5, 0);
    a.mov_rr(T0, T6);
    a.mov_imm32(T1, 0xC0);
    a.and_rr(T0, T1);
    a.cmp_imm(T0, 0x80);
    let bts_three_b2_bad = a.jcc(Cond::Ne);
    a.mov_imm32(A2, 3);
    bts_valid_jumps.push(a.jmp());
    let bts_three_fail1_pos = a.pos();
    a.patch_branch(bts_three_missing, bts_three_fail1_pos as i64);
    a.patch_branch(bts_three_b1_bad, bts_three_fail1_pos as i64);
    a.patch_branch(bts_three_e0_bad, bts_three_fail1_pos as i64);
    a.patch_branch(bts_three_ed_bad, bts_three_fail1_pos as i64);
    a.mov_imm32(A2, 1);
    bts_invalid_jumps.push(a.jmp());
    let bts_three_fail2_pos = a.pos();
    a.patch_branch(bts_three_b2_missing, bts_three_fail2_pos as i64);
    a.patch_branch(bts_three_b2_bad, bts_three_fail2_pos as i64);
    a.mov_imm32(A2, 2);
    bts_invalid_jumps.push(a.jmp());

    let bts_four_pos = a.pos();
    a.patch_branch(bts_four, bts_four_pos as i64);
    a.load_sp(T3, 24);
    a.mov_rr(T4, T3);
    a.inc_r(T4);
    a.load_sp(T5, 16);
    a.cmp_rr(T4, T5);
    let bts_four_missing = a.jcc(Cond::Uge);
    a.load_sp(T5, 8);
    a.add_rr(T5, T4);
    a.load_u8(T6, T5, 0);
    a.mov_rr(T0, T6);
    a.mov_imm32(T1, 0xC0);
    a.and_rr(T0, T1);
    a.cmp_imm(T0, 0x80);
    let bts_four_b1_bad = a.jcc(Cond::Ne);
    a.load_sp(T7, 40);
    a.cmp_imm(T7, 0xF0);
    let bts_four_not_f0 = a.jcc(Cond::Ne);
    a.cmp_imm(T6, 0x90);
    let bts_four_f0_bad = a.jcc(Cond::Lt);
    let bts_four_f0_done = a.pos();
    a.patch_branch(bts_four_not_f0, bts_four_f0_done as i64);
    a.load_sp(T7, 40);
    a.cmp_imm(T7, 0xF4);
    let bts_four_not_f4 = a.jcc(Cond::Ne);
    a.cmp_imm(T6, 0x8F);
    let bts_four_f4_bad = a.jcc(Cond::Gt);
    let bts_four_b1_ok = a.pos();
    a.patch_branch(bts_four_not_f4, bts_four_b1_ok as i64);
    a.mov_rr(T4, T3);
    a.mov_imm32(T0, 2);
    a.add_rr(T4, T0);
    a.load_sp(T5, 16);
    a.cmp_rr(T4, T5);
    let bts_four_b2_missing = a.jcc(Cond::Uge);
    a.load_sp(T5, 8);
    a.add_rr(T5, T4);
    a.load_u8(T6, T5, 0);
    a.mov_rr(T0, T6);
    a.mov_imm32(T1, 0xC0);
    a.and_rr(T0, T1);
    a.cmp_imm(T0, 0x80);
    let bts_four_b2_bad = a.jcc(Cond::Ne);
    a.mov_rr(T4, T3);
    a.mov_imm32(T0, 3);
    a.add_rr(T4, T0);
    a.load_sp(T5, 16);
    a.cmp_rr(T4, T5);
    let bts_four_b3_missing = a.jcc(Cond::Uge);
    a.load_sp(T5, 8);
    a.add_rr(T5, T4);
    a.load_u8(T6, T5, 0);
    a.mov_rr(T0, T6);
    a.mov_imm32(T1, 0xC0);
    a.and_rr(T0, T1);
    a.cmp_imm(T0, 0x80);
    let bts_four_b3_bad = a.jcc(Cond::Ne);
    a.mov_imm32(A2, 4);
    bts_valid_jumps.push(a.jmp());
    let bts_four_fail1_pos = a.pos();
    a.patch_branch(bts_four_missing, bts_four_fail1_pos as i64);
    a.patch_branch(bts_four_b1_bad, bts_four_fail1_pos as i64);
    a.patch_branch(bts_four_f0_bad, bts_four_fail1_pos as i64);
    a.patch_branch(bts_four_f4_bad, bts_four_fail1_pos as i64);
    a.mov_imm32(A2, 1);
    bts_invalid_jumps.push(a.jmp());
    let bts_four_fail2_pos = a.pos();
    a.patch_branch(bts_four_b2_missing, bts_four_fail2_pos as i64);
    a.patch_branch(bts_four_b2_bad, bts_four_fail2_pos as i64);
    a.mov_imm32(A2, 2);
    bts_invalid_jumps.push(a.jmp());
    let bts_four_fail3_pos = a.pos();
    a.patch_branch(bts_four_b3_missing, bts_four_fail3_pos as i64);
    a.patch_branch(bts_four_b3_bad, bts_four_fail3_pos as i64);
    a.mov_imm32(A2, 3);
    bts_invalid_jumps.push(a.jmp());

    let bts_valid_pos = a.pos();
    for p in bts_valid_jumps {
        a.patch_branch(p, bts_valid_pos as i64);
    }
    a.mov_rr(T7, A2);
    a.load_sp(T3, 24);
    a.load_sp(T4, 8);
    a.add_rr(T4, T3);
    a.load_sp(T5, 32);
    lea_data(&mut a, base, img, T6, rt.file_buf_off);
    a.add_rr(T6, T5);
    let bts_copy_loop = a.pos();
    a.test_rr(T7, T7);
    let bts_copy_done = a.jcc(Cond::Eq);
    a.load_u8(T0, T4, 0);
    a.store_byte(T6, 0, T0);
    a.inc_r(T4);
    a.inc_r(T6);
    a.dec_r(T7);
    let bts_copy_back = a.jmp();
    a.patch_branch(bts_copy_back, bts_copy_loop as i64);
    let bts_copy_done_pos = a.pos();
    a.patch_branch(bts_copy_done, bts_copy_done_pos as i64);
    a.load_sp(T3, 24);
    a.add_rr(T3, A2);
    a.store_sp(24, T3);
    a.load_sp(T5, 32);
    a.add_rr(T5, A2);
    a.store_sp(32, T5);
    let bts_valid_back = a.jmp();
    a.patch_branch(bts_valid_back, bts_loop as i64);

    let bts_invalid_pos = a.pos();
    for p in bts_invalid_jumps {
        a.patch_branch(p, bts_invalid_pos as i64);
    }
    a.load_sp(T4, 32);
    lea_data(&mut a, base, img, T5, rt.file_buf_off);
    a.add_rr(T5, T4);
    a.mov_imm32(T0, 0xEF);
    a.store_byte(T5, 0, T0);
    a.mov_imm32(T0, 0xBF);
    a.store_byte(T5, 1, T0);
    a.mov_imm32(T0, 0xBD);
    a.store_byte(T5, 2, T0);
    a.mov_imm32(T0, 3);
    a.add_rr(T4, T0);
    a.store_sp(32, T4);
    a.load_sp(T3, 24);
    a.add_rr(T3, A2);
    a.store_sp(24, T3);
    let bts_invalid_back = a.jmp();
    a.patch_branch(bts_invalid_back, bts_loop as i64);

    let bts_done_pos = a.pos();
    a.patch_branch(bts_done, bts_done_pos as i64);
    lea_data(&mut a, base, img, A0, rt.file_buf_off);
    a.load_sp(A1, 32);
    rcall!(RtLabel::StrNew);
    a.add_sp(80);
    a.ret();

    // ---- rt_bytes_get(A0=id, A1=index) -> RET byte ----
    l.bytes_get = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T1, A0);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T1, 3);
    a.cmp_rr(A1, T2);
    let oob = a.jcc(Cond::Uge);
    a.patch_branch(oob, l.panic_invalid as i64 - base as i64);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, T1, 3);
    a.loadzx_byte_indexed(RET, T5, A1);
    a.ret();

    // ---- rt_bytes_slice(A0=id, A1=start, A2=end) -> RET new id ----
    l.bytes_slice = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T1, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, T1, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T1, 3);
    a.test_rr(A1, A1);
    let start_ok = a.jcc(Cond::Ge);
    a.clear_r(A1);
    let after_start = a.pos();
    a.patch_branch(start_ok, after_start as i64 - base as i64);
    a.cmp_rr(A2, T2);
    let end_ok = a.jcc(Cond::Ule);
    a.mov_rr(A2, T2);
    let after_end = a.pos();
    a.patch_branch(end_ok, after_end as i64 - base as i64);
    a.cmp_rr(A1, A2);
    let order_ok = a.jcc(Cond::Ule);
    a.mov_rr(A1, A2);
    let after_order = a.pos();
    a.patch_branch(order_ok, after_order as i64 - base as i64);
    a.mov_rr(A0, T5);
    a.add_rr(A0, A1);
    a.mov_rr(T3, A2);
    a.sub_rr(T3, A1);
    a.mov_rr(A1, T3);
    rcall!(RtLabel::StrNew);
    a.ret();

    // ---- rt_bytes_set(A0=id, A1=index, A2=value) -> RET 0 ----
    l.bytes_set = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T1, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, T1, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T1, 3);
    a.test_rr(A1, A1);
    let neg = a.jcc(Cond::Lt);
    a.patch_branch(neg, l.panic_invalid as i64 - base as i64);
    a.cmp_rr(A1, T2);
    let oob = a.jcc(Cond::Uge);
    a.patch_branch(oob, l.panic_invalid as i64 - base as i64);
    a.test_rr(A2, A2);
    let vneg = a.jcc(Cond::Lt);
    a.patch_branch(vneg, l.panic_invalid as i64 - base as i64);
    a.cmp_imm(A2, 255);
    let vhi = a.jcc(Cond::Gt);
    a.patch_branch(vhi, l.panic_invalid as i64 - base as i64);
    a.mov_rr(T0, T5);
    a.add_rr(T0, A1);
    a.store_byte(T0, 0, A2);
    a.mov_imm32(RET, 0);
    a.ret();

    // ---- rt_bytes_push(A0=id, A1=value) -> RET 0 ----
    l.bytes_push = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    a.mov_rr(T8, A1);
    a.test_rr(T8, T8);
    let vneg = a.jcc(Cond::Lt);
    a.patch_branch(vneg, l.panic_invalid as i64 - base as i64);
    a.cmp_imm(T8, 255);
    let vhi = a.jcc(Cond::Gt);
    a.patch_branch(vhi, l.panic_invalid as i64 - base as i64);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, T7, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T7, 3);
    lea_data(&mut a, base, img, T0, rt.str_caps_off);
    a.load_indexed(T3, T0, T7, 3);
    // 容量足够时原地追加，避免整块复制带来的 O(n^2) 开销。
    a.cmp_rr(T2, T3);
    let bp_grow = a.jcc(Cond::Uge);
    a.mov_rr(T0, T5);
    a.add_rr(T0, T2);
    a.store_byte(T0, 0, T8);
    a.mov_imm32(T0, 1);
    a.add_rr(T2, T0);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.store_indexed(T0, T7, 3, T2);
    a.mov_imm32(RET, 0);
    a.ret();
    let bp_grow_pos = a.pos();
    a.patch_branch(bp_grow, bp_grow_pos as i64);
    // 容量不足：按 2 倍扩容并复制旧内容。
    a.add_rr(T3, T3);
    a.mov_rr(T0, T2);
    a.mov_imm32(T4, 1);
    a.add_rr(T0, T4);
    a.cmp_rr(T3, T0);
    let bp_cap_ge = a.jcc(Cond::Uge);
    a.mov_rr(T3, T0);
    let bp_cap_ge_pos = a.pos();
    a.patch_branch(bp_cap_ge, bp_cap_ge_pos as i64);
    a.cmp_imm(T3, 16);
    let bp_cap_ok = a.jcc(Cond::Ge);
    a.mov_imm32(T3, 16);
    let bp_cap_pos = a.pos();
    a.patch_branch(bp_cap_ok, bp_cap_pos as i64);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(T0, T1, OFF_USED as i32);
    a.mov_rr(T4, T0);
    a.add_rr(T4, T3);
    a.load_base(T6, T1, OFF_ARENA_CAP as i32);
    a.cmp_rr(T4, T6);
    let bp_over = a.jcc(Cond::Ugt);
    a.patch_branch(bp_over, l.panic_arena_cap as i64 - base as i64);
    a.store_base(T1, OFF_USED as i32, T4);
    lea_data(&mut a, base, img, T6, rt.arena_off);
    a.load_base(T6, T6, 0);
    a.add_rr(T6, T0);
    a.copy_bytes(T6, T5, T2);
    a.mov_rr(T0, T6);
    a.add_rr(T0, T2);
    a.store_byte(T0, 0, T8);
    a.mov_imm32(T0, 1);
    a.add_rr(T2, T0);
    lea_data(&mut a, base, img, T0, rt.str_caps_off);
    a.store_indexed(T0, T7, 3, T3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.store_indexed(T0, T7, 3, T2);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.store_indexed(T0, T7, 3, T6);
    a.mov_imm32(RET, 0);
    a.ret();

    // ---- rt_list_len(A0=id) -> RET element count ----
    l.list_len = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T1, A0);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T1, 3);
    a.mov_imm32(T0, 8);
    a.div_s(T2, T0, RET, T3);
    a.ret();

    // ---- rt_list_concat(A0=list1, A1=list2) -> RET=new list ----
    l.list_concat = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
    a.sub_sp(64);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, A0, 3);
    a.store_sp(16, T5);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, A0, 3);
    a.mov_rr(A0, T5);
    a.mov_rr(A1, T2);
    rcall!(RtLabel::StrNew);
    a.store_sp(32, RET);
    a.load_sp(A0, 8);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, A0, 3);
    a.store_sp(48, T5);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, A0, 3);
    a.store_sp(40, T2);
    a.clear_r(T0);
    a.store_sp(56, T0);
    let lcat_loop = a.pos();
    a.load_sp(T3, 56);
    a.load_sp(T4, 40);
    a.cmp_rr(T3, T4);
    let lcat_done = a.jcc(Cond::Uge);
    a.load_sp(T5, 48);
    a.add_rr(T5, T3);
    a.load_base(A1, T5, 0);
    a.load_sp(A0, 32);
    rcall!(RtLabel::ListPush);
    a.load_sp(T3, 56);
    a.mov_imm32(T0, 8);
    a.add_rr(T3, T0);
    a.store_sp(56, T3);
    let lcat_back = a.jmp();
    a.patch_branch(lcat_back, lcat_loop as i64);
    let lcat_done_pos = a.pos();
    a.patch_branch(lcat_done, lcat_done_pos as i64);
    a.load_sp(RET, 32);
    a.add_sp(64);
    a.ret();

    // ---- rt_list_display(A0=list_id, A1=kind) -> RET 字符串 id ----
    l.list_display = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(48);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    rcall!(RtLabel::ListLen);
    a.store_sp(16, RET);
    a.clear_r(T0);
    a.store_sp(24, T0);
    a.mov_imm64(T0, STR_LBRACKET as u64);
    a.store_sp(32, T0);
    let list_display_loop = a.pos();
    a.load_sp(T3, 24);
    a.load_sp(T4, 16);
    a.cmp_rr(T3, T4);
    let list_display_done = a.jcc(Cond::Uge);
    a.test_rr(T3, T3);
    let list_display_first = a.jcc(Cond::Eq);
    a.mov_imm32(A0, 2);
    a.load_sp(A1, 32);
    a.mov_imm32(A2, 2);
    a.mov_imm64(A3, STR_COMMA_SPACE as u64);
    rcall!(RtLabel::Cat);
    a.store_sp(32, RET);
    let list_display_sep_done = a.pos();
    a.patch_branch(list_display_first, list_display_sep_done as i64);
    a.load_sp(A0, 0);
    a.load_sp(A1, 24);
    rcall!(RtLabel::ListGet);
    a.store_sp(40, RET);
    a.load_sp(T3, 8);
    a.cmp_imm(T3, 5);
    let list_display_not_int = a.jcc(Cond::Ne);
    a.load_sp(A0, 40);
    rcall!(RtLabel::I64ToStr);
    a.store_sp(40, RET);
    let list_display_item_int_ready = a.jmp();
    let list_display_not_int_pos = a.pos();
    a.patch_branch(list_display_not_int, list_display_not_int_pos as i64);
    a.load_sp(T3, 8);
    a.cmp_imm(T3, 7);
    let list_display_not_bytes = a.jcc(Cond::Ne);
    a.load_sp(A0, 40);
    rcall!(RtLabel::BytesDisplay);
    a.store_sp(40, RET);
    let list_display_item_ready = a.jmp();
    let list_display_item_ready_pos = a.pos();
    a.patch_branch(list_display_item_int_ready, list_display_item_ready_pos as i64);
    a.patch_branch(list_display_item_ready, list_display_item_ready_pos as i64);
    a.patch_branch(list_display_not_bytes, list_display_item_ready_pos as i64);
    a.mov_imm32(A0, 2);
    a.load_sp(A1, 32);
    a.mov_imm32(A2, 2);
    a.load_sp(A3, 40);
    rcall!(RtLabel::Cat);
    a.store_sp(32, RET);
    a.load_sp(T3, 24);
    a.inc_r(T3);
    a.store_sp(24, T3);
    let list_display_back = a.jmp();
    a.patch_branch(list_display_back, list_display_loop as i64);
    let list_display_done_pos = a.pos();
    a.patch_branch(list_display_done, list_display_done_pos as i64);
    a.mov_imm32(A0, 2);
    a.load_sp(A1, 32);
    a.mov_imm32(A2, 2);
    a.mov_imm64(A3, STR_RBRACKET as u64);
    rcall!(RtLabel::Cat);
    a.add_sp(48);
    a.ret();

    // ---- rt_map_display(A0=map_id, A1=value_kind) -> RET 字符串 id ----
    l.map_display = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(112);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    rcall!(RtLabel::MapKeys);
    a.store_sp(16, RET);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::ListLen);
    a.store_sp(24, RET);
    a.clear_r(T0);
    a.store_sp(32, T0);
    a.mov_imm64(T0, STR_LBRACE as u64);
    a.store_sp(40, T0);
    let map_display_loop = a.pos();
    a.load_sp(T3, 32);
    a.load_sp(T4, 24);
    a.cmp_rr(T3, T4);
    let map_display_done = a.jcc(Cond::Uge);
    a.test_rr(T3, T3);
    let map_display_first = a.jcc(Cond::Eq);
    a.mov_imm32(A0, 2);
    a.load_sp(A1, 40);
    a.mov_imm32(A2, 2);
    a.mov_imm64(A3, STR_COMMA_SPACE as u64);
    rcall!(RtLabel::Cat);
    a.store_sp(40, RET);
    let map_display_sep_done = a.pos();
    a.patch_branch(map_display_first, map_display_sep_done as i64);
    a.load_sp(A0, 16);
    a.load_sp(A1, 32);
    rcall!(RtLabel::ListGet);
    a.store_sp(48, RET);
    a.load_sp(A0, 0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, A0, 3);
    a.store_sp(96, T5);
    a.load_base(T3, T5, 0);
    a.store_sp(56, T3);
    a.clear_r(T3);
    a.store_sp(64, T3);
    let map_search_loop = a.pos();
    a.load_sp(T3, 64);
    a.load_sp(T4, 56);
    a.cmp_rr(T3, T4);
    let map_search_not_found = a.jcc(Cond::Uge);
    a.load_sp(T5, 96);
    a.mov_imm32(T0, 16);
    a.add_rr(T5, T0);
    a.load_sp(T3, 64);
    a.mov_imm32(T0, 24);
    a.imul_rr(T3, T0);
    a.add_rr(T5, T3);
    a.store_sp(88, T5);
    a.load_base(T3, T5, 0);
    a.load_base(T4, T5, 8);
    a.cmp_imm(T3, 1);
    let map_key_is_str = a.jcc(Cond::Eq);
    a.cmp_imm(T3, 0);
    let map_key_is_int = a.jcc(Cond::Eq);
    a.mov_imm32(A0, 1);
    a.mov_rr(A1, T4);
    rcall!(RtLabel::ToStr);
    a.store_sp(80, RET);
    let map_key_done_bool = a.jmp();
    let map_key_int_pos = a.pos();
    a.patch_branch(map_key_is_int, map_key_int_pos as i64);
    a.mov_rr(A0, T4);
    rcall!(RtLabel::I64ToStr);
    a.store_sp(80, RET);
    let map_key_done_int = a.jmp();
    let map_key_str_pos = a.pos();
    a.patch_branch(map_key_is_str, map_key_str_pos as i64);
    a.store_sp(80, T4);
    let map_key_done = a.pos();
    a.patch_branch(map_key_done_bool, map_key_done as i64);
    a.patch_branch(map_key_done_int, map_key_done as i64);
    a.load_sp(A0, 80);
    a.load_sp(A1, 48);
    rcall!(RtLabel::StrEq);
    a.test_rr(RET, RET);
    let map_search_found = a.jcc(Cond::Ne);
    a.load_sp(T3, 64);
    a.inc_r(T3);
    a.store_sp(64, T3);
    let map_search_back = a.jmp();
    a.patch_branch(map_search_back, map_search_loop as i64);
    let map_search_not_found_pos = a.pos();
    a.patch_branch(map_search_not_found, map_search_not_found_pos as i64);
    a.clear_r(T3);
    a.store_sp(72, T3);
    let map_search_done = a.jmp();
    let map_search_found_pos = a.pos();
    a.patch_branch(map_search_found, map_search_found_pos as i64);
    a.load_sp(T5, 88);
    a.load_base(T3, T5, 16);
    a.store_sp(72, T3);
    let map_search_done_pos = a.pos();
    a.patch_branch(map_search_done, map_search_done_pos as i64);
    a.mov_imm32(A0, 2);
    a.load_sp(A1, 40);
    a.mov_imm32(A2, 2);
    a.load_sp(A3, 48);
    rcall!(RtLabel::Cat);
    a.store_sp(40, RET);
    a.mov_imm32(A0, 2);
    a.load_sp(A1, 40);
    a.mov_imm32(A2, 2);
    a.mov_imm64(A3, STR_COLON_SPACE as u64);
    rcall!(RtLabel::Cat);
    a.store_sp(40, RET);
    a.load_sp(T3, 8);
    a.cmp_imm(T3, 12);
    let map_display_not_int = a.jcc(Cond::Ne);
    a.load_sp(A0, 72);
    rcall!(RtLabel::I64ToStr);
    a.store_sp(104, RET);
    let map_display_value_ready = a.jmp();
    let map_display_not_int_pos = a.pos();
    a.patch_branch(map_display_not_int, map_display_not_int_pos as i64);
    a.load_sp(T3, 72);
    a.store_sp(104, T3);
    let map_display_value_ready_pos = a.pos();
    a.patch_branch(map_display_value_ready, map_display_value_ready_pos as i64);
    a.mov_imm32(A0, 2);
    a.load_sp(A1, 40);
    a.mov_imm32(A2, 2);
    a.load_sp(A3, 104);
    rcall!(RtLabel::Cat);
    a.store_sp(40, RET);
    a.load_sp(T3, 32);
    a.inc_r(T3);
    a.store_sp(32, T3);
    let map_display_back = a.jmp();
    a.patch_branch(map_display_back, map_display_loop as i64);
    let map_display_done_pos = a.pos();
    a.patch_branch(map_display_done, map_display_done_pos as i64);
    a.mov_imm32(A0, 2);
    a.load_sp(A1, 40);
    a.mov_imm32(A2, 2);
    a.mov_imm64(A3, STR_RBRACE as u64);
    rcall!(RtLabel::Cat);
    a.add_sp(112);
    a.ret();

    // ---- rt_list_get(A0=id, A1=index) -> RET element ----
    l.list_get = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T1, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, T1, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T1, 3);
    a.mov_imm32(T0, 8);
    a.div_s(T2, T0, T3, T4);
    a.test_rr(A1, A1);
    let neg = a.jcc(Cond::Lt);
    a.patch_branch(neg, l.panic_invalid as i64 - base as i64);
    a.cmp_rr(A1, T3);
    let oob = a.jcc(Cond::Uge);
    a.patch_branch(oob, l.panic_invalid as i64 - base as i64);
    a.mov_rr(T0, A1);
    a.mov_imm32(T4, 8);
    a.imul_rr(T0, T4);
    a.add_rr(T5, T0);
    a.load_base(RET, T5, 0);
    a.ret();

    // ---- rt_list_set(A0=id, A1=index, A2=value) -> RET value ----
    l.list_set = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T1, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, T1, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T1, 3);
    a.mov_imm32(T0, 8);
    a.div_s(T2, T0, T3, T4);
    a.test_rr(A1, A1);
    let neg = a.jcc(Cond::Lt);
    a.patch_branch(neg, l.panic_invalid as i64 - base as i64);
    a.cmp_rr(A1, T3);
    let oob = a.jcc(Cond::Uge);
    a.patch_branch(oob, l.panic_invalid as i64 - base as i64);
    a.mov_rr(T0, A1);
    a.mov_imm32(T4, 8);
    a.imul_rr(T0, T4);
    a.add_rr(T5, T0);
    a.store_base(T5, 0, A2);
    a.mov_rr(RET, A2);
    a.ret();

    // ---- rt_list_pack(A0=new_id, A1=last_item_ptr, A2=count) -> RET id ----
    l.list_pack = base + a.pos();
    a.mov_rr(T7, A0);
    a.mov_rr(T1, A1);
    a.mov_rr(T2, A2);
    a.mov_rr(T0, A2);
    a.mov_imm32(T3, 1);
    a.sub_rr(T0, T3);
    a.mov_imm32(T3, 8);
    a.imul_rr(T0, T3);
    a.add_rr(T1, T0);
    a.mov_rr(RET, T7);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T6, T0, RET, 3);
    a.mov_imm32(T3, 8);
    let pack_loop = a.pos();
    a.test_rr(T2, T2);
    let pack_done = a.jcc(Cond::Eq);
    a.load_base(T0, T1, 0);
    a.store_base(T6, 0, T0);
    a.sub_rr(T1, T3);
    a.add_rr(T6, T3);
    a.mov_imm32(T0, 1);
    a.sub_rr(T2, T0);
    let pack_back = a.jmp();
    a.patch_branch(pack_back, pack_loop as i64 - base as i64);
    let pack_after = a.pos();
    a.patch_branch(pack_done, pack_after as i64 - base as i64);
    a.mov_rr(RET, T7);
    a.ret();

    // ---- rt_list_push(A0=id, A1=value) -> RET 0 ----
    l.list_push = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    a.mov_rr(T8, A1);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, T7, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T7, 3);
    lea_data(&mut a, base, img, T0, rt.str_caps_off);
    a.load_indexed(T3, T0, T7, 3);
    // 容量足够时原地追加，避免整块复制带来的 O(n^2) 开销。
    a.mov_rr(T0, T2);
    a.mov_imm32(T4, 8);
    a.add_rr(T0, T4);
    a.cmp_rr(T0, T3);
    let lp_grow = a.jcc(Cond::Ugt);
    a.mov_rr(T4, T5);
    a.add_rr(T4, T2);
    a.store_base(T4, 0, T8);
    lea_data(&mut a, base, img, T4, rt.str_lens_off);
    a.store_indexed(T4, T7, 3, T0);
    a.mov_imm32(RET, 0);
    a.ret();
    let lp_grow_pos = a.pos();
    a.patch_branch(lp_grow, lp_grow_pos as i64);
    // 容量不足：按 2 倍扩容并复制旧内容。
    a.add_rr(T3, T3);
    a.cmp_rr(T3, T0);
    let lp_cap_ge = a.jcc(Cond::Uge);
    a.mov_rr(T3, T0);
    let lp_cap_ge_pos = a.pos();
    a.patch_branch(lp_cap_ge, lp_cap_ge_pos as i64);
    a.cmp_imm(T3, 64);
    let lp_cap_ok = a.jcc(Cond::Ge);
    a.mov_imm32(T3, 64);
    let lp_cap_pos = a.pos();
    a.patch_branch(lp_cap_ok, lp_cap_pos as i64);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(T0, T1, OFF_USED as i32);
    a.mov_rr(T4, T0);
    a.add_rr(T4, T3);
    a.load_base(T6, T1, OFF_ARENA_CAP as i32);
    a.cmp_rr(T4, T6);
    let lp_over = a.jcc(Cond::Ugt);
    a.patch_branch(lp_over, l.panic_arena_cap as i64 - base as i64);
    a.store_base(T1, OFF_USED as i32, T4);
    // 若该列表是区域外创建的（外层容器），扩容结果必须保留：推进当前区域的 mark。
    a.load_base(T4, T1, OFF_REGION_SP as i32);
    a.test_rr(T4, T4);
    let lp_no_region = a.jcc(Cond::Eq);
    a.mov_imm32(T6, 1);
    a.sub_rr(T4, T6);
    lea_data(&mut a, base, img, T6, rt.region_count_off);
    a.load_indexed(T6, T6, T4, 3);
    a.cmp_rr(T7, T6);
    let lp_not_outer = a.jcc(Cond::Uge);
    a.push(T0);
    lea_data(&mut a, base, img, T6, rt.region_used_off);
    a.load_base(T0, T1, OFF_USED as i32);
    a.store_indexed(T6, T4, 3, T0);
    a.pop(T0);
    let lp_not_outer_pos = a.pos();
    a.patch_branch(lp_not_outer, lp_not_outer_pos as i64);
    let lp_no_region_pos = a.pos();
    a.patch_branch(lp_no_region, lp_no_region_pos as i64);
    lea_data(&mut a, base, img, T6, rt.arena_off);
    a.load_base(T6, T6, 0);
    a.add_rr(T6, T0);
    a.copy_bytes(T6, T5, T2);
    a.mov_rr(T0, T6);
    a.add_rr(T0, T2);
    a.store_base(T0, 0, T8);
    a.mov_imm32(T0, 8);
    a.add_rr(T2, T0);
    lea_data(&mut a, base, img, T0, rt.str_caps_off);
    a.store_indexed(T0, T7, 3, T3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.store_indexed(T0, T7, 3, T2);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.store_indexed(T0, T7, 3, T6);
    a.mov_imm32(RET, 0);
    a.ret();

    // ---- rt_list_pop(A0=id) -> RET last element ----
    l.list_pop = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T7, 3);
    a.cmp_imm(T2, 8);
    let empty = a.jcc(Cond::Ult);
    a.patch_branch(empty, l.panic_invalid as i64 - base as i64);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, T7, 3);
    a.mov_rr(T0, T2);
    a.mov_imm32(T4, 8);
    a.sub_rr(T0, T4);
    a.add_rr(T5, T0);
    a.load_base(RET, T5, 0);
    a.sub_rr(T2, T4);
    lea_data(&mut a, base, img, T1, rt.str_lens_off);
    a.store_indexed(T1, T7, 3, T2);
    a.ret();

    // ---- rt_str_eq(A0=id1, A1=id2) -> RET 1/0 ----
    l.str_eq = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, A0, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, A0, 3);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T6, T0, A1, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T3, T0, A1, 3);
    a.cmp_rr(T2, T3);
    let ne_len = a.jcc(Cond::Ne);
    a.clear_r(T0);
    let eq_loop = a.pos();
    a.cmp_rr(T0, T2);
    let eq_done = a.jcc(Cond::Uge);
    a.loadzx_byte_indexed(T1, T5, T0);
    a.loadzx_byte_indexed(T4, T6, T0);
    a.cmp_rr(T1, T4);
    let ne_byte = a.jcc(Cond::Ne);
    a.inc_r(T0);
    let eq_back = a.jmp();
    a.patch_branch(eq_back, eq_loop as i64 - base as i64);
    let eq_pos = a.pos();
    a.patch_branch(eq_done, eq_pos as i64);
    a.mov_imm64(RET, 1);
    a.ret();
    let ne_pos = a.pos();
    a.patch_branch(ne_len, ne_pos as i64);
    a.patch_branch(ne_byte, ne_pos as i64);
    a.clear_r(RET);
    a.ret();

    // ---- rt_map_new(A0=capacity) -> RET=map_id ----
    // 布局：[count, capacity, entry0.tag, entry0.key, entry0.value, ...]
    l.map_new = base + a.pos();
    a.mov_rr(T8, A0);
    a.mov_imm32(T0, 24);
    a.imul_rr(T0, A0);
    a.mov_imm32(T1, 16);
    a.add_rr(T0, T1);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(T2, T1, OFF_COUNT as i32);
    a.load_base(T5, T1, OFF_STR_LIMIT as i32);
    a.cmp_rr(T2, T5);
    let p = a.jcc(Cond::Uge);
    a.patch_branch(p, l.panic_str_cap as i64 - base as i64);
    a.load_base(T3, T1, OFF_USED as i32);
    a.mov_rr(T4, T3);
    a.add_rr(T4, T0);
    a.load_base(T5, T1, OFF_ARENA_CAP as i32);
    a.cmp_rr(T4, T5);
    let p = a.jcc(Cond::Ugt);
    a.patch_branch(p, l.panic_arena_cap as i64 - base as i64);
    lea_data(&mut a, base, img, T5, rt.arena_off);
    a.load_base(T5, T5, 0);
    a.add_rr(T5, T3);
    a.mov_rr(T6, T5);
    a.mov_rr(T7, T0);
    a.clear_r(A1);
    a.mov_imm32(A0, 8);
    let zero_loop = a.pos();
    a.test_rr(T7, T7);
    let zero_done = a.jcc(Cond::Eq);
    a.store_base(T6, 0, A1);
    a.add_rr(T6, A0);
    a.sub_rr(T7, A0);
    let zero_back = a.jmp();
    a.patch_branch(zero_back, zero_loop as i64 - base as i64);
    let zero_after = a.pos();
    a.patch_branch(zero_done, zero_after as i64);
    a.store_base(T5, 0, A1);
    a.store_base(T5, 8, T8);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.store_base(T1, OFF_USED as i32, T4);
    lea_data(&mut a, base, img, T6, rt.str_ptrs_off);
    a.store_indexed(T6, T2, 3, T5);
    lea_data(&mut a, base, img, T6, rt.str_lens_off);
    a.store_indexed(T6, T2, 3, T0);
    a.inc_mem_disp8(T1, OFF_COUNT);
    a.mov_rr(RET, T2);
    a.ret();

    // ---- rt_map_find(A0=id, A1=tag, A2=key) -> RET=index or -1 ----
    l.map_find = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(32);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    a.store_sp(16, A2);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, A0, 3);
    a.load_base(T2, T5, 0);
    a.store_sp(24, T2);
    a.mov_imm32(T0, 16);
    a.add_rr(T5, T0);
    a.mov_rr(T8, T5);
    a.clear_r(T7);
    let find_loop = a.pos();
    a.load_sp(T2, 24);
    a.cmp_rr(T7, T2);
    let not_found = a.jcc(Cond::Ge);
    a.mov_rr(T4, T7);
    a.mov_imm32(T0, 24);
    a.imul_rr(T4, T0);
    a.mov_rr(T5, T8);
    a.add_rr(T5, T4);
    a.load_base(T0, T5, 0);
    a.load_sp(T1, 8);
    a.cmp_rr(T0, T1);
    let next_tag = a.jcc(Cond::Ne);
    a.load_base(T0, T5, 8);
    a.load_sp(T1, 16);
    a.load_sp(T2, 8);
    a.cmp_imm(T2, 1);
    let str_key = a.jcc(Cond::Eq);
    a.cmp_rr(T0, T1);
    let found_raw = a.jcc(Cond::Eq);
    let skip_raw = a.jmp();
    let str_pos = a.pos();
    a.patch_branch(str_key, str_pos as i64);
    a.mov_rr(A0, T0);
    a.mov_rr(A1, T1);
    rcall!(RtLabel::StrEq);
    a.test_rr(RET, RET);
    let found_str = a.jcc(Cond::Ne);
    let skip_str = a.jmp();
    let next_pos = a.pos();
    a.patch_branch(next_tag, next_pos as i64);
    a.patch_branch(skip_raw, next_pos as i64);
    a.patch_branch(skip_str, next_pos as i64);
    a.inc_r(T7);
    let find_back = a.jmp();
    a.patch_branch(find_back, find_loop as i64 - base as i64);
    let found_pos = a.pos();
    a.patch_branch(found_raw, found_pos as i64);
    a.patch_branch(found_str, found_pos as i64);
    a.mov_rr(RET, T7);
    let find_done = a.jmp();
    let nf_pos = a.pos();
    a.patch_branch(not_found, nf_pos as i64);
    a.mov_imm64(RET, u64::MAX);
    let find_end = a.pos();
    a.patch_branch(find_done, find_end as i64);
    a.add_sp(32);
    a.ret();

    // ---- rt_map_get(A0=id, A1=tag, A2=key) -> RET value (0 if missing) ----
    l.map_get = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(8);
    a.store_sp(0, A0);
    rcall!(RtLabel::MapFind);
    a.cmp_imm(RET, 0);
    let get_miss = a.jcc(Cond::Lt);
    a.load_sp(T0, 0);
    lea_data(&mut a, base, img, T1, rt.str_ptrs_off);
    a.load_indexed(T5, T1, T0, 3);
    a.mov_rr(T4, RET);
    a.mov_imm32(T1, 24);
    a.imul_rr(T4, T1);
    a.add_rr(T5, T4);
    a.load_base(RET, T5, 32);
    let get_done = a.jmp();
    let get_miss_pos = a.pos();
    a.patch_branch(get_miss, get_miss_pos as i64);
    a.clear_r(RET);
    let get_end = a.pos();
    a.patch_branch(get_done, get_end as i64);
    a.add_sp(8);
    a.ret();

    // ---- rt_map_has(A0=id, A1=tag, A2=key) -> RET 1/0 ----
    l.map_has = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    rcall!(RtLabel::MapFind);
    a.cmp_imm(RET, 0);
    a.setcc(Cond::Ge, RET);
    a.ret();

    // ---- rt_map_len(A0=id) -> RET entry count ----
    l.map_len = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, A0, 3);
    a.load_base(RET, T1, 0);
    a.ret();

    // ---- rt_map_set(A0=id, A1=tag, A2=key, A3=value) -> RET value ----
    l.map_set = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(56);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    a.store_sp(16, A2);
    a.store_sp(24, A3);
    rcall!(RtLabel::MapFind);
    a.cmp_imm(RET, 0);
    let set_update = a.jcc(Cond::Ge);
    a.load_sp(T0, 0);
    lea_data(&mut a, base, img, T1, rt.str_ptrs_off);
    a.load_indexed(T5, T1, T0, 3);
    a.load_base(T2, T5, 0);
    a.load_base(T3, T5, 8);
    a.store_sp(40, T2);
    a.cmp_rr(T2, T3);
    let set_has_cap = a.jcc(Cond::Lt);
    a.test_rr(T3, T3);
    let cap_nonzero = a.jcc(Cond::Ne);
    a.mov_imm32(T3, 1);
    let cap_once = a.jmp();
    let cap_nonzero_pos = a.pos();
    a.patch_branch(cap_nonzero, cap_nonzero_pos as i64);
    a.mov_imm32(T4, 2);
    a.imul_rr(T3, T4);
    let cap_ready = a.pos();
    a.patch_branch(cap_once, cap_ready as i64);
    a.store_sp(48, T3);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::MapNew);
    a.store_sp(32, RET);
    a.load_sp(T0, 0);
    lea_data(&mut a, base, img, T1, rt.str_ptrs_off);
    a.load_indexed(T5, T1, T0, 3);
    a.load_sp(T2, 32);
    lea_data(&mut a, base, img, T1, rt.str_ptrs_off);
    a.load_indexed(T6, T1, T2, 3);
    a.store_indexed(T1, T0, 3, T6);
    lea_data(&mut a, base, img, T1, rt.str_lens_off);
    a.load_indexed(T4, T1, T2, 3);
    a.store_indexed(T1, T0, 3, T4);
    a.load_sp(T4, 40);
    a.mov_imm32(T7, 24);
    a.imul_rr(T4, T7);
    a.mov_imm32(T7, 16);
    a.add_rr(T5, T7);
    a.add_rr(T6, T7);
    a.copy_bytes(T6, T5, T4);
    a.load_sp(T2, 32);
    lea_data(&mut a, base, img, T1, rt.str_ptrs_off);
    a.load_indexed(T6, T1, T2, 3);
    a.load_sp(T4, 40);
    a.store_base(T6, 0, T4);
    let insert_pos = a.pos();
    a.patch_branch(set_has_cap, insert_pos as i64);
    a.load_sp(T0, 0);
    lea_data(&mut a, base, img, T1, rt.str_ptrs_off);
    a.load_indexed(T5, T1, T0, 3);
    a.load_base(T2, T5, 0);
    a.mov_rr(T4, T2);
    a.mov_imm32(T3, 24);
    a.imul_rr(T4, T3);
    a.mov_imm32(T3, 16);
    a.add_rr(T4, T3);
    a.add_rr(T5, T4);
    a.load_sp(T0, 8);
    a.store_base(T5, 0, T0);
    a.load_sp(T0, 16);
    a.store_base(T5, 8, T0);
    a.load_sp(T0, 24);
    a.store_base(T5, 16, T0);
    a.load_sp(T0, 0);
    lea_data(&mut a, base, img, T1, rt.str_ptrs_off);
    a.load_indexed(T5, T1, T0, 3);
    a.load_base(T2, T5, 0);
    a.mov_imm32(T3, 1);
    a.add_rr(T2, T3);
    a.store_base(T5, 0, T2);
    a.load_sp(RET, 24);
    let set_done_jmp = a.jmp();
    let update_pos = a.pos();
    a.patch_branch(set_update, update_pos as i64);
    a.load_sp(T0, 0);
    lea_data(&mut a, base, img, T1, rt.str_ptrs_off);
    a.load_indexed(T5, T1, T0, 3);
    a.mov_rr(T4, RET);
    a.mov_imm32(T1, 24);
    a.imul_rr(T4, T1);
    a.add_rr(T5, T4);
    a.load_sp(T0, 24);
    a.store_base(T5, 32, T0);
    a.mov_rr(RET, T0);
    let set_end = a.pos();
    a.patch_branch(set_done_jmp, set_end as i64);
    a.add_sp(56);
    a.ret();

    // ---- rt_range_make(A0=start, A1=end) -> RET=list_id ----
    l.range_make = base + a.pos();
    a.mov_rr(T7, A0);
    a.mov_rr(T8, A1);
    a.mov_rr(T0, A1);
    let range_ov = a.sub_checked(T0, A0);
    a.patch_branch(range_ov, l.panic_overflow as i64 - base as i64);
    a.test_rr(T0, T0);
    let range_neg = a.jcc(Cond::Lt);
    a.patch_branch(range_neg, l.panic_invalid as i64 - base as i64);
    a.cmp_imm(T0, 1_000_000);
    let range_big = a.jcc(Cond::Ugt);
    a.patch_branch(range_big, l.panic_invalid as i64 - base as i64);
    a.mov_rr(T1, T0);
    a.mov_imm32(T2, 8);
    a.imul_rr(T1, T2);
    lea_data(&mut a, base, img, T2, rt.globals_off);
    a.load_base(T3, T2, OFF_COUNT as i32);
    a.load_base(T5, T2, OFF_STR_LIMIT as i32);
    a.cmp_rr(T3, T5);
    let p = a.jcc(Cond::Uge);
    a.patch_branch(p, l.panic_str_cap as i64 - base as i64);
    a.load_base(T4, T2, OFF_USED as i32);
    a.mov_rr(T5, T4);
    a.add_rr(T5, T1);
    a.load_base(T6, T2, OFF_ARENA_CAP as i32);
    a.cmp_rr(T5, T6);
    let p = a.jcc(Cond::Ugt);
    a.patch_branch(p, l.panic_arena_cap as i64 - base as i64);
    lea_data(&mut a, base, img, T6, rt.arena_off);
    a.load_base(T6, T6, 0);
    a.add_rr(T6, T4);
    a.store_base(T2, OFF_USED as i32, T5);
    lea_data(&mut a, base, img, T2, rt.str_ptrs_off);
    a.store_indexed(T2, T3, 3, T6);
    lea_data(&mut a, base, img, T2, rt.str_lens_off);
    a.store_indexed(T2, T3, 3, T1);
    lea_data(&mut a, base, img, T2, rt.globals_off);
    a.inc_mem_disp8(T2, OFF_COUNT);
    a.clear_r(T4);
    let range_loop = a.pos();
    a.cmp_rr(T4, T0);
    let range_done = a.jcc(Cond::Ge);
    a.mov_rr(T5, T7);
    a.add_rr(T5, T4);
    a.mov_rr(T2, T4);
    a.mov_imm32(A0, 8);
    a.imul_rr(T2, A0);
    a.add_rr(T2, T6);
    a.store_base(T2, 0, T5);
    a.inc_r(T4);
    let range_back = a.jmp();
    a.patch_branch(range_back, range_loop as i64 - base as i64);
    let range_end = a.pos();
    a.patch_branch(range_done, range_end as i64);
    a.mov_rr(RET, T3);
    a.ret();

    // ---- rt_map_keys(A0=id) -> RET=list_id（键转为字符串并按字典序排序） ----
    l.map_keys = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(64);
    a.store_sp(0, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, A0, 3);
    a.load_base(T2, T5, 0);
    a.store_sp(24, T2);
    a.mov_rr(T0, T2);
    a.mov_imm32(T1, 8);
    a.imul_rr(T0, T1);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(T3, T1, OFF_COUNT as i32);
    a.load_base(T5, T1, OFF_STR_LIMIT as i32);
    a.cmp_rr(T3, T5);
    let p = a.jcc(Cond::Uge);
    a.patch_branch(p, l.panic_str_cap as i64 - base as i64);
    a.load_base(T4, T1, OFF_USED as i32);
    a.mov_rr(T5, T4);
    a.add_rr(T5, T0);
    a.load_base(T6, T1, OFF_ARENA_CAP as i32);
    a.cmp_rr(T5, T6);
    let p = a.jcc(Cond::Ugt);
    a.patch_branch(p, l.panic_arena_cap as i64 - base as i64);
    lea_data(&mut a, base, img, T6, rt.arena_off);
    a.load_base(T6, T6, 0);
    a.add_rr(T6, T4);
    a.store_base(T1, OFF_USED as i32, T5);
    lea_data(&mut a, base, img, T4, rt.str_ptrs_off);
    a.store_indexed(T4, T3, 3, T6);
    lea_data(&mut a, base, img, T4, rt.str_lens_off);
    a.store_indexed(T4, T3, 3, T0);
    a.inc_mem_disp8(T1, OFF_COUNT);
    a.store_sp(8, T3);
    a.store_sp(16, T6);
    a.clear_r(T7);
    a.store_sp(32, T7);
    let key_loop = a.pos();
    a.load_sp(T7, 32);
    a.load_sp(T2, 24);
    a.cmp_rr(T7, T2);
    let key_fill_done = a.jcc(Cond::Ge);
    a.load_sp(T0, 0);
    lea_data(&mut a, base, img, T1, rt.str_ptrs_off);
    a.load_indexed(T5, T1, T0, 3);
    a.mov_rr(T4, T7);
    a.mov_imm32(T0, 24);
    a.imul_rr(T4, T0);
    a.mov_imm32(T0, 16);
    a.add_rr(T4, T0);
    a.add_rr(T5, T4);
    a.load_base(T0, T5, 0);
    a.load_base(T1, T5, 8);
    a.cmp_imm(T0, 1);
    let key_is_str = a.jcc(Cond::Eq);
    a.cmp_imm(T0, 0);
    let key_is_int = a.jcc(Cond::Eq);
    a.mov_imm32(A0, 1);
    a.mov_rr(A1, T1);
    let key_call_bool = a.jmp();
    let key_int_pos = a.pos();
    a.patch_branch(key_is_int, key_int_pos as i64);
    a.clear_r(A0);
    a.mov_rr(A1, T1);
    let key_call_int = a.jmp();
    let key_str_pos = a.pos();
    a.patch_branch(key_is_str, key_str_pos as i64);
    a.mov_rr(RET, T1);
    let key_have_str = a.jmp();
    let key_call_pos = a.pos();
    a.patch_branch(key_call_bool, key_call_pos as i64);
    a.patch_branch(key_call_int, key_call_pos as i64);
    rcall!(RtLabel::ToStr);
    let key_store_pos = a.pos();
    a.patch_branch(key_have_str, key_store_pos as i64);
    a.load_sp(T7, 32);
    a.load_sp(T2, 16);
    a.mov_rr(T4, T7);
    a.mov_imm32(T0, 8);
    a.imul_rr(T4, T0);
    a.add_rr(T2, T4);
    a.store_base(T2, 0, RET);
    a.inc_r(T7);
    a.store_sp(32, T7);
    let key_loop_back = a.jmp();
    a.patch_branch(key_loop_back, key_loop as i64 - base as i64);
    let key_fill_end = a.pos();
    a.patch_branch(key_fill_done, key_fill_end as i64);
    a.mov_imm32(T7, 1);
    a.store_sp(32, T7);
    let sort_outer = a.pos();
    a.load_sp(T7, 32);
    a.load_sp(T2, 24);
    a.cmp_rr(T7, T2);
    let sort_done = a.jcc(Cond::Ge);
    a.load_sp(T6, 16);
    a.mov_rr(T4, T7);
    a.mov_imm32(T0, 8);
    a.imul_rr(T4, T0);
    a.add_rr(T6, T4);
    a.load_base(T5, T6, 0);
    a.store_sp(40, T5);
    a.mov_rr(T5, T7);
    a.mov_imm32(T0, 1);
    a.sub_rr(T5, T0);
    a.store_sp(48, T5);
    let sort_inner = a.pos();
    a.load_sp(T5, 48);
    a.cmp_imm(T5, 0);
    let sort_insert = a.jcc(Cond::Lt);
    a.load_sp(T6, 16);
    a.mov_rr(T4, T5);
    a.mov_imm32(T0, 8);
    a.imul_rr(T4, T0);
    a.add_rr(T6, T4);
    a.load_base(A0, T6, 0);
    a.load_sp(A1, 40);
    rcall!(RtLabel::StrCmp);
    a.cmp_imm(RET, 0);
    let sort_place = a.jcc(Cond::Le);
    a.load_sp(T5, 48);
    a.load_sp(T6, 16);
    a.mov_rr(T4, T5);
    a.mov_imm32(T0, 8);
    a.imul_rr(T4, T0);
    a.add_rr(T6, T4);
    a.load_base(T5, T6, 0);
    a.store_base(T6, 8, T5);
    a.load_sp(T5, 48);
    a.mov_imm32(T0, 1);
    a.sub_rr(T5, T0);
    a.store_sp(48, T5);
    let sort_inner_back = a.jmp();
    a.patch_branch(sort_inner_back, sort_inner as i64 - base as i64);
    let sort_place_pos = a.pos();
    a.patch_branch(sort_insert, sort_place_pos as i64);
    a.patch_branch(sort_place, sort_place_pos as i64);
    a.load_sp(T5, 48);
    a.mov_imm32(T0, 1);
    a.add_rr(T5, T0);
    a.load_sp(T6, 16);
    a.mov_rr(T4, T5);
    a.mov_imm32(T0, 8);
    a.imul_rr(T4, T0);
    a.add_rr(T6, T4);
    a.load_sp(T5, 40);
    a.store_base(T6, 0, T5);
    a.load_sp(T7, 32);
    a.inc_r(T7);
    a.store_sp(32, T7);
    let sort_outer_back = a.jmp();
    a.patch_branch(sort_outer_back, sort_outer as i64 - base as i64);
    let sort_end = a.pos();
    a.patch_branch(sort_done, sort_end as i64);
    a.load_sp(RET, 8);
    a.add_sp(64);
    a.ret();

    // ---- rt_map_del(A0=id, A1=tag, A2=key) -> RET 0 ----
    l.map_del = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(32);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    a.store_sp(16, A2);
    rcall!(RtLabel::MapFind);
    a.cmp_imm(RET, 0);
    let del_missing = a.jcc(Cond::Lt);
    a.store_sp(24, RET);
    a.load_sp(T0, 0);
    lea_data(&mut a, base, img, T1, rt.str_ptrs_off);
    a.load_indexed(T5, T1, T0, 3);
    a.load_base(T2, T5, 0);
    a.load_sp(T4, 24);
    a.mov_imm32(T0, 1);
    a.add_rr(T4, T0);
    a.cmp_rr(T4, T2);
    let del_no_shift = a.jcc(Cond::Ge);
    a.mov_rr(T6, T2);
    a.sub_rr(T6, T4);
    a.mov_imm32(T0, 24);
    a.imul_rr(T6, T0);
    a.load_sp(T4, 24);
    a.mov_rr(T7, T4);
    a.mov_imm32(T0, 24);
    a.imul_rr(T7, T0);
    a.mov_imm32(T0, 16);
    a.add_rr(T7, T0);
    a.add_rr(T5, T7);
    a.mov_imm32(T0, 24);
    a.mov_rr(T3, T5);
    a.add_rr(T3, T0);
    a.copy_bytes(T5, T3, T6);
    let del_shift_done = a.pos();
    a.patch_branch(del_no_shift, del_shift_done as i64);
    a.load_sp(T0, 0);
    lea_data(&mut a, base, img, T1, rt.str_ptrs_off);
    a.load_indexed(T5, T1, T0, 3);
    a.load_base(T2, T5, 0);
    a.mov_imm32(T0, 1);
    a.sub_rr(T2, T0);
    a.store_base(T5, 0, T2);
    let del_done = a.jmp();
    let del_miss_pos = a.pos();
    a.patch_branch(del_missing, del_miss_pos as i64);
    let del_end = a.pos();
    a.patch_branch(del_done, del_end as i64);
    a.clear_r(RET);
    a.add_sp(32);
    a.ret();

    // ---- JSON 运行时 ----
    // 值对象布局：[kind, value]；kind: 0=null, 1=bool, 2=int, 3=str, 4=array, 5=object
    l.json_make = base + a.pos();
    a.sub_sp(16);
    a.store_base(SP, 0, A0);
    a.store_base(SP, 8, A1);
    a.mov_rr(A0, SP);
    a.mov_imm64(A1, 16);
    rcall!(RtLabel::StrNew);
    a.add_sp(16);
    a.ret();

    // ---- rt_json_int(A0=value) -> RET=json_id（小整数走缓存，避免重复分配） ----
    l.json_int = base + a.pos();
    a.sub_sp(16);
    a.store_sp(0, A0);
    a.test_rr(A0, A0);
    let ji_neg = a.jcc(Cond::Lt);
    a.cmp_imm(A0, JSON_INT_CACHE as i32);
    let ji_big = a.jcc(Cond::Uge);
    lea_data(&mut a, base, img, T0, rt.json_int_cache_off);
    a.load_indexed(T1, T0, A0, 3);
    a.test_rr(T1, T1);
    let ji_new = a.jcc(Cond::Eq);
    a.mov_rr(RET, T1);
    a.add_sp(16);
    a.ret();
    let ji_out_pos = a.pos();
    a.patch_branch(ji_neg, ji_out_pos as i64);
    a.patch_branch(ji_big, ji_out_pos as i64);
    a.mov_imm32(A0, 2);
    a.load_sp(A1, 0);
    rcall!(RtLabel::JsonMake);
    a.add_sp(16);
    a.ret();
    let ji_new_pos = a.pos();
    a.patch_branch(ji_new, ji_new_pos as i64);
    a.mov_imm32(A0, 2);
    a.load_sp(A1, 0);
    rcall!(RtLabel::JsonMake);
    a.load_sp(T2, 0);
    lea_data(&mut a, base, img, T0, rt.json_int_cache_off);
    a.store_indexed(T0, T2, 3, RET);
    a.add_sp(16);
    a.ret();

    // ---- rt_json_str(A0=str_id) -> RET=json_id（复用同一 str 的 json cell） ----
    l.json_str = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(16);
    a.store_sp(0, A0);
    lea_data(&mut a, base, img, T0, rt.json_str_cache_off);
    a.load_indexed(T1, T0, A0, 3);
    a.test_rr(T1, T1);
    let js_new = a.jcc(Cond::Eq);
    a.mov_rr(RET, T1);
    a.add_sp(16);
    a.ret();
    let js_new_pos = a.pos();
    a.patch_branch(js_new, js_new_pos as i64);
    a.mov_imm32(A0, 3);
    a.load_sp(A1, 0);
    rcall!(RtLabel::JsonMake);
    a.load_sp(T2, 0);
    lea_data(&mut a, base, img, T0, rt.json_str_cache_off);
    a.store_indexed(T0, T2, 3, RET);
    a.add_sp(16);
    a.ret();

    // ---- rt_json_convert(A0=tag, A1=value) -> RET=json_id ----
    l.json_convert = base + a.pos();
    a.sub_sp(16);
    a.store_sp(0, A1);
    a.cmp_imm(A0, 0);
    let jc_int = a.jcc(Cond::Eq);
    a.cmp_imm(A0, 1);
    let jc_bool = a.jcc(Cond::Eq);
    a.cmp_imm(A0, 2);
    let jc_str = a.jcc(Cond::Eq);
    a.cmp_imm(A0, 4);
    let jc_bytes = a.jcc(Cond::Eq);
    a.cmp_imm(A0, 5);
    let jc_list = a.jcc(Cond::Eq);
    a.cmp_imm(A0, 6);
    let jc_strlist = a.jcc(Cond::Eq);
    a.cmp_imm(A0, 7);
    let jc_byteslist = a.jcc(Cond::Eq);
    a.cmp_imm(A0, 14);
    let jc_json = a.jcc(Cond::Eq);
    a.cmp_imm(A0, 15);
    let jc_jsonlist = a.jcc(Cond::Eq);
    a.cmp_imm(A0, 12);
    let jc_map = a.jcc(Cond::Eq);
    a.cmp_imm(A0, 13);
    let jc_mapstr = a.jcc(Cond::Eq);
    let jc_bad = a.jmp();
    a.patch_branch(jc_bad, l.panic_invalid as i64 - base as i64);

    let jc_int_pos = a.pos();
    a.patch_branch(jc_int, jc_int_pos as i64);
    a.load_sp(A0, 0);
    rcall!(RtLabel::JsonInt);
    a.add_sp(16);
    a.ret();

    let jc_bool_pos = a.pos();
    a.patch_branch(jc_bool, jc_bool_pos as i64);
    a.mov_imm32(A0, 1);
    a.load_sp(A1, 0);
    rcall!(RtLabel::JsonMake);
    a.add_sp(16);
    a.ret();

    let jc_str_pos = a.pos();
    a.patch_branch(jc_str, jc_str_pos as i64);
    a.load_sp(A0, 0);
    rcall!(RtLabel::JsonStr);
    a.add_sp(16);
    a.ret();

    let jc_bytes_pos = a.pos();
    a.patch_branch(jc_bytes, jc_bytes_pos as i64);
    a.mov_imm32(A0, 6);
    a.load_sp(A1, 0);
    rcall!(RtLabel::JsonMake);
    a.add_sp(16);
    a.ret();

    let jc_list_pos = a.pos();
    a.patch_branch(jc_list, jc_list_pos as i64);
    a.load_sp(A0, 0);
    a.mov_imm32(A1, 5);
    rcall!(RtLabel::JsonFromList);
    a.add_sp(16);
    a.ret();

    let jc_strlist_pos = a.pos();
    a.patch_branch(jc_strlist, jc_strlist_pos as i64);
    a.load_sp(A0, 0);
    a.mov_imm32(A1, 6);
    rcall!(RtLabel::JsonFromList);
    a.add_sp(16);
    a.ret();

    let jc_byteslist_pos = a.pos();
    a.patch_branch(jc_byteslist, jc_byteslist_pos as i64);
    a.load_sp(A0, 0);
    a.mov_imm32(A1, 7);
    rcall!(RtLabel::JsonFromList);
    a.add_sp(16);
    a.ret();

    let jc_json_pos = a.pos();
    a.patch_branch(jc_json, jc_json_pos as i64);
    a.load_sp(RET, 0);
    a.add_sp(16);
    a.ret();
    let jc_jsonlist_pos = a.pos();
    a.patch_branch(jc_jsonlist, jc_jsonlist_pos as i64);
    a.mov_imm32(A0, 4);
    a.load_sp(A1, 0);
    rcall!(RtLabel::JsonMake);
    a.add_sp(16);
    a.ret();

    let jc_map_pos = a.pos();
    a.patch_branch(jc_map, jc_map_pos as i64);
    a.load_sp(A0, 0);
    a.clear_r(A1);
    rcall!(RtLabel::JsonFromMap);
    a.add_sp(16);
    a.ret();

    let jc_mapstr_pos = a.pos();
    a.patch_branch(jc_mapstr, jc_mapstr_pos as i64);
    a.load_sp(A0, 0);
    a.mov_imm32(A1, 1);
    rcall!(RtLabel::JsonFromMap);
    a.add_sp(16);
    a.ret();
    // ---- rt_json_from_list(A0=list_id, A1=kind) -> RET json array id ----
    l.json_from_list = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(64);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    rcall!(RtLabel::ListLen);
    a.store_sp(16, RET);
    a.mov_rr(A0, SP);
    a.clear_r(A1);
    rcall!(RtLabel::StrNew);
    a.store_sp(24, RET);
    a.clear_r(T0);
    a.store_sp(32, T0);
    let jl_loop = a.pos();
    a.load_sp(T3, 32);
    a.load_sp(T4, 16);
    a.cmp_rr(T3, T4);
    let jl_done = a.jcc(Cond::Uge);
    a.load_sp(A0, 0);
    a.load_sp(A1, 32);
    rcall!(RtLabel::ListGet);
    a.store_sp(40, RET);
    a.load_sp(T3, 8);
    a.cmp_imm(T3, 5);
    let jl_not_int = a.jcc(Cond::Ne);
    a.load_sp(A0, 40);
    rcall!(RtLabel::JsonInt);
    a.store_sp(48, RET);
    let jl_int_done = a.jmp();
    let jl_not_int_pos = a.pos();
    a.patch_branch(jl_not_int, jl_not_int_pos as i64);
    a.load_sp(T3, 8);
    a.cmp_imm(T3, 6);
    let jl_not_str = a.jcc(Cond::Ne);
    a.mov_imm32(A0, 3);
    a.load_sp(A1, 40);
    rcall!(RtLabel::JsonMake);
    a.store_sp(48, RET);
    let jl_str_done = a.jmp();
    let jl_not_str_pos = a.pos();
    a.patch_branch(jl_not_str, jl_not_str_pos as i64);
    a.load_sp(A0, 40);
    rcall!(RtLabel::BytesDisplay);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::JsonStr);
    a.store_sp(48, RET);
    let jl_ready_pos = a.pos();
    a.patch_branch(jl_int_done, jl_ready_pos as i64);
    a.patch_branch(jl_str_done, jl_ready_pos as i64);
    a.load_sp(A0, 24);
    a.load_sp(A1, 48);
    rcall!(RtLabel::ListPush);
    a.load_sp(T3, 32);
    a.inc_r(T3);
    a.store_sp(32, T3);
    let jl_back = a.jmp();
    a.patch_branch(jl_back, jl_loop as i64);
    let jl_done_pos = a.pos();
    a.patch_branch(jl_done, jl_done_pos as i64);
    a.load_sp(A1, 24);
    a.mov_imm32(A0, 4);
    rcall!(RtLabel::JsonMake);
    a.add_sp(64);
    a.ret();

    // ---- rt_json_from_map(A0=map_id, A1=value_kind) -> RET=json object id ----
    // value_kind: 0=Map(int values), 1=MapStr(str values)
    l.json_from_map = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(72);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, A0, 3);
    a.load_base(T2, T1, 0);
    a.store_sp(16, T2);
    a.mov_rr(A0, T2);
    rcall!(RtLabel::MapNew);
    a.store_sp(24, RET);
    a.clear_r(T3);
    a.store_sp(32, T3);
    let jfm_loop = a.pos();
    a.load_sp(T3, 32);
    a.load_sp(T4, 16);
    a.cmp_rr(T3, T4);
    let jfm_done = a.jcc(Cond::Uge);
    a.load_sp(T0, 0);
    lea_data(&mut a, base, img, T1, rt.str_ptrs_off);
    a.load_indexed(T1, T1, T0, 3);
    a.mov_imm32(T2, 24);
    a.imul_rr(T3, T2);
    a.mov_imm32(T2, 16);
    a.add_rr(T3, T2);
    a.add_rr(T3, T1);
    a.load_base(T4, T3, 0);
    a.load_base(T5, T3, 8);
    a.load_base(T6, T3, 16);
    a.store_sp(40, T5);
    a.store_sp(48, T6);
    a.cmp_imm(T4, 0);
    let jfm_k_int = a.jcc(Cond::Eq);
    a.cmp_imm(T4, 1);
    let jfm_k_str = a.jcc(Cond::Eq);
    a.mov_imm32(A0, 1);
    let jfm_k_done = a.jmp();
    let jfm_k_int_pos = a.pos();
    a.patch_branch(jfm_k_int, jfm_k_int_pos as i64);
    a.clear_r(A0);
    let jfm_k_int_done = a.jmp();
    let jfm_k_str_pos = a.pos();
    a.patch_branch(jfm_k_str, jfm_k_str_pos as i64);
    a.mov_imm32(A0, 2);
    let jfm_k_done2_pos = a.pos();
    a.patch_branch(jfm_k_done, jfm_k_done2_pos as i64);
    a.patch_branch(jfm_k_int_done, jfm_k_done2_pos as i64);
    a.load_sp(A1, 40);
    rcall!(RtLabel::ToStr);
    a.store_sp(56, RET);
    a.load_sp(T0, 8);
    a.cmp_imm(T0, 0);
    let jfm_v_int = a.jcc(Cond::Eq);
    a.mov_imm32(A0, 3);
    let jfm_v_done = a.jmp();
    let jfm_v_int_pos = a.pos();
    a.patch_branch(jfm_v_int, jfm_v_int_pos as i64);
    a.mov_imm32(A0, 2);
    let jfm_v_done_pos = a.pos();
    a.patch_branch(jfm_v_done, jfm_v_done_pos as i64);
    a.load_sp(A1, 48);
    rcall!(RtLabel::JsonMake);
    a.store_sp(64, RET);
    a.load_sp(A0, 24);
    a.mov_imm32(A1, 1);
    a.load_sp(A2, 56);
    a.load_sp(A3, 64);
    rcall!(RtLabel::MapSet);
    a.load_sp(T3, 32);
    a.inc_r(T3);
    a.store_sp(32, T3);
    let jfm_back = a.jmp();
    a.patch_branch(jfm_back, jfm_loop as i64);
    let jfm_done_pos = a.pos();
    a.patch_branch(jfm_done, jfm_done_pos as i64);
    a.mov_imm32(A0, 5);
    a.load_sp(A1, 24);
    rcall!(RtLabel::JsonMake);
    a.add_sp(72);
    a.ret();

    // ---- rt_json_set(A0=json_id, A1=key_tag, A2=key, A3=json_value_id) ----
    l.json_set = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(48);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    a.store_sp(16, A2);
    a.store_sp(24, A3);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, A0, 3);
    a.load_base(T2, T5, 0);
    a.cmp_imm(T2, 6);
    let jset_bytes = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 5);
    let jset_not_obj = a.jcc(Cond::Ne);
    a.patch_branch(jset_not_obj, l.panic_invalid as i64 - base as i64);
    a.load_base(T3, T5, 8);
    a.store_sp(32, T3);
    a.load_sp(T3, 8);
    a.cmp_imm(T3, 1);
    let jset_str_key = a.jcc(Cond::Eq);
    a.cmp_imm(T3, 0);
    let jset_int_key = a.jcc(Cond::Eq);
    a.mov_imm32(A0, 1);
    a.load_sp(A1, 16);
    rcall!(RtLabel::ToStr);
    a.store_sp(40, RET);
    let jset_key_bool_done = a.jmp();
    let jset_int_pos = a.pos();
    a.patch_branch(jset_int_key, jset_int_pos as i64);
    a.load_sp(A0, 16);
    rcall!(RtLabel::I64ToStr);
    a.store_sp(40, RET);
    let jset_key_int_done = a.jmp();
    let jset_str_pos = a.pos();
    a.patch_branch(jset_str_key, jset_str_pos as i64);
    a.load_sp(T3, 16);
    a.store_sp(40, T3);
    let jset_key_done = a.pos();
    a.patch_branch(jset_key_bool_done, jset_key_done as i64);
    a.patch_branch(jset_key_int_done, jset_key_done as i64);
    a.load_sp(A0, 32);
    a.mov_imm32(A1, 1);
    a.load_sp(A2, 40);
    a.load_sp(A3, 24);
    rcall!(RtLabel::MapSet);
    a.clear_r(RET);
    a.add_sp(48);
    a.ret();

    // bytes（kind 6）：key 必须为 int，value 为 json int
    let jset_bytes_pos = a.pos();
    a.patch_branch(jset_bytes, jset_bytes_pos as i64);
    a.load_sp(T3, 8);
    a.cmp_imm(T3, 0);
    let jset_bytes_bad = a.jcc(Cond::Ne);
    a.patch_branch(jset_bytes_bad, l.panic_invalid as i64 - base as i64);
    a.load_sp(A0, 0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, A0, 3);
    a.load_base(T3, T1, 8);
    a.mov_rr(A0, T3);
    a.load_sp(A1, 16);
    a.load_sp(T4, 24);
    a.load_indexed(T1, T0, T4, 3);
    a.load_base(T5, T1, 8);
    a.mov_rr(A2, T5);
    let p = a.call();
    a.patch_branch(p, l.bytes_set as i64 - base as i64);
    a.clear_r(RET);
    a.add_sp(48);
    a.ret();

    // ---- rt_json_set_dyn(A0=json, A1=key_json, A2=value_json) ----
    l.json_set_dyn = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A2, T0, l.panic_invalid);
    a.sub_sp(32);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    a.store_sp(16, A2);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, A1, 3);
    a.load_base(T2, T1, 0);
    a.load_base(T3, T1, 8);
    a.cmp_imm(T2, 3);
    let jsd_str = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 2);
    let jsd_int = a.jcc(Cond::Eq);
    let jsd_bad = a.jmp();
    a.patch_branch(jsd_bad, l.panic_invalid as i64 - base as i64);
    let jsd_int_pos = a.pos();
    a.patch_branch(jsd_int, jsd_int_pos as i64);
    a.clear_r(A1);
    a.mov_rr(A2, T3);
    let jsd_int_done = a.jmp();
    let jsd_str_pos = a.pos();
    a.patch_branch(jsd_str, jsd_str_pos as i64);
    a.mov_imm32(A1, 1);
    a.mov_rr(A2, T3);
    let jsd_done = a.pos();
    a.patch_branch(jsd_int_done, jsd_done as i64);
    a.load_sp(A0, 0);
    a.load_sp(A3, 16);
    rcall!(RtLabel::JsonSet);
    a.add_sp(32);
    a.ret();

    // ---- rt_json_skip_ws ----
    l.json_skip_ws = base + a.pos();
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    let jws_loop = a.pos();
    a.cmp_rr(T1, T2);
    let jws_done = a.jcc(Cond::Uge);
    a.load_u8(T3, T1, 0);
    a.cmp_imm(T3, 32);
    let jws_a1 = a.jcc(Cond::Eq);
    a.cmp_imm(T3, 10);
    let jws_a2 = a.jcc(Cond::Eq);
    a.cmp_imm(T3, 13);
    let jws_a3 = a.jcc(Cond::Eq);
    a.cmp_imm(T3, 9);
    let jws_a4 = a.jcc(Cond::Eq);
    let jws_stop = a.jmp();
    let jws_adv = a.pos();
    a.patch_branch(jws_a1, jws_adv as i64);
    a.patch_branch(jws_a2, jws_adv as i64);
    a.patch_branch(jws_a3, jws_adv as i64);
    a.patch_branch(jws_a4, jws_adv as i64);
    a.inc_r(T1);
    let jws_back = a.jmp();
    a.patch_branch(jws_back, jws_loop as i64);
    let jws_end = a.pos();
    a.patch_branch(jws_done, jws_end as i64);
    a.patch_branch(jws_stop, jws_end as i64);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    a.ret();

    // ---- rt_json_put_byte(A0=byte) ----
    l.json_put_byte = base + a.pos();
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_LEN as i32);
    a.cmp_imm(T1, 4096);
    let jpb_full = a.jcc(Cond::Uge);
    a.patch_branch(jpb_full, l.panic_arena_cap as i64 - base as i64);
    a.load_base(T2, T0, OFF_JSON_BUF as i32);
    a.mov_rr(T3, T2);
    a.add_rr(T3, T1);
    a.store_byte(T3, 0, A0);
    a.mov_imm32(T4, 1);
    a.add_rr(T1, T4);
    a.store_base(T0, OFF_JSON_LEN as i32, T1);
    a.ret();

    // ---- rt_json_put_cp(A0=codepoint) ----
    l.json_put_cp = base + a.pos();
    a.sub_sp(24);
    a.cmp_imm(A0, 0x80);
    let jpc_ascii = a.jcc(Cond::Lt);
    a.cmp_imm(A0, 0x800);
    let jpc_two = a.jcc(Cond::Lt);
    a.mov_rr(T0, A0);
    a.mov_imm32(T1, 4096);
    a.div_s(T0, T1, T5, T6);
    a.mov_imm32(T1, 0xE0);
    a.add_rr(T5, T1);
    a.store_sp(0, T5);
    a.mov_rr(T0, T6);
    a.mov_imm32(T1, 64);
    a.div_s(T0, T1, T5, T6);
    a.mov_imm32(T1, 0x80);
    a.add_rr(T5, T1);
    a.store_sp(8, T5);
    a.add_rr(T6, T1);
    a.store_sp(16, T6);
    a.load_sp(A0, 0); rcall!(RtLabel::JsonPutByte);
    a.load_sp(A0, 8); rcall!(RtLabel::JsonPutByte);
    a.load_sp(A0, 16); rcall!(RtLabel::JsonPutByte);
    let jpc_three_done = a.jmp();
    let jpc_two_pos = a.pos();
    a.patch_branch(jpc_two, jpc_two_pos as i64);
    a.mov_rr(T0, A0);
    a.mov_imm32(T1, 64);
    a.div_s(T0, T1, T5, T6);
    a.mov_imm32(T1, 0xC0);
    a.add_rr(T5, T1);
    a.store_sp(0, T5);
    a.mov_imm32(T1, 0x80);
    a.add_rr(T6, T1);
    a.store_sp(8, T6);
    a.load_sp(A0, 0); rcall!(RtLabel::JsonPutByte);
    a.load_sp(A0, 8); rcall!(RtLabel::JsonPutByte);
    let jpc_two_done = a.jmp();
    let jpc_ascii_pos = a.pos();
    a.patch_branch(jpc_ascii, jpc_ascii_pos as i64);
    rcall!(RtLabel::JsonPutByte);
    let jpc_end = a.pos();
    a.patch_branch(jpc_three_done, jpc_end as i64);
    a.patch_branch(jpc_two_done, jpc_end as i64);
    a.add_sp(24);
    a.ret();

    // ---- rt_json_parse_string -> RET=str_id ----
    l.json_parse_string = base + a.pos();
    a.sub_sp(4128);
    a.mov_rr(T0, SP);
    a.mov_imm32(T1, 16);
    a.add_rr(T0, T1);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.store_base(T1, OFF_JSON_BUF as i32, T0);
    a.clear_r(T0);
    a.store_base(T1, OFF_JSON_LEN as i32, T0);
    a.load_base(T1, T1, OFF_JSON_CUR as i32);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let jps_oob0 = a.jcc(Cond::Uge);
    a.patch_branch(jps_oob0, l.panic_invalid as i64 - base as i64);
    a.load_u8(T3, T1, 0);
    a.cmp_imm(T3, b'"' as i32);
    let jps_bad0 = a.jcc(Cond::Ne);
    a.patch_branch(jps_bad0, l.panic_invalid as i64 - base as i64);
    a.inc_r(T1);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    let js_loop = a.pos();
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let js_oob = a.jcc(Cond::Uge);
    a.patch_branch(js_oob, l.panic_invalid as i64 - base as i64);
    a.load_u8(T3, T1, 0);
    a.inc_r(T1);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    a.cmp_imm(T3, b'"' as i32);
    let js_done_branch = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'\\' as i32);
    let js_escape = a.jcc(Cond::Eq);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::JsonPutByte);
    let js_loop_back = a.jmp();
    a.patch_branch(js_loop_back, js_loop as i64);
    let js_escape_pos = a.pos();
    a.patch_branch(js_escape, js_escape_pos as i64);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let js_esc_oob = a.jcc(Cond::Uge);
    a.patch_branch(js_esc_oob, l.panic_invalid as i64 - base as i64);
    a.load_u8(T3, T1, 0);
    a.inc_r(T1);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    a.cmp_imm(T3, b'n' as i32);
    let es_n = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b't' as i32);
    let es_t = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'r' as i32);
    let es_r = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'"' as i32);
    let es_q = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'\\' as i32);
    let es_b = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'/' as i32);
    let es_s = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'b' as i32);
    let es_bk = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'f' as i32);
    let es_f = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'u' as i32);
    let es_u = a.jcc(Cond::Eq);
    let es_bad = a.jmp();
    let es_n_pos = a.pos();
    a.patch_branch(es_n, es_n_pos as i64);
    a.mov_imm32(T4, 10);
    let es_j1 = a.jmp();
    let es_t_pos = a.pos();
    a.patch_branch(es_t, es_t_pos as i64);
    a.mov_imm32(T4, 9);
    let es_j2 = a.jmp();
    let es_r_pos = a.pos();
    a.patch_branch(es_r, es_r_pos as i64);
    a.mov_imm32(T4, 13);
    let es_j3 = a.jmp();
    let es_q_pos = a.pos();
    a.patch_branch(es_q, es_q_pos as i64);
    a.mov_imm32(T4, 34);
    let es_j4 = a.jmp();
    let es_b_pos = a.pos();
    a.patch_branch(es_b, es_b_pos as i64);
    a.mov_imm32(T4, 92);
    let es_j5 = a.jmp();
    let es_s_pos = a.pos();
    a.patch_branch(es_s, es_s_pos as i64);
    a.mov_imm32(T4, 47);
    let es_j6 = a.jmp();
    let es_bk_pos = a.pos();
    a.patch_branch(es_bk, es_bk_pos as i64);
    a.mov_imm32(T4, 8);
    let es_j7 = a.jmp();
    let es_f_pos = a.pos();
    a.patch_branch(es_f, es_f_pos as i64);
    a.mov_imm32(T4, 12);
    let es_j8 = a.jmp();
    let es_shared = a.pos();
    a.patch_branch(es_j1, es_shared as i64);
    a.patch_branch(es_j2, es_shared as i64);
    a.patch_branch(es_j3, es_shared as i64);
    a.patch_branch(es_j4, es_shared as i64);
    a.patch_branch(es_j5, es_shared as i64);
    a.patch_branch(es_j6, es_shared as i64);
    a.patch_branch(es_j7, es_shared as i64);
    a.patch_branch(es_j8, es_shared as i64);
    a.mov_rr(A0, T4);
    rcall!(RtLabel::JsonPutByte);
    let es_back = a.jmp();
    a.patch_branch(es_back, js_loop as i64);
    let es_u_pos = a.pos();
    a.patch_branch(es_u, es_u_pos as i64);
    a.clear_r(T5);
    a.clear_r(T6);
    let hx_loop = a.pos();
    a.cmp_imm(T6, 4);
    let hx_done = a.jcc(Cond::Ge);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let hx_oob = a.jcc(Cond::Uge);
    a.patch_branch(hx_oob, l.panic_invalid as i64 - base as i64);
    a.load_u8(T7, T1, 0);
    a.inc_r(T1);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    a.cmp_imm(T7, b'0' as i32);
    let hx_lt0 = a.jcc(Cond::Lt);
    a.patch_branch(hx_lt0, l.panic_invalid as i64 - base as i64);
    a.cmp_imm(T7, b'9' as i32);
    let hx_d0 = a.jcc(Cond::Le);
    a.cmp_imm(T7, b'a' as i32);
    let hx_lt_a = a.jcc(Cond::Lt);
    a.cmp_imm(T7, b'f' as i32);
    let hx_da = a.jcc(Cond::Le);
    let hx_bad1 = a.jmp();
    a.patch_branch(hx_bad1, l.panic_invalid as i64 - base as i64);
    let hx_upper = a.pos();
    a.patch_branch(hx_lt_a, hx_upper as i64);
    a.cmp_imm(T7, b'A' as i32);
    let hx_lt_a_upper = a.jcc(Cond::Lt);
    a.patch_branch(hx_lt_a_upper, l.panic_invalid as i64 - base as i64);
    a.cmp_imm(T7, b'F' as i32);
    let hx_d_a_upper = a.jcc(Cond::Le);
    let hx_bad2 = a.jmp();
    a.patch_branch(hx_bad2, l.panic_invalid as i64 - base as i64);
    let hx_d0_pos = a.pos();
    a.patch_branch(hx_d0, hx_d0_pos as i64);
    a.mov_rr(T8, T7);
    a.mov_imm32(T0, b'0' as i32);
    a.sub_rr(T8, T0);
    let hx_j0 = a.jmp();
    let hx_da_pos = a.pos();
    a.patch_branch(hx_da, hx_da_pos as i64);
    a.mov_rr(T8, T7);
    a.mov_imm32(T0, b'a' as i32);
    a.sub_rr(T8, T0);
    a.mov_imm32(T0, 10);
    a.add_rr(T8, T0);
    let hx_j1 = a.jmp();
    let hx_d_a_upper_pos = a.pos();
    a.patch_branch(hx_d_a_upper, hx_d_a_upper_pos as i64);
    a.mov_rr(T8, T7);
    a.mov_imm32(T0, b'A' as i32);
    a.sub_rr(T8, T0);
    a.mov_imm32(T0, 10);
    a.add_rr(T8, T0);
    let hx_j2 = a.jmp();
    let hx_have = a.pos();
    a.patch_branch(hx_j0, hx_have as i64);
    a.patch_branch(hx_j1, hx_have as i64);
    a.patch_branch(hx_j2, hx_have as i64);
    a.mov_imm32(T0, 16);
    a.imul_rr(T5, T0);
    a.add_rr(T5, T8);
    a.inc_r(T6);
    let hx_back = a.jmp();
    a.patch_branch(hx_back, hx_loop as i64);
    let hx_done_pos = a.pos();
    a.patch_branch(hx_done, hx_done_pos as i64);
    a.cmp_imm(T5, 0xD800);
    let sur_lt = a.jcc(Cond::Lt);
    a.cmp_imm(T5, 0xDFFF);
    let sur_le = a.jcc(Cond::Le);
    a.patch_branch(sur_le, l.panic_invalid as i64 - base as i64);
    let sur_ok = a.pos();
    a.patch_branch(sur_lt, sur_ok as i64);
    a.mov_rr(A0, T5);
    rcall!(RtLabel::JsonPutCp);
    let es_u_back = a.jmp();
    a.patch_branch(es_u_back, js_loop as i64);
    a.patch_branch(es_bad, l.panic_invalid as i64 - base as i64);
    let js_done_pos = a.pos();
    a.patch_branch(js_done_branch, js_done_pos as i64);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(A0, T0, OFF_JSON_BUF as i32);
    a.load_base(A1, T0, OFF_JSON_LEN as i32);
    rcall!(RtLabel::StrNew);
    a.add_sp(4128);
    a.ret();

    // ---- rt_json_parse_number -> RET=int ----
    l.json_parse_number = base + a.pos();
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T4, T0, OFF_JSON_CUR as i32);
    a.load_base(T3, T0, OFF_JSON_END as i32);
    a.clear_r(T6);
    a.clear_r(T7);
    a.clear_r(T2);
    a.cmp_rr(T4, T3);
    let jn_eof = a.jcc(Cond::Uge);
    a.patch_branch(jn_eof, l.panic_invalid as i64 - base as i64);
    a.load_u8(T1, T4, 0);
    a.cmp_imm(T1, b'-' as i32);
    let jn_not_minus = a.jcc(Cond::Ne);
    a.mov_imm32(T6, 1);
    a.inc_r(T4);
    let jn_digit_loop = a.pos();
    a.patch_branch(jn_not_minus, jn_digit_loop as i64);
    a.cmp_rr(T4, T3);
    let jn_digits_end = a.jcc(Cond::Uge);
    a.load_u8(T1, T4, 0);
    a.cmp_imm(T1, b'0' as i32);
    let jn_lt = a.jcc(Cond::Lt);
    a.cmp_imm(T1, b'9' as i32);
    let jn_gt = a.jcc(Cond::Gt);
    a.mov_imm32(T0, b'0' as i32);
    a.sub_rr(T1, T0);
    a.mov_rr(T5, T7);
    a.mov_imm32(T0, 10);
    let jn_mul_ov = a.imul_checked(T5, T0);
    a.patch_branch(jn_mul_ov, l.panic_overflow as i64 - base as i64);
    let jn_add_ov = a.add_checked(T5, T1);
    a.patch_branch(jn_add_ov, l.panic_overflow as i64 - base as i64);
    a.mov_rr(T7, T5);
    a.inc_r(T2);
    a.inc_r(T4);
    let jn_back = a.jmp();
    a.patch_branch(jn_back, jn_digit_loop as i64);
    let jn_after_digits = a.pos();
    a.patch_branch(jn_digits_end, jn_after_digits as i64);
    a.patch_branch(jn_lt, jn_after_digits as i64);
    a.patch_branch(jn_gt, jn_after_digits as i64);
    a.test_rr(T2, T2);
    let jn_no_digit = a.jcc(Cond::Eq);
    a.patch_branch(jn_no_digit, l.panic_invalid as i64 - base as i64);
    a.cmp_rr(T4, T3);
    let jn_frac_skip = a.jcc(Cond::Uge);
    a.load_u8(T1, T4, 0);
    a.cmp_imm(T1, b'.' as i32);
    let jn_no_dot = a.jcc(Cond::Ne);
    a.inc_r(T4);
    let jn_frac_loop = a.pos();
    a.cmp_rr(T4, T3);
    let jn_frac_done = a.jcc(Cond::Uge);
    a.load_u8(T1, T4, 0);
    a.cmp_imm(T1, b'0' as i32);
    let jn_frac_lt = a.jcc(Cond::Lt);
    a.cmp_imm(T1, b'9' as i32);
    let jn_frac_gt = a.jcc(Cond::Gt);
    a.inc_r(T4);
    let jn_frac_back = a.jmp();
    a.patch_branch(jn_frac_back, jn_frac_loop as i64);
    let jn_frac_end = a.pos();
    a.patch_branch(jn_frac_done, jn_frac_end as i64);
    a.patch_branch(jn_frac_lt, jn_frac_end as i64);
    a.patch_branch(jn_frac_gt, jn_frac_end as i64);
    let jn_after_frac = a.pos();
    a.patch_branch(jn_no_dot, jn_after_frac as i64);
    a.patch_branch(jn_frac_skip, jn_after_frac as i64);
    a.cmp_rr(T4, T3);
    let jn_exp_skip = a.jcc(Cond::Uge);
    a.load_u8(T1, T4, 0);
    a.cmp_imm(T1, b'e' as i32);
    let jn_e1 = a.jcc(Cond::Eq);
    a.cmp_imm(T1, b'E' as i32);
    let jn_e2 = a.jcc(Cond::Eq);
    let jn_no_exp = a.jmp();
    let jn_exp_pos = a.pos();
    a.patch_branch(jn_e1, jn_exp_pos as i64);
    a.patch_branch(jn_e2, jn_exp_pos as i64);
    a.inc_r(T4);
    a.cmp_rr(T4, T3);
    let jn_exp_eof = a.jcc(Cond::Uge);
    a.patch_branch(jn_exp_eof, l.panic_invalid as i64 - base as i64);
    a.load_u8(T1, T4, 0);
    a.cmp_imm(T1, b'+' as i32);
    let jn_plus = a.jcc(Cond::Eq);
    a.cmp_imm(T1, b'-' as i32);
    let jn_minus = a.jcc(Cond::Eq);
    let jn_nosign = a.jmp();
    let jn_sign_pos = a.pos();
    a.patch_branch(jn_plus, jn_sign_pos as i64);
    a.patch_branch(jn_minus, jn_sign_pos as i64);
    a.inc_r(T4);
    let jn_exp_loop = a.pos();
    a.patch_branch(jn_nosign, jn_exp_loop as i64);
    a.cmp_rr(T4, T3);
    let jn_exp_done = a.jcc(Cond::Uge);
    a.load_u8(T1, T4, 0);
    a.cmp_imm(T1, b'0' as i32);
    let jn_exp_lt = a.jcc(Cond::Lt);
    a.cmp_imm(T1, b'9' as i32);
    let jn_exp_gt = a.jcc(Cond::Gt);
    a.inc_r(T4);
    let jn_exp_back = a.jmp();
    a.patch_branch(jn_exp_back, jn_exp_loop as i64);
    let jn_exp_end = a.pos();
    a.patch_branch(jn_exp_done, jn_exp_end as i64);
    a.patch_branch(jn_exp_lt, jn_exp_end as i64);
    a.patch_branch(jn_exp_gt, jn_exp_end as i64);
    a.patch_branch(jn_exp_skip, jn_exp_end as i64);
    a.patch_branch(jn_no_exp, jn_exp_end as i64);
    a.test_rr(T6, T6);
    let jn_pos = a.jcc(Cond::Eq);
    let jn_neg_ov = a.neg_checked(T7);
    a.patch_branch(jn_neg_ov, l.panic_overflow as i64 - base as i64);
    let jn_after_neg = a.pos();
    a.patch_branch(jn_pos, jn_after_neg as i64);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.store_base(T0, OFF_JSON_CUR as i32, T4);
    a.mov_rr(RET, T7);
    a.ret();

    // ---- rt_json_parse_value -> RET=json_id ----
    l.json_parse_value = base + a.pos();
    rcall!(RtLabel::JsonSkipWs);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let pv_empty = a.jcc(Cond::Uge);
    a.patch_branch(pv_empty, l.panic_invalid as i64 - base as i64);
    a.load_u8(T3, T1, 0);
    a.cmp_imm(T3, b'{' as i32);
    let pv_obj = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'[' as i32);
    let pv_arr = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'"' as i32);
    let pv_str = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b't' as i32);
    let pv_true = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'f' as i32);
    let pv_false = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'n' as i32);
    let pv_null = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'-' as i32);
    let pv_num1 = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'0' as i32);
    let pv_lt0 = a.jcc(Cond::Lt);
    a.patch_branch(pv_lt0, l.panic_invalid as i64 - base as i64);
    a.cmp_imm(T3, b'9' as i32);
    let pv_num_digit = a.jcc(Cond::Le);
    let pv_bad = a.jmp();
    a.patch_branch(pv_bad, l.panic_invalid as i64 - base as i64);
    let pv_obj_pos = a.pos();
    a.patch_branch(pv_obj, pv_obj_pos as i64);
    rcall!(RtLabel::JsonParseObject);
    a.ret();
    let pv_arr_pos = a.pos();
    a.patch_branch(pv_arr, pv_arr_pos as i64);
    rcall!(RtLabel::JsonParseArray);
    a.ret();
    let pv_str_pos = a.pos();
    a.patch_branch(pv_str, pv_str_pos as i64);
    rcall!(RtLabel::JsonParseString);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::JsonStr);
    a.ret();
    let pv_true_pos = a.pos();
    a.patch_branch(pv_true, pv_true_pos as i64);
    a.mov_rr(T4, T1);
    a.mov_imm32(T5, 4);
    a.add_rr(T4, T5);
    a.cmp_rr(T4, T2);
    let pv_true_oob = a.jcc(Cond::Ugt);
    a.patch_branch(pv_true_oob, l.panic_invalid as i64 - base as i64);
    a.load_u32(T4, T1, 0);
    a.mov_imm64(T5, 0x65757274);
    a.cmp_rr(T4, T5);
    let pv_true_bad = a.jcc(Cond::Ne);
    a.patch_branch(pv_true_bad, l.panic_invalid as i64 - base as i64);
    a.mov_imm32(T5, 4);
    a.add_rr(T1, T5);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    a.mov_imm32(A0, 1);
    a.mov_imm32(A1, 1);
    rcall!(RtLabel::JsonMake);
    a.ret();
    let pv_false_pos = a.pos();
    a.patch_branch(pv_false, pv_false_pos as i64);
    a.mov_rr(T4, T1);
    a.mov_imm32(T5, 5);
    a.add_rr(T4, T5);
    a.cmp_rr(T4, T2);
    let pv_false_oob = a.jcc(Cond::Ugt);
    a.patch_branch(pv_false_oob, l.panic_invalid as i64 - base as i64);
    a.load_u32(T4, T1, 0);
    a.mov_imm64(T5, 0x736C6166);
    a.cmp_rr(T4, T5);
    let pv_false_b1 = a.jcc(Cond::Ne);
    a.patch_branch(pv_false_b1, l.panic_invalid as i64 - base as i64);
    a.load_u8(T4, T1, 4);
    a.cmp_imm(T4, b'e' as i32);
    let pv_false_b2 = a.jcc(Cond::Ne);
    a.patch_branch(pv_false_b2, l.panic_invalid as i64 - base as i64);
    a.mov_imm32(T5, 5);
    a.add_rr(T1, T5);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    a.mov_imm32(A0, 1);
    a.clear_r(A1);
    rcall!(RtLabel::JsonMake);
    a.ret();
    let pv_null_pos = a.pos();
    a.patch_branch(pv_null, pv_null_pos as i64);
    a.mov_rr(T4, T1);
    a.mov_imm32(T5, 4);
    a.add_rr(T4, T5);
    a.cmp_rr(T4, T2);
    let pv_null_oob = a.jcc(Cond::Ugt);
    a.patch_branch(pv_null_oob, l.panic_invalid as i64 - base as i64);
    a.load_u32(T4, T1, 0);
    a.mov_imm64(T5, 0x6C6C756E);
    a.cmp_rr(T4, T5);
    let pv_null_bad = a.jcc(Cond::Ne);
    a.patch_branch(pv_null_bad, l.panic_invalid as i64 - base as i64);
    a.mov_imm32(T5, 4);
    a.add_rr(T1, T5);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    a.clear_r(A0);
    a.clear_r(A1);
    rcall!(RtLabel::JsonMake);
    a.ret();
    let pv_num_pos = a.pos();
    a.patch_branch(pv_num1, pv_num_pos as i64);
    a.patch_branch(pv_num_digit, pv_num_pos as i64);
    rcall!(RtLabel::JsonParseNumber);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::JsonInt);
    a.ret();

    // ---- rt_json_parse_array -> RET=json_id ----
    l.json_parse_array = base + a.pos();
    a.sub_sp(24);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let ja_oob = a.jcc(Cond::Uge);
    a.patch_branch(ja_oob, l.panic_invalid as i64 - base as i64);
    a.load_u8(T3, T1, 0);
    a.cmp_imm(T3, b'[' as i32);
    let ja_bad = a.jcc(Cond::Ne);
    a.patch_branch(ja_bad, l.panic_invalid as i64 - base as i64);
    a.inc_r(T1);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    a.clear_r(A0);
    a.clear_r(A1);
    rcall!(RtLabel::RangeMake);
    a.store_sp(0, RET);
    rcall!(RtLabel::JsonSkipWs);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let ja_eof0 = a.jcc(Cond::Uge);
    a.patch_branch(ja_eof0, l.panic_invalid as i64 - base as i64);
    a.load_u8(T3, T1, 0);
    a.cmp_imm(T3, b']' as i32);
    let ja_empty = a.jcc(Cond::Eq);
    let ja_loop = a.pos();
    rcall!(RtLabel::JsonParseValue);
    a.load_sp(T0, 0);
    a.mov_rr(A1, RET);
    a.mov_rr(A0, T0);
    rcall!(RtLabel::ListPush);
    rcall!(RtLabel::JsonSkipWs);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let ja_eof1 = a.jcc(Cond::Uge);
    a.patch_branch(ja_eof1, l.panic_invalid as i64 - base as i64);
    a.load_u8(T3, T1, 0);
    a.cmp_imm(T3, b',' as i32);
    let ja_comma = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b']' as i32);
    let ja_close = a.jcc(Cond::Eq);
    let ja_sep_bad = a.jmp();
    a.patch_branch(ja_sep_bad, l.panic_invalid as i64 - base as i64);
    let ja_comma_pos = a.pos();
    a.patch_branch(ja_comma, ja_comma_pos as i64);
    a.inc_r(T1);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    rcall!(RtLabel::JsonSkipWs);
    let ja_back = a.jmp();
    a.patch_branch(ja_back, ja_loop as i64);
    let ja_close_pos = a.pos();
    a.patch_branch(ja_close, ja_close_pos as i64);
    a.inc_r(T1);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    let ja_to_fin = a.jmp();
    let ja_empty_pos = a.pos();
    a.patch_branch(ja_empty, ja_empty_pos as i64);
    a.inc_r(T1);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    let ja_finish = a.pos();
    a.patch_branch(ja_to_fin, ja_finish as i64);
    a.load_sp(A1, 0);
    a.mov_imm32(A0, 4);
    rcall!(RtLabel::JsonMake);
    a.add_sp(24);
    a.ret();

    // ---- rt_json_parse_object -> RET=json_id ----
    l.json_parse_object = base + a.pos();
    a.sub_sp(32);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let jo_oob = a.jcc(Cond::Uge);
    a.patch_branch(jo_oob, l.panic_invalid as i64 - base as i64);
    a.load_u8(T3, T1, 0);
    a.cmp_imm(T3, b'{' as i32);
    let jo_bad = a.jcc(Cond::Ne);
    a.patch_branch(jo_bad, l.panic_invalid as i64 - base as i64);
    a.inc_r(T1);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    a.clear_r(A0);
    rcall!(RtLabel::MapNew);
    a.store_sp(0, RET);
    rcall!(RtLabel::JsonSkipWs);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let jo_eof0 = a.jcc(Cond::Uge);
    a.patch_branch(jo_eof0, l.panic_invalid as i64 - base as i64);
    a.load_u8(T3, T1, 0);
    a.cmp_imm(T3, b'}' as i32);
    let jo_empty = a.jcc(Cond::Eq);
    let jo_loop = a.pos();
    rcall!(RtLabel::JsonSkipWs);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let jo_key_eof = a.jcc(Cond::Uge);
    a.patch_branch(jo_key_eof, l.panic_invalid as i64 - base as i64);
    a.load_u8(T3, T1, 0);
    a.cmp_imm(T3, b'"' as i32);
    let jo_key_bad = a.jcc(Cond::Ne);
    a.patch_branch(jo_key_bad, l.panic_invalid as i64 - base as i64);
    rcall!(RtLabel::JsonParseString);
    a.store_sp(8, RET);
    rcall!(RtLabel::JsonSkipWs);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let jo_colon_eof = a.jcc(Cond::Uge);
    a.patch_branch(jo_colon_eof, l.panic_invalid as i64 - base as i64);
    a.load_u8(T3, T1, 0);
    a.cmp_imm(T3, b':' as i32);
    let jo_colon_bad = a.jcc(Cond::Ne);
    a.patch_branch(jo_colon_bad, l.panic_invalid as i64 - base as i64);
    a.inc_r(T1);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    rcall!(RtLabel::JsonParseValue);
    a.mov_rr(A3, RET);
    a.load_sp(A0, 0);
    a.mov_imm32(A1, 1);
    a.load_sp(A2, 8);
    rcall!(RtLabel::MapSet);
    rcall!(RtLabel::JsonSkipWs);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let jo_sep_eof = a.jcc(Cond::Uge);
    a.patch_branch(jo_sep_eof, l.panic_invalid as i64 - base as i64);
    a.load_u8(T3, T1, 0);
    a.cmp_imm(T3, b',' as i32);
    let jo_comma = a.jcc(Cond::Eq);
    a.cmp_imm(T3, b'}' as i32);
    let jo_close = a.jcc(Cond::Eq);
    let jo_sep_bad = a.jmp();
    a.patch_branch(jo_sep_bad, l.panic_invalid as i64 - base as i64);
    let jo_comma_pos = a.pos();
    a.patch_branch(jo_comma, jo_comma_pos as i64);
    a.inc_r(T1);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    let jo_back = a.jmp();
    a.patch_branch(jo_back, jo_loop as i64);
    let jo_close_pos = a.pos();
    a.patch_branch(jo_close, jo_close_pos as i64);
    a.inc_r(T1);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    let jo_to_fin = a.jmp();
    let jo_empty_pos = a.pos();
    a.patch_branch(jo_empty, jo_empty_pos as i64);
    a.inc_r(T1);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    let jo_finish = a.pos();
    a.patch_branch(jo_to_fin, jo_finish as i64);
    a.load_sp(A1, 0);
    a.mov_imm32(A0, 5);
    rcall!(RtLabel::JsonMake);
    a.add_sp(32);
    a.ret();

    // ---- rt_json_parse(A0=str_id) -> RET=json_id ----
    l.json_parse = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T7, 3);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.store_base(T0, OFF_JSON_CUR as i32, T1);
    a.add_rr(T1, T2);
    a.store_base(T0, OFF_JSON_END as i32, T1);
    rcall!(RtLabel::JsonSkipWs);
    rcall!(RtLabel::JsonParseValue);
    a.sub_sp(16);
    a.store_sp(0, RET);
    rcall!(RtLabel::JsonSkipWs);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_JSON_CUR as i32);
    a.load_base(T2, T0, OFF_JSON_END as i32);
    a.cmp_rr(T1, T2);
    let jp_tail = a.jcc(Cond::Ne);
    a.patch_branch(jp_tail, l.panic_invalid as i64 - base as i64);
    a.load_sp(RET, 0);
    a.add_sp(16);
    a.ret();

    // ---- rt_json_index(A0=json_id, A1=key_tag, A2=key) -> RET=json_id ----
    l.json_index = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    a.load_base(T2, T1, 0);
    a.load_base(T3, T1, 8);
    a.cmp_imm(T2, 4);
    let ji_arr = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 5);
    let ji_obj = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 6);
    let ji_bytes = a.jcc(Cond::Eq);
    let ji_bad = a.jmp();
    a.patch_branch(ji_bad, l.panic_invalid as i64 - base as i64);
    let ji_arr_pos = a.pos();
    a.patch_branch(ji_arr, ji_arr_pos as i64);
    a.cmp_imm(A1, 0);
    let ji_arr_bad = a.jcc(Cond::Ne);
    a.patch_branch(ji_arr_bad, l.panic_invalid as i64 - base as i64);
    a.mov_rr(A0, T3);
    a.mov_rr(A1, A2);
    rcall!(RtLabel::ListGet);
    a.ret();
    let ji_obj_pos = a.pos();
    a.patch_branch(ji_obj, ji_obj_pos as i64);
    a.cmp_imm(A1, 1);
    let ji_obj_bad = a.jcc(Cond::Ne);
    a.patch_branch(ji_obj_bad, l.panic_invalid as i64 - base as i64);
    a.mov_rr(A0, T3);
    a.mov_imm32(A1, 1);
    rcall!(RtLabel::MapGet);
    a.cmp_imm(RET, 0);
    let ji_miss = a.jcc(Cond::Eq);
    a.ret();
    let ji_miss_pos = a.pos();
    a.patch_branch(ji_miss, ji_miss_pos as i64);
    a.clear_r(A0);
    a.clear_r(A1);
    rcall!(RtLabel::JsonMake);
    a.ret();
    let ji_bytes_pos = a.pos();
    a.patch_branch(ji_bytes, ji_bytes_pos as i64);
    a.mov_rr(A0, T3);
    a.mov_rr(A1, A2);
    let p = a.call();
    a.patch_branch(p, l.bytes_get as i64 - base as i64);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::JsonInt);
    a.ret();

    // ---- rt_json_index_dyn(A0=json_id, A1=key_json_id) -> RET=json_id ----
    l.json_index_dyn = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
    a.sub_sp(16);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, A1, 3);
    a.load_base(T2, T1, 0);
    a.load_base(T3, T1, 8);
    a.cmp_imm(T2, 3);
    let jid_str = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 2);
    let jid_int = a.jcc(Cond::Eq);
    let jid_bad = a.jmp();
    a.patch_branch(jid_bad, l.panic_invalid as i64 - base as i64);
    let jid_int_pos = a.pos();
    a.patch_branch(jid_int, jid_int_pos as i64);
    a.load_sp(A0, 0);
    a.clear_r(A1);
    a.mov_rr(A2, T3);
    rcall!(RtLabel::JsonIndex);
    a.add_sp(16);
    a.ret();
    let jid_str_pos = a.pos();
    a.patch_branch(jid_str, jid_str_pos as i64);
    a.load_sp(A0, 0);
    a.mov_imm32(A1, 1);
    a.mov_rr(A2, T3);
    rcall!(RtLabel::JsonIndex);
    a.add_sp(16);
    a.ret();

    // ---- rt_json_keys(A0=json_id) -> RET=str_list_id ----
    l.json_keys = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    a.load_base(T2, T1, 0);
    a.cmp_imm(T2, 5);
    let jk_bad = a.jcc(Cond::Ne);
    a.patch_branch(jk_bad, l.panic_invalid as i64 - base as i64);
    a.load_base(A0, T1, 8);
    let p = a.call();
    a.patch_branch(p, l.map_keys as i64 - base as i64);
    a.ret();

    // ---- rt_json_has(A0=json_id, A1=key_tag, A2=key) -> RET 0/1 ----
    l.json_has = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    a.load_base(T2, T1, 0);
    a.cmp_imm(T2, 5);
    let jh_bad = a.jcc(Cond::Ne);
    a.patch_branch(jh_bad, l.panic_invalid as i64 - base as i64);
    a.load_base(A0, T1, 8);
    let p = a.call();
    a.patch_branch(p, l.map_has as i64 - base as i64);
    a.ret();

    // ---- rt_json_del(A0=json_id, A1=key_tag, A2=key) -> RET ----
    l.json_del = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    a.load_base(T2, T1, 0);
    a.cmp_imm(T2, 5);
    let jd_bad = a.jcc(Cond::Ne);
    a.patch_branch(jd_bad, l.panic_invalid as i64 - base as i64);
    a.load_base(A0, T1, 8);
    let p = a.call();
    a.patch_branch(p, l.map_del as i64 - base as i64);
    a.ret();

    // ---- rt_json_push(A0=json_id, A1=value_json_id) -> RET=json_id ----
    l.json_push = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
    a.sub_sp(32);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, A0, 3);
    a.load_base(T2, T1, 0);
    a.store_sp(16, T1);
    a.cmp_imm(T2, 4);
    let jp_arr = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 6);
    let jp_bytes = a.jcc(Cond::Eq);
    let jp_bad = a.jmp();
    a.patch_branch(jp_bad, l.panic_invalid as i64 - base as i64);
    let jp_arr_pos = a.pos();
    a.patch_branch(jp_arr, jp_arr_pos as i64);
    a.load_base(T3, T1, 8);
    a.mov_rr(A0, T3);
    a.load_sp(A1, 8);
    let p = a.call();
    a.patch_branch(p, l.list_push as i64 - base as i64);
    a.load_sp(RET, 0);
    a.add_sp(32);
    a.ret();
    let jp_bytes_pos = a.pos();
    a.patch_branch(jp_bytes, jp_bytes_pos as i64);
    a.load_sp(T4, 16);
    a.load_base(T3, T4, 8);
    a.store_sp(24, T3);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_sp(T5, 8);
    a.load_indexed(T6, T0, T5, 3);
    a.load_base(T7, T6, 8);
    a.load_sp(A0, 24);
    a.mov_rr(A1, T7);
    let p = a.call();
    a.patch_branch(p, l.bytes_push as i64 - base as i64);
    a.load_sp(RET, 0);
    a.add_sp(32);
    a.ret();

    // ---- rt_json_pop(A0=json_id) -> RET=json_id ----
    l.json_pop = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    a.load_base(T2, T1, 0);
    a.cmp_imm(T2, 4);
    let jpop_bad = a.jcc(Cond::Ne);
    a.patch_branch(jpop_bad, l.panic_invalid as i64 - base as i64);
    a.load_base(A0, T1, 8);
    let p = a.call();
    a.patch_branch(p, l.list_pop as i64 - base as i64);
    a.ret();

    // ---- rt_json_len(A0=json_id) -> RET=count ----
    l.json_len = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    a.load_base(T2, T1, 0);
    a.load_base(T3, T1, 8);
    a.cmp_imm(T2, 4);
    let jl_arr = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 5);
    let jl_obj = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 6);
    let jl_bytes = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 3);
    let jl_str = a.jcc(Cond::Eq);
    let jl_bad = a.jmp();
    a.patch_branch(jl_bad, l.panic_invalid as i64 - base as i64);
    let jl_arr_pos = a.pos();
    a.patch_branch(jl_arr, jl_arr_pos as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::ListLen);
    a.ret();
    let jl_obj_pos = a.pos();
    a.patch_branch(jl_obj, jl_obj_pos as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::MapLen);
    a.ret();
    let jl_bytes_pos = a.pos();
    a.patch_branch(jl_bytes, jl_bytes_pos as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::BytesLen);
    a.ret();
    let jl_str_pos = a.pos();
    a.patch_branch(jl_str, jl_str_pos as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::StrLen);
    a.ret();

    // ---- rt_json_display(A0=json_id) -> RET=str_id ----
    l.json_display = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    a.load_base(T2, T1, 0);
    a.load_base(T3, T1, 8);
    a.cmp_imm(T2, 0);
    let jd_null = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 1);
    let jd_bool = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 2);
    let jd_int = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 3);
    let jd_str = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 6);
    let jd_bytes = a.jcc(Cond::Eq);
    let jd_bad = a.jmp();
    a.patch_branch(jd_bad, l.panic_invalid as i64 - base as i64);
    let jd_null_pos = a.pos();
    a.patch_branch(jd_null, jd_null_pos as i64);
    a.mov_imm64(RET, STR_NULL as u64);
    a.ret();
    let jd_bool_pos = a.pos();
    a.patch_branch(jd_bool, jd_bool_pos as i64);
    a.test_rr(T3, T3);
    let jd_false = a.jcc(Cond::Eq);
    a.mov_imm64(RET, STR_TRUE as u64);
    a.ret();
    let jd_false_pos = a.pos();
    a.patch_branch(jd_false, jd_false_pos as i64);
    a.mov_imm64(RET, STR_FALSE as u64);
    a.ret();
    let jd_int_pos = a.pos();
    a.patch_branch(jd_int, jd_int_pos as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::I64ToStr);
    a.ret();
    let jd_str_pos = a.pos();
    a.patch_branch(jd_str, jd_str_pos as i64);
    a.mov_rr(RET, T3);
    a.ret();
    let jd_bytes_pos = a.pos();
    a.patch_branch(jd_bytes, jd_bytes_pos as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::BytesDisplay);
    a.ret();

    // ---- rt_json_truthy(A0=json_id) -> RET 0/1 ----
    l.json_truthy = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    a.load_base(T2, T1, 0);
    a.load_base(T3, T1, 8);
    a.cmp_imm(T2, 0);
    let jt_null = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 1);
    let jt_bool = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 2);
    let jt_int = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 3);
    let jt_str = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 4);
    let jt_arr = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 6);
    let jt_bytes = a.jcc(Cond::Eq);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::MapLen);
    a.test_rr(RET, RET);
    a.setcc(Cond::Ne, RET);
    a.ret();
    let jt_null_pos = a.pos();
    a.patch_branch(jt_null, jt_null_pos as i64);
    a.clear_r(RET);
    a.ret();
    let jt_bool_pos = a.pos();
    a.patch_branch(jt_bool, jt_bool_pos as i64);
    a.mov_rr(RET, T3);
    a.ret();
    let jt_int_pos = a.pos();
    a.patch_branch(jt_int, jt_int_pos as i64);
    a.test_rr(T3, T3);
    a.setcc(Cond::Ne, RET);
    a.ret();
    let jt_str_pos = a.pos();
    a.patch_branch(jt_str, jt_str_pos as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::StrLen);
    a.test_rr(RET, RET);
    a.setcc(Cond::Ne, RET);
    a.ret();
    let jt_arr_pos = a.pos();
    a.patch_branch(jt_arr, jt_arr_pos as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::ListLen);
    a.test_rr(RET, RET);
    a.setcc(Cond::Ne, RET);
    a.ret();
    let jt_bytes_pos = a.pos();
    a.patch_branch(jt_bytes, jt_bytes_pos as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::BytesLen);
    a.test_rr(RET, RET);
    a.setcc(Cond::Ne, RET);
    a.ret();

    // ---- rt_json_to_int(A0=json_id) -> RET=i64 ----
    l.json_to_int = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    a.load_base(T2, T1, 0);
    a.load_base(T3, T1, 8);
    a.cmp_imm(T2, 2);
    let jti_int = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 1);
    let jti_bool = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 3);
    let jti_str = a.jcc(Cond::Eq);
    let jti_bad = a.jmp();
    a.patch_branch(jti_bad, l.panic_invalid as i64 - base as i64);
    let jti_int_pos = a.pos();
    a.patch_branch(jti_int, jti_int_pos as i64);
    a.mov_rr(RET, T3);
    a.ret();
    let jti_bool_pos = a.pos();
    a.patch_branch(jti_bool, jti_bool_pos as i64);
    a.mov_rr(RET, T3);
    a.ret();
    let jti_str_pos = a.pos();
    a.patch_branch(jti_str, jti_str_pos as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::StrToInt);
    a.ret();

    // ---- rt_json_add(A0=a_json, A1=b_json) -> RET=json_id ----
    // 与 VM 对齐：任一方为 str 时拼接字符串，否则整数相加。
    l.json_add = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
    a.sub_sp(48);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, A0, 3);
    a.load_base(T2, T1, 0);
    a.load_base(T3, T1, 8);
    a.store_sp(16, T2);
    a.store_sp(24, T3);
    a.load_sp(A1, 8);
    a.load_indexed(T1, T0, A1, 3);
    a.load_base(T4, T1, 0);
    a.load_base(T5, T1, 8);
    a.store_sp(32, T4);
    a.store_sp(40, T5);
    a.cmp_imm(T2, 3);
    let jadd_str_a = a.jcc(Cond::Eq);
    a.cmp_imm(T4, 3);
    let jadd_str_b = a.jcc(Cond::Eq);
    a.load_sp(T3, 24);
    a.load_sp(T5, 40);
    let over = a.add_checked(T3, T5);
    a.patch_branch(over, l.panic_overflow as i64 - base as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::JsonInt);
    a.add_sp(48);
    a.ret();
    let jadd_str_pos = a.pos();
    a.patch_branch(jadd_str_a, jadd_str_pos as i64);
    a.patch_branch(jadd_str_b, jadd_str_pos as i64);
    a.mov_imm32(A0, 14);
    a.load_sp(A1, 0);
    a.mov_imm32(A2, 14);
    a.load_sp(A3, 8);
    rcall!(RtLabel::Cat);
    a.mov_rr(A1, RET);
    a.mov_imm32(A0, 3);
    rcall!(RtLabel::JsonMake);
    a.add_sp(48);
    a.ret();

    // ---- rt_json_arith(A0=op, A1=a_json, A2=b_json) -> RET=json_id ----
    // op: 0=sub, 1=mul, 2=div, 3=mod
    l.json_sub = base + a.pos();
    a.sub_sp(32);
    a.store_sp(0, A1);
    a.store_sp(8, A2);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, A1, 3);
    a.load_base(T3, T1, 8);
    a.load_sp(A2, 8);
    a.load_indexed(T1, T0, A2, 3);
    a.load_base(T5, T1, 8);
    a.load_sp(RET, 0);
    a.cmp_imm(A0, 0);
    let ja_sub = a.jcc(Cond::Eq);
    a.cmp_imm(A0, 1);
    let ja_mul = a.jcc(Cond::Eq);
    a.cmp_imm(A0, 2);
    let ja_div = a.jcc(Cond::Eq);
    // mod
    a.test_rr(T5, T5);
    let mod_zero = a.jcc(Cond::Eq);
    a.patch_branch(mod_zero, l.panic_div0 as i64 - base as i64);
    a.div_s(T3, T5, RET, T0);
    a.mov_rr(RET, T0);
    let ja_done = a.jmp();
    let ja_sub_pos = a.pos();
    a.patch_branch(ja_sub, ja_sub_pos as i64);
    a.mov_rr(RET, T3);
    let over = a.sub_checked(RET, T5);
    a.patch_branch(over, l.panic_overflow as i64 - base as i64);
    let ja_sub_done = a.jmp();
    let ja_mul_pos = a.pos();
    a.patch_branch(ja_mul, ja_mul_pos as i64);
    a.mov_rr(RET, T3);
    let over = a.imul_checked(RET, T5);
    a.patch_branch(over, l.panic_overflow as i64 - base as i64);
    let ja_mul_done = a.jmp();
    let ja_div_pos = a.pos();
    a.patch_branch(ja_div, ja_div_pos as i64);
    a.test_rr(T5, T5);
    let div_zero = a.jcc(Cond::Eq);
    a.patch_branch(div_zero, l.panic_div0 as i64 - base as i64);
    a.mov_imm64(T0, 0x8000_0000_0000_0000);
    a.cmp_rr(T3, T0);
    let not_min = a.jcc(Cond::Ne);
    a.cmp_imm(T5, -1);
    let min_neg = a.jcc(Cond::Eq);
    a.patch_branch(min_neg, l.panic_overflow as i64 - base as i64);
    a.patch_branch(not_min, a.pos() as i64);
    a.div_s(T3, T5, RET, T0);
    let ja_div_done = a.jmp();
    let ja_done_pos = a.pos();
    a.patch_branch(ja_done, ja_done_pos as i64);
    a.patch_branch(ja_sub_done, ja_done_pos as i64);
    a.patch_branch(ja_mul_done, ja_done_pos as i64);
    a.patch_branch(ja_div_done, ja_done_pos as i64);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::JsonInt);
    a.add_sp(32);
    a.ret();

    // ---- rt_json_neg(A0=json_id) -> RET=json_id ----
    l.json_neg = base + a.pos();
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    a.load_base(T3, T1, 8);
    let neg_over = a.neg_checked(T3);
    a.patch_branch(neg_over, l.panic_overflow as i64 - base as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::JsonInt);
    a.ret();

    // ---- rt_json_eq(A0=a_json, A1=b_json) -> RET 0/1 ----
    // 结构相等：整数/布尔按值比较，字符串按内容比较，其它按 kind 与内存地址。
    l.json_eq = base + a.pos();
    a.sub_sp(32);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, A0, 3);
    a.load_base(T2, T1, 0);
    a.load_base(T3, T1, 8);
    a.store_sp(16, T2);
    a.store_sp(24, T3);
    a.load_sp(A1, 8);
    a.load_indexed(T1, T0, A1, 3);
    a.load_base(T4, T1, 0);
    a.load_base(T5, T1, 8);
    a.cmp_rr(T2, T4);
    let jeq_kind_diff = a.jcc(Cond::Ne);
    a.cmp_imm(T2, 0);
    let jeq_null = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 3);
    let jeq_str = a.jcc(Cond::Eq);
    a.cmp_rr(T3, T5);
    let jeq_same = a.jcc(Cond::Eq);
    let jeq_diff = a.jmp();
    let jeq_same_pos = a.pos();
    a.patch_branch(jeq_same, jeq_same_pos as i64);
    let jeq_null_pos = a.pos();
    a.patch_branch(jeq_null, jeq_null_pos as i64);
    a.mov_imm32(RET, 1);
    a.add_sp(32);
    a.ret();
    let jeq_diff_pos = a.pos();
    a.patch_branch(jeq_diff, jeq_diff_pos as i64);
    a.patch_branch(jeq_kind_diff, jeq_diff_pos as i64);
    a.clear_r(RET);
    a.add_sp(32);
    a.ret();
    let jeq_str_pos = a.pos();
    a.patch_branch(jeq_str, jeq_str_pos as i64);
    a.load_sp(A0, 24);
    a.load_sp(A1, 8);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, A1, 3);
    a.load_base(A1, T1, 8);
    rcall!(RtLabel::StrEq);
    a.add_sp(32);
    a.ret();

    // ---- rt_json_cmp(A0=a_json, A1=b_json) -> RET -1/0/1 ----
    l.json_cmp = base + a.pos();
    a.sub_sp(24);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, A0, 3);
    a.load_base(T2, T1, 0);
    a.load_base(T3, T1, 8);
    a.store_sp(16, T2);
    a.load_sp(A1, 8);
    a.load_indexed(T1, T0, A1, 3);
    a.load_base(T4, T1, 0);
    a.load_base(T5, T1, 8);
    a.cmp_imm(T2, 3);
    let jcmp_str = a.jcc(Cond::Eq);
    a.cmp_rr(T3, T5);
    let jcmp_lt = a.jcc(Cond::Lt);
    let jcmp_gt = a.jcc(Cond::Gt);
    a.clear_r(RET);
    a.add_sp(24);
    a.ret();
    let jcmp_lt_pos = a.pos();
    a.patch_branch(jcmp_lt, jcmp_lt_pos as i64);
    a.mov_imm32(RET, -1);
    a.add_sp(24);
    a.ret();
    let jcmp_gt_pos = a.pos();
    a.patch_branch(jcmp_gt, jcmp_gt_pos as i64);
    a.mov_imm32(RET, 1);
    a.add_sp(24);
    a.ret();
    let jcmp_str_pos = a.pos();
    a.patch_branch(jcmp_str, jcmp_str_pos as i64);
    a.mov_rr(A0, T3);
    a.mov_rr(A1, T5);
    rcall!(RtLabel::StrCmp);
    a.add_sp(24);
    a.ret();

    // ---- rt_json_cat(A0=id1, A1=id2) -> RET=string_id ----
    l.json_cat = base + a.pos();
    a.mov_rr(T0, A1);
    a.mov_rr(A1, A0);
    a.mov_imm32(A0, 2);
    a.mov_imm32(A2, 2);
    a.mov_rr(A3, T0);
    rcall!(RtLabel::Cat);
    a.ret();

    // ---- rt_json_put_ctrl(A0=byte) -> 写入 \\u00XX ----
    l.json_put_ctrl = base + a.pos();
    a.sub_sp(16);
    a.mov_rr(T0, A0);
    a.mov_imm32(T1, 16);
    a.div_s(T0, T1, T5, T6);
    a.mov_imm32(T1, 10);
    a.cmp_rr(T5, T1);
    let ctrl_hi_small = a.jcc(Cond::Lt);
    let ctrl_hi_big = a.jmp();
    let ctrl_hi_small_pos = a.pos();
    a.patch_branch(ctrl_hi_small, ctrl_hi_small_pos as i64);
    a.mov_imm32(T1, b'0' as i32);
    a.add_rr(T5, T1);
    let ctrl_hi_done = a.jmp();
    let ctrl_hi_big_pos = a.pos();
    a.patch_branch(ctrl_hi_big, ctrl_hi_big_pos as i64);
    a.mov_imm32(T1, b'a' as i32);
    a.add_rr(T5, T1);
    a.mov_imm32(T1, 10);
    a.sub_rr(T5, T1);
    let ctrl_hi_end = a.pos();
    a.patch_branch(ctrl_hi_done, ctrl_hi_end as i64);
    a.mov_imm32(T1, 10);
    a.cmp_rr(T6, T1);
    let ctrl_lo_small = a.jcc(Cond::Lt);
    let ctrl_lo_big = a.jmp();
    let ctrl_lo_small_pos = a.pos();
    a.patch_branch(ctrl_lo_small, ctrl_lo_small_pos as i64);
    a.mov_imm32(T1, b'0' as i32);
    a.add_rr(T6, T1);
    let ctrl_lo_done = a.jmp();
    let ctrl_lo_big_pos = a.pos();
    a.patch_branch(ctrl_lo_big, ctrl_lo_big_pos as i64);
    a.mov_imm32(T1, b'a' as i32);
    a.add_rr(T6, T1);
    a.mov_imm32(T1, 10);
    a.sub_rr(T6, T1);
    let ctrl_lo_end = a.pos();
    a.patch_branch(ctrl_lo_done, ctrl_lo_end as i64);
    a.store_sp(0, T5);
    a.store_sp(8, T6);
    a.mov_imm32(A0, 92); rcall!(RtLabel::JsonPutByte);
    a.mov_imm32(A0, 117); rcall!(RtLabel::JsonPutByte);
    a.mov_imm32(A0, 48); rcall!(RtLabel::JsonPutByte);
    a.mov_imm32(A0, 48); rcall!(RtLabel::JsonPutByte);
    a.load_sp(A0, 0); rcall!(RtLabel::JsonPutByte);
    a.load_sp(A0, 8); rcall!(RtLabel::JsonPutByte);
    a.add_sp(16);
    a.ret();

    // ---- rt_json_quote(A0=str_id) -> RET=带引号和转义的字符串 id ----
    l.json_quote = base + a.pos();
    a.sub_sp(4144);
    a.mov_rr(T0, SP);
    a.mov_imm32(T1, 32);
    a.add_rr(T0, T1);
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.store_base(T1, OFF_JSON_BUF as i32, T0);
    a.clear_r(T0);
    a.store_base(T1, OFF_JSON_LEN as i32, T0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, A0, 3);
    a.store_sp(0, T1);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T1, T0, A0, 3);
    a.store_sp(8, T1);
    a.mov_imm32(A0, 34);
    rcall!(RtLabel::JsonPutByte);
    a.clear_r(T0);
    a.store_sp(16, T0);
    let jq_loop = a.pos();
    a.load_sp(T1, 16);
    a.load_sp(T2, 8);
    a.cmp_rr(T1, T2);
    let jq_done = a.jcc(Cond::Uge);
    a.load_sp(T3, 0);
    a.add_rr(T3, T1);
    a.load_u8(T4, T3, 0);
    a.cmp_imm(T4, 34);
    let jq_quote = a.jcc(Cond::Eq);
    a.cmp_imm(T4, 92);
    let jq_back = a.jcc(Cond::Eq);
    a.cmp_imm(T4, 10);
    let jq_n = a.jcc(Cond::Eq);
    a.cmp_imm(T4, 13);
    let jq_r = a.jcc(Cond::Eq);
    a.cmp_imm(T4, 9);
    let jq_t = a.jcc(Cond::Eq);
    a.cmp_imm(T4, 32);
    let jq_ctrl = a.jcc(Cond::Lt);
    a.mov_rr(A0, T4);
    rcall!(RtLabel::JsonPutByte);
    let jq_next0 = a.jmp();
    let jq_quote_pos = a.pos();
    a.patch_branch(jq_quote, jq_quote_pos as i64);
    a.mov_imm32(T5, 34);
    let jq_emit0 = a.jmp();
    let jq_back_pos = a.pos();
    a.patch_branch(jq_back, jq_back_pos as i64);
    a.mov_imm32(T5, 92);
    let jq_emit1 = a.jmp();
    let jq_n_pos = a.pos();
    a.patch_branch(jq_n, jq_n_pos as i64);
    a.mov_imm32(T5, 110);
    let jq_emit2 = a.jmp();
    let jq_r_pos = a.pos();
    a.patch_branch(jq_r, jq_r_pos as i64);
    a.mov_imm32(T5, 114);
    let jq_emit3 = a.jmp();
    let jq_t_pos = a.pos();
    a.patch_branch(jq_t, jq_t_pos as i64);
    a.mov_imm32(T5, 116);
    let jq_emit4 = a.jmp();
    let jq_ctrl_pos = a.pos();
    a.patch_branch(jq_ctrl, jq_ctrl_pos as i64);
    a.mov_rr(A0, T4);
    rcall!(RtLabel::JsonPutCtrl);
    let jq_next1 = a.jmp();
    let jq_emit_pos = a.pos();
    a.patch_branch(jq_emit0, jq_emit_pos as i64);
    a.patch_branch(jq_emit1, jq_emit_pos as i64);
    a.patch_branch(jq_emit2, jq_emit_pos as i64);
    a.patch_branch(jq_emit3, jq_emit_pos as i64);
    a.patch_branch(jq_emit4, jq_emit_pos as i64);
    a.mov_imm32(A0, 92);
    rcall!(RtLabel::JsonPutByte);
    a.mov_rr(A0, T5);
    rcall!(RtLabel::JsonPutByte);
    let jq_next2 = a.jmp();
    let jq_next = a.pos();
    a.patch_branch(jq_next0, jq_next as i64);
    a.patch_branch(jq_next1, jq_next as i64);
    a.patch_branch(jq_next2, jq_next as i64);
    a.load_sp(T1, 16);
    a.mov_imm32(T0, 1);
    a.add_rr(T1, T0);
    a.store_sp(16, T1);
    let jq_back_loop = a.jmp();
    a.patch_branch(jq_back_loop, jq_loop as i64);
    let jq_done_pos = a.pos();
    a.patch_branch(jq_done, jq_done_pos as i64);
    a.mov_imm32(A0, 34);
    rcall!(RtLabel::JsonPutByte);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(A0, T0, OFF_JSON_BUF as i32);
    a.load_base(A1, T0, OFF_JSON_LEN as i32);
    rcall!(RtLabel::StrNew);
    a.add_sp(4144);
    a.ret();

    // ---- rt_json_stringify(A0=json_id) -> RET=str_id ----
    l.json_stringify = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(64);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    a.load_base(T2, T1, 0);
    a.load_base(T3, T1, 8);
    a.cmp_imm(T2, 0);
    let jstr_null = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 1);
    let jstr_bool = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 2);
    let jstr_int = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 3);
    let jstr_str = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 4);
    let jstr_arr = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 5);
    let jstr_obj = a.jcc(Cond::Eq);
    let jstr_bad = a.jmp();
    a.patch_branch(jstr_bad, l.panic_invalid as i64 - base as i64);
    let jstr_null_pos = a.pos();
    a.patch_branch(jstr_null, jstr_null_pos as i64);
    a.mov_imm64(RET, STR_NULL as u64);
    a.add_sp(64);
    a.ret();
    let jstr_bool_pos = a.pos();
    a.patch_branch(jstr_bool, jstr_bool_pos as i64);
    a.test_rr(T3, T3);
    let jstr_false = a.jcc(Cond::Eq);
    a.mov_imm64(RET, STR_TRUE as u64);
    a.add_sp(64);
    a.ret();
    let jstr_false_pos = a.pos();
    a.patch_branch(jstr_false, jstr_false_pos as i64);
    a.mov_imm64(RET, STR_FALSE as u64);
    a.add_sp(64);
    a.ret();
    let jstr_int_pos = a.pos();
    a.patch_branch(jstr_int, jstr_int_pos as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::I64ToStr);
    a.add_sp(64);
    a.ret();
    let jstr_str_pos = a.pos();
    a.patch_branch(jstr_str, jstr_str_pos as i64);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::JsonQuote);
    a.add_sp(64);
    a.ret();
    // array
    let jstr_arr_pos = a.pos();
    a.patch_branch(jstr_arr, jstr_arr_pos as i64);
    a.store_sp(0, T3);
    a.mov_imm64(T0, STR_LBRACKET as u64);
    a.store_sp(8, T0);
    a.clear_r(T0);
    a.store_sp(32, T0);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::ListLen);
    a.store_sp(24, RET);
    let jstr_arr_loop = a.pos();
    a.load_sp(T0, 32);
    a.load_sp(T1, 24);
    a.cmp_rr(T0, T1);
    let jstr_arr_done = a.jcc(Cond::Ge);
    a.test_rr(T0, T0);
    let jstr_arr_nocomma = a.jcc(Cond::Eq);
    a.load_sp(A0, 8);
    a.mov_imm64(A1, STR_COMMA as u64);
    rcall!(RtLabel::JsonCat);
    a.store_sp(8, RET);
    let jstr_arr_nocomma_pos = a.pos();
    a.patch_branch(jstr_arr_nocomma, jstr_arr_nocomma_pos as i64);
    a.load_sp(A0, 0);
    a.load_sp(A1, 32);
    rcall!(RtLabel::ListGet);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::JsonStringify);
    a.mov_rr(A1, RET);
    a.load_sp(A0, 8);
    rcall!(RtLabel::JsonCat);
    a.store_sp(8, RET);
    a.load_sp(T0, 32);
    a.mov_imm32(T1, 1);
    a.add_rr(T0, T1);
    a.store_sp(32, T0);
    let jstr_arr_back = a.jmp();
    a.patch_branch(jstr_arr_back, jstr_arr_loop as i64);
    let jstr_arr_end = a.pos();
    a.patch_branch(jstr_arr_done, jstr_arr_end as i64);
    a.load_sp(A0, 8);
    a.mov_imm64(A1, STR_RBRACKET as u64);
    rcall!(RtLabel::JsonCat);
    a.add_sp(64);
    a.ret();
    // object
    let jstr_obj_pos = a.pos();
    a.patch_branch(jstr_obj, jstr_obj_pos as i64);
    a.store_sp(0, T3);
    a.mov_imm64(T0, STR_LBRACE as u64);
    a.store_sp(8, T0);
    a.clear_r(T0);
    a.store_sp(32, T0);
    a.mov_rr(A0, T3);
    rcall!(RtLabel::MapKeys);
    a.store_sp(16, RET);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::ListLen);
    a.store_sp(24, RET);
    let jstr_obj_loop = a.pos();
    a.load_sp(T0, 32);
    a.load_sp(T1, 24);
    a.cmp_rr(T0, T1);
    let jstr_obj_done = a.jcc(Cond::Ge);
    a.test_rr(T0, T0);
    let jstr_obj_nocomma = a.jcc(Cond::Eq);
    a.load_sp(A0, 8);
    a.mov_imm64(A1, STR_COMMA as u64);
    rcall!(RtLabel::JsonCat);
    a.store_sp(8, RET);
    let jstr_obj_nocomma_pos = a.pos();
    a.patch_branch(jstr_obj_nocomma, jstr_obj_nocomma_pos as i64);
    a.load_sp(A0, 16);
    a.load_sp(A1, 32);
    rcall!(RtLabel::ListGet);
    a.store_sp(40, RET);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::JsonQuote);
    a.mov_rr(A1, RET);
    a.load_sp(A0, 8);
    rcall!(RtLabel::JsonCat);
    a.store_sp(8, RET);
    a.load_sp(A0, 8);
    a.mov_imm64(A1, STR_COLON as u64);
    rcall!(RtLabel::JsonCat);
    a.store_sp(8, RET);
    a.load_sp(A0, 0);
    a.mov_imm32(A1, 1);
    a.load_sp(A2, 40);
    rcall!(RtLabel::MapGet);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::JsonStringify);
    a.mov_rr(A1, RET);
    a.load_sp(A0, 8);
    rcall!(RtLabel::JsonCat);
    a.store_sp(8, RET);
    a.load_sp(T0, 32);
    a.mov_imm32(T1, 1);
    a.add_rr(T0, T1);
    a.store_sp(32, T0);
    let jstr_obj_back = a.jmp();
    a.patch_branch(jstr_obj_back, jstr_obj_loop as i64);
    let jstr_obj_end = a.pos();
    a.patch_branch(jstr_obj_done, jstr_obj_end as i64);
    a.load_sp(A0, 8);
    a.mov_imm64(A1, STR_RBRACE as u64);
    rcall!(RtLabel::JsonCat);
    a.add_sp(64);
    a.ret();

    // ---- rt_now_ms -> RET=Unix epoch milliseconds ----
    l.now_ms = base + a.pos();
    abi.emit_now_ms(&mut a, base, img, rt);
    // ---- rt_now_sec -> RET=Unix epoch seconds ----
    l.now_sec = base + a.pos();
    rcall!(RtLabel::NowMs);
    a.mov_imm32(T1, 1000);
    a.div_s(RET, T1, T3, T4);
    a.mov_rr(RET, T3);
    a.ret();
    l.sleep_ms = base + a.pos();
    abi.emit_sleep_ms(&mut a, base, img, rt);
    // ---- rt_format_utc(A0=ms) -> RET=str_id ----
    l.format_utc = base + a.pos();
    a.sub_sp(160);
    a.mov_imm32(T0, 86400000);
    a.div_s(A0, T0, T3, T4);
    a.test_rr(T4, T4);
    let fu_rem_nonneg = a.jcc(Cond::Ge);
    a.mov_imm32(T0, 86400000);
    a.add_rr(T4, T0);
    a.mov_imm32(T0, 1);
    a.sub_rr(T3, T0);
    let fu_rem_done = a.pos();
    a.patch_branch(fu_rem_nonneg, fu_rem_done as i64);
    a.store_sp(32, T3);
    a.store_sp(40, T4);
    a.mov_rr(T0, T4);
    a.mov_imm32(T1, 3600000);
    a.div_s(T0, T1, T5, T6);
    a.store_sp(48, T5);
    a.mov_rr(T0, T6);
    a.mov_imm32(T1, 60000);
    a.div_s(T0, T1, T5, T6);
    a.store_sp(56, T5);
    a.mov_rr(T0, T6);
    a.mov_imm32(T1, 1000);
    a.div_s(T0, T1, T3, T4);
    a.store_sp(64, T3);
    a.load_sp(T0, 32);
    a.mov_imm32(T1, 719468);
    a.add_rr(T0, T1);
    a.test_rr(T0, T0);
    let fu_z_nonneg = a.jcc(Cond::Ge);
    a.mov_imm32(T1, 146096);
    a.sub_rr(T0, T1);
    let fu_z_done = a.pos();
    a.patch_branch(fu_z_nonneg, fu_z_done as i64);
    a.store_sp(72, T0);
    a.mov_imm32(T1, 146097);
    a.div_s(T0, T1, T3, T4);
    a.store_sp(80, T3);
    a.mov_rr(T0, T3);
    a.mov_imm32(T1, 146097);
    a.imul_rr(T0, T1);
    a.load_sp(T1, 72);
    a.sub_rr(T1, T0);
    a.store_sp(88, T1);
    a.mov_rr(T0, T1);
    a.mov_imm32(T1, 1460);
    a.div_s(T0, T1, T5, T6);
    a.load_sp(T0, 88);
    a.sub_rr(T0, T5);
    a.store_sp(96, T0);
    a.load_sp(T0, 88);
    a.mov_imm32(T1, 36524);
    a.div_s(T0, T1, T5, T6);
    a.load_sp(T0, 96);
    a.add_rr(T0, T5);
    a.store_sp(96, T0);
    a.load_sp(T0, 88);
    a.mov_imm32(T1, 146096);
    a.div_s(T0, T1, T5, T6);
    a.load_sp(T0, 96);
    a.sub_rr(T0, T5);
    a.mov_imm32(T1, 365);
    a.div_s(T0, T1, T3, T4);
    a.store_sp(96, T3);
    a.load_sp(T0, 80);
    a.mov_imm32(T1, 400);
    a.imul_rr(T0, T1);
    a.load_sp(T1, 96);
    a.add_rr(T0, T1);
    a.store_sp(104, T0);
    a.load_sp(T0, 96);
    a.mov_imm32(T1, 365);
    a.imul_rr(T0, T1);
    a.store_sp(112, T0);
    a.load_sp(T0, 96);
    a.mov_imm32(T1, 4);
    a.div_s(T0, T1, T5, T6);
    a.load_sp(T0, 112);
    a.add_rr(T0, T5);
    a.store_sp(112, T0);
    a.load_sp(T0, 96);
    a.mov_imm32(T1, 100);
    a.div_s(T0, T1, T5, T6);
    a.load_sp(T0, 112);
    a.sub_rr(T0, T5);
    a.load_sp(T1, 88);
    a.sub_rr(T1, T0);
    a.store_sp(112, T1);
    a.mov_rr(T0, T1);
    a.mov_imm32(T1, 5);
    a.imul_rr(T0, T1);
    a.mov_imm32(T1, 2);
    a.add_rr(T0, T1);
    a.mov_imm32(T1, 153);
    a.div_s(T0, T1, T3, T4);
    a.store_sp(120, T3);
    a.mov_rr(T0, T3);
    a.mov_imm32(T1, 153);
    a.imul_rr(T0, T1);
    a.mov_imm32(T1, 2);
    a.add_rr(T0, T1);
    a.mov_imm32(T1, 5);
    a.div_s(T0, T1, T5, T6);
    a.load_sp(T0, 112);
    a.sub_rr(T0, T5);
    a.mov_imm32(T1, 1);
    a.add_rr(T0, T1);
    a.store_base(SP, 128, T0);
    a.load_sp(T0, 120);
    a.cmp_imm(T0, 10);
    let fu_mp_lt = a.jcc(Cond::Lt);
    a.mov_imm32(T1, 9);
    a.sub_rr(T0, T1);
    let fu_m_done = a.jmp();
    let fu_mp_lt_pos = a.pos();
    a.patch_branch(fu_mp_lt, fu_mp_lt_pos as i64);
    a.mov_imm32(T1, 3);
    a.add_rr(T0, T1);
    let fu_m_end = a.pos();
    a.patch_branch(fu_m_done, fu_m_end as i64);
    a.store_base(SP, 136, T0);
    a.cmp_imm(T0, 2);
    let fu_m_le2 = a.jcc(Cond::Le);
    let fu_y_skip = a.jmp();
    let fu_y_inc = a.pos();
    a.patch_branch(fu_m_le2, fu_y_inc as i64);
    a.load_sp(T0, 104);
    a.mov_imm32(T1, 1);
    a.add_rr(T0, T1);
    a.store_sp(104, T0);
    let fu_y_done = a.pos();
    a.patch_branch(fu_y_skip, fu_y_done as i64);
    a.load_sp(T0, 104);
    a.mov_imm32(T1, 1000);
    a.div_s(T0, T1, T3, T4);
    a.mov_imm32(T1, b'0' as i32);
    a.add_rr(T3, T1);
    a.store_byte(SP, 0, T3);
    a.mov_rr(T0, T4);
    a.mov_imm32(T1, 100);
    a.div_s(T0, T1, T3, T4);
    a.mov_imm32(T1, b'0' as i32);
    a.add_rr(T3, T1);
    a.store_byte(SP, 1, T3);
    a.mov_rr(T0, T4);
    a.mov_imm32(T1, 10);
    a.div_s(T0, T1, T3, T4);
    a.mov_imm32(T1, b'0' as i32);
    a.add_rr(T3, T1);
    a.store_byte(SP, 2, T3);
    a.add_rr(T4, T1);
    a.store_byte(SP, 3, T4);
    a.mov_imm32(T0, b'-' as i32);
    a.store_byte(SP, 4, T0);
    macro_rules! put2 {
        ($slot:expr, $off:expr) => {{
            a.load_base(T0, SP, $slot);
            a.mov_imm32(T1, 10);
            a.div_s(T0, T1, T3, T4);
            a.mov_imm32(T1, b'0' as i32);
            a.add_rr(T3, T1);
            a.store_byte(SP, $off, T3);
            a.add_rr(T4, T1);
            a.store_byte(SP, $off + 1, T4);
        }};
    }
    put2!(136, 5);
    a.mov_imm32(T0, b'-' as i32);
    a.store_byte(SP, 7, T0);
    put2!(128, 8);
    a.mov_imm32(T0, b'T' as i32);
    a.store_byte(SP, 10, T0);
    put2!(48, 11);
    a.mov_imm32(T0, b':' as i32);
    a.store_byte(SP, 13, T0);
    put2!(56, 14);
    a.mov_imm32(T0, b':' as i32);
    a.store_byte(SP, 16, T0);
    put2!(64, 17);
    a.mov_imm32(T0, b'Z' as i32);
    a.store_byte(SP, 19, T0);
    a.mov_rr(A0, SP);
    a.mov_imm64(A1, 20);
    rcall!(RtLabel::StrNew);
    a.add_sp(160);
    a.ret();

    // ---- rt_cwd -> RET=str_id ----
    l.cwd = base + a.pos();
    a.sub_sp(4112);
    a.mov_rr(A0, SP);
    a.mov_imm64(A1, 4096);
    abi.emit_cwd(&mut a, base, img, rt);
    a.cmp_imm(RET, 0);
    let cwd_bad = a.jcc(Cond::Le);
    a.patch_branch(cwd_bad, l.panic_invalid as i64 - base as i64);
    a.mov_rr(T0, SP);
    a.mov_rr(T1, RET);
    a.mov_imm32(T2, 1);
    a.sub_rr(T1, T2);
    a.add_rr(T0, T1);
    a.load_u8(T3, T0, 0);
    a.test_rr(T3, T3);
    let cwd_keep = a.jcc(Cond::Ne);
    a.mov_imm32(T2, 1);
    a.sub_rr(RET, T2);
    let cwd_len_done = a.pos();
    a.patch_branch(cwd_keep, cwd_len_done as i64);
    a.mov_rr(A1, RET);
    a.mov_rr(A0, SP);
    rcall!(RtLabel::StrNew);
    a.add_sp(4112);
    a.ret();

    // ---- rt_env_get(A0=name_str_id) -> RET=str_id ----
    l.env_get = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(4608);
    a.store_base(SP, 4496, A0);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_ENV_MAP as i32);
    a.test_rr(T1, T1);
    let env_no_map = a.jcc(Cond::Eq);
    a.mov_rr(A0, T1);
    a.mov_imm32(A1, 1);
    a.load_base(A2, SP, 4496);
    rcall!(RtLabel::MapGet);
    a.test_rr(RET, RET);
    let env_found = a.jcc(Cond::Ne);
    let env_overlay_skip = a.jmp();
    let env_found_pos = a.pos();
    a.patch_branch(env_found, env_found_pos as i64);
    a.add_sp(4608);
    a.ret();
    let env_no_map_pos = a.pos();
    a.patch_branch(env_no_map, env_no_map_pos as i64);
    let env_continue_pos = a.pos();
    a.patch_branch(env_overlay_skip, env_continue_pos as i64);
    a.load_base(A0, SP, 4496);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T3, T0, T7, 3);
    a.cmp_imm(T3, 255);
    let env_name_big = a.jcc(Cond::Ugt);
    a.patch_branch(env_name_big, l.panic_invalid as i64 - base as i64);
    a.store_base(SP, 4480, T1);
    a.store_base(SP, 4488, T3);
    a.mov_rr(T0, SP);
    a.mov_rr(T1, T1);
    a.mov_rr(T2, T3);
    a.copy_bytes(T0, T1, T2);
    a.load_base(T1, SP, 4488);
    a.mov_rr(T0, SP);
    a.add_rr(T0, T1);
    a.clear_r(T2);
    a.store_byte(T0, 0, T2);
    a.mov_rr(A0, SP);
    a.load_base(A1, SP, 4488);
    a.mov_rr(A2, SP);
    a.mov_imm32(T0, 256);
    a.add_rr(A2, T0);
    a.mov_imm64(A3, 4096);
    abi.emit_env_get(&mut a, base, img, rt);
    a.cmp_imm(RET, 4095);
    let env_too_long = a.jcc(Cond::Ugt);
    a.patch_branch(env_too_long, l.panic_invalid as i64 - base as i64);
    a.mov_rr(A1, RET);
    a.mov_rr(A0, SP);
    a.mov_imm32(T0, 256);
    a.add_rr(A0, T0);
    rcall!(RtLabel::StrNew);
    a.add_sp(4608);
    a.ret();

    // ---- rt_env_set(A0=name_id, A1=value_id) -> RET 0 ----
    l.env_set = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
    a.sub_sp(32);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_ENV_MAP as i32);
    a.test_rr(T1, T1);
    let env_set_have = a.jcc(Cond::Ne);
    a.clear_r(A0);
    rcall!(RtLabel::MapNew);
    a.mov_rr(T1, RET);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.store_base(T0, OFF_ENV_MAP as i32, T1);
    let env_set_have_pos = a.pos();
    a.patch_branch(env_set_have, env_set_have_pos as i64);
    a.mov_rr(A0, T1);
    a.mov_imm32(A1, 1);
    a.load_sp(A2, 0);
    a.load_sp(A3, 8);
    rcall!(RtLabel::MapSet);
    a.add_sp(32);
    a.clear_r(RET);
    a.ret();

    // ---- rt_env_all -> RET=map_id ----
    l.env_all = base + a.pos();
    a.sub_sp(64);
    a.mov_imm32(A0, 16);
    rcall!(RtLabel::MapNew);
    a.store_sp(0, RET);
    abi.emit_env_all_open(&mut a, base, img, rt);
    a.store_sp(8, A0);
    a.store_sp(16, A1);
    a.load_sp(T0, 8);
    a.test_rr(T0, T0);
    let all_no_os = a.jcc(Cond::Eq);
    let all_loop = a.pos();
    a.load_sp(T0, 8);
    a.load_sp(T1, 16);
    a.test_rr(T1, T1);
    let all_is_array = a.jcc(Cond::Eq);
    a.mov_rr(T2, T0);
    a.load_u8(T3, T2, 0);
    a.test_rr(T3, T3);
    let all_end_block = a.jcc(Cond::Eq);
    a.mov_rr(T3, T2);
    let all_blk_scan = a.pos();
    a.load_u8(T4, T3, 0);
    a.test_rr(T4, T4);
    let all_blk_scan_done = a.jcc(Cond::Eq);
    a.inc_r(T3);
    let all_blk_scan_back = a.jmp();
    a.patch_branch(all_blk_scan_back, all_blk_scan as i64);
    let all_blk_scan_end = a.pos();
    a.patch_branch(all_blk_scan_done, all_blk_scan_end as i64);
    a.mov_rr(T4, T3);
    a.mov_imm32(T5, 1);
    a.add_rr(T4, T5);
    a.store_sp(8, T4);
    let all_block_to_entry = a.jmp();
    let all_array_pos = a.pos();
    a.patch_branch(all_is_array, all_array_pos as i64);
    a.load_sp(T0, 8);
    a.load_base(T2, T0, 0);
    a.test_rr(T2, T2);
    let all_end_array = a.jcc(Cond::Eq);
    a.mov_imm32(T5, 8);
    a.add_rr(T0, T5);
    a.store_sp(8, T0);
    a.mov_rr(T3, T2);
    let all_arr_scan = a.pos();
    a.load_u8(T4, T3, 0);
    a.test_rr(T4, T4);
    let all_arr_scan_done = a.jcc(Cond::Eq);
    a.inc_r(T3);
    let all_arr_scan_back = a.jmp();
    a.patch_branch(all_arr_scan_back, all_arr_scan as i64);
    let all_arr_scan_end = a.pos();
    a.patch_branch(all_arr_scan_done, all_arr_scan_end as i64);
    let all_entry_pos = a.pos();
    a.patch_branch(all_block_to_entry, all_entry_pos as i64);
    a.mov_rr(T4, T2);
    let all_eq_scan = a.pos();
    a.cmp_rr(T4, T3);
    let all_no_eq = a.jcc(Cond::Ge);
    a.load_u8(T5, T4, 0);
    a.cmp_imm(T5, b'=' as i32);
    let all_got_eq = a.jcc(Cond::Eq);
    a.inc_r(T4);
    let all_eq_back = a.jmp();
    a.patch_branch(all_eq_back, all_eq_scan as i64);
    let all_got_eq_pos = a.pos();
    a.patch_branch(all_got_eq, all_got_eq_pos as i64);
    a.mov_rr(T5, T4);
    a.sub_rr(T5, T2);
    a.mov_rr(A0, T2);
    a.mov_rr(A1, T5);
    rcall!(RtLabel::StrNew);
    a.store_sp(24, RET);
    a.mov_imm32(T5, 1);
    a.add_rr(T4, T5);
    a.mov_rr(T5, T3);
    a.sub_rr(T5, T4);
    a.mov_rr(A0, T4);
    a.mov_rr(A1, T5);
    rcall!(RtLabel::StrNew);
    a.store_sp(32, RET);
    a.load_sp(A0, 0);
    a.mov_imm32(A1, 1);
    a.load_sp(A2, 24);
    a.load_sp(A3, 32);
    rcall!(RtLabel::MapSet);
    let all_entry_done = a.jmp();
    let all_no_eq_pos = a.pos();
    a.patch_branch(all_no_eq, all_no_eq_pos as i64);
    let all_loop_back = a.pos();
    a.patch_branch(all_entry_done, all_loop_back as i64);
    let all_back = a.jmp();
    a.patch_branch(all_back, all_loop as i64);
    let all_after_os = a.pos();
    a.patch_branch(all_no_os, all_after_os as i64);
    a.patch_branch(all_end_block, all_after_os as i64);
    a.patch_branch(all_end_array, all_after_os as i64);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_ENV_MAP as i32);
    a.test_rr(T1, T1);
    let all_no_overlay = a.jcc(Cond::Eq);
    a.mov_rr(A0, T1);
    rcall!(RtLabel::MapKeys);
    a.store_sp(40, RET);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::ListLen);
    a.store_sp(48, RET);
    a.clear_r(T0);
    a.store_sp(56, T0);
    let ov_loop = a.pos();
    a.load_sp(T0, 56);
    a.load_sp(T1, 48);
    a.cmp_rr(T0, T1);
    let ov_done = a.jcc(Cond::Ge);
    a.load_sp(A0, 40);
    a.load_sp(A1, 56);
    rcall!(RtLabel::ListGet);
    a.store_sp(24, RET);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_ENV_MAP as i32);
    a.mov_rr(A0, T1);
    a.mov_imm32(A1, 1);
    a.load_sp(A2, 24);
    rcall!(RtLabel::MapGet);
    a.store_sp(32, RET);
    a.load_sp(A0, 0);
    a.mov_imm32(A1, 1);
    a.load_sp(A2, 24);
    a.load_sp(A3, 32);
    rcall!(RtLabel::MapSet);
    a.load_sp(T0, 56);
    a.mov_imm32(T1, 1);
    a.add_rr(T0, T1);
    a.store_sp(56, T0);
    let ov_back = a.jmp();
    a.patch_branch(ov_back, ov_loop as i64);
    let ov_done_pos = a.pos();
    a.patch_branch(ov_done, ov_done_pos as i64);
    let all_no_overlay_pos = a.pos();
    a.patch_branch(all_no_overlay, all_no_overlay_pos as i64);
    a.load_sp(RET, 0);
    a.add_sp(64);
    a.ret();

    // ---- rt_fnv1a(A0=str_id) -> RET=16位十六进制字符串 id ----
    l.fnv1a = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, A0, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, A0, 3);
    a.mov_imm64(T7, 0xcbf29ce484222325);
    a.clear_r(T5);
    let fnv_loop = a.pos();
    a.cmp_rr(T5, T2);
    let fnv_done = a.jcc(Cond::Uge);
    a.mov_rr(T3, T1);
    a.add_rr(T3, T5);
    a.load_u8(T4, T3, 0);
    a.xor_rr(T7, T4);
    a.mov_imm64(T0, 0x100000001b3);
    a.imul_rr(T7, T0);
    a.inc_r(T5);
    let fnv_back = a.jmp();
    a.patch_branch(fnv_back, fnv_loop as i64);
    let fnv_end = a.pos();
    a.patch_branch(fnv_done, fnv_end as i64);
    a.sub_sp(32);
    a.mov_imm32(T6, 15);
    let hex_loop = a.pos();
    a.mov_rr(T0, T7);
    a.mov_imm32(T1, 16);
    a.div_u(T0, T1, T4, T5);
    a.mov_rr(T7, T4);
    a.cmp_imm(T5, 10);
    let hex_small = a.jcc(Cond::Lt);
    a.mov_imm32(T0, b'a' as i32 - 10);
    a.add_rr(T5, T0);
    let hex_store_jmp = a.jmp();
    let hex_small_pos = a.pos();
    a.patch_branch(hex_small, hex_small_pos as i64);
    a.mov_imm32(T0, b'0' as i32);
    a.add_rr(T5, T0);
    let hex_ready = a.pos();
    a.patch_branch(hex_store_jmp, hex_ready as i64);
    a.mov_rr(T0, SP);
    a.add_rr(T0, T6);
    a.store_byte(T0, 0, T5);
    a.mov_imm32(T1, 1);
    a.sub_rr(T6, T1);
    a.cmp_imm(T6, 0);
    let hex_continue = a.jcc(Cond::Ge);
    a.patch_branch(hex_continue, hex_loop as i64);
    a.mov_rr(A0, SP);
    a.mov_imm64(A1, 16);
    rcall!(RtLabel::StrNew);
    a.add_sp(32);
    a.ret();

    // ---- rt_sha256(A0=str_id) -> RET=64位十六进制字符串 id ----
    l.sha256 = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(9472);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T7, 3);
    a.cmp_imm(T2, 8000);
    let sha_too_big = a.jcc(Cond::Ugt);
    a.patch_branch(sha_too_big, l.panic_invalid as i64 - base as i64);
    a.store_base(SP, 640, T2);
    a.store_base(SP, 648, T1);
    a.mov_rr(T3, SP);
    a.mov_imm32(T0, 1024);
    a.add_rr(T3, T0);
    a.load_base(T4, SP, 648);
    a.load_base(T5, SP, 640);
    a.copy_bytes(T3, T4, T5);
    a.load_base(T1, SP, 640);
    a.mov_rr(T0, SP);
    a.mov_imm32(T2, 1024);
    a.add_rr(T0, T2);
    a.add_rr(T0, T1);
    a.mov_imm32(T2, 0x80);
    a.store_byte(T0, 0, T2);
    a.mov_rr(T5, T1);
    a.mov_imm32(T2, 1);
    a.add_rr(T5, T2);
    let sha_pad_loop = a.pos();
    a.mov_rr(T0, T5);
    a.mov_imm32(T2, 64);
    a.div_u(T0, T2, T3, T4);
    a.cmp_imm(T4, 56);
    let sha_pad_done = a.jcc(Cond::Eq);
    a.mov_rr(T0, SP);
    a.mov_imm32(T2, 1024);
    a.add_rr(T0, T2);
    a.add_rr(T0, T5);
    a.clear_r(T2);
    a.store_byte(T0, 0, T2);
    a.mov_imm32(T2, 1);
    a.add_rr(T5, T2);
    let sha_pad_back = a.jmp();
    a.patch_branch(sha_pad_back, sha_pad_loop as i64);
    let sha_pad_end = a.pos();
    a.patch_branch(sha_pad_done, sha_pad_end as i64);
    a.store_base(SP, 664, T5);
    a.load_base(T0, SP, 640);
    a.mov_imm32(T2, 8);
    a.imul_rr(T0, T2);
    a.mov_rr(T3, T0);
    a.load_base(T1, SP, 664);
    a.mov_rr(T7, SP);
    a.mov_imm32(T0, 1024);
    a.add_rr(T7, T0);
    a.add_rr(T7, T1);
    a.mov_imm32(T4, 7);
    let sha_len_loop = a.pos();
    a.mov_rr(T0, T3);
    a.mov_imm32(T1, 256);
    a.div_u(T0, T1, T5, T6);
    a.mov_rr(T3, T5);
    a.mov_rr(T0, T7);
    a.add_rr(T0, T4);
    a.store_byte(T0, 0, T6);
    a.mov_imm32(T1, 1);
    a.sub_rr(T4, T1);
    a.cmp_imm(T4, 0);
    let sha_len_cont = a.jcc(Cond::Ge);
    a.patch_branch(sha_len_cont, sha_len_loop as i64);
    a.load_base(T1, SP, 664);
    a.mov_imm32(T0, 8);
    a.add_rr(T1, T0);
    a.store_base(SP, 664, T1);
    let h_init = [0x6a09e667u64,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                  0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    for (i, c) in h_init.iter().enumerate() {
        a.mov_imm64(T0, *c);
        a.store_base(SP, 512 + i as i32 * 8, T0);
    }
    a.clear_r(T0);
    a.store_base(SP, 672, T0);
    let sha_block_loop = a.pos();
    a.load_base(T0, SP, 672);
    a.load_base(T1, SP, 664);
    a.cmp_rr(T0, T1);
    let sha_blocks_done = a.jcc(Cond::Ge);
    a.mov_rr(T2, SP);
    a.mov_imm32(T1, 1024);
    a.add_rr(T2, T1);
    a.add_rr(T2, T0);
    a.clear_r(T3);
    let sha_load_words_loop = a.pos();
    a.cmp_imm(T3, 16);
    let sha_load_words_done = a.jcc(Cond::Ge);
    a.mov_rr(T4, T3);
    a.mov_imm32(T0, 4);
    a.imul_rr(T4, T0);
    a.mov_rr(T5, T2);
    a.add_rr(T5, T4);
    a.load_u8(T6, T5, 0);
    a.mov_imm32(T0, 16777216);
    a.imul_rr(T6, T0);
    a.load_u8(T7, T5, 1);
    a.mov_imm32(T0, 65536);
    a.imul_rr(T7, T0);
    a.add_rr(T6, T7);
    a.load_u8(T7, T5, 2);
    a.mov_imm32(T0, 256);
    a.imul_rr(T7, T0);
    a.add_rr(T6, T7);
    a.load_u8(T7, T5, 3);
    a.add_rr(T6, T7);
    a.mov_rr(T0, T3);
    a.mov_imm32(T4, 8);
    a.imul_rr(T0, T4);
    a.mov_rr(T4, SP);
    a.add_rr(T4, T0);
    a.store_base(T4, 0, T6);
    a.inc_r(T3);
    let sha_load_words_back = a.jmp();
    a.patch_branch(sha_load_words_back, sha_load_words_loop as i64);
    let sha_load_words_end = a.pos();
    a.patch_branch(sha_load_words_done, sha_load_words_end as i64);
    a.mov_imm32(T0, 16);
    a.store_base(SP, 680, T0);
    let sha_ext_loop = a.pos();
    a.load_base(T0, SP, 680);
    a.cmp_imm(T0, 64);
    let sha_ext_done = a.jcc(Cond::Ge);
    sha_load_w(&mut a, 15, T6);
    sha_rotr32(&mut a, 7);
    a.store_base(SP, 704, T7);
    sha_rotr32(&mut a, 18);
    a.load_base(T0, SP, 704);
    a.xor_rr(T0, T7);
    a.store_base(SP, 704, T0);
    a.mov_imm64(T0, 8);
    a.div_u(T6, T0, T4, T7);
    a.load_base(T0, SP, 704);
    a.xor_rr(T0, T4);
    a.store_base(SP, 704, T0);
    sha_load_w(&mut a, 2, T6);
    sha_rotr32(&mut a, 17);
    a.store_base(SP, 712, T7);
    sha_rotr32(&mut a, 19);
    a.load_base(T0, SP, 712);
    a.xor_rr(T0, T7);
    a.store_base(SP, 712, T0);
    a.mov_imm64(T0, 1024);
    a.div_u(T6, T0, T4, T7);
    a.load_base(T0, SP, 712);
    a.xor_rr(T0, T4);
    a.store_base(SP, 712, T0);
    a.load_base(T5, SP, 704);
    a.load_base(T0, SP, 712);
    a.add_rr(T5, T0);
    sha_load_w(&mut a, 16, T4);
    a.add_rr(T5, T4);
    sha_load_w(&mut a, 7, T4);
    a.add_rr(T5, T4);
    sha_mask32(&mut a, T5);
    a.load_base(T0, SP, 680);
    a.mov_imm32(T4, 8);
    a.imul_rr(T0, T4);
    a.mov_rr(T4, SP);
    a.add_rr(T4, T0);
    a.store_base(T4, 0, T5);
    a.load_base(T0, SP, 680);
    a.inc_r(T0);
    a.store_base(SP, 680, T0);
    let sha_ext_back = a.jmp();
    a.patch_branch(sha_ext_back, sha_ext_loop as i64);
    let sha_ext_end = a.pos();
    a.patch_branch(sha_ext_done, sha_ext_end as i64);
    for i in 0..8 {
        a.load_base(T0, SP, 512 + i * 8);
        a.store_base(SP, 576 + i * 8, T0);
    }
    a.clear_r(T0);
    a.store_base(SP, 680, T0);
    let sha_round_loop = a.pos();
    a.load_base(T0, SP, 680);
    a.cmp_imm(T0, 64);
    let sha_round_done = a.jcc(Cond::Ge);
    a.load_base(T6, SP, 608);
    sha_rotr32(&mut a, 6);
    a.store_base(SP, 704, T7);
    sha_rotr32(&mut a, 11);
    a.load_base(T0, SP, 704);
    a.xor_rr(T0, T7);
    a.store_base(SP, 704, T0);
    sha_rotr32(&mut a, 25);
    a.load_base(T0, SP, 704);
    a.xor_rr(T0, T7);
    a.store_base(SP, 704, T0);
    a.load_base(T3, SP, 608);
    a.load_base(T4, SP, 616);
    a.mov_rr(T5, T3);
    a.and_rr(T5, T4);
    a.load_base(T4, SP, 624);
    a.mov_rr(T6, T3);
    a.and_rr(T6, T4);
    a.xor_rr(T4, T6);
    a.xor_rr(T5, T4);
    a.store_base(SP, 712, T5);
    a.load_base(T5, SP, 704);
    a.load_base(T0, SP, 712);
    a.add_rr(T5, T0);
    a.load_base(T0, SP, 632);
    a.add_rr(T5, T0);
    a.load_base(T0, SP, 680);
    lea_data(&mut a, base, img, T1, rt.sha_k_off);
    a.load_indexed(T4, T1, T0, 3);
    a.add_rr(T5, T4);
    a.load_base(T0, SP, 680);
    a.mov_imm32(T4, 8);
    a.imul_rr(T0, T4);
    a.mov_rr(T4, SP);
    a.add_rr(T4, T0);
    a.load_base(T6, T4, 0);
    a.add_rr(T5, T6);
    sha_mask32(&mut a, T5);
    a.store_base(SP, 688, T5);
    a.load_base(T6, SP, 576);
    sha_rotr32(&mut a, 2);
    a.store_base(SP, 704, T7);
    sha_rotr32(&mut a, 13);
    a.load_base(T0, SP, 704);
    a.xor_rr(T0, T7);
    a.store_base(SP, 704, T0);
    sha_rotr32(&mut a, 22);
    a.load_base(T0, SP, 704);
    a.xor_rr(T0, T7);
    a.store_base(SP, 704, T0);
    a.load_base(T3, SP, 576);
    a.load_base(T4, SP, 584);
    a.mov_rr(T5, T3);
    a.and_rr(T5, T4);
    a.load_base(T6, SP, 592);
    a.mov_rr(T7, T3);
    a.and_rr(T7, T6);
    a.xor_rr(T5, T7);
    a.mov_rr(T7, T4);
    a.and_rr(T7, T6);
    a.xor_rr(T5, T7);
    a.load_base(T0, SP, 704);
    a.add_rr(T5, T0);
    sha_mask32(&mut a, T5);
    a.store_base(SP, 696, T5);
    a.load_base(T0, SP, 624);
    a.store_base(SP, 632, T0);
    a.load_base(T0, SP, 616);
    a.store_base(SP, 624, T0);
    a.load_base(T0, SP, 608);
    a.store_base(SP, 616, T0);
    a.load_base(T3, SP, 600);
    a.load_base(T4, SP, 688);
    a.add_rr(T3, T4);
    sha_mask32(&mut a, T3);
    a.store_base(SP, 608, T3);
    a.load_base(T0, SP, 592);
    a.store_base(SP, 600, T0);
    a.load_base(T0, SP, 584);
    a.store_base(SP, 592, T0);
    a.load_base(T0, SP, 576);
    a.store_base(SP, 584, T0);
    a.load_base(T3, SP, 688);
    a.load_base(T4, SP, 696);
    a.add_rr(T3, T4);
    sha_mask32(&mut a, T3);
    a.store_base(SP, 576, T3);
    a.load_base(T0, SP, 680);
    a.inc_r(T0);
    a.store_base(SP, 680, T0);
    let sha_round_back = a.jmp();
    a.patch_branch(sha_round_back, sha_round_loop as i64);
    let sha_round_end = a.pos();
    a.patch_branch(sha_round_done, sha_round_end as i64);
    for i in 0..8 {
        a.load_base(T3, SP, 512 + i * 8);
        a.load_base(T4, SP, 576 + i * 8);
        a.add_rr(T3, T4);
        sha_mask32(&mut a, T3);
        a.store_base(SP, 512 + i * 8, T3);
    }
    a.load_base(T0, SP, 672);
    a.mov_imm32(T1, 64);
    a.add_rr(T0, T1);
    a.store_base(SP, 672, T0);
    let sha_block_back = a.jmp();
    a.patch_branch(sha_block_back, sha_block_loop as i64);
    let sha_blocks_end = a.pos();
    a.patch_branch(sha_blocks_done, sha_blocks_end as i64);
    for i in 0..8 {
        a.load_base(T7, SP, 512 + i * 8);
        a.clear_r(T6);
        let sha_hex_loop = a.pos();
        a.cmp_imm(T6, 8);
        let sha_hex_done = a.jcc(Cond::Ge);
        a.mov_rr(T0, T7);
        a.mov_imm32(T1, 16);
        a.div_u(T0, T1, T4, T5);
        a.mov_rr(T7, T4);
        a.cmp_imm(T5, 10);
        let sha_hex_small = a.jcc(Cond::Lt);
        a.mov_imm32(T0, b'a' as i32 - 10);
        a.add_rr(T5, T0);
        let sha_hex_store_jmp = a.jmp();
        let sha_hex_small_pos = a.pos();
        a.patch_branch(sha_hex_small, sha_hex_small_pos as i64);
        a.mov_imm32(T0, b'0' as i32);
        a.add_rr(T5, T0);
        let sha_hex_ready = a.pos();
        a.patch_branch(sha_hex_store_jmp, sha_hex_ready as i64);
        a.mov_imm32(T0, 7);
        a.sub_rr(T0, T6);
        a.mov_imm32(T1, i as i32 * 8);
        a.add_rr(T0, T1);
        a.mov_rr(T1, SP);
        a.mov_imm32(T2, 800);
        a.add_rr(T1, T2);
        a.add_rr(T1, T0);
        a.store_byte(T1, 0, T5);
        a.inc_r(T6);
        let sha_hex_back = a.jmp();
        a.patch_branch(sha_hex_back, sha_hex_loop as i64);
        let sha_hex_end = a.pos();
        a.patch_branch(sha_hex_done, sha_hex_end as i64);
    }
    a.mov_rr(A0, SP);
    a.mov_imm32(T0, 800);
    a.add_rr(A0, T0);
    a.mov_imm64(A1, 64);
    rcall!(RtLabel::StrNew);
    a.add_sp(9472);
    a.ret();

    // ---- rt_hex_encode(A0=str_id) -> RET=十六进制字符串 id ----
    l.hex_encode = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(8256);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T7, 3);
    a.mov_rr(T7, T1);
    a.cmp_imm(T2, 4096);
    let hex_big = a.jcc(Cond::Ugt);
    a.patch_branch(hex_big, l.panic_invalid as i64 - base as i64);
    a.mov_rr(T5, T2);
    a.clear_r(T6);
    let hex_loop = a.pos();
    a.cmp_rr(T6, T5);
    let hex_done = a.jcc(Cond::Uge);
    a.mov_rr(T3, T7);
    a.add_rr(T3, T6);
    a.load_u8(T0, T3, 0);
    a.mov_imm32(T1, 16);
    a.div_u(T0, T1, T3, T4);
    a.cmp_imm(T3, 10);
    let hex_h_small = a.jcc(Cond::Lt);
    a.mov_imm32(T0, b'a' as i32 - 10);
    a.add_rr(T3, T0);
    let hex_h_jmp = a.jmp();
    let hex_h_small_pos = a.pos();
    a.patch_branch(hex_h_small, hex_h_small_pos as i64);
    a.mov_imm32(T0, b'0' as i32);
    a.add_rr(T3, T0);
    let hex_h_done = a.pos();
    a.patch_branch(hex_h_jmp, hex_h_done as i64);
    a.cmp_imm(T4, 10);
    let hex_l_small = a.jcc(Cond::Lt);
    a.mov_imm32(T0, b'a' as i32 - 10);
    a.add_rr(T4, T0);
    let hex_l_jmp = a.jmp();
    let hex_l_small_pos = a.pos();
    a.patch_branch(hex_l_small, hex_l_small_pos as i64);
    a.mov_imm32(T0, b'0' as i32);
    a.add_rr(T4, T0);
    let hex_l_done = a.pos();
    a.patch_branch(hex_l_jmp, hex_l_done as i64);
    a.mov_rr(T0, T6);
    a.mov_imm32(T1, 2);
    a.imul_rr(T0, T1);
    a.mov_rr(T2, SP);
    a.add_rr(T2, T0);
    a.store_byte(T2, 0, T3);
    a.store_byte(T2, 1, T4);
    a.inc_r(T6);
    let hex_back = a.jmp();
    a.patch_branch(hex_back, hex_loop as i64);
    let hex_end = a.pos();
    a.patch_branch(hex_done, hex_end as i64);
    a.mov_rr(A0, SP);
    a.mov_rr(T0, T5);
    a.mov_imm32(T1, 2);
    a.imul_rr(T0, T1);
    a.mov_rr(A1, T0);
    rcall!(RtLabel::StrNew);
    a.add_sp(8256);
    a.ret();

    // ---- rt_hex_decode(A0=str_id) -> RET=bytes_id ----
    l.hex_decode = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(4112);
    a.mov_rr(T6, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T7, T0, T6, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T6, T0, T6, 3);
    a.cmp_imm(T6, 8192);
    let hd_big = a.jcc(Cond::Ugt);
    a.patch_branch(hd_big, l.panic_invalid as i64 - base as i64);
    a.mov_rr(T0, T6);
    a.mov_imm32(T1, 2);
    a.div_u(T0, T1, T5, T3);
    a.test_rr(T3, T3);
    let hd_odd = a.jcc(Cond::Ne);
    a.patch_branch(hd_odd, l.panic_invalid as i64 - base as i64);
    a.clear_r(T4);
    let hd_loop = a.pos();
    a.cmp_rr(T4, T5);
    let hd_done = a.jcc(Cond::Uge);
    a.mov_rr(T0, T4);
    a.mov_imm32(T1, 2);
    a.imul_rr(T0, T1);
    a.mov_rr(T2, T7);
    a.add_rr(T2, T0);
    a.load_u8(T3, T2, 0);
    a.load_u8(T0, T2, 1);
    hex_nibble(&mut a, T3, l.panic_invalid as i64 - base as i64);
    hex_nibble(&mut a, T0, l.panic_invalid as i64 - base as i64);
    a.mov_imm32(T1, 16);
    a.imul_rr(T3, T1);
    a.add_rr(T3, T0);
    a.mov_rr(T1, SP);
    a.add_rr(T1, T4);
    a.store_byte(T1, 0, T3);
    a.inc_r(T4);
    let hd_back = a.jmp();
    a.patch_branch(hd_back, hd_loop as i64);
    let hd_end = a.pos();
    a.patch_branch(hd_done, hd_end as i64);
    a.mov_rr(A0, SP);
    a.mov_rr(A1, T5);
    rcall!(RtLabel::StrNew);
    a.add_sp(4112);
    a.ret();

    // ---- rt_base64_encode(A0=str_id) -> RET=str_id ----
    l.base64_encode = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(8256);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T7, 3);
    a.cmp_imm(T2, 6144);
    let b64_big = a.jcc(Cond::Ugt);
    a.patch_branch(b64_big, l.panic_invalid as i64 - base as i64);
    a.store_base(SP, 8208, T2);
    a.store_base(SP, 8216, T1);
    a.clear_r(T0);
    a.store_base(SP, 8192, T0);
    a.store_base(SP, 8200, T0);
    let b64_loop = a.pos();
    a.load_base(T4, SP, 8192);
    a.load_base(T5, SP, 8208);
    a.cmp_rr(T4, T5);
    let b64_done = a.jcc(Cond::Uge);
    a.load_base(T7, SP, 8216);
    a.mov_rr(T3, T7);
    a.add_rr(T3, T4);
    a.load_u8(T6, T3, 0);
    a.mov_rr(T0, T4);
    a.mov_imm32(T1, 1);
    a.add_rr(T0, T1);
    a.clear_r(T3);
    a.cmp_rr(T0, T5);
    let b64_no_b1 = a.jcc(Cond::Ge);
    a.mov_rr(T1, T7);
    a.add_rr(T1, T0);
    a.load_u8(T3, T1, 0);
    let b64_b1_done = a.pos();
    a.patch_branch(b64_no_b1, b64_b1_done as i64);
    a.mov_rr(T0, T4);
    a.mov_imm32(T1, 2);
    a.add_rr(T0, T1);
    a.clear_r(T2);
    a.cmp_rr(T0, T5);
    let b64_no_b2 = a.jcc(Cond::Ge);
    a.mov_rr(T1, T7);
    a.add_rr(T1, T0);
    a.load_u8(T2, T1, 0);
    let b64_b2_done = a.pos();
    a.patch_branch(b64_no_b2, b64_b2_done as i64);
    a.mov_imm32(T1, 65536);
    a.imul_rr(T6, T1);
    a.mov_imm32(T1, 256);
    a.imul_rr(T3, T1);
    a.add_rr(T6, T3);
    a.add_rr(T6, T2);
    a.mov_imm32(T1, 64);
    a.div_u(T6, T1, T3, T4);
    a.div_u(T3, T1, T5, T6);
    a.div_u(T5, T1, T3, T7);
    b64_char(&mut a, T3);
    b64_char(&mut a, T7);
    b64_char(&mut a, T6);
    b64_char(&mut a, T4);
    a.load_base(T0, SP, 8200);
    a.mov_rr(T1, SP);
    a.add_rr(T1, T0);
    a.store_byte(T1, 0, T3);
    a.store_byte(T1, 1, T7);
    a.store_byte(T1, 2, T6);
    a.store_byte(T1, 3, T4);
    a.load_base(T3, SP, 8192);
    a.load_base(T4, SP, 8208);
    a.mov_rr(T5, T3);
    a.mov_imm32(T6, 1);
    a.add_rr(T5, T6);
    a.cmp_rr(T5, T4);
    let b64_nopad2 = a.jcc(Cond::Lt);
    a.mov_imm32(T5, b'=' as i32);
    a.store_byte(T1, 2, T5);
    let b64_pad2_done = a.pos();
    a.patch_branch(b64_nopad2, b64_pad2_done as i64);
    a.mov_rr(T5, T3);
    a.mov_imm32(T6, 2);
    a.add_rr(T5, T6);
    a.cmp_rr(T5, T4);
    let b64_nopad3 = a.jcc(Cond::Lt);
    a.mov_imm32(T5, b'=' as i32);
    a.store_byte(T1, 3, T5);
    let b64_pad3_done = a.pos();
    a.patch_branch(b64_nopad3, b64_pad3_done as i64);
    a.load_base(T0, SP, 8192);
    a.mov_imm32(T1, 3);
    a.add_rr(T0, T1);
    a.store_base(SP, 8192, T0);
    a.load_base(T0, SP, 8200);
    a.mov_imm32(T1, 4);
    a.add_rr(T0, T1);
    a.store_base(SP, 8200, T0);
    let b64_back = a.jmp();
    a.patch_branch(b64_back, b64_loop as i64);
    let b64_end = a.pos();
    a.patch_branch(b64_done, b64_end as i64);
    a.mov_rr(A0, SP);
    a.load_base(A1, SP, 8200);
    rcall!(RtLabel::StrNew);
    a.add_sp(8256);
    a.ret();

    // ---- rt_base64_decode(A0=str_id) -> RET=bytes_id ----
    l.base64_decode = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(16448);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T1, T0, T7, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T7, 3);
    a.cmp_imm(T2, 8192);
    let b64d_big = a.jcc(Cond::Ugt);
    a.patch_branch(b64d_big, l.panic_invalid as i64 - base as i64);
    a.store_base(SP, 16400, T1);
    a.store_base(SP, 16392, T2);
    a.mov_rr(T5, T1);
    a.mov_rr(T6, T2);
    a.clear_r(T4);
    a.clear_r(T3);
    let clean_loop = a.pos();
    a.cmp_rr(T4, T6);
    let clean_done = a.jcc(Cond::Uge);
    a.mov_rr(T0, T5);
    a.add_rr(T0, T4);
    a.load_u8(T1, T0, 0);
    a.cmp_imm(T1, 32);
    let ws1 = a.jcc(Cond::Eq);
    a.cmp_imm(T1, 9);
    let ws2 = a.jcc(Cond::Eq);
    a.cmp_imm(T1, 10);
    let ws3 = a.jcc(Cond::Eq);
    a.cmp_imm(T1, 13);
    let ws4 = a.jcc(Cond::Eq);
    a.cmp_imm(T1, 11);
    let ws5 = a.jcc(Cond::Eq);
    a.cmp_imm(T1, 12);
    let ws6 = a.jcc(Cond::Eq);
    a.cmp_imm(T1, b'=' as i32);
    let ws7 = a.jcc(Cond::Eq);
    a.mov_rr(T0, SP);
    a.mov_imm32(T2, 8192);
    a.add_rr(T0, T2);
    a.add_rr(T0, T3);
    a.store_byte(T0, 0, T1);
    b64_value(&mut a, T1, l.panic_invalid as i64 - base as i64);
    a.inc_r(T3);
    let clean_skip = a.pos();
    a.patch_branch(ws1, clean_skip as i64);
    a.patch_branch(ws2, clean_skip as i64);
    a.patch_branch(ws3, clean_skip as i64);
    a.patch_branch(ws4, clean_skip as i64);
    a.patch_branch(ws5, clean_skip as i64);
    a.patch_branch(ws6, clean_skip as i64);
    a.patch_branch(ws7, clean_skip as i64);
    a.inc_r(T4);
    let clean_back = a.jmp();
    a.patch_branch(clean_back, clean_loop as i64);
    let clean_end = a.pos();
    a.patch_branch(clean_done, clean_end as i64);
    a.store_base(SP, 16384, T3);
    a.mov_rr(T0, T3);
    a.mov_imm32(T1, 4);
    a.div_u(T0, T1, T4, T5);
    a.cmp_imm(T5, 1);
    let b64d_mod = a.jcc(Cond::Eq);
    a.patch_branch(b64d_mod, l.panic_invalid as i64 - base as i64);
    a.clear_r(T0);
    a.store_base(SP, 16408, T0);
    a.store_base(SP, 16416, T0);
    let dec_loop = a.pos();
    a.load_base(T4, SP, 16416);
    a.load_base(T5, SP, 16384);
    a.cmp_rr(T4, T5);
    let dec_done = a.jcc(Cond::Uge);
    a.mov_rr(T6, T5);
    a.sub_rr(T6, T4);
    a.cmp_imm(T6, 4);
    let chunk_le = a.jcc(Cond::Le);
    a.mov_imm32(T6, 4);
    let chunk_ready = a.pos();
    a.patch_branch(chunk_le, chunk_ready as i64);
    a.store_base(SP, 16424, T6);
    a.clear_r(T7);
    a.clear_r(T2);
    let inner_loop = a.pos();
    a.cmp_rr(T2, T6);
    let inner_done = a.jcc(Cond::Uge);
    a.mov_rr(T0, T4);
    a.add_rr(T0, T2);
    a.mov_rr(T3, SP);
    a.mov_imm32(T1, 8192);
    a.add_rr(T3, T1);
    a.add_rr(T3, T0);
    a.load_u8(T1, T3, 0);
    b64_value(&mut a, T1, l.panic_invalid as i64 - base as i64);
    a.mov_imm32(T0, 64);
    a.imul_rr(T7, T0);
    a.add_rr(T7, T1);
    a.inc_r(T2);
    let inner_back = a.jmp();
    a.patch_branch(inner_back, inner_loop as i64);
    let inner_end = a.pos();
    a.patch_branch(inner_done, inner_end as i64);
    let pad_loop = a.pos();
    a.cmp_imm(T6, 4);
    let pad_done = a.jcc(Cond::Ge);
    a.mov_imm32(T0, 64);
    a.imul_rr(T7, T0);
    a.inc_r(T6);
    let pad_back = a.jmp();
    a.patch_branch(pad_back, pad_loop as i64);
    let pad_end = a.pos();
    a.patch_branch(pad_done, pad_end as i64);
    a.mov_rr(T0, T7);
    a.mov_imm32(T1, 65536);
    a.div_u(T0, T1, T3, T4);
    a.mov_rr(T0, T4);
    a.mov_imm32(T1, 256);
    a.div_u(T0, T1, T5, T6);
    a.load_base(T0, SP, 16408);
    a.mov_rr(T1, SP);
    a.add_rr(T1, T0);
    a.store_byte(T1, 0, T3);
    a.load_base(T2, SP, 16424);
    a.cmp_imm(T2, 3);
    let no_b1 = a.jcc(Cond::Lt);
    a.store_byte(T1, 1, T5);
    a.cmp_imm(T2, 4);
    let no_b2 = a.jcc(Cond::Lt);
    a.store_byte(T1, 2, T6);
    let bytes_done = a.pos();
    a.patch_branch(no_b1, bytes_done as i64);
    a.patch_branch(no_b2, bytes_done as i64);
    a.mov_rr(T0, T2);
    a.mov_imm32(T1, 1);
    a.sub_rr(T0, T1);
    a.load_base(T1, SP, 16408);
    a.add_rr(T1, T0);
    a.store_base(SP, 16408, T1);
    a.load_base(T0, SP, 16416);
    a.load_base(T1, SP, 16424);
    a.add_rr(T0, T1);
    a.store_base(SP, 16416, T0);
    let dec_back = a.jmp();
    a.patch_branch(dec_back, dec_loop as i64);
    let dec_end = a.pos();
    a.patch_branch(dec_done, dec_end as i64);
    a.mov_rr(A0, SP);
    a.load_base(A1, SP, 16408);
    rcall!(RtLabel::StrNew);
    a.add_sp(16448);
    a.ret();

    // ---- rt_os_random(A0=ptr, A1=len) -> RET（0 成功，非 0 表示无熵源） ----
    l.os_random = base + a.pos();
    abi.emit_random_bytes(&mut a, base, img, rt);

    // ---- rt_os_read(A0=ptr, A1=len) -> RET（读取字节数） ----
    l.os_read = base + a.pos();
    abi.emit_read_stdin(&mut a, base, img, rt);

    l.os_fs_exists = base + a.pos();
    abi.emit_fs_exists(&mut a, base, img, rt);
    l.os_fs_mkdir = base + a.pos();
    abi.emit_fs_mkdir(&mut a, base, img, rt);
    l.os_fs_remove = base + a.pos();
    abi.emit_fs_remove(&mut a, base, img, rt);
    l.os_fs_read_file = base + a.pos();
    abi.emit_fs_read_file(&mut a, base, img, rt);
    l.os_fs_write_file = base + a.pos();
    abi.emit_fs_write_file(&mut a, base, img, rt);
    l.os_fs_list_dir = base + a.pos();
    abi.emit_fs_list_dir(&mut a, base, img, rt);

    // ---- rt_testing_seed(A0=seed)：仅测试模式使用的可复现随机数 ----
    l.testing_seed = base + a.pos();
    a.mov_rr(T3, A0);
    lea_data(&mut a, base, img, T7, rt.rand_state_off);
    for slot in 0..4 {
        a.mov_imm64(T0, 0x9e3779b97f4a7c15);
        a.add_rr(T3, T0);
        a.mov_rr(T4, T3);
        rand_shr_to_t1(&mut a, T4, 30);
        a.xor_rr(T4, T1);
        a.mov_imm64(T0, 0xbf58476d1ce4e5b9);
        a.imul_rr(T4, T0);
        rand_shr_to_t1(&mut a, T4, 27);
        a.xor_rr(T4, T1);
        a.mov_imm64(T0, 0x94d049bb133111eb);
        a.imul_rr(T4, T0);
        rand_shr_to_t1(&mut a, T4, 31);
        a.xor_rr(T4, T1);
        a.store_base(T7, (slot * 8) as i32, T4);
    }
    lea_data(&mut a, base, img, T7, rt.rand_testing_off);
    a.mov_imm32(T0, 1);
    a.store_base(T7, 0, T0);
    a.clear_r(RET);
    a.ret();

    // ---- rt_rand_fill(A0=ptr, A1=len)：安全随机数或测试确定性填充 ----
    l.rand_fill = base + a.pos();
    a.test_rr(A1, A1);
    let fill_zero = a.jcc(Cond::Eq);
    lea_data(&mut a, base, img, T0, rt.rand_testing_off);
    a.load_base(T1, T0, 0);
    a.test_rr(T1, T1);
    let secure_path = a.jcc(Cond::Eq);
    a.sub_sp(32);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    a.clear_r(T2);
    a.store_sp(16, T2);
    let test_loop = a.pos();
    a.load_sp(T2, 16);
    a.load_sp(T3, 8);
    a.cmp_rr(T2, T3);
    let test_done = a.jcc(Cond::Uge);
    rcall!(RtLabel::RandNext);
    a.load_sp(T2, 16);
    a.load_sp(T3, 8);
    a.sub_rr(T3, T2);
    a.mov_rr(T5, T3);
    a.cmp_imm(T5, 8);
    let small_chunk = a.jcc(Cond::Le);
    a.mov_imm32(T5, 8);
    let chunk_ready = a.pos();
    a.patch_branch(small_chunk, chunk_ready as i64);
    a.load_sp(T4, 0);
    a.add_rr(T4, T2);
    a.clear_r(T6);
    let byte_loop = a.pos();
    a.cmp_rr(T6, T5);
    let byte_done = a.jcc(Cond::Uge);
    a.store_byte(T4, 0, RET);
    a.mov_imm32(T0, 256);
    a.div_u(RET, T0, RET, T1);
    a.inc_r(T4);
    a.inc_r(T6);
    let byte_back = a.jmp();
    a.patch_branch(byte_back, byte_loop as i64);
    let byte_end = a.pos();
    a.patch_branch(byte_done, byte_end as i64);
    a.load_sp(T2, 16);
    a.add_rr(T2, T5);
    a.store_sp(16, T2);
    let test_back = a.jmp();
    a.patch_branch(test_back, test_loop as i64);
    let test_end = a.pos();
    a.patch_branch(test_done, test_end as i64);
    a.add_sp(32);
    a.clear_r(RET);
    a.ret();
    let secure_pos = a.pos();
    a.patch_branch(secure_path, secure_pos as i64);
    rcall!(RtLabel::OsRandom);
    a.test_rr(RET, RET);
    let no_entropy = a.jcc(Cond::Ne);
    a.patch_branch(no_entropy, l.panic_invalid as i64 - base as i64);
    a.clear_r(RET);
    let zero_pos = a.pos();
    a.patch_branch(fill_zero, zero_pos as i64);
    a.ret();

    // ---- rt_rand_next -> RET（安全随机数；仅测试模式使用 xoshiro256**） ----
    l.rand_next = base + a.pos();
    lea_data(&mut a, base, img, T0, rt.rand_testing_off);
    a.load_base(T1, T0, 0);
    a.test_rr(T1, T1);
    let secure_random = a.jcc(Cond::Eq);
    lea_data(&mut a, base, img, T7, rt.rand_state_off);
    a.load_base(T3, T7, 0);
    a.load_base(T4, T7, 8);
    a.load_base(T5, T7, 16);
    a.load_base(T6, T7, 24);
    a.mov_rr(T8, T4);
    a.mov_imm64(T0, 5);
    a.imul_rr(T8, T0);
    rand_rotl(&mut a, T8, 7, T7);
    a.mov_imm64(T0, 9);
    a.imul_rr(T8, T0);
    a.mov_rr(T7, T4);
    a.mov_imm64(T0, 1u64 << 17);
    a.imul_rr(T7, T0);
    a.xor_rr(T5, T3);
    a.xor_rr(T6, T4);
    a.xor_rr(T4, T5);
    a.xor_rr(T3, T6);
    a.xor_rr(T5, T7);
    rand_rotl(&mut a, T6, 45, T7);
    lea_data(&mut a, base, img, T7, rt.rand_state_off);
    a.store_base(T7, 0, T3);
    a.store_base(T7, 8, T4);
    a.store_base(T7, 16, T5);
    a.store_base(T7, 24, T6);
    a.mov_rr(RET, T8);
    a.ret();
    let secure_random_pos = a.pos();
    a.patch_branch(secure_random, secure_random_pos as i64);
    a.sub_sp(16);
    a.mov_rr(A0, SP);
    a.mov_imm32(A1, 8);
    rcall!(RtLabel::OsRandom);
    a.test_rr(RET, RET);
    let no_entropy = a.jcc(Cond::Ne);
    a.patch_branch(no_entropy, l.panic_invalid as i64 - base as i64);
    a.load_sp(RET, 0);
    a.add_sp(16);
    a.ret();

    // ---- rt_rand_int(A0=lo, A1=hi) -> RET（左闭右开，拒绝采样避免偏差） ----
    l.rand_int = base + a.pos();
    a.cmp_rr(A1, A0);
    let bad_range = a.jcc(Cond::Le);
    a.patch_branch(bad_range, l.panic_invalid as i64 - base as i64);
    a.sub_sp(32);
    a.store_sp(0, A0);
    a.mov_rr(T4, A1);
    a.sub_rr(T4, A0);
    a.mov_rr(T3, T4);
    a.neg_r(T3);
    a.div_u(T3, T4, T5, T6);
    a.store_sp(8, T4);
    a.store_sp(16, T6);
    let draw_loop = a.pos();
    rcall!(RtLabel::RandNext);
    a.load_sp(T3, 16);
    a.cmp_rr(RET, T3);
    let draw_retry = a.jcc(Cond::Ult);
    a.load_sp(T4, 8);
    a.div_u(RET, T4, T5, T6);
    a.load_sp(T3, 0);
    a.add_rr(T3, T6);
    a.mov_rr(RET, T3);
    a.add_sp(32);
    a.ret();
    let draw_retry_pos = a.pos();
    a.patch_branch(draw_retry, draw_retry_pos as i64);
    let draw_back = a.jmp();
    a.patch_branch(draw_back, draw_loop as i64);

    // ---- rt_rand_bytes(A0=len) -> RET=bytes_id ----
    l.rand_bytes = base + a.pos();
    a.test_rr(A0, A0);
    let neg_len = a.jcc(Cond::Lt);
    a.patch_branch(neg_len, l.panic_invalid as i64 - base as i64);
    a.cmp_imm(A0, 1_000_000);
    let huge_len = a.jcc(Cond::Gt);
    a.patch_branch(huge_len, l.panic_invalid as i64 - base as i64);
    a.sub_sp(32);
    a.store_sp(0, A0);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_COUNT as i32);
    a.load_base(T3, T0, OFF_STR_LIMIT as i32);
    a.cmp_rr(T1, T3);
    let full_slots = a.jcc(Cond::Uge);
    a.patch_branch(full_slots, l.panic_str_cap as i64 - base as i64);
    a.load_base(T2, T0, OFF_USED as i32);
    a.mov_rr(T3, T2);
    a.add_rr(T3, A0);
    a.load_base(T4, T0, OFF_ARENA_CAP as i32);
    a.cmp_rr(T3, T4);
    let arena_full = a.jcc(Cond::Ugt);
    a.patch_branch(arena_full, l.panic_arena_cap as i64 - base as i64);
    lea_data(&mut a, base, img, T4, rt.arena_off);
    a.load_base(T4, T4, 0);
    a.add_rr(T4, T2);
    lea_data(&mut a, base, img, T5, rt.str_ptrs_off);
    a.store_indexed(T5, T1, 3, T4);
    lea_data(&mut a, base, img, T5, rt.str_lens_off);
    a.store_indexed(T5, T1, 3, A0);
    a.store_sp(8, T1);
    a.store_sp(16, T4);
    a.inc_r(T1);
    a.store_base(T0, OFF_COUNT as i32, T1);
    a.store_base(T0, OFF_USED as i32, T3);
    a.mov_rr(A0, T4);
    a.load_sp(A1, 0);
    rcall!(RtLabel::RandFill);
    a.load_sp(RET, 8);
    a.add_sp(32);
    a.ret();

    // ---- rt_rand_pick(A0=list_id) -> RET=随机元素 ----
    l.rand_pick = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(32);
    a.store_sp(0, A0);
    rcall!(RtLabel::ListLen);
    a.test_rr(RET, RET);
    let empty = a.jcc(Cond::Eq);
    a.patch_branch(empty, l.panic_invalid as i64 - base as i64);
    a.clear_r(A0);
    a.mov_rr(A1, RET);
    rcall!(RtLabel::RandInt);
    a.mov_rr(A1, RET);
    a.load_sp(A0, 0);
    rcall!(RtLabel::ListGet);
    a.add_sp(32);
    a.ret();

    // ---- rt_rand_shuffle(A0=list_id) -> RET=0（原地 Fisher-Yates） ----
    l.rand_shuffle = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(64);
    a.store_sp(0, A0);
    rcall!(RtLabel::ListLen);
    a.store_sp(8, RET);
    a.cmp_imm(RET, 1);
    let too_short = a.jcc(Cond::Le);
    a.load_sp(T0, 8);
    a.dec_r(T0);
    a.store_sp(8, T0);
    let shuffle_loop = a.pos();
    a.load_sp(T0, 8);
    a.test_rr(T0, T0);
    let shuffle_done = a.jcc(Cond::Le);
    a.clear_r(A0);
    a.mov_rr(A1, T0);
    a.inc_r(A1);
    rcall!(RtLabel::RandInt);
    a.store_sp(16, RET);
    a.load_sp(A0, 0);
    a.load_sp(A1, 8);
    rcall!(RtLabel::ListGet);
    a.store_sp(24, RET);
    a.load_sp(A0, 0);
    a.load_sp(A1, 16);
    rcall!(RtLabel::ListGet);
    a.store_sp(32, RET);
    a.load_sp(A0, 0);
    a.load_sp(A1, 8);
    a.load_sp(A2, 32);
    rcall!(RtLabel::ListSet);
    a.load_sp(A0, 0);
    a.load_sp(A1, 16);
    a.load_sp(A2, 24);
    rcall!(RtLabel::ListSet);
    a.load_sp(T0, 8);
    a.dec_r(T0);
    a.store_sp(8, T0);
    let shuffle_back = a.jmp();
    a.patch_branch(shuffle_back, shuffle_loop as i64);
    let shuffle_end = a.pos();
    a.patch_branch(shuffle_done, shuffle_end as i64);
    let short_end = a.pos();
    a.patch_branch(too_short, short_end as i64);
    a.clear_r(RET);
    a.add_sp(64);
    a.ret();

    // ---- rt_io_input() -> RET 标准输入字符串 id ----
    l.io_input = base + a.pos();
    lea_data(&mut a, base, img, T0, rt.input_len_off);
    a.clear_r(T1);
    a.store_base(T0, 0, T1);
    let input_loop = a.pos();
    lea_data(&mut a, base, img, T0, rt.input_len_off);
    a.load_base(T2, T0, 0);
    a.cmp_imm(T2, 4095);
    let input_full = a.jcc(Cond::Ge);
    lea_data(&mut a, base, img, T0, rt.input_buf_off);
    a.mov_rr(A0, T0);
    a.add_rr(A0, T2);
    a.mov_imm32(A1, 1);
    rcall!(RtLabel::OsRead);
    a.cmp_imm(RET, 0);
    let input_eof = a.jcc(Cond::Le);
    lea_data(&mut a, base, img, T0, rt.input_len_off);
    a.load_base(T2, T0, 0);
    lea_data(&mut a, base, img, T4, rt.input_buf_off);
    a.add_rr(T4, T2);
    a.load_u8(T5, T4, 0);
    a.cmp_imm(T5, b'\n' as i32);
    let input_newline = a.jcc(Cond::Eq);
    a.inc_r(T2);
    a.store_base(T0, 0, T2);
    let input_back = a.jmp();
    a.patch_branch(input_back, input_loop as i64);
    let input_after = a.pos();
    a.patch_branch(input_full, input_after as i64);
    a.patch_branch(input_eof, input_after as i64);
    a.patch_branch(input_newline, input_after as i64);
    let trim_loop = a.pos();
    lea_data(&mut a, base, img, T0, rt.input_len_off);
    a.load_base(T2, T0, 0);
    a.test_rr(T2, T2);
    let trim_done = a.jcc(Cond::Le);
    lea_data(&mut a, base, img, T4, rt.input_buf_off);
    a.add_rr(T4, T2);
    a.dec_r(T4);
    a.load_u8(T5, T4, 0);
    a.cmp_imm(T5, b'\r' as i32);
    let trim_keep = a.jcc(Cond::Ne);
    a.dec_r(T2);
    a.store_base(T0, 0, T2);
    let trim_back = a.jmp();
    a.patch_branch(trim_back, trim_loop as i64);
    let trim_end = a.pos();
    a.patch_branch(trim_done, trim_end as i64);
    a.patch_branch(trim_keep, trim_end as i64);
    lea_data(&mut a, base, img, A0, rt.input_buf_off);
    lea_data(&mut a, base, img, T0, rt.input_len_off);
    a.load_base(A1, T0, 0);
    rcall!(RtLabel::StrNew);
    a.ret();

    // ---- rt_io_read_exact(A0=count) -> RET 定长读取的字符串 id ----
    l.io_read_exact = base + a.pos();
    a.sub_sp(32);
    a.store_sp(0, A0); // count
    // count 必须落在 0..=65536（缓冲区大小）
    a.test_rr(A0, A0);
    let re_neg = a.jcc(Cond::Lt);
    a.patch_branch(re_neg, l.panic_invalid as i64 - base as i64);
    a.mov_imm64(T0, 65536);
    a.cmp_rr(A0, T0);
    let re_big = a.jcc(Cond::Gt);
    a.patch_branch(re_big, l.panic_invalid as i64 - base as i64);
    a.mov_imm32(T1, 0);
    a.store_sp(8, T1); // 已读字节数
    let re_loop = a.pos();
    a.load_sp(T1, 8);
    a.load_sp(T2, 0);
    a.cmp_rr(T1, T2);
    let re_done = a.jcc(Cond::Uge);
    lea_data(&mut a, base, img, T0, rt.io_exact_buf_off);
    a.add_rr(T0, T1);
    a.mov_rr(A0, T0);
    a.mov_imm32(A1, 1);
    rcall!(RtLabel::OsRead);
    a.cmp_imm(RET, 0);
    let re_eof = a.jcc(Cond::Le);
    a.load_sp(T1, 8);
    a.inc_r(T1);
    a.store_sp(8, T1);
    let re_back = a.jmp();
    a.patch_branch(re_back, re_loop as i64);
    let re_after = a.pos();
    a.patch_branch(re_done, re_after as i64);
    a.patch_branch(re_eof, re_after as i64);
    lea_data(&mut a, base, img, A0, rt.io_exact_buf_off);
    a.load_sp(A1, 8);
    rcall!(RtLabel::StrNew);
    a.add_sp(32);
    a.ret();

    // ---- rt_io_args() -> RET 字符串列表 id ----
    l.io_args = base + a.pos();
    a.sub_sp(2096);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_ARGC as i32);
    a.load_base(T2, T0, OFF_ARGV as i32);
    a.store_sp(8, T1);
    a.store_sp(16, T2);
    a.mov_rr(A0, SP);
    a.mov_imm64(A1, 0);
    rcall!(RtLabel::StrNew);
    a.store_sp(0, RET);
    a.test_rr(T1, T1);
    let win_args = a.jcc(Cond::Lt);

    // Unix/macOS: argv[1..argc]
    a.mov_imm32(T3, 1);
    a.store_sp(24, T3);
    let args_loop = a.pos();
    a.load_sp(T3, 24);
    a.load_sp(T2, 8);
    a.cmp_rr(T3, T2);
    let args_done = a.jcc(Cond::Uge);
    a.load_sp(T4, 16);
    a.mov_rr(T5, T3);
    a.mov_imm32(T2, 8);
    a.imul_rr(T5, T2);
    a.add_rr(T4, T5);
    a.load_base(T4, T4, 0);
    a.store_sp(32, T4);
    a.mov_rr(T5, T4);
    a.clear_r(T6);
    let arg_len_loop = a.pos();
    a.load_u8(T7, T5, 0);
    a.test_rr(T7, T7);
    let arg_len_done = a.jcc(Cond::Eq);
    a.inc_r(T5);
    a.inc_r(T6);
    let arg_len_back = a.jmp();
    a.patch_branch(arg_len_back, arg_len_loop as i64);
    let arg_len_end = a.pos();
    a.patch_branch(arg_len_done, arg_len_end as i64);
    a.load_sp(A0, 32);
    a.mov_rr(A1, T6);
    rcall!(RtLabel::StrNew);
    a.mov_rr(A1, RET);
    a.load_sp(A0, 0);
    rcall!(RtLabel::ListPush);
    a.load_sp(T3, 24);
    a.inc_r(T3);
    a.store_sp(24, T3);
    let args_back = a.jmp();
    a.patch_branch(args_back, args_loop as i64);
    let args_end = a.pos();
    a.patch_branch(args_done, args_end as i64);
    a.load_sp(RET, 0);
    a.add_sp(2096);
    a.ret();

    // Windows: 解析 GetCommandLineA 的命令行文本
    let win_args_pos = a.pos();
    a.patch_branch(win_args, win_args_pos as i64);
    a.mov_imm32(T0, 1);
    a.store_sp(2080, T0);
    let win_skip = a.pos();
    a.load_sp(T3, 8);
    a.load_u8(T4, T3, 0);
    a.test_rr(T4, T4);
    let win_done = a.jcc(Cond::Eq);
    a.cmp_imm(T4, b' ' as i32);
    let win_space = a.jcc(Cond::Eq);
    a.cmp_imm(T4, b'\t' as i32);
    let win_tab = a.jcc(Cond::Eq);
    let win_token_start = a.jmp();
    let win_space_pos = a.pos();
    a.patch_branch(win_space, win_space_pos as i64);
    a.patch_branch(win_tab, win_space_pos as i64);
    a.load_sp(T3, 8);
    a.inc_r(T3);
    a.store_sp(8, T3);
    let win_skip_back = a.jmp();
    a.patch_branch(win_skip_back, win_skip as i64);
    let win_token_pos = a.pos();
    a.patch_branch(win_token_start, win_token_pos as i64);
    a.clear_r(T5);
    a.store_sp(16, T5);
    a.store_sp(24, T5);
    let win_token_loop = a.pos();
    a.load_sp(T3, 8);
    a.load_u8(T4, T3, 0);
    a.test_rr(T4, T4);
    let win_eof = a.jcc(Cond::Eq);
    a.cmp_imm(T4, b'"' as i32);
    let win_quote = a.jcc(Cond::Eq);
    a.load_sp(T5, 24);
    a.test_rr(T5, T5);
    let win_in_quote = a.jcc(Cond::Ne);
    a.cmp_imm(T4, b' ' as i32);
    let win_sep_space = a.jcc(Cond::Eq);
    a.cmp_imm(T4, b'\t' as i32);
    let win_sep_tab = a.jcc(Cond::Eq);
    let win_append_pos = a.pos();
    a.patch_branch(win_in_quote, win_append_pos as i64);
    a.load_sp(T5, 16);
    a.mov_rr(T3, SP);
    a.mov_imm32(T6, 32);
    a.add_rr(T3, T6);
    a.add_rr(T3, T5);
    a.store_byte(T3, 0, T4);
    a.inc_r(T5);
    a.store_sp(16, T5);
    a.load_sp(T3, 8);
    a.inc_r(T3);
    a.store_sp(8, T3);
    let win_append_back = a.jmp();
    a.patch_branch(win_append_back, win_token_loop as i64);
    let win_quote_pos = a.pos();
    a.patch_branch(win_quote, win_quote_pos as i64);
    a.load_sp(T5, 24);
    a.mov_imm32(T6, 1);
    a.xor_rr(T5, T6);
    a.store_sp(24, T5);
    a.load_sp(T3, 8);
    a.inc_r(T3);
    a.store_sp(8, T3);
    let win_quote_back = a.jmp();
    a.patch_branch(win_quote_back, win_token_loop as i64);
    let win_delim_pos = a.pos();
    a.patch_branch(win_sep_space, win_delim_pos as i64);
    a.patch_branch(win_sep_tab, win_delim_pos as i64);
    a.load_sp(T3, 8);
    a.inc_r(T3);
    a.store_sp(8, T3);
    let win_to_push = a.jmp();
    let win_push_pos = a.pos();
    a.patch_branch(win_eof, win_push_pos as i64);
    a.patch_branch(win_to_push, win_push_pos as i64);
    a.mov_rr(A0, SP);
    a.mov_imm32(T3, 32);
    a.add_rr(A0, T3);
    a.load_sp(A1, 16);
    rcall!(RtLabel::StrNew);
    a.mov_rr(T2, RET);
    a.load_sp(T3, 2080);
    a.test_rr(T3, T3);
    let win_skip_first = a.jcc(Cond::Ne);
    a.mov_rr(A1, T2);
    a.load_sp(A0, 0);
    rcall!(RtLabel::ListPush);
    let win_pushed = a.jmp();
    let win_skip_first_pos = a.pos();
    a.patch_branch(win_skip_first, win_skip_first_pos as i64);
    a.clear_r(T0);
    a.store_sp(2080, T0);
    let win_after_token = a.pos();
    a.patch_branch(win_pushed, win_after_token as i64);
    let win_continue = a.jmp();
    a.patch_branch(win_continue, win_skip as i64);
    let win_done_pos = a.pos();
    a.patch_branch(win_done, win_done_pos as i64);
    a.load_sp(RET, 0);
    a.add_sp(2096);
    a.ret();

    // ---- rt_fs_path(A0=str_id) -> RET NUL 结尾路径缓冲区 ----
    l.fs_path = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.mov_rr(T7, A0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, T7, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T2, T0, T7, 3);
    a.cmp_imm(T2, 4095);
    let path_too_long = a.jcc(Cond::Uge);
    a.patch_branch(path_too_long, l.panic_invalid as i64 - base as i64);
    lea_data(&mut a, base, img, T6, rt.fs_path_off);
    a.mov_rr(T4, T2);
    a.copy_bytes(T6, T5, T4);
    lea_data(&mut a, base, img, T0, rt.fs_path_off);
    a.add_rr(T0, T2);
    a.clear_r(T1);
    a.store_byte(T0, 0, T1);
    lea_data(&mut a, base, img, RET, rt.fs_path_off);
    a.ret();

    // ---- rt_fs_exists(A0=str_id) -> RET（0/1） ----
    l.fs_exists = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    rcall!(RtLabel::FsPath);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::OsFsExists);
    a.ret();

    // ---- rt_fs_mkdir(A0=str_id) -> RET=unit ----
    l.fs_mkdir = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    rcall!(RtLabel::FsPath);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::OsFsMkdir);
    a.test_rr(RET, RET);
    let mkdir_bad = a.jcc(Cond::Ne);
    a.patch_branch(mkdir_bad, l.panic_invalid as i64 - base as i64);
    a.clear_r(RET);
    a.ret();

    // ---- rt_fs_remove(A0=str_id) -> RET=unit ----
    l.fs_remove = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    rcall!(RtLabel::FsPath);
    a.mov_rr(A0, RET);
    rcall!(RtLabel::OsFsRemove);
    a.test_rr(RET, RET);
    let remove_bad = a.jcc(Cond::Ne);
    a.patch_branch(remove_bad, l.panic_invalid as i64 - base as i64);
    a.clear_r(RET);
    a.ret();

    // ---- rt_fs_read(A0=str_id) -> RET 文件内容 id ----
    l.fs_read = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(96);
    rcall!(RtLabel::FsPath);
    a.store_sp(0, RET);
    // 先用 32KB 静态缓冲读取：小文件不占用 arena。
    a.mov_rr(A0, RET);
    lea_data(&mut a, base, img, A1, rt.file_buf_off);
    a.mov_imm32(A2, 32768);
    rcall!(RtLabel::OsFsReadFile);
    a.test_rr(RET, RET);
    let read_bad = a.jcc(Cond::Lt);
    a.patch_branch(read_bad, l.panic_invalid as i64 - base as i64);
    a.cmp_imm(RET, 32768);
    let read_large = a.jcc(Cond::Ge);
    a.mov_rr(A1, RET);
    lea_data(&mut a, base, img, A0, rt.file_buf_off);
    rcall!(RtLabel::StrNew);
    a.add_sp(96);
    a.ret();
    let read_large_pos = a.pos();
    a.patch_branch(read_large, read_large_pos as i64);
    // 大文件：在 arena 中按需分配缓冲，容量逐次倍增。
    a.mov_imm64(T0, 1024 * 1024);
    a.store_sp(8, T0);
    let read_grow = a.pos();
    lea_data(&mut a, base, img, T1, rt.globals_off);
    a.load_base(T2, T1, OFF_COUNT as i32);
    a.load_base(T0, T1, OFF_STR_LIMIT as i32);
    a.cmp_rr(T2, T0);
    let grow_slots = a.jcc(Cond::Uge);
    a.patch_branch(grow_slots, l.panic_str_cap as i64 - base as i64);
    a.load_base(T3, T1, OFF_USED as i32);
    a.load_sp(T4, 8);
    a.mov_rr(T5, T3);
    a.add_rr(T5, T4);
    a.load_base(T6, T1, OFF_ARENA_CAP as i32);
    a.cmp_rr(T5, T6);
    let grow_mem = a.jcc(Cond::Ugt);
    a.patch_branch(grow_mem, l.panic_arena_cap as i64 - base as i64);
    lea_data(&mut a, base, img, T6, rt.arena_off);
    a.load_base(T6, T6, 0);
    a.add_rr(T6, T3);
    a.store_base(T1, OFF_USED as i32, T5);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.store_indexed(T0, T2, 3, T6);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.clear_r(T7);
    a.store_indexed(T0, T2, 3, T7);
    a.inc_mem_disp8(T1, OFF_COUNT);
    a.store_sp(16, T2);
    a.store_sp(24, T6);
    a.load_sp(A0, 0);
    a.mov_rr(A1, T6);
    a.load_sp(A2, 8);
    rcall!(RtLabel::OsFsReadFile);
    a.test_rr(RET, RET);
    let grow_bad = a.jcc(Cond::Lt);
    a.patch_branch(grow_bad, l.panic_invalid as i64 - base as i64);
    a.load_sp(T4, 8);
    a.cmp_rr(RET, T4);
    let grow_done = a.jcc(Cond::Lt);
    a.add_rr(T4, T4);
    a.mov_imm64(T0, 268435456);
    a.cmp_rr(T4, T0);
    let grow_too_big = a.jcc(Cond::Ugt);
    a.patch_branch(grow_too_big, l.panic_invalid as i64 - base as i64);
    a.store_sp(8, T4);
    let grow_back = a.jmp();
    a.patch_branch(grow_back, read_grow as i64 - base as i64);
    let grow_done_pos = a.pos();
    a.patch_branch(grow_done, grow_done_pos as i64);
    a.load_sp(T2, 16);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.store_indexed(T0, T2, 3, RET);
    a.mov_rr(RET, T2);
    a.add_sp(96);
    a.ret();

    // ---- rt_fs_write(A0=path_id, A1=data_id, A2=append) -> RET=bytes written ----
    l.fs_write = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    guard_id(&mut a, base, img, rt, A1, T0, l.panic_invalid);
    a.sub_sp(32);
    a.store_sp(0, A1);
    a.store_sp(8, A2);
    rcall!(RtLabel::FsPath);
    a.mov_rr(T3, RET);
    a.load_sp(T4, 0);
    lea_data(&mut a, base, img, T0, rt.str_ptrs_off);
    a.load_indexed(T5, T0, T4, 3);
    lea_data(&mut a, base, img, T0, rt.str_lens_off);
    a.load_indexed(T6, T0, T4, 3);
    a.store_sp(16, T6);
    a.mov_rr(A0, T3);
    a.mov_rr(A1, T5);
    a.mov_rr(A2, T6);
    a.load_sp(A3, 8);
    rcall!(RtLabel::OsFsWriteFile);
    a.test_rr(RET, RET);
    let write_bad = a.jcc(Cond::Ne);
    a.patch_branch(write_bad, l.panic_invalid as i64 - base as i64);
    a.load_sp(RET, 16);
    a.add_sp(32);
    a.ret();

    // ---- rt_fs_list_dir(A0=path_id) -> RET=排序后的字符串列表 id ----
    l.fs_list_dir = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
    a.sub_sp(96);
    rcall!(RtLabel::FsPath);
    a.mov_rr(T3, RET);
    lea_data(&mut a, base, img, A1, rt.file_buf_off);
    a.mov_rr(A0, T3);
    a.mov_imm32(A2, 32768);
    rcall!(RtLabel::OsFsListDir);
    a.test_rr(RET, RET);
    let list_read_bad = a.jcc(Cond::Lt);
    a.patch_branch(list_read_bad, l.panic_invalid as i64 - base as i64);
    a.store_sp(8, RET);
    a.mov_rr(A0, SP);
    a.mov_imm64(A1, 0);
    rcall!(RtLabel::StrNew);
    a.store_sp(16, RET);
    a.clear_r(T3);
    a.store_sp(24, T3);
    let list_parse = a.pos();
    a.load_sp(T3, 24);
    a.load_sp(T4, 8);
    a.cmp_rr(T3, T4);
    let list_parse_done = a.jcc(Cond::Uge);
    lea_data(&mut a, base, img, T5, rt.file_buf_off);
    a.add_rr(T5, T3);
    a.store_sp(32, T5);
    a.mov_rr(T6, T5);
    a.clear_r(T7);
    let list_name_len = a.pos();
    a.load_u8(T4, T6, 0);
    a.test_rr(T4, T4);
    let list_name_end = a.jcc(Cond::Eq);
    a.inc_r(T6);
    a.inc_r(T7);
    let list_name_back = a.jmp();
    a.patch_branch(list_name_back, list_name_len as i64);
    let list_name_end_pos = a.pos();
    a.patch_branch(list_name_end, list_name_end_pos as i64);
    a.mov_rr(T4, T7);
    a.store_sp(40, T4);
    a.load_sp(A0, 32);
    a.mov_rr(A1, T7);
    rcall!(RtLabel::StrNew);
    a.mov_rr(A1, RET);
    a.load_sp(A0, 16);
    rcall!(RtLabel::ListPush);
    a.load_sp(T3, 24);
    a.load_sp(T4, 40);
    a.add_rr(T3, T4);
    a.inc_r(T3);
    a.store_sp(24, T3);
    let list_parse_back = a.jmp();
    a.patch_branch(list_parse_back, list_parse as i64);
    let list_parse_end = a.pos();
    a.patch_branch(list_parse_done, list_parse_end as i64);
    a.load_sp(A0, 16);
    rcall!(RtLabel::ListLen);
    a.store_sp(40, RET);
    a.clear_r(T3);
    a.store_sp(48, T3);
    let list_sort_outer = a.pos();
    a.load_sp(T3, 48);
    a.load_sp(T4, 40);
    a.cmp_rr(T3, T4);
    let list_sort_done = a.jcc(Cond::Uge);
    a.clear_r(T3);
    a.store_sp(56, T3);
    let list_sort_inner = a.pos();
    a.load_sp(T3, 56);
    a.load_sp(T4, 40);
    a.mov_imm32(T5, 1);
    a.sub_rr(T4, T5);
    a.load_sp(T5, 48);
    a.sub_rr(T4, T5);
    a.cmp_rr(T3, T4);
    let list_sort_inner_done = a.jcc(Cond::Uge);
    a.load_sp(A0, 16);
    a.load_sp(A1, 56);
    rcall!(RtLabel::ListGet);
    a.store_sp(64, RET);
    a.load_sp(A0, 16);
    a.load_sp(A1, 56);
    a.inc_r(A1);
    rcall!(RtLabel::ListGet);
    a.store_sp(72, RET);
    a.load_sp(A0, 64);
    a.load_sp(A1, 72);
    rcall!(RtLabel::StrCmp);
    a.cmp_imm(RET, 0);
    let list_no_swap = a.jcc(Cond::Le);
    a.load_sp(A0, 16);
    a.load_sp(A1, 56);
    a.load_sp(A2, 72);
    rcall!(RtLabel::ListSet);
    a.load_sp(A0, 16);
    a.load_sp(A1, 56);
    a.inc_r(A1);
    a.load_sp(A2, 64);
    rcall!(RtLabel::ListSet);
    let list_after_swap = a.pos();
    a.patch_branch(list_no_swap, list_after_swap as i64);
    a.load_sp(T3, 56);
    a.inc_r(T3);
    a.store_sp(56, T3);
    let list_sort_inner_back = a.jmp();
    a.patch_branch(list_sort_inner_back, list_sort_inner as i64);
    let list_sort_inner_end = a.pos();
    a.patch_branch(list_sort_inner_done, list_sort_inner_end as i64);
    a.load_sp(T3, 48);
    a.inc_r(T3);
    a.store_sp(48, T3);
    let list_sort_outer_back = a.jmp();
    a.patch_branch(list_sort_outer_back, list_sort_outer as i64);
    let list_sort_end = a.pos();
    a.patch_branch(list_sort_done, list_sort_end as i64);
    a.load_sp(RET, 16);
    a.add_sp(96);
    a.ret();

    // ---- rt_str_len(A0=id) -> RET（UTF-8 字符数） ----
    l.str_len = base + a.pos();
    guard_id(&mut a, base, img, rt, A0, T0, l.panic_invalid);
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

    // ---- rt_task_store(A0=result) -> RET task handle ----
    l.task_store = base + a.pos();
    a.sub_sp(16);
    a.store_sp(0, A0);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_TASK_COUNT as i32);
    a.cmp_imm(T1, 64);
    let ts_full = a.jcc(Cond::Uge);
    a.patch_branch(ts_full, l.panic_invalid as i64 - base as i64);
    a.mov_rr(T2, T1);
    a.mov_imm32(T0, 8);
    a.imul_rr(T2, T0);
    lea_data(&mut a, base, img, T3, rt.task_results_off);
    a.add_rr(T3, T2);
    a.load_sp(T4, 0);
    a.store_base(T3, 0, T4);
    a.inc_r(T1);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.store_base(T0, OFF_TASK_COUNT as i32, T1);
    a.mov_rr(RET, T1);
    a.add_sp(16);
    a.ret();

    // ---- rt_task_join(A0=handle) -> RET=result ----
    l.task_join = base + a.pos();
    a.test_rr(A0, A0);
    let tj_zero = a.jcc(Cond::Eq);
    a.patch_branch(tj_zero, l.panic_invalid as i64 - base as i64);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_TASK_COUNT as i32);
    a.cmp_rr(A0, T1);
    let tj_oob = a.jcc(Cond::Ugt);
    a.patch_branch(tj_oob, l.panic_invalid as i64 - base as i64);
    a.mov_imm32(T0, 1);
    a.sub_rr(A0, T0);
    a.mov_imm32(T0, 8);
    a.imul_rr(A0, T0);
    lea_data(&mut a, base, img, T1, rt.task_results_off);
    a.add_rr(T1, A0);
    a.load_base(RET, T1, 0);
    a.ret();

    // ---- rt_task_chan() -> RET channel id ----
    l.task_chan = base + a.pos();
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_CHANNEL_COUNT as i32);
    a.cmp_imm(T1, 16);
    let tc_full = a.jcc(Cond::Uge);
    a.patch_branch(tc_full, l.panic_invalid as i64 - base as i64);
    a.inc_r(T1);
    a.store_base(T0, OFF_CHANNEL_COUNT as i32, T1);
    a.mov_rr(RET, T1);
    a.ret();

    // ---- rt_task_send(A0=channel, A1=value) -> RET unit ----
    l.task_send = base + a.pos();
    a.sub_sp(32);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    a.test_rr(A0, A0);
    let tse_zero = a.jcc(Cond::Le);
    a.patch_branch(tse_zero, l.panic_invalid as i64 - base as i64);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_CHANNEL_COUNT as i32);
    a.cmp_rr(A0, T1);
    let tse_oob = a.jcc(Cond::Ugt);
    a.patch_branch(tse_oob, l.panic_invalid as i64 - base as i64);
    a.mov_imm32(T0, 1);
    a.sub_rr(A0, T0);
    a.store_sp(16, A0);
    a.mov_imm32(T0, 8);
    a.imul_rr(A0, T0);
    lea_data(&mut a, base, img, T1, rt.channel_len_off);
    a.add_rr(T1, A0);
    a.load_base(T2, T1, 0);
    a.cmp_imm(T2, 64);
    let tse_full = a.jcc(Cond::Uge);
    a.patch_branch(tse_full, l.panic_invalid as i64 - base as i64);
    a.mov_rr(T4, T2);
    a.mov_imm32(T0, 8);
    a.imul_rr(T4, T0);
    a.mov_rr(T5, A0);
    a.mov_imm32(T0, 512);
    a.imul_rr(T5, T0);
    lea_data(&mut a, base, img, T3, rt.channel_buf_off);
    a.add_rr(T3, T5);
    a.add_rr(T3, T4);
    a.load_sp(T6, 8);
    a.store_base(T3, 0, T6);
    a.inc_r(T2);
    a.store_base(T1, 0, T2);
    a.clear_r(RET);
    a.add_sp(32);
    a.ret();

    // ---- rt_task_recv(A0=channel) -> RET value ----
    l.task_recv = base + a.pos();
    a.test_rr(A0, A0);
    let trc_zero = a.jcc(Cond::Le);
    a.patch_branch(trc_zero, l.panic_invalid as i64 - base as i64);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_CHANNEL_COUNT as i32);
    a.cmp_rr(A0, T1);
    let trc_oob = a.jcc(Cond::Ugt);
    a.patch_branch(trc_oob, l.panic_invalid as i64 - base as i64);
    a.mov_imm32(T0, 1);
    a.sub_rr(A0, T0);
    a.mov_rr(T2, A0);
    a.mov_imm32(T0, 8);
    a.imul_rr(T2, T0);
    lea_data(&mut a, base, img, T3, rt.channel_read_off);
    a.add_rr(T3, T2);
    a.load_base(T4, T3, 0);
    lea_data(&mut a, base, img, T5, rt.channel_len_off);
    a.add_rr(T5, T2);
    a.load_base(T6, T5, 0);
    a.cmp_rr(T4, T6);
    let trc_empty = a.jcc(Cond::Uge);
    a.patch_branch(trc_empty, l.panic_invalid as i64 - base as i64);
    a.mov_rr(T7, T4);
    a.mov_imm32(T0, 8);
    a.imul_rr(T7, T0);
    a.mov_imm32(T0, 512);
    a.imul_rr(A0, T0);
    lea_data(&mut a, base, img, T6, rt.channel_buf_off);
    a.add_rr(T6, A0);
    a.add_rr(T6, T7);
    a.load_base(RET, T6, 0);
    a.inc_r(T4);
    a.store_base(T3, 0, T4);
    a.ret();

    // ---- 原生系统线程任务运行时 ----
    l.task_alloc = base + a.pos();
    lea_data(&mut a, base, img, T5, rt.channel_lock_off);
    let talloc_lock = a.pos();
    a.mov_imm32(T6, 1);
    a.atomic_xchg_mem(T6, T5, 0);
    a.test_rr(T6, T6);
    let talloc_acquired = a.jcc(Cond::Eq);
    let talloc_lock_back = a.jmp();
    a.patch_branch(talloc_lock_back, talloc_lock as i64);
    let talloc_acquired_pos = a.pos();
    a.patch_branch(talloc_acquired, talloc_acquired_pos as i64);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_TASK_COUNT as i32);
    a.cmp_imm(T1, 8);
    let talloc_full = a.jcc(Cond::Uge);
    a.patch_branch(talloc_full, l.panic_invalid as i64 - base as i64);
    a.mov_rr(T2, T1);
    a.inc_r(T1);
    a.store_base(T0, OFF_TASK_COUNT as i32, T1);
    a.clear_r(T6);
    a.store_base(T5, 0, T6);
    a.mov_rr(RET, T2);
    a.ret();

    l.task_entry = base + a.pos();
    a.sub_sp(32);
    a.store_sp(0, A0);
    lea_data(&mut a, base, img, T0, rt.task_func_ids_off);
    a.mov_imm32(T1, 8);
    a.imul_rr(A0, T1);
    a.add_rr(T0, A0);
    a.load_base(T2, T0, 0);
    lea_data(&mut a, base, img, T0, rt.func_entries_off);
    a.mov_imm32(T1, 8);
    a.imul_rr(T2, T1);
    a.add_rr(T0, T2);
    a.load_base(T2, T0, 0);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T3, T0, OFF_IMAGE_BASE as i32);
    a.add_rr(T2, T3);
    a.load_sp(T4, 0);
    a.mov_imm32(T1, 48);
    a.imul_rr(T4, T1);
    lea_data(&mut a, base, img, T7, rt.task_args_off);
    a.add_rr(T7, T4);
    let arg_regs = abi.arg_regs();
    let arg_count = abi.reg_arg_count().min(6);
    if arg_count > 0 {
        a.load_base(arg_regs[0], T7, 0);
        for i in 1..arg_count {
            a.mov_imm32(T0, 8);
            a.add_rr(T7, T0);
            a.load_base(arg_regs[i], T7, 0);
        }
    }
    a.call_reg(T2);
    a.load_sp(T0, 0);
    a.mov_imm32(T1, 8);
    a.imul_rr(T0, T1);
    lea_data(&mut a, base, img, T2, rt.task_results_off);
    a.add_rr(T2, T0);
    a.store_base(T2, 0, RET);
    lea_data(&mut a, base, img, T2, rt.task_done_off);
    a.add_rr(T2, T0);
    a.mov_imm32(T1, 1);
    a.store_base(T2, 0, T1);
    a.add_sp(32);
    a.ret();

    l.task_launch = base + a.pos();
    abi.emit_thread_launch(&mut a, base, img, rt, l.task_entry - base);

    // ---- rt_task_spawn_func(A0=func_index, A1=arg_list, A2=argc) -> RET=handle ----
    l.task_spawn_func = base + a.pos();
    a.sub_sp(48);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    a.store_sp(16, A2);
    let p_alloc = a.call();
    a.patch_branch(p_alloc, l.task_alloc as i64 - base as i64);
    a.store_sp(24, RET);
    lea_data(&mut a, base, img, T0, rt.task_func_ids_off);
    a.mov_imm32(T1, 8);
    a.imul_rr(RET, T1);
    a.add_rr(T0, RET);
    a.load_sp(T2, 0);
    a.store_base(T0, 0, T2);
    a.clear_r(T0);
    a.store_sp(32, T0);
    let tsf_loop = a.pos();
    a.load_sp(T1, 32);
    a.load_sp(T2, 16);
    a.cmp_rr(T1, T2);
    let tsf_done = a.jcc(Cond::Uge);
    a.load_sp(A0, 8);
    a.mov_rr(A1, T1);
    let p = a.call();
    a.patch_branch(p, l.list_get as i64 - base as i64);
    a.load_sp(T1, 32);
    a.mov_imm32(T0, 8);
    a.imul_rr(T1, T0);
    a.load_sp(T2, 24);
    a.mov_imm32(T0, 48);
    a.imul_rr(T2, T0);
    a.add_rr(T1, T2);
    lea_data(&mut a, base, img, T3, rt.task_args_off);
    a.add_rr(T3, T1);
    a.store_base(T3, 0, RET);
    a.load_sp(T1, 32);
    a.inc_r(T1);
    a.store_sp(32, T1);
    let tsf_back = a.jmp();
    a.patch_branch(tsf_back, tsf_loop as i64);
    let tsf_done_pos = a.pos();
    a.patch_branch(tsf_done, tsf_done_pos as i64);
    a.load_sp(A0, 24);
    let p = a.call();
    a.patch_branch(p, l.task_launch as i64 - base as i64);
    a.test_rr(RET, RET);
    let tsf_fail = a.jcc(Cond::Lt);
    a.patch_branch(tsf_fail, l.panic_invalid as i64 - base as i64);
    a.load_sp(RET, 24);
    a.inc_r(RET);
    a.add_sp(48);
    a.ret();

    // ---- rt_task_join(A0=handle) -> RET=result ----
    l.task_join = base + a.pos();
    a.test_rr(A0, A0);
    let tj_zero = a.jcc(Cond::Le);
    a.patch_branch(tj_zero, l.panic_invalid as i64 - base as i64);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_TASK_COUNT as i32);
    a.cmp_rr(A0, T1);
    let tj_oob = a.jcc(Cond::Ugt);
    a.patch_branch(tj_oob, l.panic_invalid as i64 - base as i64);
    a.mov_imm32(T0, 1);
    a.sub_rr(A0, T0);
    a.mov_imm32(T0, 8);
    a.imul_rr(A0, T0);
    lea_data(&mut a, base, img, T1, rt.task_done_off);
    a.add_rr(T1, A0);
    let tj_wait = a.pos();
    a.load_base(T2, T1, 0);
    a.test_rr(T2, T2);
    let tj_spin = a.jcc(Cond::Eq);
    a.cmp_imm(T2, 2);
    let tj_joined = a.jcc(Cond::Eq);
    a.patch_branch(tj_joined, l.panic_task_joined as i64 - base as i64);
    lea_data(&mut a, base, img, T2, rt.task_results_off);
    a.add_rr(T2, A0);
    a.load_base(RET, T2, 0);
    a.mov_imm32(T0, 2);
    a.store_base(T1, 0, T0);
    a.ret();
    let tj_spin_pos = a.pos();
    a.patch_branch(tj_spin, tj_spin_pos as i64);
    a.nop();
    let tj_spin_back = a.jmp();
    a.patch_branch(tj_spin_back, tj_wait as i64);

    // ---- rt_task_wait_all() ----
    l.task_wait_all = base + a.pos();
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_TASK_COUNT as i32);
    a.clear_r(T2);
    let twa_loop = a.pos();
    a.cmp_rr(T2, T1);
    let twa_done = a.jcc(Cond::Uge);
    a.mov_rr(T3, T2);
    a.mov_imm32(T0, 8);
    a.imul_rr(T3, T0);
    lea_data(&mut a, base, img, T4, rt.task_done_off);
    a.add_rr(T4, T3);
    let twa_wait = a.pos();
    a.load_base(T5, T4, 0);
    a.test_rr(T5, T5);
    let twa_spin = a.jcc(Cond::Eq);
    a.mov_imm32(T0, 2);
    a.store_base(T4, 0, T0);
    a.inc_r(T2);
    let twa_back = a.jmp();
    a.patch_branch(twa_back, twa_loop as i64);
    let twa_spin_pos = a.pos();
    a.patch_branch(twa_spin, twa_spin_pos as i64);
    a.nop();
    let twa_wait_back = a.jmp();
    a.patch_branch(twa_wait_back, twa_wait as i64);
    let twa_done_pos = a.pos();
    a.patch_branch(twa_done, twa_done_pos as i64);
    a.clear_r(RET);
    a.ret();

    // ---- 线程安全通道：自旋锁保护的 FIFO ----
    l.task_send = base + a.pos();
    a.sub_sp(48);
    a.store_sp(0, A0);
    a.store_sp(8, A1);
    a.test_rr(A0, A0);
    let tse_zero = a.jcc(Cond::Le);
    a.patch_branch(tse_zero, l.panic_invalid as i64 - base as i64);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_CHANNEL_COUNT as i32);
    a.cmp_rr(A0, T1);
    let tse_oob = a.jcc(Cond::Ugt);
    a.patch_branch(tse_oob, l.panic_invalid as i64 - base as i64);
    lea_data(&mut a, base, img, T5, rt.channel_lock_off);
    a.store_sp(16, T5);
    let tse_lock = a.pos();
    a.mov_imm32(T6, 1);
    a.atomic_xchg_mem(T6, T5, 0);
    a.test_rr(T6, T6);
    let tse_acquired = a.jcc(Cond::Eq);
    let tse_lock_back = a.jmp();
    a.patch_branch(tse_lock_back, tse_lock as i64);
    let tse_acquired_pos = a.pos();
    a.patch_branch(tse_acquired, tse_acquired_pos as i64);
    a.load_sp(A0, 0);
    a.mov_imm32(T0, 1);
    a.sub_rr(A0, T0);
    a.mov_imm32(T0, 8);
    a.imul_rr(A0, T0);
    lea_data(&mut a, base, img, T1, rt.channel_len_off);
    a.add_rr(T1, A0);
    a.load_base(T2, T1, 0);
    a.cmp_imm(T2, 64);
    let tse_full = a.jcc(Cond::Uge);
    a.patch_branch(tse_full, l.panic_invalid as i64 - base as i64);
    a.mov_rr(T4, T2);
    a.mov_imm32(T0, 8);
    a.imul_rr(T4, T0);
    a.mov_rr(T5, A0);
    a.mov_imm32(T0, 512);
    a.imul_rr(T5, T0);
    lea_data(&mut a, base, img, T3, rt.channel_buf_off);
    a.add_rr(T3, T5);
    a.add_rr(T3, T4);
    a.load_sp(T6, 8);
    a.store_base(T3, 0, T6);
    a.inc_r(T2);
    a.store_base(T1, 0, T2);
    a.load_sp(T5, 16);
    a.clear_r(T6);
    a.store_base(T5, 0, T6);
    a.clear_r(RET);
    a.add_sp(48);
    a.ret();

    l.task_recv = base + a.pos();
    a.sub_sp(32);
    a.store_sp(0, A0);
    a.test_rr(A0, A0);
    let trc_zero = a.jcc(Cond::Le);
    a.patch_branch(trc_zero, l.panic_invalid as i64 - base as i64);
    lea_data(&mut a, base, img, T0, rt.globals_off);
    a.load_base(T1, T0, OFF_CHANNEL_COUNT as i32);
    a.cmp_rr(A0, T1);
    let trc_oob = a.jcc(Cond::Ugt);
    a.patch_branch(trc_oob, l.panic_invalid as i64 - base as i64);
    lea_data(&mut a, base, img, T5, rt.channel_lock_off);
    a.store_sp(16, T5);
    let trc_retry = a.pos();
    a.mov_imm32(T6, 1);
    a.atomic_xchg_mem(T6, T5, 0);
    a.test_rr(T6, T6);
    let trc_acquired = a.jcc(Cond::Eq);
    let trc_lock_back = a.jmp();
    a.patch_branch(trc_lock_back, trc_retry as i64);
    let trc_acquired_pos = a.pos();
    a.patch_branch(trc_acquired, trc_acquired_pos as i64);
    a.load_sp(A0, 0);
    a.mov_imm32(T0, 1);
    a.sub_rr(A0, T0);
    a.mov_rr(T2, A0);
    a.mov_imm32(T0, 8);
    a.imul_rr(T2, T0);
    lea_data(&mut a, base, img, T3, rt.channel_read_off);
    a.add_rr(T3, T2);
    a.load_base(T4, T3, 0);
    lea_data(&mut a, base, img, T1, rt.channel_len_off);
    a.add_rr(T1, T2);
    a.load_base(T6, T1, 0);
    a.cmp_rr(T4, T6);
    let trc_empty = a.jcc(Cond::Uge);
    a.mov_rr(T7, T4);
    a.mov_imm32(T0, 8);
    a.imul_rr(T7, T0);
    a.mov_imm32(T0, 512);
    a.imul_rr(A0, T0);
    lea_data(&mut a, base, img, T6, rt.channel_buf_off);
    a.add_rr(T6, A0);
    a.add_rr(T6, T7);
    a.load_base(RET, T6, 0);
    a.inc_r(T4);
    a.store_base(T3, 0, T4);
    a.load_sp(T5, 16);
    a.clear_r(T6);
    a.store_base(T5, 0, T6);
    a.add_sp(32);
    a.ret();
    let trc_empty_pos = a.pos();
    a.patch_branch(trc_empty, trc_empty_pos as i64);
    a.load_sp(T5, 16);
    a.clear_r(T6);
    a.store_base(T5, 0, T6);
    a.nop();
    let trc_retry_back = a.jmp();
    a.patch_branch(trc_retry_back, trc_retry as i64);

    for (patch, target) in fixups {
        a.patch_branch(patch, target.offset(&l) as i64 - base as i64);
    }
    let entry_off = (l.task_entry - base) as u64;
    let goff = rt.globals_off + OFF_TASK_ENTRY_OFFSET as usize;
    img.data_mut()[goff..goff + 8].copy_from_slice(&entry_off.to_le_bytes());
    img.text_mut().extend_from_slice(a.buf());
    l
}
