//! 16B IR → 原生 AOT 后端（x86-64 / AArch64；PE64 / ELF64 / Mach-O）。
//!
//! 与 VM 共用同一份定长 IR，但做更严格的静态验证：
//! - 每个 PC 的栈深与值类型在编译期唯一确定（栈机抽象解释），
//!   任何栈不平衡或类型冲突都会给出中文诊断，绝不生成未验证的机器码；
//! - 单态类型：同一用户函数的形参只能是单一类型（避免动态 tag 分发开销）；
//! - 支持：i64/bool/str/unit、局部变量、递归与函数调用、字符串拼接/比较/UTF-8 长度、
//!   print/println/str/len；溢出、除零、栈深、字符串容量检查全部内联保留；
//! - 不支持 list/map/随机 IO 等动态能力时明确提示改用 `ruc run`（VM 模式）。

use std::collections::{BTreeMap, HashMap};

use crate::bc::{Bytecode, Const, Func};
use crate::native_rt::*;
use crate::opcode::*;
use crate::elf64::Elf64Builder;
use crate::macho::MachOBuilder;
use crate::pe::PeBuilder;
use std::marker::PhantomData;
use crate::mc::{MachineCode, Cond, A0, A1, A2, A3, RET, FP, SP, T0, T1, T2, T3, T4, T5, T6, T7, T8};
use crate::target::{BareMetalAarch64Abi, DarwinAbi, lea_data, Image, SysVLinuxAbi, TargetAbi, Win64Abi};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ty { I64, Bool, Str, Bytes, List, StrList, BytesList, JsonList, Option, Result, Map, MapStr, Json, Unit, EmptyList, EmptyMap, Unknown }

impl Ty {
    /// 与运行时 rt_to_str 的 tag 编号一致。
    pub fn tag(self) -> u64 {
        match self {
            Ty::I64 => 0, Ty::Bool => 1, Ty::Str => 2, Ty::Unit => 3,
            Ty::Bytes => 4, Ty::List => 5, Ty::StrList => 6, Ty::BytesList => 7, Ty::JsonList => 15,
            Ty::Option => 8, Ty::Result => 9, Ty::Map => 12, Ty::MapStr => 13, Ty::Json => 14,
            Ty::EmptyList => 5, Ty::EmptyMap => 12, Ty::Unknown => 0,
        }
    }
    fn is_num(self) -> bool { matches!(self, Ty::I64 | Ty::Bool) }
    fn name(self) -> &'static str {
        match self {
            Ty::I64 => "int", Ty::Bool => "bool", Ty::Str => "str", Ty::Bytes => "bytes",
            Ty::List | Ty::StrList | Ty::BytesList | Ty::JsonList | Ty::EmptyList => "list",
            Ty::Option => "option", Ty::Result => "result",
            Ty::Map | Ty::MapStr | Ty::EmptyMap => "map", Ty::Json => "json", Ty::Unit => "unit",
            Ty::Unknown => "unknown",
        }
    }
}

/// `extern "C"` 声明的外部函数签名（目前只需要名字与返回类型）。
#[derive(Clone, Debug)]
pub struct ExternSig {
    pub name: String,
    pub ret: Option<String>,
    /// G-1：`#[link("user32")]` 的库名（Windows PE 导入表按此分组）。
    pub lib: Option<String>,
}

/// 把 extern 声明的返回类型映射为原生后端的静态类型。
pub fn extern_ret_ty(ret: &Option<String>) -> Ty {
    match ret.as_deref() {
        Some("bool") => Ty::Bool,
        Some("str") => Ty::Str,
        Some("bytes") => Ty::Bytes,
        Some("unit") | None => Ty::Unit,
        _ => Ty::I64,
    }
}

fn key_tag(ty: Ty) -> Result<u64, String> {
    match ty {
        Ty::I64 => Ok(0),
        Ty::Str => Ok(1),
        Ty::Bool => Ok(2),
        // 动态值当作字符串键（与 VM 的 as_key 对齐）；代码生成会先做 to_str 转换。
        Ty::Json => Ok(1),
        _ => Err(format!(
            "native AOT backend requires map keys to be int, bool or str, got `{}`", ty.name())),
    }
}

#[derive(Clone, Copy)]
enum Builtin {
    Print { newline: bool }, ToStr, ToBool, ToInt, StrLen, StrStartsWith, StrEndsWith, StrContains, StrFind, StrTrim, StrOrd, StrChr, StrSlice, StrCase { upper: bool }, StrJoin, StrSplit, StrReplace, StrChars,
    BytesFromStr, BytesToStr, BytesGet, BytesSet, BytesPush, BytesSlice, BytesConcat,
    ListPush, ListPop, Has, Get, Set, Keys, Del, JsonParse, JsonStringify, NowMs, NowSec, SleepMs, FormatUtc, Cwd, EnvGet, EnvSet, EnvAll, FnV1a, Sha256, HexEncode, HexDecode, Base64Encode, Base64Decode, RandInt, RandBytes, RandShuffle, RandPick, TestingSeed, TestingArenaUsed, IoExit, IoInput, IoArgs, IoFlush, IoReadExact, FsExists, FsMkdir, FsRemove, FsReadFile, FsReadBytes, FsWriteFile, FsWriteBytes, FsAppendFile, FsListDir, TaskSpawn, TaskJoin, TaskWaitAll, TaskChan, TaskSend, TaskRecv, CorePanic,
    OptionSome, OptionNone, OptionIsSome, OptionIsNone, OptionUnwrap, OptionUnwrapOr,
    ResultOk, ResultErr, ResultIsOk, ResultIsErr, ResultUnwrap, ResultUnwrapOr, ResultUnwrapErr,
    MmioRead8, MmioWrite8, MmioRead16, MmioWrite16, MmioRead32, MmioWrite32,
    MmioRead64, MmioWrite64, MmioBarrier,
    PtrRead8, PtrWrite8, PtrRead16, PtrWrite16, PtrRead32, PtrWrite32,
    PtrRead64, PtrWrite64,
    Abs, Min, Max, Clamp, Gcd, Pow, Sqrt,
    AssertThat, AssertEq, AssertFail, TypeOf, Clone, NullPtr, CStr, Malloc, Free,
    ToIntWidth { lo: i64, hi: i64 },
}

fn builtin(name: &str) -> Option<Builtin> {
    // 与 VM 共用同一张别名映射，保证短名（str/len/println）与全名等价。
    match crate::stdlib::canonical_name(name) {
        "std::io::print" => Some(Builtin::Print { newline: false }),
        "std::io::println" => Some(Builtin::Print { newline: true }),
        "std::io::input" => Some(Builtin::IoInput),
        "std::io::flush" => Some(Builtin::IoFlush),
        "std::io::read_exact" => Some(Builtin::IoReadExact),
        "std::io::args" => Some(Builtin::IoArgs),
        "std::io::exit" => Some(Builtin::IoExit),
        "std::fs::exists" => Some(Builtin::FsExists),
        "std::fs::mkdir" => Some(Builtin::FsMkdir),
        "std::fs::remove" => Some(Builtin::FsRemove),
        "std::fs::read_file" => Some(Builtin::FsReadFile),
        "std::fs::read_bytes" => Some(Builtin::FsReadBytes),
        "std::fs::write_file" => Some(Builtin::FsWriteFile),
        "std::fs::write_bytes" => Some(Builtin::FsWriteBytes),
        "std::fs::append_file" => Some(Builtin::FsAppendFile),
        "std::fs::list_dir" => Some(Builtin::FsListDir),
        "std::task::spawn" => Some(Builtin::TaskSpawn),
        "std::task::join" => Some(Builtin::TaskJoin),
        "std::task::wait_all" => Some(Builtin::TaskWaitAll),
        "std::task::chan" => Some(Builtin::TaskChan),
        "std::task::send" => Some(Builtin::TaskSend),
        "std::task::recv" => Some(Builtin::TaskRecv),
        "std::core::to_str" => Some(Builtin::ToStr),
        "std::core::to_bool" => Some(Builtin::ToBool),
        "std::core::to_int" => Some(Builtin::ToInt),
        "std::str::len" => Some(Builtin::StrLen),
        "std::str::starts_with" => Some(Builtin::StrStartsWith),
        "std::str::ends_with" => Some(Builtin::StrEndsWith),
        "std::str::contains" => Some(Builtin::StrContains),
        "std::str::find" => Some(Builtin::StrFind),
        "std::str::trim" => Some(Builtin::StrTrim),
        "std::str::ord" => Some(Builtin::StrOrd),
        "std::str::chr" => Some(Builtin::StrChr),
        "std::str::slice" | "std::core::slice" => Some(Builtin::StrSlice),
        "std::str::upper" => Some(Builtin::StrCase { upper: true }),
        "std::str::lower" => Some(Builtin::StrCase { upper: false }),
        "std::str::join" => Some(Builtin::StrJoin),
        "std::str::split" => Some(Builtin::StrSplit),
        "std::str::replace" => Some(Builtin::StrReplace),
        "std::str::chars" => Some(Builtin::StrChars),
        "std::bytes::from_str" => Some(Builtin::BytesFromStr),
        "std::bytes::to_str" => Some(Builtin::BytesToStr),
        "std::bytes::get" => Some(Builtin::BytesGet),
        "std::bytes::set" => Some(Builtin::BytesSet),
        "std::bytes::push" => Some(Builtin::BytesPush),
        "std::bytes::slice" => Some(Builtin::BytesSlice),
        "std::bytes::concat" => Some(Builtin::BytesConcat),
        "std::core::push" => Some(Builtin::ListPush),
        "std::core::pop" => Some(Builtin::ListPop),
        "std::core::has" => Some(Builtin::Has),
        "std::core::get" => Some(Builtin::Get),
        "std::core::set" => Some(Builtin::Set),
        "std::core::keys" => Some(Builtin::Keys),
        "std::core::del" => Some(Builtin::Del),
        "std::core::concat" => Some(Builtin::BytesConcat),
        "std::core::panic" => Some(Builtin::CorePanic),
        "std::json::parse" => Some(Builtin::JsonParse),
        "std::json::stringify" => Some(Builtin::JsonStringify),
        "std::time::now_ms" => Some(Builtin::NowMs),
        "std::time::now_sec" => Some(Builtin::NowSec),
        "std::time::sleep_ms" => Some(Builtin::SleepMs),
        "std::time::format_utc" => Some(Builtin::FormatUtc),
        "std::env::cwd" => Some(Builtin::Cwd),
        "std::env::get" => Some(Builtin::EnvGet),
        "std::env::set" => Some(Builtin::EnvSet),
        "std::env::all" => Some(Builtin::EnvAll),
        "std::hash::fnv1a" => Some(Builtin::FnV1a),
        "std::hash::sha256" => Some(Builtin::Sha256),
        "std::encoding::hex_encode" => Some(Builtin::HexEncode),
        "std::encoding::hex_decode" => Some(Builtin::HexDecode),
        "std::encoding::base64_encode" => Some(Builtin::Base64Encode),
        "std::encoding::base64_decode" => Some(Builtin::Base64Decode),
        "std::rand::int" => Some(Builtin::RandInt),
        "std::rand::bytes" => Some(Builtin::RandBytes),
        "std::rand::shuffle" => Some(Builtin::RandShuffle),
        "std::rand::pick" => Some(Builtin::RandPick),
        "std::testing::seed" => Some(Builtin::TestingSeed),
        "std::testing::arena_used" => Some(Builtin::TestingArenaUsed),
        "std::option::some" => Some(Builtin::OptionSome),
        "std::option::none" => Some(Builtin::OptionNone),
        "std::option::is_some" => Some(Builtin::OptionIsSome),
        "std::option::is_none" => Some(Builtin::OptionIsNone),
        "std::option::unwrap" => Some(Builtin::OptionUnwrap),
        "std::option::unwrap_or" => Some(Builtin::OptionUnwrapOr),
        "std::result::ok" => Some(Builtin::ResultOk),
        "std::result::err" => Some(Builtin::ResultErr),
        "std::result::is_ok" => Some(Builtin::ResultIsOk),
        "std::result::is_err" => Some(Builtin::ResultIsErr),
        "std::result::unwrap" => Some(Builtin::ResultUnwrap),
        "std::result::unwrap_or" => Some(Builtin::ResultUnwrapOr),
        "std::result::unwrap_err" => Some(Builtin::ResultUnwrapErr),
        "std::mmio::read8" => Some(Builtin::MmioRead8),
        "std::mmio::write8" => Some(Builtin::MmioWrite8),
        "std::mmio::read16" => Some(Builtin::MmioRead16),
        "std::mmio::write16" => Some(Builtin::MmioWrite16),
        "std::mmio::read32" => Some(Builtin::MmioRead32),
        "std::mmio::write32" => Some(Builtin::MmioWrite32),
        "std::mmio::read64" => Some(Builtin::MmioRead64),
        "std::mmio::write64" => Some(Builtin::MmioWrite64),
        "std::mmio::barrier" => Some(Builtin::MmioBarrier),
        "std::core::ptr_read_u8" => Some(Builtin::PtrRead8),
        "std::core::ptr_write_u8" => Some(Builtin::PtrWrite8),
        "std::core::ptr_read_u16" => Some(Builtin::PtrRead16),
        "std::core::ptr_write_u16" => Some(Builtin::PtrWrite16),
        "std::core::ptr_read_u32" => Some(Builtin::PtrRead32),
        "std::core::ptr_write_u32" => Some(Builtin::PtrWrite32),
        "std::core::ptr_read_u64" => Some(Builtin::PtrRead64),
        "std::core::ptr_write_u64" => Some(Builtin::PtrWrite64),
        "std::math::abs" => Some(Builtin::Abs),
        "std::math::min" => Some(Builtin::Min),
        "std::math::max" => Some(Builtin::Max),
        "std::math::clamp" => Some(Builtin::Clamp),
        "std::math::gcd" => Some(Builtin::Gcd),
        "std::math::pow" => Some(Builtin::Pow),
        "std::math::sqrt" => Some(Builtin::Sqrt),
        "std::assert::that" => Some(Builtin::AssertThat),
        "std::assert::eq" => Some(Builtin::AssertEq),
        "std::assert::fail" => Some(Builtin::AssertFail),
        "std::core::type_of" => Some(Builtin::TypeOf),
        "std::core::clone" => Some(Builtin::Clone),
        "std::core::null_ptr" => Some(Builtin::NullPtr),
        "std::core::cstr" => Some(Builtin::CStr),
        "std::core::malloc" => Some(Builtin::Malloc),
        "std::core::free" => Some(Builtin::Free),
        "std::core::to_i8" => Some(Builtin::ToIntWidth { lo: -128, hi: 127 }),
        "std::core::to_i16" => Some(Builtin::ToIntWidth { lo: -32768, hi: 32767 }),
        "std::core::to_i32" => Some(Builtin::ToIntWidth { lo: -2_147_483_648, hi: 2_147_483_647 }),
        "std::core::to_u8" => Some(Builtin::ToIntWidth { lo: 0, hi: 255 }),
        "std::core::to_u16" => Some(Builtin::ToIntWidth { lo: 0, hi: 65_535 }),
        "std::core::to_u32" => Some(Builtin::ToIntWidth { lo: 0, hi: 4_294_967_295 }),
        "std::core::to_i64" => Some(Builtin::ToIntWidth { lo: i64::MIN, hi: i64::MAX }),
        "std::core::to_u64" => Some(Builtin::ToIntWidth { lo: 0, hi: i64::MAX }),
        _ => None,
    }
}

/// P1-4a：返回 str/bytes 且可用于「调用者返回值槽」的函数（保守逃逸分析）。
fn native_region_safe(bc: &Bytecode, f: &Func) -> bool {
    for ins in &f.code {
        match ins.op {
            OP_GSTORE | OP_INDEX_SET => return false,
            OP_CALL => {
                let name = match bc.consts.get(ins.b as usize) {
                    Some(Const::Str(s)) => s.as_str(),
                    _ => return false,
                };
                if bc.funcs.iter().any(|x| x.name == name) { return false; }
                match builtin(name) {
                    Some(b) if native_safe_builtin(b) => {}
                    _ => return false,
                }
            }
            _ => {}
        }
    }
    true
}

fn native_safe_builtin(b: Builtin) -> bool {
    matches!(b,
        Builtin::Print { .. } | Builtin::ToStr | Builtin::ToBool | Builtin::ToInt
        | Builtin::StrLen | Builtin::StrStartsWith | Builtin::StrEndsWith | Builtin::StrContains
        | Builtin::StrFind | Builtin::StrTrim | Builtin::StrOrd | Builtin::StrChr | Builtin::StrSlice
        | Builtin::StrCase { .. } | Builtin::StrJoin | Builtin::StrSplit | Builtin::StrReplace
        | Builtin::StrChars
        | Builtin::BytesFromStr | Builtin::BytesToStr | Builtin::BytesGet | Builtin::BytesSlice
        | Builtin::BytesConcat
        | Builtin::JsonParse | Builtin::JsonStringify
        | Builtin::FnV1a | Builtin::Sha256 | Builtin::HexEncode | Builtin::HexDecode
        | Builtin::Base64Encode | Builtin::Base64Decode
        | Builtin::Abs | Builtin::Min | Builtin::Max | Builtin::Clamp | Builtin::Gcd
        | Builtin::Pow | Builtin::Sqrt
        | Builtin::TypeOf | Builtin::Clone | Builtin::ToIntWidth { .. }
        | Builtin::Get | Builtin::Has | Builtin::Keys
        | Builtin::NowMs | Builtin::NowSec | Builtin::SleepMs | Builtin::FormatUtc
        | Builtin::Cwd | Builtin::EnvGet | Builtin::EnvAll | Builtin::IoArgs
        | Builtin::TestingArenaUsed
        | Builtin::AssertThat | Builtin::AssertEq | Builtin::AssertFail
    )
}

fn program_uses_tasks(bc: &Bytecode) -> bool {
    for f in &bc.funcs {
        for ins in &f.code {
            if ins.op != OP_CALL { continue; }
            if let Some(Const::Str(s)) = bc.consts.get(ins.b as usize) {
                if let Some(b) = builtin(s) {
                    match b {
                        Builtin::TaskSpawn | Builtin::TaskJoin | Builtin::TaskWaitAll
                        | Builtin::TaskChan | Builtin::TaskSend | Builtin::TaskRecv => return true,
                        _ => {}
                    }
                }
            }
        }
    }
    false
}

pub struct FuncTypes {
    pub param_types: Vec<Ty>,
    pub ret_type: Ty,
    /// 每个局部槽位的最终类型（含动态 Json）。
    pub local_types: Vec<Ty>,
    /// 每个 PC 的入口栈类型（不可达 PC 为空）。
    pub pc_types: Vec<Vec<Ty>>,
    /// 每个 PC 是否可达（不能仅用栈深为 0 判断：入口指令栈本来就为空）。
    pub reachable: Vec<bool>,
    pub max_stack: usize,
}

pub struct Analysis {
    pub funcs: Vec<FuncTypes>,
    /// 全局变量名常量索引，按索引排序；数组下标即运行时全局槽位。
    pub globals: Vec<usize>,
}

/// 对全部函数做抽象解释，推导出单态参数/返回类型与每条指令的栈类型。
pub fn analyze(bc: &Bytecode) -> Result<Analysis, String> {
    analyze_with_externs(bc, &HashMap::new())
}

pub fn analyze_with_externs(bc: &Bytecode, externs: &HashMap<String, Ty>) -> Result<Analysis, String> {
    let mut param_sigs: Vec<Vec<Option<Ty>>> = bc.funcs.iter()
        .map(|f| vec![None; f.param_count as usize]).collect();
    let mut ret_sigs: Vec<Option<Ty>> = vec![None; bc.funcs.len()];
    let mut local_sigs: Vec<Vec<Option<Ty>>> = bc.funcs.iter()
        .map(|f| vec![None; f.local_count as usize]).collect();
    let mut globals: Vec<usize> = Vec::new();
    for f in &bc.funcs {
        for ins in &f.code {
            if ins.op == OP_GLOAD || ins.op == OP_GSTORE {
                globals.push(ins.b as usize);
            }
        }
    }
    globals.sort_unstable();
    globals.dedup();
    let mut global_sigs: Vec<Option<Ty>> = vec![None; globals.len()];
    let limit = bc.funcs.len() * 4 + 8;
    let mut result: Vec<Option<FuncTypes>> = (0..bc.funcs.len()).map(|_| None).collect();
    let mut last_error: Option<String> = None;
    for iter in 0..limit {
        let mut changed = false;
        let debug = std::env::var_os("RU_DBG_NATIVE").is_some();
        for fi in 0..bc.funcs.len() {
            let saved_params = param_sigs.clone();
            let saved_rets = ret_sigs.clone();
            let saved_locals = local_sigs[fi].clone();
            let saved_globals = global_sigs.clone();
            let mut fn_changed = false;
            match analyze_fn(
                bc, fi, &mut param_sigs, &mut ret_sigs, &mut local_sigs[fi],
                &globals, &mut global_sigs, &mut fn_changed, externs,
            ) {
                Ok(types) => {
                    changed |= fn_changed;
                    let complete = types.ret_type != Ty::Unknown
                        && !types.param_types.iter().any(|t| *t == Ty::Unknown);
                    if complete {
                        result[fi] = Some(types);
                    } else {
                        result[fi] = None;
                    }
                }
                Err(err) => {
                    param_sigs = saved_params;
                    ret_sigs = saved_rets;
                    local_sigs[fi] = saved_locals;
                    global_sigs = saved_globals;
                    result[fi] = None;
                    if std::env::var_os("RU_DBG_NATIVE").is_some() {
                        eprintln!("DBGERR {}: {}", bc.funcs[fi].name, err);
                    }
                    last_error = Some(err);
                }
            }
        }
        if !changed {
            let mut seeded = false;
            for fi in 0..bc.funcs.len() {
                if result[fi].is_none() {
                    for p in param_sigs[fi].iter_mut() {
                        if p.is_none() { *p = Some(Ty::Json); seeded = true; }
                    }
                }
            }
            if seeded { changed = true; }
        }
        if debug {
            let ok = result.iter().filter(|r| r.is_some()).count();
            eprintln!("DBGITER {} ok={} changed={}", iter, ok, changed);
        }
        if !changed && result.iter().all(|x| x.is_some()) {
            if debug {
                for (fi, ft) in result.iter().enumerate() {
                    if let Some(ft) = ft {
                        eprintln!("DBGFN {} params={:?} ret={:?}", bc.funcs[fi].name, ft.param_types, ft.ret_type);
                    }
                }
            }
            return Ok(Analysis {
                funcs: result.into_iter().map(|x| x.unwrap()).collect(),
                globals,
            });
        }
    }
    Err(last_error.unwrap_or_else(|| "native backend monomorphic type inference did not converge".to_string()))
}

fn unify(slot: &mut Option<Ty>, actual: Ty, fname: &str, idx: usize) -> Result<(), String> {
    if actual == Ty::Unknown {
        return Ok(());
    }
    match *slot {
        None => { *slot = Some(actual); Ok(()) }
        Some(Ty::Unknown) => { *slot = Some(actual); Ok(()) }
        Some(want) if want == actual => Ok(()),
        Some(want) => {
            // 动态类型：参数被以不同类型调用时拓宽为 Json（any），运行时按 tag 分发。
            *slot = Some(widen(want, actual));
            let _ = (fname, idx);
            Ok(())
        }
    }
}

/// 逐步类型合并：相同保持、数值合并为 int、其余统一为动态 Json（any）。
fn widen(a: Ty, b: Ty) -> Ty {
    if a == b { return a; }
    if a == Ty::Unknown { return b; }
    if b == Ty::Unknown { return a; }
    if a.is_num() && b.is_num() { return Ty::I64; }
    Ty::Json
}

fn is_list_ty(ty: Ty) -> bool {
    matches!(ty, Ty::List | Ty::StrList | Ty::BytesList | Ty::JsonList | Ty::EmptyList)
}

fn is_map_ty(ty: Ty) -> bool {
    matches!(ty, Ty::Map | Ty::MapStr | Ty::EmptyMap)
}

fn is_json_convertible(ty: Ty) -> bool {
    matches!(
        ty,
        Ty::I64 | Ty::Bool | Ty::Str | Ty::Bytes | Ty::Json
            | Ty::List | Ty::StrList | Ty::BytesList | Ty::JsonList
            | Ty::Map | Ty::MapStr | Ty::EmptyMap | Ty::EmptyList | Ty::Unknown
    )
}

fn refine_empty_container(
    from: Ty, to: Ty,
    local_sigs: &mut [Option<Ty>],
    global_sigs: &mut [Option<Ty>],
    changed: &mut bool,
) {
    for slot in local_sigs.iter_mut() {
        if *slot == Some(from) {
            *slot = Some(to);
            *changed = true;
        }
    }
    for slot in global_sigs.iter_mut() {
        if *slot == Some(from) {
            *slot = Some(to);
            *changed = true;
        }
    }
}

fn spawn_target(bc: &Bytecode, f: &Func, pc: usize) -> Option<usize> {
    let lo = pc.saturating_sub(64);
    for q in (lo..pc).rev() {
        let ins = f.code[q];
        if ins.op == OP_PUSH_CONST {
            if let Some(Const::Str(name)) = bc.consts.get(ins.b as usize) {
                if let Some(ti) = bc.funcs.iter().position(|x| x.name == *name) {
                    return Some(ti);
                }
            }
        }
    }
    None
}

fn analyze_fn(
    bc: &Bytecode, fi: usize,
    param_sigs: &mut [Vec<Option<Ty>>], ret_sigs: &mut [Option<Ty>],
    local_sigs: &mut [Option<Ty>], globals: &[usize],
    global_sigs: &mut [Option<Ty>],
    changed: &mut bool,
    externs: &HashMap<String, Ty>,
) -> Result<FuncTypes, String> {
    let f = &bc.funcs[fi];
    let mut states: BTreeMap<usize, Vec<Ty>> = BTreeMap::new();
    let mut work: Vec<(usize, Vec<Ty>)> = vec![(0, Vec::new())];
    let mut ret_ty: Option<Ty> = ret_sigs[fi];
    let mut max_stack = 0usize;

    while let Some((pc, mut st)) = work.pop() {
        if let Some(old) = states.get(&pc) {
            if *old == st { continue; }
            if old.len() != st.len() {
                return Err(format!(
                    "stack depth mismatch in function `{}` at instruction {}: {} vs {}",
                    f.name, pc, old.len(), st.len()));
            }
            let merged: Vec<Ty> = old.iter().zip(st.iter()).map(|(a, b)| widen(*a, *b)).collect();
            if merged == *old { continue; }
            states.insert(pc, merged.clone());
            st = merged;
        } else {
            max_stack = max_stack.max(st.len());
            states.insert(pc, st.clone());
        }
        if pc >= f.code.len() {
            return Err(format!("execution pointer for function `{}` out of bounds (missing RET)", f.name));
        }
        let ins = f.code[pc];
        let next = pc + 1;
        let mut push_state = |target: usize, s: Vec<Ty>| {
            work.push((target, s));
        };
        let pop = |st: &mut Vec<Ty>, op: &str| -> Result<Ty, String> {
            st.pop().ok_or_else(|| format!("stack underflow in function `{}` at instruction {} `{}`", f.name, pc, op))
        };

        match ins.op {
            OP_NOP => push_state(next, st),
            OP_PUSH_CONST => {
                let c = bc.consts.get(ins.b as usize)
                    .ok_or_else(|| "constant pool index out of bounds".to_string())?;
                let ty = match c {
                    Const::Int(_) => Ty::I64,
                    Const::Bool(_) => Ty::Bool,
                    Const::Str(_) => Ty::Str,
                    Const::Bytes(_) => return Err("native AOT backend does not support bytes constants; use `ruc run`".to_string()),
                };
                st.push(ty);
                push_state(next, st);
            }
            OP_LOAD => {
                let slot = ins.a as usize;
                let ty = if slot < param_sigs[fi].len() {
                    param_sigs[fi][slot].unwrap_or(Ty::Unknown)
                } else if slot < local_sigs.len() {
                    local_sigs[slot].unwrap_or(Ty::Unknown)
                } else {
                    Ty::Unknown
                };
                st.push(ty);
                push_state(next, st);
            }
            OP_STORE => {
                let value = pop(&mut st, "STORE")?;
                let slot = ins.a as usize;
                if slot < local_sigs.len() {
                    match local_sigs[slot] {
                        None => {
                            if value != Ty::Unknown {
                                local_sigs[slot] = Some(value);
                                *changed = true;
                            }
                        }
                        Some(prev) if prev == value => {}
                        Some(Ty::Unknown) => {
                            local_sigs[slot] = Some(value);
                            *changed = true;
                        }
                        Some(Ty::EmptyList) if is_list_ty(value) => {
                            local_sigs[slot] = Some(value);
                            *changed = true;
                        }
                        Some(prev) if is_list_ty(prev) && value == Ty::EmptyList => {}
                        Some(Ty::EmptyMap) if is_map_ty(value) => {
                            local_sigs[slot] = Some(value);
                            *changed = true;
                        }
                        Some(prev) if is_map_ty(prev) && value == Ty::EmptyMap => {}
                        Some(_) if value == Ty::Unknown => {}
                        Some(prev) => {
                            let w = widen(prev, value);
                            if w != prev {
                                local_sigs[slot] = Some(w);
                                *changed = true;
                            }
                        }
                    }
                }
                push_state(next, st);
            }
            OP_GLOAD => {
                let slot = globals.binary_search(&(ins.b as usize))
                    .map_err(|_| "invalid global name constant for GLOAD".to_string())?;
                st.push(global_sigs[slot].unwrap_or(Ty::I64));
                push_state(next, st);
            }
            OP_GSTORE => {
                let value = pop(&mut st, "GSTORE")?;
                let slot = globals.binary_search(&(ins.b as usize))
                    .map_err(|_| "invalid global name constant for GSTORE".to_string())?;
                match global_sigs[slot] {
                    None => {
                        if value != Ty::Unknown {
                            global_sigs[slot] = Some(value);
                            *changed = true;
                        }
                    }
                    Some(prev) if prev == value => {}
                    Some(Ty::Unknown) => {
                        global_sigs[slot] = Some(value);
                        *changed = true;
                    }
                    Some(Ty::EmptyList) if is_list_ty(value) => {
                        global_sigs[slot] = Some(value);
                        *changed = true;
                    }
                    Some(prev) if is_list_ty(prev) && value == Ty::EmptyList => {}
                    Some(Ty::EmptyMap) if is_map_ty(value) => {
                        global_sigs[slot] = Some(value);
                        *changed = true;
                    }
                    Some(prev) if is_map_ty(prev) && value == Ty::EmptyMap => {}
                    Some(_) if value == Ty::Unknown => {}
                    Some(prev) => {
                        let w = widen(prev, value);
                        if w != prev {
                            global_sigs[slot] = Some(w);
                            *changed = true;
                        }
                    }
                }
                push_state(next, st);
            }
            OP_POP => { let _ = pop(&mut st, "POP")?; push_state(next, st); }
            OP_DUP => {
                let v = st.last().copied().ok_or("stack is empty on DUP")?;
                st.push(v);
                push_state(next, st);
            }
            OP_PUSH_TRUE => { st.push(Ty::Bool); push_state(next, st); }
            OP_PUSH_FALSE => { st.push(Ty::Bool); push_state(next, st); }
            OP_PUSH_UNIT => { st.push(Ty::Unit); push_state(next, st); }
            OP_ADD => {
                let b = pop(&mut st, "ADD")?;
                let a = pop(&mut st, "ADD")?;
                let ty = if a == Ty::Unknown || b == Ty::Unknown {
                    Ty::Unknown
                } else if a == Ty::Str || b == Ty::Str {
                    Ty::Str
                } else if a == Ty::Json || b == Ty::Json {
                    Ty::Json
                } else if a.is_num() && b.is_num() {
                    Ty::I64
                } else {
                    return Err(format!("native AOT backend does not support `{} + {}`", a.name(), b.name()));
                };
                st.push(ty);
                push_state(next, st);
            }
            OP_SUB | OP_MUL | OP_DIV | OP_MOD => {
                let b = pop(&mut st, "ARITH")?;
                let a = pop(&mut st, "ARITH")?;
                if a == Ty::Unknown || b == Ty::Unknown {
                    st.push(Ty::Unknown);
                    push_state(next, st);
                    continue;
                }
                if a == Ty::Json || b == Ty::Json {
                    st.push(Ty::Json);
                    push_state(next, st);
                    continue;
                }
                if !a.is_num() || !b.is_num() {
                    return Err("native AOT backend arithmetic requires int/bool operands".to_string());
                }
                st.push(Ty::I64);
                push_state(next, st);
            }
            OP_NEG => {
                let a = pop(&mut st, "NEG")?;
                if a == Ty::Unknown {
                    st.push(Ty::Unknown);
                    push_state(next, st);
                    continue;
                }
                if a == Ty::Json {
                    st.push(Ty::Json);
                    push_state(next, st);
                    continue;
                }
                if !a.is_num() { return Err("native AOT backend negation requires an int/bool operand".to_string()); }
                st.push(Ty::I64);
                push_state(next, st);
            }
            OP_EQ | OP_NE => {
                let b = pop(&mut st, "CMP")?;
                let a = pop(&mut st, "CMP")?;
                if a != b && !(a.is_num() && b.is_num()) && !(a == Ty::Str && b == Ty::Str) {
                    // VM 的 value_eq 对跨类型返回 false；此处按常量处理
                }
                st.push(Ty::Bool);
                push_state(next, st);
            }
            OP_LT | OP_LE | OP_GT | OP_GE => {
                let b = pop(&mut st, "ORDER")?;
                let a = pop(&mut st, "ORDER")?;
                let ok = a == Ty::Unknown || b == Ty::Unknown
                    || a == Ty::Json || b == Ty::Json
                    || (a.is_num() && b.is_num())
                    || (a == Ty::Str && b == Ty::Str);
                if !ok {
                    return Err(format!("native AOT backend does not support ordered comparison of `{}` and `{}`", a.name(), b.name()));
                }
                st.push(Ty::Bool);
                push_state(next, st);
            }
            OP_NOT => { let _ = pop(&mut st, "NOT")?; st.push(Ty::Bool); push_state(next, st); }
            OP_JMP => push_state(ins.b as usize, st),
            OP_JMP_FALSE | OP_JMP_TRUE => {
                let _ = pop(&mut st, "JMP_IF")?;
                push_state(ins.b as usize, st.clone());
                push_state(next, st);
            }
            OP_LEN => {
                let a = pop(&mut st, "LEN")?;
                if a == Ty::Unknown {
                    st.push(Ty::Unknown);
                    push_state(next, st);
                    continue;
                }
                if !matches!(a, Ty::Str | Ty::Bytes | Ty::List | Ty::StrList | Ty::BytesList | Ty::JsonList | Ty::EmptyList | Ty::Map | Ty::MapStr | Ty::EmptyMap | Ty::Json) {
                    return Err("native AOT backend len() supports only str, bytes, list, map or json; use `ruc run`".to_string());
                }
                st.push(Ty::I64);
                push_state(next, st);
            }
            OP_MAKE_LIST => {
                let n = ins.c as usize;
                if st.len() < n {
                    return Err(format!("argument stack underflow in function `{}` at instruction {} `MAKE_LIST`", f.name, pc));
                }
                let items = st.split_off(st.len() - n);
                let first = items.first().copied().unwrap_or(Ty::I64);
                let homogeneous = items.iter().all(|t| *t == first);
                let list_ty = if n == 0 {
                    Ty::EmptyList
                } else if homogeneous && matches!(first, Ty::I64 | Ty::Str | Ty::Bytes) {
                    match first {
                        Ty::I64 => Ty::List,
                        Ty::Str => Ty::StrList,
                        Ty::Bytes => Ty::BytesList,
                        _ => unreachable!(),
                    }
                } else {
                    if items.iter().any(|t| !is_json_convertible(*t)) {
                        return Err(format!(
                            "native AOT backend supports only int, str or bytes lists, got `{}` in `{}` at instruction {}",
                            first.name(), f.name, pc
                        ));
                    }
                    Ty::Json
                };
                st.push(list_ty);
                push_state(next, st);
            }
            OP_INDEX => {
                let idx = pop(&mut st, "INDEX")?;
                let target = pop(&mut st, "INDEX")?;
                let elem = match target {
                    Ty::Map => { key_tag(idx)?; Ty::I64 }
                    Ty::MapStr => { key_tag(idx)?; Ty::Str }
                    Ty::EmptyMap => { key_tag(idx)?; Ty::I64 }
                    Ty::Json => {
                        if !matches!(idx, Ty::I64 | Ty::Str | Ty::Bool | Ty::Json) {
                            return Err("native AOT backend json index must be int, bool, str or any".to_string());
                        }
                        Ty::Json
                    }
                    Ty::EmptyList => {
                        if idx != Ty::I64 {
                            return Err("native AOT backend requires an int list index".to_string());
                        }
                        Ty::I64
                    }
                    Ty::Bytes => {
                        if idx != Ty::I64 {
                            return Err("native AOT backend requires an int bytes index".to_string());
                        }
                        Ty::I64
                    }
                    Ty::List | Ty::StrList | Ty::BytesList => {
                        if idx != Ty::I64 {
                            return Err("native AOT backend requires an int list index".to_string());
                        }
                        match target {
                            Ty::List => Ty::I64,
                            Ty::StrList => Ty::Str,
                            Ty::BytesList => Ty::Bytes,
                            _ => unreachable!(),
                        }
                    }
                    _ => return Err(format!(
                        "native AOT backend supports indexing only for lists and maps, got `{}` in `{}` at instruction {}",
                        target.name(), f.name, pc
                    )),
                };
                st.push(elem);
                push_state(next, st);
            }
            OP_INDEX_SET => {
                let val = pop(&mut st, "INDEX_SET")?;
                let idx = pop(&mut st, "INDEX_SET")?;
                let target = pop(&mut st, "INDEX_SET")?;
                match target {
                    Ty::EmptyMap => {
                        key_tag(idx)?;
                        let target = match val {
                            Ty::I64 => Ty::Map,
                            Ty::Str => Ty::MapStr,
                            _ => return Err("native AOT backend supports only int or str map values".to_string()),
                        };
                        refine_empty_container(
                            Ty::EmptyMap, target, local_sigs, global_sigs, changed,
                        );
                    }
                    Ty::EmptyList => {
                        if idx != Ty::I64 {
                            return Err("native AOT backend requires an int list index".to_string());
                        }
                        let target = match val {
                            Ty::I64 => Ty::List,
                            Ty::Str => Ty::StrList,
                            Ty::Bytes => Ty::BytesList,
                            _ => return Err("native AOT backend list element type mismatch".to_string()),
                        };
                        refine_empty_container(
                            Ty::EmptyList, target, local_sigs, global_sigs, changed,
                        );
                    }
                    Ty::Map | Ty::MapStr => {
                        key_tag(idx)?;
                        let elem = if target == Ty::MapStr { Ty::Str } else { Ty::I64 };
                        if val != elem {
                            return Err("native AOT backend map value type mismatch".to_string());
                        }
                    }
                    Ty::Bytes => {
                        if idx != Ty::I64 || val != Ty::I64 {
                            return Err("native AOT backend bytes assignment requires int index and int value".to_string());
                        }
                    }
                    Ty::List | Ty::StrList | Ty::BytesList => {
                        let elem = match target {
                            Ty::List => Ty::I64,
                            Ty::StrList => Ty::Str,
                            Ty::BytesList => Ty::Bytes,
                            _ => unreachable!(),
                        };
                        if idx != Ty::I64 || val != elem {
                            return Err("native AOT backend list element type mismatch".to_string());
                        }
                    }
                    _ => return Err("native AOT backend supports indexed assignment only for lists and maps".to_string()),
                }
                st.push(val);
                push_state(next, st);
            }
            OP_MAKE_MAP => {
                let n = ins.c as usize;
                if st.len() < n * 2 {
                    return Err(format!("stack underflow in function `{}` at instruction {} `MAKE_MAP`", f.name, pc));
                }
                let items = st.split_off(st.len() - n * 2);
                let mut value_ty: Option<Ty> = None;
                let mut mixed_values = false;
                for i in 0..n {
                    let key = items[2 * i];
                    let value = items[2 * i + 1];
                    key_tag(key)?;
                    if !is_json_convertible(value) {
                        return Err("native AOT backend supports only JSON-convertible map values".to_string());
                    }
                    if let Some(prev) = value_ty {
                        if prev != value {
                            mixed_values = true;
                        }
                    } else {
                        value_ty = Some(value);
                    }
                }
                let map_ty = if n == 0 {
                    Ty::EmptyMap
                } else if !mixed_values && value_ty == Some(Ty::I64) {
                    Ty::Map
                } else if !mixed_values && value_ty == Some(Ty::Str) {
                    Ty::MapStr
                } else {
                    Ty::Json
                };
                st.push(map_ty);
                push_state(next, st);
            }
            OP_RANGE => {
                let end = pop(&mut st, "RANGE")?;
                let start = pop(&mut st, "RANGE")?;
                let ok = |t: Ty| matches!(t, Ty::I64 | Ty::Unknown | Ty::Json);
                if !ok(start) || !ok(end) {
                    return Err("native AOT backend range bounds must be ints".to_string());
                }
                st.push(Ty::List);
                push_state(next, st);
            }
            OP_MAKE_FUNC => {
                for _ in 0..ins.c as usize {
                    let _ = pop(&mut st, "MAKE_FUNC")?;
                }
                st.push(Ty::Json);
                push_state(next, st);
            }
            OP_CALL_VALUE => {
                let argc = ins.c as usize;
                if st.len() < argc + 1 {
                    return Err("CALL_VALUE stack underflow".to_string());
                }
                for _ in 0..argc {
                    let _ = pop(&mut st, "CALL_VALUE")?;
                }
                let _callee = pop(&mut st, "CALL_VALUE")?;
                st.push(Ty::Json);
                push_state(next, st);
            }
            OP_CALL => {
                let name = match bc.consts.get(ins.b as usize) {
                    Some(Const::Str(s)) => s.as_str(),
                    _ => return Err("CALL operand is not a function name constant".to_string()),
                };
                let argc = ins.c as usize;
                if st.len() < argc {
                    return Err(format!("argument stack underflow in function `{}` calling `{}`", f.name, name));
                }
                let args = st.split_off(st.len() - argc);
                if let Some(ti) = bc.funcs.iter().position(|x| x.name == name) {
                    if argc != bc.funcs[ti].param_count as usize {
                        return Err(format!("argument count mismatch calling `{}`", name));
                    }
                    for (i, a) in args.iter().enumerate() {
                        unify(&mut param_sigs[ti][i], *a, name, i)?;
                    }
                    let r = ret_sigs[ti].unwrap_or(Ty::Unknown);
                    st.push(r);
                } else if let Some(b) = builtin(name) {
                    if args.iter().any(|t| *t == Ty::Unknown) {
                        st.push(Ty::Unknown);
                        push_state(next, st);
                        continue;
                    }
                    match b {
                        Builtin::Print { .. } => { st.push(Ty::Unit); }
                        Builtin::IoInput => {
                            if argc > 1 {
                                return Err("input expects no argument or one prompt".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::IoArgs => {
                            if argc != 0 {
                                return Err("args takes no arguments".to_string());
                            }
                            st.push(Ty::StrList);
                        }
                        Builtin::IoFlush => {
                            if argc != 0 {
                                return Err("io::flush takes no arguments".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::IoReadExact => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("io::read_exact expects one int byte count".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::FsExists => {
                            if argc != 1 || args[0] != Ty::Str {
                                return Err("fs::exists expects one string".to_string());
                            }
                            st.push(Ty::Bool);
                        }
                        Builtin::FsMkdir | Builtin::FsRemove => {
                            if argc != 1 || args[0] != Ty::Str {
                                return Err("fs::mkdir/remove expects one string".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::FsReadFile => {
                            if argc != 1 || args[0] != Ty::Str {
                                return Err("fs::read_file expects one path string".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::FsReadBytes => {
                            if argc != 1 || args[0] != Ty::Str {
                                return Err("fs::read_bytes expects one path string".to_string());
                            }
                            st.push(Ty::Bytes);
                        }
                        Builtin::FsWriteFile | Builtin::FsAppendFile => {
                            if argc != 2 || args[0] != Ty::Str {
                                return Err("fs::write_file/append_file expects a path and a value".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::FsWriteBytes => {
                            if argc != 2 || args[0] != Ty::Str || args[1] != Ty::Bytes {
                                return Err("fs::write_bytes expects a path string and bytes".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::FsListDir => {
                            if argc != 1 || args[0] != Ty::Str {
                                return Err("fs::list_dir expects one path string".to_string());
                            }
                            st.push(Ty::StrList);
                        }
                        Builtin::TaskSpawn => {
                            if argc != 2 || args[0] != Ty::Str || !is_list_ty(args[1]) {
                                return Err("task::spawn expects a function name and an argument list".to_string());
                            }
                            let elem = match args[1] {
                                Ty::List => Some(Ty::I64),
                                Ty::StrList => Some(Ty::Str),
                                Ty::BytesList => Some(Ty::Bytes),
                                _ => None,
                            };
                            if let Some(elem) = elem {
                                if let Some(ti) = spawn_target(bc, f, pc) {
                                    let target_name = bc.funcs[ti].name.clone();
                                    let pcnt = bc.funcs[ti].param_count as usize;
                                    for i in 0..pcnt {
                                        unify(&mut param_sigs[ti][i], elem, &target_name, i)?;
                                    }
                                } else {
                                    for ti in 0..bc.funcs.len() {
                                        if ti == fi || bc.funcs[ti].name == "$init" || bc.funcs[ti].name == "main" {
                                            continue;
                                        }
                                        if bc.funcs[ti].param_count == 0
                                            || !param_sigs[ti].iter().all(|x| x.is_none())
                                        {
                                            continue;
                                        }
                                        for slot in param_sigs[ti].iter_mut() {
                                            *slot = Some(elem);
                                        }
                                        *changed = true;
                                    }
                                }
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::TaskJoin => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("task::join expects a task handle".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::TaskWaitAll => {
                            if argc != 0 {
                                return Err("task::wait_all takes no arguments".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::TaskChan => {
                            if argc != 0 {
                                return Err("task::chan takes no arguments".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::TaskSend => {
                            if argc != 2 || args[0] != Ty::I64 {
                                return Err("task::send expects a channel and a value".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::TaskRecv => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("task::recv expects a channel".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::IoExit => {
                            if argc > 1 || (argc == 1 && args[0] != Ty::I64) {
                                return Err("exit expects no argument or one int".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::CorePanic => {
                            if argc != 1 {
                                return Err("panic expects one argument".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::ToStr => {
                            if argc != 1 { return Err("str() expects 1 argument".to_string()); }
                            st.push(Ty::Str);
                        }
                        Builtin::ToBool => {
                            if argc != 1 ||
                                !matches!(args[0], Ty::I64 | Ty::Bool | Ty::Str | Ty::Bytes | Ty::List | Ty::StrList | Ty::BytesList | Ty::Map | Ty::MapStr | Ty::Json | Ty::Unit) {
                                return Err("bool() expects one value".to_string());
                            }
                            st.push(Ty::Bool);
                        }
                        Builtin::ToInt => {
                            if argc != 1 || !matches!(args[0], Ty::I64 | Ty::Bool | Ty::Str | Ty::Bytes | Ty::Json) {
                                return Err("int() expects int, bool, str or bytes".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::StrLen => {
                            if argc != 1 || !matches!(args[0], Ty::Str | Ty::Bytes | Ty::List | Ty::StrList | Ty::BytesList | Ty::JsonList | Ty::EmptyList | Ty::Map | Ty::MapStr | Ty::EmptyMap | Ty::Json) {
                                return Err("native AOT backend len() supports only str, bytes, list, map or json".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::StrStartsWith => {
                            if argc != 2 || !matches!(args[0], Ty::Str | Ty::Json) || !matches!(args[1], Ty::Str | Ty::Json) {
                                return Err("starts_with expects two strings".to_string());
                            }
                            st.push(Ty::Bool);
                        }
                        Builtin::StrEndsWith => {
                            if argc != 2 || !matches!(args[0], Ty::Str | Ty::Json) || !matches!(args[1], Ty::Str | Ty::Json) {
                                return Err("ends_with expects two strings".to_string());
                            }
                            st.push(Ty::Bool);
                        }
                        Builtin::StrContains => {
                            if argc != 2 || !matches!(args[0], Ty::Str | Ty::Json) || !matches!(args[1], Ty::Str | Ty::Json) {
                                return Err("contains expects two strings".to_string());
                            }
                            st.push(Ty::Bool);
                        }
                        Builtin::StrFind => {
                            if argc != 2 || !matches!(args[0], Ty::Str | Ty::Json) || !matches!(args[1], Ty::Str | Ty::Json) {
                                return Err("find expects two strings".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::StrTrim => {
                            if argc != 1 || !matches!(args[0], Ty::Str | Ty::Json) {
                                return Err("trim expects one string".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::StrOrd => {
                            if argc != 1 || !matches!(args[0], Ty::Str | Ty::Json) {
                                return Err("ord expects one string".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::StrChr => {
                            if argc != 1 || !matches!(args[0], Ty::I64 | Ty::Json) {
                                return Err("chr expects one int".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::StrSlice => {
                            if argc != 3
                                || !matches!(args[0], Ty::Str | Ty::Bytes | Ty::Json)
                                || !matches!(args[1], Ty::I64 | Ty::Json)
                                || !matches!(args[2], Ty::I64 | Ty::Json)
                            {
                                return Err("slice expects a string or bytes and two int indices".to_string());
                            }
                            st.push(if args[0] == Ty::Bytes { Ty::Bytes } else { Ty::Str });
                        }
                        Builtin::StrCase { .. } => {
                            if argc != 1 || !matches!(args[0], Ty::Str | Ty::Json) {
                                return Err("upper/lower expects one string".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::StrJoin => {
                            if argc != 2 || !matches!(args[0], Ty::StrList | Ty::Json) || !matches!(args[1], Ty::Str | Ty::Json) {
                                return Err("join expects a string list and a separator".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::StrSplit => {
                            if argc != 2 || !matches!(args[0], Ty::Str | Ty::Json) || !matches!(args[1], Ty::Str | Ty::Json) {
                                return Err("split expects two strings".to_string());
                            }
                            st.push(Ty::StrList);
                        }
                        Builtin::StrReplace => {
                            if argc != 3 || !matches!(args[0], Ty::Str | Ty::Json) || !matches!(args[1], Ty::Str | Ty::Json) || !matches!(args[2], Ty::Str | Ty::Json) {
                                return Err("replace expects three strings".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::StrChars => {
                            if argc != 1 || !matches!(args[0], Ty::Str | Ty::Json) {
                                return Err("chars expects one string".to_string());
                            }
                            st.push(Ty::StrList);
                        }
                        Builtin::BytesFromStr => {
                            if argc != 1 || !matches!(args[0], Ty::Str | Ty::Json) {
                                return Err("bytes_of expects one string".to_string());
                            }
                            st.push(Ty::Bytes);
                        }
                        Builtin::BytesToStr => {
                            if argc != 1 || args[0] != Ty::Bytes {
                                return Err("text_of expects one bytes".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::BytesGet => {
                            if argc != 2 || args[0] != Ty::Bytes || args[1] != Ty::I64 {
                                return Err("bytes::get expects bytes and an int".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::BytesSet => {
                            if argc != 3 || args[0] != Ty::Bytes || args[1] != Ty::I64 || args[2] != Ty::I64 {
                                return Err("bytes::set expects bytes and two ints".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::BytesPush => {
                            if argc != 2 || args[0] != Ty::Bytes || !matches!(args[1], Ty::I64 | Ty::Json) {
                                return Err("bytes::push expects bytes and an int".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::BytesSlice => {
                            if argc != 3 || args[0] != Ty::Bytes || args[1] != Ty::I64 || args[2] != Ty::I64 {
                                return Err("bytes::slice expects bytes and two ints".to_string());
                            }
                            st.push(Ty::Bytes);
                        }
                        Builtin::BytesConcat => {
                            if argc != 2 {
                                return Err("concat expects two arguments".to_string());
                            }
                            match (args[0], args[1]) {
                                (Ty::Bytes, Ty::Bytes) => st.push(Ty::Bytes),
                                (Ty::List, Ty::List) => st.push(Ty::List),
                                (Ty::StrList, Ty::StrList) => st.push(Ty::StrList),
                                (Ty::BytesList, Ty::BytesList) => st.push(Ty::BytesList),
                                (Ty::EmptyList, Ty::EmptyList) => st.push(Ty::EmptyList),
                                (Ty::EmptyList, other) if is_list_ty(other) => {
                                    refine_empty_container(
                                        Ty::EmptyList, other, local_sigs, global_sigs, changed,
                                    );
                                    st.push(other);
                                }
                                (other, Ty::EmptyList) if is_list_ty(other) => {
                                    refine_empty_container(
                                        Ty::EmptyList, other, local_sigs, global_sigs, changed,
                                    );
                                    st.push(other);
                                }
                                _ => return Err("concat expects two bytes or two lists of the same type".to_string()),
                            }
                        }
                        Builtin::ListPush => {
                            if argc != 2 { return Err("push expects 2 arguments".to_string()); }
                            if args[0] == Ty::Bytes {
                                if !matches!(args[1], Ty::I64 | Ty::Json) {
                                    return Err("bytes::push expects bytes and an int".to_string());
                                }
                                st.push(Ty::Unit);
                            } else if args[0] == Ty::EmptyList {
                                let target = match args[1] {
                                    Ty::I64 => Ty::List,
                                    Ty::Str => Ty::StrList,
                                    Ty::Bytes => Ty::BytesList,
                                    t if is_json_convertible(t) => Ty::JsonList,
                                    _ => return Err("push value type does not match empty list".to_string()),
                                };
                                refine_empty_container(
                                    Ty::EmptyList, target, local_sigs, global_sigs, changed,
                                );
                                st.push(Ty::Unit);
                            } else if matches!(args[0], Ty::JsonList | Ty::Json) {
                                if !is_json_convertible(args[1]) {
                                    return Err("push value is not dynamically convertible".to_string());
                                }
                                st.push(Ty::Unit);
                            } else {
                                let elem = match args[0] {
                                    Ty::List => Ty::I64,
                                    Ty::StrList => Ty::Str,
                                    Ty::BytesList => Ty::Bytes,
                                    _ => return Err("push expects a list".to_string()),
                                };
                                if args[1] != elem {
                                    return Err("push value type does not match list element type".to_string());
                                }
                                st.push(Ty::Unit);
                            }
                        }
                        Builtin::ListPop => {
                            if argc != 1 { return Err("pop expects 1 argument".to_string()); }
                            let elem = match args[0] {
                                Ty::List => Ty::I64,
                                Ty::StrList => Ty::Str,
                                Ty::BytesList => Ty::Bytes,
                                Ty::JsonList | Ty::Json => Ty::Json,
                                _ => return Err("pop expects a list".to_string()),
                            };
                            st.push(elem);
                        }
                        Builtin::Has => {
                            if argc != 2 {
                                return Err("has expects 2 arguments".to_string());
                            }
                            if !matches!(args[0], Ty::Map | Ty::MapStr | Ty::EmptyMap | Ty::Json) {
                                return Err("has expects a map as first argument".to_string());
                            }
                            key_tag(args[1])?;
                            st.push(Ty::Bool);
                        }
                        Builtin::Get => {
                            if argc != 2 {
                                return Err("get expects 2 arguments".to_string());
                            }
                            let elem = match args[0] {
                                Ty::Map => { key_tag(args[1])?; Ty::I64 }
                                Ty::MapStr => { key_tag(args[1])?; Ty::Str }
                                Ty::Json => {
                                    if !matches!(args[1], Ty::I64 | Ty::Str | Ty::Bool | Ty::Json) {
                                        return Err("get json index must be int, bool or str".to_string());
                                    }
                                    Ty::Json
                                }
                                Ty::Bytes => {
                                    if !matches!(args[1], Ty::I64 | Ty::Json) {
                                        return Err("get bytes expects an int index".to_string());
                                    }
                                    Ty::I64
                                }
                                Ty::List | Ty::StrList | Ty::BytesList | Ty::JsonList | Ty::EmptyList => {
                                    if !matches!(args[1], Ty::I64 | Ty::Json) {
                                        return Err("get expects an int list index".to_string());
                                    }
                                    match args[0] {
                                        Ty::List => Ty::I64,
                                        Ty::StrList => Ty::Str,
                                        Ty::BytesList => Ty::Bytes,
                                        Ty::JsonList | Ty::EmptyList => Ty::Json,
                                        _ => unreachable!(),
                                    }
                                }
                                _ => return Err("get expects a list or map".to_string()),
                            };
                            st.push(elem);
                        }
                        Builtin::Set => {
                            if argc != 3 {
                                return Err("set expects 3 arguments".to_string());
                            }
                            match args[0] {
                                Ty::EmptyMap => {
                                    key_tag(args[1])?;
                                    let target = match args[2] {
                                        Ty::I64 => Ty::Map,
                                        Ty::Str => Ty::MapStr,
                                        t if is_json_convertible(t) => Ty::Json,
                                        _ => return Err("native AOT backend supports only int or str map values".to_string()),
                                    };
                                    refine_empty_container(
                                        Ty::EmptyMap, target, local_sigs, global_sigs, changed,
                                    );
                                }
                                Ty::EmptyList => {
                                    if args[1] != Ty::I64 {
                                        return Err("set expects an int list index".to_string());
                                    }
                                    let target = match args[2] {
                                        Ty::I64 => Ty::List,
                                        Ty::Str => Ty::StrList,
                                        Ty::Bytes => Ty::BytesList,
                                        _ => return Err("set list element type mismatch".to_string()),
                                    };
                                    refine_empty_container(
                                        Ty::EmptyList, target, local_sigs, global_sigs, changed,
                                    );
                                }
                                Ty::Json => {
                                    key_tag(args[1])?;
                                    if !is_json_convertible(args[2]) {
                                        return Err("set json value is not convertible".to_string());
                                    }
                                }
                                Ty::Bytes => {
                                    if args[1] != Ty::I64 || args[2] != Ty::I64 {
                                        return Err("set bytes expects an int index and int value".to_string());
                                    }
                                }
                                Ty::Map | Ty::MapStr => {
                                    key_tag(args[1])?;
                                    let elem = if args[0] == Ty::MapStr { Ty::Str } else { Ty::I64 };
                                    if args[2] != elem {
                                        return Err("set map value type mismatch".to_string());
                                    }
                                }
                                Ty::List | Ty::StrList | Ty::BytesList => {
                                    if args[1] != Ty::I64 {
                                        return Err("set expects an int list index".to_string());
                                    }
                                    let elem = match args[0] {
                                        Ty::List => Ty::I64,
                                        Ty::StrList => Ty::Str,
                                        Ty::BytesList => Ty::Bytes,
                                        _ => unreachable!(),
                                    };
                                    if args[2] != elem {
                                        return Err("set list element type mismatch".to_string());
                                    }
                                }
                                _ => return Err("set expects a list or map".to_string()),
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::Keys => {
                            if argc != 1 {
                                return Err("keys expects 1 argument".to_string());
                            }
                            if !matches!(args[0], Ty::Map | Ty::MapStr | Ty::EmptyMap | Ty::Json) {
                                return Err("keys expects a map".to_string());
                            }
                            st.push(Ty::StrList);
                        }
                        Builtin::Del => {
                            if argc != 2 {
                                return Err("del expects 2 arguments".to_string());
                            }
                            if !matches!(args[0], Ty::Map | Ty::MapStr | Ty::EmptyMap | Ty::Json) {
                                return Err("del expects a map".to_string());
                            }
                            key_tag(args[1])?;
                            st.push(Ty::Unit);
                        }
                        Builtin::JsonParse => {
                            if argc != 1 || args[0] != Ty::Str {
                                return Err("json::parse expects one string".to_string());
                            }
                            st.push(Ty::Json);
                        }
                        Builtin::JsonStringify => {
                            if argc != 1 || args[0] != Ty::Json {
                                return Err("json::stringify expects one json value".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::NowMs => {
                            if argc != 0 {
                                return Err("time::now_ms takes no arguments".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::NowSec => {
                            if argc != 0 {
                                return Err("time::now_sec takes no arguments".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::SleepMs => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("time::sleep_ms expects one int".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::FormatUtc => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("time::format_utc expects one int".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::Cwd => {
                            if argc != 0 {
                                return Err("env::cwd takes no arguments".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::EnvGet => {
                            if argc != 1 || args[0] != Ty::Str {
                                return Err("env::get expects one string".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::EnvSet => {
                            if argc != 2 || args[0] != Ty::Str {
                                return Err("env::set expects a name string and a value".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::EnvAll => {
                            if argc != 0 {
                                return Err("env::all takes no arguments".to_string());
                            }
                            st.push(Ty::MapStr);
                        }
                        Builtin::FnV1a => {
                            if argc != 1 {
                                return Err("hash::fnv1a expects one argument".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::Sha256 => {
                            if argc != 1 {
                                return Err("hash::sha256 expects one argument".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::HexEncode => {
                            if argc != 1 {
                                return Err("encoding::hex_encode expects one argument".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::HexDecode => {
                            if argc != 1 || args[0] != Ty::Str {
                                return Err("encoding::hex_decode expects one string".to_string());
                            }
                            st.push(Ty::Bytes);
                        }
                        Builtin::Base64Encode => {
                            if argc != 1 {
                                return Err("encoding::base64_encode expects one argument".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::Base64Decode => {
                            if argc != 1 || args[0] != Ty::Str {
                                return Err("encoding::base64_decode expects one string".to_string());
                            }
                            st.push(Ty::Bytes);
                        }
                        Builtin::RandInt => {
                            if argc != 2 || args[0] != Ty::I64 || args[1] != Ty::I64 {
                                return Err("rand::int expects two ints".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::RandBytes => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("rand::bytes expects one int".to_string());
                            }
                            st.push(Ty::Bytes);
                        }
                        Builtin::RandShuffle => {
                            if argc != 1 || !matches!(args[0], Ty::List | Ty::StrList | Ty::BytesList) {
                                return Err("rand::shuffle expects one list".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::RandPick => {
                            if argc != 1 || !matches!(args[0], Ty::List | Ty::StrList | Ty::BytesList) {
                                return Err("rand::pick expects one list".to_string());
                            }
                            let elem = match args[0] {
                                Ty::List => Ty::I64,
                                Ty::StrList => Ty::Str,
                                Ty::BytesList => Ty::Bytes,
                                _ => unreachable!(),
                            };
                            st.push(elem);
                        }
                        Builtin::TestingSeed => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("testing::seed expects one int".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::TestingArenaUsed => {
                            if argc != 0 {
                                return Err("testing::arena_used takes no arguments".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::OptionSome => {
                            if argc != 1 { return Err("some expects 1 argument".to_string()); }
                            st.push(Ty::Option);
                        }
                        Builtin::OptionNone => {
                            if argc != 0 { return Err("none expects no arguments".to_string()); }
                            st.push(Ty::Option);
                        }
                        Builtin::OptionIsSome | Builtin::OptionIsNone => {
                            if argc != 1 || args[0] != Ty::Option {
                                return Err("option predicate expects an option".to_string());
                            }
                            st.push(Ty::Bool);
                        }
                        Builtin::OptionUnwrap => {
                            if argc != 1 || args[0] != Ty::Option {
                                return Err("unwrap expects an option".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::OptionUnwrapOr => {
                            if argc != 2 || args[0] != Ty::Option || args[1] != Ty::I64 {
                                return Err("unwrap_or expects an option and an int".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::ResultOk | Builtin::ResultErr => {
                            if argc != 1 { return Err("ok/err expects 1 argument".to_string()); }
                            st.push(Ty::Result);
                        }
                        Builtin::ResultIsOk | Builtin::ResultIsErr => {
                            if argc != 1 || args[0] != Ty::Result {
                                return Err("result predicate expects a result".to_string());
                            }
                            st.push(Ty::Bool);
                        }
                        Builtin::ResultUnwrap => {
                            if argc != 1 || args[0] != Ty::Result {
                                return Err("result unwrap expects a result".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::ResultUnwrapOr => {
                            if argc != 2 || args[0] != Ty::Result || args[1] != Ty::I64 {
                                return Err("result unwrap_or expects a result and an int".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::ResultUnwrapErr => {
                            if argc != 1 || args[0] != Ty::Result {
                                return Err("unwrap_err expects a result".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::MmioRead32 | Builtin::MmioRead16 | Builtin::MmioRead8 | Builtin::MmioRead64 => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("mmio read expects one int address".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::MmioWrite32 | Builtin::MmioWrite16 | Builtin::MmioWrite8 | Builtin::MmioWrite64 => {
                            if argc != 2 || args[0] != Ty::I64 || args[1] != Ty::I64 {
                                return Err("mmio write expects an int address and an int value".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::PtrRead8 | Builtin::PtrRead16 | Builtin::PtrRead32 | Builtin::PtrRead64 => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("ptr read expects one int pointer".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::PtrWrite8 | Builtin::PtrWrite16 | Builtin::PtrWrite32 | Builtin::PtrWrite64 => {
                            if argc != 2 || args[0] != Ty::I64 || args[1] != Ty::I64 {
                                return Err("ptr write expects an int pointer and an int value".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::MmioBarrier => {
                            if argc != 0 { return Err("mmio::barrier takes no arguments".to_string()); }
                            st.push(Ty::Unit);
                        }
                        Builtin::Abs => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("abs expects one int".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::Min | Builtin::Max => {
                            if argc != 2 || args[0] != Ty::I64 || args[1] != Ty::I64 {
                                return Err("min/max expect two ints".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::Clamp => {
                            if argc != 3 || args.iter().any(|t| *t != Ty::I64) {
                                return Err("clamp expects three ints".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::Gcd => {
                            if argc != 2 || args[0] != Ty::I64 || args[1] != Ty::I64 {
                                return Err("gcd expects two ints".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::Pow => {
                            if argc != 2 || args[0] != Ty::I64 || args[1] != Ty::I64 {
                                return Err("pow expects two ints".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::Sqrt => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("sqrt expects one int".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::AssertThat => {
                            if argc != 1 || args[0] != Ty::Bool {
                                return Err("assert::that expects one bool".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::AssertEq => {
                            if argc != 2 {
                                return Err("assert::eq expects two arguments".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::AssertFail => {
                            if argc != 1 {
                                return Err("assert::fail expects one argument".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                        Builtin::TypeOf => {
                            if argc != 1 {
                                return Err("type_of expects one argument".to_string());
                            }
                            st.push(Ty::Str);
                        }
                        Builtin::ToIntWidth { .. } => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("fixed-width integer conversion expects one int".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::Clone => {
                            if argc != 1 {
                                return Err("clone expects one argument".to_string());
                            }
                            st.push(args[0]);
                        }
                        Builtin::NullPtr => {
                            if argc != 0 {
                                return Err("null_ptr takes no arguments".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::CStr => {
                            if argc != 1 || args[0] != Ty::Str {
                                return Err("cstr expects one str argument".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::Malloc => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("malloc expects one int argument".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::Free => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("free expects one pointer argument".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                    }
                } else if let Some(ret) = externs.get(name) {
                    st.push(*ret);
                } else {
                    return Err(format!(
                        "native AOT backend does not support builtin `{}` yet; use `ruc run`", name));
                }
                push_state(next, st);
            }
            OP_TRY => {
                let pair = pop(&mut st, "TRY")?;
                if pair != Ty::Option && pair != Ty::Result {
                    return Err(format!(
                        "`?` requires an option or result in function `{}`", f.name));
                }
                if ret_sigs[fi].is_none() {
                    ret_sigs[fi] = Some(pair);
                    *changed = true;
                } else if ret_sigs[fi] != Some(pair) {
                    return Err(format!(
                        "`?` early return type mismatch in function `{}`: {:?} vs {:?}",
                        f.name, ret_sigs[fi], pair));
                }
                ret_ty = Some(pair);
                st.push(Ty::I64);
                push_state(next, st);
            }
            OP_RET => {
                if st.len() != 1 {
                    return Err(format!("RET in function `{}` requires exactly 1 return value on the stack (found {})",
                        f.name, st.len()));
                }
                let r = st[0];
                if r == Ty::Unknown {
                    ret_ty = ret_sigs[fi].or(Some(Ty::Unknown));
                } else {
                    match ret_sigs[fi] {
                        None => {
                            ret_sigs[fi] = Some(r);
                            *changed = true;
                        }
                        Some(prev) => {
                            let w = widen(prev, r);
                            if w != prev {
                                ret_sigs[fi] = Some(w);
                                *changed = true;
                            }
                        }
                    }
                    ret_ty = ret_sigs[fi];
                }
            }
            OP_DROP => {
                let _ = pop(&mut st, "DROP")?;
                push_state(next, st);
            }
            OP_REGION_ENTER | OP_REGION_EXIT | OP_PROMOTE => {
                push_state(next, st);
            }
            _ => return Err(format!("unknown opcode {}", ins.op)),
        }
    }

    // `return` 之后的尾部指令不可达，留空栈标记，代码生成时以 NOP 占位。
    let pc_types = (0..f.code.len()).map(|pc| {
        states.get(&pc).cloned().unwrap_or_default()
    }).collect::<Vec<_>>();
    let reachable = (0..f.code.len()).map(|pc| states.contains_key(&pc)).collect();
    Ok(FuncTypes {
        param_types: param_sigs[fi].iter().map(|x| x.unwrap_or(Ty::Unknown)).collect(),
        ret_type: ret_ty.unwrap_or(Ty::Unit),
        local_types: local_sigs.iter().map(|x| x.unwrap_or(Ty::Unknown)).collect(),
        pc_types,
        reachable,
        max_stack,
    })
}

// ---- 机器码生成 ----

struct Gen<I: Image, A: TargetAbi, M: MachineCode> {
    img: I,
    abi: A,
    rt: RuntimeLayout,
    l: RuntimeLabels,
    _mc: PhantomData<M>,
    /// 每个函数的入口偏移（相对 .text 起点）
    entries: Vec<usize>,
    /// 用户函数调用的分支占位位置与目标函数索引
    call_fixups: Vec<(usize, usize)>,
    /// 函数内跳转的分支占位位置、函数名与目标 PC
    jump_fixups: Vec<(usize, String, usize)>,
    /// (函数名, PC) → 该指令在 .text 中的偏移
    pc_offsets: HashMap<(String, usize), usize>,
    /// 下一个静态数组 ID 在 `rt.list_ids` 中的位置
    list_cursor: usize,
    /// 全局变量名常量索引；数组下标即运行时全局槽位
    globals: Vec<usize>,
    /// 每个用户函数的参数类型（用于调用点装箱动态实参）
    func_param_types: Vec<Vec<Ty>>,
    tasks_used: bool,
    fn_slot_str: Vec<bool>,
    /// extern "C" 声明：函数名 → 返回类型
    externs: HashMap<String, Ty>,
    /// G-1：extern 声明：函数名 → 声明时 `#[link(...)]` 指定的库名
    extern_libs: HashMap<String, Option<String>>,
}

impl<I: Image, A: TargetAbi, M: MachineCode> Gen<I, A, M> {
    fn emit_fn(&mut self, bc: &Bytecode, fi: usize, ft: &FuncTypes) -> Result<(), String> {
        let f = &bc.funcs[fi];
        let locals = f.local_count as usize;
        let frame_size = align16(8 * (locals + ft.max_stack + 9));
        let base = self.img.text().len();
        self.entries[fi] = base;
        let mut a = M::new();

        // 槽地址：locals[i] = [FP - 8*(1+i)]，operand[sp] = [FP - 8*(1+locals+sp)]
        let ls = |slot: u16| -> i32 { -8 * (1 + slot as i32) };
        let ss = |sp: usize| -> i32 { -8 * (1 + locals as i32 + sp as i32) };

        // prologue
        a.enter_frame(frame_size);
        // 参数寄存器在 call rt_enter 前必须先落槽（caller-saved）。
        let arg_regs = self.abi.arg_regs();
        for i in 0..ft.param_types.len().min(self.abi.reg_arg_count()) {
            a.store_base(FP, ls(i as u16), arg_regs[i]);
        }
        let p = a.call();
        a.patch_branch(p, self.l.enter as i64 - base as i64);

        let panic_overflow = self.l.panic_overflow;

        for pc in 0..f.code.len() {
            let ins = f.code[pc];
            let st = &ft.pc_types[pc];
            let sp = st.len();
            let pc_off = base + a.pos();
            if !ft.reachable[pc] {
                a.nop(); // 不可达尾部，保持 PC 对齐即可
                self.pc_offsets.insert((f.name.clone(), pc), pc_off);
                continue;
            }

            match ins.op {
                OP_NOP => {}
                OP_PUSH_CONST => {
                    let c = bc.consts.get(ins.b as usize)
                        .ok_or_else(|| "constant pool index out of bounds".to_string())?;
                    match c {
                        Const::Int(v) => a.mov_imm64(RET, *v as u64),
                        Const::Bool(b) => a.mov_imm64(RET, u64::from(*b)),
                        Const::Str(_) => {
                            let id = self.rt.const_str_ids[ins.b as usize]
                                .ok_or("string constant is not registered")?;
                            a.mov_imm64(RET, id as u64);
                        }
                        Const::Bytes(_) => return Err("native backend does not support bytes constants".to_string()),
                    }
                    a.store_base(FP, ss(sp), RET);
                }
                OP_LOAD => {
                    let slot = ins.a as usize;
                    if slot >= locals {
                        return Err("native backend local slot out of bounds".to_string());
                    }
                    a.load_base(RET, FP, ls(ins.a));
                    a.store_base(FP, ss(sp), RET);
                }
                OP_STORE => {
                    if ins.a as usize >= locals { return Err("native backend local slot out of bounds".to_string()); }
                    let slot = ins.a as usize;
                    if ft.local_types.get(slot) == Some(&Ty::Json) && st[sp - 1] != Ty::Json {
                        coerce_slot_json(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                    }
                    a.load_base(RET, FP, ss(sp - 1));
                    a.store_base(FP, ls(ins.a), RET);
                }
                OP_GLOAD => {
                    let slot = self.globals.binary_search(&(ins.b as usize))
                        .map_err(|_| "invalid global name constant for GLOAD".to_string())?;
                    lea_data(&mut a, base, &self.img, T0, self.rt.user_globals_off);
                    a.load_base(RET, T0, (slot * 8) as i32);
                    a.store_base(FP, ss(sp), RET);
                }
                OP_GSTORE => {
                    let slot = self.globals.binary_search(&(ins.b as usize))
                        .map_err(|_| "invalid global name constant for GSTORE".to_string())?;
                    a.load_base(RET, FP, ss(sp - 1));
                    lea_data(&mut a, base, &self.img, T0, self.rt.user_globals_off);
                    a.store_base(T0, (slot * 8) as i32, RET);
                }
                OP_POP => {}
                OP_DUP => {
                    a.load_base(RET, FP, ss(sp - 1));
                    a.store_base(FP, ss(sp), RET);
                }
                OP_PUSH_TRUE | OP_PUSH_FALSE => {
                    a.mov_imm64(RET, u64::from(ins.op == OP_PUSH_TRUE));
                    a.store_base(FP, ss(sp), RET);
                }
                OP_PUSH_UNIT => {
                    a.mov_imm64(RET, 0);
                    a.store_base(FP, ss(sp), RET);
                }
                OP_ADD => {
                    let b = st[sp - 1];
                    let a_ty = st[sp - 2];
                    if a_ty == Ty::Str || b == Ty::Str {
                        a.mov_imm64(A0, a_ty.tag());
                        a.load_base(A1, FP, ss(sp - 2));
                        a.mov_imm64(A2, b.tag());
                        a.load_base(A3, FP, ss(sp - 1));
                        let p = a.call(); a.patch_branch(p, self.l.cat as i64 - base as i64);
                    } else if a_ty == Ty::Json || b == Ty::Json {
                        coerce_slot_json(&mut a, base, &self.l, &ss, sp - 2, a_ty);
                        coerce_slot_json(&mut a, base, &self.l, &ss, sp - 1, b);
                        a.load_base(A0, FP, ss(sp - 2));
                        a.load_base(A1, FP, ss(sp - 1));
                        let p = a.call();
                        a.patch_branch(p, self.l.json_add as i64 - base as i64);
                    } else {
                        a.load_base(RET, FP, ss(sp - 2));
                        a.load_base(A0, FP, ss(sp - 1));
                        let p = a.add_checked(RET, A0);
                        a.patch_branch(p, panic_overflow as i64 - base as i64);
                    }
                    a.store_base(FP, ss(sp - 2), RET);
                }
                OP_SUB | OP_MUL | OP_DIV | OP_MOD => {
                    if st[sp - 2] == Ty::Json || st[sp - 1] == Ty::Json {
                        coerce_slot_json(&mut a, base, &self.l, &ss, sp - 2, st[sp - 2]);
                        coerce_slot_json(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                        a.mov_imm32(A0, match ins.op {
                            OP_SUB => 0, OP_MUL => 1, OP_DIV => 2, _ => 3,
                        });
                        a.load_base(A1, FP, ss(sp - 2));
                        a.load_base(A2, FP, ss(sp - 1));
                        let p = a.call();
                        a.patch_branch(p, self.l.json_sub as i64 - base as i64);
                        a.store_base(FP, ss(sp - 2), RET);
                        self.pc_offsets.insert((f.name.clone(), pc), pc_off);
                        continue;
                    }
                    a.load_base(RET, FP, ss(sp - 2));
                    a.load_base(A0, FP, ss(sp - 1));
                    match ins.op {
                        OP_SUB => {
                            let p = a.sub_checked(RET, A0);
                            a.patch_branch(p, self.l.panic_overflow as i64 - base as i64);
                        }
                        OP_MUL => {
                            let p = a.imul_checked(RET, A0);
                            a.patch_branch(p, self.l.panic_overflow as i64 - base as i64);
                        }
                        OP_DIV | OP_MOD => {
                            a.test_rr(A0, A0);
                            let p = a.jcc(Cond::Eq);
                            a.patch_branch(p, self.l.panic_div0 as i64 - base as i64);
                            // i64::MIN / -1 会触发溢出，显式拦截
                            a.mov_imm64(T0, 0x8000_0000_0000_0000);
                            a.cmp_rr(RET, T0);
                            let p = a.jcc(Cond::Ne);
                            a.cmp_imm(A0, -1);
                            let p2 = a.jcc(Cond::Eq);
                            a.patch_branch(p2, self.l.panic_overflow as i64 - base as i64);
                            a.patch_branch(p, a.pos() as i64);
                            let p = a.div_s(RET, A0, RET, T0);
                            let _ = p;
                            if ins.op == OP_MOD {
                                a.mov_rr(RET, T0);
                            }
                        }
                        _ => unreachable!(),
                    }
                    a.store_base(FP, ss(sp - 2), RET);
                }
                OP_NEG => {
                    a.load_base(RET, FP, ss(sp - 1));
                    let p = a.neg_checked(RET);
                    a.patch_branch(p, self.l.panic_overflow as i64 - base as i64);
                    a.store_base(FP, ss(sp - 1), RET);
                }
                OP_EQ | OP_NE | OP_LT | OP_LE | OP_GT | OP_GE => {
                    let b = st[sp - 1];
                    let a_ty = st[sp - 2];
                    let cc = match ins.op {
                        OP_EQ => Cond::Eq, OP_NE => Cond::Ne, OP_LT => Cond::Lt,
                        OP_LE => Cond::Le, OP_GT => Cond::Gt, OP_GE => Cond::Ge,
                        _ => unreachable!(),
                    };
                    if a_ty == Ty::Json || b == Ty::Json {
                        coerce_slot_json(&mut a, base, &self.l, &ss, sp - 2, a_ty);
                        coerce_slot_json(&mut a, base, &self.l, &ss, sp - 1, b);
                        a.load_base(A0, FP, ss(sp - 2));
                        a.load_base(A1, FP, ss(sp - 1));
                        let p = a.call();
                        if matches!(ins.op, OP_EQ | OP_NE) {
                            a.patch_branch(p, self.l.json_eq as i64 - base as i64);
                            if ins.op == OP_NE {
                                a.cmp_imm(RET, 0);
                                a.setcc(Cond::Eq, RET);
                            }
                        } else {
                            a.patch_branch(p, self.l.json_cmp as i64 - base as i64);
                            a.cmp_imm(RET, 0);
                            a.setcc(cc, RET);
                        }
                    } else if a_ty != b && !(a_ty.is_num() && b.is_num()) {
                        // 跨类型比较：VM 的 value_eq 对不同类别返回 false
                        let val = (ins.op == OP_NE) as u64;
                        a.mov_imm64(RET, val);
                    } else if a_ty == Ty::Str && b == Ty::Str {
                        a.load_base(A0, FP, ss(sp - 2));
                        a.load_base(A1, FP, ss(sp - 1));
                        let p = a.call(); a.patch_branch(p, self.l.str_cmp as i64 - base as i64);
                        a.cmp_imm(RET, 0);
                        a.setcc(cc, RET);
                    } else if a_ty == Ty::Unit && b == Ty::Unit {
                        let val = if matches!(ins.op, OP_EQ | OP_LE | OP_GE) { 1 } else { 0 };
                        a.mov_imm64(RET, val);
                    } else {
                        a.load_base(RET, FP, ss(sp - 2));
                        a.load_base(A0, FP, ss(sp - 1));
                        a.cmp_rr(RET, A0);
                        a.setcc(cc, RET);
                    }
                    a.store_base(FP, ss(sp - 2), RET);
                }
                OP_NOT => {
                    a.load_base(RET, FP, ss(sp - 1));
                    a.test_rr(RET, RET);
                    a.setcc(Cond::Eq, RET);
                    a.store_base(FP, ss(sp - 1), RET);
                }
                OP_LEN => {
                    a.load_base(A0, FP, ss(sp - 1));
                    let label = match st[sp - 1] {
                        Ty::Bytes => self.l.bytes_len,
                        Ty::List | Ty::StrList | Ty::BytesList | Ty::JsonList | Ty::EmptyList => self.l.list_len,
                        Ty::Map | Ty::MapStr | Ty::EmptyMap => self.l.map_len,
                        Ty::Json => self.l.json_len,
                        _ => self.l.str_len,
                    };
                    let p = a.call(); a.patch_branch(p, label as i64 - base as i64);
                    a.store_base(FP, ss(sp - 1), RET);
                }
                OP_JMP => {
                    let p = a.jmp();
                    self.jump_fixups.push((base + p, f.name.clone(), ins.b as usize));
                }
                OP_JMP_FALSE | OP_JMP_TRUE => {
                    a.load_base(RET, FP, ss(sp - 1));
                    a.test_rr(RET, RET);
                    let p = a.jcc(if ins.op == OP_JMP_FALSE { Cond::Eq } else { Cond::Ne });
                    self.jump_fixups.push((base + p, f.name.clone(), ins.b as usize));
                }
                OP_CALL => {
                    let name = match bc.consts.get(ins.b as usize) {
                        Some(Const::Str(s)) => s.as_str(),
                        _ => return Err("CALL operand is not a function name constant".to_string()),
                    };
                    let argc = ins.c as usize;
                    if let Some(ti) = bc.funcs.iter().position(|x| x.name == name) {
                        if self.fn_slot_str[ti] {
                            // 调用者预留返回值槽：把当前 (used, count) 压入区域栈作为 mark。
                            let p = a.call();
                            a.patch_branch(p, self.l.region_enter as i64 - base as i64);
                        }
                        let reg_n = self.abi.reg_arg_count();
                        if argc > reg_n {
                            return Err(format!("native backend does not support function `{}` with {} arguments (register limit {})", name, argc, reg_n));
                        }
                        let arg_regs = self.abi.arg_regs();
                        for i in 0..argc {
                            let want = self.func_param_types.get(ti).and_then(|p| p.get(i)).copied();
                            if want == Some(Ty::Json) && st[sp - argc + i] != Ty::Json {
                                coerce_slot_json(&mut a, base, &self.l, &ss, sp - argc + i, st[sp - argc + i]);
                            }
                        }
                        for i in 0..argc {
                            a.load_base(arg_regs[i], FP, ss(sp - argc + i));
                        }
                        let shadow = self.abi.shadow_space::<M>();
                        if shadow != 0 { a.sub_sp(shadow as i32); }
                        let p = a.call();
                        self.call_fixups.push((base + p, ti));
                        if shadow != 0 { a.add_sp(shadow as i32); }
                        a.store_base(FP, ss(sp - argc), RET);
                    } else if self.externs.contains_key(name) {
                        // extern "C" 调用：按 ABI 寄存器传参，经 GOT 槽间接调用（动态链接器回填）。
                        let reg_n = self.abi.reg_arg_count();
                        let shadow = self.abi.shadow_space::<M>();
                        // G-2：Win64 超过 4 个寄存器的参数按 ABI 放到 [rsp + 32 + 8*k]（shadow space 之后）。
                        if argc > reg_n && shadow == 0 {
                            return Err(format!("extern `{}` has {} arguments (register limit {})", name, argc, reg_n));
                        }
                        let arg_regs = self.abi.arg_regs();
                        // str 参数先转成 NUL 结尾的 C 串指针（arena 内复制），再按 ABI 传参。
                        for i in 0..argc {
                            if st[sp - argc + i] == Ty::Str {
                                a.load_base(A0, FP, ss(sp - argc + i));
                                let p = a.call();
                                a.patch_branch(p, self.l.cstr as i64 - base as i64);
                                a.store_base(FP, ss(sp - argc + i), RET);
                            }
                        }
                        let reg_used = if argc < reg_n { argc } else { reg_n };
                        let stack_args = if argc > reg_n { argc - reg_n } else { 0 };
                        let extra = stack_args * 8;
                        if shadow != 0 || extra != 0 { a.sub_sp((shadow + extra) as i32); }
                        for i in reg_n..argc {
                            a.load_base(T0, FP, ss(sp - argc + i));
                            a.store_sp((shadow + (i - reg_n) * 8) as i32, T0);
                        }
                        for i in 0..reg_used {
                            a.load_base(arg_regs[i], FP, ss(sp - argc + i));
                        }
                        let slot_off = {
                            let lib = self.extern_libs.get(name).cloned().flatten();
                            self.img.add_extern_slot_in(name, lib.as_deref())?
                        };
                        let from = self.img.text_rva(base);
                        let target = self.img.data_rva(slot_off);
                        let p = a.call_indirect_data(target, from);
                        a.patch_indirect_data(p, target, from);
                        a.extern_return();
                        if shadow != 0 || extra != 0 { a.add_sp((shadow + extra) as i32); }
                        a.store_base(FP, ss(sp - argc), RET);
                    } else {
                        let b = builtin(name)
                            .ok_or_else(|| format!("native backend does not support builtin `{}`", name))?;
                        match b {
                            Builtin::Print { newline } => {
                                if newline {
                                    self.emit_println(&mut a, base, st, sp, argc, ss)?;
                                } else {
                                    if argc != 1 { return Err("print() expects 1 argument".to_string()); }
                                    a.mov_imm64(A0, st[sp - 1].tag());
                                    a.load_base(A1, FP, ss(sp - 1));
                                    a.mov_imm64(A2, 0);
                                    let p = a.call(); a.patch_branch(p, self.l.print as i64 - base as i64);
                                }
                                a.store_base(FP, ss(sp - argc), RET);
                            }
                            Builtin::IoInput => {
                                if argc > 1 { return Err("input expects no argument or one prompt".to_string()); }
                                if argc == 1 {
                                    a.mov_imm64(A0, st[sp - 1].tag());
                                    a.load_base(A1, FP, ss(sp - 1));
                                    a.mov_imm64(A2, 0);
                                    let p = a.call();
                                    a.patch_branch(p, self.l.print as i64 - base as i64);
                                }
                                let p = a.call();
                                a.patch_branch(p, self.l.io_input as i64 - base as i64);
                                a.store_base(FP, ss(sp - argc), RET);
                            }
                            Builtin::IoArgs => {
                                if argc != 0 { return Err("args takes no arguments".to_string()); }
                                let p = a.call();
                                a.patch_branch(p, self.l.io_args as i64 - base as i64);
                                a.store_base(FP, ss(sp), RET);
                            }
                            Builtin::IoFlush => {
                                if argc != 0 { return Err("io::flush takes no arguments".to_string()); }
                                // 原生后端的 print 直接走 write 系统调用（无缓冲），flush 是空操作。
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp), RET);
                            }
                            Builtin::IoReadExact => {
                                if argc != 1 { return Err("io::read_exact expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.io_read_exact as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::FsExists => {
                                if argc != 1 { return Err("fs::exists expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.fs_exists as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::FsMkdir => {
                                if argc != 1 { return Err("fs::mkdir expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.fs_mkdir as i64 - base as i64);
                                a.clear_r(RET);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::FsRemove => {
                                if argc != 1 { return Err("fs::remove expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.fs_remove as i64 - base as i64);
                                a.clear_r(RET);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::FsReadFile | Builtin::FsReadBytes => {
                                if argc != 1 { return Err("fs::read expect 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.fs_read as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::FsWriteFile | Builtin::FsAppendFile => {
                                if argc != 2 { return Err("fs::write expects 2 arguments".to_string()); }
                                a.mov_imm64(A0, st[sp - 1].tag());
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.to_str as i64 - base as i64);
                                a.mov_rr(A1, RET);
                                a.load_base(A0, FP, ss(sp - 2));
                                a.mov_imm64(A2, if matches!(b, Builtin::FsAppendFile) { 1 } else { 0 });
                                let p = a.call();
                                a.patch_branch(p, self.l.fs_write as i64 - base as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::FsWriteBytes => {
                                if argc != 2 { return Err("fs::write_bytes expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                a.mov_imm64(A2, 0);
                                let p = a.call();
                                a.patch_branch(p, self.l.fs_write as i64 - base as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::FsListDir => {
                                if argc != 1 { return Err("fs::list_dir expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.fs_list_dir as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::TaskSpawn => {
                                if argc != 2 { return Err("task::spawn expects 2 arguments".to_string()); }
                                a.load_base(T0, FP, ss(sp - 2));
                                a.store_base(FP, ss(sp), T0);
                                a.load_base(T0, FP, ss(sp - 1));
                                a.store_base(FP, ss(sp + 1), T0);
                                let mut spawn_done_jumps = Vec::new();
                                for ti in 0..bc.funcs.len() {
                                    let fname = &bc.funcs[ti].name;
                                    if fname == "$init" || fname == "main" {
                                        continue;
                                    }
                                    let param_count = bc.funcs[ti].param_count as usize;
                                    if param_count > self.abi.reg_arg_count() {
                                        continue;
                                    }
                                    let name_id = self.rt.func_name_ids[ti];
                                    a.load_base(A0, FP, ss(sp));
                                    a.mov_imm64(A1, name_id as u64);
                                    let p = a.call();
                                    a.patch_branch(p, self.l.str_eq as i64 - base as i64);
                                    a.test_rr(RET, RET);
                                    let skip = a.jcc(Cond::Eq);
                                    a.mov_imm32(A0, ti as i32);
                                    a.load_base(A1, FP, ss(sp + 1));
                                    a.mov_imm32(A2, param_count as i32);
                                    let p = a.call();
                                    a.patch_branch(p, self.l.task_spawn_func as i64 - base as i64);
                                    a.store_base(FP, ss(sp - 2), RET);
                                    spawn_done_jumps.push(a.jmp());
                                    let skip_pos = a.pos();
                                    a.patch_branch(skip, skip_pos as i64);
                                }
                                let missing = a.jmp();
                                a.patch_branch(missing, self.l.panic_task_missing as i64 - base as i64);
                                let done_pos = a.pos();
                                for p in spawn_done_jumps {
                                    a.patch_branch(p, done_pos as i64);
                                }
                            }
                            Builtin::TaskJoin => {
                                if argc != 1 { return Err("task::join expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.task_join as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::TaskWaitAll => {
                                if argc != 0 { return Err("task::wait_all takes no arguments".to_string()); }
                                let p = a.call();
                                a.patch_branch(p, self.l.task_wait_all as i64 - base as i64);
                                a.store_base(FP, ss(sp), RET);
                            }
                            Builtin::TaskChan => {
                                if argc != 0 { return Err("task::chan takes no arguments".to_string()); }
                                let p = a.call();
                                a.patch_branch(p, self.l.task_chan as i64 - base as i64);
                                a.store_base(FP, ss(sp), RET);
                            }
                            Builtin::TaskSend => {
                                if argc != 2 { return Err("task::send expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.task_send as i64 - base as i64);
                                a.clear_r(RET);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::TaskRecv => {
                                if argc != 1 { return Err("task::recv expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.task_recv as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::IoExit => {
                                if argc > 1 { return Err("exit() expects no argument or one int".to_string()); }
                                if argc == 0 {
                                    a.clear_r(A0);
                                } else {
                                    a.load_base(A0, FP, ss(sp - 1));
                                }
                                self.abi.emit_exit(&mut a, base, &self.img, &self.rt);
                            }
                            Builtin::CorePanic => {
                                if argc != 1 { return Err("panic() expects 1 argument".to_string()); }
                                a.mov_imm64(A0, st[sp - 1].tag());
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.to_str as i64 - base as i64);
                                a.mov_rr(T7, RET);
                                lea_data(&mut a, base, &self.img, T0, self.rt.str_ptrs_off);
                                a.load_indexed(A0, T0, T7, 3);
                                lea_data(&mut a, base, &self.img, T0, self.rt.str_lens_off);
                                a.load_indexed(A1, T0, T7, 3);
                                let p = a.call();
                                a.patch_branch(p, self.l.panic_fn as i64 - base as i64);
                            }
                            Builtin::ToStr => {
                                if argc != 1 { return Err("str() expects 1 argument".to_string()); }
                                a.mov_imm64(A0, st[sp - 1].tag());
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call(); a.patch_branch(p, self.l.to_str as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::ToBool => {
                                if argc != 1 { return Err("bool() expects 1 argument".to_string()); }
                                match st[sp - 1] {
                                    Ty::I64 | Ty::Bool => {
                                        a.load_base(RET, FP, ss(sp - 1));
                                        a.test_rr(RET, RET);
                                        a.setcc(Cond::Ne, RET);
                                    }
                                    Ty::Str | Ty::Bytes | Ty::List | Ty::StrList | Ty::BytesList | Ty::JsonList | Ty::EmptyList => {
                                        a.load_base(A0, FP, ss(sp - 1));
                                        let label = match st[sp - 1] {
                                            Ty::Bytes => self.l.bytes_len,
                                            Ty::List | Ty::StrList | Ty::BytesList | Ty::JsonList | Ty::EmptyList => self.l.list_len,
                                            _ => self.l.str_len,
                                        };
                                        let p = a.call();
                                        a.patch_branch(p, label as i64 - base as i64);
                                        a.cmp_imm(RET, 0);
                                        a.setcc(Cond::Ne, RET);
                                    }
                                    Ty::Map | Ty::MapStr | Ty::EmptyMap => {
                                        a.load_base(A0, FP, ss(sp - 1));
                                        let p = a.call();
                                        a.patch_branch(p, self.l.map_len as i64 - base as i64);
                                        a.cmp_imm(RET, 0);
                                        a.setcc(Cond::Ne, RET);
                                    }
                                    Ty::Json => {
                                        a.load_base(A0, FP, ss(sp - 1));
                                        let p = a.call();
                                        a.patch_branch(p, self.l.json_len as i64 - base as i64);
                                        a.cmp_imm(RET, 0);
                                        a.setcc(Cond::Ne, RET);
                                    }
                                    Ty::Option | Ty::Result => {
                                        a.load_base(A0, FP, ss(sp - 1));
                                        let p = a.call();
                                        a.patch_branch(p, self.l.opt_tag as i64 - base as i64);
                                        a.cmp_imm(RET, 1);
                                        a.setcc(Cond::Eq, RET);
                                    }
                                    Ty::Unit | Ty::Unknown => a.clear_r(RET),
                                }
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::ToInt => {
                                if argc != 1 { return Err("int() expects 1 argument".to_string()); }
                                match st[sp - 1] {
                                    Ty::I64 | Ty::Bool => {
                                        a.load_base(RET, FP, ss(sp - 1));
                                    }
                                    Ty::Str | Ty::Bytes => {
                                        a.load_base(A0, FP, ss(sp - 1));
                                        let p = a.call();
                                        a.patch_branch(p, self.l.str_to_int as i64 - base as i64);
                                    }
                                    Ty::Json => {
                                        a.load_base(A0, FP, ss(sp - 1));
                                        let p = a.call();
                                        a.patch_branch(p, self.l.json_to_int as i64 - base as i64);
                                    }
                                    _ => return Err("int() expects int, bool, str or bytes".to_string()),
                                }
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::StrLen => {
                                if argc != 1 { return Err("len() expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let label = match st[sp - 1] {
                                    Ty::Bytes => self.l.bytes_len,
                                    Ty::List | Ty::StrList | Ty::BytesList | Ty::JsonList | Ty::EmptyList => self.l.list_len,
                                    Ty::Map | Ty::MapStr | Ty::EmptyMap => self.l.map_len,
                                    Ty::Json => self.l.json_len,
                                    _ => self.l.str_len,
                                };
                                let p = a.call();
                                a.patch_branch(p, label as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::StrStartsWith => {
                                if argc != 2 { return Err("starts_with expects 2 arguments".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 2, st[sp - 2]);
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.str_starts_with as i64 - base as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::StrEndsWith => {
                                if argc != 2 { return Err("ends_with expects 2 arguments".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 2, st[sp - 2]);
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.str_ends_with as i64 - base as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::StrContains => {
                                if argc != 2 { return Err("contains expects 2 arguments".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 2, st[sp - 2]);
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.str_find as i64 - base as i64);
                                a.cmp_imm(RET, 0);
                                a.setcc(Cond::Ge, RET);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::StrFind => {
                                if argc != 2 { return Err("find expects 2 arguments".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 2, st[sp - 2]);
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.str_find as i64 - base as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::StrTrim => {
                                if argc != 1 { return Err("trim expects 1 argument".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.str_trim as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::StrOrd => {
                                if argc != 1 { return Err("ord expects 1 argument".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.str_ord as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::StrChr => {
                                if argc != 1 { return Err("chr expects 1 argument".to_string()); }
                                coerce_json_int(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.str_chr as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::StrSlice => {
                                if argc != 3 { return Err("slice expects 3 arguments".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 3, st[sp - 3]);
                                coerce_json_int(&mut a, base, &self.l, &ss, sp - 2, st[sp - 2]);
                                coerce_json_int(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 3));
                                a.load_base(A1, FP, ss(sp - 2));
                                a.load_base(A2, FP, ss(sp - 1));
                                let p = a.call();
                                let target = if st[sp - 3] == Ty::Bytes { self.l.bytes_slice } else { self.l.str_slice };
                                a.patch_branch(p, target as i64 - base as i64);
                                a.store_base(FP, ss(sp - 3), RET);
                            }
                            Builtin::StrCase { upper } => {
                                if argc != 1 { return Err("upper/lower expects 1 argument".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 1));
                                a.mov_imm32(A1, if upper { 1 } else { 0 });
                                let p = a.call();
                                a.patch_branch(p, self.l.str_case as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::StrJoin => {
                                if argc != 2 { return Err("join expects 2 arguments".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.str_join as i64 - base as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::StrSplit => {
                                if argc != 2 { return Err("split expects 2 arguments".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 2, st[sp - 2]);
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.str_split as i64 - base as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::StrReplace => {
                                if argc != 3 { return Err("replace expects 3 arguments".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 3, st[sp - 3]);
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 2, st[sp - 2]);
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 3));
                                a.load_base(A1, FP, ss(sp - 2));
                                let p = a.call();
                                a.patch_branch(p, self.l.str_split as i64 - base as i64);
                                a.mov_rr(A0, RET);
                                a.load_base(A1, FP, ss(sp - 1));
                                let p2 = a.call();
                                a.patch_branch(p2, self.l.str_join as i64 - base as i64);
                                a.store_base(FP, ss(sp - 3), RET);
                            }
                            Builtin::StrChars => {
                                if argc != 1 { return Err("chars expects 1 argument".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.str_chars as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::BytesFromStr => {
                                if argc != 1 { return Err("bytes_of expects 1 argument".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.copy_str as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::BytesToStr => {
                                if argc != 1 { return Err("text_of expects 1 argument".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.bytes_to_str as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::BytesGet => {
                                if argc != 2 { return Err("bytes::get expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.bytes_get as i64 - base as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::BytesSet => {
                                if argc != 3 { return Err("bytes::set expects 3 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 3));
                                a.load_base(A1, FP, ss(sp - 2));
                                a.load_base(A2, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.bytes_set as i64 - base as i64);
                                a.store_base(FP, ss(sp - 3), RET);
                            }
                            Builtin::BytesPush => {
                                if argc != 2 { return Err("bytes::push expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.bytes_push as i64 - base as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::BytesSlice => {
                                if argc != 3 { return Err("bytes::slice expects 3 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 3));
                                a.load_base(A1, FP, ss(sp - 2));
                                a.load_base(A2, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.bytes_slice as i64 - base as i64);
                                a.store_base(FP, ss(sp - 3), RET);
                            }
                            Builtin::BytesConcat => {
                                if argc != 2 { return Err("concat expects 2 arguments".to_string()); }
                                if st[sp - 2] == Ty::Bytes {
                                    a.mov_imm64(A0, 2);
                                    a.load_base(A1, FP, ss(sp - 2));
                                    a.mov_imm64(A2, 2);
                                    a.load_base(A3, FP, ss(sp - 1));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.cat as i64 - base as i64);
                                } else {
                                    a.load_base(A0, FP, ss(sp - 2));
                                    a.load_base(A1, FP, ss(sp - 1));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.list_concat as i64 - base as i64);
                                }
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::ListPush => {
                                if argc != 2 { return Err("push expects 2 arguments".to_string()); }
                                if st[sp - 2] == Ty::Json {
                                    coerce_slot_json(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                    a.load_base(A0, FP, ss(sp - 2));
                                    a.load_base(A1, FP, ss(sp - 1));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.json_push as i64 - base as i64);
                                } else {
                                    if st[sp - 2] == Ty::Bytes {
                                        coerce_json_int(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                    }
                                    a.load_base(A0, FP, ss(sp - 2));
                                    a.load_base(A1, FP, ss(sp - 1));
                                    let p = a.call();
                                    let target = if st[sp - 2] == Ty::Bytes { self.l.bytes_push } else { self.l.list_push };
                                    a.patch_branch(p, target as i64 - base as i64);
                                }
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::ListPop => {
                                if argc != 1 { return Err("pop expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                let target = if st[sp - 1] == Ty::Json { self.l.json_pop } else { self.l.list_pop };
                                a.patch_branch(p, target as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::Has => {
                                if argc != 2 { return Err("has expects 2 arguments".to_string()); }
                                if st[sp - 2] == Ty::Json {
                                    coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                    a.load_base(A0, FP, ss(sp - 2));
                                    a.mov_imm64(A1, key_tag(st[sp - 1])?);
                                    a.load_base(A2, FP, ss(sp - 1));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.json_has as i64 - base as i64);
                                } else {
                                    a.load_base(A0, FP, ss(sp - 2));
                                    a.mov_imm64(A1, key_tag(st[sp - 1])?);
                                    a.load_base(A2, FP, ss(sp - 1));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.map_has as i64 - base as i64);
                                }
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::Get => {
                                if argc != 2 { return Err("get expects 2 arguments".to_string()); }
                                if st[sp - 2] == Ty::Bytes {
                                    coerce_json_int(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                    a.load_base(A0, FP, ss(sp - 2));
                                    a.load_base(A1, FP, ss(sp - 1));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.bytes_get as i64 - base as i64);
                                } else if st[sp - 2] == Ty::Json {
                                    if st[sp - 1] == Ty::Json {
                                        a.load_base(A0, FP, ss(sp - 2));
                                        a.load_base(A1, FP, ss(sp - 1));
                                        let p = a.call();
                                        a.patch_branch(p, self.l.json_index_dyn as i64 - base as i64);
                                    } else {
                                        a.load_base(A0, FP, ss(sp - 2));
                                        a.mov_imm64(A1, key_tag(st[sp - 1])?);
                                        a.load_base(A2, FP, ss(sp - 1));
                                        let p = a.call();
                                        a.patch_branch(p, self.l.json_index as i64 - base as i64);
                                    }
                                } else if matches!(st[sp - 2], Ty::Map | Ty::MapStr | Ty::EmptyMap) {
                                    a.load_base(A0, FP, ss(sp - 2));
                                    a.mov_imm64(A1, key_tag(st[sp - 1])?);
                                    a.load_base(A2, FP, ss(sp - 1));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.map_get as i64 - base as i64);
                                } else {
                                    coerce_json_int(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                    a.load_base(A0, FP, ss(sp - 2));
                                    a.load_base(A1, FP, ss(sp - 1));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.list_get as i64 - base as i64);
                                }
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::Set => {
                                if argc != 3 { return Err("set expects 3 arguments".to_string()); }
                                if st[sp - 3] == Ty::Bytes {
                                    a.load_base(A0, FP, ss(sp - 3));
                                    a.load_base(A1, FP, ss(sp - 2));
                                    a.load_base(A2, FP, ss(sp - 1));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.bytes_set as i64 - base as i64);
                                } else if st[sp - 3] == Ty::Json {
                                    a.mov_imm64(A0, st[sp - 1].tag());
                                    a.load_base(A1, FP, ss(sp - 1));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.json_convert as i64 - base as i64);
                                    a.store_base(FP, ss(sp), RET);
                                    if st[sp - 2] == Ty::Json {
                                        a.load_base(A0, FP, ss(sp - 3));
                                        a.load_base(A1, FP, ss(sp - 2));
                                        a.load_base(A2, FP, ss(sp));
                                        let p = a.call();
                                        a.patch_branch(p, self.l.json_set_dyn as i64 - base as i64);
                                    } else {
                                        coerce_json_str(&mut a, base, &self.l, &ss, sp - 2, st[sp - 2]);
                                        a.load_base(A0, FP, ss(sp - 3));
                                        a.mov_imm64(A1, key_tag(st[sp - 2])?);
                                        a.load_base(A2, FP, ss(sp - 2));
                                        a.load_base(A3, FP, ss(sp));
                                        let p = a.call();
                                        a.patch_branch(p, self.l.json_set as i64 - base as i64);
                                    }
                                } else if matches!(st[sp - 3], Ty::Map | Ty::MapStr | Ty::EmptyMap) {
                                    coerce_json_str(&mut a, base, &self.l, &ss, sp - 2, st[sp - 2]);
                                    a.load_base(A0, FP, ss(sp - 3));
                                    a.mov_imm64(A1, key_tag(st[sp - 2])?);
                                    a.load_base(A2, FP, ss(sp - 2));
                                    a.load_base(A3, FP, ss(sp - 1));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.map_set as i64 - base as i64);
                                } else {
                                    a.load_base(A0, FP, ss(sp - 3));
                                    a.load_base(A1, FP, ss(sp - 2));
                                    a.load_base(A2, FP, ss(sp - 1));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.list_set as i64 - base as i64);
                                }
                                a.clear_r(RET);
                                a.store_base(FP, ss(sp - 3), RET);
                            }
                            Builtin::Keys => {
                                if argc != 1 { return Err("keys expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                let target = if st[sp - 1] == Ty::Json { self.l.json_keys } else { self.l.map_keys };
                                a.patch_branch(p, target as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::Del => {
                                if argc != 2 { return Err("del expects 2 arguments".to_string()); }
                                coerce_json_str(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                                a.load_base(A0, FP, ss(sp - 2));
                                a.mov_imm64(A1, key_tag(st[sp - 1])?);
                                a.load_base(A2, FP, ss(sp - 1));
                                let p = a.call();
                                let target = if st[sp - 2] == Ty::Json { self.l.json_del } else { self.l.map_del };
                                a.patch_branch(p, target as i64 - base as i64);
                                a.clear_r(RET);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::JsonParse => {
                                if argc != 1 { return Err("json::parse expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.json_parse as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::JsonStringify => {
                                if argc != 1 { return Err("json::stringify expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.json_stringify as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::NowMs => {
                                if argc != 0 { return Err("time::now_ms takes no arguments".to_string()); }
                                let p = a.call();
                                a.patch_branch(p, self.l.now_ms as i64 - base as i64);
                                a.store_base(FP, ss(sp), RET);
                            }
                            Builtin::NowSec => {
                                if argc != 0 { return Err("time::now_sec takes no arguments".to_string()); }
                                let p = a.call();
                                a.patch_branch(p, self.l.now_sec as i64 - base as i64);
                                a.store_base(FP, ss(sp), RET);
                            }
                            Builtin::SleepMs => {
                                if argc != 1 { return Err("time::sleep_ms expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.sleep_ms as i64 - base as i64);
                                a.clear_r(RET);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::FormatUtc => {
                                if argc != 1 { return Err("time::format_utc expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.format_utc as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::Cwd => {
                                if argc != 0 { return Err("env::cwd takes no arguments".to_string()); }
                                let p = a.call();
                                a.patch_branch(p, self.l.cwd as i64 - base as i64);
                                a.store_base(FP, ss(sp), RET);
                            }
                            Builtin::EnvGet => {
                                if argc != 1 { return Err("env::get expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.env_get as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::EnvSet => {
                                if argc != 2 { return Err("env::set expects 2 arguments".to_string()); }
                                a.mov_imm64(A0, st[sp - 1].tag());
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.to_str as i64 - base as i64);
                                a.mov_rr(A1, RET);
                                a.load_base(A0, FP, ss(sp - 2));
                                let p = a.call();
                                a.patch_branch(p, self.l.env_set as i64 - base as i64);
                                a.clear_r(RET);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::EnvAll => {
                                if argc != 0 { return Err("env::all takes no arguments".to_string()); }
                                let p = a.call();
                                a.patch_branch(p, self.l.env_all as i64 - base as i64);
                                a.store_base(FP, ss(sp), RET);
                            }
                            Builtin::FnV1a => {
                                if argc != 1 { return Err("hash::fnv1a expects 1 argument".to_string()); }
                                a.mov_imm64(A0, st[sp - 1].tag());
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.to_str as i64 - base as i64);
                                a.mov_rr(A0, RET);
                                let p = a.call();
                                a.patch_branch(p, self.l.fnv1a as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::Sha256 => {
                                if argc != 1 { return Err("hash::sha256 expects 1 argument".to_string()); }
                                a.mov_imm64(A0, st[sp - 1].tag());
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.to_str as i64 - base as i64);
                                a.mov_rr(A0, RET);
                                let p = a.call();
                                a.patch_branch(p, self.l.sha256 as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::HexEncode => {
                                if argc != 1 { return Err("encoding::hex_encode expects 1 argument".to_string()); }
                                a.mov_imm64(A0, st[sp - 1].tag());
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.to_str as i64 - base as i64);
                                a.mov_rr(A0, RET);
                                let p = a.call();
                                a.patch_branch(p, self.l.hex_encode as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::HexDecode => {
                                if argc != 1 { return Err("encoding::hex_decode expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.hex_decode as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::Base64Encode => {
                                if argc != 1 { return Err("encoding::base64_encode expects 1 argument".to_string()); }
                                a.mov_imm64(A0, st[sp - 1].tag());
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.to_str as i64 - base as i64);
                                a.mov_rr(A0, RET);
                                let p = a.call();
                                a.patch_branch(p, self.l.base64_encode as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::Base64Decode => {
                                if argc != 1 { return Err("encoding::base64_decode expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.base64_decode as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::RandInt => {
                                if argc != 2 { return Err("rand::int expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.rand_int as i64 - base as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::RandBytes => {
                                if argc != 1 { return Err("rand::bytes expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.rand_bytes as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::RandShuffle => {
                                if argc != 1 { return Err("rand::shuffle expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.rand_shuffle as i64 - base as i64);
                                a.clear_r(RET);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::RandPick => {
                                if argc != 1 { return Err("rand::pick expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.rand_pick as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::TestingSeed => {
                                if argc != 1 { return Err("testing::seed expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.testing_seed as i64 - base as i64);
                                a.clear_r(RET);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::TestingArenaUsed => {
                                if argc != 0 { return Err("testing::arena_used takes no arguments".to_string()); }
                                let p = a.call();
                                a.patch_branch(p, self.l.arena_used as i64 - base as i64);
                                a.store_base(FP, ss(sp), RET);
                            }
                            Builtin::OptionSome | Builtin::ResultOk => {
                                if argc != 1 { return Err("some/ok expects 1 argument".to_string()); }
                                a.load_base(A1, FP, ss(sp - 1));
                                a.mov_imm64(A0, 1);
                                let p = a.call();
                                a.patch_branch(p, self.l.opt_make as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::OptionNone => {
                                if argc != 0 { return Err("none expects no arguments".to_string()); }
                                a.mov_imm64(A0, 0);
                                a.mov_imm64(A1, 0);
                                let p = a.call();
                                a.patch_branch(p, self.l.opt_make as i64 - base as i64);
                                a.store_base(FP, ss(sp), RET);
                            }
                            Builtin::ResultErr => {
                                if argc != 1 { return Err("err expects 1 argument".to_string()); }
                                a.load_base(A1, FP, ss(sp - 1));
                                a.mov_imm64(A0, 0);
                                let p = a.call();
                                a.patch_branch(p, self.l.opt_make as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::OptionIsSome | Builtin::ResultIsOk => {
                                if argc != 1 { return Err("option/result predicate expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.opt_tag as i64 - base as i64);
                                a.cmp_imm(RET, 1);
                                a.setcc(Cond::Eq, RET);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::OptionIsNone | Builtin::ResultIsErr => {
                                if argc != 1 { return Err("option/result predicate expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.opt_tag as i64 - base as i64);
                                a.cmp_imm(RET, 0);
                                a.setcc(Cond::Eq, RET);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::OptionUnwrap | Builtin::ResultUnwrap => {
                                if argc != 1 { return Err("unwrap expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.opt_tag as i64 - base as i64);
                                a.cmp_imm(RET, 1);
                                let fail = a.jcc(Cond::Ne);
                                a.patch_branch(fail, self.l.panic_invalid as i64 - base as i64);
                                a.load_base(A0, FP, ss(sp - 1));
                                let p2 = a.call();
                                a.patch_branch(p2, self.l.opt_value as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::ResultUnwrapErr => {
                                if argc != 1 { return Err("unwrap_err expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.opt_tag as i64 - base as i64);
                                a.cmp_imm(RET, 0);
                                let fail = a.jcc(Cond::Ne);
                                a.patch_branch(fail, self.l.panic_invalid as i64 - base as i64);
                                a.load_base(A0, FP, ss(sp - 1));
                                let p2 = a.call();
                                a.patch_branch(p2, self.l.opt_value as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::OptionUnwrapOr | Builtin::ResultUnwrapOr => {
                                if argc != 2 { return Err("unwrap_or expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                let p = a.call();
                                a.patch_branch(p, self.l.opt_tag as i64 - base as i64);
                                a.cmp_imm(RET, 1);
                                let not_some = a.jcc(Cond::Ne);
                                a.load_base(A0, FP, ss(sp - 2));
                                let p2 = a.call();
                                a.patch_branch(p2, self.l.opt_value as i64 - base as i64);
                                let done = a.jmp();
                                let l_default = a.pos();
                                a.patch_branch(not_some, l_default as i64);
                                a.load_base(RET, FP, ss(sp - 1));
                                let l_done = a.pos();
                                a.patch_branch(done, l_done as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::MmioRead32 => {
                                if argc != 1 { return Err("mmio::read32 expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                a.load_u32(RET, A0, 0);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::MmioRead16 => {
                                if argc != 1 { return Err("mmio::read16 expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                a.load_u16(RET, A0, 0);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::MmioRead8 => {
                                if argc != 1 { return Err("mmio::read8 expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                a.load_u8(RET, A0, 0);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::MmioWrite32 => {
                                if argc != 2 { return Err("mmio::write32 expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                a.store_u32(A0, 0, A1);
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::MmioRead64 => {
                                if argc != 1 { return Err("mmio::read64 expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                a.load_base(RET, A0, 0);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::MmioWrite64 => {
                                if argc != 2 { return Err("mmio::write64 expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                a.store_base(A0, 0, A1);
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::PtrRead32 => {
                                if argc != 1 { return Err("ptr_read_u32 expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                a.load_u32(RET, A0, 0);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::PtrRead16 => {
                                if argc != 1 { return Err("ptr_read_u16 expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                a.load_u16(RET, A0, 0);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::PtrRead8 => {
                                if argc != 1 { return Err("ptr_read_u8 expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                a.load_u8(RET, A0, 0);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::PtrRead64 => {
                                if argc != 1 { return Err("ptr_read_u64 expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                a.load_base(RET, A0, 0);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::PtrWrite32 => {
                                if argc != 2 { return Err("ptr_write_u32 expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                a.store_u32(A0, 0, A1);
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::PtrWrite16 => {
                                if argc != 2 { return Err("ptr_write_u16 expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                a.store_u16(A0, 0, A1);
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::PtrWrite8 => {
                                if argc != 2 { return Err("ptr_write_u8 expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                a.store_u8(A0, 0, A1);
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::PtrWrite64 => {
                                if argc != 2 { return Err("ptr_write_u64 expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                a.store_base(A0, 0, A1);
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::MmioBarrier => {
                                if argc != 0 { return Err("mmio::barrier takes no arguments".to_string()); }                                a.memory_barrier();
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp), RET);
                            }
                            Builtin::MmioWrite16 => {
                                if argc != 2 { return Err("mmio::write16 expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                a.store_u16(A0, 0, A1);
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::MmioWrite8 => {
                                if argc != 2 { return Err("mmio::write8 expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                a.store_u8(A0, 0, A1);
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::Abs => {
                                if argc != 1 { return Err("abs expects 1 argument".to_string()); }
                                a.load_base(RET, FP, ss(sp - 1));
                                a.test_rr(RET, RET);
                                let skip = a.jcc(Cond::Ge);
                                let p_neg = a.neg_checked(RET);
                                a.patch_branch(p_neg, self.l.panic_overflow as i64 - base as i64);
                                let here = a.pos();
                                a.patch_branch(skip, here as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::Min => {
                                if argc != 2 { return Err("min expects 2 arguments".to_string()); }
                                a.load_base(RET, FP, ss(sp - 2));
                                a.load_base(A0, FP, ss(sp - 1));
                                a.cmp_rr(RET, A0);
                                let skip = a.jcc(Cond::Lt);
                                a.mov_rr(RET, A0);
                                let here = a.pos();
                                a.patch_branch(skip, here as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::Max => {
                                if argc != 2 { return Err("max expects 2 arguments".to_string()); }
                                a.load_base(RET, FP, ss(sp - 2));
                                a.load_base(A0, FP, ss(sp - 1));
                                a.cmp_rr(RET, A0);
                                let skip = a.jcc(Cond::Gt);
                                a.mov_rr(RET, A0);
                                let here = a.pos();
                                a.patch_branch(skip, here as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::Clamp => {
                                if argc != 3 { return Err("clamp expects 3 arguments".to_string()); }
                                a.load_base(RET, FP, ss(sp - 3));
                                a.load_base(A0, FP, ss(sp - 2));
                                a.cmp_rr(RET, A0);
                                let skip_lo = a.jcc(Cond::Ge);
                                a.mov_rr(RET, A0);
                                let after_lo = a.pos();
                                a.patch_branch(skip_lo, after_lo as i64);
                                a.load_base(A1, FP, ss(sp - 1));
                                a.cmp_rr(RET, A1);
                                let skip_hi = a.jcc(Cond::Le);
                                a.mov_rr(RET, A1);
                                let after_hi = a.pos();
                                a.patch_branch(skip_hi, after_hi as i64);
                                a.store_base(FP, ss(sp - 3), RET);
                            }
                            Builtin::Gcd => {
                                if argc != 2 { return Err("gcd expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                a.test_rr(A0, A0);
                                let skip_a = a.jcc(Cond::Ge);
                                let p_a = a.neg_checked(A0);
                                a.patch_branch(p_a, self.l.panic_overflow as i64 - base as i64);
                                let after_a = a.pos();
                                a.patch_branch(skip_a, after_a as i64);
                                a.test_rr(A1, A1);
                                let skip_b = a.jcc(Cond::Ge);
                                let p_b = a.neg_checked(A1);
                                a.patch_branch(p_b, self.l.panic_overflow as i64 - base as i64);
                                let after_b = a.pos();
                                a.patch_branch(skip_b, after_b as i64);
                                let loop_pos = a.pos();
                                a.test_rr(A1, A1);
                                let done = a.jcc(Cond::Eq);
                                a.div_s(A0, A1, T0, T1);
                                a.mov_rr(A0, A1);
                                a.mov_rr(A1, T1);
                                let back = a.jmp();
                                a.patch_branch(back, loop_pos as i64);
                                let after = a.pos();
                                a.patch_branch(done, after as i64);
                                a.store_base(FP, ss(sp - 2), A0);
                            }
                            Builtin::Pow => {
                                if argc != 2 { return Err("pow expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                a.test_rr(A1, A1);
                                let neg = a.jcc(Cond::Lt);
                                a.patch_branch(neg, self.l.panic_overflow as i64 - base as i64);
                                a.mov_imm64(RET, 1);
                                let loop_pos = a.pos();
                                a.test_rr(A1, A1);
                                let done = a.jcc(Cond::Eq);
                                a.mov_imm32(T2, 2);
                                a.div_s(A1, T2, T0, T1);
                                a.mov_rr(A1, T0);
                                a.test_rr(T1, T1);
                                let skip_mul = a.jcc(Cond::Eq);
                                let p_mul = a.imul_checked(RET, A0);
                                a.patch_branch(p_mul, self.l.panic_overflow as i64 - base as i64);
                                let after_mul = a.pos();
                                a.patch_branch(skip_mul, after_mul as i64);
                                a.test_rr(A1, A1);
                                let done2 = a.jcc(Cond::Eq);
                                let p_sq = a.imul_checked(A0, A0);
                                a.patch_branch(p_sq, self.l.panic_overflow as i64 - base as i64);
                                let back = a.jmp();
                                a.patch_branch(back, loop_pos as i64);
                                let after = a.pos();
                                a.patch_branch(done, after as i64);
                                a.patch_branch(done2, after as i64);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::Sqrt => {
                                if argc != 1 { return Err("sqrt expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                a.test_rr(A0, A0);
                                let neg = a.jcc(Cond::Lt);
                                a.patch_branch(neg, self.l.panic_overflow as i64 - base as i64);
                                a.clear_r(T3);
                                a.mov_imm64(T4, 3_037_000_499);
                                let loop_pos = a.pos();
                                a.cmp_rr(T3, T4);
                                let done = a.jcc(Cond::Uge);
                                a.mov_rr(T5, T3);
                                a.add_rr(T5, T4);
                                a.mov_imm32(T8, 1);
                                a.add_rr(T5, T8);
                                a.mov_imm32(T8, 2);
                                a.div_s(T5, T8, T6, T7);
                                a.mov_rr(T5, T6);
                                a.mov_rr(T7, T5);
                                let p_sq = a.imul_checked(T7, T5);
                                a.patch_branch(p_sq, self.l.panic_overflow as i64 - base as i64);
                                a.cmp_rr(T7, A0);
                                let greater = a.jcc(Cond::Gt);
                                a.mov_rr(T3, T5);
                                let back_lo = a.jmp();
                                a.patch_branch(back_lo, loop_pos as i64);
                                let after_greater = a.pos();
                                a.patch_branch(greater, after_greater as i64);
                                a.mov_rr(T4, T5);
                                a.mov_imm32(T8, 1);
                                a.sub_rr(T4, T8);
                                let back_hi = a.jmp();
                                a.patch_branch(back_hi, loop_pos as i64);
                                let after = a.pos();
                                a.patch_branch(done, after as i64);
                                a.store_base(FP, ss(sp - 1), T3);
                            }
                            Builtin::AssertThat => {
                                if argc != 1 { return Err("assert::that expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                a.test_rr(A0, A0);
                                let fail = a.jcc(Cond::Eq);
                                a.patch_branch(fail, self.l.panic_assert as i64 - base as i64);
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::AssertEq => {
                                if argc != 2 { return Err("assert::eq expects 2 arguments".to_string()); }
                                let left_ty = st[sp - 2];
                                let right_ty = st[sp - 1];
                                if matches!((left_ty, right_ty), (Ty::Str, Ty::Str) | (Ty::Bytes, Ty::Bytes)) {
                                    a.load_base(A0, FP, ss(sp - 2));
                                    a.load_base(A1, FP, ss(sp - 1));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.str_cmp as i64 - base as i64);
                                    a.cmp_imm(RET, 0);
                                    let fail = a.jcc(Cond::Ne);
                                    a.patch_branch(fail, self.l.panic_assert as i64 - base as i64);
                                } else if !(left_ty == Ty::Unit && right_ty == Ty::Unit) {
                                    a.load_base(RET, FP, ss(sp - 2));
                                    a.load_base(A0, FP, ss(sp - 1));
                                    a.cmp_rr(RET, A0);
                                    let fail = a.jcc(Cond::Ne);
                                    a.patch_branch(fail, self.l.panic_assert as i64 - base as i64);
                                }
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                            Builtin::AssertFail => {
                                if argc != 1 { return Err("assert::fail expects 1 argument".to_string()); }
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp - 1), RET);
                                let p = a.jmp();
                                a.patch_branch(p, self.l.panic_assert as i64 - base as i64);
                            }
                            Builtin::TypeOf => {
                                if argc != 1 { return Err("type_of expects 1 argument".to_string()); }
                                let id = match st[sp - 1] {
                                    Ty::I64 => 5,
                                    Ty::Bool => 6,
                                    Ty::Str => 7,
                                    Ty::Bytes => 8,
                                    Ty::List | Ty::StrList | Ty::BytesList | Ty::JsonList | Ty::EmptyList => 9,
                                    Ty::Option => 10,
                                    Ty::Result => 11,
                                    Ty::Map | Ty::MapStr | Ty::EmptyMap => 12,
                                    Ty::Json => STR_JSON as u64,
                                    Ty::Unit => 2,
                                    Ty::Unknown => 0,
                                };
                                a.mov_imm64(RET, id);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::Clone => {
                                if argc != 1 { return Err("clone expects 1 argument".to_string()); }
                                match st[sp - 1] {
                                    Ty::I64 | Ty::Bool | Ty::Unit => {}
                                    _ => {
                                        a.load_base(A0, FP, ss(sp - 1));
                                        let p = a.call();
                                        a.patch_branch(p, self.l.copy_str as i64 - base as i64);
                                        a.store_base(FP, ss(sp - 1), RET);
                                    }
                                }
                            }
                            Builtin::NullPtr => {
                                if argc != 0 { return Err("null_ptr takes no arguments".to_string()); }
                                a.mov_imm64(RET, 0);
                                a.store_base(FP, ss(sp), RET);
                            }
                            Builtin::CStr => {
                                if argc != 1 { return Err("cstr expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call();
                                a.patch_branch(p, self.l.cstr as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::Malloc => {
                                if argc != 1 { return Err("malloc expects 1 argument".to_string()); }
                                let arg_regs = self.abi.arg_regs();
                                a.load_base(arg_regs[0], FP, ss(sp - 1));
                                let slot_off = self.img.add_extern_slot("malloc")?;
                                let from = self.img.text_rva(base);
                                let target = self.img.data_rva(slot_off);
                                let p = a.call_indirect_data(target, from);
                                a.patch_indirect_data(p, target, from);
                                a.extern_return();
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::Free => {
                                if argc != 1 { return Err("free expects 1 argument".to_string()); }
                                let arg_regs = self.abi.arg_regs();
                                a.load_base(arg_regs[0], FP, ss(sp - 1));
                                let slot_off = self.img.add_extern_slot("free")?;
                                let from = self.img.text_rva(base);
                                let target = self.img.data_rva(slot_off);
                                let p = a.call_indirect_data(target, from);
                                a.patch_indirect_data(p, target, from);
                                a.mov_imm64(RET, 0);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::ToIntWidth { lo, hi } => {
                                if argc != 1 { return Err("fixed-width integer conversion expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                a.mov_imm64(T0, lo as u64);
                                a.cmp_rr(A0, T0);
                                let p_lo = a.jcc(Cond::Lt);
                                a.mov_imm64(T0, hi as u64);
                                a.cmp_rr(A0, T0);
                                let p_hi = a.jcc(Cond::Gt);
                                a.store_base(FP, ss(sp - 1), A0);
                                a.patch_branch(p_lo, self.l.panic_overflow as i64 - base as i64);
                                a.patch_branch(p_hi, self.l.panic_overflow as i64 - base as i64);
                            }
                        }
                    }
                }
                OP_TRY => {
                    let pair = st[sp - 1];
                    if pair != Ty::Option && pair != Ty::Result {
                        return Err("`?` requires an option or result at code generation".to_string());
                    }
                    if ft.ret_type != pair {
                        return Err(format!(
                            "native backend: `?` returns `{}` but function returns `{}`",
                            pair.name(), ft.ret_type.name()));
                    }
                    a.load_base(A0, FP, ss(sp - 1));
                    let p_tag = a.call();
                    a.patch_branch(p_tag, self.l.opt_tag as i64 - base as i64);
                    a.cmp_imm(RET, 1);
                    let p_fail = a.jcc(Cond::Ne);
                    a.load_base(A0, FP, ss(sp - 1));
                    let p_value = a.call();
                    a.patch_branch(p_value, self.l.opt_value as i64 - base as i64);
                    a.store_base(FP, ss(sp - 1), RET);
                    let p_done = a.jmp();
                    let fail_pos = a.pos();
                    a.patch_branch(p_fail, fail_pos as i64);
                    a.load_base(RET, FP, ss(sp - 1));
                    let p_leave = a.call();
                    a.patch_branch(p_leave, self.l.leave as i64 - base as i64);
                    a.leave_frame(frame_size);
                    a.ret();
                    let done_pos = a.pos();
                    a.patch_branch(p_done, done_pos as i64);
                }
                OP_MAKE_FUNC => {
                    let n = ins.c as usize;
                    let name_id = self.rt.const_str_ids[ins.b as usize]
                        .ok_or_else(|| "MAKE_FUNC function name is not a string constant".to_string())?;
                    a.mov_rr(A0, SP);
                    a.clear_r(A1);
                    let p = a.call();
                    a.patch_branch(p, self.l.str_new as i64 - base as i64);
                    a.store_base(FP, ss(sp), RET);
                    a.mov_imm64(A0, Ty::Str.tag());
                    a.mov_imm64(A1, name_id as u64);
                    let p = a.call();
                    a.patch_branch(p, self.l.json_convert as i64 - base as i64);
                    a.mov_rr(A1, RET);
                    a.load_base(A0, FP, ss(sp));
                    let p = a.call();
                    a.patch_branch(p, self.l.list_push as i64 - base as i64);
                    for i in 0..n {
                        let ty = st[sp - n + i];
                        a.mov_imm64(A0, ty.tag());
                        a.load_base(A1, FP, ss(sp - n + i));
                        let p = a.call();
                        a.patch_branch(p, self.l.json_convert as i64 - base as i64);
                        a.mov_rr(A1, RET);
                        a.load_base(A0, FP, ss(sp));
                        let p = a.call();
                        a.patch_branch(p, self.l.list_push as i64 - base as i64);
                    }
                    a.mov_imm32(A0, 4);
                    a.load_base(A1, FP, ss(sp));
                    let p = a.call();
                    a.patch_branch(p, self.l.json_make as i64 - base as i64);
                    a.store_base(FP, ss(sp - n), RET);
                }
                OP_CALL_VALUE => {
                    let argc = ins.c as usize;
                    let callee_slot = sp - argc - 1;
                    // 取函数名（json 字符串）存入临时槽 ss(sp)
                    a.load_base(A0, FP, ss(callee_slot));
                    a.mov_imm64(A1, 0);
                    a.clear_r(A2);
                    let p = a.call();
                    a.patch_branch(p, self.l.json_index as i64 - base as i64);
                    a.store_base(FP, ss(sp), RET);
                    let arg_regs = self.abi.arg_regs();
                    let mut done_patches: Vec<usize> = Vec::new();
                    for ti in 0..bc.funcs.len() {
                        let name_id = match self.rt.const_str_ids[bc.funcs[ti].name_const_idx as usize] {
                            Some(id) => id,
                            None => continue,
                        };
                        a.mov_imm64(A0, Ty::Str.tag());
                        a.mov_imm64(A1, name_id as u64);
                        let p = a.call();
                        a.patch_branch(p, self.l.json_convert as i64 - base as i64);
                        a.mov_rr(A1, RET);
                        a.load_base(A0, FP, ss(sp));
                        let p = a.call();
                        a.patch_branch(p, self.l.json_eq as i64 - base as i64);
                        a.cmp_imm(RET, 0);
                        let no_match = a.jcc(Cond::Eq);
                        let wants: Vec<Ty> = self.func_param_types.get(ti).cloned().unwrap_or_default();
                        for i in 0..argc {
                            let ty = st[sp - argc + i];
                            let want = wants.get(i).copied().unwrap_or(Ty::Json);
                            if want == Ty::Json && ty != Ty::Json {
                                a.mov_imm64(A0, ty.tag());
                                a.load_base(A1, FP, ss(sp - argc + i));
                                let p = a.call();
                                a.patch_branch(p, self.l.json_convert as i64 - base as i64);
                                a.store_base(FP, ss(sp - argc + i), RET);
                            }
                        }
                        for i in 0..argc {
                            a.load_base(arg_regs[i], FP, ss(sp - argc + i));
                        }
                        let pc = bc.funcs[ti].param_count as usize;
                        if pc > argc {
                            for k in 0..(pc - argc) {
                                if argc + k >= 6 { break; }
                                a.load_base(A0, FP, ss(callee_slot));
                                a.mov_imm64(A1, 0);
                                a.mov_imm64(A2, (k + 1) as u64);
                                let p = a.call();
                                a.patch_branch(p, self.l.json_index as i64 - base as i64);
                                a.mov_rr(arg_regs[argc + k], RET);
                            }
                        }
                        let callp = a.call();
                        self.call_fixups.push((base + callp, ti));
                        a.store_base(FP, ss(callee_slot), RET);
                        let j = a.jmp();
                        done_patches.push(j);
                        let after = a.pos();
                        a.patch_branch(no_match, after as i64);
                    }
                    // 没有匹配的函数 → panic
                    let p = a.call();
                    a.patch_branch(p, self.l.panic_invalid as i64 - base as i64);
                    let done = a.pos();
                    for j in done_patches {
                        a.patch_branch(j, done as i64);
                    }
                }
                OP_RET => {
                    if st[sp - 1] != ft.ret_type {
                        if ft.ret_type == Ty::Json {
                            // 动态值：静态类型不同的返回值先装箱成 json。
                            coerce_slot_json(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                        } else {
                            return Err("native backend return value type does not match static analysis".to_string());
                        }
                    }
                    if fi < self.fn_slot_str.len() && self.fn_slot_str[fi] {
                        // 直接写入调用者预留的返回值槽（promote_str 复制到 mark 并弹栈）。
                        a.load_base(A0, FP, ss(sp - 1));
                        let p = a.call();
                        a.patch_branch(p, self.l.promote_str as i64 - base as i64);
                        a.store_base(FP, ss(sp - 1), RET);
                    }
                    a.load_base(RET, FP, ss(sp - 1));
                    let p = a.call(); a.patch_branch(p, self.l.leave as i64 - base as i64);
                    a.leave_frame(frame_size);
                    a.ret();
                }
                OP_MAKE_LIST => {
                    let n = ins.c as usize;
                    let _static_id = self.rt.list_ids[self.list_cursor];
                    self.list_cursor += 1;
                    let dynamic = n > 0
                        && !(st[sp - n..sp].iter().all(|t| *t == st[sp - n])
                            && matches!(st[sp - n], Ty::I64 | Ty::Str | Ty::Bytes));
                    // 列表字面量每次求值都要生成独立实例，不能用静态共享表项。
                    a.mov_rr(A0, SP);
                    a.clear_r(A1);
                    let p = a.call();
                    a.patch_branch(p, self.l.str_new as i64 - base as i64);
                    a.store_base(FP, ss(sp), RET);
                    if dynamic {
                        for i in 0..n {
                            let ty = st[sp - n + i];
                            a.mov_imm64(A0, ty.tag());
                            a.load_base(A1, FP, ss(sp - n + i));
                            let p = a.call();
                            a.patch_branch(p, self.l.json_convert as i64 - base as i64);
                            a.mov_rr(A1, RET);
                            a.load_base(A0, FP, ss(sp));
                            let p = a.call();
                            a.patch_branch(p, self.l.list_push as i64 - base as i64);
                        }
                        a.mov_imm32(A0, 4);
                        a.load_base(A1, FP, ss(sp));
                        let p = a.call();
                        a.patch_branch(p, self.l.json_make as i64 - base as i64);
                    } else if n > 0 {
                        for i in 0..n {
                            a.load_base(A0, FP, ss(sp));
                            a.load_base(A1, FP, ss(sp - n + i));
                            let p = a.call();
                            a.patch_branch(p, self.l.list_push as i64 - base as i64);
                        }
                        a.load_base(RET, FP, ss(sp));
                    }
                    a.store_base(FP, ss(sp - n), RET);
                }
                OP_MAKE_MAP => {
                    let n = ins.c as usize;
                    let dynamic = n > 0
                        && !(st[sp - 2 * n + 1..sp].iter().step_by(2).all(|t| *t == st[sp - 2 * n + 1])
                            && matches!(st[sp - 2 * n + 1], Ty::I64 | Ty::Str));
                    if dynamic {
                        a.mov_imm64(A0, n as u64);
                        let p = a.call();
                        a.patch_branch(p, self.l.map_new as i64 - base as i64);
                        a.store_base(FP, ss(sp), RET);
                        for i in 0..n {
                            let kidx = sp - 2 * n + 2 * i;
                            let vidx = kidx + 1;
                            match st[kidx] {
                                Ty::Str => {}
                                Ty::I64 => {
                                    a.load_base(A0, FP, ss(kidx));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.i64_to_str as i64 - base as i64);
                                    a.store_base(FP, ss(kidx), RET);
                                }
                                Ty::Bool => {
                                    a.mov_imm32(A0, 1);
                                    a.load_base(A1, FP, ss(kidx));
                                    let p = a.call();
                                    a.patch_branch(p, self.l.to_str as i64 - base as i64);
                                    a.store_base(FP, ss(kidx), RET);
                                }
                                _ => return Err("native AOT backend JSON object key type is unsupported".to_string()),
                            }
                            a.mov_imm64(A0, st[vidx].tag());
                            a.load_base(A1, FP, ss(vidx));
                            let p = a.call();
                            a.patch_branch(p, self.l.json_convert as i64 - base as i64);
                            a.store_base(FP, ss(vidx), RET);
                            a.load_base(A0, FP, ss(sp));
                            a.mov_imm32(A1, 1);
                            a.load_base(A2, FP, ss(kidx));
                            a.load_base(A3, FP, ss(vidx));
                            let p = a.call();
                            a.patch_branch(p, self.l.map_set as i64 - base as i64);
                        }
                        a.mov_imm32(A0, 5);
                        a.load_base(A1, FP, ss(sp));
                        let p = a.call();
                        a.patch_branch(p, self.l.json_make as i64 - base as i64);
                    } else {
                        a.mov_imm64(A0, n as u64);
                        let p = a.call();
                        a.patch_branch(p, self.l.map_new as i64 - base as i64);
                        a.store_base(FP, ss(sp), RET);
                        for i in 0..n {
                            let idx = sp - 2 * n + 2 * i;
                            a.load_base(A0, FP, ss(sp));
                            a.mov_imm64(A1, key_tag(st[idx])?);
                            a.load_base(A2, FP, ss(idx));
                            a.load_base(A3, FP, ss(idx + 1));
                            let p = a.call();
                            a.patch_branch(p, self.l.map_set as i64 - base as i64);
                        }
                        a.load_base(RET, FP, ss(sp));
                    }
                    a.store_base(FP, ss(sp - 2 * n), RET);
                }
                OP_RANGE => {
                    a.load_base(A0, FP, ss(sp - 2));
                    a.load_base(A1, FP, ss(sp - 1));
                    let p = a.call();
                    a.patch_branch(p, self.l.range_make as i64 - base as i64);
                    a.store_base(FP, ss(sp - 2), RET);
                }
                OP_INDEX => {
                    if matches!(st[sp - 2], Ty::Map | Ty::MapStr | Ty::EmptyMap) {
                        a.load_base(A0, FP, ss(sp - 2));
                        a.mov_imm64(A1, key_tag(st[sp - 1])?);
                        a.load_base(A2, FP, ss(sp - 1));
                        let p = a.call();
                        a.patch_branch(p, self.l.map_get as i64 - base as i64);
                        a.store_base(FP, ss(sp - 2), RET);
                    } else if st[sp - 2] == Ty::Json {
                        if st[sp - 1] == Ty::Json {
                            a.load_base(A0, FP, ss(sp - 2));
                            a.load_base(A1, FP, ss(sp - 1));
                            let p = a.call();
                            a.patch_branch(p, self.l.json_index_dyn as i64 - base as i64);
                        } else {
                            a.load_base(A0, FP, ss(sp - 2));
                            a.mov_imm64(A1, key_tag(st[sp - 1])?);
                            a.load_base(A2, FP, ss(sp - 1));
                            let p = a.call();
                            a.patch_branch(p, self.l.json_index as i64 - base as i64);
                        }
                        a.store_base(FP, ss(sp - 2), RET);
                    } else if st[sp - 2] == Ty::Bytes {
                        coerce_json_int(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                        a.load_base(A0, FP, ss(sp - 2));
                        a.load_base(A1, FP, ss(sp - 1));
                        let p = a.call();
                        a.patch_branch(p, self.l.bytes_get as i64 - base as i64);
                        a.store_base(FP, ss(sp - 2), RET);
                    } else {
                        coerce_json_int(&mut a, base, &self.l, &ss, sp - 1, st[sp - 1]);
                        a.load_base(A0, FP, ss(sp - 2));
                        a.load_base(A1, FP, ss(sp - 1));
                        let p = a.call();
                        a.patch_branch(p, self.l.list_get as i64 - base as i64);
                        a.store_base(FP, ss(sp - 2), RET);
                    }
                }
                OP_INDEX_SET => {
                    if st[sp - 3] == Ty::Bytes {
                        a.load_base(A0, FP, ss(sp - 3));
                        a.load_base(A1, FP, ss(sp - 2));
                        a.load_base(A2, FP, ss(sp - 1));
                        let p = a.call();
                        a.patch_branch(p, self.l.bytes_set as i64 - base as i64);
                        a.store_base(FP, ss(sp - 3), RET);
                    } else if st[sp - 3] == Ty::Json {
                        a.mov_imm64(A0, st[sp - 1].tag());
                        a.load_base(A1, FP, ss(sp - 1));
                        let p = a.call();
                        a.patch_branch(p, self.l.json_convert as i64 - base as i64);
                        a.store_base(FP, ss(sp), RET);
                        if st[sp - 2] == Ty::Json {
                            a.load_base(A0, FP, ss(sp - 3));
                            a.load_base(A1, FP, ss(sp - 2));
                            a.load_base(A2, FP, ss(sp));
                            let p = a.call();
                            a.patch_branch(p, self.l.json_set_dyn as i64 - base as i64);
                        } else {
                            coerce_json_str(&mut a, base, &self.l, &ss, sp - 2, st[sp - 2]);
                            a.load_base(A0, FP, ss(sp - 3));
                            a.mov_imm64(A1, key_tag(st[sp - 2])?);
                            a.load_base(A2, FP, ss(sp - 2));
                            a.load_base(A3, FP, ss(sp));
                            let p = a.call();
                            a.patch_branch(p, self.l.json_set as i64 - base as i64);
                        }
                        a.store_base(FP, ss(sp - 3), RET);
                    } else if matches!(st[sp - 3], Ty::Map | Ty::MapStr | Ty::EmptyMap) {
                        a.load_base(A0, FP, ss(sp - 3));
                        a.mov_imm64(A1, key_tag(st[sp - 2])?);
                        a.load_base(A2, FP, ss(sp - 2));
                        a.load_base(A3, FP, ss(sp - 1));
                        let p = a.call();
                        a.patch_branch(p, self.l.map_set as i64 - base as i64);
                        a.store_base(FP, ss(sp - 3), RET);
                    } else {
                        a.load_base(A0, FP, ss(sp - 3));
                        a.load_base(A1, FP, ss(sp - 2));
                        a.load_base(A2, FP, ss(sp - 1));
                        let p = a.call();
                        a.patch_branch(p, self.l.list_set as i64 - base as i64);
                        a.store_base(FP, ss(sp - 3), RET);
                    }
                }
                OP_DROP => {}
                OP_PROMOTE => {
                    a.load_base(A0, FP, ss(sp - 1));
                    let p = a.call();
                    a.patch_branch(p, self.l.promote as i64 - base as i64);
                    a.store_base(FP, ss(sp - 1), RET);
                }
                OP_REGION_ENTER => {
                    let p = a.call();
                    a.patch_branch(p, self.l.region_enter as i64 - base as i64);
                }
                OP_REGION_EXIT => {
                    let p = a.call();
                    a.patch_branch(p, self.l.region_exit as i64 - base as i64);
                }
                _ => return Err(format!("native backend does not implement opcode {}", Instr::mnemonic(ins.op))),
            }
            self.pc_offsets.insert((f.name.clone(), pc), pc_off);
        }
        self.img.text_mut().extend_from_slice(a.buf());
        Ok(())
    }

    /// println 支持 0..N 个参数，以空格分隔，与 VM 行为一致。
    fn emit_println(
        &mut self, a: &mut M, base: usize, st: &[Ty], sp: usize, argc: usize,
        ss: impl Fn(usize) -> i32,
    ) -> Result<(), String> {
        if argc == 0 {
            lea_data(a, base, &self.img, A1, self.rt.nl_off);
            a.mov_imm64(A2, 1);
            lea_data(a, base, &self.img, T0, self.rt.globals_off);
            a.load_base(A0, T0, crate::native_rt::OFF_STDOUT as i32);
            let p = a.call(); a.patch_branch(p, self.l.write as i64 - base as i64);
            return Ok(());
        }
        for i in 0..argc {
            a.mov_imm64(A0, st[sp - argc + i].tag());
            a.load_base(A1, FP, ss(sp - argc + i));
            a.mov_imm64(A2, if i + 1 == argc { 1 } else { 0 });
            let p = a.call(); a.patch_branch(p, self.l.print as i64 - base as i64);
            if i + 1 < argc {
                lea_data(a, base, &self.img, A1, self.rt.space_off);
                a.mov_imm64(A2, 1);
                lea_data(a, base, &self.img, T0, self.rt.globals_off);
                a.load_base(A0, T0, crate::native_rt::OFF_STDOUT as i32);
                let p = a.call(); a.patch_branch(p, self.l.write as i64 - base as i64);
            }
        }
        Ok(())
    }
}

/// 把栈槽中的任意静态类型值装箱为动态 json。
fn coerce_slot_json<M: MachineCode>(
    a: &mut M, base: usize, l: &crate::native_rt::RuntimeLabels,
    ss: &dyn Fn(usize) -> i32, idx: usize, ty: Ty,
) {
    if ty == Ty::Json || ty == Ty::Unknown {
        return;
    }
    if std::env::var_os("RU_DBG_COERCE").is_some() {
        eprintln!("coerce idx={} ty={:?}", idx, ty);
    }
    a.mov_imm64(A0, ty.tag());
    a.load_base(A1, FP, ss(idx));
    let p = a.call();
    a.patch_branch(p, l.json_convert as i64 - base as i64);
    a.store_base(FP, ss(idx), RET);
}

fn align16(v: usize) -> i32 { ((v + 15) / 16 * 16) as i32 }

/// 把栈槽中的动态 any（Json）值强制转换成运行时字符串 id。
fn coerce_json_str<M: MachineCode>(
    a: &mut M, base: usize, l: &crate::native_rt::RuntimeLabels,
    ss: &dyn Fn(usize) -> i32, idx: usize, ty: Ty,
) {
    if ty == Ty::Json {
        a.mov_imm64(A0, 14);
        a.load_base(A1, FP, ss(idx));
        let p = a.call();
        a.patch_branch(p, l.to_str as i64 - base as i64);
        a.store_base(FP, ss(idx), RET);
    }
}

/// 把栈槽中的动态 any（Json）值强制转换成运行时整数。
fn coerce_json_int<M: MachineCode>(
    a: &mut M, base: usize, l: &crate::native_rt::RuntimeLabels,
    ss: &dyn Fn(usize) -> i32, idx: usize, ty: Ty,
) {
    if ty == Ty::Json {
        a.load_base(A0, FP, ss(idx));
        let p = a.call();
        a.patch_branch(p, l.json_to_int as i64 - base as i64);
        a.store_base(FP, ss(idx), RET);
    }
}

/// 目标平台（决定 CPU 架构、可执行文件格式与 OS/调用约定）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    Windows,
    Linux,
    LinuxAarch64,
    WindowsAarch64,
    MacosX86_64,
    MacosAarch64,
    Aarch64None,
    Wasm32Wasi,
}

impl Target {
    /// 目标元数据（每个目标在 `TARGETS` 中恰好一条）。
    pub fn info(self) -> &'static TargetInfo {
        TARGETS.iter().find(|i| i.target == self).expect("target metadata missing from TARGETS")
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let key = s.to_ascii_lowercase();
        // `macos` / `darwin` 是主机架构相关的别名
        if key == "macos" || key == "darwin" { return Ok(Self::macos_host()); }
        for info in TARGETS {
            if info.name == key || info.aliases.iter().any(|a| *a == key) {
                return Ok(info.target);
            }
        }
        let names: Vec<&str> = TARGETS.iter().map(|i| i.name).collect();
        Err(format!(
            "unsupported target platform `{}` (expected {})",
            s, names.join(" / ")
        ))
    }

    pub fn name(self) -> &'static str { self.info().name }
    pub fn default_ext(self) -> &'static str { self.info().ext }

    fn macos_host() -> Self {
        if cfg!(target_arch = "aarch64") { Target::MacosAarch64 } else { Target::MacosX86_64 }
    }

    pub fn host() -> Self {
        if cfg!(target_os = "macos") {
            Self::macos_host()
        } else if cfg!(target_arch = "aarch64") {
            if cfg!(windows) { Target::WindowsAarch64 } else { Target::LinuxAarch64 }
        } else if cfg!(windows) {
            Target::Windows
        } else {
            Target::Linux
        }
    }
}

/// 目标平台元数据（唯一事实来源：`TARGETS` 表）。
///
/// 新增目标时：在 `TARGETS` 里加一条 + 在 `compile_target` 里接上对应 ABI/编码器，
/// 其余（`parse` / `name` / `ruc targets` 矩阵 / 编译期能力检查）全部自动派生。
pub struct TargetInfo {
    pub target: Target,
    /// 规范名（如 `linux-aarch64`）
    pub name: &'static str,
    /// 矩阵列头用的短名
    pub short: &'static str,
    /// `--target` 接受的别名
    pub aliases: &'static [&'static str],
    pub arch: &'static str,
    pub format: &'static str,
    pub os: &'static str,
    /// 未指定 `-o` 时的默认扩展名
    pub ext: &'static str,
    /// 指针宽度（位）。当前全部 64；wasm32 将来为 32。
    pub pointer_bits: u32,
    /// 该目标上编译期拒绝的 `(std 模块, 原因)`
    pub rejected: &'static [(&'static str, &'static str)],
}

/// 桌面目标的限制：网络尚未在原生后端实现；MMIO 仅裸机可用。
const DESKTOP_REJECTED: &[(&str, &str)] = &[
    ("std::net", "native networking is not implemented; use `ruc run`"),
    ("std::mmio", "MMIO is only available on bare-metal targets"),
];

/// 裸机目标没有 OS：依赖 OS 的能力一律编译期拒绝。
const BARE_REJECTED: &[(&str, &str)] = &[
    ("std::task", "no OS threads"),
    ("std::rand", "no entropy source"),
    ("std::testing", "no entropy source"),
    ("std::fs", "no filesystem"),
    ("std::net", "no network"),
    ("std::env", "no environment variables"),
    ("std::time", "no clock"),
];

/// wasm32-wasi：WASI 没有 socket 与线程；MMIO 不适用。
const WASM_REJECTED: &[(&str, &str)] = &[
    ("std::net", "WASI has no socket API"),
    ("std::task", "no threads in wasm32-wasi"),
    ("std::mmio", "MMIO is only available on bare-metal targets"),
];

pub const TARGETS: &[TargetInfo] = &[
    TargetInfo {
        target: Target::Windows, name: "windows-x86_64", short: "win-x64",
        aliases: &["windows", "win", "pe", "pe64"],
        arch: "x86_64", format: "PE64", os: "windows", ext: "exe", pointer_bits: 64,
        rejected: DESKTOP_REJECTED,
    },
    TargetInfo {
        target: Target::Linux, name: "linux-x86_64", short: "linux-x64",
        aliases: &["linux", "elf", "elf64"],
        arch: "x86_64", format: "ELF64", os: "linux", ext: "out", pointer_bits: 64,
        rejected: DESKTOP_REJECTED,
    },
    TargetInfo {
        target: Target::LinuxAarch64, name: "linux-aarch64", short: "linux-arm64",
        aliases: &["linux-arm64", "aarch64-linux", "arm64-linux"],
        arch: "aarch64", format: "ELF64", os: "linux", ext: "out", pointer_bits: 64,
        rejected: DESKTOP_REJECTED,
    },
    TargetInfo {
        target: Target::WindowsAarch64, name: "windows-aarch64", short: "win-arm64",
        aliases: &["windows-arm64", "aarch64-windows", "arm64-windows"],
        arch: "aarch64", format: "PE64", os: "windows", ext: "exe", pointer_bits: 64,
        rejected: DESKTOP_REJECTED,
    },
    TargetInfo {
        target: Target::MacosX86_64, name: "macos-x86_64", short: "mac-x64",
        aliases: &["macos-x64", "darwin-x86_64"],
        arch: "x86_64", format: "Mach-O", os: "macos", ext: "out", pointer_bits: 64,
        rejected: DESKTOP_REJECTED,
    },
    TargetInfo {
        target: Target::MacosAarch64, name: "macos-aarch64", short: "mac-arm64",
        aliases: &["macos-arm64", "darwin-aarch64", "darwin-arm64"],
        arch: "aarch64", format: "Mach-O", os: "macos", ext: "out", pointer_bits: 64,
        rejected: DESKTOP_REJECTED,
    },
    TargetInfo {
        target: Target::Aarch64None, name: "aarch64-unknown-none", short: "bare-arm64",
        aliases: &["aarch64-none", "arm64-none"],
        arch: "aarch64", format: "ELF64", os: "none (bare metal)", ext: "elf", pointer_bits: 64,
        rejected: BARE_REJECTED,
    },
    TargetInfo {
        target: Target::Wasm32Wasi, name: "wasm32-wasi", short: "wasm32",
        aliases: &["wasm", "wasi", "wasm32"],
        arch: "wasm32", format: "wasm", os: "wasi", ext: "wasm", pointer_bits: 32,
        rejected: WASM_REJECTED,
    },
];

/// 一个 std 模块在某个目标平台上的可用性（`ruc targets` 与编译期能力检查共用同一张表）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ModSupport {
    /// 该模块在此目标可用。
    Supported,
    /// 未实现：编译不拒绝，运行期是占位实现（保留该状态以便未来标注）。
    #[allow(dead_code)]
    Unsupported,
    /// 编译期明确拒绝（不会进入代码生成）。
    Rejected,
}

impl ModSupport {
    pub fn label(self) -> &'static str {
        match self {
            ModSupport::Supported => "supported",
            ModSupport::Unsupported => "unsupported",
            ModSupport::Rejected => "compile-error",
        }
    }
}

/// `ruc targets` 展示的 std 模块集合（与 `sema::KNOWN_EFFECTS` 保持一致）。
pub const STD_MODULES: &[&str] = &[
    "std::io", "std::fs", "std::str", "std::bytes", "std::math", "std::rand",
    "std::testing", "std::hash", "std::encoding", "std::json", "std::time", "std::env",
    "std::net", "std::task", "std::assert", "std::mmio", "std::option", "std::result",
];

/// 查询 std 模块在目标平台上的支持状态（由 `TARGETS` 表的 `rejected` 派生）。
pub fn std_support(target: Target, module: &str) -> ModSupport {
    if target.info().rejected.iter().any(|(m, _)| *m == module) {
        ModSupport::Rejected
    } else {
        ModSupport::Supported
    }
}

/// 编译期拒绝的原因文本（仅当 `std_support` 返回 `Rejected` 时有值）。
fn reject_reason(target: Target, module: &str) -> Option<&'static str> {
    target.info().rejected.iter().find(|(m, _)| *m == module).map(|(_, r)| *r)
}

/// 从被调用名提取 std 模块前缀：`std::rand::int` → `std::rand`。
pub fn module_of(name: &str) -> Option<String> {
    let canonical = crate::stdlib::canonical_name(name);
    if !canonical.starts_with("std::") { return None; }
    let mut parts = canonical.split("::");
    let _ = parts.next();
    let m = parts.next()?;
    if m.is_empty() { return None; }
    Some(format!("std::{}", m))
}

/// 编译期目标能力检查：目标不支持的能力直接报错，不进入代码生成。
fn check_target_support(bc: &Bytecode, target: Target) -> Result<(), String> {
    for f in &bc.funcs {
        for ins in &f.code {
            if ins.op != OP_CALL { continue; }
            let name = match bc.consts.get(ins.b as usize) {
                Some(Const::Str(s)) => s.as_str(),
                _ => continue,
            };
            let module = match module_of(name) { Some(m) => m, None => continue };
            let reason = match reject_reason(target, &module) { Some(r) => r, None => continue };
            return Err(format!(
                "target `{}` does not support `{}`: `{}` is unavailable on this target ({})",
                target.name(), name, module, reason));
        }
    }
    Ok(())
}

fn compile_with_img<I: Image, A: TargetAbi, M: MachineCode>(
    bc: &Bytecode, mut img: I, abi: A, str_limit: i64, externs: &HashMap<String, Ty>,
    extern_libs: &HashMap<String, Option<String>>,
) -> Result<(I, Vec<usize>), String> {
    let analysis = analyze_with_externs(bc, externs)?;
    let rt = RuntimeLayout::new(&mut img, &bc.consts, &bc.funcs, analysis.globals.len(), str_limit)?;
    let l = emit_runtime::<I, A, M>(&mut img, &rt, &abi);
    let entries = vec![0usize; bc.funcs.len()];
    let func_param_types: Vec<Vec<Ty>> = analysis.funcs.iter().map(|f| f.param_types.clone()).collect();
    let tasks_used = program_uses_tasks(bc);
    let fn_slot_str: Vec<bool> = analysis.funcs.iter().zip(bc.funcs.iter())
        .map(|(ft, f)| !tasks_used && matches!(ft.ret_type, Ty::Str | Ty::Bytes) && native_region_safe(bc, f))
        .collect();
    let mut g = Gen::<I, A, M> {
        img, abi, rt, l, _mc: PhantomData, entries,
        call_fixups: Vec::new(),
        jump_fixups: Vec::new(),
        pc_offsets: HashMap::new(),
        list_cursor: 0,
        globals: analysis.globals.clone(),
        func_param_types,
        tasks_used,
        fn_slot_str,
        externs: externs.clone(),
        extern_libs: extern_libs.clone(),
    };
    for fi in 0..bc.funcs.len() {
        g.emit_fn(bc, fi, &analysis.funcs[fi])?;
    }
    let func_rvas: Vec<usize> = g.entries.iter().map(|&e| g.img.text_rva(e)).collect();
    for (i, rva) in func_rvas.iter().enumerate() {
        let off = g.rt.func_entries_off + i * 8;
        g.img.data_mut()[off..off + 8].copy_from_slice(&(*rva as u64).to_le_bytes());
    }
    // 回填全局初始化调用（没有 $init 时跳转到空返回函数）与 `call main`
    let init_off = bc.funcs.iter().position(|f| f.name == "$init")
        .map(|i| g.entries[i])
        .unwrap_or(g.l.init_noop);
    M::patch_code(g.img.text_mut(), g.l.init_call_patch, init_off as i64);
    let main_off = g.entries[bc.entry as usize];
    M::patch_code(g.img.text_mut(), g.l.main_call_patch, main_off as i64);
    // 回填用户函数调用
    for (patch, ti) in g.call_fixups {
        M::patch_code(g.img.text_mut(), patch, g.entries[ti] as i64);
    }
    // 回填函数内跳转
    for (patch, fname, target_pc) in g.jump_fixups {
        let target = *g.pc_offsets.get(&(fname.clone(), target_pc))
            .ok_or_else(|| format!("function `{}` jump target PC={} is out of bounds or not generated yet", fname, target_pc))?;
        M::patch_code(g.img.text_mut(), patch, target as i64);
    }
    Ok((g.img, g.entries.clone()))
}

fn compile_with<I: Image, A: TargetAbi, M: MachineCode>(
    bc: &Bytecode, img: I, abi: A, str_limit: i64, externs: &HashMap<String, Ty>,
    extern_libs: &HashMap<String, Option<String>>,
) -> Result<Vec<u8>, String> {
    let (img, _) = compile_with_img::<I, A, M>(bc, img, abi, str_limit, externs, extern_libs)?;
    img.build()
}

/// 裸机 AArch64：在映像文本段内 BARE_ARM64_VBAR 处写入 16 项中断向量表（每项 0x80 字节）。
/// 没有 `#[interrupt]` 函数时每个入口放 `b .`（自旋）占位；有处理函数时表后紧跟一段
/// IRQ 存根：保存寄存器、确认 GICv2 中断、重装 EL1 物理定时器、调用处理函数后 `eret`。
fn emit_bare_arm64_vector_table(img: &mut Elf64Builder, bc: &Bytecode, entries: &[usize]) {
    let base = img.text_base() as u64;
    if crate::target::BARE_ARM64_VBAR < base {
        return;
    }
    let off = (crate::target::BARE_ARM64_VBAR - base) as usize;
    if img.text.len() < off {
        img.text.resize(off, 0);
    }
    // `#[interrupt]` / `#[task]` 函数（由 codegen 写入常量池的标记）地址
    let mut handlers: Vec<usize> = Vec::new();
    let mut tasks: Vec<usize> = Vec::new();
    for c in &bc.consts {
        if let Const::Str(s) = c {
            if let Some(name) = s.strip_prefix("$interrupt:") {
                if let Some(i) = bc.funcs.iter().position(|f| f.name == name) {
                    if i < entries.len() {
                        handlers.push(entries[i]);
                    }
                }
            }
            if let Some(name) = s.strip_prefix("$task:") {
                if let Some(i) = bc.funcs.iter().position(|f| f.name == name) {
                    if i < entries.len() {
                        tasks.push(entries[i]);
                    }
                }
            }
        }
    }
    let mut target: Option<usize> = None;
    if !tasks.is_empty() {
        // 抢占式调度：定时器 IRQ 存根保存/恢复完整现场并在上下文间轮转。
        let stub_off = off + 0x800;
        let words = bare_arm64_sched_stub();
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for w in &words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        img.text.resize(stub_off + bytes.len(), 0);
        img.text[stub_off..stub_off + bytes.len()].copy_from_slice(&bytes);
        target = Some(stub_off);
        // 任务上下文初始化例程（固定地址，启动序言调用）
        let init_off = (crate::target::BARE_ARM64_TASK_INIT - base) as usize;
        let vas: Vec<u64> = tasks.iter().map(|&e| base + e as u64).collect();
        let init_words = bare_arm64_task_init(&vas);
        let mut init_bytes = Vec::with_capacity(init_words.len() * 4);
        for w in &init_words {
            init_bytes.extend_from_slice(&w.to_le_bytes());
        }
        img.text.resize(init_off + init_bytes.len(), 0);
        img.text[init_off..init_off + init_bytes.len()].copy_from_slice(&init_bytes);
        // 任务返回后的停机桩
        let exit_off = (crate::target::BARE_ARM64_TASK_EXIT - base) as usize;
        if img.text.len() < exit_off + 4 {
            img.text.resize(exit_off + 4, 0);
        }
        img.text[exit_off..exit_off + 4].copy_from_slice(&0x1400_0000u32.to_le_bytes());
    } else if let Some(&handler) = handlers.first() {
        let stub_off = off + 0x800;
        let words = bare_arm64_irq_stub(handler, stub_off);
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for w in &words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        img.text.resize(stub_off + bytes.len(), 0);
        img.text[stub_off..stub_off + bytes.len()].copy_from_slice(&bytes);
        target = Some(stub_off);
    }
    for i in 0..16 {
        let p = off + i * 0x80;
        if img.text.len() < p + 4 {
            img.text.resize(p + 4, 0);
        }
        let word: u32 = match target {
            Some(t) => {
                // b <stub>：相对分支偏移以指令（4 字节）为单位
                let delta = (t as i64 - p as i64) / 4;
                0x1400_0000u32 | ((delta as u32) & 0x03FF_FFFF)
            }
            None => 0x1400_0000u32, // b .（默认自旋）
        };
        img.text[p..p + 4].copy_from_slice(&word.to_le_bytes());
    }
}

/// stp/ldp：base 为 64 位寄存器号，off 为字节偏移（16 的倍数）。
fn a64_stp_ldp(base: u32, off: u32, rt: u32, rt2: u32, load: bool) -> u32 {
    let op = if load { 0xA940_0000u32 } else { 0xA900_0000u32 };
    op | ((off >> 3) << 15) | (rt2 << 10) | (base << 5) | rt
}

fn a64_str_x(base: u32, off: u32, rt: u32) -> u32 {
    0xF900_0000 | ((off >> 3) << 10) | (base << 5) | rt
}

fn a64_ldr_x(base: u32, off: u32, rt: u32) -> u32 {
    0xF940_0000 | ((off >> 3) << 10) | (base << 5) | rt
}

/// 32 位 mov 立即数（高位清零）。
fn a64_mov_w(rd: u32, imm: u32) -> u32 {
    0x5280_0000 | (imm << 5) | rd
}

/// movz/movk 组合把 32 位地址装入 x 寄存器。
fn a64_load_addr(rd: u32, value: u32) -> Vec<u32> {
    vec![
        0xD280_0000 | ((value & 0xFFFF) << 5) | rd,
        0xF2A0_0000 | (((value >> 16) & 0xFFFF) << 5) | rd,
    ]
}

/// 抢占式调度的 IRQ 存根：保存 x0..x30 / SP / ELR / SPSR 到当前上下文块，
/// 处理 GIC 与定时器、递增节拍，切到下一个上下文并恢复现场后 `eret`。
fn bare_arm64_sched_stub() -> Vec<u32> {
    let mut w: Vec<u32> = Vec::new();
    // x9 = 调度器状态基址（0x43F10000），x10 = 当前上下文号
    w.push(0xD2A8_7E29);                      // movz x9, #0x43F1, lsl #16
    w.push(0xB940_012A);                      // ldr w10, [x9]（cur）
    w.push(0x9140_052B);                      // add x11, x9, #0x1000（上下文块基址）
    w.push(0x8B0A_256B);                      // add x11, x11, x10, lsl #9（cur * 512）
    for i in 0..15u32 {
        w.push(a64_stp_ldp(11, i * 16, i * 2, i * 2 + 1, false)); // stp x{2i}, x{2i+1}
    }
    w.push(a64_str_x(11, 240, 30));           // x30
    w.push(0x9100_03EC);                      // mov x12, sp
    w.push(a64_str_x(11, 248, 12));           // SP
    w.push(0xD538_402C);                      // mrs x12, elr_el1
    w.push(a64_str_x(11, 256, 12));           // ELR
    w.push(0xD538_400C);                      // mrs x12, spsr_el1
    w.push(a64_str_x(11, 264, 12));           // SPSR
    // GIC 应答 + 重装定时器 + 节拍++
    w.push(0xD2A1_0029);                      // movz x9, #0x0801, lsl #16（GICC）
    w.push(0xB940_0D2A);                      // ldr w10, [x9, #0x0c]（GICC_IAR）
    w.push(0x710F_FD5F);                      // cmp w10, #1023
    let eq_at = w.len();
    w.push(0x5400_0000);                      // b.eq skip
    w.push(0xB900_112A);                      // str w10, [x9, #0x10]（GICC_EOIR）
    w.push(0xD53B_E00B);                      // mrs x11, cntfrq_el0
    w.push(0xD280_0C8C);                      // movz x12, #100
    w.push(0x9ACC_096B);                      // udiv x11, x11, x12
    w.push(0xD51B_E20B);                      // msr cntp_tval_el0, x11
    w.push(0xD29E_000D);                      // movz x13, #0xf000
    w.push(0xF2A8_7E0D);                      // movk x13, #0x43f0, lsl #16
    w.push(0xB940_01AE);                      // ldr w14, [x13]
    w.push(0x1100_05CE);                      // add w14, w14, #1
    w.push(0xB900_01AE);                      // str w14, [x13]
    let skip = w.len();
    // cur = (cur + 1) % count
    w.push(0xD2A8_7E29);                      // movz x9, #0x43F1, lsl #16
    w.push(0xB940_012A);                      // ldr w10, [x9]
    w.push(0xB940_052C);                      // ldr w12, [x9, #4]
    w.push(0x1100_054A);                      // add w10, w10, #1
    w.push(0x6B0C_015F);                      // cmp w10, w12
    let lt_at = w.len();
    w.push(0x5400_0000);                      // b.lt keep
    w.push(0x5280_000A);                      // mov w10, #0
    let keep = w.len();
    w.push(0xB900_012A);                      // str w10, [x9]
    w.push(0x9140_052B);                      // add x11, x9, #0x1000
    w.push(0x8B0A_256B);                      // add x11, x11, x10, lsl #9
    // 恢复现场
    w.push(a64_ldr_x(11, 248, 12));           // ldr x12, [x11, #248]
    w.push(0x9100_019F);                      // mov sp, x12
    w.push(a64_ldr_x(11, 256, 12));
    w.push(0xD518_402C);                      // msr elr_el1, x12
    w.push(a64_ldr_x(11, 264, 12));
    w.push(0xD518_400C);                      // msr spsr_el1, x12
    for i in 0..15u32 {
        if i == 5 {
            continue; // 含 x11 的一对最后再恢复
        }
        w.push(a64_stp_ldp(11, i * 16, i * 2, i * 2 + 1, true));
    }
    w.push(a64_ldr_x(11, 240, 30));           // x30
    w.push(a64_stp_ldp(11, 80, 10, 11, true)); // ldp x10, x11, [x11, #80]
    w.push(0xD69F_03E0);                      // eret
    let eq_delta = (skip as i64 - eq_at as i64) * 4;
    w[eq_at] = 0x5400_0000 | ((((eq_delta >> 2) as u32) & 0x7FFFF) << 5);
    let lt_delta = (keep as i64 - lt_at as i64) * 4;
    w[lt_at] = 0x5400_0000 | ((((lt_delta >> 2) as u32) & 0x7FFFF) << 5) | 0xB;
    w
}

/// 任务上下文初始化：写调度器状态（cur=0、count=任务数+1），为每个任务建立现场块
/// （x0..x30/sp 清零，ELR=入口、SPSR=EL1h、SP=独立栈顶、x30=停机桩）。
fn bare_arm64_task_init(task_vas: &[u64]) -> Vec<u32> {
    let mut w: Vec<u32> = Vec::new();
    w.push(0xD2A8_7E29);                      // movz x9, #0x43F1, lsl #16
    w.push(a64_mov_w(10, 0));                 // mov w10, #0
    w.push(0xB900_012A);                      // str w10, [x9]（cur = 0）
    w.push(a64_mov_w(10, task_vas.len() as u32 + 1));
    w.push(0xB900_052A);                      // str w10, [x9, #4]（count）
    for (i, &va) in task_vas.iter().enumerate() {
        let ctx = (crate::target::BARE_ARM64_SCHED + 0x1000 + (i as u64 + 1) * 512) as u32;
        w.extend(a64_load_addr(11, ctx));
        for k in 0..32u32 {
            w.push(a64_stp_ldp(11, k * 16, 31, 31, false)); // stp xzr, xzr, [x11, #k*16]
        }
        w.extend(a64_load_addr(10, va as u32));
        w.push(a64_str_x(11, 256, 10));       // ELR = 任务入口
        w.push(a64_mov_w(10, 5));             // SPSR = EL1h
        w.push(a64_str_x(11, 264, 10));
        let stack_top = (0x4300_0000u64 + (i as u64 + 1) * 0x10000) as u32;
        w.extend(a64_load_addr(10, stack_top));
        w.push(a64_str_x(11, 248, 10));       // SP = 任务独立栈顶
        w.extend(a64_load_addr(10, crate::target::BARE_ARM64_TASK_EXIT as u32));
        w.push(a64_str_x(11, 240, 10));       // x30 = 任务返回停机桩
    }
    w.push(0xD65F_03C0);                      // ret
    w
}

/// IRQ 存根机器码：保存 x0..x18 与 x30，读 GICC_IAR、写 GICC_EOIR、重装定时器，
/// 调用 rulang 的 `#[interrupt]` 函数后恢复现场并 `eret`。
/// `handler` 与 `stub_off` 都是文本段内的偏移。
fn bare_arm64_irq_stub(handler: usize, stub_off: usize) -> Vec<u32> {
    let mut w: Vec<u32> = Vec::new();
    w.push(0xD102_83FF);                       // sub sp, sp, #160
    for i in 0..9u32 {
        w.push(0xA900_0000 | ((i * 2) << 15) | ((i * 2 + 1) << 10) | (31 << 5) | (i * 2));
    }
    w.push(0xA900_0000 | (18 << 15) | (30 << 10) | (31 << 5) | 18); // stp x18, x30, [sp, #144]
    w.push(0xD2A1_0029);                       // movz x9, #0x0801, lsl #16（GICC 基址）
    w.push(0xB940_0D2A);                       // ldr w10, [x9, #0x0c]（GICC_IAR）
    w.push(0x710F_FD5F);                       // cmp w10, #1023（伪中断）
    let eq_at = w.len();
    w.push(0x5400_0000);                       // b.eq done
    w.push(0xB900_112A);                       // str w10, [x9, #0x10]（GICC_EOIR）
    w.push(0xD53B_E00B);                       // mrs x11, cntfrq_el0
    w.push(0xD280_0C8C);                       // movz x12, #100
    w.push(0x9ACC_096B);                       // udiv x11, x11, x12（freq/100 ≈ 10ms）
    w.push(0xD51B_E20B);                       // msr cntp_tval_el0, x11
    w.push(0xD29E_000D);                       // movz x13, #0xf000
    w.push(0xF2A8_7E0D);                       // movk x13, #0x43f0, lsl #16（节拍计数地址）
    w.push(0xB940_01AE);                       // ldr w14, [x13]
    w.push(0x1100_05CE);                       // add w14, w14, #1
    w.push(0xB900_01AE);                       // str w14, [x13]
    let bl_at = w.len();
    w.push(0x9400_0000);                       // bl handler
    let done = w.len();
    for i in 0..9u32 {
        w.push(0xA940_0000 | ((i * 2) << 15) | ((i * 2 + 1) << 10) | (31 << 5) | (i * 2));
    }
    w.push(0xA940_0000 | (18 << 15) | (30 << 10) | (31 << 5) | 18); // ldp x18, x30, [sp, #144]
    w.push(0x9102_83FF);                       // add sp, sp, #160
    w.push(0xD69F_03E0);                       // eret
    let eq_delta = (done as i64 - eq_at as i64) * 4;
    w[eq_at] = 0x5400_0000 | (((eq_delta >> 2) as u32 & 0x7FFFF) << 5);
    let bl_delta = (handler as i64 - (stub_off + bl_at * 4) as i64) / 4;
    w[bl_at] = 0x9400_0000 | ((bl_delta as u32) & 0x03FF_FFFF);
    w
}

/// 把 16B IR 编译为指定平台的可直接执行字节流（零外部工具链）。
pub fn compile_target(bc: &Bytecode, target: Target) -> Result<Vec<u8>, String> {
    compile_target_with(bc, target, &[])
}

/// 同 `compile_target`，但带 `extern "C"` 声明（原生后端据此生成 GOT 调用）。
pub fn compile_target_with(bc: &Bytecode, target: Target, externs: &[ExternSig]) -> Result<Vec<u8>, String> {
    compile_target_with_libs(bc, target, externs, &[])
}

/// 同 `compile_target_with`，并可追加 `DT_NEEDED` 共享库（如 `libsqlite3.so.0`）。
pub fn compile_target_with_libs(
    bc: &Bytecode, target: Target, externs: &[ExternSig], libs: &[String],
) -> Result<Vec<u8>, String> {
    compile_target_with_link(bc, target, externs, libs, &[])
}

/// 额外支持静态归档（`.a`）链接：把对象段并入映像并回填 GOT 槽（x86-64 Linux）。
pub fn compile_target_with_link(
    bc: &Bytecode, target: Target, externs: &[ExternSig], libs: &[String], archives: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    use crate::arm64::Arm64Asm;
    use crate::x64::Asm;
    check_target_support(bc, target)?;
    let mut ex_map: HashMap<String, Ty> = HashMap::new();
    let mut ex_lib: HashMap<String, Option<String>> = HashMap::new();
    for e in externs {
        ex_map.insert(e.name.clone(), extern_ret_ty(&e.ret));
        ex_lib.insert(e.name.clone(), e.lib.clone());
    }
    match target {
        Target::Windows => compile_with::<_, _, Asm>(bc, PeBuilder::new(), Win64Abi, crate::native_rt::MAX_STR, &ex_map, &ex_lib),
        Target::Linux => {
            let mut img = Elf64Builder::new();
            for l in libs {
                img.add_needed(l);
            }
            if archives.is_empty() {
                compile_with::<_, _, Asm>(bc, img, SysVLinuxAbi, crate::native_rt::MAX_STR, &ex_map, &ex_lib)
            } else {
                let static_img = Elf64Builder::with_layout(crate::elf64::LAYOUT_X86_64_STATIC);
                let (mut img, _) = compile_with_img::<Elf64Builder, SysVLinuxAbi, Asm>(
                    bc, static_img, SysVLinuxAbi, crate::native_rt::MAX_STR, &ex_map, &ex_lib)?;
                crate::link::link_static(&mut img, archives)?;
                img.build()
            }
        }
        Target::LinuxAarch64 =>
            compile_with::<_, _, Arm64Asm>(bc, Elf64Builder::for_aarch64(), SysVLinuxAbi, crate::native_rt::MAX_STR, &ex_map, &ex_lib),
        Target::WindowsAarch64 =>
            compile_with::<_, _, Arm64Asm>(bc, PeBuilder::for_aarch64(), Win64Abi, crate::native_rt::MAX_STR, &ex_map, &ex_lib),
        Target::MacosX86_64 =>
            compile_with::<_, _, Asm>(bc, MachOBuilder::new_x86_64(), DarwinAbi, crate::native_rt::MAX_STR, &ex_map, &ex_lib),
        Target::MacosAarch64 =>
            compile_with::<_, _, Arm64Asm>(bc, MachOBuilder::new_arm64(), DarwinAbi, crate::native_rt::MAX_STR, &ex_map, &ex_lib),
        Target::Aarch64None => {
            let tasks = bc.consts.iter().filter(|c| {
                matches!(c, Const::Str(s) if s.starts_with("$task:"))
            }).count();
            let interrupts = tasks > 0 || bc.consts.iter().any(|c| {
                matches!(c, Const::Str(s) if s.starts_with("$interrupt:"))
            });
            let (mut img, entries) = compile_with_img::<_, _, Arm64Asm>(
                bc, Elf64Builder::for_aarch64_none(), BareMetalAarch64Abi { interrupts, tasks },
                crate::native_rt::MAX_STR_BARE, &ex_map, &ex_lib)?;
            emit_bare_arm64_vector_table(&mut img, bc, &entries);
            img.build()
        }
        // WASM-2：直接字节码后端 + WASI import
        Target::Wasm32Wasi => crate::wasm::compile(bc),
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod p1_region_tests {
    use super::*;
    use crate::bc::{Bytecode, Const, Func};
    use crate::opcode::*;

    fn run_native(bc: &Bytecode) -> std::process::Output {
        let bytes = compile_target(bc, Target::Linux).expect("native compile");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("ruc_p1_region_{}_{}.bin", std::process::id(), nanos));
        std::fs::write(&path, &bytes).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        // 并行测试 fork 时可能短暂继承写文件描述符，导致 ETXTBSY（text file busy）；重试几次。
        let mut attempts = 0;
        let out = loop {
            match std::process::Command::new(&path).output() {
                Ok(o) => break o,
                Err(e) if e.raw_os_error() == Some(26) && attempts < 20 => {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => panic!("failed to run native binary: {}", e),
            }
        };
        let _ = std::fs::remove_file(&path);
        out
    }

    fn main_bc(consts: Vec<Const>, code: Vec<Instr>, local_count: u16) -> Bytecode {
        Bytecode {
            consts,
            funcs: vec![Func {
                name: "main".to_string(),
                name_const_idx: 0,
                param_count: 0,
                local_count,
                code,
                effects: Vec::new(),
            }],
            entry: 0,
        }
    }

    #[test]
    fn native_region_enter_exit_balanced() {
        let bc = main_bc(
            vec![Const::Str("main".to_string())],
            vec![
                Instr::new(OP_REGION_ENTER, 0, 0, 0),
                Instr::new(OP_REGION_EXIT, 0, 0, 0),
                Instr::new(OP_PUSH_UNIT, 0, 0, 0),
                Instr::new(OP_RET, 0, 0, 0),
            ],
            0,
        );
        let out = run_native(&bc);
        assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn native_region_exit_without_enter_fails() {
        let bc = main_bc(
            vec![Const::Str("main".to_string())],
            vec![
                Instr::new(OP_REGION_EXIT, 0, 0, 0),
                Instr::new(OP_PUSH_UNIT, 0, 0, 0),
                Instr::new(OP_RET, 0, 0, 0),
            ],
            0,
        );
        let out = run_native(&bc);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("runtime error"));
    }

    #[test]
    fn native_region_exit_rolls_back_allocations() {
        // 在区域内拼接出字符串；退出区域后材质区已回滚，再用该 id 会被守卫拒绝。
        let bc = main_bc(
            vec![
                Const::Str("main".to_string()),
                Const::Str("ab".to_string()),
                Const::Str("cd".to_string()),
            ],
            vec![
                Instr::new(OP_PUSH_CONST, 0, 1, 0),
                Instr::new(OP_PUSH_CONST, 0, 2, 0),
                Instr::new(OP_REGION_ENTER, 0, 0, 0),
                Instr::new(OP_ADD, 0, 0, 0),
                Instr::new(OP_STORE, 0, 0, 0),
                Instr::new(OP_REGION_EXIT, 0, 0, 0),
                Instr::new(OP_LOAD, 0, 0, 0),
                Instr::new(OP_LEN, 0, 0, 0),
                Instr::new(OP_POP, 0, 0, 0),
                Instr::new(OP_PUSH_UNIT, 0, 0, 0),
                Instr::new(OP_RET, 0, 0, 0),
            ],
            1,
        );
        let out = run_native(&bc);
        assert!(!out.status.success(), "stale id after region exit must be rejected");
        assert!(String::from_utf8_lossy(&out.stderr).contains("runtime error"));
    }
}

#[cfg(test)]
mod target_table_tests {
    use super::*;

    #[test]
    fn target_table_covers_every_target_once() {
        let expected = [
            Target::Windows, Target::Linux, Target::LinuxAarch64, Target::WindowsAarch64,
            Target::MacosX86_64, Target::MacosAarch64, Target::Aarch64None, Target::Wasm32Wasi,
        ];
        assert_eq!(TARGETS.len(), expected.len());
        for t in expected {
            assert_eq!(TARGETS.iter().filter(|i| i.target == t).count(), 1, "{} must appear once", t.name());
            assert_eq!(t.info().target, t);
        }

        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut seen_short: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for i in TARGETS {
            assert!(seen.insert(i.name), "duplicate target name {}", i.name);
            assert!(seen_short.insert(i.short), "duplicate short name {}", i.short);
            for a in i.aliases {
                assert!(seen.insert(a), "alias collides with another target: {}", a);
            }
            for (m, reason) in i.rejected {
                assert!(STD_MODULES.contains(m), "rejected module {} is not in STD_MODULES", m);
                assert!(!reason.is_empty(), "empty reject reason for {}", m);
            }
        }

        for i in TARGETS {
            assert_eq!(Target::parse(i.name).unwrap(), i.target);
            for a in i.aliases {
                assert_eq!(Target::parse(a).unwrap(), i.target, "alias {}", a);
            }
            assert_eq!(std_support(i.target, "std::io"), ModSupport::Supported);
        }

        assert_eq!(std_support(Target::Aarch64None, "std::task"), ModSupport::Rejected);
        assert_eq!(std_support(Target::Aarch64None, "std::rand"), ModSupport::Rejected);
        assert_eq!(std_support(Target::Linux, "std::net"), ModSupport::Rejected);
        assert_eq!(std_support(Target::Linux, "std::mmio"), ModSupport::Rejected);
        assert_eq!(std_support(Target::Aarch64None, "std::mmio"), ModSupport::Supported);
    }
}
