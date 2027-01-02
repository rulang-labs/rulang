//! rulang 内置标准库：Batteries Included，零外部依赖。
//!
//! 每个能力同时提供 `std::<模块>::<函数>` 全称与高频短别名，
//! 编译期由 sema 校验参数个数，运行时由本模块统一分派。

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::OnceLock;
use std::env as std_env;
use std::fs as std_fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::value::{SendValue, Value};
use crate::vm::{index_get, index_set, Vm};

/// (规范名, 最少参数数, 最多参数数)
const BUILTIN_SPECS: &[(&str, usize, usize)] = &[
    // std::io
    ("std::io::print", 1, 1), ("std::io::println", 0, usize::MAX),
    ("std::io::eprint", 1, 1), ("std::io::eprintln", 0, usize::MAX),
    ("std::io::input", 0, 1), ("std::io::args", 0, 0), ("std::io::exit", 0, 1),
    ("std::io::read_line", 0, 0),
    ("std::io::flush", 0, 0), ("std::io::read_exact", 1, 1),
    // std::fs
    ("std::fs::read_file", 1, 1), ("std::fs::write_file", 2, 2),
    ("std::fs::read_bytes", 1, 1),
    ("std::fs::write_bytes", 2, 2),
    ("std::fs::append_file", 2, 2), ("std::fs::exists", 1, 1),
    ("std::fs::is_dir", 1, 1),
    ("std::fs::list_dir", 1, 1), ("std::fs::mkdir", 1, 1), ("std::fs::remove", 1, 1),
    ("std::fs::rename", 2, 2), ("std::fs::copy", 2, 2), ("std::fs::metadata", 1, 1),
    ("std::fs::open", 2, 2), ("std::fs::read_line", 1, 1), ("std::fs::read_all", 1, 1),
    ("std::fs::write", 2, 2), ("std::fs::close", 1, 1),
    // 字符串格式化
    ("std::core::format", 1, usize::MAX),
    // 容器常用方法
    ("std::core::index_of", 2, 2), ("std::core::insert", 3, 3), ("std::core::remove_at", 2, 2),
    ("std::core::sum", 1, 1), ("std::core::list_min", 1, 1), ("std::core::list_max", 1, 1),
    ("std::core::values", 1, 1), ("std::core::items", 1, 1), ("std::core::merge", 2, 2),
    // std::str
    ("std::str::len", 1, 1), ("std::str::split", 2, 2), ("std::str::join", 2, 2),
    ("std::str::trim", 1, 1), ("std::str::contains", 2, 2), ("std::str::find", 2, 2),
    ("std::str::replace", 3, 3), ("std::str::upper", 1, 1), ("std::str::lower", 1, 1),
    ("std::str::slice", 3, 3), ("std::str::chars", 1, 1),
    ("std::str::starts_with", 2, 2), ("std::str::ends_with", 2, 2),
    ("std::str::ord", 1, 1), ("std::str::chr", 1, 1),
    ("std::str::trim_start", 1, 1), ("std::str::trim_end", 1, 1),
    ("std::str::lines", 1, 1), ("std::str::repeat", 2, 2),
    ("std::str::count", 2, 2), ("std::str::split_whitespace", 1, 1),
    ("std::str::pad_left", 2, 3), ("std::str::pad_right", 2, 3),
    // 通用容器操作
    ("std::core::sort", 1, 1), ("std::core::reverse", 1, 1),
    // std::path
    ("std::path::join", 2, 2), ("std::path::basename", 1, 1), ("std::path::dirname", 1, 1),
    ("std::path::extension", 1, 1), ("std::path::is_absolute", 1, 1), ("std::path::normalize", 1, 1),
    // std::bytes
    ("std::bytes::from_str", 1, 1), ("std::bytes::to_str", 1, 1),
    ("std::bytes::push", 2, 2), ("std::bytes::get", 2, 2),
    ("std::bytes::set", 3, 3), ("std::bytes::concat", 2, 2), ("std::bytes::slice", 3, 3),
    // std::math
    ("std::math::abs", 1, 1), ("std::math::min", 2, 2), ("std::math::max", 2, 2),
    ("std::math::pow", 2, 2), ("std::math::sqrt", 1, 1), ("std::math::gcd", 2, 2),
    ("std::math::clamp", 3, 3),
    // std::rand
    ("std::rand::int", 2, 2),
    ("std::rand::bytes", 1, 1), ("std::rand::shuffle", 1, 1), ("std::rand::pick", 1, 1),
    // std::testing
    ("std::testing::seed", 1, 1),
    ("std::testing::arena_used", 0, 0),
    // std::hash
    ("std::hash::fnv1a", 1, 1), ("std::hash::sha256", 1, 1),
    // std::encoding
    ("std::encoding::base64_encode", 1, 1), ("std::encoding::base64_decode", 1, 1),
    ("std::encoding::hex_encode", 1, 1), ("std::encoding::hex_decode", 1, 1),
    ("std::encoding::utf16_encode", 1, 1), ("std::encoding::utf16_decode", 1, 1),
    ("std::encoding::url_encode", 1, 1), ("std::encoding::url_decode", 1, 1),
    // std::regex
    ("std::regex::is_match", 2, 2), ("std::regex::find", 2, 2),
    ("std::regex::find_all", 2, 2), ("std::regex::replace", 3, 3),
    // std::json
    ("std::json::parse", 1, 1), ("std::json::stringify", 1, 1),
    // std::time
    ("std::time::now_ms", 0, 0), ("std::time::now_sec", 0, 0),
    ("std::time::sleep_ms", 1, 1), ("std::time::format_utc", 1, 1),
    ("std::time::format_local", 1, 1),
    ("std::time::parse_utc", 1, 1),
    // std::process
    ("std::process::run", 2, 2),
    ("std::process::start", 2, 2), ("std::process::read_line", 1, 1),
    ("std::process::wait", 1, 1),
    // std::env
    ("std::env::get", 1, 1), ("std::env::set", 2, 2),
    ("std::env::cwd", 0, 0), ("std::env::all", 0, 0),
    // std::net
    ("std::net::http_get", 1, 1), ("std::net::http_post", 2, 2),
    ("std::net::tcp_connect", 3, 3),
    ("std::net::tcp_serve", 3, 4),
    ("std::net::tcp_listen", 2, 2), ("std::net::tcp_accept", 1, 1), ("std::net::tcp_open", 2, 2),
    ("std::net::tcp_read", 2, 2), ("std::net::tcp_write", 2, 2),
    ("std::net::udp_bind", 2, 2), ("std::net::udp_send", 4, 4), ("std::net::udp_recv", 2, 2),
    ("std::net::close", 1, 1), ("std::net::set_timeout", 2, 2), ("std::net::local_port", 1, 1),
    ("std::net::parse_http_header", 1, 1),
    // std::task
    ("std::task::spawn", 2, 2), ("std::task::join", 1, 1), ("std::task::wait_all", 0, 0),
    ("std::task::chan", 0, 0), ("std::task::send", 2, 2), ("std::task::recv", 1, 1),
    // std::assert
    ("std::assert::eq", 2, 2), ("std::assert::that", 1, 1), ("std::assert::fail", 1, 1),
    // std::mmio
    ("std::mmio::read8", 1, 1), ("std::mmio::write8", 2, 2),
    ("std::mmio::read16", 1, 1), ("std::mmio::write16", 2, 2),
    ("std::mmio::read32", 1, 1), ("std::mmio::write32", 2, 2),
    ("std::mmio::read64", 1, 1), ("std::mmio::write64", 2, 2),
    ("std::mmio::barrier", 0, 0),
    // std::atomic（最小语言级原子操作，见 K3）
    ("std::atomic::new", 1, 1), ("std::atomic::load", 1, 1),
    ("std::atomic::store", 2, 2), ("std::atomic::fetch_add", 2, 2),
    ("std::atomic::compare_exchange", 3, 3), ("std::atomic::fence", 0, 0),
    // 通用容器操作（放在 std::str 名字空间下亦可直接短用）
    ("std::core::type_of", 1, 1), ("std::core::to_str", 1, 1),
    ("std::core::to_int", 1, 1), ("std::core::to_bool", 1, 1),
    ("std::core::push", 2, 2), ("std::core::pop", 1, 1),
    ("std::core::get", 2, 2), ("std::core::set", 3, 3), ("std::core::slice", 3, 3),
    ("std::core::keys", 1, 1), ("std::core::has", 2, 2), ("std::core::del", 2, 2),
    ("std::core::concat", 2, 2), ("std::core::panic", 1, 1),
    ("std::core::clone", 1, 1),
    ("std::core::null_ptr", 0, 0),
    ("std::core::cstr", 1, 1),
    ("std::core::malloc", 1, 1),
    ("std::core::free", 1, 1),
    // G-3：原始指针读写（必须在 unsafe 块内使用）
    ("std::core::ptr_read_u8", 1, 1), ("std::core::ptr_read_u16", 1, 1),
    ("std::core::ptr_read_u32", 1, 1), ("std::core::ptr_read_u64", 1, 1),
    ("std::core::ptr_write_u8", 2, 2), ("std::core::ptr_write_u16", 2, 2),
    ("std::core::ptr_write_u32", 2, 2), ("std::core::ptr_write_u64", 2, 2),
    // 固定宽度整数显式转换（带范围检查）
    ("std::core::to_i8", 1, 1), ("std::core::to_i16", 1, 1), ("std::core::to_i32", 1, 1),
    ("std::core::to_u8", 1, 1), ("std::core::to_u16", 1, 1), ("std::core::to_u32", 1, 1),
    ("std::core::to_i64", 1, 1), ("std::core::to_u64", 1, 1),
    // std::option / std::result
    ("std::option::some", 1, 1), ("std::option::none", 0, 0),
    ("std::option::is_some", 1, 1), ("std::option::is_none", 1, 1),
    ("std::option::unwrap", 1, 1), ("std::option::unwrap_or", 2, 2),
    ("std::result::ok", 1, 1), ("std::result::err", 1, 1),
    ("std::result::is_ok", 1, 1), ("std::result::is_err", 1, 1),
    ("std::result::unwrap", 1, 1), ("std::result::unwrap_or", 2, 2),
    ("std::result::unwrap_err", 1, 1),
];

/// 短别名 → 规范名
const ALIASES: &[(&str, &str)] = &[
    ("print", "std::io::print"), ("println", "std::io::println"),
    ("eprint", "std::io::eprint"), ("eprintln", "std::io::eprintln"),
    ("read_line", "std::io::read_line"),
    ("flush", "std::io::flush"), ("read_exact", "std::io::read_exact"),
    ("format", "std::core::format"),
    ("index_of", "std::core::index_of"), ("insert", "std::core::insert"),
    ("remove_at", "std::core::remove_at"), ("sum", "std::core::sum"),
    ("list_min", "std::core::list_min"), ("list_max", "std::core::list_max"),
    ("values", "std::core::values"), ("items", "std::core::items"),
    ("merge", "std::core::merge"),
    ("parse_utc", "std::time::parse_utc"),
    ("input", "std::io::input"), ("args", "std::io::args"), ("exit", "std::io::exit"),
    ("read_file", "std::fs::read_file"), ("write_file", "std::fs::write_file"),
    ("write_bytes", "std::fs::write_bytes"),
    ("append_file", "std::fs::append_file"), ("file_exists", "std::fs::exists"),
    ("is_dir", "std::fs::is_dir"),
    ("list_dir", "std::fs::list_dir"), ("mkdir", "std::fs::mkdir"), ("remove_file", "std::fs::remove"),
    ("len", "std::str::len"), ("split", "std::str::split"), ("join", "std::str::join"),
    ("trim", "std::str::trim"), ("contains", "std::str::contains"), ("find", "std::str::find"),
    ("replace", "std::str::replace"), ("upper", "std::str::upper"), ("lower", "std::str::lower"),
    ("slice", "std::core::slice"), ("chars", "std::str::chars"),
    ("starts_with", "std::str::starts_with"), ("ends_with", "std::str::ends_with"),
    ("ord", "std::str::ord"), ("chr", "std::str::chr"),
    ("trim_start", "std::str::trim_start"), ("trim_end", "std::str::trim_end"),
    ("lines", "std::str::lines"), ("repeat", "std::str::repeat"),
    ("count", "std::str::count"), ("split_whitespace", "std::str::split_whitespace"),
    ("pad_left", "std::str::pad_left"), ("pad_right", "std::str::pad_right"),
    ("sort", "std::core::sort"), ("reverse", "std::core::reverse"),
    ("bytes_of", "std::bytes::from_str"), ("text_of", "std::bytes::to_str"),
    ("abs", "std::math::abs"), ("min", "std::math::min"), ("max", "std::math::max"),
    ("pow", "std::math::pow"), ("sqrt", "std::math::sqrt"), ("gcd", "std::math::gcd"),
    ("clamp", "std::math::clamp"),
    ("rand_int", "std::rand::int"), ("rand_bytes", "std::rand::bytes"),
    ("shuffle", "std::rand::shuffle"), ("pick", "std::rand::pick"),
    ("fnv1a", "std::hash::fnv1a"), ("sha256", "std::hash::sha256"),
    ("base64_encode", "std::encoding::base64_encode"), ("base64_decode", "std::encoding::base64_decode"),
    ("hex_encode", "std::encoding::hex_encode"), ("hex_decode", "std::encoding::hex_decode"),
    ("utf16_encode", "std::encoding::utf16_encode"), ("utf16_decode", "std::encoding::utf16_decode"),
    ("url_encode", "std::encoding::url_encode"), ("url_decode", "std::encoding::url_decode"),
    ("json_parse", "std::json::parse"), ("json_stringify", "std::json::stringify"),
    ("now_ms", "std::time::now_ms"), ("now_sec", "std::time::now_sec"),
    ("sleep_ms", "std::time::sleep_ms"), ("format_utc", "std::time::format_utc"),
    ("format_local", "std::time::format_local"),
    ("env_get", "std::env::get"), ("env_set", "std::env::set"), ("cwd", "std::env::cwd"),
    ("http_get", "std::net::http_get"), ("http_post", "std::net::http_post"),
    ("task_spawn", "std::task::spawn"), ("task_join", "std::task::join"), ("wait_all", "std::task::wait_all"),
    ("task_chan", "std::task::chan"), ("task_send", "std::task::send"), ("task_recv", "std::task::recv"),
    ("assert", "std::assert::that"), ("panic", "std::core::panic"),
    ("type_of", "std::core::type_of"), ("str", "std::core::to_str"),
    ("int", "std::core::to_int"), ("bool", "std::core::to_bool"),
    ("push", "std::core::push"), ("pop", "std::core::pop"),
    ("get", "std::core::get"), ("set", "std::core::set"),
    ("keys", "std::core::keys"), ("has", "std::core::has"), ("del", "std::core::del"),
    ("concat", "std::core::concat"),
    ("clone", "std::core::clone"),
    ("null_ptr", "std::core::null_ptr"),
    ("cstr", "std::core::cstr"),
    ("malloc", "std::core::malloc"),
    ("free", "std::core::free"),
    ("ptr_read_u8", "std::core::ptr_read_u8"), ("ptr_read_u16", "std::core::ptr_read_u16"),
    ("ptr_read_u32", "std::core::ptr_read_u32"), ("ptr_read_u64", "std::core::ptr_read_u64"),
    ("ptr_write_u8", "std::core::ptr_write_u8"), ("ptr_write_u16", "std::core::ptr_write_u16"),
    ("ptr_write_u32", "std::core::ptr_write_u32"), ("ptr_write_u64", "std::core::ptr_write_u64"),
    ("mmio_read32", "std::mmio::read32"), ("mmio_write32", "std::mmio::write32"),
    ("mmio_read64", "std::mmio::read64"), ("mmio_write64", "std::mmio::write64"),
    ("mmio_barrier", "std::mmio::barrier"),
    ("mmio_read8", "std::mmio::read8"), ("mmio_write8", "std::mmio::write8"),
    ("mmio_read16", "std::mmio::read16"), ("mmio_write16", "std::mmio::write16"),
    ("i8", "std::core::to_i8"), ("i16", "std::core::to_i16"), ("i32", "std::core::to_i32"),
    ("u8", "std::core::to_u8"), ("u16", "std::core::to_u16"), ("u32", "std::core::to_u32"),
    ("i64", "std::core::to_i64"), ("u64", "std::core::to_u64"),
    ("some", "std::option::some"), ("none", "std::option::none"),
    ("is_some", "std::option::is_some"), ("is_none", "std::option::is_none"),
    ("unwrap", "std::option::unwrap"), ("unwrap_or", "std::option::unwrap_or"),
    ("ok", "std::result::ok"), ("err", "std::result::err"),
    ("is_ok", "std::result::is_ok"), ("is_err", "std::result::is_err"),
    ("unwrap_err", "std::result::unwrap_err"),
];

pub fn builtin_arities() -> HashMap<String, (usize, usize)> {
    let mut m = HashMap::new();
    for (name, min, max) in BUILTIN_SPECS {
        m.insert((*name).to_string(), (*min, *max));
    }
    for (short, full) in ALIASES {
        if let Some(&arity) = m.get(*full) {
            m.insert((*short).to_string(), arity);
        }
    }
    m
}

/// 把短别名还原为 `std::<模块>::<函数>` 规范名。
pub fn canonical_name(name: &str) -> &str {
    static ALIAS_MAP: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    let map = ALIAS_MAP.get_or_init(|| ALIASES.iter().copied().collect());
    map.get(name).copied().unwrap_or(name)
}

/// G-3：把指针值换算成 VM 原始内存下标（空指针 / 越界都报错）。
fn raw_offset(vm: &Vm, addr: &Value, width: usize) -> Result<usize, String> {
    let addr = match addr {
        Value::Int(n) => *n,
        other => return Err(format!("pointer must be an int address, got `{}`", other.type_name())),
    };
    if addr <= 0 { return Err("null pointer dereference".to_string()); }
    let base = crate::vm::RAW_BASE;
    if (addr as u64) < base { return Err(format!("invalid pointer 0x{:x}", addr)); }
    let off = (addr as u64 - base) as usize;
    if off.saturating_add(width) > vm.raw_mem.len() {
        return Err(format!("pointer out of bounds at 0x{:x}", addr));
    }
    Ok(off)
}

fn raw_read(vm: &Vm, addr: &Value, width: usize) -> Result<Value, String> {
    let off = raw_offset(vm, addr, width)?;
    let mut v: u64 = 0;
    for i in 0..width {
        v |= (vm.raw_mem[off + i] as u64) << (8 * i);
    }
    Ok(Value::Int(v as i64))
}

fn raw_write(vm: &mut Vm, addr: &Value, val: &Value, width: usize) -> Result<Value, String> {
    let v = match val {
        Value::Int(n) => *n,
        other => return Err(format!("pointer write expects an int value, got `{}`", other.type_name())),
    };
    let off = raw_offset(vm, addr, width)?;
    let bytes = v.to_le_bytes();
    vm.raw_mem[off..off + width].copy_from_slice(&bytes[..width]);
    Ok(Value::Unit)
}

fn width_checked_int(v: &Value, lo: i64, hi: i64) -> Result<Value, String> {
    let n = v.as_int()?;    if n < lo || n > hi {
        return Err(format!("integer {} is outside range {}..={}", n, lo, hi));
    }
    Ok(Value::Int(n))
}

/// 内置函数统一分派。
/// 语言级原子单元（K3）：句柄 → AtomicI64。
fn atomic_registry() -> &'static std::sync::Mutex<Vec<std::sync::atomic::AtomicI64>> {
    static ATOMICS: OnceLock<std::sync::Mutex<Vec<std::sync::atomic::AtomicI64>>> = OnceLock::new();
    ATOMICS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

fn atomic_index(raw: i64) -> Result<usize, String> {
    if raw < 0 {
        return Err(format!("invalid atomic handle {}", raw));
    }
    Ok(raw as usize)
}

/// option/result 在 VM 中的表示：两元素列表 `[tag, payload]`，tag=1 表示 some/ok，0 表示 none/err。
pub fn option_tag(v: &Value) -> i64 {
    match v {
        Value::List(id) => crate::arena::with_list(*id, |items| match items.first() {
            Some(Value::Int(t)) => *t,
            _ => 0,
        }),
        _ => 0,
    }
}

/// 取 option/result 的载荷（没有载荷时为 unit）。
pub fn option_payload(v: &Value) -> Value {
    match v {
        Value::List(id) => crate::arena::with_list(*id, |items| items.get(1).cloned().unwrap_or(Value::Unit)),
        _ => Value::Unit,
    }
}

pub fn call_builtin(vm: &mut Vm, name: &str, args: Vec<Value>) -> Result<Value, String> {
    let name = canonical_name(name);
    // 参数个数防御性校验（正常已由 sema 检查）
    static SPEC_MAP: OnceLock<HashMap<&'static str, (usize, usize)>> = OnceLock::new();
    let specs = SPEC_MAP.get_or_init(|| {
        BUILTIN_SPECS.iter().map(|(n, min, max)| (*n, (*min, *max))).collect()
    });
    if let Some(&(min, max)) = specs.get(name) {
        if args.len() < min || args.len() > max {
            return Err(format!("builtin `{}` argument count mismatch", name));
        }
    }
    let a = args;
    match name {
        // ── std::io ──
        "std::io::print" => { vm.emit(&a[0].to_display()); Ok(Value::Unit) }
        "std::io::eprint" => { eprint!("{}", a[0].to_display()); Ok(Value::Unit) }
        "std::io::eprintln" => {
            let line: Vec<String> = a.iter().map(|v| v.to_display()).collect();
            eprintln!("{}", line.join(" "));
            Ok(Value::Unit)
        }
        "std::core::format" => {
            let tmpl = a[0].to_display();
            let mut out = String::new();
            let chars: Vec<char> = tmpl.chars().collect();
            let mut argi = 1usize;
            let mut i = 0usize;
            while i < chars.len() {
                let c = chars[i];
                if c == '{' && i + 1 < chars.len() && chars[i + 1] == '{' { out.push('{'); i += 2; continue; }
                if c == '}' && i + 1 < chars.len() && chars[i + 1] == '}' { out.push('}'); i += 2; continue; }
                if c == '{' && i + 1 < chars.len() && chars[i + 1] == '}' {
                    if argi >= a.len() {
                        return Err(format!("format: not enough arguments for `{{}}` (template `{}`)", tmpl));
                    }
                    out.push_str(&a[argi].to_display());
                    argi += 1;
                    i += 2;
                    continue;
                }
                out.push(c);
                i += 1;
            }
            Ok(Value::str(out))
        }
        "std::io::println" => {
            let line: Vec<String> = a.iter().map(|v| v.to_display()).collect();
            vm.emit_line(&line.join(" "));
            Ok(Value::Unit)
        }
        "std::io::input" => {
            if a.len() == 1 { vm.emit(&a[0].to_display()); }
            io::stdout().flush().ok();
            let mut s = String::new();
            io::stdin().read_line(&mut s).map_err(|e| format!("failed to read input: {}", e))?;
            Ok(Value::str(s.trim_end_matches(['\r', '\n'])))
        }
        "std::io::args" => Ok(Value::list(vm.args.iter().map(|s| Value::str(s.clone())).collect())),
        "std::io::exit" => {
            let code = if a.is_empty() { 0 } else { a[0].as_int()? as i32 };
            std::process::exit(code);
        }
        "std::io::read_line" => {
            io::stdout().flush().ok();
            let mut s = String::new();
            let n = io::stdin().read_line(&mut s).map_err(|e| format!("failed to read stdin: {}", e))?;
            if n == 0 { return Ok(Value::str(String::new())); }
            Ok(Value::str(s.trim_end_matches(['\r', '\n']).to_string()))
        }
        // P12-1：显式刷新 stdout / stderr（`print` 不换行时内容可能还在缓冲区里）。
        "std::io::flush" => {
            io::stdout().flush().ok();
            io::stderr().flush().ok();
            Ok(Value::Unit)
        }
        // P12-2：按字节数从 stdin 读满 n 字节（LSP 的 Content-Length 帧体就是定长字节）。
        "std::io::read_exact" => {
            let n = a[0].as_int()?;
            if n < 0 { return Err("read_exact size must be non-negative".to_string()); }
            let mut buf = vec![0u8; n as usize];
            io::stdin().read_exact(&mut buf).map_err(|e| format!("failed to read stdin: {}", e))?;
            String::from_utf8(buf)
                .map(Value::str)
                .map_err(|_| "read_exact: input is not valid UTF-8".to_string())
        }

        // ── std::fs ──
        "std::fs::read_bytes" => {
            let p = a[0].as_str()?;
            let raw = std_fs::read(&p).map_err(|e| format!("failed to read file `{}`: {}", p, e))?;
            Ok(Value::bytes(raw))
        }
        "std::fs::read_file" => {
            let p = a[0].as_str()?;
            let s = std_fs::read_to_string(&p).map_err(|e| format!("failed to read file `{}`: {}", p, e))?;
            Ok(Value::str(s))
        }
        "std::fs::write_file" => {
            let p = a[0].as_str()?;
            let s = a[1].to_display();
            std_fs::write(&p, s.as_bytes()).map_err(|e| format!("failed to write file `{}`: {}", p, e))?;
            Ok(Value::Int(s.len() as i64))
        }
        "std::fs::write_bytes" => {
            let p = a[0].as_str()?;
            let raw = match &a[1] {
                Value::Bytes(b) => crate::arena::with_bytes(*b, |v| v.clone()),
                other => return Err(format!("write_bytes expects bytes, got `{}`", other.type_name())),
            };
            std_fs::write(&p, &raw).map_err(|e| format!("failed to write file `{}`: {}", p, e))?;
            Ok(Value::Int(raw.len() as i64))
        }
        "std::fs::append_file" => {
            let p = a[0].as_str()?;
            let s = a[1].to_display();
            let mut f = std_fs::OpenOptions::new().create(true).append(true).open(&p)
                .map_err(|e| format!("failed to append to file `{}`: {}", p, e))?;
            f.write_all(s.as_bytes()).map_err(|e| format!("failed to append to file `{}`: {}", p, e))?;
            Ok(Value::Int(s.len() as i64))
        }
        "std::fs::exists" => Ok(Value::Bool(Path::new(&a[0].as_str()?).exists())),
        "std::fs::is_dir" => Ok(Value::Bool(Path::new(&a[0].as_str()?).is_dir())),
        "std::fs::list_dir" => {
            let p = a[0].as_str()?;
            let mut names: Vec<String> = std_fs::read_dir(&p)
                .map_err(|e| format!("failed to list directory `{}`: {}", p, e))?
                .filter_map(|e| e.ok().and_then(|e| e.file_name().into_string().ok()))
                .collect();
            names.sort(); // 确定性顺序
            Ok(Value::list(names.into_iter().map(Value::str).collect()))
        }
        "std::fs::mkdir" => {
            let p = a[0].as_str()?;
            std_fs::create_dir_all(&p).map_err(|e| format!("failed to create directory `{}`: {}", p, e))?;
            Ok(Value::Unit)
        }
        "std::fs::rename" => {
            let from = a[0].as_str()?;
            let to = a[1].as_str()?;
            std_fs::rename(&from, &to)
                .map_err(|e| format!("failed to rename `{}` -> `{}`: {}", from, to, e))?;
            Ok(Value::Unit)
        }
        "std::fs::copy" => {
            let from = a[0].as_str()?;
            let to = a[1].as_str()?;
            let n = std_fs::copy(&from, &to)
                .map_err(|e| format!("failed to copy `{}` -> `{}`: {}", from, to, e))?;
            Ok(Value::Int(n as i64))
        }
        "std::fs::metadata" => {
            let p = a[0].as_str()?;
            let md = std_fs::metadata(&p).map_err(|e| format!("failed to stat `{}`: {}", p, e))?;
            let mtime_ms = md.modified().ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            Ok(Value::map(vec![
                ("size".to_string(), Value::Int(md.len() as i64)),
                ("is_dir".to_string(), Value::Bool(md.is_dir())),
                ("modified".to_string(), Value::Int(mtime_ms)),
            ]))
        }
        "std::fs::open" => {
            let p = a[0].as_str()?;
            let mode = a[1].as_str()?;
            let mut opts = std_fs::OpenOptions::new();
            match mode.as_str() {
                "r" => { opts.read(true); }
                "w" => { opts.write(true).create(true).truncate(true); }
                "a" => { opts.append(true).create(true); }
                "rw" => { opts.read(true).write(true).create(true); }
                other => return Err(format!("fs::open: unsupported mode `{}` (use r/w/a/rw)", other)),
            }
            let f = opts.open(&p).map_err(|e| format!("failed to open `{}`: {}", p, e))?;
            let id = next_file_handle();
            file_handles().lock().map_err(|_| "file handle table poisoned".to_string())?.insert(id, f);
            Ok(Value::Int(id))
        }
        "std::fs::read_line" => {
            let id = a[0].as_int()?;
            let mut table = file_handles().lock().map_err(|_| "file handle table poisoned".to_string())?;
            let f = table.get_mut(&id).ok_or_else(|| format!("invalid file handle {}", id))?;
            Ok(Value::str(read_line_from_file(f)))
        }
        "std::fs::read_all" => {
            let id = a[0].as_int()?;
            let mut table = file_handles().lock().map_err(|_| "file handle table poisoned".to_string())?;
            let f = table.get_mut(&id).ok_or_else(|| format!("invalid file handle {}", id))?;
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).map_err(|e| format!("failed to read handle {}: {}", id, e))?;
            Ok(Value::bytes(buf))
        }
        "std::fs::write" => {
            let id = a[0].as_int()?;
            let mut table = file_handles().lock().map_err(|_| "file handle table poisoned".to_string())?;
            let f = table.get_mut(&id).ok_or_else(|| format!("invalid file handle {}", id))?;
            let data: Vec<u8> = match &a[1] {
                Value::Bytes(b) => crate::arena::with_bytes(*b, |v| v.clone()),
                other => other.to_display().into_bytes(),
            };
            f.write_all(&data).map_err(|e| format!("failed to write handle {}: {}", id, e))?;
            Ok(Value::Int(data.len() as i64))
        }
        "std::fs::close" => {
            let id = a[0].as_int()?;
            let mut table = file_handles().lock().map_err(|_| "file handle table poisoned".to_string())?;
            table.remove(&id).ok_or_else(|| format!("invalid file handle {}", id))?;
            Ok(Value::Unit)
        }
        "std::process::run" => {
            let prog = a[0].as_str()?;
            let args: Vec<String> = match &a[1] {
                Value::List(l) => crate::arena::with_list(*l, |v| v.iter().map(|x| x.to_display()).collect()),
                other => return Err(format!("process::run expects a list of arguments, got `{}`", other.type_name())),
            };
            let out = std::process::Command::new(&prog).args(&args).output()
                .map_err(|e| format!("failed to run `{}`: {}", prog, e))?;
            Ok(Value::map(vec![
                ("code".to_string(), Value::Int(out.status.code().unwrap_or(-1) as i64)),
                ("stdout".to_string(), Value::str(String::from_utf8_lossy(&out.stdout).to_string())),
                ("stderr".to_string(), Value::str(String::from_utf8_lossy(&out.stderr).to_string())),
            ]))
        }
        "std::process::start" => {
            let prog = a[0].as_str()?;
            let args: Vec<String> = match &a[1] {
                Value::List(l) => crate::arena::with_list(*l, |v| v.iter().map(|x| x.to_display()).collect()),
                other => return Err(format!("process::start expects a list of arguments, got `{}`", other.type_name())),
            };
            let child = std::process::Command::new(&prog).args(&args)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| format!("failed to start `{}`: {}", prog, e))?;
            let id = next_proc_handle();
            proc_handles().lock().map_err(|_| "process handle table poisoned".to_string())?.insert(id, child);
            Ok(Value::Int(id))
        }
        "std::process::read_line" => {
            let id = a[0].as_int()?;
            let mut table = proc_handles().lock().map_err(|_| "process handle table poisoned".to_string())?;
            let child = table.get_mut(&id).ok_or_else(|| format!("invalid process handle {}", id))?;
            let stdout = child.stdout.as_mut().ok_or("process has no stdout pipe")?;
            let mut buf: Vec<u8> = Vec::new();
            let mut b = [0u8; 1];
            loop {
                match stdout.read(&mut b) {
                    Ok(0) => break,
                    Ok(_) => {
                        if b[0] == b'\n' { break; }
                        buf.push(b[0]);
                    }
                    Err(_) => break,
                }
            }
            if buf.last() == Some(&b'\r') { buf.pop(); }
            Ok(Value::str(String::from_utf8_lossy(&buf).to_string()))
        }
        "std::process::wait" => {
            let id = a[0].as_int()?;
            let child = proc_handles().lock().map_err(|_| "process handle table poisoned".to_string())?.remove(&id)
                .ok_or_else(|| format!("invalid process handle {}", id))?;
            let status = child.wait_with_output().map_err(|e| format!("failed to wait process {}: {}", id, e))?;
            Ok(Value::Int(status.status.code().unwrap_or(-1) as i64))
        }
        "std::time::parse_utc" => Ok(Value::Int(parse_utc(&a[0].as_str()?)?)),
        "std::fs::remove" => {
            let p = a[0].as_str()?;
            if Path::new(&p).is_dir() {
                std_fs::remove_dir_all(&p)
            } else {
                std_fs::remove_file(&p)
            }
            .map_err(|e| format!("failed to remove `{}`: {}", p, e))?;
            Ok(Value::Unit)
        }

        // ── std::str ──
        "std::str::len" => Ok(Value::Int(match &a[0] {
            Value::Str(s) => s.chars().count() as i64,
            Value::Bytes(b) => crate::arena::with_bytes(*b, |v| v.len() as i64),
            Value::List(l) => crate::arena::with_list(*l, |v| v.len() as i64),
            Value::Map(m) => crate::arena::with_map(*m, |v| v.len() as i64),
            other => return Err(format!("`{}` does not support len()", other.type_name())),
        })),
        "std::str::split" => {
            let s = a[0].as_str()?;
            let sep = a[1].as_str()?;
            let parts: Vec<Value> = if sep.is_empty() {
                s.chars().map(|c| Value::str(c.to_string())).collect()
            } else {
                s.split(&sep).map(Value::str).collect()
            };
            Ok(Value::list(parts))
        }
        "std::str::join" => {
            let sep = a[1].as_str()?;
            let items = match &a[0] {
                Value::List(l) => crate::arena::with_list(*l, |v| v.iter().map(|x| x.to_display()).collect::<Vec<_>>()),
                other => return Err(format!("join expects a list as its first argument, got `{}`", other.type_name())),
            };
            Ok(Value::str(items.join(&sep)))
        }
        "std::str::trim" => Ok(Value::str(a[0].as_str()?.trim())),
        "std::str::contains" => {
            let s = a[0].as_str()?;
            let sub = a[1].as_str()?;
            let ok = match &a[0] {
                Value::List(l) => crate::arena::with_list(*l, |v| v.iter().any(|x| x.value_eq(&a[1]))),
                Value::Map(m) => a[1].with_key(|k| crate::arena::with_map(*m, |mm| mm.contains_key(k))),
                _ => s.contains(&sub),
            };
            Ok(Value::Bool(ok))
        }
        "std::str::find" => {
            let s = a[0].as_str()?;
            let sub = a[1].as_str()?;
            Ok(Value::Int(s.find(&sub).map(|i| i as i64).unwrap_or(-1)))
        }
        "std::str::replace" => Ok(Value::str(
            a[0].as_str()?.replace(&a[1].as_str()?, &a[2].as_str()?)
        )),
        "std::str::upper" => Ok(Value::str(a[0].as_str()?.to_uppercase())),
        "std::str::lower" => Ok(Value::str(a[0].as_str()?.to_lowercase())),
        "std::str::slice" => {
            let start = a[1].as_int()?.max(0) as usize;
            let end = a[2].as_int()?.max(0) as usize;
            match &a[0] {
                Value::Str(s) => {
                    let cs: Vec<char> = s.chars().collect();
                    let e = end.min(cs.len());
                    let st = start.min(e);
                    Ok(Value::str(cs[st..e].iter().collect::<String>()))
                }
                Value::List(l) => {
                    let out = crate::arena::with_list(*l, |b| {
                        let e = end.min(b.len());
                        let st = start.min(e);
                        b[st..e].to_vec()
                    });
                    Ok(Value::list(out))
                }
                Value::Bytes(b) => {
                    let out = crate::arena::with_bytes(*b, |b| {
                        let e = end.min(b.len());
                        let st = start.min(e);
                        b[st..e].to_vec()
                    });
                    Ok(Value::bytes(out))
                }
                other => Err(format!("slice does not support `{}`", other.type_name())),
            }
        }
        "std::str::chars" => Ok(Value::list(
            a[0].as_str()?.chars().map(|c| Value::str(c.to_string())).collect()
        )),
        "std::str::starts_with" => Ok(Value::Bool(a[0].as_str()?.starts_with(&a[1].as_str()?))),
        "std::str::ends_with" => Ok(Value::Bool(a[0].as_str()?.ends_with(&a[1].as_str()?))),
        "std::str::ord" => {
            let s = a[0].as_str()?;
            let c = s.chars().next().ok_or("ord requires a non-empty string")?;
            Ok(Value::Int(c as i64))
        }
        "std::str::chr" => {
            let i = a[0].as_int()?;
            let c = char::from_u32(i as u32).ok_or("chr argument is not a valid Unicode code point")?;
            Ok(Value::str(c.to_string()))
        }
        "std::str::trim_start" => Ok(Value::str(a[0].as_str()?.trim_start())),
        "std::str::trim_end" => Ok(Value::str(a[0].as_str()?.trim_end())),
        "std::str::lines" => {
            let s = a[0].as_str()?;
            let out = s.lines().map(|l| Value::str(l.to_string())).collect();
            Ok(Value::list(out))
        }
        "std::str::repeat" => {
            let s = a[0].as_str()?;
            let n = a[1].as_int()?;
            if n < 0 { return Err("str::repeat requires a non-negative count".to_string()); }
            if n as usize * s.len() > 16_000_000 {
                return Err("str::repeat result exceeds 16 MB limit".to_string());
            }
            Ok(Value::str(s.repeat(n as usize)))
        }
        "std::str::count" => {
            let s = a[0].as_str()?;
            let sub = a[1].as_str()?;
            if sub.is_empty() { return Err("str::count requires a non-empty needle".to_string()); }
            Ok(Value::Int(s.matches(&sub).count() as i64))
        }
        "std::str::split_whitespace" => {
            let s = a[0].as_str()?;
            Ok(Value::list(s.split_whitespace().map(|w| Value::str(w.to_string())).collect()))
        }
        "std::str::pad_left" | "std::str::pad_right" => {
            let s = a[0].as_str()?;
            let width = a[1].as_int()?;
            if width < 0 { return Err("pad width must be non-negative".to_string()); }
            let pad: String = if a.len() > 2 { a[2].as_str()? } else { " ".to_string() };
            let pad_char = pad.chars().next().unwrap_or(' ');
            let len = s.chars().count();
            let target = width as usize;
            if len >= target { return Ok(Value::str(s)); }
            let fill: String = std::iter::repeat(pad_char).take(target - len).collect();
            if name == "std::str::pad_left" {
                Ok(Value::str(format!("{}{}", fill, s)))
            } else {
                Ok(Value::str(format!("{}{}", s, fill)))
            }
        }
        "std::core::sort" => {
            let items = match &a[0] {
                Value::List(l) => crate::arena::with_list(*l, |v| v.clone()),
                other => return Err(format!("sort expects list, got `{}`", other.type_name())),
            };
            // 只支持同质 int 或 str 列表；混合类型报错。
            let all_int = items.iter().all(|v| matches!(v, Value::Int(_)));
            let all_str = items.iter().all(|v| matches!(v, Value::Str(_)));
            if !all_int && !all_str {
                return Err("sort expects a list of all ints or all strings".to_string());
            }
            let mut out = items;
            if all_int {
                out.sort_by_key(|v| match v { Value::Int(n) => *n, _ => 0 });
            } else {
                out.sort_by(|x, y| match (x, y) {
                    (Value::Str(p), Value::Str(q)) => p.cmp(q),
                    _ => std::cmp::Ordering::Equal,
                });
            }
            Ok(Value::list(out))
        }
        "std::core::reverse" => {
            let mut items = match &a[0] {
                Value::List(l) => crate::arena::with_list(*l, |v| v.clone()),
                Value::Str(s) => s.chars().map(|c| Value::str(c.to_string())).collect(),
                other => return Err(format!("reverse expects list or str, got `{}`", other.type_name())),
            };
            items.reverse();
            Ok(Value::list(items))
        }
        "std::path::join" => {
            let p = std::path::Path::new(&a[0].as_str()?).join(a[1].as_str()?);
            Ok(Value::str(p.to_string_lossy().to_string()))
        }
        "std::path::basename" => {
            let s = a[0].as_str()?;
            let name = std::path::Path::new(&s).file_name().map(|x| x.to_string_lossy().to_string())
                .unwrap_or_else(|| s.clone());
            Ok(Value::str(name))
        }
        "std::path::dirname" => {
            let s = a[0].as_str()?;
            let d = std::path::Path::new(&s).parent().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
            Ok(Value::str(d))
        }
        "std::path::extension" => {
            let s = a[0].as_str()?;
            let e = std::path::Path::new(&s).extension().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
            Ok(Value::str(e))
        }
        "std::path::is_absolute" => Ok(Value::Bool(std::path::Path::new(&a[0].as_str()?).is_absolute())),
        "std::path::normalize" => {
            let s = a[0].as_str()?;
            let mut parts: Vec<String> = Vec::new();
            let absolute = s.starts_with('/');
            for seg in s.split('/') {
                if seg.is_empty() || seg == "." { continue; }
                if seg == ".." {
                    if let Some(last) = parts.last() {
                        if last != ".." { parts.pop(); continue; }
                    }
                    if absolute { continue; }
                }
                parts.push(seg.to_string());
            }
            let joined = parts.join("/");
            if absolute { Ok(Value::str(format!("/{}", joined))) } else if joined.is_empty() { Ok(Value::str(".".to_string())) } else { Ok(Value::str(joined)) }
        }

        // ── std::bytes ──
        "std::bytes::from_str" => Ok(Value::bytes(a[0].to_display().into_bytes())),
        "std::bytes::to_str" => match &a[0] {
            Value::Bytes(b) => Ok(Value::str(String::from_utf8_lossy(&crate::arena::with_bytes(*b, |v| v.clone())).to_string())),
            other => Err(format!("to_str expects bytes, got `{}`", other.type_name())),
        },
        "std::bytes::push" => match &a[0] {
            Value::Bytes(b) => {
                let v = a[1].as_int()?;
                if !(0..=255).contains(&v) { return Err("byte value must be in 0..=255".to_string()); }
                crate::arena::with_bytes_mut(*b, |buf| buf.push(v as u8));
                Ok(Value::Unit)
            }
            Value::List(l) => { crate::arena::with_list_mut(*l, |v| v.push(a[1].clone())); Ok(Value::Unit) }
            other => Err(format!("push does not support `{}`", other.type_name())),
        },
        "std::bytes::get" => index_get(&a[0], &a[1]),
        "std::bytes::set" => { index_set(&a[0], &a[1], &a[2])?; Ok(Value::Unit) }
        "std::bytes::concat" => match (&a[0], &a[1]) {
            (Value::Bytes(x), Value::Bytes(y)) => {
                let mut out = crate::arena::with_bytes(*x, |v| v.clone());
                out.extend_from_slice(&crate::arena::with_bytes(*y, |v| v.clone()));
                Ok(Value::bytes(out))
            }
            (Value::List(x), Value::List(y)) => {
                let mut out = crate::arena::with_list(*x, |v| v.clone());
                out.extend(crate::arena::with_list(*y, |v| v.iter().cloned().collect::<Vec<_>>()));
                Ok(Value::list(out))
            }
            _ => Err("concat expects bytes or list values of the same type".to_string()),
        },
        "std::bytes::slice" => {
            let p = crate::stdlib::call_builtin(vm, "std::str::slice", a)?;
            Ok(p)
        }

        // ── std::math ──
        "std::math::abs" => Ok(Value::Int(a[0].as_int()?.abs())),
        "std::math::min" => Ok(Value::Int(a[0].as_int()?.min(a[1].as_int()?))),
        "std::math::max" => Ok(Value::Int(a[0].as_int()?.max(a[1].as_int()?))),
        "std::math::pow" => {
            let mut base = a[0].as_int()?;
            let mut exp = a[1].as_int()?;
            if exp < 0 { return Err("pow does not support negative exponents yet (integers only)".to_string()); }
            let mut res = 1i64;
            while exp > 0 {
                if exp & 1 == 1 {
                    res = res.checked_mul(base).ok_or("pow integer overflow")?;
                }
                exp >>= 1;
                if exp > 0 { base = base.checked_mul(base).ok_or("pow integer overflow")?; }
            }
            Ok(Value::Int(res))
        }
        "std::math::sqrt" => {
            let n = a[0].as_int()?;
            if n < 0 { return Err("sqrt argument must not be negative".to_string()); }
            Ok(Value::Int((n as f64).sqrt() as i64))
        }
        "std::math::gcd" => {
            let mut x = a[0].as_int()?.abs();
            let mut y = a[1].as_int()?.abs();
            while y != 0 { let t = x % y; x = y; y = t; }
            Ok(Value::Int(x))
        }
        "std::math::clamp" => {
            let v = a[0].as_int()?;
            let lo = a[1].as_int()?;
            let hi = a[2].as_int()?;
            if lo > hi {
                return Err(format!("math::clamp requires min <= max, got min={} max={}", lo, hi));
            }
            Ok(Value::Int(v.clamp(lo, hi)))
        }

        // ── std::rand（操作系统密码学安全随机数） ──
        "std::rand::int" => {
            let lo = a[0].as_int()?;
            let hi = a[1].as_int()?;
            if hi <= lo { return Err("rand::int(lo, hi) requires hi > lo".to_string()); }
            let span = hi.wrapping_sub(lo) as u64;
            Ok(Value::Int(lo.wrapping_add(random_below(span)? as i64)))
        }
        "std::rand::bytes" => {
            let n = a[0].as_int()?;
            if n < 0 || n > 1_000_000 { return Err("invalid rand::bytes length".to_string()); }
            let mut out = vec![0u8; n as usize];
            fill_random(&mut out)?;
            Ok(Value::bytes(out))
        }
        "std::rand::shuffle" => match &a[0] {
            Value::List(l) => {
                let len = crate::arena::with_list(*l, |v| v.len());
                for i in (1..len).rev() {
                    let j = random_below((i + 1) as u64)? as usize;
                    crate::arena::with_list_mut(*l, |v| v.swap(i, j));
                }
                Ok(Value::Unit)
            }
            other => Err(format!("shuffle expects a list, got `{}`", other.type_name())),
        },
        "std::rand::pick" => match &a[0] {
            Value::List(l) => {
                let len = crate::arena::with_list(*l, |v| v.len());
                if len == 0 { return Err("pick cannot select from an empty list".to_string()); }
                let idx = random_below(len as u64)? as usize;
                Ok(crate::arena::with_list(*l, |v| v[idx].clone()))
            }
            other => Err(format!("pick expects a list, got `{}`", other.type_name())),
        },
        "std::testing::seed" => {
            let s = a[0].as_int()? as u64;
            RNG.with(|cell| *cell.borrow_mut() = RngMode::Deterministic(splitmix64_seed(s)));
            Ok(Value::Unit)
        }
        // VM 没有 arena（值由 Rc 管理），该内省只对原生后端有意义；VM 恒返回 0。
        "std::testing::arena_used" => Ok(Value::Int(crate::arena::used_bytes() as i64)),

        // ── std::hash / std::encoding ──
        "std::hash::fnv1a" => {
            let data = a[0].to_display();
            let mut h = 0xcbf29ce484222325u64;
            for b in data.as_bytes() {
                h ^= *b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            Ok(Value::str(format!("{:016x}", h)))
        }
        "std::hash::sha256" => {
            let data = a[0].to_display();
            let digest = sha256(data.as_bytes());
            Ok(Value::str(hex_encode_bytes(&digest)))
        }
        "std::encoding::hex_encode" => Ok(Value::str(hex_encode_bytes(a[0].to_display().as_bytes()))),
        "std::encoding::hex_decode" => {
            let s = a[0].as_str()?;
            let raw = hex_decode_bytes(&s)?;
            Ok(Value::bytes(raw))
        }
        "std::encoding::base64_encode" => Ok(Value::str(base64_encode(a[0].to_display().as_bytes()))),
        "std::encoding::base64_decode" => {
            let raw = base64_decode(&a[0].as_str()?)?;
            Ok(Value::bytes(raw))
        }
        "std::encoding::utf16_encode" => {
            let s = a[0].as_str()?;
            let mut out: Vec<u8> = Vec::new();
            for u in s.encode_utf16() { out.extend_from_slice(&u.to_le_bytes()); }
            Ok(Value::bytes(out))
        }
        "std::encoding::utf16_decode" => {
            let raw: Vec<u8> = match &a[0] {
                Value::Bytes(b) => crate::arena::with_bytes(*b, |v| v.clone()),
                other => other.to_display().into_bytes(),
            };
            if raw.len() % 2 != 0 { return Err("utf16_decode: byte length must be even".to_string()); }
            let units: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            Ok(Value::str(String::from_utf16_lossy(&units)))
        }
        "std::encoding::url_encode" => {
            let s = a[0].as_str()?;
            let mut out = String::new();
            for b in s.as_bytes() {
                let c = *b as char;
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '~' {
                    out.push(c);
                } else {
                    out.push_str(&format!("%{:02X}", b));
                }
            }
            Ok(Value::str(out))
        }
        "std::encoding::url_decode" => {
            let s = a[0].as_str()?;
            let bytes = s.as_bytes();
            let mut out: Vec<u8> = Vec::new();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' {
                    if i + 2 >= bytes.len() { return Err("url_decode: incomplete percent escape".to_string()); }
                    let hi = (bytes[i + 1] as char).to_digit(16).ok_or("url_decode: invalid percent escape")?;
                    let lo = (bytes[i + 2] as char).to_digit(16).ok_or("url_decode: invalid percent escape")?;
                    out.push(((hi << 4) | lo) as u8);
                    i += 3;
                } else if bytes[i] == b'+' {
                    out.push(b' ');
                    i += 1;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            Ok(Value::str(String::from_utf8_lossy(&out).to_string()))
        }

        // ── std::regex ──
        "std::regex::is_match" => {
            let text = a[0].as_str()?;
            let pattern = a[1].as_str()?;
            let re = re_parse(&pattern)?;
            let cs: Vec<char> = text.chars().collect();
            Ok(Value::Bool(re_find_at(&re, &cs, 0).is_some()))
        }
        "std::regex::find" => {
            let text = a[0].as_str()?;
            let pattern = a[1].as_str()?;
            let re = re_parse(&pattern)?;
            let cs: Vec<char> = text.chars().collect();
            let m = match re_find_at(&re, &cs, 0) {
                Some((s, e)) => cs[s..e].iter().collect::<String>(),
                None => String::new(),
            };
            Ok(Value::str(m))
        }
        "std::regex::find_all" => {
            let text = a[0].as_str()?;
            let pattern = a[1].as_str()?;
            let re = re_parse(&pattern)?;
            Ok(Value::list(re_find_all_str(&re, &text).into_iter().map(Value::str).collect()))
        }
        "std::regex::replace" => {
            let text = a[0].as_str()?;
            let pattern = a[1].as_str()?;
            let repl = a[2].as_str()?;
            let re = re_parse(&pattern)?;
            Ok(Value::str(re_replace_all(&re, &text, &repl)))
        }

        // ── std::json ──
        "std::json::parse" => {
            let s = a[0].as_str()?;
            let mut p = JsonParser { b: s.as_bytes(), i: 0, depth: 0 };
            let v = p.parse_value()?;
            p.skip_ws();
            if p.i != p.b.len() { return Err("JSON has trailing content".to_string()); }
            Ok(v)
        }
        "std::json::stringify" => Ok(Value::str(json_stringify(&a[0])?)),

        // ── std::time ──
        "std::time::now_ms" => Ok(Value::Int(now_ms() as i64)),
        "std::time::now_sec" => Ok(Value::Int((now_ms() / 1000) as i64)),
        "std::time::sleep_ms" => {
            let ms = a[0].as_int()?;
            if ms > 0 { std::thread::sleep(std::time::Duration::from_millis(ms as u64)); }
            Ok(Value::Unit)
        }
        "std::time::format_utc" => Ok(Value::str(format_utc(a[0].as_int()?))),
        "std::time::format_local" => Ok(Value::str(format_local(a[0].as_int()?))),

        // ── std::env ──
        "std::env::get" => Ok(Value::str(
            std_env::var(a[0].as_str()?).unwrap_or_default()
        )),
        "std::env::set" => {
            std_env::set_var(a[0].as_str()?, a[1].to_display());
            Ok(Value::Unit)
        }
        "std::env::cwd" => Ok(Value::str(
            std_env::current_dir().map_err(|e| format!("failed to get current directory: {}", e))?
                .to_string_lossy().to_string()
        )),
        "std::env::all" => {
            let pairs: Vec<(String, Value)> = std_env::vars()
                .map(|(k, v)| (k.clone(), Value::str(v.to_string())))
                .collect();
            Ok(Value::map(pairs))
        }

        // ── std::net（最小 HTTP/1.1 与 TCP，零依赖） ──
        "std::net::http_get" => {
            let url = a[0].as_str()?;
            http_request("GET", &url, "").map(Value::str)
        }
        "std::net::http_post" => {
            let url = a[0].as_str()?;
            http_request("POST", &url, &a[1].to_display()).map(Value::str)
        }
        "std::net::tcp_serve" => {
            // 常驻 HTTP 服务：tcp_serve(port, handler, max_requests [, host])。
            // - host 缺省 127.0.0.1，可传 "0.0.0.0" 监听所有网卡
            // - 每个连接一个线程；读超时（首行 150ms 探测剩余数据，读 body 5s）
            // - 完整读请求（读到 \r\n\r\n 并按 Content-Length 读 body）；无 HTTP 头时退回第一行（兼容旧行为）
            let port = a[0].as_int()? as u16;
            let handler = a[1].as_str()?;
            let max_requests = a[2].as_int()?;
            let host = if a.len() > 3 { a[3].as_str()? } else { "127.0.0.1".to_string() };
            let bc = vm.bc_snapshot.clone()
                .ok_or("tcp_serve: task system has no bytecode snapshot")?;
            let listener = TcpListener::bind((host.as_str(), port))
                .map_err(|e| format!("cannot listen on {}:{}: {}", host, port, e))?;
            let mut served = 0i64;
            let mut handles: Vec<std::thread::JoinHandle<Result<(), String>>> = Vec::new();
            for stream in listener.incoming().flatten() {
                let bc2 = bc.clone();
                let handler2 = handler.clone();
                handles.push(std::thread::spawn(move || -> Result<(), String> {
                    let mut stream = stream;
                    let req = read_request_text(&mut stream)?;
                    let mut child = Vm::new(Vec::new());
                    child.echo_stdout = false;
                    child.bc_snapshot = Some(bc2.clone());
                    let resp = child.call_function(&bc2, &handler2, vec![Value::str(req)])?;
                    stream.write_all(resp.to_display().as_bytes()).map_err(|e| e.to_string())?;
                    let _ = stream.flush();
                    Ok(())
                }));
                served += 1;
                if max_requests > 0 && served >= max_requests { break; }
            }
            let mut first_err: Option<String> = None;
            for h in handles {
                if let Ok(Err(e)) = h.join() {
                    if first_err.is_none() { first_err = Some(e); }
                }
            }
            if let Some(e) = first_err { return Err(e); }
            Ok(Value::Int(served))
        }
        "std::net::tcp_connect" => {
            let host = a[0].as_str()?;
            let port = a[1].as_int()? as u16;
            let payload = a[2].to_display();
            let mut stream = TcpStream::connect((host.as_str(), port))
                .map_err(|e| format!("failed to connect to TCP {}:{}: {}", host, port, e))?;
            stream.write_all(payload.as_bytes()).map_err(|e| format!("TCP send failed: {}", e))?;
            let mut resp = String::new();
            stream.read_to_string(&mut resp).map_err(|e| format!("TCP read failed: {}", e))?;
            Ok(Value::str(resp))
        }

        // ── std::net：socket 级 API 与 UDP ──
        "std::net::tcp_listen" => {
            let host = a[0].as_str()?;
            let port = a[1].as_int()? as u16;
            let listener = TcpListener::bind((host.as_str(), port))
                .map_err(|e| format!("cannot listen on {}:{}: {}", host, port, e))?;
            let id = next_net_handle();
            net_handles().lock().map_err(|_| "net handle table poisoned".to_string())?
                .insert(id, NetHandle::Listener(listener));
            Ok(Value::Int(id))
        }
        "std::net::tcp_accept" => {
            let id = a[0].as_int()?;
            let stream = {
                let table = net_handles().lock().map_err(|_| "net handle table poisoned".to_string())?;
                match table.get(&id) {
                    Some(NetHandle::Listener(l)) => l.accept().map_err(|e| format!("tcp_accept failed: {}", e))?.0,
                    _ => return Err(format!("tcp_accept: handle {} is not a listener", id)),
                }
            };
            let cid = next_net_handle();
            net_handles().lock().map_err(|_| "net handle table poisoned".to_string())?
                .insert(cid, NetHandle::Stream(stream));
            Ok(Value::Int(cid))
        }
        "std::net::tcp_open" => {
            let host = a[0].as_str()?;
            let port = a[1].as_int()? as u16;
            let stream = TcpStream::connect((host.as_str(), port))
                .map_err(|e| format!("failed to connect to TCP {}:{}: {}", host, port, e))?;
            let id = next_net_handle();
            net_handles().lock().map_err(|_| "net handle table poisoned".to_string())?
                .insert(id, NetHandle::Stream(stream));
            Ok(Value::Int(id))
        }
        "std::net::tcp_read" => {
            let id = a[0].as_int()?;
            let max_bytes = a[1].as_int()?;
            if max_bytes < 0 { return Err("tcp_read: max_bytes must be non-negative".to_string()); }
            let mut buf = vec![0u8; max_bytes as usize];
            let n = {
                let mut table = net_handles().lock().map_err(|_| "net handle table poisoned".to_string())?;
                match table.get_mut(&id) {
                    Some(NetHandle::Stream(s)) => s.read(&mut buf).map_err(|e| format!("tcp_read failed: {}", e))?,
                    _ => return Err(format!("tcp_read: handle {} is not a stream", id)),
                }
            };
            Ok(Value::str(String::from_utf8_lossy(&buf[..n]).to_string()))
        }
        "std::net::tcp_write" => {
            let id = a[0].as_int()?;
            let data = a[1].to_display().into_bytes();
            let mut table = net_handles().lock().map_err(|_| "net handle table poisoned".to_string())?;
            match table.get_mut(&id) {
                Some(NetHandle::Stream(s)) => {
                    s.write_all(&data).map_err(|e| format!("tcp_write failed: {}", e))?;
                    Ok(Value::Int(data.len() as i64))
                }
                _ => Err(format!("tcp_write: handle {} is not a stream", id)),
            }
        }
        "std::net::udp_bind" => {
            let host = a[0].as_str()?;
            let port = a[1].as_int()? as u16;
            let sock = UdpSocket::bind((host.as_str(), port))
                .map_err(|e| format!("cannot bind UDP {}:{}: {}", host, port, e))?;
            let id = next_net_handle();
            net_handles().lock().map_err(|_| "net handle table poisoned".to_string())?
                .insert(id, NetHandle::Udp(sock));
            Ok(Value::Int(id))
        }
        "std::net::udp_send" => {
            let id = a[0].as_int()?;
            let host = a[1].as_str()?;
            let port = a[2].as_int()? as u16;
            let data = a[3].to_display().into_bytes();
            let table = net_handles().lock().map_err(|_| "net handle table poisoned".to_string())?;
            match table.get(&id) {
                Some(NetHandle::Udp(s)) => {
                    let n = s.send_to(&data, (host.as_str(), port))
                        .map_err(|e| format!("udp_send failed: {}", e))?;
                    Ok(Value::Int(n as i64))
                }
                _ => Err(format!("udp_send: handle {} is not a UDP socket", id)),
            }
        }
        "std::net::udp_recv" => {
            let id = a[0].as_int()?;
            let max_bytes = a[1].as_int()?;
            if max_bytes < 0 { return Err("udp_recv: max_bytes must be non-negative".to_string()); }
            let mut buf = vec![0u8; max_bytes as usize];
            let (n, addr) = {
                let table = net_handles().lock().map_err(|_| "net handle table poisoned".to_string())?;
                match table.get(&id) {
                    Some(NetHandle::Udp(s)) => s.recv_from(&mut buf).map_err(|e| format!("udp_recv failed: {}", e))?,
                    _ => return Err(format!("udp_recv: handle {} is not a UDP socket", id)),
                }
            };
            Ok(Value::map(vec![
                ("data".to_string(), Value::str(String::from_utf8_lossy(&buf[..n]).to_string())),
                ("host".to_string(), Value::str(addr.ip().to_string())),
                ("port".to_string(), Value::Int(addr.port() as i64)),
            ]))
        }
        "std::net::local_port" => {
            let id = a[0].as_int()?;
            let table = net_handles().lock().map_err(|_| "net handle table poisoned".to_string())?;
            match table.get(&id) {
                Some(NetHandle::Listener(l)) => Ok(Value::Int(l.local_addr().map_err(|e| e.to_string())?.port() as i64)),
                Some(NetHandle::Stream(s)) => Ok(Value::Int(s.local_addr().map_err(|e| e.to_string())?.port() as i64)),
                Some(NetHandle::Udp(s)) => Ok(Value::Int(s.local_addr().map_err(|e| e.to_string())?.port() as i64)),
                None => Err(format!("invalid net handle {}", id)),
            }
        }
        "std::net::parse_http_header" => {
            let text = a[0].as_str()?;
            Ok(Value::map(parse_http_request_map(&text)))
        }
        "std::net::close" => {
            let id = a[0].as_int()?;
            net_handles().lock().map_err(|_| "net handle table poisoned".to_string())?
                .remove(&id).ok_or_else(|| format!("invalid net handle {}", id))?;
            Ok(Value::Unit)
        }
        "std::net::set_timeout" => {
            let id = a[0].as_int()?;
            let ms = a[1].as_int()?;
            let dur = if ms <= 0 { None } else { Some(std::time::Duration::from_millis(ms as u64)) };
            let table = net_handles().lock().map_err(|_| "net handle table poisoned".to_string())?;
            match table.get(&id) {
                Some(NetHandle::Stream(s)) => {
                    s.set_read_timeout(dur).map_err(|e| e.to_string())?;
                    s.set_write_timeout(dur).map_err(|e| e.to_string())?;
                    Ok(Value::Unit)
                }
                Some(NetHandle::Udp(s)) => {
                    s.set_read_timeout(dur).map_err(|e| e.to_string())?;
                    s.set_write_timeout(dur).map_err(|e| e.to_string())?;
                    Ok(Value::Unit)
                }
                _ => Err(format!("set_timeout: handle {} has no timeout support", id)),
            }
        }

        // ── std::task（结构化并发） ──
        "std::task::spawn" => {
            let fname = a[0].as_str()?;
            let fargs: Vec<SendValue> = match &a[1] {
                Value::List(l) => crate::arena::with_list(*l, |v| v.iter().map(|x| x.to_send()).collect()),
                other => return Err(format!("spawn expects a list as its second argument, got `{}`", other.type_name())),
            };
            let bc = vm.bc_snapshot.clone()
                .ok_or("task system has no bytecode snapshot")?;
            let vm_allowed = vm.allowed_caps.clone();
            // 子任务继承同一执行步数预算上限（沙箱限流随并发传播）
            let vm_fuel = vm.fuel.map(|_| vm.fuel_limit);
            // 子任务共享同一通道注册表（消息通道跨任务可见）
            let vm_channels = vm.channels.clone();
            let target = bc.funcs.iter().find(|f| f.name == fname)
                .ok_or_else(|| format!("cannot start task: undefined function `{}`", fname))?;
            if target.param_count as usize != fargs.len() {
                return Err(format!(
                    "task::spawn: function `{}` expects {} argument(s), got {}",
                    fname, target.param_count, fargs.len()
                ));
            }
            let handle = std::thread::spawn(move || {
                let mut child = Vm::new(Vec::new());
                child.echo_stdout = false;
                child.allowed_caps = vm_allowed;
                child.channels = vm_channels;
                child.bc_snapshot = Some(bc.clone());
                if let Some(limit) = vm_fuel { child.set_fuel(limit); }
                let fargs: Vec<Value> = fargs.into_iter().map(|v| v.into_value()).collect();
                let r = child.call_function(&bc, &fname, fargs);
                if r.is_ok() { child.wait_all()?; }
                r.map(|v| (v.to_send(), child.stdout))
            });
            Ok(Value::Int(vm.alloc_task(handle) as i64))
        }
        "std::atomic::new" => {
            let reg = atomic_registry();
            let mut v = reg.lock().map_err(|_| "atomic registry poisoned".to_string())?;
            v.push(std::sync::atomic::AtomicI64::new(a[0].as_int()?));
            Ok(Value::Int((v.len() - 1) as i64))
        }
        "std::atomic::load" => {
            let i = atomic_index(a[0].as_int()?)?;
            let reg = atomic_registry();
            let v = reg.lock().map_err(|_| "atomic registry poisoned".to_string())?;
            let cell = v.get(i).ok_or_else(|| format!("invalid atomic handle {}", i))?;
            Ok(Value::Int(cell.load(std::sync::atomic::Ordering::SeqCst)))
        }
        "std::atomic::store" => {
            let i = atomic_index(a[0].as_int()?)?;
            let val = a[1].as_int()?;
            let reg = atomic_registry();
            let v = reg.lock().map_err(|_| "atomic registry poisoned".to_string())?;
            let cell = v.get(i).ok_or_else(|| format!("invalid atomic handle {}", i))?;
            cell.store(val, std::sync::atomic::Ordering::SeqCst);
            Ok(Value::Unit)
        }
        "std::atomic::fetch_add" => {
            let i = atomic_index(a[0].as_int()?)?;
            let delta = a[1].as_int()?;
            let reg = atomic_registry();
            let v = reg.lock().map_err(|_| "atomic registry poisoned".to_string())?;
            let cell = v.get(i).ok_or_else(|| format!("invalid atomic handle {}", i))?;
            Ok(Value::Int(cell.fetch_add(delta, std::sync::atomic::Ordering::SeqCst)))
        }
        "std::atomic::compare_exchange" => {
            let i = atomic_index(a[0].as_int()?)?;
            let expected = a[1].as_int()?;
            let new = a[2].as_int()?;
            let reg = atomic_registry();
            let v = reg.lock().map_err(|_| "atomic registry poisoned".to_string())?;
            let cell = v.get(i).ok_or_else(|| format!("invalid atomic handle {}", i))?;
            let ok = cell.compare_exchange(
                expected, new,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            ).is_ok();
            Ok(Value::Bool(ok))
        }
        "std::atomic::fence" => {
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
            Ok(Value::Unit)
        }
        "std::task::join" => vm.join_task(a[0].as_int()? as u64),
        "std::task::wait_all" => { vm.wait_all()?; Ok(Value::Unit) }
        "std::task::chan" => Ok(Value::Int(vm.new_channel()? as i64)),
        "std::task::send" => {
            let id = a[0].as_int()?;
            if id <= 0 { return Err(format!("invalid channel id {}", id)); }
            // 值快照：立即拷贝，发送后修改原容器不影响已发送内容
            vm.send_channel(id as u64, a[1].to_send())?;
            Ok(Value::Unit)
        }
        "std::task::recv" => {
            let id = a[0].as_int()?;
            if id <= 0 { return Err(format!("invalid channel id {}", id)); }
            Ok(vm.recv_channel(id as u64)?.into_value())
        }

        // ── std::assert ──
        "std::assert::eq" => {
            if !a[0].value_eq(&a[1]) {
                return Err(format!("assertion failed: {} != {}", a[0].to_display(), a[1].to_display()));
            }
            Ok(Value::Unit)
        }
        "std::assert::that" => {
            if !a[0].truthy() { return Err("assertion failed: condition is false".to_string()); }
            Ok(Value::Unit)
        }
        "std::assert::fail" => Err(format!("test failed: {}", a[0].to_display())),

        // ── std::core（通用容器与原语） ──
        "std::core::type_of" => Ok(Value::str(a[0].type_name())),
        "std::core::to_str" => Ok(Value::str(a[0].to_display())),
        "std::core::to_int" => Ok(Value::Int(match &a[0] {
            Value::Int(i) => *i,
            Value::Bool(b) => i64::from(*b),
            Value::Str(s) => s.trim().parse::<i64>()
                .map_err(|_| format!("cannot convert string `{}` to int", s))?,
            other => return Err(format!("cannot convert `{}` to int", other.type_name())),
        })),
        "std::core::to_bool" => Ok(Value::Bool(a[0].truthy())),
        "std::core::push" => {
            let v = match &a[0] {
                Value::List(l) => {
                    let len = crate::arena::with_list_mut(*l, |v| { v.push(a[1].clone()); v.len() });
                    Value::Int(len as i64)
                }
                Value::Map(m) => {
                    let len = crate::arena::with_map_mut(*m, |v| { v.insert(a[1].as_key(), a[1].clone()); v.len() });
                    Value::Int(len as i64)
                }
                Value::Bytes(b) => {
                    let byte = a[1].as_int()?;
                    if !(0..=255).contains(&byte) { return Err("byte value must be in 0..=255".to_string()); }
                    let len = crate::arena::with_bytes_mut(*b, |buf| { buf.push(byte as u8); buf.len() });
                    Value::Int(len as i64)
                }
                other => return Err(format!("push does not support `{}`", other.type_name())),
            };
            Ok(v)
        }
        "std::core::pop" => match &a[0] {
            Value::List(l) => Ok(crate::arena::with_list_mut(*l, |v| v.pop().unwrap_or(Value::Unit))),
            other => Err(format!("pop does not support `{}`", other.type_name())),
        },
        "std::core::index_of" => match &a[0] {
            Value::List(l) => Ok(crate::arena::with_list(*l, |v| {
                let pos = v.iter().position(|x| x.value_eq(&a[1])).map(|i| i as i64).unwrap_or(-1);
                Value::Int(pos)
            })),
            other => Err(format!("index_of expects list, got `{}`", other.type_name())),
        },
        "std::core::insert" => match &a[0] {
            Value::List(l) => {
                let idx = a[1].as_int()?;
                let len = crate::arena::with_list_mut(*l, |v| {
                    let i = if idx < 0 { 0 } else { (idx as usize).min(v.len()) };
                    v.insert(i, a[2].clone());
                    v.len()
                });
                Ok(Value::Int(len as i64))
            }
            other => Err(format!("insert expects list, got `{}`", other.type_name())),
        },
        "std::core::remove_at" => match &a[0] {
            Value::List(l) => {
                let idx = a[1].as_int()?;
                crate::arena::with_list_mut(*l, |v| {
                    if idx < 0 || idx as usize >= v.len() {
                        return Err(format!("remove_at index {} out of bounds (length {})", idx, v.len()));
                    }
                    Ok(v.remove(idx as usize))
                })
            }
            other => Err(format!("remove_at expects list, got `{}`", other.type_name())),
        },
        "std::core::sum" => match &a[0] {
            Value::List(l) => {
                let mut total: i64 = 0;
                crate::arena::with_list(*l, |v| {
                    for x in v {
                        if let Value::Int(n) = x { total = total.wrapping_add(*n); }
                    }
                    total
                });
                Ok(Value::Int(total))
            }
            other => Err(format!("sum expects list of ints, got `{}`", other.type_name())),
        },
        "std::core::list_min" | "std::core::list_max" => match &a[0] {
            Value::List(l) => {
                let want_max = name == "std::core::list_max";
                crate::arena::with_list(*l, |v| {
                    if v.is_empty() { return Err(format!("{} on empty list", name)); }
                    let all_int = v.iter().all(|x| matches!(x, Value::Int(_)));
                    if all_int {
                        let mut best = match &v[0] { Value::Int(n) => *n, _ => 0 };
                        for x in v {
                            if let Value::Int(n) = x {
                                if (want_max && *n > best) || (!want_max && *n < best) { best = *n; }
                            }
                        }
                        Ok(Value::Int(best))
                    } else {
                        let mut best = match &v[0] { Value::Str(s) => s.clone(), _ => return Err(format!("{} expects all ints or all strings", name)) };
                        for x in v {
                            match x {
                                Value::Str(s) => {
                                    if (want_max && s > &best) || (!want_max && s < &best) { best = s.clone(); }
                                }
                                _ => return Err(format!("{} expects all ints or all strings", name)),
                            }
                        }
                        Ok(Value::str(best))
                    }
                })
            }
            other => Err(format!("{} expects list, got `{}`", name, other.type_name())),
        },
        "std::core::values" => match &a[0] {
            Value::Map(m) => Ok(Value::list(crate::arena::with_map(*m, |v| v.values().cloned().collect()))),
            other => Err(format!("values expects map, got `{}`", other.type_name())),
        },
        "std::core::items" => match &a[0] {
            Value::Map(m) => {
                let pairs: Vec<(String, Value)> = crate::arena::with_map(*m, |v| {
                    v.iter().map(|(k, val)| (k.clone(), val.clone())).collect()
                });
                let mut out = Vec::with_capacity(pairs.len());
                for (k, val) in pairs {
                    out.push(Value::list(vec![Value::str(k), val]));
                }
                Ok(Value::list(out))
            }
            other => Err(format!("items expects map, got `{}`", other.type_name())),
        },
        "std::core::merge" => match (&a[0], &a[1]) {
            (Value::Map(x), Value::Map(y)) => {
                let mut out = crate::arena::with_map(*x, |v| v.clone());
                crate::arena::with_map(*y, |v| { for (k, val) in v { out.insert(k.clone(), val.clone()); } });
                Ok(Value::map(out.into_iter().collect()))
            }
            _ => Err("merge expects two maps".to_string()),
        },
        "std::core::get" => index_get(&a[0], &a[1]),
        "std::core::set" => { index_set(&a[0], &a[1], &a[2])?; Ok(Value::Unit) }
        "std::core::slice" => call_builtin(vm, "std::str::slice", a),
        "std::core::keys" => match &a[0] {
            Value::Map(m) => Ok(Value::list(
                crate::arena::with_map(*m, |v| v.keys().map(|k| Value::str(k.clone())).collect())
            )),
            other => Err(format!("keys expects a map, got `{}`", other.type_name())),
        },
        "std::core::has" => {
            let ok = match &a[0] {
                Value::Map(m) => a[1].with_key(|k| crate::arena::with_map(*m, |mm| mm.contains_key(k))),
                Value::List(l) => crate::arena::with_list(*l, |v| v.iter().any(|x| x.value_eq(&a[1]))),
                Value::Str(s) => s.contains(&a[1].as_str()?),
                _ => false,
            };
            Ok(Value::Bool(ok))
        }
        "std::core::del" => match &a[0] {
            Value::Map(m) => { crate::arena::with_map_mut(*m, |v| { v.remove(&a[1].as_key()); }); Ok(Value::Unit) }
            other => Err(format!("del does not support `{}`", other.type_name())),
        },
        "std::core::concat" => call_builtin(vm, "std::bytes::concat", a),
        "std::core::panic" => Err(format!("program triggered panic: {}", a[0].to_display())),
        "std::core::clone" => Ok(a[0].deep_clone()),
        "std::core::null_ptr" => Ok(Value::Int(0)),
        // VM 没有 C 内存/指针：cstr 直接返回原字符串值（原生后端返回 NUL 结尾 C 串指针）。
        "std::core::cstr" => Ok(a[0].clone()),
        // G-3：VM 用一段线性字节区模拟 malloc 出来的原始内存。
        "std::core::malloc" => {
            let size = match &a[0] {
                Value::Int(n) => *n,
                other => return Err(format!("malloc expects an int size, got `{}`", other.type_name())),
            };
            if size <= 0 { return Err("malloc size must be positive".to_string()); }
            let off = vm.raw_bump;
            vm.raw_bump += size as usize;
            if vm.raw_mem.len() < vm.raw_bump { vm.raw_mem.resize(vm.raw_bump, 0); }
            Ok(Value::Int((crate::vm::RAW_BASE + off as u64) as i64))
        }
        "std::core::free" => Ok(Value::Unit),
        "std::core::ptr_read_u8" => raw_read(vm, &a[0], 1),
        "std::core::ptr_read_u16" => raw_read(vm, &a[0], 2),
        "std::core::ptr_read_u32" => raw_read(vm, &a[0], 4),
        "std::core::ptr_read_u64" => raw_read(vm, &a[0], 8),
        "std::core::ptr_write_u8" => raw_write(vm, &a[0], &a[1], 1),
        "std::core::ptr_write_u16" => raw_write(vm, &a[0], &a[1], 2),
        "std::core::ptr_write_u32" => raw_write(vm, &a[0], &a[1], 4),
        "std::core::ptr_write_u64" => raw_write(vm, &a[0], &a[1], 8),
        "std::core::to_i8" => width_checked_int(&a[0], -128, 127),
        "std::core::to_i16" => width_checked_int(&a[0], -32768, 32767),
        "std::core::to_i32" => width_checked_int(&a[0], -2_147_483_648, 2_147_483_647),
        "std::core::to_u8" => width_checked_int(&a[0], 0, 255),
        "std::core::to_u16" => width_checked_int(&a[0], 0, 65_535),
        "std::core::to_u32" => width_checked_int(&a[0], 0, 4_294_967_295),
        "std::core::to_i64" => width_checked_int(&a[0], i64::MIN, i64::MAX),
        "std::core::to_u64" => width_checked_int(&a[0], 0, i64::MAX),
        "std::mmio::read8" | "std::mmio::write8"
        | "std::mmio::read16" | "std::mmio::write16"
        | "std::mmio::read32" | "std::mmio::write32"
        | "std::mmio::read64" | "std::mmio::write64"
        | "std::mmio::barrier" =>
            Err("std::mmio is only available on bare-metal targets".to_string()),
        // ── std::option / std::result ──
        "std::option::some" | "std::result::ok" => Ok(Value::list(vec![Value::Int(1), a[0].clone()])),
        "std::option::none" => Ok(Value::list(vec![Value::Int(0), Value::Unit])),
        "std::result::err" => Ok(Value::list(vec![Value::Int(0), a[0].clone()])),
        "std::option::is_some" | "std::result::is_ok" => Ok(Value::Bool(option_tag(&a[0]) == 1)),
        "std::option::is_none" | "std::result::is_err" => Ok(Value::Bool(option_tag(&a[0]) == 0)),
        "std::option::unwrap" | "std::result::unwrap" => {
            if option_tag(&a[0]) == 1 {
                Ok(option_payload(&a[0]))
            } else {
                Err(format!("called `{}` on a none/err value", name))
            }
        }
        "std::result::unwrap_err" => {
            if option_tag(&a[0]) == 0 {
                Ok(option_payload(&a[0]))
            } else {
                Err("called `unwrap_err` on an ok value".to_string())
            }
        }
        "std::option::unwrap_or" | "std::result::unwrap_or" => {
            if option_tag(&a[0]) == 1 {
                Ok(option_payload(&a[0]))
            } else {
                Ok(a[1].clone())
            }
        }
        _ => Err(format!("unregistered builtin `{}`", name)),
    }
}

// ══════════════════════════════════════════════════════════════════════
//                           纯 Rust 算法实现
// ══════════════════════════════════════════════════════════════════════

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()
}

/// 把 Unix 毫秒时间戳格式化为 UTC 时间字符串（无外部 chrono 依赖）。
// ── 文件句柄表（fs::open 返回整数句柄） ──
fn file_handles() -> &'static std::sync::Mutex<HashMap<i64, std_fs::File>> {
    static T: OnceLock<std::sync::Mutex<HashMap<i64, std_fs::File>>> = OnceLock::new();
    T.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn next_file_handle() -> i64 {
    static N: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);
    N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

fn proc_handles() -> &'static std::sync::Mutex<HashMap<i64, std::process::Child>> {
    static T: OnceLock<std::sync::Mutex<HashMap<i64, std::process::Child>>> = OnceLock::new();
    T.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn next_proc_handle() -> i64 {
    static N: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);
    N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

enum NetHandle {
    Listener(TcpListener),
    Stream(TcpStream),
    Udp(UdpSocket),
}

fn net_handles() -> &'static std::sync::Mutex<HashMap<i64, NetHandle>> {
    static T: OnceLock<std::sync::Mutex<HashMap<i64, NetHandle>>> = OnceLock::new();
    T.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn next_net_handle() -> i64 {
    static N: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);
    N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

fn read_line_from_file(f: &mut std_fs::File) -> String {
    let mut buf: Vec<u8> = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match f.read(&mut b) {
            Ok(0) => break,
            Ok(_) => {
                if b[0] == b'\n' { break; }
                buf.push(b[0]);
            }
            Err(_) => break,
        }
    }
    if buf.last() == Some(&b'\r') { buf.pop(); }
    String::from_utf8_lossy(&buf).to_string()
}

/// 解析 `YYYY-MM-DDTHH:MM:SSZ`（也接受空格分隔与省略 Z）为 UTC 毫秒时间戳。
fn parse_utc(s: &str) -> Result<i64, String> {
    let t = s.trim().trim_end_matches('Z');
    let t = t.replace('T', " ");
    let parts: Vec<&str> = t.split_whitespace().collect();
    if parts.len() != 2 { return Err(format!("time::parse_utc: expected `YYYY-MM-DDTHH:MM:SSZ`, got `{}`", s)); }
    let d: Vec<i64> = parts[0].split('-').map(|x| x.parse::<i64>().unwrap_or(i64::MIN)).collect();
    let tm: Vec<i64> = parts[1].split(':').map(|x| x.parse::<i64>().unwrap_or(i64::MIN)).collect();
    if d.len() != 3 || tm.len() != 3 || d.iter().chain(tm.iter()).any(|v| *v == i64::MIN) {
        return Err(format!("time::parse_utc: malformed timestamp `{}`", s));
    }
    let (y, m, day) = (d[0], d[1], d[2]);
    let (hh, mm, ss) = (tm[0], tm[1], tm[2]);
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) || !(0..24).contains(&hh) || !(0..60).contains(&mm) || !(0..60).contains(&ss) {
        return Err(format!("time::parse_utc: out-of-range field in `{}`", s));
    }
    let yy = if m <= 2 { y - 1 } else { y };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(days * 86_400_000 + hh * 3_600_000 + mm * 60_000 + ss * 1_000)
}

fn parse_http_request_map(text: &str) -> Vec<(String, Value)> {
    let (head, body) = match text.find("\r\n\r\n") {
        Some(i) => (&text[..i], &text[i + 4..]),
        None => (text, ""),
    };
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("").trim();
    let parts: Vec<&str> = first.split_whitespace().collect();
    let method = parts.get(0).copied().unwrap_or("").to_string();
    let path = parts.get(1).copied().unwrap_or("").to_string();
    let version = parts.get(2).copied().unwrap_or("").to_string();
    let mut headers: Vec<(String, Value)> = Vec::new();
    for line in lines {
        if let Some(c) = line.find(':') {
            let k = line[..c].trim().to_ascii_lowercase();
            let v = line[c + 1..].trim().to_string();
            headers.push((k, Value::str(v)));
        }
    }
    vec![
        ("method".to_string(), Value::str(method)),
        ("path".to_string(), Value::str(path)),
        ("version".to_string(), Value::str(version)),
        ("headers".to_string(), Value::map(headers)),
        ("body".to_string(), Value::str(body.to_string())),
    ]
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// 读取一个完整 HTTP 请求（首行 + 头 + 按 Content-Length 的 body）。
/// 如果对端只发了一行（非 HTTP），退回第一行（兼容旧的 tcp_serve 行为）。
fn read_request_text(stream: &mut TcpStream) -> Result<String, String> {
    use std::io::Read;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(150)));
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 2048];
    let mut got_line = false;
    while !got_line {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.iter().any(|b| *b == b'\n') { got_line = true; }
                if buf.len() > 1_048_576 { break; }
            }
            Err(_) => break,
        }
    }
    if buf.is_empty() { return Ok(String::new()); }
    let first_line = String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_string();

    while find_header_end(&buf).is_none() {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 1_048_576 { break; }
            }
            Err(_) => break,
        }
    }
    if let Some(pos) = find_header_end(&buf) {
        let head = String::from_utf8_lossy(&buf[..pos]).to_string();
        let mut content_length = 0usize;
        for line in head.lines() {
            let lower = line.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("content-length:") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
        let need = (pos + 4 + content_length).min(1_048_576);
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        while buf.len() < need {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        return Ok(String::from_utf8_lossy(&buf).to_string());
    }
    Ok(first_line)
}

/// 本地时间格式化：Unix 上经 libc `localtime_r` 取本地时区字段；其它平台退回 UTC。
#[cfg(unix)]
fn format_local(ms: i64) -> String {
    #[repr(C)]
    struct Tm {
        tm_sec: i32, tm_min: i32, tm_hour: i32, tm_mday: i32, tm_mon: i32,
        tm_year: i32, tm_wday: i32, tm_yday: i32, tm_isdst: i32,
        _pad: [u64; 4],
    }
    extern "C" {
        fn localtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm;
    }
    let secs = ms.div_euclid(1000);
    let mut tm = Tm { tm_sec: 0, tm_min: 0, tm_hour: 0, tm_mday: 0, tm_mon: 0, tm_year: 0, tm_wday: 0, tm_yday: 0, tm_isdst: 0, _pad: [0; 4] };
    let p = unsafe { localtime_r(&secs, &mut tm) };
    if p.is_null() { return format_utc(ms); }
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec)
}

#[cfg(not(unix))]
fn format_local(ms: i64) -> String {
    format_utc(ms)
}

fn format_utc(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let sod = ms.rem_euclid(86_400_000);
    let hour = sod / 3_600_000;
    let minute = (sod % 3_600_000) / 60_000;
    let second = (sod % 60_000) / 1_000;
    // Howard Hinnant 的 civil_from_days 算法
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, hour, minute, second)
}

#[derive(Clone)]
enum RngMode {
    Secure,
    Deterministic([u64; 4]),
}

thread_local! {
    static RNG: RefCell<RngMode> = RefCell::new(RngMode::Secure);
}

fn fill_random(out: &mut [u8]) -> Result<(), String> {
    RNG.with(|cell| {
        let mut mode = cell.borrow_mut();
        match &mut *mode {
            RngMode::Secure => fill_os_random(out),
            RngMode::Deterministic(state) => {
                let mut offset = 0;
                while offset < out.len() {
                    let bytes = next_xoshiro(state).to_le_bytes();
                    let take = (out.len() - offset).min(bytes.len());
                    out[offset..offset + take].copy_from_slice(&bytes[..take]);
                    offset += take;
                }
                Ok(())
            }
        }
    })
}

fn random_below(n: u64) -> Result<u64, String> {
    if n == 0 {
        return Err("random range must not be zero".to_string());
    }
    let threshold = n.wrapping_neg() % n;
    loop {
        let value = next_rand()?;
        if value >= threshold {
            return Ok(value % n);
        }
    }
}

fn next_rand() -> Result<u64, String> {
    let mut bytes = [0u8; 8];
    fill_random(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

fn splitmix64_seed(mut s: u64) -> [u64; 4] {
    let mut next = || {
        s = s.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    };
    [next(), next(), next(), next()]
}

fn next_xoshiro(r: &mut [u64; 4]) -> u64 {
    let result = r[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
    let t = r[1] << 17;
    r[2] ^= r[0];
    r[3] ^= r[1];
    r[1] ^= r[2];
    r[0] ^= r[3];
    r[2] ^= t;
    r[3] = r[3].rotate_left(45);
    result
}

#[cfg(target_os = "linux")]
fn fill_os_random(out: &mut [u8]) -> Result<(), String> {
    extern "C" {
        fn getrandom(buf: *mut u8, buflen: usize, flags: u32) -> isize;
    }
    let mut offset = 0;
    while offset < out.len() {
        let n = unsafe { getrandom(out.as_mut_ptr().add(offset), out.len() - offset, 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("getrandom failed: {}", err));
        }
        if n == 0 {
            return Err("getrandom returned no bytes".to_string());
        }
        offset += n as usize;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn fill_os_random(out: &mut [u8]) -> Result<(), String> {
    extern "C" {
        fn getentropy(buf: *mut std::ffi::c_void, len: usize) -> i32;
    }
    for chunk in out.chunks_mut(256) {
        let rc = unsafe { getentropy(chunk.as_mut_ptr() as *mut std::ffi::c_void, chunk.len()) };
        if rc != 0 {
            return Err(format!("getentropy failed: {}", std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn fill_os_random(out: &mut [u8]) -> Result<(), String> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            algorithm: *mut std::ffi::c_void,
            buffer: *mut u8,
            length: u32,
            flags: u32,
        ) -> i32;
    }
    let mut offset = 0;
    while offset < out.len() {
        let take = (out.len() - offset).min(0x7fff_ffff) as u32;
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                out.as_mut_ptr().add(offset),
                take,
                2,
            )
        };
        if status != 0 {
            return Err(format!("BCryptGenRandom failed with status 0x{:08x}", status));
        }
        offset += take as usize;
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn fill_os_random(_out: &mut [u8]) -> Result<(), String> {
    Err("secure OS entropy source is unavailable on this target".to_string())
}

/// 纯 Rust SHA-256（FIPS 180-4）。
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 { padded.push(0); }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4*i], chunk[4*i+1], chunk[4*i+2], chunk[4*i+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 { out[4*i..4*i+4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

fn hex_encode_bytes(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(HEX[(x >> 4) as usize] as char);
        s.push(HEX[(x & 15) as usize] as char);
    }
    s
}

fn hex_decode_bytes(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 { return Err("hex string length must be even".to_string()); }
    let val = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(format!("invalid hex character `{}`", c as char)),
        }
    };
    b.chunks_exact(2).map(|p| Ok((val(p[0])? << 4) | val(p[1])?)).collect()
}

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let b0 = c[0] as u32;
        let b1 = if c.len() > 1 { c[1] as u32 } else { 0 };
        let b2 = if c.len() > 2 { c[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b'=').collect();
    let val = |c: u8| -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'+' => Ok(62), b'/' => Ok(63),
            _ => Err(format!("invalid Base64 character `{}`", c as char)),
        }
    };
    if clean.len() % 4 == 1 { return Err("invalid Base64 length".to_string()); }
    let mut out = Vec::new();
    for c in clean.chunks(4) {
        let mut n = 0u32;
        for &b in c { n = (n << 6) | val(b)?; }
        for _ in 0..(4 - c.len()) { n <<= 6; }
        out.push((n >> 16) as u8);
        if c.len() >= 3 { out.push((n >> 8) as u8); }
        if c.len() >= 4 { out.push(n as u8); }
    }
    Ok(out)
}

struct JsonParser<'a> { b: &'a [u8], i: usize, depth: usize }

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() { self.i += 1; }
    }
    fn peek(&self) -> Option<u8> { self.b.get(self.i).copied() }
    fn expect(&mut self, c: u8) -> Result<(), String> {
        if self.peek() == Some(c) { self.i += 1; Ok(()) }
        else { Err(format!("JSON expected character `{}`", c as char)) }
    }
    fn parse_value(&mut self) -> Result<Value, String> {
        self.skip_ws();
        let nested = matches!(self.peek(), Some(b'{') | Some(b'['));
        if nested {
            if self.depth >= 64 {
                return Err("JSON nesting too deep (limit 64)".to_string());
            }
            self.depth += 1;
        }
        let result = match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => Ok(Value::str(self.parse_str()?)),
            Some(b't') => { self.lit("true")?; Ok(Value::Bool(true)) }
            Some(b'f') => { self.lit("false")?; Ok(Value::Bool(false)) }
            Some(b'n') => { self.lit("null")?; Ok(Value::Unit) }
            Some(b'-' | b'0'..=b'9') => self.parse_num(),
            _ => Err("JSON encountered an invalid character or unexpected end".to_string()),
        };
        if nested { self.depth = self.depth.saturating_sub(1); }
        result
    }
    fn lit(&mut self, s: &str) -> Result<(), String> {
        if self.b[self.i..].starts_with(s.as_bytes()) { self.i += s.len(); Ok(()) }
        else { Err(format!("JSON expected `{}`", s)) }
    }
    fn parse_str(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i]; self.i += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.i >= self.b.len() { return Err("unterminated JSON escape".to_string()); }
                    let e = self.b[self.i]; self.i += 1;
                    match e {
                        b'n' => out.push('\n'), b't' => out.push('\t'), b'r' => out.push('\r'),
                        b'"' => out.push('"'), b'\\' => out.push('\\'), b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'), b'f' => out.push('\u{000c}'),
                        b'u' => {
                            if self.i + 4 > self.b.len() { return Err("incomplete JSON Unicode escape".to_string()); }
                            let hex = std::str::from_utf8(&self.b[self.i..self.i+4])
                                .map_err(|_| "invalid JSON Unicode escape".to_string())?;
                            let mut cp = u32::from_str_radix(hex, 16)
                                .map_err(|_| "invalid JSON Unicode escape".to_string())?;
                            self.i += 4;
                            if (0xD800..=0xDBFF).contains(&cp) {
                                if self.i + 6 > self.b.len() || &self.b[self.i..self.i + 2] != b"\\u" {
                                    return Err("JSON high surrogate is missing a low surrogate".to_string());
                                }
                                let low_hex = std::str::from_utf8(&self.b[self.i + 2..self.i + 6])
                                    .map_err(|_| "invalid JSON Unicode escape".to_string())?;
                                let low = u32::from_str_radix(low_hex, 16)
                                    .map_err(|_| "invalid JSON Unicode escape".to_string())?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("JSON high surrogate must be followed by a low surrogate".to_string());
                                }
                                self.i += 6;
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                            } else if (0xDC00..=0xDFFF).contains(&cp) {
                                return Err("JSON low surrogate is missing a preceding high surrogate".to_string());
                            }
                            out.push(char::from_u32(cp).ok_or("invalid JSON Unicode code point")?);
                        }
                        _ => return Err("unknown JSON escape".to_string()),
                    }
                }
                _ => {
                    let start = self.i - 1;
                    while self.i < self.b.len() && self.b[self.i] != b'"' && self.b[self.i] != b'\\' {
                        self.i += 1;
                    }
                    let s = std::str::from_utf8(&self.b[start..self.i])
                        .map_err(|_| "JSON string is not valid UTF-8".to_string())?;
                    out.push_str(s);
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }
    fn parse_num(&mut self) -> Result<Value, String> {
        let start = self.i;
        if self.peek() == Some(b'-') { self.i += 1; }
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() { self.i += 1; }
        if self.peek() == Some(b'.') {
            self.i += 1;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() { self.i += 1; }
            let s = std::str::from_utf8(&self.b[start..self.i]).unwrap();
            return Ok(Value::Int(s.parse::<f64>().unwrap_or(0.0) as i64)); // 截断为整数
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).unwrap();
        Ok(Value::Int(s.parse::<i64>().map_err(|_| "JSON integer overflow".to_string())?))
    }
    fn parse_arr(&mut self) -> Result<Value, String> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') { self.i += 1; return Ok(Value::list(items)); }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => { self.i += 1; }
                Some(b']') => { self.i += 1; break; }
                _ => return Err("JSON array is missing `,` or `]`".to_string()),
            }
        }
        Ok(Value::list(items))
    }
    fn parse_obj(&mut self) -> Result<Value, String> {
        self.expect(b'{')?;
        let mut pairs = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') { self.i += 1; return Ok(Value::map(pairs)); }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            self.expect(b':')?;
            let v = self.parse_value()?;
            pairs.push((k, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => { self.i += 1; }
                Some(b'}') => { self.i += 1; break; }
                _ => return Err("JSON object is missing `,` or `}`".to_string()),
            }
        }
        Ok(Value::map(pairs))
    }
}

fn json_stringify(v: &Value) -> Result<String, String> {
    json_stringify_depth(v, 0)
}

fn json_stringify_depth(v: &Value, depth: usize) -> Result<String, String> {
    if depth > 64 {
        return Err("json::stringify nesting too deep (limit 64; self-referential container?)".to_string());
    }
    Ok(match v {
        Value::Unit => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Str(s) => json_quote(s),
        Value::Bytes(b) => json_quote(&String::from_utf8_lossy(&crate::arena::with_bytes(*b, |v| v.clone()))),
        Value::List(l) => {
            let children: Vec<Value> = crate::arena::with_list(*l, |v| v.clone());
            let mut items = Vec::with_capacity(children.len());
            for child in &children {
                items.push(json_stringify_depth(child, depth + 1)?);
            }
            format!("[{}]", items.join(","))
        }
        Value::Map(m) => {
            let pairs: Vec<(String, Value)> = crate::arena::with_map(*m, |v| v.iter().map(|(k, x)| (k.clone(), x.clone())).collect());
            let mut items = Vec::with_capacity(pairs.len());
            for (k, x) in &pairs {
                items.push(format!("{}:{}", json_quote(k), json_stringify_depth(x, depth + 1)?));
            }
            format!("{{{}}}", items.join(","))
        }
    })
}

fn json_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn http_request(method: &str, url: &str, body: &str) -> Result<String, String> {
    let rest = url.strip_prefix("http://")
        .ok_or("only http:// is supported (zero dependencies, no TLS)")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let host = hostport.split(':').next().unwrap_or("127.0.0.1");
    let port: u16 = hostport.split(':').nth(1).unwrap_or("80").parse()
        .map_err(|_| "invalid URL port".to_string())?;
    let mut stream = TcpStream::connect((host, port))
        .map_err(|e| format!("failed to connect to {}:{}: {}", host, port, e))?;
    let req = if body.is_empty() {
        format!("{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ruc/0.1\r\nConnection: close\r\n\r\n",
            method, path, hostport)
    } else {
        format!("{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ruc/0.1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            method, path, hostport, body.len(), body)
    };
    stream.write_all(req.as_bytes()).map_err(|e| format!("HTTP send failed: {}", e))?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| format!("HTTP read failed: {}", e))?;
    let text = String::from_utf8_lossy(&raw).to_string();
    Ok(match text.find("\r\n\r\n") {
        Some(i) => text[i + 4..].to_string(),
        None => text,
    })
}

// ═══════════════════════ std::regex（内置最小正则引擎） ═══════════════════════
// 支持：字面量、`.`、`^` `$`、`*` `+` `?`、`{n}` `{n,m}`、`[...]`（含 `a-z` 与 `[^...]`）、
// `\d \w \s \D \W \S`、反斜杠转义、`|` 交替、`(...)` 分组。

#[derive(Clone, Debug)]
enum ReClassItem {
    Ch(char),
    Range(char, char),
    Digit, Word, Space,
    NotDigit, NotWord, NotSpace,
}

#[derive(Clone, Debug)]
enum Re {
    Empty,
    Char(char),
    Any,
    Class(Vec<ReClassItem>, bool),
    Start,
    End,
    Concat(Vec<Re>),
    Alt(Vec<Re>),
    Repeat(Box<Re>, usize, usize),
}

fn re_escape_class(c: char) -> Option<ReClassItem> {
    match c {
        'd' => Some(ReClassItem::Digit),
        'w' => Some(ReClassItem::Word),
        's' => Some(ReClassItem::Space),
        'D' => Some(ReClassItem::NotDigit),
        'W' => Some(ReClassItem::NotWord),
        'S' => Some(ReClassItem::NotSpace),
        _ => None,
    }
}

fn re_parse(pattern: &str) -> Result<Re, String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut pos = 0usize;
    let node = re_parse_alt(&chars, &mut pos)?;
    if pos < chars.len() {
        return Err(format!("regex: unexpected `{}` at position {}", chars[pos], pos));
    }
    Ok(node)
}

fn re_parse_alt(chars: &[char], pos: &mut usize) -> Result<Re, String> {
    let mut branches = vec![re_parse_concat(chars, pos)?];
    while *pos < chars.len() && chars[*pos] == '|' {
        *pos += 1;
        branches.push(re_parse_concat(chars, pos)?);
    }
    if branches.len() == 1 { Ok(branches.pop().unwrap()) } else { Ok(Re::Alt(branches)) }
}

fn re_parse_concat(chars: &[char], pos: &mut usize) -> Result<Re, String> {
    let mut parts: Vec<Re> = Vec::new();
    while *pos < chars.len() && chars[*pos] != '|' && chars[*pos] != ')' {
        let atom = re_parse_atom(chars, pos)?;
        let mut node = atom;
        while *pos < chars.len() {
            match chars[*pos] {
                '*' => { *pos += 1; node = Re::Repeat(Box::new(node), 0, usize::MAX); }
                '+' => { *pos += 1; node = Re::Repeat(Box::new(node), 1, usize::MAX); }
                '?' => { *pos += 1; node = Re::Repeat(Box::new(node), 0, 1); }
                '{' => {
                    if let Some((min, max, next)) = re_parse_braces(chars, *pos) {
                        *pos = next;
                        node = Re::Repeat(Box::new(node), min, max);
                    } else { break; }
                }
                _ => break,
            }
        }
        parts.push(node);
    }
    if parts.is_empty() { Ok(Re::Empty) } else if parts.len() == 1 { Ok(parts.pop().unwrap()) } else { Ok(Re::Concat(parts)) }
}

fn re_parse_braces(chars: &[char], pos: usize) -> Option<(usize, usize, usize)> {
    let mut i = pos + 1;
    let mut num = String::new();
    while i < chars.len() && chars[i].is_ascii_digit() { num.push(chars[i]); i += 1; }
    if num.is_empty() { return None; }
    let min: usize = num.parse().ok()?;
    if i < chars.len() && chars[i] == '}' { return Some((min, min, i + 1)); }
    if i < chars.len() && chars[i] == ',' {
        i += 1;
        let mut num2 = String::new();
        while i < chars.len() && chars[i].is_ascii_digit() { num2.push(chars[i]); i += 1; }
        if i < chars.len() && chars[i] == '}' {
            let max = if num2.is_empty() { usize::MAX } else { num2.parse().ok()? };
            return Some((min, max, i + 1));
        }
    }
    None
}

fn re_parse_atom(chars: &[char], pos: &mut usize) -> Result<Re, String> {
    let c = chars[*pos];
    *pos += 1;
    match c {
        '.' => Ok(Re::Any),
        '^' => Ok(Re::Start),
        '$' => Ok(Re::End),
        '(' => {
            let inner = re_parse_alt(chars, pos)?;
            if *pos >= chars.len() || chars[*pos] != ')' {
                return Err("regex: missing `)`".to_string());
            }
            *pos += 1;
            Ok(inner)
        }
        '[' => re_parse_class(chars, pos),
        '\\' => {
            if *pos >= chars.len() { return Err("regex: trailing backslash".to_string()); }
            let e = chars[*pos];
            *pos += 1;
            match re_escape_class(e) {
                Some(item) => Ok(Re::Class(vec![item], false)),
                None => Ok(Re::Char(un_escape_char(e))),
            }
        }
        other => Ok(Re::Char(other)),
    }
}

fn un_escape_char(c: char) -> char {
    match c { 'n' => '\n', 't' => '\t', 'r' => '\r', other => other }
}

fn re_parse_class(chars: &[char], pos: &mut usize) -> Result<Re, String> {
    let mut neg = false;
    if *pos < chars.len() && chars[*pos] == '^' { neg = true; *pos += 1; }
    let mut items: Vec<ReClassItem> = Vec::new();
    while *pos < chars.len() && chars[*pos] != ']' {
        let c = chars[*pos];
        *pos += 1;
        if c == '\\' && *pos < chars.len() {
            let e = chars[*pos];
            *pos += 1;
            match re_escape_class(e) {
                Some(item) => items.push(item),
                None => items.push(ReClassItem::Ch(un_escape_char(e))),
            }
            continue;
        }
        // 区间 a-z
        if *pos + 1 < chars.len() && chars[*pos] == '-' && chars[*pos + 1] != ']' {
            let lo = c;
            let hi = chars[*pos + 1];
            *pos += 2;
            items.push(ReClassItem::Range(lo, hi));
            continue;
        }
        items.push(ReClassItem::Ch(c));
    }
    if *pos >= chars.len() || chars[*pos] != ']' {
        return Err("regex: missing `]`".to_string());
    }
    *pos += 1;
    Ok(Re::Class(items, neg))
}

fn re_class_match(items: &[ReClassItem], c: char) -> bool {
    items.iter().any(|it| match it {
        ReClassItem::Ch(x) => *x == c,
        ReClassItem::Range(a, b) => c >= *a && c <= *b,
        ReClassItem::Digit => c.is_ascii_digit(),
        ReClassItem::Word => c.is_ascii_alphanumeric() || c == '_',
        ReClassItem::Space => c.is_whitespace(),
        ReClassItem::NotDigit => !c.is_ascii_digit(),
        ReClassItem::NotWord => !(c.is_ascii_alphanumeric() || c == '_'),
        ReClassItem::NotSpace => !c.is_whitespace(),
    })
}

fn re_match(re: &Re, cs: &[char], pos: usize, cont: &mut dyn FnMut(usize) -> bool) -> bool {
    match re {
        Re::Empty => cont(pos),
        Re::Char(c) => pos < cs.len() && cs[pos] == *c && cont(pos + 1),
        Re::Any => pos < cs.len() && cs[pos] != '\n' && cont(pos + 1),
        Re::Class(items, neg) => {
            if pos >= cs.len() { return false; }
            let m = re_class_match(items, cs[pos]);
            let neg = *neg;
            ((!neg && m) || (neg && !m)) && cont(pos + 1)
        }
        Re::Start => pos == 0 && cont(pos),
        Re::End => pos == cs.len() && cont(pos),
        Re::Concat(parts) => re_match_concat(parts, cs, pos, cont),
        Re::Alt(branches) => branches.iter().any(|b| re_match(b, cs, pos, cont)),
        Re::Repeat(inner, min, max) => re_match_repeat(inner, *min, *max, cs, pos, 0, cont),
    }
}

fn re_match_concat(parts: &[Re], cs: &[char], pos: usize, cont: &mut dyn FnMut(usize) -> bool) -> bool {
    if parts.is_empty() { return cont(pos); }
    if parts.len() == 1 { return re_match(&parts[0], cs, pos, cont); }
    let mut next = |p: usize| re_match_concat(&parts[1..], cs, p, cont);
    re_match(&parts[0], cs, pos, &mut next)
}

fn re_match_repeat(inner: &Re, min: usize, max: usize, cs: &[char], pos: usize, count: usize, cont: &mut dyn FnMut(usize) -> bool) -> bool {
    if count < max {
        let mut more = |p: usize| {
            if p == pos { return false; }
            re_match_repeat(inner, min, max, cs, p, count + 1, cont)
        };
        if re_match(inner, cs, pos, &mut more) { return true; }
    }
    if count >= min { return cont(pos); }
    false
}

fn re_find_at(re: &Re, cs: &[char], from: usize) -> Option<(usize, usize)> {
    let mut start = from;
    loop {
        let mut end: Option<usize> = None;
        let ok = re_match(re, cs, start, &mut |p| { end = Some(p); true });
        if ok {
            return Some((start, end.unwrap_or(start)));
        }
        if start >= cs.len() { return None; }
        start += 1;
    }
}

fn re_find_all_str(re: &Re, text: &str) -> Vec<String> {
    let cs: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos <= cs.len() {
        match re_find_at(re, &cs, pos) {
            Some((s, e)) => {
                out.push(cs[s..e].iter().collect());
                pos = if e > s { e } else { e + 1 };
            }
            None => break,
        }
    }
    out
}

fn re_replace_all(re: &Re, text: &str, repl: &str) -> String {
    let cs: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut pos = 0usize;
    loop {
        match re_find_at(re, &cs, pos) {
            Some((s, e)) => {
                out.extend(&cs[pos..s]);
                out.push_str(repl);
                pos = if e > s { e } else { e + 1 };
                if e == s && s >= cs.len() { break; }
            }
            None => { out.extend(&cs[pos.min(cs.len())..]); break; }
        }
    }
    out
}
