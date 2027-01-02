//! ruc —— rulang 自举编译器与运行时（零外部依赖）。
//!
//! 用法：
//!   ruc run <file.ru> [--emit out.rubc] [-- 程序参数...]
//!   ruc build <file.ru> [-o out.rubc]
//!   ruc run-bc <file.rubc> [程序参数...]
//!   ruc check <file.ru>
//!   ruc ir <file.ru> [--json] [--symbols]
//!   ruc test <文件或目录>
//!   ruc serve [--port 7878]
//!   ruc bench <目录> [--threads 8]
//!   ruc new <工程名>
//!   ruc self-host

mod archive;
mod arm64;
mod arena;
mod ast;
mod bc;
mod bindgen;
mod codegen;
mod cpu;
mod daemon;
mod diag;
mod doc;
mod ed25519;
mod elf64;
mod interface;
mod ir_dump;
mod mc;
mod lexer;
mod library;
mod link;
mod macho;
mod manifest;
mod native;
mod native_rt;
mod opcode;
mod pe;
mod target;
mod x64;
mod parser;
mod sema;
mod selfupdate;
mod signature;
mod spec;
mod stdlib;
mod value;
mod vm;
mod wasm;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use bc::Bytecode;
use value::Value;
use vm::Vm;

fn usage() {
    println!("ruc - self-hosting compiler for .ru");
    println!("  ruc run <file.ru> [--sandbox] [--allow mod] [--fuel N] [-- args...]  compile and run");
    println!("  ruc build <file.ru> [-o out.rubc]                                   build bytecode");
    println!("  ruc build --interface <file.ru> [-o out.rui]                        emit a .rui interface contract");
    println!("  ruc build --lib <file.ru> [-o libfoo.a]                             build a C ABI static library");
    println!("  ruc build --native [--target <platform>] [--cpu <level>] [--link <lib>] [--static-lib <file>] <file.ru> [-o out]");
    println!("      platforms: windows / linux / linux-aarch64 / windows-aarch64 / macos / macos-x86_64 / macos-aarch64 (default: host)");
    println!("  ruc targets [--json]                                                list native targets, cpu levels and std module support");
    println!("  ruc spec [--json]                                                   dump machine-readable language spec");
    println!("  ruc run-bc <file.rubc> [args...]                                    run bytecode");
    println!("  ruc check [--json] <file.ru>                                        check source");
    println!("  ruc explain <code>                                                  explain a diagnostic code");
    println!("  ruc doc <file.ru> [--json]                                          generate docs from `///` comments");
    println!("  ruc ir <file.ru> [--json] [--symbols]                               dump Token/AST/IR");
    println!("  ruc test <file-or-directory>                                        run #[test] functions");
    println!("  ruc serve [--port 7878]                                             start compile server");
    println!("  ruc remote <file.ru> [--port 7878]                                  request remote compilation");
    println!("  ruc bench <directory> [--threads 8]                                 benchmark parallel compilation");
    println!("  ruc new <project-name>                                              create a project");
    println!("  ruc bindgen <header.h> [-o out.ru]                                   generate extern C bindings");
    println!("  ruc manifest [path] [--json] [--lock]                                parse ru.toml / generate ru.lock");
    println!("  ruc ar <file.a> [--json]                                            inspect a static ar archive");
    println!("  ruc add <name> [--path d|--git u --rev r|--registry n] [dir]         add a dependency and relock");
    println!("  ruc remove <name> [dir]                                             remove a dependency and relock");
    println!("  ruc tree [dir] / ruc why <name> [dir]                               inspect the dependency graph");
    println!("  ruc fetch [dir] / ruc update [dir] / ruc vendor [dir]               populate cache / relock / copy deps to vendor/");
    println!("  ruc keygen --email <addr> [-o file]                                 generate an ed25519 publishing key");
    println!("  ruc sign <file>... --key <keyfile> [-o out.sig]                     sign an interface + artifact bundle");
    println!("  ruc verify <file>... --sig <sigfile> [--pub <hex>]                  verify a bundle signature offline");
    println!("  ruc publish <dir> --registry <dir> --key <file>                     publish a package to a registry");
    println!("  ruc yank <name>@<version> --registry <dir>                          yank a published version");
    println!("  ruc self-host [--native]                                            verify compiler fixed point");
    println!("  ruc self-update [--check] [--base <url>] [--install-to <path>]      download and replace this compiler");
    println!("  ruc build ... [--cache-dir <dir>] [--no-cache]                       content-addressed build cache (.ruc/target)");
    println!("  ruc clean [--cache-dir <dir>] [--json]                              clear the build cache");
}

fn main() {
    let argv: Vec<String> = env::args().collect();
    if argv.len() < 2 {
        usage();
        return;
    }
    let cmd = argv[1].as_str();
    let rest = &argv[2..];
    if let Err(e) = dispatch(cmd, rest) {
        eprintln!("error: {}", e);
        process::exit(1);
    }
}

fn dispatch(cmd: &str, args: &[String]) -> Result<(), String> {
    match cmd {
        "run" => cmd_run(args),
        "build" => cmd_build(args),
        "clean" => cmd_clean(args),
        "run-bc" => cmd_run_bc(args),
        "check" => cmd_check(args),
        "ir" => cmd_ir(args),
        "test" => cmd_test(args),
        "serve" => cmd_serve(args),
        "remote" => cmd_remote(args),
        "bench" => cmd_bench(args),
        "new" => cmd_new(args),
        "bindgen" => cmd_bindgen(args),
        "manifest" => cmd_manifest(args),
        "ar" => cmd_ar(args),
        "add" => cmd_add(args),
        "remove" => cmd_remove(args),
        "tree" => cmd_tree(args),
        "why" => cmd_why(args),
        "fetch" => cmd_fetch(args),
        "update" => cmd_update(args),
        "vendor" => cmd_vendor(args),
        "publish" => cmd_publish(args),
        "yank" => cmd_yank(args),
        "keygen" => cmd_keygen(args),
        "self-update" => selfupdate::run(args),
        "sign" => cmd_sign(args),
        "verify" => cmd_verify(args),
        "self-host" => cmd_self_host(args),
        "targets" => cmd_targets(args),
        "spec" => cmd_spec(args),
        "explain" => cmd_explain(args),
        "doc" => cmd_doc(args),
        "-V" | "--version" | "version" => {
            println!("ruc {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "-h" | "--help" | "help" => { usage(); Ok(()) }
        _ => Err(format!("unknown subcommand `{}`; run `ruc --help` for usage", cmd)),
    }
}

fn read_src(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("failed to read source file `{}`: {}", path, e))
}

fn compile_file(path: &str) -> Result<Bytecode, String> {
    let src = read_src(path)?;
    daemon::compile_source(&src)
}

/// 把源文件里的 `#[test]` 函数收进一个生成的入口，供裸机/原生测试镜像使用。
fn compile_test_harness(path: &str) -> Result<Bytecode, String> {
    let src = read_src(path)?;
    let tokens = lexer::lex(&src)
        .map_err(|e| format!("{}:{}:{}：{}", path, e.line, e.col, e.message))?;
    let prog = parser::parse(&tokens)
        .map_err(|e| format!("{}:{}:{}：{}", path, e.line, e.col, e.message))?;
    let names: Vec<String> = prog.top.iter().filter_map(|&id| match prog.get(id) {
        ast::Node::Fn { name, is_test: true, .. } => Some(name.clone()),
        _ => None,
    }).collect();
    if names.is_empty() {
        return Err(format!("no #[test] functions found in `{}`", path));
    }
    let mut combined = src;
    combined.push_str("\n#[needs(io)]\nfn __ruc_test_runner() {\n");
    for name in &names {
        combined.push_str(&format!("    println(\"test {} ... ok\");\n    {}();\n", name, name));
    }
    combined.push_str(&format!("    println(\"ALL TESTS PASSED ({} tests)\");\n}}\n", names.len()));
    let mut bc = daemon::compile_source(&combined)?;
    let idx = bc.funcs.iter().position(|f| {
        matches!(bc.consts.get(f.name_const_idx as usize), Some(bc::Const::Str(s)) if s == "__ruc_test_runner")
    }).ok_or("failed to locate generated test runner function")?;
    bc.entry = idx as u32;
    Ok(bc)
}

/// 从参数中提取沙箱配置与执行步数预算，返回 (允许的能力集合, 步数预算, 剩余参数)。
fn extract_sandbox(args: &[String]) -> Result<(Option<std::collections::HashSet<String>>, Option<u64>, Vec<String>), String> {
    let mut sandbox = false;
    let mut fuel: Option<u64> = None;
    let mut allowed = std::collections::HashSet::new();
    allowed.insert("std::io".to_string()); // 纯输出默认可用
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sandbox" => { sandbox = true; }
            "--fuel" => {
                i += 1;
                let raw = args.get(i).ok_or("--fuel requires a step limit")?;
                let n: u64 = raw.parse().map_err(|_| format!("--fuel expects a non-negative integer, got `{}`", raw))?;
                if n == 0 { return Err("--fuel step limit must be greater than 0".to_string()); }
                fuel = Some(n);
            }
            "--allow" => {
                i += 1;
                let spec = args.get(i).ok_or("--allow requires a module name")?;
                for m in spec.split(',') {
                    allowed.insert(m.trim().to_string());
                }
            }
            _ => rest.push(args[i].clone()),
        }
        i += 1;
    }
    Ok((if sandbox { Some(allowed) } else { None }, fuel, rest))
}

fn cmd_run(args: &[String]) -> Result<(), String> {
    let (caps, fuel, args) = extract_sandbox(args)?;
    let mut file: Option<String> = None;
    let mut emit: Option<String> = None;
    let mut prog_args: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--emit" => {
                i += 1;
                emit = Some(args.get(i).ok_or("--emit requires an output path")?.clone());
            }
            "--" => {
                prog_args.extend_from_slice(&args[i + 1..]);
                break;
            }
            _ if file.is_none() => file = Some(args[i].clone()),
            _ => prog_args.push(args[i].clone()),
        }
        i += 1;
    }
    let file = file.ok_or("usage: ruc run [--sandbox] [--allow std::fs] [--fuel N] <file.ru> [--emit out.rubc] [-- args...]")?;
    let t0 = Instant::now();
    let bc = compile_with_deps(&file)?;
    let compile_us = t0.elapsed().as_micros();
    if let Some(out) = emit {
        fs::write(&out, bc.encode()).map_err(|e| format!("failed to write `{}`: {}", out, e))?;
    }
    let mut vm = Vm::new(prog_args);
    vm.allowed_caps = caps;
    if let Some(limit) = fuel { vm.set_fuel(limit); }
    let result = vm.run(&bc)?;
    eprintln!("[ruc] compiled {} in {} us, bytecode {} B, {} functions",
        file, compile_us, bc.encode().len(), bc.funcs.len());
    if !matches!(result, Value::Unit) {
        // main 的返回值仅用于调试输出，不作为程序输出
        eprintln!("[ruc] entry returned: {}", result.to_display());
    }
    Ok(())
}

/// 从源码 AST 收集 `extern "C"` 声明，供原生后端生成 GOT 调用。
fn collect_externs(path: &str) -> Result<Vec<native::ExternSig>, String> {
    let src = expand_modules(path, &read_src(path)?)?;
    let tokens = lexer::lex(&src).map_err(|e| format!("line {}, column {}: lexer: {}", e.line, e.col, e.message))?;
    let prog = parser::parse(&tokens).map_err(|e| format!("line {}, column {}: parser: {}", e.line, e.col, e.message))?;
    let mut out = Vec::new();
    for &id in &prog.top {
        if let ast::Node::Extern { fns, lib, .. } = prog.get(id) {
            for (name, _params, ret) in fns {
                out.push(native::ExternSig { name: name.clone(), ret: ret.clone(), lib: lib.clone() });
            }
        }
    }
    Ok(out)
}

/// 向上查找最近的 `ru.toml` 所在目录。
fn find_project_root(entry: &Path) -> Option<PathBuf> {
    let mut dir = entry.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    if dir.as_os_str().is_empty() {
        dir = PathBuf::from(".");
    }
    loop {
        if dir.join("ru.toml").is_file() {
            return Some(dir);
        }
        match dir.parent() {
            Some(p) if !p.as_os_str().is_empty() => dir = p.to_path_buf(),
            _ => return None,
        }
    }
}

fn collect_ru_source_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("failed to read `{}`: {}", dir.display(), e))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_ru_source_files(&p, out)?;
        } else if p.extension().and_then(|e| e.to_str()) == Some("ru") {
            out.push(p);
        }
    }
    Ok(())
}

/// 依赖图收集结果（P5-6 源码依赖 + P6-5 闭源库依赖）。
struct DependencyBundle {
    /// 把依赖 `.ru` 源码合并到入口源码之前的文本（没有源码依赖时为 None）。
    source: Option<String>,
    /// 来自 `.rui` 接口契约的外部函数签名（闭源库）。
    externs: Vec<sema::ExtFn>,
    /// 闭源库的字节码实现：`(包名, .rubc 字节)`。
    rubc: Vec<(String, Vec<u8>)>,
}

/// 把 `ru.toml` 依赖图里的源码依赖与闭源库依赖（`.rui` + `.rubc`）收集到一起。
/// 依赖包内收集到的 `.ru` 文件（带包名，用于命名空间前缀）。
type DepFile = (String, PathBuf);

/// P9-2：模块展开与名称改写（设计见 `docs/模块系统设计.md`）。
///
/// - `mod foo;` 加载同目录 `foo.ru`，其顶层函数改名为 `std::foo::<名>`（与 `use foo;` 后
///   `foo::bar(...)` 经 `resolve_callee` 得到的 `std::foo::bar` 一致）；
/// - `use std::collections;` 加载 `std/collections.ru`（前缀 `std::collections::`）；
/// - `use foo;` 本身原样保留，由 sema 识别 `std::foo::*` 存在后放行。
/// 顶层 `mod <name>;` 或内联 `mod <name> { ... }` 的头部（返回 (name, 是否内联块)）。
fn is_std_module_short(name: &str) -> bool {
    matches!(name, "io" | "fs" | "str" | "bytes" | "math" | "rand" | "testing" | "hash"
        | "encoding" | "json" | "time" | "env" | "net" | "task" | "assert" | "mmio"
        | "option" | "result" | "atomic" | "path" | "process" | "regex" | "collections")
}

fn parse_mod_head(line: &str) -> Option<(String, bool)> {
    let t = line.trim();
    let rest = t.strip_prefix("mod ")?.trim();
    let is_ident = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_');
    if let Some(name) = rest.strip_suffix(';') {
        let name = name.trim();
        if is_ident(name) { return Some((name.to_string(), false)); }
        return None;
    }
    if let Some(i) = rest.find('{') {
        let name = rest[..i].trim();
        if is_ident(name) { return Some((name.to_string(), true)); }
    }
    None
}

/// 把 `name(` 形式的独立调用替换成 `repl(`（不碰更长标识符、`::` 后面的部分）。
fn replace_ident_call(line: &str, name: &str, repl: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let nchars: Vec<char> = name.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let boundary = i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '_' || chars[i - 1] == ':');
        if boundary
            && i + nchars.len() < chars.len()
            && chars[i..i + nchars.len()] == nchars[..]
            && chars[i + nchars.len()] == '('
        {
            out.push_str(repl);
            i += nchars.len();
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// 把独立出现的 `name::` 替换成 `repl`（repl 以 `::` 结尾），用于嵌套模块引用加前缀。
fn replace_module_ref(line: &str, name: &str, repl: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let pat: Vec<char> = format!("{}::", name).chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let boundary = i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '_' || chars[i - 1] == ':');
        if boundary && i + pat.len() <= chars.len() && chars[i..i + pat.len()] == pat[..] {
            out.push_str(repl);
            i += pat.len();
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// 收集模块的顶层函数名，返回 (全部函数名, pub 导出名)。
fn fn_names_of(text: &str) -> (Vec<String>, Vec<String>) {
    let mut names: Vec<String> = Vec::new();
    let mut pub_names: Vec<String> = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        let (is_pub, rest) = match t.strip_prefix("pub ") {
            Some(r) => (true, r.trim_start()),
            None => (false, t),
        };
        if let Some(rest) = rest.strip_prefix("fn ") {
            let name: String = rest.chars().take_while(|c| *c != '(').collect();
            let name = name.trim().to_string();
            if !name.is_empty() && !name.contains("::") && !names.contains(&name) {
                names.push(name.clone());
                if is_pub { pub_names.push(name); }
            }
        }
    }
    (names, pub_names)
}

/// 上一层模块的前缀：`std::foo::bar::` → `std::foo::`；顶层模块 `std::foo::` → `std::`。
fn parent_prefix_of(prefix: &str) -> String {
    let t = prefix.trim_end_matches("::");
    match t.rfind("::") {
        Some(i) => format!("{}::", &t[..i]),
        None => String::new(),
    }
}

/// 给模块源码的顶层函数加命名空间前缀（声明与调用一起改）。
/// `pub fn` 导出为 `<prefix><name>`，私有函数改名为 `<prefix>__p__<name>`（模块外无法按名字调用）。
/// 同时处理 `self::` 与 `super::` 路径。
/// 返回 (改写后的源码, pub 导出名列表)。
fn mangle_module_text(text: &str, prefix: &str) -> (String, Vec<String>) {
    mangle_module_text_mode(text, prefix, false)
}

/// 同 `mangle_module_text`，但 `force_pub` 时把全部顶层函数视为导出（依赖包默认全部对外）。
fn mangle_module_text_mode(text: &str, prefix: &str, force_pub: bool) -> (String, Vec<String>) {
    let (names, mut pub_names) = fn_names_of(text);
    if force_pub { pub_names = names.clone(); }
    let parent = parent_prefix_of(prefix);
    let super_target = if parent == "std::" { String::new() } else { parent };
    let mut out = String::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with("use ") {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let mut l = line.to_string();
        let t = l.trim_start();
        if t.starts_with("pub ") {
            let indent_len = l.len() - t.len();
            l = format!("{}{}", &l[..indent_len], t[4..].trim_start());
        }
        l = l.replace("super::", &super_target);
        l = l.replace("self::", "");
        for n in &names {
            let mangled = if pub_names.iter().any(|p| p == n) {
                format!("{}{}", prefix, n)
            } else {
                format!("{}__p__{}", prefix, n)
            };
            l = replace_ident_call(&l, n, &mangled);
        }
        out.push_str(&l);
        out.push('\n');
    }
    (out, pub_names)
}

fn std_source_dir(entry: &str) -> Option<PathBuf> {
    let mut dir = Path::new(entry).parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
    if dir.as_os_str().is_empty() { dir = PathBuf::from("."); }
    loop {
        if dir.join("std").is_dir() {
            return Some(dir.join("std"));
        }
        match dir.parent() {
            Some(p) if !p.as_os_str().is_empty() => dir = p.to_path_buf(),
            _ => break,
        }
    }
    if Path::new("std").is_dir() {
        return Some(PathBuf::from("std"));
    }
    None
}

/// 取出从 `start_idx` 行开始的 `mod x { ... }` 块内容（花括号配对），返回 (块文本, 结束行下标)。
fn take_inline_block(lines: &[String], start_idx: usize) -> (String, usize) {
    let first_chars: Vec<char> = lines[start_idx].chars().collect();
    let mut depth = 0i32;
    let mut content = String::new();
    let mut idx = start_idx;
    let mut start_col = match first_chars.iter().position(|c| *c == '{') { Some(i) => i + 1, None => 0 };
    loop {
        let chars: Vec<char> = lines[idx].chars().collect();
        let from = if idx == start_idx { start_col } else { 0 };
        let mut k = from;
        while k < chars.len() {
            let ch = chars[k];
            if ch == '{' { depth += 1; content.push(ch); }
            else if ch == '}' {
                if depth == 0 { return (content, idx); }
                depth -= 1;
                content.push(ch);
            } else if depth >= 0 {
                content.push(ch);
            }
            k += 1;
        }
        content.push('\n');
        idx += 1;
        if idx >= lines.len() { break; }
        start_col = 0;
    }
    (content, idx.min(lines.len().saturating_sub(1)))
}

/// 递归展开 `mod` 声明（文件或内联块）、`use` 导入与 `use std::collections;`，返回合并后的源码。
fn expand_modules_prefixed(entry: &str, src: &str, prefix: &str) -> Result<String, String> {
    let base = Path::new(entry).parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
    let mut prefix_text = String::new();
    let mut body: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut exports: Vec<(String, Vec<String>)> = Vec::new();
    let mut aliases: Vec<(String, String)> = Vec::new();
    let mut std_mods: Vec<String> = Vec::new();
    let lines: Vec<String> = src.lines().map(|l| l.to_string()).collect();
    // 先扫一遍 mod 声明，这样 `use foo::bar;` 写在 `mod foo;` 之前也能认出来。
    let mut declared: Vec<String> = Vec::new();
    for line in &lines {
        if let Some((n, _)) = parse_mod_head(line) {
            if !declared.contains(&n) { declared.push(n); }
        }
    }
    let mut pending_uses: Vec<(String, String, String)> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = &lines[i];
        if let Some((name, is_block)) = parse_mod_head(line) {
            if is_std_module_short(&name) {
                return Err(format!(
                    "module name `{}` conflicts with the standard library module `std::{}`; rename the module",
                    name, name
                ));
            }
            if !is_block && seen.contains(&name) { i += 1; continue; }
            let module_prefix = format!("{}{}::", prefix, name);
            let (text, child_entry) = if is_block {
                let (content, end) = take_inline_block(&lines, i);
                i = end;
                (content, entry.to_string())
            } else {
                let path = base.join(format!("{}.ru", name));
                let t = fs::read_to_string(&path).map_err(|e| {
                    format!("failed to load module `{}` from `{}`: {}", name, path.display(), e)
                })?;
                (t, path.to_string_lossy().to_string())
            };
            let inner = expand_modules_prefixed(&child_entry, &text, &module_prefix)?;
            let (mangled, pubs) = mangle_module_text(&inner, &module_prefix);
            prefix_text.push_str(&mangled);
            prefix_text.push('\n');
            seen.push(name.clone());
            exports.push((name.clone(), pubs));
            i += 1;
            continue;
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("use std::") {
            if let Some(name) = rest.strip_suffix(';') {
                let name = name.trim();
                if !name.is_empty() && !name.contains("::") && !std_mods.iter().any(|m| m == name) {
                    std_mods.push(name.to_string());
                }
            }
        }
        // use foo::bar;（只导入单个符号）→ 记录别名，之后把 bar( 改写成 foo::bar(
        if let Some(rest) = trimmed.strip_prefix("use ") {
            if let Some(path) = rest.strip_suffix(';') {
                let path = path.trim();
                let (path, alias) = match path.find(" as ") {
                    Some(idx) => (path[..idx].trim(), Some(path[idx + 4..].trim().to_string())),
                    None => (path, None),
                };
                let segs: Vec<&str> = path.split("::").collect();
                if segs.len() == 2 && declared.iter().any(|m| m == segs[0]) {
                    let module = segs[0];
                    let sym = segs[1];
                    let alias_name = alias.clone().unwrap_or_else(|| sym.to_string());
                    if seen.iter().any(|m| m == module) {
                        let known = exports.iter().any(|(m, pubs)| m == module && pubs.iter().any(|p| p == sym));
                        if known {
                            aliases.push((alias_name, format!("{}::{}", module, sym)));
                            i += 1;
                            continue;
                        }
                        return Err(format!(
                            "`use {}::{}` refers to a missing or private symbol (only `pub fn` are exported)",
                            module, sym
                        ));
                    }
                    // 模块还没展开到（use 写在 mod 之前）：先记下来，最后统一校验
                    pending_uses.push((module.to_string(), sym.to_string(), alias_name));
                    i += 1;
                    continue;
                }
            }
        }
        body.push(line.clone());
        i += 1;
    }
    for (module, sym, alias_name) in &pending_uses {
        let known = exports.iter().any(|(m, pubs)| m == module && pubs.iter().any(|p| p == sym));
        if known {
            aliases.push((alias_name.clone(), format!("{}::{}", module, sym)));
        } else {
            return Err(format!(
                "`use {}::{}` refers to a missing or private symbol (only `pub fn` are exported)",
                module, sym
            ));
        }
    }
    // P9-3：`use std::<name>;` —— 如果 `std/<name>.ru` 存在（源码层标准库），按需合并进来。
    if prefix.is_empty() {
        if let Some(std_dir) = std_source_dir(entry) {
            for name in &std_mods {
                if seen.iter().any(|s| s == name) { continue; }
                let path = std_dir.join(format!("{}.ru", name));
                if let Ok(text) = fs::read_to_string(&path) {
                    let (mangled, _) = mangle_module_text(&text, &format!("std::{}::", name));
                    prefix_text.push_str(&mangled);
                    prefix_text.push('\n');
                    seen.push(name.clone());
                }
            }
        }
    }
    // 单符号 import 与本地同名函数冲突时给出明确诊断（否则改名后会报「重复定义」）
    let mut local_fns: Vec<String> = Vec::new();
    for line in &body {
        let t = line.trim();
        let t = t.strip_prefix("pub ").unwrap_or(t).trim();
        if let Some(rest) = t.strip_prefix("fn ") {
            let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            if !name.is_empty() { local_fns.push(name); }
        }
    }
    for (sym, target) in &aliases {
        if local_fns.iter().any(|f| f == sym) {
            return Err(format!(
                "`use {}` imports `{}`, which conflicts with the local function `{}`; rename one of them or use `use {} as <alias>;`",
                target, sym, sym, target
            ));
        }
    }
    // 应用单符号 import 别名与嵌套模块引用前缀（`bar::b` → `foo::bar::b`）
    let mut body_text = String::new();
    for line in &body {
        let mut l = line.clone();
        for n in &seen {
            l = replace_module_ref(&l, n, &format!("{}{}::", prefix, n));
        }
        for (sym, target) in &aliases {
            l = replace_ident_call(&l, sym, target);
        }
        body_text.push_str(&l);
        body_text.push('\n');
    }
    if prefix_text.is_empty() && aliases.is_empty() {
        return Ok(src.to_string());
    }
    Ok(format!("{}\n{}", prefix_text, body_text))
}

pub fn expand_modules(entry: &str, src: &str) -> Result<String, String> {
    let out = expand_modules_prefixed(entry, src, "")?;
    if std::env::var("RUC_DUMP").is_ok() { let _ = fs::write("/tmp/expanded.ru", &out); }
    Ok(out)
}

fn collect_dependency_bundle(entry: &str) -> Result<DependencyBundle, String> {
    let mut bundle = DependencyBundle { source: None, externs: Vec::new(), rubc: Vec::new() };
    let entry_path = Path::new(entry);
    let project_dir = match find_project_root(entry_path) {
        Some(d) => d,
        None => return Ok(bundle),
    };
    let root = manifest::load(&project_dir.join("ru.toml"))?;
    if root.dependencies.is_empty() {
        return Ok(bundle);
    }
    let cfg = manifest::load_config();
    let packages = manifest::resolve_packages(&cfg, &root, &project_dir, true)?;
    let mut files: Vec<DepFile> = Vec::new();
    for p in &packages {
        if p.source == "path:." {
            continue;
        }
        let dep_dir: Option<PathBuf> = if let Some(rel) = p.source.strip_prefix("path:") {
            Some(project_dir.join(rel))
        } else if let Some(sha) = p.checksum.strip_prefix("sha256:") {
            let c = manifest::cache_dir().join(sha);
            if c.is_dir() { Some(c) } else { None }
        } else {
            None
        };
        let Some(d) = dep_dir else { continue };
        if !d.is_dir() {
            continue;
        }
        // 闭源库依赖：ru.toml 声明了 interface 时，只读取契约（.rui）与实现（.rubc）。
        if let Ok(dep_manifest) = manifest::load(&d.join("ru.toml")) {
            if let Some(iface_file) = &dep_manifest.interface {
                let iface_path = d.join(iface_file);
                let text = fs::read_to_string(&iface_path)
                    .map_err(|e| format!("failed to read interface `{}`: {}", iface_path.display(), e))?;
                let parsed = interface::parse(&text)
                    .map_err(|e| format!("{}: {}", iface_path.display(), e))?;
                let pkg = if dep_manifest.name.is_empty() { p.name.clone() } else { dep_manifest.name.clone() };
                for f in parsed.fns {
                    bundle.externs.push(sema::ExtFn {
                        name: format!("{}::{}", pkg, f.name),
                        params: f.params,
                        ret: f.ret,
                        effects: f.effects,
                    });
                }
                if dep_manifest.entry.ends_with(".rubc") {
                    let impl_path = d.join(&dep_manifest.entry);
                    let bytes = fs::read(&impl_path)
                        .map_err(|e| format!("failed to read implementation `{}`: {}", impl_path.display(), e))?;
                    if let Some(expected) = &parsed.abi {
                        match bc::abi_of(&bytes) {
                            Some(actual) if &actual == expected => {}
                            Some(actual) => {
                                return Err(format!(
                                    "interface abi mismatch for package `{}`: `{}` declares `{}` but `{}` was built against `{}`; rebuild the library",
                                    pkg, iface_file, expected, dep_manifest.entry, actual
                                ));
                            }
                            None => {
                                return Err(format!(
                                    "`{}` has no interface abi footer (expected `{}`); rebuild the library from the same source as `{}`",
                                    dep_manifest.entry, expected, iface_file
                                ));
                            }
                        }
                    }
                    bundle.rubc.push((pkg.clone(), bytes));
                }
                // P6-8：声明了 signature 时，契约 + 产物必须通过离线 ed25519 验签。
                if let Some(sig_file) = &dep_manifest.signature {
                    let sig_path = d.join(sig_file);
                    let sig_text = fs::read_to_string(&sig_path)
                        .map_err(|e| format!("failed to read signature `{}`: {}", sig_path.display(), e))?;
                    let base = |s: &str| -> String {
                        Path::new(s).file_name().and_then(|x| x.to_str()).unwrap_or(s).to_string()
                    };
                    let mut signed: Vec<(String, Vec<u8>)> = vec![(base(iface_file), text.clone().into_bytes())];
                    let impl_path = d.join(&dep_manifest.entry);
                    if impl_path.is_file() {
                        let data = fs::read(&impl_path)
                            .map_err(|e| format!("failed to read implementation `{}`: {}", impl_path.display(), e))?;
                        signed.push((base(&dep_manifest.entry), data));
                    }
                    let pk = signature::verify_files(&sig_text, &signed)
                        .map_err(|e| format!("signature check failed for package `{}`: {}", pkg, e))?;
                    if let Some(expected) = &dep_manifest.pubkey {
                        if !pk.eq_ignore_ascii_case(expected) {
                            return Err(format!(
                                "package `{}` is signed by `{}` but ru.toml pins `{}`", pkg, pk, expected
                            ));
                        }
                    }
                }
                continue;
            }
        }
        let mut tmp: Vec<PathBuf> = Vec::new();
        collect_ru_source_files(&d, &mut tmp)?;
        for f in tmp {
            files.push((p.name.clone(), f));
        }
    }
    if !files.is_empty() {
        let mut combined = String::new();
        for (pkg, f) in &files {
            let text = fs::read_to_string(f)
                .map_err(|e| format!("failed to read `{}`: {}", f.display(), e))?;
            // P9-2：依赖函数按包名加命名空间前缀，不再扁平地并入全局命名空间。
            let (mangled, _) = mangle_module_text_mode(&text, &format!("{}::", pkg), true);
            combined.push_str(&mangled);
            combined.push('\n');
        }
        combined.push_str(&read_src(entry)?);
        bundle.source = Some(combined);
    }
    Ok(bundle)
}

/// 入口源码里 `#[export]` 函数集合的 ABI 指纹（没有导出函数时为 None）。
fn entry_export_abi(file: &str) -> Option<String> {
    let src = read_src(file).ok()?;
    let tokens = lexer::lex(&src).ok()?;
    let prog = parser::parse(&tokens).ok()?;
    interface::exported_abi(&prog)
}

/// 编译入口文件（含依赖源码与 `.rubc` 实现链接）。
fn compile_with_deps(entry: &str) -> Result<Bytecode, String> {
    let bundle = collect_dependency_bundle(entry)?;
    let combined = match &bundle.source {
        Some(s) => s.clone(),
        None => read_src(entry)?,
    };
    let combined = expand_modules(entry, &combined)?;
    let mut bc = daemon::compile_source_with_externs(&combined, &bundle.externs)?;
    if !bundle.rubc.is_empty() {
        let mut deps: Vec<(String, Bytecode)> = Vec::new();
        for (pkg, bytes) in &bundle.rubc {
            let dep_bc = Bytecode::decode(bytes)
                .map_err(|e| format!("dependency `{}`: {}", pkg, e))?;
            deps.push((pkg.clone(), dep_bc));
        }
        bc = Bytecode::link(&bc, &deps)?;
    }
    Ok(bc)
}

fn cmd_build(args: &[String]) -> Result<(), String> {
    if args.iter().any(|x| x == "--interface") {
        return cmd_build_interface(args);
    }
    if args.iter().any(|x| x == "--lib") {
        return cmd_build_lib(args);
    }
    let native = args.iter().any(|x| x == "--native");
    let tests = args.iter().any(|x| x == "--tests");
    let target_str = args.iter()
        .position(|x| x == "--target")
        .map(|p| args.get(p + 1).map(|s| s.as_str()).ok_or("--target requires a platform name"))
        .transpose()?;
    let mut cpu_name: Option<String> = None;
    let target = match target_str {
        Some(s) => native::Target::parse(s)?,
        None => native::Target::host(),
    };
    let mut rest: Vec<String> = Vec::new();
    let mut link_libs: Vec<String> = Vec::new();
    let mut static_libs: Vec<Vec<u8>> = Vec::new();
    let mut profile = "dev".to_string();
    let mut cache_dir: Option<String> = None;
    let mut no_cache = false;
    let mut i = 0;
    while i < args.len() {
        let x = &args[i];
        if x == "--native" { i += 1; continue; }
        if x == "--tests" { i += 1; continue; }
        if x == "--target" { i += 2; continue; }
        if x == "--profile" {
            let p = args.get(i + 1).ok_or("--profile requires dev or release")?;
            if p != "dev" && p != "release" {
                return Err(format!("unknown profile `{}`; supported: dev, release", p));
            }
            profile = p.clone();
            i += 2;
            continue;
        }
        if x == "--release" { profile = "release".to_string(); i += 1; continue; }
        if x == "--dev" { profile = "dev".to_string(); i += 1; continue; }
        if x == "--cpu" {
            cpu_name = Some(args.get(i + 1).ok_or("--cpu requires a level name")?.clone());
            i += 2;
            continue;
        }
        if x == "--link" || x == "-l" {
            link_libs.push(args.get(i + 1).ok_or("--link requires a library name")?.clone());
            i += 2;
            continue;
        }
        if x == "--static-lib" {
            let p = args.get(i + 1).ok_or("--static-lib requires a path")?.clone();
            static_libs.push(fs::read(&p).map_err(|e| format!("failed to read `{}`: {}", p, e))?);
            i += 2;
            continue;
        }
        if x == "--cache-dir" {
            cache_dir = Some(args.get(i + 1).ok_or("--cache-dir requires a path")?.clone());
            i += 2;
            continue;
        }
        if x == "--no-cache" { no_cache = true; i += 1; continue; }
        rest.push(x.clone());
        i += 1;
    }
    let target_arch = if target.name().contains("aarch64") { "aarch64" } else { "x86_64" };
    let cpu = match &cpu_name {
        Some(name) => Some(cpu::parse(name, target_arch)?),
        None => None,
    };
    let file = rest.first().ok_or("usage: ruc build [--native] [--target windows|linux|linux-aarch64|windows-aarch64] <file.ru> [-o out]")?;
    let default_ext = if native { target.default_ext() } else { "rubc" };
    let mut out = Path::new(file).with_extension(default_ext).to_string_lossy().to_string();
    if let Some(p) = rest.iter().position(|x| x == "-o" || x == "--output") {
        out = rest.get(p + 1).ok_or("-o requires a path")?.clone();
    }
    let t0 = Instant::now();
    let compile_artifacts = |file: &str| -> Result<(Vec<u8>, usize, usize), String> {
        let bc = if tests {
            compile_test_harness(file)?
        } else {
            compile_with_deps(file)?
        };
        let funcs = bc.funcs.len();
        let instrs: usize = bc.funcs.iter().map(|f| f.code.len()).sum();
        let bytes = if native {
            let externs = collect_externs(file)?;
            native::compile_target_with_link(&bc, target, &externs, &link_libs, &static_libs)?
        } else {
            match entry_export_abi(file) {
                Some(abi) => bc.encode_with_abi(&abi),
                None => bc.encode(),
            }
        };
        Ok((bytes, funcs, instrs))
    };
    // P9-1：内容寻址构建缓存（编译器版本 + 目标/配置 + 源码摘要）
    let mut cache_hit = false;
    let (bytes, func_count, instr_count) = if no_cache {
        compile_artifacts(file)?
    } else {
        let cache_dir_path = cache_dir.clone().unwrap_or_else(|| ".ruc/target".to_string());
        let digest = source_digest(file)?;
        let mut key_src = format!("{}|{}|{}|{}|{}|{}|{}",
            env!("CARGO_PKG_VERSION"),
            if native { "native" } else { "bc" },
            target.name(),
            profile,
            cpu_name.clone().unwrap_or_default(),
            if tests { "tests" } else { "plain" },
            digest);
        for l in &link_libs { key_src.push('|'); key_src.push_str(l); }
        for b in &static_libs {
            key_src.push('|');
            key_src.push_str(&crate::ed25519::hex(&crate::ed25519::sha256(b)));
        }
        let key = crate::ed25519::hex(&crate::ed25519::sha256(key_src.as_bytes()));
        let cache_path = format!("{}/{}.{}", cache_dir_path.trim_end_matches('/'), key,
            if native { "bin" } else { "rubc" });
        match fs::read(&cache_path) {
            Ok(cached) => { cache_hit = true; (cached, 0, 0) }
            Err(_) => {
                let (b, f, i) = compile_artifacts(file)?;
                let _ = fs::create_dir_all(&cache_dir_path);
                let _ = fs::write(&cache_path, &b);
                (b, f, i)
            }
        }
    };
    fs::write(&out, &bytes).map_err(|e| format!("failed to write `{}`: {}", out, e))?;
    if native {
        // 原生产物直接可执行：在 Unix 上补上可执行位（Windows 不需要）
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::metadata(&out) {
                let mut perm = meta.permissions();
                perm.set_mode(perm.mode() | 0o755);
                let _ = fs::set_permissions(&out, perm);
            }
        }
    }
    if cache_hit {
        println!("built {} ({} bytes, cache hit, {} us){}{}",
            out, bytes.len(), t0.elapsed().as_micros(),
            match (native, cpu) {
                (true, Some(c)) => format!(" [{} / cpu {}]", target.name(), c.name),
                (true, None) => format!(" [{}]", target.name()),
                _ => String::new(),
            },
            if profile == "release" { " [release]" } else { "" });
    } else {
        println!("built {} ({} bytes, {} functions, {} 16-byte instructions, {} us){}{}",
            out, bytes.len(), func_count, instr_count,
            t0.elapsed().as_micros(),
            match (native, cpu) {
                (true, Some(c)) => format!(" [{} / cpu {}]", target.name(), c.name),
                (true, None) => format!(" [{}]", target.name()),
                _ => String::new(),
            },
            if profile == "release" { " [release]" } else { "" });
    }
    Ok(())
}

/// P9-1：编译输入摘要（入口 + 依赖源码展开后的文本 + 闭源库字节码 + extern 签名）。
fn source_digest(entry: &str) -> Result<String, String> {
    let bundle = collect_dependency_bundle(entry)?;
    let combined = match &bundle.source {
        Some(s) => s.clone(),
        None => read_src(entry)?,
    };
    let expanded = expand_modules(entry, &combined)?;
    let mut material: Vec<u8> = expanded.into_bytes();
    for (_pkg, bytes) in &bundle.rubc {
        material.extend_from_slice(bytes);
    }
    for f in &bundle.externs {
        material.extend_from_slice(f.name.as_bytes());
    }
    Ok(crate::ed25519::hex(&crate::ed25519::sha256(&material)))
}

/// `ruc clean [--cache-dir <dir>]`：清空构建缓存。
fn cmd_clean(args: &[String]) -> Result<(), String> {
    let mut dir = ".ruc/target".to_string();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--cache-dir" {
            dir = args.get(i + 1).ok_or("--cache-dir requires a path")?.clone();
            i += 2;
            continue;
        }
        if args[i] == "--json" { i += 1; continue; }
        return Err(format!("unknown clean option `{}`", args[i]));
    }
    let path = Path::new(&dir);
    let removed = if path.exists() {
        fs::remove_dir_all(path).map_err(|e| format!("failed to remove `{}`: {}", dir, e))?;
        true
    } else {
        false
    };
    if args.iter().any(|a| a == "--json") {
        println!("{{\"dir\":\"{}\",\"removed\":{}}}", dir, removed);
    } else if removed {
        println!("cleaned {}", dir);
    } else {
        println!("nothing to clean ({})", dir);
    }
    Ok(())
}

fn interface_version(file: &str) -> String {
    let dir = Path::new(file).parent().unwrap_or_else(|| Path::new("."));
    let mut candidates: Vec<std::path::PathBuf> = vec![dir.join("ru.toml")];
    if let Some(parent) = dir.parent() {
        candidates.push(parent.join("ru.toml"));
    }
    for cand in candidates {
        if let Ok(text) = fs::read_to_string(&cand) {
            for line in text.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("version") {
                    if let Some(val) = rest.trim_start().strip_prefix('=') {
                        let v = val.trim().trim_matches('"').to_string();
                        if !v.is_empty() {
                            return v;
                        }
                    }
                }
            }
        }
    }
    "0.1.0".to_string()
}

fn cmd_build_interface(args: &[String]) -> Result<(), String> {
    let mut rest: Vec<String> = Vec::new();
    let mut out: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--interface" => { i += 1; }
            "-o" | "--output" => {
                out = Some(args.get(i + 1).ok_or("-o requires a path")?.clone());
                i += 2;
            }
            _ => { rest.push(args[i].clone()); i += 1; }
        }
    }
    let file = rest.first().ok_or("usage: ruc build --interface <file.ru> [-o out.rui]")?;
    let src = read_src(file)?;
    let tokens = lexer::lex(&src).map_err(|e| format!("line {}, column {}: lexer: {}", e.line, e.col, e.message))?;
    let prog = parser::parse(&tokens).map_err(|e| format!("line {}, column {}: parser: {}", e.line, e.col, e.message))?;
    let stem = Path::new(file).file_stem().and_then(|s| s.to_str()).unwrap_or("package");
    let version = interface_version(file);
    let text = interface::generate(&prog, &src, stem, &version)?;
    let out_path = out.unwrap_or_else(|| Path::new(file).with_extension("rui").to_string_lossy().to_string());
    fs::write(&out_path, text.as_bytes()).map_err(|e| format!("failed to write `{}`: {}", out_path, e))?;
    let count = text.lines().filter(|l| l.starts_with("fn ")).count();
    println!("built {} ({} exported functions)", out_path, count);
    Ok(())
}

fn cmd_build_lib(args: &[String]) -> Result<(), String> {
    let mut rest: Vec<String> = Vec::new();
    let mut out: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--lib" => { i += 1; }
            "-o" | "--output" => {
                out = Some(args.get(i + 1).ok_or("-o requires a path")?.clone());
                i += 2;
            }
            _ => { rest.push(args[i].clone()); i += 1; }
        }
    }
    let file = rest.first().ok_or("usage: ruc build --lib <file.ru> [-o libfoo.a]")?;
    let src = read_src(file)?;
    let tokens = lexer::lex(&src).map_err(|e| format!("line {}, column {}: lexer: {}", e.line, e.col, e.message))?;
    let prog = parser::parse(&tokens).map_err(|e| format!("line {}, column {}: parser: {}", e.line, e.col, e.message))?;
    let diags = sema::check(&prog, &stdlib::builtin_arities());
    if !diags.is_empty() {
        return Err(diags.iter()
            .map(|d| format!("line {}, column {}: semantic: {}", d.line, d.col, d.message))
            .collect::<Vec<_>>().join("\n"));
    }
    let exports: Vec<String> = prog.top.iter().filter_map(|&id| match prog.get(id) {
        ast::Node::Fn { name, is_export: true, .. } => Some(name.clone()),
        _ => None,
    }).collect();
    if exports.is_empty() {
        return Err("no functions marked with `#[export]` (add `#[export]` above the functions you want to export)".to_string());
    }
    let bc = codegen::generate(&prog);
    let bytes = library::build_static_lib(&bc, &exports)?;
    let out_path = out.unwrap_or_else(|| Path::new(file).with_extension("a").to_string_lossy().to_string());
    fs::write(&out_path, &bytes).map_err(|e| format!("failed to write `{}`: {}", out_path, e))?;
    println!("built {} ({} exported functions, {} bytes, C ABI static library)", out_path, exports.len(), bytes.len());
    Ok(())
}

fn cmd_run_bc(args: &[String]) -> Result<(), String> {
    let (caps, fuel, args) = extract_sandbox(args)?;
    let sep = args.iter().position(|x| x == "--").unwrap_or(args.len());
    let file = args.first().ok_or("usage: ruc run-bc [--sandbox] [--fuel N] <file.rubc> [-- args...]")?;
    let bytes = fs::read(file).map_err(|e| format!("failed to read `{}`: {}", file, e))?;
    let bc = Bytecode::decode(&bytes)?;
    let prog_args = if sep < args.len() { &args[sep + 1..] } else { &args[1..] };
    let mut vm = Vm::new(prog_args.to_vec());
    vm.allowed_caps = caps;
    if let Some(limit) = fuel { vm.set_fuel(limit); }
    vm.run(&bc)?;
    Ok(())
}

fn diagnostic_json(category: &str, line: u32, col: u32, message: &str) -> String {
    let info = diag::classify(category, message);
    format!(
        "{{\"code\":{},\"category\":{},\"line\":{},\"column\":{},\"message\":{},\"help\":{},\"fix\":{}}}",
        ir_dump::json_escape(info.code), ir_dump::json_escape(category), line, col,
        ir_dump::json_escape(message), ir_dump::json_escape(info.help), ir_dump::json_escape(info.fix))
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let json = args.iter().any(|x| x == "--json");
    let file = args.iter().find(|a| !a.starts_with("--"))
        .ok_or("usage: ruc check [--json] <file.ru>")?;
    let t0 = Instant::now();
    let bundle = collect_dependency_bundle(file)?;
    let src = match &bundle.source {
        Some(s) => s.clone(),
        None => read_src(file)?,
    };
    let src = expand_modules(file, &src)?;

    let mut items: Vec<String> = Vec::new();
    let mut human: Vec<String> = Vec::new();
    let tokens = match lexer::lex(&src) {
        Ok(t) => t,
        Err(e) => {
            items.push(diagnostic_json("lexer", e.line, e.col, &e.message));
            human.push(format!("line {}, column {}: lexer: {}", e.line, e.col, e.message));
            return emit_check_diags(json, items, human);
        }
    };
    let prog = match parser::parse(&tokens) {
        Ok(p) => p,
        Err(e) => {
            items.push(diagnostic_json("parser", e.line, e.col, &e.message));
            human.push(format!("line {}, column {}: parser: {}", e.line, e.col, e.message));
            return emit_check_diags(json, items, human);
        }
    };
    let externs = bundle.externs.clone();
    let diags = sema::check_with_externs(&prog, &stdlib::builtin_arities(), &externs);
    if !diags.is_empty() {
        for d in &diags {
            items.push(diagnostic_json("semantic", d.line, d.col, &d.message));
            human.push(format!("line {}, column {}: semantic: {}", d.line, d.col, d.message));
        }
        return emit_check_diags(json, items, human);
    }
    if json {
        println!("[]");
    } else {
        println!("check passed: {} ({} tokens, {} top-level items, {} us)",
            file, tokens.len(), prog.top.len(), t0.elapsed().as_micros());
    }
    Ok(())
}

/// 输出诊断结果：JSON 模式打印数组，人类模式返回错误文本。
fn emit_check_diags(json: bool, items: Vec<String>, human: Vec<String>) -> Result<(), String> {
    if json {
        println!("[{}]", items.join(","));
        Err(format!("{} diagnostic(s)", items.len()))
    } else {
        Err(human.join("\n"))
    }
}

fn cmd_explain(args: &[String]) -> Result<(), String> {
    let code = args.first().ok_or("usage: ruc explain <code>")?;
    match diag::explain(code) {
        Some(info) => {
            println!("{} ({})", info.code, info.category);
            println!("  help: {}", info.help);
            if !info.fix.is_empty() {
                println!("  fix:  {}", info.fix);
            }
            Ok(())
        }
        None => Err(format!("unknown diagnostic code `{}`; run `ruc spec --json` to list codes", code)),
    }
}

fn cmd_ir(args: &[String]) -> Result<(), String> {
    let file = args.first().ok_or("usage: ruc ir <file.ru> [--json] [--symbols]")?;
    let json = args.iter().any(|x| x == "--json");
    let symbols = args.iter().any(|x| x == "--symbols");
    let src = expand_modules(file, &read_src(file)?)?;
    let tokens = lexer::lex(&src).map_err(|e| format!("line {}, column {}: lexer: {}", e.line, e.col, e.message))?;
    let prog = parser::parse(&tokens).map_err(|e| format!("line {}, column {}: parser: {}", e.line, e.col, e.message))?;
    let diags = sema::check(&prog, &stdlib::builtin_arities());
    if !diags.is_empty() {
        return Err(diags.iter().map(|d| format!("line {}, column {}: semantic: {}", d.line, d.col, d.message))
            .collect::<Vec<_>>().join("\n"));
    }
    let bc = codegen::generate(&prog);
    if symbols {
        print!("{}", ir_dump::dump_symbols(&prog));
    } else {
        print!("{}", ir_dump::dump_tokens(&tokens, json));
        if !json {
            print!("{}", ir_dump::dump_ast(&prog, json));
        }
        print!("{}", ir_dump::dump_bytecode(&bc, json));
    }
    Ok(())
}

fn collect_ru_files(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if path.is_file() {
        if path.extension().map(|e| e == "ru").unwrap_or(false) {
            out.push(path.to_path_buf());
        }
        return Ok(());
    }
    let entries = fs::read_dir(path).map_err(|e| format!("failed to read directory `{}`: {}", path.display(), e))?;
    let mut dirs: Vec<PathBuf> = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            // 跳过参考源码与缓存
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            if name != "temp" && name != "target" && name != ".ruc" && name != ".git" {
                dirs.push(p);
            }
        } else if p.extension().map(|e| e == "ru").unwrap_or(false) {
            out.push(p);
        }
    }
    dirs.sort();
    for d in dirs { collect_ru_files(&d, out)?; }
    Ok(())
}

fn cmd_test(args: &[String]) -> Result<(), String> {
    let targets: Vec<String> = if args.is_empty() {
        vec!["examples".to_string()]
    } else {
        args.to_vec()
    };
    let mut files = Vec::new();
    for target in &targets {
        collect_ru_files(Path::new(target), &mut files)?;
    }
    files.sort();
    let mut passed = 0usize;
    let mut failed = Vec::new();
    let mut total = 0usize;
    for file in &files {
        let path = file.to_string_lossy();
        // 依赖源码一并装入（与 run/build 一致），否则 `ruc test` 看不到 path 依赖的函数。
        let bundle = collect_dependency_bundle(&path)?;
        let src = match &bundle.source {
            Some(s) => s.clone(),
            None => read_src(&path)?,
        };
        let src = expand_modules(&path, &src)?;
        let tokens = lexer::lex(&src)
            .map_err(|e| format!("{}:{}:{}：{}", file.display(), e.line, e.col, e.message))?;
        let prog = parser::parse(&tokens)
            .map_err(|e| format!("{}:{}:{}：{}", file.display(), e.line, e.col, e.message))?;
        let test_names: Vec<String> = prog.top.iter().filter_map(|&id| {
            match prog.get(id) {
                ast::Node::Fn { name, is_test: true, .. } => Some(name.clone()),
                _ => None,
            }
        }).collect();
        if test_names.is_empty() { continue; }
        let bc = daemon::compile_source_with_externs(&src, &bundle.externs)?;
        for name in test_names {
            total += 1;
            let mut vm = Vm::new(Vec::new());
            vm.echo_stdout = false;
            vm.bc_snapshot = Some(bc.clone());
            // 与 main 入口一致：先执行全局初始化 `$init`，再跑测试函数（issue #2）。
            if bc.funcs.iter().any(|f| f.name == "$init") {
                if let Err(e) = vm.call_function(&bc, "$init", Vec::new()) {
                    failed.push(format!("{}::{} — $init failed: {}", file.display(), name, e));
                    println!("  FAIL {}::{}: $init failed: {}", file.display(), name, e);
                    continue;
                }
            }
            match vm.call_function(&bc, &name, Vec::new()) {
                Ok(_) => { passed += 1; println!("  PASS {}::{}", file.display(), name); }
                Err(e) => {
                    failed.push(format!("{}::{} — {}", file.display(), name, e));
                    println!("  FAIL {}::{}: {}", file.display(), name, e);
                }
            }
        }
    }
    println!("\nTests finished: {} passed / {} total", passed, total);
    if !failed.is_empty() {
        return Err(format!("{} test(s) failed:\n{}", failed.len(), failed.join("\n")));
    }
    Ok(())
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut port = 7878u16;
    if let Some(p) = args.iter().position(|x| x == "--port") {
        port = args.get(p + 1).ok_or("--port requires a port number")?.parse()
            .map_err(|_| "invalid port number".to_string())?;
    }
    let d = daemon::Daemon::new();
    d.serve(port)
}

fn cmd_remote(args: &[String]) -> Result<(), String> {
    let file = args.first().ok_or("usage: ruc remote <file.ru> [--port 7878]")?;
    let port = args.iter().position(|x| x == "--port")
        .and_then(|p| args.get(p + 1))
        .and_then(|s| s.parse().ok()).unwrap_or(7878u16);
    let (bytes, hit) = daemon::client_compile(port, Path::new(file))?;
    println!("server returned {} ({} bytes, {})",
        file, bytes.len(), if hit { "cache hit" } else { "compiled and cached" });
    Ok(())
}

fn cmd_bench(args: &[String]) -> Result<(), String> {
    let dir = args.first().ok_or("usage: ruc bench <directory> [--threads 8]")?;
    let threads = args.iter().position(|x| x == "--threads")
        .and_then(|p| args.get(p + 1))
        .and_then(|s| s.parse().ok()).unwrap_or(8);
    let mut files = Vec::new();
    collect_ru_files(Path::new(dir), &mut files)?;
    if files.is_empty() { return Err(format!("no .ru files found in directory `{}`", dir)); }
    let d = daemon::Daemon::new();
    let r1 = d.compile_batch(&files, threads)?;
    let r2 = d.compile_batch(&files, threads)?;
    println!("LPT parallel compilation benchmark ({} .ru files, {} threads)", r1.files, r1.threads);
    println!("  cold start: {} ms ({} cache hits)", r1.elapsed_ms, r1.cache_hits);
    println!("  warm cache: {} ms ({} cache hits)", r2.elapsed_ms, r2.cache_hits);
    let (h, m, v) = d.stats();
    println!("  server stats: {} hits / {} misses / {} VFS files", h, m, v);
    Ok(())
}

fn cmd_new(args: &[String]) -> Result<(), String> {
    let name = args.first().ok_or("usage: ruc new <project-name>")?;
    let dir = PathBuf::from(name);
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create directory: {}", e))?;
    let main = dir.join("main.ru");
    fs::write(&main, format!(r#"// {} —— rulang 工程入口\nuse std::io;\n\n#[needs(io)]\nfn main() {{\n    println("Hello, rulang!");\n    println("1 + 2 = " + str(1 + 2));\n}}\n"#, name)).map_err(|e| format!("failed to write main.ru: {}", e))?;
    fs::write(dir.join("ru.toml"), format!(r#"# {} 的 rulang 工程清单\n[package]\nname = "{}"\nversion = "0.1.0"\nedition = "ru0.1"\nentry = "main.ru"\n"#, name, name)).map_err(|e| format!("failed to write ru.toml: {}", e))?;
    println!("Created {}; run: ruc run {}", main.display(), main.display());
    Ok(())
}

fn cmd_targets(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--json") {
        let host = native::Target::host();
        let mut t = Vec::new();
        for info in native::TARGETS {
            t.push(format!(
                "{{\"name\":\"{}\",\"arch\":\"{}\",\"format\":\"{}\",\"os\":\"{}\"}}",
                info.name, info.arch, info.format, info.os));
        }
        let mut c = Vec::new();
        for l in cpu::LEVELS {
            let feats: Vec<String> = l.features.iter().map(|f| format!("\"{}\"", f)).collect();
            c.push(format!(
                "{{\"name\":\"{}\",\"arch\":\"{}\",\"features\":[{}]}}",
                l.name, l.arch, feats.join(",")));
        }
        println!("{{\"host\":\"{}\",\"targets\":[{}],\"cpu_levels\":[{}]}}",
            host.name(), t.join(","), c.join(","));
        return Ok(());
    }
    let host = native::Target::host();
    println!("native targets (host: {})", host.name());
    println!();
    println!("  {:<22} {:<8} {:<8} {}", "target", "arch", "format", "os");
    for info in native::TARGETS {
        println!("  {:<22} {:<8} {:<8} {}", info.name, info.arch, info.format, info.os);
    }
    println!();
    println!("cpu levels (--cpu):");
    print!("{}", cpu::describe());
    println!();
    println!("std module support (supported / unsupported / compile-error):");
    println!();
    let mut header = format!("  {:<14}", "module");
    for info in native::TARGETS {
        header.push_str(&format!(" {:<13}", info.short));
    }
    println!("{}", header);
    for m in native::STD_MODULES {
        let mut row = format!("  {:<14}", m);
        for info in native::TARGETS {
            row.push_str(&format!(" {:<13}", native::std_support(info.target, m).label()));
        }
        println!("{}", row);
    }
    println!();
    println!("build with: ruc build --native --target <target> <file.ru> [-o out]");
    Ok(())
}

fn cmd_spec(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--json") {
        print!("{}", spec::json());
    } else {
        print!("{}", spec::summary());
    }
    Ok(())
}

fn cmd_doc(args: &[String]) -> Result<(), String> {
    let json = args.iter().any(|x| x == "--json");
    let file = args.iter().find(|a| !a.starts_with("--"))
        .ok_or("usage: ruc doc [--json] <file.ru>")?;
    let src = read_src(file)?;
    let items = doc::collect(&src);
    if json {
        print!("{}", doc::to_json(&items));
    } else {
        let title = Path::new(file).file_name().map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| file.to_string());
        print!("{}", doc::to_markdown(&title, &items));
    }
    Ok(())
}

fn cmd_bindgen(args: &[String]) -> Result<(), String> {
    let mut header = None;
    let mut out_path = None;
    let mut json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("-o requires a path")?.clone());
            }
            "--json" => json = true,
            a if a.starts_with('-') => return Err(format!("unknown bindgen option `{}`", a)),
            a => {
                if header.is_some() { return Err("bindgen accepts one header file".to_string()); }
                header = Some(a.to_string());
            }
        }
        i += 1;
    }
    let header = header.ok_or("usage: ruc bindgen <header.h> [-o out.ru] [--json]")?;
    let text = fs::read_to_string(&header).map_err(|e| format!("failed to read `{}`: {}", header, e))?;
    let generated = if json { bindgen::to_json(&text) } else { bindgen::generate(&text) };
    if let Some(out) = out_path {
        fs::write(&out, generated).map_err(|e| format!("failed to write `{}`: {}", out, e))?;
        println!("generated {}", out);
    } else {
        print!("{}", generated);
    }
    Ok(())
}

fn project_dir(target: &str) -> PathBuf {
    let p = Path::new(target);
    if p.is_dir() {
        p.to_path_buf()
    } else {
        p.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    }
}

fn cmd_ar(args: &[String]) -> Result<(), String> {
    let json = args.iter().any(|a| a == "--json");
    let file = args.iter().find(|a| !a.starts_with("--"))
        .ok_or("usage: ruc ar <file.a> [--json]")?;
    let bytes = fs::read(file).map_err(|e| format!("failed to read `{}`: {}", file, e))?;
    let members = archive::archive_symbols(&bytes)?;
    if json {
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let mut items = Vec::new();
        for (name, size, syms) in &members {
            let mut sym_items = Vec::new();
            for s in syms {
                sym_items.push(format!(
                    "{{\"name\":\"{}\",\"kind\":\"{}\",\"defined\":{}}}",
                    esc(&s.name), s.kind, if s.defined { "true" } else { "false" }
                ));
            }
            items.push(format!(
                "{{\"member\":\"{}\",\"size\":{},\"symbols\":[{}]}}",
                esc(name), size, sym_items.join(",")
            ));
        }
        println!("{{\"archive\":\"{}\",\"members\":[{}]}}", esc(file), items.join(","));
        return Ok(());
    }
    let mut defined = 0usize;
    let mut undefined = 0usize;
    for (name, size, syms) in &members {
        println!("member {} ({} bytes, {} symbols)", name, size, syms.len());
        for s in syms {
            if s.defined { defined += 1; } else { undefined += 1; }
            println!("  {} {} {}", if s.defined { "T" } else { "U" }, s.kind, s.name);
        }
    }
    println!("symbols: {} defined / {} undefined", defined, undefined);
    Ok(())
}

fn cmd_manifest(args: &[String]) -> Result<(), String> {
    let mut path: Option<String> = None;
    let mut json = false;
    let mut lock = false;
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            "--lock" => lock = true,
            x if x.starts_with('-') => return Err(format!("unknown manifest option `{}`", x)),
            x => path = Some(x.to_string()),
        }
    }
    let target = path.unwrap_or_else(|| ".".to_string());
    let manifest_path = manifest::manifest_path(Path::new(&target));
    let root = manifest::load(&manifest_path)?;
    let dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let cfg = manifest::load_config();
    if lock {
        let text = manifest::lock_text(&cfg, &root, dir)?;
        let lock_path = dir.join("ru.lock");
        fs::write(&lock_path, text).map_err(|e| format!("failed to write `{}`: {}", lock_path.display(), e))?;
        println!("wrote {}", lock_path.display());
        return Ok(());
    }
    let packages = manifest::resolve_packages(&cfg, &root, dir, false)?;
    if json {
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let mut deps = Vec::new();
        for (name, dep) in &root.dependencies {
            let value = match dep {
                manifest::DepSource::Registry { version, registry } => {
                    let reg = match registry {
                        Some(r) => format!(",\"registry\":\"{}\"", esc(r)),
                        None => String::new(),
                    };
                    format!("{{\"version\":\"{}\"{}}}", esc(version), reg)
                }
                manifest::DepSource::Path(p) => format!("{{\"path\":\"{}\"}}", esc(p)),
                manifest::DepSource::Git { url, rev } => format!("{{\"git\":\"{}\",\"rev\":\"{}\"}}", esc(url), esc(rev)),
            };
            deps.push(format!("\"{}\":{}", esc(name), value));
        }
        let mut pkgs = Vec::new();
        for p in &packages {
            pkgs.push(format!(
                "{{\"name\":\"{}\",\"version\":\"{}\",\"source\":\"{}\",\"checksum\":\"{}\"}}",
                esc(&p.name), esc(&p.version), esc(&p.source), esc(&p.checksum)
            ));
        }
        println!("{{\"name\":\"{}\",\"version\":\"{}\",\"edition\":\"{}\",\"entry\":\"{}\",\"dependencies\":{{{}}},\"packages\":[{}]}}",
            esc(&root.name), esc(&root.version), esc(&root.edition), esc(&root.entry), deps.join(","), pkgs.join(","));
        return Ok(());
    }
    println!("name = {}", root.name);
    println!("version = {}", root.version);
    if !root.edition.is_empty() { println!("edition = {}", root.edition); }
    if !root.entry.is_empty() { println!("entry = {}", root.entry); }
    for (name, dep) in &root.dependencies {
        match dep {
            manifest::DepSource::Registry { version, registry } => {
                let reg = registry.as_deref().unwrap_or("default");
                println!("dependency {} = version {} (registry {})", name, version, reg);
            }
            manifest::DepSource::Path(p) => println!("dependency {} = path {}", name, p),
            manifest::DepSource::Git { url, rev } => println!("dependency {} = git {} rev {}", name, url, rev),
        }
    }
    for p in &packages {
        println!("package {} {} [{}]", p.name, p.version, p.source);
    }
    Ok(())
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let mut email = String::new();
    let mut out: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--email" | "-e" => {
                i += 1;
                email = args.get(i).cloned().ok_or("--email needs a value")?;
            }
            "--out" | "-o" => {
                i += 1;
                out = Some(args.get(i).cloned().ok_or("--out needs a value")?);
            }
            x => return Err(format!("unknown keygen option `{}`", x)),
        }
        i += 1;
    }
    if email.is_empty() {
        return Err("keygen requires --email <address>".to_string());
    }
    let seed = random_seed()?;
    let pk = ed25519::public_key(&seed);
    let path = out.unwrap_or_else(|| manifest::ruc_home().join("keys").join(format!("{}.key", email)).display().to_string());
    if let Some(parent) = Path::new(&path).parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let text = format!("email = \"{}\"\nseed = \"{}\"\n", email, ed25519::hex(&seed));
    fs::write(&path, text).map_err(|e| format!("failed to write `{}`: {}", path, e))?;
    println!("key {}", path);
    println!("email {}", email);
    println!("public_key {}", ed25519::hex(&pk));
    Ok(())
}

fn random_seed() -> Result<[u8; 32], String> {
    use std::io::Read;
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let mut buf = [0u8; 32];
        f.read_exact(&mut buf).map_err(|e| e.to_string())?;
        return Ok(buf);
    }
    // 无 /dev/urandom（Windows）时退化为时间 + 进程号哈希；仅用于本地开发密钥。
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut material = Vec::new();
    material.extend_from_slice(&nanos.to_le_bytes());
    material.extend_from_slice(&std::process::id().to_le_bytes());
    Ok(ed25519::sha256(&material))
}

fn cmd_update(args: &[String]) -> Result<(), String> {
    let json = args.iter().any(|a| a == "--json");
    let rest: Vec<String> = args.iter().filter(|a| *a != "--json").cloned().collect();
    let dir = rest.first().cloned().unwrap_or_else(|| ".".to_string());
    let dir_path = Path::new(&dir);
    let manifest_path = dir_path.join("ru.toml");
    let root = manifest::load(&manifest_path)?;
    let cfg = manifest::load_config();
    let lock = manifest::lock_text(&cfg, &root, dir_path)?;
    let lock_path = dir_path.join("ru.lock");
    fs::write(&lock_path, &lock).map_err(|e| format!("failed to write `{}`: {}", lock_path.display(), e))?;
    if json {
        println!("{{\"updated\":{}}}", crate::ir_dump::json_escape(&lock_path.display().to_string()));
    } else {
        println!("updated {}", lock_path.display());
    }
    Ok(())
}

fn parse_key_file(path: &Path) -> Result<(String, [u8; 32]), String> {
    let text = fs::read_to_string(path).map_err(|e| format!("failed to read `{}`: {}", path.display(), e))?;
    let mut email = String::new();
    let mut seed = [0u8; 32];
    let mut has_seed = false;
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("email") {
            email = v.trim().trim_start_matches('=').trim().trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("seed") {
            let hex = v.trim().trim_start_matches('=').trim().trim_matches('"');
            let bytes = ed25519::unhex(hex).ok_or("invalid seed hex")?;
            if bytes.len() != 32 {
                return Err("seed must be 32 bytes".to_string());
            }
            seed.copy_from_slice(&bytes);
            has_seed = true;
        }
    }
    if !has_seed {
        return Err(format!("`{}` has no seed", path.display()));
    }
    Ok((email, seed))
}

fn read_sign_files(paths: &[String]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut files = Vec::new();
    for p in paths {
        let path = Path::new(p);
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or(p.as_str()).to_string();
        let data = fs::read(path).map_err(|e| format!("failed to read `{}`: {}", p, e))?;
        files.push((name, data));
    }
    Ok(files)
}

/// `ruc sign <file>... --key <keyfile> [-o out.sig]`：对契约与产物一起签名（P6-8）。
fn cmd_sign(args: &[String]) -> Result<(), String> {
    let mut paths: Vec<String> = Vec::new();
    let mut key: Option<String> = None;
    let mut out: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key" | "-k" => {
                i += 1;
                key = Some(args.get(i).cloned().ok_or("--key needs a value")?);
            }
            "-o" | "--output" => {
                i += 1;
                out = Some(args.get(i).cloned().ok_or("-o needs a value")?);
            }
            x if x.starts_with('-') => return Err(format!("unknown sign option `{}`", x)),
            x => paths.push(x.to_string()),
        }
        i += 1;
    }
    if paths.is_empty() {
        return Err("usage: ruc sign <file>... --key <keyfile> [-o out.sig]".to_string());
    }
    let key = key.ok_or("sign requires --key <keyfile>")?;
    let (_email, seed) = parse_key_file(Path::new(&key))?;
    let files = read_sign_files(&paths)?;
    let text = signature::sign_files(&seed, &files);
    let out_path = out.unwrap_or_else(|| format!("{}.sig", paths[0]));
    fs::write(&out_path, text.as_bytes()).map_err(|e| format!("failed to write `{}`: {}", out_path, e))?;
    println!("signed {} file(s) -> {}", files.len(), out_path);
    Ok(())
}

/// `ruc verify <file>... --sig <sigfile> [--pub <hex>]`：离线验签（P6-8）。
fn cmd_verify(args: &[String]) -> Result<(), String> {
    let mut paths: Vec<String> = Vec::new();
    let mut sig_path: Option<String> = None;
    let mut expected_pub: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sig" | "-s" => {
                i += 1;
                sig_path = Some(args.get(i).cloned().ok_or("--sig needs a value")?);
            }
            "--pub" => {
                i += 1;
                expected_pub = Some(args.get(i).cloned().ok_or("--pub needs a value")?);
            }
            x if x.starts_with('-') => return Err(format!("unknown verify option `{}`", x)),
            x => paths.push(x.to_string()),
        }
        i += 1;
    }
    if paths.is_empty() {
        return Err("usage: ruc verify <file>... --sig <sigfile> [--pub <hex>]".to_string());
    }
    let sig_path = sig_path.ok_or("verify requires --sig <sigfile>")?;
    let sig_text = fs::read_to_string(&sig_path)
        .map_err(|e| format!("failed to read `{}`: {}", sig_path, e))?;
    let files = read_sign_files(&paths)?;
    let pk = signature::verify_files(&sig_text, &files)?;
    if let Some(expected) = &expected_pub {
        if !pk.eq_ignore_ascii_case(expected) {
            return Err(format!("signature public key `{}` does not match expected `{}`", pk, expected));
        }
    }
    println!("ok {} ({} file(s) verified)", pk, files.len());
    Ok(())
}

fn cmd_publish(args: &[String]) -> Result<(), String> {
    let mut dir: Option<String> = None;
    let mut registry: Option<String> = None;
    let mut key: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--registry" => {
                i += 1;
                registry = Some(args.get(i).cloned().ok_or("--registry needs a value")?);
            }
            "--key" => {
                i += 1;
                key = Some(args.get(i).cloned().ok_or("--key needs a value")?);
            }
            x if x.starts_with('-') => return Err(format!("unknown publish option `{}`", x)),
            x => dir = Some(x.to_string()),
        }
        i += 1;
    }
    let dir = dir.unwrap_or_else(|| ".".to_string());
    let registry = registry.ok_or("publish requires --registry <directory>")?;
    let key = key.ok_or("publish requires --key <keyfile>")?;
    let manifest_path = Path::new(&dir).join("ru.toml");
    let m = manifest::load(&manifest_path)?;
    let checksum = manifest::content_checksum(Path::new(&dir))?;
    let mut deps = Vec::new();
    for (name, src) in &m.dependencies {
        if let manifest::DepSource::Registry { version, .. } = src {
            deps.push((name.clone(), version.clone()));
        }
    }
    let (email, seed) = parse_key_file(Path::new(&key))?;
    let pk = ed25519::public_key(&seed);
    let digest = ed25519::unhex(&checksum).ok_or("invalid checksum")?;
    let sig = ed25519::sign(&seed, &digest);
    let reg_dir = Path::new(&registry);
    let store_dest = reg_dir.join("store").join(&checksum);
    if !store_dest.exists() {
        fs::create_dir_all(&store_dest).map_err(|e| e.to_string())?;
        for entry in fs::read_dir(&dir).map_err(|e| e.to_string())?.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == ".git" || name == "target" || name == ".ruc" || name == "ru.lock" {
                continue;
            }
            let src = entry.path();
            let dst = store_dest.join(&name);
            if src.is_dir() {
                copy_dir_all(&src, &dst)?;
            } else {
                fs::copy(&src, &dst).map_err(|e| e.to_string())?;
            }
        }
    }
    let mut entries = manifest::read_index(reg_dir, &m.name).unwrap_or_default();
    entries.retain(|e| e.version != m.version);
    entries.push(manifest::IndexEntry {
        version: m.version.clone(),
        sha256: checksum.clone(),
        yanked: false,
        email,
        pubkey: ed25519::hex(&pk),
        sig: ed25519::hex(&sig),
        deps,
    });
    manifest::write_index(reg_dir, &m.name, &entries)?;
    println!("published {} {} sha256:{}", m.name, m.version, checksum);
    Ok(())
}

fn copy_dir_all(from: &Path, to: &Path) -> Result<(), String> {
    fs::create_dir_all(to).map_err(|e| e.to_string())?;
    for entry in fs::read_dir(from).map_err(|e| e.to_string())?.flatten() {
        let p = entry.path();
        let dst = to.join(entry.file_name());
        if p.is_dir() {
            copy_dir_all(&p, &dst)?;
        } else {
            fs::copy(&p, &dst).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn cmd_yank(args: &[String]) -> Result<(), String> {
    let mut spec: Option<String> = None;
    let mut registry: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--registry" => {
                i += 1;
                registry = Some(args.get(i).cloned().ok_or("--registry needs a value")?);
            }
            x if x.starts_with('-') => return Err(format!("unknown yank option `{}`", x)),
            x => spec = Some(x.to_string()),
        }
        i += 1;
    }
    let spec = spec.ok_or("yank requires <name>@<version>")?;
    let registry = registry.ok_or("yank requires --registry <directory>")?;
    let mut it = spec.splitn(2, '@');
    let name = it.next().unwrap_or("");
    let version = it.next().ok_or("expected <name>@<version>")?;
    let reg_dir = Path::new(&registry);
    let mut entries = manifest::read_index(reg_dir, name)?;
    let mut found = false;
    for e in entries.iter_mut() {
        if e.version == version {
            e.yanked = true;
            found = true;
        }
    }
    if !found {
        return Err(format!("`{}` version `{}` not found in registry", name, version));
    }
    manifest::write_index(reg_dir, name, &entries)?;
    println!("yanked {}@{}", name, version);
    Ok(())
}

fn cmd_tree(args: &[String]) -> Result<(), String> {
    let dir = args.first().cloned().unwrap_or_else(|| ".".to_string());
    let manifest_path = Path::new(&dir).join("ru.toml");
    let root = manifest::load(&manifest_path)?;
    let cfg = manifest::load_config();
    let packages = manifest::resolve_packages(&cfg, &root, Path::new(&dir), false)?;
    println!("{} {} [root]", root.name, root.version);
    for p in &packages {
        if p.source == "path:." && p.name == root.name {
            continue;
        }
        println!("  {} {} [{}]", p.name, p.version, p.source);
        if !p.deps.is_empty() {
            println!("    deps: {}", p.deps.join(", "));
        }
    }
    Ok(())
}

fn cmd_why(args: &[String]) -> Result<(), String> {
    let name = args.first().cloned().ok_or("why requires <package>")?;
    let dir = args.get(1).cloned().unwrap_or_else(|| ".".to_string());
    let manifest_path = Path::new(&dir).join("ru.toml");
    let root = manifest::load(&manifest_path)?;
    let cfg = manifest::load_config();
    let packages = manifest::resolve_packages(&cfg, &root, Path::new(&dir), false)?;
    let mut edges: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
    edges.insert(root.name.clone(), root.dependencies.keys().cloned().collect());
    for p in &packages {
        edges.insert(p.name.clone(), p.deps.clone());
    }
    // BFS 找从根到目标的路径
    let mut queue: std::collections::VecDeque<(String, Vec<String>)> = std::collections::VecDeque::new();
    queue.push_back((root.name.clone(), vec![root.name.clone()]));
    let mut visited: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    while let Some((cur, path)) = queue.pop_front() {
        if cur == name {
            println!("{}", path.join(" -> "));
            return Ok(());
        }
        if !visited.insert(cur.clone()) {
            continue;
        }
        if let Some(next) = edges.get(&cur) {
            for n in next {
                let mut p = path.clone();
                p.push(n.clone());
                queue.push_back((n.clone(), p));
            }
        }
    }
    Err(format!("package `{}` is not in the dependency graph", name))
}

fn cmd_fetch(args: &[String]) -> Result<(), String> {
    let json = args.iter().any(|a| a == "--json");
    let rest: Vec<String> = args.iter().filter(|a| *a != "--json").cloned().collect();
    let dir = rest.first().cloned().unwrap_or_else(|| ".".to_string());
    let manifest_path = Path::new(&dir).join("ru.toml");
    let root = manifest::load(&manifest_path)?;
    let cfg = manifest::load_config();
    let packages = manifest::resolve_packages(&cfg, &root, Path::new(&dir), true)?;
    if json {
        println!("{{\"fetched\":{},\"cache_bytes\":{}}}", packages.len(), manifest::cache_size_bytes());
    } else {
        println!("fetched {} packages (cache {} bytes)", packages.len(), manifest::cache_size_bytes());
    }
    Ok(())
}

fn cmd_vendor(args: &[String]) -> Result<(), String> {
    let json = args.iter().any(|a| a == "--json");
    let rest: Vec<String> = args.iter().filter(|a| *a != "--json").cloned().collect();
    let dir = rest.first().cloned().unwrap_or_else(|| ".".to_string());
    let root_dir = Path::new(&dir);
    let manifest_path = root_dir.join("ru.toml");
    let root = manifest::load(&manifest_path)?;
    let cfg = manifest::load_config();
    let packages = manifest::resolve_packages(&cfg, &root, root_dir, true)?;
    let vendor_dir = root_dir.join("vendor");
    let mut count = 0;
    for p in &packages {
        if p.source == "path:." {
            continue;
        }
        let dest = vendor_dir.join(&p.name);
        if let Some(rel) = p.source.strip_prefix("path:") {
            let src = root_dir.join(rel);
            if src.is_dir() {
                copy_dir_all(&src, &dest)?;
                count += 1;
            }
        } else if let Some(sha) = p.checksum.strip_prefix("sha256:") {
            let src = manifest::cache_dir().join(sha);
            if src.is_dir() {
                copy_dir_all(&src, &dest)?;
                count += 1;
            }
        }
    }
    if json {
        println!("{{\"vendored\":{},\"dir\":{}}}", count, crate::ir_dump::json_escape(&vendor_dir.display().to_string()));
    } else {
        println!("vendored {} packages into {}", count, vendor_dir.display());
    }
    Ok(())
}

fn cmd_add(args: &[String]) -> Result<(), String> {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut path: Option<String> = None;
    let mut git: Option<String> = None;
    let mut rev: Option<String> = None;
    let mut registry: Option<String> = None;
    let mut dir: Option<String> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--version" | "-v" => {
                i += 1;
                version = Some(args.get(i).cloned().ok_or("--version needs a value")?);
            }
            "--path" => {
                i += 1;
                path = Some(args.get(i).cloned().ok_or("--path needs a value")?);
            }
            "--git" => {
                i += 1;
                git = Some(args.get(i).cloned().ok_or("--git needs a value")?);
            }
            "--rev" => {
                i += 1;
                rev = Some(args.get(i).cloned().ok_or("--rev needs a value")?);
            }
            "--registry" => {
                i += 1;
                registry = Some(args.get(i).cloned().ok_or("--registry needs a value")?);
            }
            x if x.starts_with('-') => return Err(format!("unknown add option `{}`", x)),
            x => {
                if name.is_none() {
                    name = Some(x.to_string());
                } else {
                    dir = Some(x.to_string());
                }
            }
        }
        i += 1;
    }
    let name = name.ok_or("add requires <name>")?;
    let dir = dir.unwrap_or_else(|| ".".to_string());
    let manifest_path = Path::new(&dir).join("ru.toml");
    let text = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read `{}`: {}", manifest_path.display(), e))?;
    let entry = if let Some(p) = &path {
        format!("{} = {{ path = \"{}\" }}", name, p)
    } else if let Some(g) = &git {
        let r = rev.clone().unwrap_or_else(|| "main".to_string());
        format!("{} = {{ git = \"{}\", rev = \"{}\" }}", name, g, r)
    } else {
        let v = version.clone().unwrap_or_else(|| "*".to_string());
        match &registry {
            Some(r) => format!("{} = {{ version = \"{}\", registry = \"{}\" }}", name, v, r),
            None => format!("{} = \"{}\"", name, v),
        }
    };
    let new_text = set_dependency_line(&text, &name, Some(&entry));
    fs::write(&manifest_path, new_text).map_err(|e| e.to_string())?;
    if json {
        println!("{{\"name\":{}, \"entry\":{}}}",
            crate::ir_dump::json_escape(&name), crate::ir_dump::json_escape(&entry));
    } else {
        println!("added {}", entry);
    }
    let root = manifest::load(&manifest_path)?;
    let cfg = manifest::load_config();
    let lock = manifest::lock_text(&cfg, &root, Path::new(&dir))?;
    fs::write(Path::new(&dir).join("ru.lock"), lock).map_err(|e| e.to_string())?;
    Ok(())
}

fn cmd_remove(args: &[String]) -> Result<(), String> {
    let mut json = false;
    let mut rest: Vec<String> = Vec::new();
    for a in args {
        if a == "--json" { json = true; } else { rest.push(a.clone()); }
    }
    let name = rest.first().cloned().ok_or("remove requires <name>")?;
    let dir = rest.get(1).cloned().unwrap_or_else(|| ".".to_string());
    let manifest_path = Path::new(&dir).join("ru.toml");
    let text = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read `{}`: {}", manifest_path.display(), e))?;
    let new_text = set_dependency_line(&text, &name, None);
    fs::write(&manifest_path, new_text).map_err(|e| e.to_string())?;
    if json {
        println!("{{\"name\":{}}}", crate::ir_dump::json_escape(&name));
    } else {
        println!("removed {}", name);
    }
    let root = manifest::load(&manifest_path)?;
    let cfg = manifest::load_config();
    let lock = manifest::lock_text(&cfg, &root, Path::new(&dir))?;
    fs::write(Path::new(&dir).join("ru.lock"), lock).map_err(|e| e.to_string())?;
    Ok(())
}

/// 在 ru.toml 文本里替换/删除 `[dependencies]` 下的某个依赖行。
fn set_dependency_line(text: &str, name: &str, entry: Option<&str>) -> String {
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let mut in_deps = false;
    let mut deps_idx: Option<usize> = None;
    let mut insert_at: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            in_deps = t == "[dependencies]";
            if in_deps {
                deps_idx = Some(i);
            }
            continue;
        }
        if in_deps && t.starts_with(name) && t[name.len()..].trim_start().starts_with('=') {
            insert_at = Some(i);
        }
    }
    match entry {
        Some(e) => {
            if let Some(i) = insert_at {
                lines[i] = e.to_string();
            } else if let Some(i) = deps_idx {
                lines.insert(i + 1, e.to_string());
            } else {
                lines.push(String::new());
                lines.push("[dependencies]".to_string());
                lines.push(e.to_string());
            }
        }
        None => {
            if let Some(i) = insert_at {
                lines.remove(i);
            }
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn cmd_self_host(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--native") {
        return native_self_host();
    }
    // 自举不动点验证由 bootstrap/stage1 提供，见 docs/设计目标.md §7
    let stage1 = PathBuf::from("bootstrap/stage1/main.ru");
    if !stage1.exists() {
        return Err("bootstrap/stage1/main.ru not found; implement the .ru self-compiler first".to_string());
    }
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    let run = |args: &[&str]| -> Result<(), String> {
        let status = process::Command::new(&exe).args(args)
            .status().map_err(|e| format!("execution failed: {}", e))?;
        if !status.success() { return Err(format!("self-host step failed: ruc {:?}", args)); }
        Ok(())
    };
    let run_quiet = |args: &[&str]| -> Result<(), String> {
        let status = process::Command::new(&exe).args(args)
            .stdout(process::Stdio::null())
            .status().map_err(|e| format!("execution failed: {}", e))?;
        if !status.success() { return Err(format!("self-host step failed: ruc {:?}", args)); }
        Ok(())
    };
    println!("=== rulang compiler fixed-point verification ===");
    let src = "bootstrap/stage1/main.ru";
    println!("[1/6] Stage 0 (Rust) compiles Stage 1 (.ru) -> stage1.rubc");
    run(&["build", src, "-o", "stage1.rubc"])?;
    println!("[2/6] Stage 1 compiles and runs a minimal core example");
    run(&["run-bc", "stage1.rubc", "--", "examples/minimal.ru", "stage1_minimal.rubc"])?;
    run(&["run-bc", "stage1_minimal.rubc"])?;
    println!("[3/6] Stage 1 and Stage 0 produce identical bytecode for all examples");
    let mut samples = Vec::new();
    collect_ru_files(Path::new("examples"), &mut samples)?;
    collect_ru_files(Path::new("std"), &mut samples)?;
    collect_ru_files(Path::new("bootstrap/vm"), &mut samples)?;
    collect_ru_files(Path::new("bootstrap/aot_linux_x64"), &mut samples)?;
    collect_ru_files(Path::new("bootstrap/native_x64"), &mut samples)?;
    collect_ru_files(Path::new("bootstrap/native_compiler"), &mut samples)?;
    if samples.is_empty() { return Err("self-host verification found no example or standard library sources".to_string()); }
    samples.sort();
    for path in samples {
        let s = path.to_str().ok_or("self-host verification source path is not UTF-8")?;
        run_quiet(&["build", s, "-o", "stage0_cmp.rubc"])?;
        run_quiet(&["run-bc", "stage1.rubc", "--", s, "stage1_cmp.rubc"])?;
        let a = fs::read("stage0_cmp.rubc").map_err(|e| e.to_string())?;
        let b = fs::read("stage1_cmp.rubc").map_err(|e| e.to_string())?;
        if a != b {
            return Err(format!("Stage 1 and Stage 0 bytecode differ for {}", s));
        }
        println!("  PASS {} ({} bytes)", s, a.len());
    }
    let _ = fs::remove_file("stage0_cmp.rubc");
    let _ = fs::remove_file("stage1_cmp.rubc");
    println!("[4/6] Stage 1 compiles its own source -> stage2.rubc");
    run(&["run-bc", "stage1.rubc", "--", src, "stage2.rubc"])?;
    println!("[5/6] Stage 2 (self-hosted compiler) compiles Stage 1 source -> stage3.rubc");
    run(&["run-bc", "stage2.rubc", "--", src, "stage3.rubc"])?;
    println!("[6/6] compare stage1.rubc / stage2.rubc / stage3.rubc fingerprints");
    let b1 = fs::read("stage1.rubc").map_err(|e| e.to_string())?;
    let b2 = fs::read("stage2.rubc").map_err(|e| e.to_string())?;
    let b3 = fs::read("stage3.rubc").map_err(|e| e.to_string())?;
    println!("  stage1: {} bytes, fingerprint {:016x}", b1.len(), daemon::fingerprint(&b1));
    println!("  stage2: {} bytes, fingerprint {:016x}", b2.len(), daemon::fingerprint(&b2));
    println!("  stage3: {} bytes, fingerprint {:016x}", b3.len(), daemon::fingerprint(&b3));
    if b1 != b2 {
        return Err("Stage 1 and Stage 0 bytecode differ for Stage 1 source (stage1 != stage2)".to_string());
    }
    if b2 != b3 {
        return Err("self-compilation did not reach a byte-for-byte fixed point (stage2 != stage3)".to_string());
    }
    println!("PASS: compiler fixed point reached (stage1 == stage2 == stage3)");
    Ok(())
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn native_self_host() -> Result<(), String> {
    Err("native self-host verification currently supports linux-x86_64 only".to_string())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn native_self_host() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let seed = PathBuf::from("bootstrap/native_seed/linux-x86_64/ruc");
    let src = PathBuf::from("bootstrap/native_compiler/main.ru");
    if !seed.exists() {
        return Err("native seed not found: bootstrap/native_seed/linux-x86_64/ruc".to_string());
    }
    if !src.exists() {
        return Err("native compiler source not found: bootstrap/native_compiler/main.ru".to_string());
    }
    fs::create_dir_all(".ruc").map_err(|e| e.to_string())?;
    let make_exec = |p: &Path| {
        if let Ok(meta) = fs::metadata(p) {
            let mut perm = meta.permissions();
            perm.set_mode(perm.mode() | 0o111);
            let _ = fs::set_permissions(p, perm);
        }
    };
    make_exec(&seed);

    let gen1 = PathBuf::from(".ruc/native_selfhost_gen1");
    let gen2 = PathBuf::from(".ruc/native_selfhost_gen2");
    let sample = PathBuf::from(".ruc/native_selfhost_min");

    println!("=== native compiler fixed-point verification (linux-x86_64) ===");
    println!("[1/3] fixed native seed compiles native_compiler -> gen1");
    let st = process::Command::new(&seed)
        .args(["build", src.to_str().unwrap(), "-o", gen1.to_str().unwrap()])
        .status().map_err(|e| format!("failed to run native seed: {}", e))?;
    if !st.success() { return Err("native seed compilation failed".to_string()); }
    make_exec(&gen1);

    println!("[2/3] gen1 compiles native_compiler -> gen2");
    let st = process::Command::new(&gen1)
        .args(["build", src.to_str().unwrap(), "-o", gen2.to_str().unwrap()])
        .status().map_err(|e| format!("failed to run gen1: {}", e))?;
    if !st.success() { return Err("gen1 self-compilation failed".to_string()); }
    make_exec(&gen2);

    let b0 = fs::read(&seed).map_err(|e| e.to_string())?;
    let b1 = fs::read(&gen1).map_err(|e| e.to_string())?;
    let b2 = fs::read(&gen2).map_err(|e| e.to_string())?;
    println!("  seed: {} bytes, fingerprint {:016x}", b0.len(), daemon::fingerprint(&b0));
    println!("  gen1: {} bytes, fingerprint {:016x}", b1.len(), daemon::fingerprint(&b1));
    println!("  gen2: {} bytes, fingerprint {:016x}", b2.len(), daemon::fingerprint(&b2));
    if b0 != b1 || b1 != b2 {
        return Err("native self-compilation did not reach a byte-for-byte fixed point".to_string());
    }

    println!("[3/3] gen2 compiles and runs examples/minimal.ru");
    let st = process::Command::new(&gen2)
        .args(["build", "examples/minimal.ru", "-o", sample.to_str().unwrap()])
        .status().map_err(|e| format!("failed to run gen2: {}", e))?;
    if !st.success() { return Err("gen2 failed to compile examples/minimal.ru".to_string()); }
    make_exec(&sample);
    let out = process::Command::new(&sample).output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("native sample failed: {}", String::from_utf8_lossy(&out.stderr)));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    if !text.contains("1+...+10 = 55") {
        return Err(format!("unexpected native sample output: {}", text));
    }
    println!("PASS: native seed == gen1 == gen2 and gen2 builds a runnable program");
    let _ = fs::remove_file(&gen1);
    let _ = fs::remove_file(&gen2);
    let _ = fs::remove_file(&sample);
    Ok(())
}
