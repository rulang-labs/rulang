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

mod arm64;
mod ast;
mod bc;
mod codegen;
mod daemon;
mod elf64;
mod ir_dump;
mod mc;
mod lexer;
mod macho;
mod native;
mod native_rt;
mod opcode;
mod pe;
mod target;
mod x64;
mod parser;
mod sema;
mod stdlib;
mod value;
mod vm;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use bc::Bytecode;
use value::Value;
use vm::Vm;

fn usage() {
    println!("ruc —— rulang 自举编译器（.ru）");
    println!("  ruc run <file.ru> [--sandbox] [--allow mod] [--fuel N] [-- args...]  编译并运行");
    println!("  ruc build <file.ru> [-o out.rubc]                   生成字节码");
    println!("  ruc build --native [--target <平台>] <file.ru> [-o out]          生成原生程序（零外部工具链）");
    println!("      平台：windows / linux / linux-aarch64 / windows-aarch64 / macos / macos-x86_64 / macos-aarch64（默认当前主机）");
    println!("  ruc run-bc <file.rubc> [args...]                    运行字节码");
    println!("  ruc check <file.ru>                                 仅做检查");
    println!("  ruc ir <file.ru> [--json] [--symbols]               导出 Token/AST/IR");
    println!("  ruc test <文件或目录>                                运行 #[test] 函数");
    println!("  ruc serve [--port 7878]                             常驻编译服务");
    println!("  ruc remote <file.ru> [--port 7878]                   请求常驻服务编译");
    println!("  ruc bench <目录> [--threads 8]                      LPT 并行编译基准");
    println!("  ruc new <工程名>                                    新建示例工程");
    println!("  ruc self-host                                       验证自编译不动点");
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
        eprintln!("错误：{}", e);
        process::exit(1);
    }
}

fn dispatch(cmd: &str, args: &[String]) -> Result<(), String> {
    match cmd {
        "run" => cmd_run(args),
        "build" => cmd_build(args),
        "run-bc" => cmd_run_bc(args),
        "check" => cmd_check(args),
        "ir" => cmd_ir(args),
        "test" => cmd_test(args),
        "serve" => cmd_serve(args),
        "remote" => cmd_remote(args),
        "bench" => cmd_bench(args),
        "new" => cmd_new(args),
        "self-host" => cmd_self_host(args),
        "-h" | "--help" | "help" => { usage(); Ok(()) }
        _ => Err(format!("未知子命令 `{}`，用 `ruc --help` 查看帮助", cmd)),
    }
}

fn read_src(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("读取源文件 `{}` 失败：{}", path, e))
}

fn compile_file(path: &str) -> Result<Bytecode, String> {
    let src = read_src(path)?;
    daemon::compile_source(&src)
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
                let raw = args.get(i).ok_or("--fuel 缺少步数上限")?;
                let n: u64 = raw.parse().map_err(|_| format!("--fuel 需要非负整数，实际是 `{}`", raw))?;
                if n == 0 { return Err("--fuel 步数上限必须大于 0".to_string()); }
                fuel = Some(n);
            }
            "--allow" => {
                i += 1;
                let spec = args.get(i).ok_or("--allow 缺少模块名")?;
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
                emit = Some(args.get(i).ok_or("--emit 缺少输出路径")?.clone());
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
    let file = file.ok_or("用法：ruc run [--sandbox] [--allow std::fs] [--fuel N] <file.ru> [--emit out.rubc] [-- args...]")?;
    let t0 = Instant::now();
    let bc = compile_file(&file)?;
    let compile_us = t0.elapsed().as_micros();
    if let Some(out) = emit {
        fs::write(&out, bc.encode()).map_err(|e| format!("写入 `{}` 失败：{}", out, e))?;
    }
    let mut vm = Vm::new(prog_args);
    vm.allowed_caps = caps;
    if let Some(limit) = fuel { vm.set_fuel(limit); }
    let result = vm.run(&bc)?;
    eprintln!("[ruc] 编译 {} 用时 {} μs，字节码 {} B，函数 {} 个",
        file, compile_us, bc.encode().len(), bc.funcs.len());
    if !matches!(result, Value::Unit) {
        // main 的返回值仅用于调试输出，不作为程序输出
        eprintln!("[ruc] 入口返回：{}", result.to_display());
    }
    Ok(())
}

fn cmd_build(args: &[String]) -> Result<(), String> {
    let native = args.iter().any(|x| x == "--native");
    let target_str = args.iter()
        .position(|x| x == "--target")
        .map(|p| args.get(p + 1).map(|s| s.as_str()).ok_or("--target 缺少平台名"))
        .transpose()?;
    let target = match target_str {
        Some(s) => native::Target::parse(s)?,
        None => native::Target::host(),
    };
    let mut rest: Vec<String> = Vec::new();
    let mut skip = false;
    for x in args {
        if skip { skip = false; continue; }
        if x == "--native" { continue; }
        if x == "--target" { skip = true; continue; }
        rest.push(x.clone());
    }
    let file = rest.first().ok_or("用法：ruc build [--native] [--target windows|linux|linux-aarch64|windows-aarch64] <file.ru> [-o out]")?;
    let default_ext = if native { target.default_ext() } else { "rubc" };
    let mut out = Path::new(file).with_extension(default_ext).to_string_lossy().to_string();
    if let Some(p) = rest.iter().position(|x| x == "-o" || x == "--output") {
        out = rest.get(p + 1).ok_or("-o 缺少路径")?.clone();
    }
    let t0 = Instant::now();
    let bc = compile_file(file)?;
    let bytes = if native {
        native::compile_target(&bc, target)?
    } else {
        bc.encode()
    };
    fs::write(&out, &bytes).map_err(|e| format!("写入 `{}` 失败：{}", out, e))?;
    println!("已生成 {}（{} 字节，{} 个函数，{} 条 16B 指令，耗时 {} μs）{}",
        out, bytes.len(), bc.funcs.len(),
        bc.funcs.iter().map(|f| f.code.len()).sum::<usize>(),
        t0.elapsed().as_micros(),
        if native { format!(" [{}]", target.name()) } else { String::new() });
    Ok(())
}

fn cmd_run_bc(args: &[String]) -> Result<(), String> {
    let (caps, fuel, args) = extract_sandbox(args)?;
    let sep = args.iter().position(|x| x == "--").unwrap_or(args.len());
    let file = args.first().ok_or("用法：ruc run-bc [--sandbox] [--fuel N] <file.rubc> [-- args...]")?;
    let bytes = fs::read(file).map_err(|e| format!("读取 `{}` 失败：{}", file, e))?;
    let bc = Bytecode::decode(&bytes)?;
    let prog_args = if sep < args.len() { &args[sep + 1..] } else { &args[1..] };
    let mut vm = Vm::new(prog_args.to_vec());
    vm.allowed_caps = caps;
    if let Some(limit) = fuel { vm.set_fuel(limit); }
    vm.run(&bc)?;
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let file = args.first().ok_or("用法：ruc check <file.ru>")?;
    let t0 = Instant::now();
    let src = read_src(file)?;
    let tokens = lexer::lex(&src).map_err(|e| format!("第 {} 行第 {} 列：词法错误：{}", e.line, e.col, e.message))?;
    let prog = parser::parse(&tokens).map_err(|e| format!("第 {} 行第 {} 列：语法错误：{}", e.line, e.col, e.message))?;
    let diags = sema::check(&prog, &stdlib::builtin_arities());
    if !diags.is_empty() {
        return Err(diags.iter().map(|d| format!("第 {} 行第 {} 列：{}", d.line, d.col, d.message))
            .collect::<Vec<_>>().join("\n"));
    }
    println!("检查通过：{}（{} 个 Token，{} 个顶层节点，{} μs）",
        file, tokens.len(), prog.top.len(), t0.elapsed().as_micros());
    Ok(())
}

fn cmd_ir(args: &[String]) -> Result<(), String> {
    let file = args.first().ok_or("用法：ruc ir <file.ru> [--json] [--symbols]")?;
    let json = args.iter().any(|x| x == "--json");
    let symbols = args.iter().any(|x| x == "--symbols");
    let src = read_src(file)?;
    let tokens = lexer::lex(&src).map_err(|e| format!("第 {} 行第 {} 列：{}", e.line, e.col, e.message))?;
    let prog = parser::parse(&tokens).map_err(|e| format!("第 {} 行第 {} 列：{}", e.line, e.col, e.message))?;
    let diags = sema::check(&prog, &stdlib::builtin_arities());
    if !diags.is_empty() {
        return Err(diags.iter().map(|d| format!("第 {} 行第 {} 列：{}", d.line, d.col, d.message))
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
    let entries = fs::read_dir(path).map_err(|e| format!("读取目录 `{}` 失败：{}", path.display(), e))?;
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
    let target = args.first().map(|s| s.as_str()).unwrap_or("examples");
    let mut files = Vec::new();
    collect_ru_files(Path::new(target), &mut files)?;
    files.sort();
    let mut passed = 0usize;
    let mut failed = Vec::new();
    let mut total = 0usize;
    for file in &files {
        let path = file.to_string_lossy();
        let src = read_src(&path)?;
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
        let bc = compile_file(&path)?;
        for name in test_names {
            total += 1;
            let mut vm = Vm::new(Vec::new());
            vm.echo_stdout = false;
            match vm.call_function(&bc, &name, Vec::new()) {
                Ok(_) => { passed += 1; println!("  ✓ {}::{}", file.display(), name); }
                Err(e) => {
                    failed.push(format!("{}::{} — {}", file.display(), name, e));
                    println!("  ✗ {}::{} — {}", file.display(), name, e);
                }
            }
        }
    }
    println!("\n测试结束：{} 通过 / {} 总计", passed, total);
    if !failed.is_empty() {
        return Err(format!("{} 个测试失败：\n{}", failed.len(), failed.join("\n")));
    }
    Ok(())
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut port = 7878u16;
    if let Some(p) = args.iter().position(|x| x == "--port") {
        port = args.get(p + 1).ok_or("--port 缺少端口号")?.parse()
            .map_err(|_| "端口号非法".to_string())?;
    }
    let d = daemon::Daemon::new();
    d.serve(port)
}

fn cmd_remote(args: &[String]) -> Result<(), String> {
    let file = args.first().ok_or("用法：ruc remote <file.ru> [--port 7878]")?;
    let port = args.iter().position(|x| x == "--port")
        .and_then(|p| args.get(p + 1))
        .and_then(|s| s.parse().ok()).unwrap_or(7878u16);
    let (bytes, hit) = daemon::client_compile(port, Path::new(file))?;
    println!("常驻服务返回 {}（{} 字节，{}）",
        file, bytes.len(), if hit { "缓存命中" } else { "新编译并缓存" });
    Ok(())
}

fn cmd_bench(args: &[String]) -> Result<(), String> {
    let dir = args.first().ok_or("用法：ruc bench <目录> [--threads 8]")?;
    let threads = args.iter().position(|x| x == "--threads")
        .and_then(|p| args.get(p + 1))
        .and_then(|s| s.parse().ok()).unwrap_or(8);
    let mut files = Vec::new();
    collect_ru_files(Path::new(dir), &mut files)?;
    if files.is_empty() { return Err(format!("目录 `{}` 下没有 .ru 文件", dir)); }
    let d = daemon::Daemon::new();
    let r1 = d.compile_batch(&files, threads)?;
    let r2 = d.compile_batch(&files, threads)?;
    println!("LPT 并行编译基准（{} 个 .ru 文件，{} 线程）", r1.files, r1.threads);
    println!("  冷启动：{} ms（缓存命中 {}）", r1.elapsed_ms, r1.cache_hits);
    println!("  热缓存：{} ms（缓存命中 {}）", r2.elapsed_ms, r2.cache_hits);
    let (h, m, v) = d.stats();
    println!("  服务统计：命中 {} / 未命中 {} / VFS 文件 {}", h, m, v);
    Ok(())
}

fn cmd_new(args: &[String]) -> Result<(), String> {
    let name = args.first().ok_or("用法：ruc new <工程名>")?;
    let dir = PathBuf::from(name);
    fs::create_dir_all(&dir).map_err(|e| format!("创建目录失败：{}", e))?;
    let main = dir.join("main.ru");
    fs::write(&main, format!(r#"// {} —— rulang 工程入口
use std::io;

fn main() {{
    needs {{ std::io }}
    println("你好，rulang！");
    println("1 + 2 = " + str(1 + 2));
}}
"#, name)).map_err(|e| format!("写入 main.ru 失败：{}", e))?;
    fs::write(dir.join("ru.toml"), format!(r#"# {} 的 rulang 工程清单
[package]
name = "{}"
version = "0.1.0"
edition = "ru0.1"
entry = "main.ru"
"#, name, name)).map_err(|e| format!("写入 ru.toml 失败：{}", e))?;
    println!("已创建 {}，运行：ruc run {}", main.display(), main.display());
    Ok(())
}

fn cmd_self_host(_args: &[String]) -> Result<(), String> {
    // 自举不动点验证由 bootstrap/stage1 提供，见 docs/设计目标.md §7
    let stage1 = PathBuf::from("bootstrap/stage1/main.ru");
    if !stage1.exists() {
        return Err("尚未找到 bootstrap/stage1/main.ru，请先实现 .ru 自编译器".to_string());
    }
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    let run = |args: &[&str]| -> Result<(), String> {
        let status = process::Command::new(&exe).args(args)
            .status().map_err(|e| format!("执行失败：{}", e))?;
        if !status.success() { return Err(format!("自举步骤失败：ruc {:?}", args)); }
        Ok(())
    };
    let run_quiet = |args: &[&str]| -> Result<(), String> {
        let status = process::Command::new(&exe).args(args)
            .stdout(process::Stdio::null())
            .status().map_err(|e| format!("执行失败：{}", e))?;
        if !status.success() { return Err(format!("自举步骤失败：ruc {:?}", args)); }
        Ok(())
    };
    println!("=== rulang 自编译不动点验证 ===");
    let src = "bootstrap/stage1/main.ru";
    println!("[1/6] Stage0(Rust) 编译 Stage1(.ru) → stage1.rubc");
    run(&["build", src, "-o", "stage1.rubc"])?;
    println!("[2/6] Stage1 编译最小核心子集示例并运行");
    run(&["run-bc", "stage1.rubc", "--", "examples/minimal.ru", "stage1_minimal.rubc"])?;
    run(&["run-bc", "stage1_minimal.rubc"])?;
    println!("[3/6] Stage1 与 Stage0 对全部示例逐字节一致");
    let samples = [
        "examples/minimal.ru", "examples/hello.ru", "examples/algo.ru",
        "examples/stdlib_tour.ru", "examples/tests.ru", "examples/concurrency.ru",
        "examples/channels.ru", "examples/native_bench.ru", "std/collections.ru",
    ];
    for s in samples {
        run_quiet(&["build", s, "-o", "stage0_cmp.rubc"])?;
        run_quiet(&["run-bc", "stage1.rubc", "--", s, "stage1_cmp.rubc"])?;
        let a = fs::read("stage0_cmp.rubc").map_err(|e| e.to_string())?;
        let b = fs::read("stage1_cmp.rubc").map_err(|e| e.to_string())?;
        if a != b {
            return Err(format!("Stage1 与 Stage0 对 {} 的字节码不一致", s));
        }
        println!("  ✓ {}（{} 字节）", s, a.len());
    }
    let _ = fs::remove_file("stage0_cmp.rubc");
    let _ = fs::remove_file("stage1_cmp.rubc");
    println!("[4/6] Stage1 编译自身源码 → stage2.rubc");
    run(&["run-bc", "stage1.rubc", "--", src, "stage2.rubc"])?;
    println!("[5/6] Stage2（自托管编译器）编译 Stage1 源码 → stage3.rubc");
    run(&["run-bc", "stage2.rubc", "--", src, "stage3.rubc"])?;
    println!("[6/6] 比对 stage1.rubc / stage2.rubc / stage3.rubc 的内容指纹");
    let b1 = fs::read("stage1.rubc").map_err(|e| e.to_string())?;
    let b2 = fs::read("stage2.rubc").map_err(|e| e.to_string())?;
    let b3 = fs::read("stage3.rubc").map_err(|e| e.to_string())?;
    println!("  stage1: {} 字节，指纹 {:016x}", b1.len(), daemon::fingerprint(&b1));
    println!("  stage2: {} 字节，指纹 {:016x}", b2.len(), daemon::fingerprint(&b2));
    println!("  stage3: {} 字节，指纹 {:016x}", b3.len(), daemon::fingerprint(&b3));
    if b1 != b2 {
        return Err("Stage1 与 Stage0 对 Stage1 源码的字节码不一致（stage1 != stage2）".to_string());
    }
    if b2 != b3 {
        return Err("自编译未达到逐字节不动点（stage2 != stage3）".to_string());
    }
    println!("✓ 自编译不动点成立：stage1 == stage2 == stage3");
    Ok(())
}
