//! rulang 端到端集成测试（零外部依赖）
//! 覆盖：中文词法、中文诊断、16B IR 确定性、VM 安全检查、标准库、
//! 能力沙箱、daemon 缓存、Windows PE64 / Linux ELF64 原生 AOT 与自编译不动点。
#![allow(non_snake_case)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_ruc")
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn run_cli(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(bin()).current_dir(root()).args(args).output()
        .expect("无法启动 ruc");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn temp_file(name: &str, src: &str) -> PathBuf {
    let p = root().join(".ruc").join("test").join(name);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, src).unwrap();
    p
}

#[cfg(unix)]
fn make_executable(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(not(unix))]
fn make_executable(_path: &std::path::Path) {}

#[test]
fn 中文词法与嵌套块注释() {
    let src = r#"
// 中文行注释：你好 rulang
/* 外层 /* 内层嵌套 */ 结束 */
fn 计算(数值: int) -> int {
    let 中文变量 = 数值 + 1; // 行尾注释
    return 中文变量;
}
"#;
    let (ok, _, err) = run_cli(&["check", temp_file("lex.ru", src).to_str().unwrap()]);
    assert!(ok, "检查应通过：{}", err);
}

#[test]
fn 编译器诊断使用英文消息() {
    let src = "fn main() { let x: int = \"文字\"; }";
    let (ok, _, err) = run_cli(&["check", temp_file("bad_type.ru", src).to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("line 1, column 13: semantic:"), "diagnostic should include location and category: {}", err);
    assert!(err.contains("semantic: variable `x` is annotated as `int`"), "diagnostic should explain the issue: {}", err);

    let src2 = "fn main() { println(未知变量); }";
    let (ok, _, err) = run_cli(&["check", temp_file("bad_var.ru", src2).to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("semantic: undefined variable `未知变量`"), "{}", err);

    let src3 = "fn main() { let x: u8 = 300; }";
    let (ok, _, err) = run_cli(&["check", temp_file("bad_width.ru", src3).to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("semantic: integer literal 300 does not fit in `u8`"), "{}", err);

    let src4 = "fn main() { println(str(u8(200))); }";
    let (ok, out, err) = run_cli(&["run", temp_file("width_convert_ok.ru", src4).to_str().unwrap()]);
    assert!(ok, "{}", err);
    assert!(out.contains("200"), "{}", out);

    let src5 = "fn main() { println(str(u8(300))); }";
    let (ok, _, err) = run_cli(&["run", temp_file("width_convert_bad.ru", src5).to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("outside range 0..=255"), "{}", err);

    let src6 = "fn main() { let x: u8 = 200 + 100; }";
    let (ok, _, err) = run_cli(&["check", temp_file("width_const_expr.ru", src6).to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("integer literal 300 does not fit in `u8`"), "{}", err);

    let src7 = "fn main() { let xs: [u8; 3] = [1, 2]; }";
    let (ok, _, err) = run_cli(&["check", temp_file("array_len_bad.ru", src7).to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("array type expects 3 elements, got 2"), "{}", err);
}

#[test]
fn 字节码确定性与定长指令() {
    let p = temp_file("determinism.ru", "fn f(x: int) -> int { return x * 2 + 1; }\n#[needs(fs)]\nfn main() { println(str(f(20))); }");
    let a = p.with_extension("a.rubc");
    let b = p.with_extension("b.rubc");
    assert!(run_cli(&["build", p.to_str().unwrap(), "-o", a.to_str().unwrap()]).0);
    assert!(run_cli(&["build", p.to_str().unwrap(), "-o", b.to_str().unwrap()]).0);
    let ba = fs::read(&a).unwrap();
    let bb = fs::read(&b).unwrap();
    assert_eq!(ba, bb, "同一源码必须产出逐字节一致的字节码");
    assert_eq!(&ba[..8], b"RUBC0001");
}

#[test]
fn 默认安全检查整数溢出与越界() {
    let p = temp_file("overflow.ru", "fn main() { let x = 9223372036854775807 + 1; }");
    let (ok, _, err) = run_cli(&["run", p.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("integer addition overflow"), "{}", err);

    let p = temp_file("oob.ru", "fn main() { let xs = [1, 2]; println(str(get(xs, 9))); }");
    let (ok, _, err) = run_cli(&["run", p.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("out of bounds"), "{}", err);

    let p = temp_file("div0.ru", "fn main() { let x = 10 / 0; }");
    let (ok, _, err) = run_cli(&["run", p.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("division by zero"), "{}", err);
}

#[test]
fn 标准库开箱即用() {
    let p = temp_file("stdlib.ru", r#"
use std::hash;
use std::encoding;
use std::json;
use std::assert;
use std::rand;

#[needs(hash, encoding, json, assert, rand)]
fn main() {
    let j = json::parse("{\"a\":1,\"b\":[2,3]}");
    assert::eq(json::stringify(j), "{\"a\":1,\"b\":[2,3]}");
    let emoji = json::parse("\"\\ud83d\\ude00\"");
    assert::eq(emoji, "😀");
    assert::eq(json::stringify(emoji), "\"😀\"");
    assert::eq(hash::sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert::eq(encoding::base64_encode("ru"), "cnU=");
    let r = rand::int(10, 20);
    assert::that(r >= 10 && r < 20);
}
"#);
    let (ok, _, err) = run_cli(&["run", p.to_str().unwrap()]);
    assert!(ok, "标准库测试应通过：{}", err);

    let p = temp_file("json_bad_surrogate.ru", r#"
use std::json;
#[needs(json, rand)]#[needs(json)]
fn main() {
    json::parse("\"\\ud83dX\"");
}
"#);
    let (ok, _, err) = run_cli(&["run", p.to_str().unwrap()]);
    assert!(!ok, "孤立 JSON 高代理项必须报错");
    assert!(err.contains("high surrogate"), "{}", err);
}

#[test]
fn 能力沙箱与声明检查() {
    let p = temp_file("sandbox.ru", r#"
use std::rand;
#[needs(rand)]
fn main() {
    println(str(rand::int(1, 10)));
}
"#);
    let (ok, _, err) = run_cli(&["run", "--sandbox", p.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("sandbox did not grant `std::rand`"), "{}", err);

    let (ok, _, err) = run_cli(&["run", "--sandbox", "--allow", "std::rand", p.to_str().unwrap()]);
    assert!(ok, "显式授权后应通过：{}", err);

    // 声明缺失时也应被拦截（模拟未声明 needs 的程序）
    let p2 = temp_file("sandbox_no_needs.ru", "use std::rand;\nfn main() { println(str(rand::int(1, 10))); }");
    let (ok, _, err) = run_cli(&["run", "--sandbox", "--allow", "std::rand", p2.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("requires capability") || err.contains("in needs"), "{}", err);
}

#[test]
fn 执行步数预算限制死循环与计算放大() {
    // 死循环在预算耗尽时必须报中文错误并终止
    let p = temp_file("fuel_loop.ru", "#[needs(task)]
fn main() { while true { } }");
    let (ok, _, err) = run_cli(&["run", "--sandbox", "--fuel", "10000", p.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("execution fuel exhausted (limit 10000 steps)"), "{}", err);

    // 预算足够时正常完成
    let p2 = temp_file("fuel_ok.ru", "#[needs(task)]
fn main() { println(\"预算内完成\"); }");
    let (ok, out, err) = run_cli(&["run", "--sandbox", "--fuel", "100000", p2.to_str().unwrap()]);
    assert!(ok, "{}", err);
    assert!(out.contains("预算内完成"), "{}", out);

    // 递归死循环同样受限
    let p3 = temp_file("fuel_rec.ru", "fn 递归(n: int) -> int { return 递归(n + 1); }\n#[needs(task)]\nfn main() { 递归(0); }");
    let (ok, _, err) = run_cli(&["run", "--sandbox", "--fuel", "5000", p3.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("execution fuel exhausted"), "{}", err);

    // 子任务继承同一预算上限
    let p4 = temp_file("fuel_task.ru", r#"
use std::task;
fn 死循环() -> int { while true { } return 0; }
#[needs(task)]
fn main() {
    let t = task::spawn("死循环", []);
    println(str(task::join(t)));
}
"#);
    let (ok, _, err) = run_cli(&["run", "--sandbox", "--allow", "std::task", "--fuel", "20000", p4.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("execution fuel exhausted"), "{}", err);

    // 非法参数给出中文诊断
    let (ok, _, err) = run_cli(&["run", "--fuel", "abc", p2.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("--fuel expects a non-negative integer"), "{}", err);
    let (ok, _, err) = run_cli(&["run", "--fuel", "0", p2.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("must be greater than 0"), "{}", err);
}

#[test]
fn 消息通道值快照与跨任务通信() {
    let p = temp_file("channels.ru", r#"
use std::task;
use std::assert;
use std::io;

/// 发送列表后继续修改原列表：已发送内容必须是快照
#[needs(task)]
fn 生产者(ch: int, 前缀: str) -> int {
    let xs = [1, 2, 3];
    task::send(ch, clone(xs));
    push(xs, 4);
    task::send(ch, 前缀 + "完成");
    return 7;
}

#[needs(task)]
fn 加法生产者(ch: int, 基数: int) -> int {
    task::send(ch, 基数 * 10);
    return 0;
}

#[needs(task, io, assert)]
fn main() {
    let ch = task::chan();
    let t = task::spawn("生产者", [ch, "甲"]);
    let xs = task::recv(ch);
    assert::eq(xs, [1, 2, 3]);
    let s = task::recv(ch);
    assert::eq(s, "甲完成");
    assert::eq(task::join(t), 7);

    // 多生产者汇聚到同一通道
    let ch2 = task::chan();
    let a = task::spawn("加法生产者", [ch2, 2]);
    let b = task::spawn("加法生产者", [ch2, 3]);
    let x = task::recv(ch2);
    let y = task::recv(ch2);
    task::join(a);
    task::join(b);
    assert::eq(int(x) + int(y), 50);
    println("通道测试通过");
}
"#);
    let (ok, out, err) = run_cli(&["run", p.to_str().unwrap()]);
    assert!(ok, "通道测试应通过：{}", err);
    assert!(out.contains("通道测试通过"), "{}", out);

    // 沙箱下未授权 std::task 时拒绝使用通道
    let p2 = temp_file("channels_sandbox.ru",
        "use std::task;\n#[needs(task)] fn main() { let ch = task::chan(); }");
    let (ok, _, err) = run_cli(&["run", "--sandbox", p2.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("sandbox did not grant `std::task`"), "{}", err);

    // 非法通道号给出中文诊断
    let p3 = temp_file("channels_bad.ru",
        "use std::task;\n#[needs(task)] fn main() { task::send(999, 1); }");
    let (ok, _, err) = run_cli(&["run", p3.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("channel #999 does not exist"), "{}", err);
}

#[test]
fn 守护缓存与并行编译() {
    let dir = root().join("examples");
    let (ok, out, err) = run_cli(&["bench", dir.to_str().unwrap(), "--threads", "4"]);
    assert!(ok, "{}", err);
    assert!(out.contains("warm cache"), "{}", out);
}

#[test]
fn 原生AOT产物确定性与PE头() {
    let src = root().join("examples").join("native_bench.ru");
    let a = root().join(".ruc").join("test").join("a_native.exe");
    let b = root().join(".ruc").join("test").join("b_native.exe");
    fs::create_dir_all(a.parent().unwrap()).unwrap();
    assert!(run_cli(&["build", "--native", "--target", "windows",
        src.to_str().unwrap(), "-o", a.to_str().unwrap()]).0);
    assert!(run_cli(&["build", "--native", "--target", "windows",
        src.to_str().unwrap(), "-o", b.to_str().unwrap()]).0);
    let ba = fs::read(&a).unwrap();
    let bb = fs::read(&b).unwrap();
    assert_eq!(ba, bb, "同一源码必须产出逐字节一致的 PE64");
    assert_eq!(&ba[..2], b"MZ");
    assert_eq!(ba.len() % 512, 0, "PE 文件按 512 字节对齐");
}

#[test]
#[cfg(windows)]
fn 原生AOT与VM输出逐字节一致() {
    let src = root().join("examples").join("native_bench.ru");
    let exe = root().join(".ruc").join("test").join("native_bench_test.exe");
    fs::create_dir_all(exe.parent().unwrap()).unwrap();
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", exe.to_str().unwrap()]).0);
    let vm = Command::new(bin()).current_dir(root())
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    let native = Command::new(&exe).output().unwrap();
    assert!(vm.status.success() && native.status.success());
    assert_eq!(vm.stdout, native.stdout, "原生 AOT 与 VM 输出必须逐字节一致");
}

#[test]
fn 原生AOT_Linux_ELF确定性与头校验() {
    let src = root().join("examples").join("native_bench.ru");
    let a = root().join(".ruc").join("test").join("a_native.elf");
    let b = root().join(".ruc").join("test").join("b_native.elf");
    fs::create_dir_all(a.parent().unwrap()).unwrap();
    assert!(run_cli(&["build", "--native", "--target", "linux",
        src.to_str().unwrap(), "-o", a.to_str().unwrap()]).0);
    assert!(run_cli(&["build", "--native", "--target", "linux",
        src.to_str().unwrap(), "-o", b.to_str().unwrap()]).0);
    let ba = fs::read(&a).unwrap();
    let bb = fs::read(&b).unwrap();
    assert_eq!(ba, bb, "同一源码必须产出逐字节一致的 ELF64");
    assert_eq!(&ba[..4], b"\x7FELF");
    assert_eq!(ba[4], 2, "ELFCLASS64");
    assert_eq!(ba[5], 1, "ELFDATA2LSB");
    assert_eq!(u16::from_le_bytes([ba[16], ba[17]]), 3, "ET_DYN 静态 PIE");
    assert_eq!(u16::from_le_bytes([ba[18], ba[19]]), 62, "EM_X86_64");
    assert_eq!(u64::from_le_bytes(ba[24..32].try_into().unwrap()), 0x1000, "entry");
    assert_eq!(u16::from_le_bytes([ba[56], ba[57]]), 2, "两个 PT_LOAD 段");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生定长数组静态布局与边界检查() {
    let src = temp_file("native_fixed_array.ru", r#"
#[needs(io)]
fn main() {
    let xs: [u8; 3] = [7, 8, 9];
    println(str(len(xs)));
    println(str(xs[1]));
    xs[1] = 42;
    println(str(xs[1]));
}
"#);
    let out = root().join(".ruc").join("test").join("native_fixed_array");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), "3\n8\n42\n");

    let bad = temp_file("native_fixed_array_oob.ru", r#"
fn main() {
    let xs: [u8; 3] = [1, 2, 3];
    println(str(xs[5]));
}
"#);
    let bad_out = root().join(".ruc").join("test").join("native_fixed_array_oob");
    assert!(run_cli(&["build", "--native", bad.to_str().unwrap(), "-o", bad_out.to_str().unwrap()]).0);
    make_executable(&bad_out);
    let native = Command::new(&bad_out).output().unwrap();
    assert!(!native.status.success());
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生AOT_Linux与VM输出逐字节一致() {
    let src = root().join("examples").join("native_bench.ru");
    let out = root().join(".ruc").join("test").join("native_bench_linux");
    fs::create_dir_all(out.parent().unwrap()).unwrap();
    assert!(run_cli(&["build", "--native", "--target", "linux",
        src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let vm = Command::new(bin()).current_dir(root())
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    let native = Command::new(&out).output().unwrap();
    assert!(vm.status.success() && native.status.success(),
        "native status={:?}", native.status);
    assert_eq!(vm.stdout, native.stdout, "Linux 原生 AOT 与 VM 输出必须逐字节一致");
}

#[test]
fn 原生AOT_Linux_AArch64_ELF确定性与头校验() {
    let src = root().join("examples").join("native_bench.ru");
    let a = root().join(".ruc").join("test").join("a_aarch64.elf");
    let b = root().join(".ruc").join("test").join("b_aarch64.elf");
    fs::create_dir_all(a.parent().unwrap()).unwrap();
    for out in [&a, &b] {
        assert!(run_cli(&["build", "--native", "--target", "linux-aarch64",
            src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    }
    let ba = fs::read(&a).unwrap();
    let bb = fs::read(&b).unwrap();
    assert_eq!(ba, bb, "同一源码必须产出逐字节一致的 AArch64 ELF64");
    assert_eq!(&ba[..4], b"\x7FELF");
    assert_eq!(ba[4], 2, "ELFCLASS64");
    assert_eq!(u16::from_le_bytes([ba[16], ba[17]]), 3, "ET_DYN 静态 PIE");
    assert_eq!(u16::from_le_bytes([ba[18], ba[19]]), 183, "EM_AARCH64");
    assert_eq!(u64::from_le_bytes(ba[24..32].try_into().unwrap()), 0x10000, "entry");
    assert_eq!(u64::from_le_bytes(ba[64 + 48..64 + 56].try_into().unwrap()), 0x10000, "p_align 64KB");
}

#[test]
fn 原生AOT_Windows_AArch64_PE确定性与头校验() {
    let src = root().join("examples").join("native_bench.ru");
    let a = root().join(".ruc").join("test").join("a_aarch64.exe");
    let b = root().join(".ruc").join("test").join("b_aarch64.exe");
    fs::create_dir_all(a.parent().unwrap()).unwrap();
    for out in [&a, &b] {
        assert!(run_cli(&["build", "--native", "--target", "windows-aarch64",
            src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    }
    let ba = fs::read(&a).unwrap();
    let bb = fs::read(&b).unwrap();
    assert_eq!(ba, bb, "同一源码必须产出逐字节一致的 ARM64 PE64");
    assert_eq!(&ba[..2], b"MZ");
    assert_eq!(u16::from_le_bytes([ba[0x84], ba[0x85]]), 0xAA64, "IMAGE_FILE_MACHINE_ARM64");
}

#[test]
fn 原生AOT_MachO确定性与头校验() {
    for (target, cpu) in [("macos-aarch64", 0x0100_000Cu32), ("macos-x86_64", 0x0100_0007u32)] {
        let src = root().join("examples").join("native_bench.ru");
        let a = root().join(".ruc").join("test").join(format!("a_{}.macho", target));
        let b = root().join(".ruc").join("test").join(format!("b_{}.macho", target));
        fs::create_dir_all(a.parent().unwrap()).unwrap();
        for out in [&a, &b] {
            assert!(run_cli(&["build", "--native", "--target", target,
                src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
        }
        let ba = fs::read(&a).unwrap();
        let bb = fs::read(&b).unwrap();
        assert_eq!(ba, bb, "同一源码必须产出逐字节一致的 Mach-O");
        assert_eq!(u32::from_le_bytes(ba[0..4].try_into().unwrap()), 0xFEED_FACF, "MH_MAGIC_64");
        assert_eq!(u32::from_le_bytes(ba[4..8].try_into().unwrap()), cpu, "cputype");
        assert_eq!(u32::from_le_bytes(ba[12..16].try_into().unwrap()), 2, "MH_EXECUTE");
        assert_eq!(u32::from_le_bytes(ba[24..28].try_into().unwrap()), 0x0020_0004,
            "MH_PIE | MH_DYLDLINK（arm64 缺 MH_DYLDLINK 会被内核 SIGKILL）");
        assert_eq!(u32::from_le_bytes(ba[16..20].try_into().unwrap()), 8, "ncmds");
        let sizeofcmds = u32::from_le_bytes(ba[20..24].try_into().unwrap()) as usize;
        let cs = 32 + sizeofcmds - 16; // 最后一个 load command 是 LC_CODE_SIGNATURE
        assert_eq!(u32::from_le_bytes(ba[cs..cs + 4].try_into().unwrap()), 0x1D);
        let sig_off = u32::from_le_bytes(ba[cs + 8..cs + 12].try_into().unwrap()) as usize;
        let sig_len = u32::from_le_bytes(ba[cs + 12..cs + 16].try_into().unwrap()) as usize;
        assert_eq!(sig_off + sig_len, ba.len(), "签名 blob 必须位于文件末尾");
        assert_eq!(u32::from_be_bytes(ba[sig_off..sig_off + 4].try_into().unwrap()), 0xFADE_0CC0);
        assert_eq!(u32::from_be_bytes(ba[sig_off + 8..sig_off + 12].try_into().unwrap()), 3, "3 个签名 blob");
        let cd = sig_off + 36;
        assert_eq!(u32::from_be_bytes(ba[cd..cd + 4].try_into().unwrap()), 0xFADE_0C02);
        assert_eq!(u32::from_be_bytes(ba[cd + 8..cd + 12].try_into().unwrap()), 0x0002_0400);
        assert_eq!(u32::from_be_bytes(ba[cd + 20..cd + 24].try_into().unwrap()), 88, "v0x20400 头长 88");
        assert_eq!(u32::from_be_bytes(ba[cd + 24..cd + 28].try_into().unwrap()), 2, "nSpecialSlots");
        assert_eq!(u32::from_be_bytes(ba[cd + 32..cd + 36].try_into().unwrap()) as usize, sig_off, "codeLimit");
        assert_eq!(ba[cd + 37], 2, "SHA-256");
        assert_eq!(ba[cd + 39], 14, "16KB 页");
        assert_eq!(u64::from_be_bytes(ba[cd + 80..cd + 88].try_into().unwrap()), 1, "CS_EXECSEG_MAIN_BINARY");
    }
}

#[test]
#[cfg(target_os = "macos")]
fn 原生AOT_MacOS与VM输出逐字节一致() {
    let src = root().join("examples").join("native_bench.ru");
    let out = root().join(".ruc").join("test").join("native_bench_macos");
    fs::create_dir_all(out.parent().unwrap()).unwrap();
    assert!(run_cli(&["build", "--native", "--target", "macos",
        src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let vm = Command::new(bin()).current_dir(root())
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    let native = Command::new(&out).output().unwrap();
    assert!(vm.status.success() && native.status.success(),
        "native status={:?}, stdout={:?}, stderr={}",
        native.status, String::from_utf8_lossy(&native.stdout),
        String::from_utf8_lossy(&native.stderr));
    assert_eq!(vm.stdout, native.stdout, "macOS 原生 AOT 与 VM 输出必须逐字节一致");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn 原生AOT_Linux_AArch64与VM输出逐字节一致() {
    let src = root().join("examples").join("native_bench.ru");
    let out = root().join(".ruc").join("test").join("native_bench_aarch64");
    fs::create_dir_all(out.parent().unwrap()).unwrap();
    assert!(run_cli(&["build", "--native", "--target", "linux-aarch64",
        src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let vm = Command::new(bin()).current_dir(root())
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    let native = Command::new(&out).output().unwrap();
    assert!(vm.status.success() && native.status.success(),
        "native status={:?}, stdout={:?}, stderr={}",
        native.status, String::from_utf8_lossy(&native.stdout),
        String::from_utf8_lossy(&native.stderr));
    assert_eq!(vm.stdout, native.stdout, "AArch64 原生 AOT 与 VM 输出必须逐字节一致");
}

#[test]
fn 语言规范可机读() {
    let (ok, out, err) = run_cli(&["spec", "--json"]);
    assert!(ok, "ruc spec --json 失败：{}", err);
    for key in ["\"language\": \"rulang\"", "\"edition\"", "\"keywords\"", "\"types\"",
                "\"effects\"", "\"builtins\"", "\"targets\"", "\"host_target\""] {
        assert!(out.contains(key), "spec 缺少字段 {}：{}", key, out);
    }
    assert!(out.contains("\"std::io::println\""), "spec 缺少内建签名：{}", out);
    assert!(out.contains("linux-x86_64"), "spec 缺少目标信息：{}", out);
    assert!(out.contains("\"diagnostics\""), "spec 缺少诊断码表：{}", out);
    assert!(out.contains("\"S010\""), "spec 缺少诊断码：{}", out);

    let (ok, text, err) = run_cli(&["spec"]);
    assert!(ok, "{}", err);
    assert!(text.contains("edition ru0.1"), "{}", text);
}

#[test]
fn 诊断错误码与JSON输出() {
    let bad = temp_file("diag_bad_type.ru", "fn main() { let x: int = \"文字\"; }\n");
    let (ok, out, _) = run_cli(&["check", "--json", bad.to_str().unwrap()]);
    assert!(!ok, "check --json should fail on type error");
    assert!(out.contains("\"code\":\"S010\""), "{}", out);
    assert!(out.contains("\"category\":\"semantic\""), "{}", out);
    assert!(out.contains("\"help\":"), "{}", out);
    assert!(out.contains("\"fix\":"), "{}", out);
    assert!(out.contains("\"line\":1"), "{}", out);
    assert!(out.contains("\"column\":13"), "{}", out);

    let lex = temp_file("diag_bad_lex.ru", "fn main() { let s = \"unterminated; }\n");
    let (ok, out, _) = run_cli(&["check", "--json", lex.to_str().unwrap()]);
    assert!(!ok, "check --json should fail on lexer error");
    assert!(out.contains("\"category\":\"lexer\""), "{}", out);
    assert!(out.contains("\"code\":\"L003\""), "{}", out);

    let parse = temp_file("diag_bad_parse.ru", "fn main() { let x = 1 }\n");
    let (ok, out, _) = run_cli(&["check", "--json", parse.to_str().unwrap()]);
    assert!(!ok, "check --json should fail on parser error");
    assert!(out.contains("\"category\":\"parser\""), "{}", out);
    assert!(out.contains("\"code\":\"P"), "{}", out);

    let good = temp_file("diag_good.ru", "fn main() { }\n");
    let (ok, out, err) = run_cli(&["check", "--json", good.to_str().unwrap()]);
    assert!(ok, "check --json should pass on a valid file: {}", err);
    assert_eq!(out.trim(), "[]");

    let (ok, out, _) = run_cli(&["explain", "S010"]);
    assert!(ok, "explain should find S010: {}", out);
    assert!(out.contains("S010") && out.contains("help:"), "{}", out);
    let (ok, _, _) = run_cli(&["explain", "ZZZ999"]);
    assert!(!ok, "unknown diagnostic code should fail");
}

#[test]
fn 文档注释生成文档() {
    let src = temp_file("doc_sample.ru", "\
/// Adds two numbers.\n\
fn add(a: int, b: int) -> int { return a + b; }\n\
\n\
/// Runs the tests.\n\
#[test]\n\
fn test_add() { }\n\
");
    let (ok, out, err) = run_cli(&["doc", src.to_str().unwrap()]);
    assert!(ok, "ruc doc failed: {}", err);
    assert!(out.contains("## fn add(a: int, b: int) -> int"), "{}", out);
    assert!(out.contains("Adds two numbers."), "{}", out);
    assert!(out.contains("## fn test_add()"), "{}", out);

    let (ok, json, err) = run_cli(&["doc", "--json", src.to_str().unwrap()]);
    assert!(ok, "ruc doc --json failed: {}", err);
    assert!(json.contains("\"name\": \"add\""), "{}", json);
    assert!(json.contains("\"kind\": \"fn\""), "{}", json);
    assert!(json.contains("\"kind\": \"test\""), "{}", json);
    assert!(json.contains("\"doc\": [\"Adds two numbers.\"]"), "{}", json);

    // 示例里已有 `///` 注释
    let (ok, out, err) = run_cli(&["doc", "examples/hello.ru"]);
    assert!(ok, "{}", err);
    assert!(out.contains("## fn fib(n: int) -> int"), "{}", out);
}

#[test]
fn 速查表示例可编译() {
    let path = root().join("docs").join("cheatsheet.md");
    let text = fs::read_to_string(&path).expect("docs/cheatsheet.md should exist");
    let mut blocks: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.trim() == "```ru" {
            inside = true;
            cur.clear();
            continue;
        }
        if inside && line.trim() == "```" {
            inside = false;
            blocks.push(cur.clone());
            continue;
        }
        if inside {
            cur.push_str(line);
            cur.push('\n');
        }
    }
    assert!(blocks.len() >= 8, "cheatsheet should have several `ru` blocks, got {}", blocks.len());
    for (i, block) in blocks.iter().enumerate() {
        let p = temp_file(&format!("cheatsheet_block_{}.ru", i), block);
        let (ok, _, err) = run_cli(&["check", p.to_str().unwrap()]);
        assert!(ok, "cheatsheet block {} failed to check: {}\n{}", i, err, block);
    }
}

#[test]
fn agent基准参考实现() {
    let cases = [
        ("t1.ru", "Hello, rulang!"),
        ("t2.ru", "55"),
        ("t3.ru", "10"),
        ("t4.ru", "a|b|c"),
        ("t5.ru", "a=2 b=1"),
        ("t8.ru", "3 [1,2,3]"),
        ("t9.ru", "42"),
        ("t10.ru", "ok"),
    ];
    for (file, expected) in cases {
        let p = root().join("tests").join("benchmark").join(file);
        let (ok, out, err) = run_cli(&["run", p.to_str().unwrap()]);
        assert!(ok, "benchmark {} failed: {}", file, err);
        assert_eq!(out.trim(), expected, "benchmark {} output mismatch", file);
    }
    // t6 / t7 使用 option/result 与 `?`，目前只有原生后端支持（VM 无 option/result）
    for (file, expected) in [("t6.ru", "7"), ("t7.ru", "3")] {
        let p = root().join("tests").join("benchmark").join(file);
        let out_path = root().join(".ruc").join("test").join(format!("bench_{}", file.replace(".ru", ".bin")));
        let (ok, _, err) = run_cli(&["build", "--native", p.to_str().unwrap(), "-o", out_path.to_str().unwrap()]);
        assert!(ok, "benchmark {} native build failed: {}", file, err);
        make_executable(&out_path);
        let out = Command::new(&out_path).output().unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected, "benchmark {} output mismatch", file);
    }
}

#[test]
fn ffi语法解析() {
    let src = temp_file("ffi_syntax.ru", r#"
use std::io;

extern "C" {
    fn puts(s: str) -> int;
}

#[repr(C)]
fn layout_ok(n: int) -> int {
    return n;
}

fn take(p: *int) -> int {
    return 0;
}

#[needs(io)]
fn main() {
    unsafe {
        let x = 1 + 1;
        println(str(x));
    }
}
"#);
    let (ok, _, err) = run_cli(&["check", src.to_str().unwrap()]);
    assert!(ok, "FFI syntax should check: {}", err);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "unsafe block should run: {}", err);
    assert_eq!(out.trim(), "2");

    let bad = temp_file("ffi_bad_abi.ru", "extern \"Rust\" {\n    fn f() -> int;\n}\n");
    let (ok, _, err) = run_cli(&["check", bad.to_str().unwrap()]);
    assert!(!ok, "non-C ABI should be rejected");
    assert!(err.contains("ABI"), "{}", err);
}

#[test]
fn c头文件bindgen() {
    let header = temp_file("sample.h", r#"
/* sample */
#include <stddef.h>
int abs(int x);
size_t strlen(const char *s);
void puts(const char *s);
bool is_ready(void);
void *malloc(size_t n);
void free(void *p);
typedef struct { int a; } Foo;
"#);
    let out = root().join(".ruc").join("test").join("bindings.ru");
    let (ok, _, err) = run_cli(&["bindgen", header.to_str().unwrap(), "-o", out.to_str().unwrap()]);
    assert!(ok, "{}", err);
    let text = fs::read_to_string(&out).unwrap();
    assert!(text.contains("fn abs(x: int) -> int;"), "{}", text);
    assert!(text.contains("fn strlen(s: str) -> int;"), "{}", text);
    assert!(text.contains("fn puts(s: str) -> unit;"), "{}", text);
    assert!(text.contains("fn malloc(n: int) -> *unit;"), "{}", text);
    assert!(!text.contains("typedef"), "{}", text);
    let (ok, _, err) = run_cli(&["check", out.to_str().unwrap()]);
    assert!(ok, "generated bindings should check: {}", err);
}

#[test]
fn null_ptr内建() {
    let src = temp_file("null_ptr.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    let p: *int = null_ptr();
    println(str(p));
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "{}", err);
    assert_eq!(out.trim(), "0");
    let (ok, _, err) = run_cli(&["check", src.to_str().unwrap()]);
    assert!(ok, "{}", err);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生extern调用() {
    // extern "C" 调用经 GOT 槽 + 动态链接器解析（Linux x86-64）。
    let src = temp_file("extern_call.ru", r#"
use std::io;

extern "C" {
    fn abs(x: int) -> int;
}

#[needs(io, ffi "libc")]
fn main() {
    unsafe {
        println(str(abs(-5)));
    }
}
"#);
    let out_path = root().join(".ruc").join("test").join("extern_call.bin");
    let (ok, _, err) = run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out_path.to_str().unwrap()]);
    assert!(ok, "{}", err);
    make_executable(&out_path);
    let res = Command::new(&out_path).output().unwrap();
    assert!(res.status.success(), "native extern call failed: {:?}", res);
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "5");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生ffi调用libc_puts() {
    let src = temp_file("ffi_libc.ru", r#"
extern "C" {
    fn puts(s: str) -> int;
    fn fflush(p: *unit) -> int;
}
#[needs(ffi "libc")]
fn main() {
    unsafe {
        puts("hello from libc");
        fflush(null_ptr());
    }
}
"#);
    let out = root().join(".ruc").join("test").join("ffi_libc.bin");
    let (ok, _, err) = run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]);
    assert!(ok, "{}", err);
    make_executable(&out);
    let run = Command::new(&out).output().unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "hello from libc");
    let (ok, _, err) = run_cli(&["run", "--sandbox", src.to_str().unwrap()]);
    assert!(!ok, "sandbox should reject ffi capability");
    assert!(err.contains("ffi:libc"), "{}", err);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn extern字符串参数经cstr转换() {
    let src = temp_file("extern_cstr.ru", r#"
use std::io;

extern "C" {
    fn strlen(s: str) -> int;
}

#[needs(io, ffi "libc")]
fn main() {
    unsafe {
        println(str(strlen("hello")));
    }
}
"#);
    let out_path = root().join(".ruc").join("test").join("extern_cstr.bin");
    let (ok, _, err) = run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out_path.to_str().unwrap()]);
    assert!(ok, "{}", err);
    make_executable(&out_path);
    let res = Command::new(&out_path).output().unwrap();
    assert!(res.status.success(), "extern strlen failed: {:?}", res);
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "5");
}

#[test]
fn cstr显式转换() {
    let src = temp_file("cstr_basic.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    let p = cstr("hi");
    println(str(p));
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "{}", err);
    assert_eq!(out.trim(), "hi");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn extern指针参数与cstr转换() {
    let src = temp_file("extern_ptr_cstr.ru", r#"
use std::io;

extern "C" {
    fn strlen(p: *unit) -> int;
}

#[needs(io, ffi "libc")]
fn main() {
    let p = cstr("hello");
    unsafe {
        println(str(strlen(p)));
    }
}
"#);
    let out_path = root().join(".ruc").join("test").join("extern_ptr_cstr.bin");
    let (ok, _, err) = run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out_path.to_str().unwrap()]);
    assert!(ok, "{}", err);
    make_executable(&out_path);
    let res = Command::new(&out_path).output().unwrap();
    assert!(res.status.success(), "extern strlen(*unit) failed: {:?}", res);
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "5");
}

#[test]
fn extern调用必须在unsafe块内() {
    let src = temp_file("extern_outside_unsafe.ru", r#"
extern "C" {
    fn abs(x: int) -> int;
}

fn main() {
    let x = abs(-1);
}
"#);
    let (ok, _, err) = run_cli(&["check", src.to_str().unwrap()]);
    assert!(!ok, "calling an extern function outside unsafe must fail: {}", err);
    assert!(err.contains("must be inside an `unsafe` block"), "{}", err);

    let ok_src = temp_file("extern_inside_unsafe.ru", r#"
extern "C" {
    fn abs(x: int) -> int;
}

#[needs(ffi "libc")]
fn main() {
    unsafe {
        let x = abs(-1);
    }
}
"#);
    let (ok, _, err) = run_cli(&["check", ok_src.to_str().unwrap()]);
    assert!(ok, "{}", err);
}

#[test]
fn ffi能力声明与沙箱授权() {
    let missing = temp_file("ffi_missing_cap.ru", r#"
extern "C" {
    fn abs(x: int) -> int;
}
fn main() {
    unsafe {
        println(str(abs(-5)));
    }
}
"#);
    let (ok, _, err) = run_cli(&["check", missing.to_str().unwrap()]);
    assert!(!ok, "extern call without ffi capability should fail");
    assert!(err.contains("requires a `#[needs(ffi \"lib\")]` capability"), "{}", err);

    let src = temp_file("ffi_sandbox.ru", r#"
#[needs(ffi "libc")]
fn main() {
    println("ok");
}
"#);
    let (ok, _, err) = run_cli(&["run", "--sandbox", src.to_str().unwrap()]);
    assert!(!ok, "sandbox should deny undeclared ffi capability");
    assert!(err.contains("capability denied") && err.contains("ffi:libc"), "{}", err);

    let (ok, out, err) = run_cli(&["run", "--sandbox", "--allow", "ffi:libc", src.to_str().unwrap()]);
    assert!(ok, "{}", err);
    assert_eq!(out.trim(), "ok");
}

#[test]
fn free后使用指针报错() {
    let src = temp_file("cmem_use_after_free.ru", r#"
use std::io;

#[needs(io)]
fn main() {
    let p = malloc(8);
    free(p);
    println(str(p));
}
"#);
    let (ok, _, err) = run_cli(&["check", src.to_str().unwrap()]);
    assert!(!ok, "using a pointer after free() must be rejected: {}", err);
    assert!(err.contains("use of moved value"), "{}", err);

    let ok_src = temp_file("cmem_free_ok.ru", r#"
use std::io;

#[needs(io)]
fn main() {
    let p = malloc(8);
    free(p);
    println("ok");
}
"#);
    let (ok, _, err) = run_cli(&["check", ok_src.to_str().unwrap()]);
    assert!(ok, "{}", err);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn malloc与free原生() {
    let src = temp_file("cmem_malloc_free.ru", r#"
use std::io;

#[needs(io)]
fn main() {
    let p = malloc(8);
    println(str(p != null_ptr()));
    free(p);
}
"#);
    let out_path = root().join(".ruc").join("test").join("cmem_malloc_free.bin");
    let (ok, _, err) = run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out_path.to_str().unwrap()]);
    assert!(ok, "{}", err);
    make_executable(&out_path);
    let res = Command::new(&out_path).output().unwrap();
    assert!(res.status.success(), "native malloc/free failed: {:?}", res);
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "true");
}

#[test]
fn 指针读写内建与unsafe限制() {
    let src = temp_file("ptr_rw.ru", r#"
use std::io;

#[needs(io)]
fn main() {
    let p = malloc(8);
    unsafe {
        ptr_write_u32(p, 123456);
        println(str(ptr_read_u32(p)));
        ptr_write_u16(p, 258);
        println(str(ptr_read_u16(p)));
        ptr_write_u8(p, 7);
        println(str(ptr_read_u8(p)));
        ptr_write_u64(p, 9999999999);
        println(str(ptr_read_u64(p)));
    }
    free(p);
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "ptr run failed: {}{}", out, err);
    assert_eq!(out.trim(), "123456\n258\n7\n9999999999");

    // 原生后端必须与 VM 输出一致（Linux x86-64 / aarch64 已验证；Windows / macOS 原生
    // extern + 指针读写仍未打通，见 docs/开发TODO.md 的 G-3 遗留项）
    if cfg!(target_os = "linux") {
        let out_path = root().join(".ruc").join("test").join("ptr_rw.bin");
        let (ok, _, err) = run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out_path.to_str().unwrap()]);
        assert!(ok, "{}", err);
        make_executable(&out_path);
        let res = Command::new(&out_path).output().unwrap();
        assert!(res.status.success(), "native ptr rw failed: {:?}", res);
        assert_eq!(String::from_utf8_lossy(&res.stdout), out);
    }

    // 必须在 unsafe 块内使用
    let bad = temp_file("ptr_rw_bad.ru", r#"
use std::io;

#[needs(io)]
fn main() {
    let p = malloc(8);
    ptr_write_u32(p, 1);
}
"#);
    let (ok, _, err) = run_cli(&["check", bad.to_str().unwrap()]);
    assert!(!ok, "pointer write outside unsafe must be rejected");
    assert!(err.contains("must be inside an `unsafe` block"), "{}", err);

    // G-3：`*p` 解引用语法糖（读 → ptr_read_u64，写 → ptr_write_u64）
    let deref = temp_file("deref_sugar.ru", r#"
use std::io;

#[needs(io)]
fn main() {
    let p = malloc(16);
    unsafe {
        *p = 4242;
        println(str(*p));
        let q = p + 8;
        *q = 7;
        println(str(*q));
    }
    free(p);
}
"#);
    let (ok, out, err) = run_cli(&["run", deref.to_str().unwrap()]);
    assert!(ok, "deref run failed: {}{}", out, err);
    assert_eq!(out.trim(), "4242\n7");

    if cfg!(target_os = "linux") {
        let deref_bin = root().join(".ruc").join("test").join("deref_sugar.bin");
        let (ok, _, err) = run_cli(&["build", "--native", deref.to_str().unwrap(), "-o", deref_bin.to_str().unwrap()]);
        assert!(ok, "{}", err);
        make_executable(&deref_bin);
        let res = Command::new(&deref_bin).output().unwrap();
        assert!(res.status.success(), "native deref failed: {:?}", res);
        assert_eq!(String::from_utf8_lossy(&res.stdout), out);
    }

    let deref_bad = temp_file("deref_bad.ru", r#"
use std::io;

#[needs(io)]
fn main() {
    let p = malloc(8);
    let x = *p;
    println(str(x));
}
"#);
    let (ok, _, err) = run_cli(&["check", deref_bad.to_str().unwrap()]);
    assert!(!ok, "deref outside unsafe must be rejected");
    assert!(err.contains("dereference `*p` must be inside an `unsafe` block"), "{}", err);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器所有权与FFI前端() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);

    let moved = temp_file("nc_moved.ru", "use std::io;\n#[needs(io)]\nfn main() {\n    let xs = [1, 2];\n    let ys = xs;\n    println(str(len(xs)));\n}\n");
    let out = Command::new(&seed).current_dir(root()).args(["check", moved.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success(), "native compiler should reject use of moved value");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("use of moved value"), "{}", text);

    let outside = temp_file("nc_extern_outside.ru", "extern \"C\" {\n    fn abs(x: int) -> int;\n}\nfn main() {\n    let x = abs(-1);\n}\n");
    let out = Command::new(&seed).current_dir(root()).args(["check", outside.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success(), "native compiler should reject extern call outside unsafe");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("unsafe"), "{}", text);

    let inside = temp_file("nc_extern_inside.ru", "extern \"C\" {\n    fn abs(x: int) -> int;\n}\nfn main() {\n    unsafe {\n        let x = abs(-1);\n    }\n}\n");
    let out = Command::new(&seed).current_dir(root()).args(["check", inside.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器支持mmio() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let src = temp_file("nc_mmio.ru", "use std::mmio;\n#[needs(mmio)]\nfn main() {\n    mmio::barrier();\n    println(\"ok\");\n}\n");
    let elf = root().join(".ruc").join("test").join("nc_mmio.elf");
    let out = Command::new(&seed).current_dir(root()).args(["build", src.to_str().unwrap(), "-o", elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    make_executable(&elf);
    let run = Command::new(&elf).output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "ok");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器支持env_cwd() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let src = temp_file("nc_cwd.ru", "use std::env;\n#[needs(env)]\nfn main() {\n    println(env::cwd());\n}\n");
    let elf = root().join(".ruc").join("test").join("nc_cwd.elf");
    let out = Command::new(&seed).current_dir(root()).args(["build", src.to_str().unwrap(), "-o", elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    make_executable(&elf);
    let run = Command::new(&elf).current_dir(root()).output().unwrap();
    assert!(run.status.success());
    let got = String::from_utf8_lossy(&run.stdout).trim_end().to_string();
    assert_eq!(got, root().to_string_lossy(), "env::cwd 应返回当前工作目录");
}

#[test]
fn wasm最小模块可生成() {
    let src = temp_file("wasm_probe.ru",
        "use std::io;\nuse std::time;\nfn add(a: int, b: int) -> int { return a + b; }\n#[needs(fs, time)]\nfn main() {\n    println(\"wasm hello\");\n    println(\"sum = \" + str(add(2, 3)));\n    println(time::now_ms() >= 0);\n}\n");
    let out_path = root().join(".ruc").join("test").join("hw.wasm");
    let (ok, _, err) = run_cli(&["build", "--native", "--target", "wasm32-wasi", src.to_str().unwrap(),
        "-o", out_path.to_str().unwrap()]);
    assert!(ok, "wasm build failed: {}", err);
    let bytes = fs::read(&out_path).unwrap();
    assert_eq!(&bytes[..8], b"\0asm\x01\x00\x00\x00", "wasm magic/version mismatch");
    assert!(bytes.windows(22).any(|w| w == b"wasi_snapshot_preview1"), "missing WASI import");
    for import in ["fd_write", "proc_exit", "args_get", "args_sizes_get",
                   "environ_get", "environ_sizes_get", "clock_time_get", "random_get"] {
        assert!(bytes.windows(import.len()).any(|w| w == import.as_bytes()),
            "missing WASI import {}", import);
    }
    assert!(bytes.windows(7).any(|w| w == b"_start\0"), "missing _start export");
    assert!(bytes.windows(6).any(|w| w == b"memory"), "missing memory export");
    assert!(bytes.windows(10).any(|w| w == b"wasm hello"), "missing data segment");
    if let Ok(ver) = Command::new("wasmtime").arg("--version").output() {
        if ver.status.success() {
            let run = Command::new("wasmtime").arg(&out_path).output().unwrap();
            assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
            let text = String::from_utf8_lossy(&run.stdout);
            assert!(text.contains("wasm hello"), "wasm stdout: {}", text);
            assert!(text.contains("sum = 5"), "wasm stdout: {}", text);
        }
    }
    let (ok, out, _) = run_cli(&["targets"]);
    assert!(ok && out.contains("wasm32-wasi"), "ruc targets should list wasm32-wasi");
}

#[test]
fn wasm后端编译基础程序() {
    let out_path = root().join(".ruc").join("test").join("minimal.wasm");
    let (ok, _, err) = run_cli(&["build", "--native", "--target", "wasm32-wasi",
        "examples/minimal.ru", "-o", out_path.to_str().unwrap()]);
    assert!(ok, "wasm build failed: {}", err);
    let bytes = fs::read(&out_path).unwrap();
    assert_eq!(&bytes[..8], b"\0asm\x01\x00\x00\x00");
    assert!(bytes.windows(14).any(|w| w == b"minimal subset"), "missing program string");
    if let Ok(ver) = Command::new("wasmtime").arg("--version").output() {
        if ver.status.success() {
            let run = Command::new("wasmtime").arg(&out_path).output().unwrap();
            assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
            assert!(String::from_utf8_lossy(&run.stdout).contains("1+...+10 = 55"));
        }
    }
}

#[test]
fn wasm容器JSON哈希编码() {
    let src = temp_file("wasm_container.ru",
        "use std::io;\nuse std::json;\nuse std::hash;\nuse std::encoding;\nuse std::bytes;\nfn main() {\n    let xs = [1, 2, 3];\n    push(xs, 4);\n    println(len(xs));\n    println(xs[2]);\n    xs[2] = 9;\n    println(xs[2]);\n    let m = {\"a\": 1, \"b\": 2};\n    m[\"a\"] = 7;\n    println(len(m));\n    println(m[\"a\"]);\n    println(m[\"b\"]);\n    println(hash::fnv1a(\"hello\"));\n    println(hash::sha256(\"hello\"));\n    println(encoding::hex_encode(\"hi\"));\n    println(encoding::hex_decode(\"6869\"));\n    println(encoding::base64_encode(\"hi\"));\n    println(encoding::base64_decode(\"aGk=\"));\n    let v = json::parse(\"{\\\"a\\\":[1,2,true],\\\"b\\\":\\\"hi\\\"}\");\n    println(v[\"a\"][1]);\n    println(v[\"b\"]);\n    println(json::stringify(v));\n    let b = bytes::from_str(\"hi\");\n    println(len(b));\n    println(bytes::get(b, 0));\n    bytes::push(b, 64);\n    bytes::set(b, 1, 65);\n    println(bytes::to_str(b));\n}\n");
    let out_path = root().join(".ruc").join("test").join("container.wasm");
    let (ok, _, err) = run_cli(&["build", "--native", "--target", "wasm32-wasi",
        src.to_str().unwrap(), "-o", out_path.to_str().unwrap()]);
    assert!(ok, "wasm build failed: {}", err);
    if let Ok(ver) = Command::new("wasmtime").arg("--version").output() {
        if ver.status.success() {
            let run = Command::new("wasmtime").arg(&out_path).output().unwrap();
            assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
            assert_eq!(String::from_utf8_lossy(&run.stdout),
                "4\n3\n9\n2\n7\n2\na430d84680aabd0b\n2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824\n6869\nhi\naGk=\nhi\n2\nhi\n{\"a\":[1,2,true],\"b\":\"hi\"}\n2\n104\nhA@\n");
        }
    }
}

#[test]
fn wasm字符串与数学运行时() {
    let src = temp_file("wasm_strmath.ru",
        "use std::io;\nuse std::str;\nuse std::math;\nfn main() {\n    println(str::len(\"hello\"));\n    println(str::find(\"hello world\", \"lo\"));\n    println(str::find(\"abc\", \"z\"));\n    println(str::contains(\"hello\", \"ell\"));\n    println(str::starts_with(\"hello\", \"he\"));\n    println(str::ends_with(\"hello\", \"lo\"));\n    println(str::slice(\"abcdef\", 1, 4));\n    println(str::upper(\"aBc\"));\n    println(str::lower(\"aBc\"));\n    println(str::trim(\"  hi  \"));\n    let parts = str::split(\"a,b,c\", \",\");\n    println(str::join(parts, \"-\"));\n    println(str::replace(\"hello world\", \"o\", \"0\"));\n    println(str::join(str::chars(\"abc\"), \"|\"));\n    println(str::ord(\"A\"));\n    println(str::chr(66));\n    println(math::abs(-5));\n    println(math::min(3, 7));\n    println(math::max(3, 7));\n    println(math::pow(2, 10));\n    println(math::sqrt(97));\n    println(math::gcd(48, 18));\n    println(math::clamp(15, 0, 10));\n}\n");
    let out_path = root().join(".ruc").join("test").join("strmath.wasm");
    let (ok, _, err) = run_cli(&["build", "--native", "--target", "wasm32-wasi",
        src.to_str().unwrap(), "-o", out_path.to_str().unwrap()]);
    assert!(ok, "wasm build failed: {}", err);
    if let Ok(ver) = Command::new("wasmtime").arg("--version").output() {
        if ver.status.success() {
            let run = Command::new("wasmtime").arg(&out_path).output().unwrap();
            assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
            assert_eq!(String::from_utf8_lossy(&run.stdout),
                "5\n3\n-1\ntrue\ntrue\ntrue\nbcd\nABC\nabc\nhi\na-b-c\nhell0 w0rld\na|b|c\n65\nB\n5\n3\n7\n1024\n9\n6\n10\n");
        }
    }
}

#[test]
fn wasm字符串UTF8语义() {
    let src = temp_file("wasm_utf8.ru",
        "use std::io;\nuse std::str;\nfn main() {\n    let s = \"héllo\";\n    println(len(s));\n    println(str::slice(s, 1, 4));\n    let cs = str::chars(\"hé\");\n    println(str::join(cs, \"|\"));\n    println(str::ord(\"é\"));\n    println(str::chr(233));\n    println(str::join(str::split(\"aé,b\", \"\"), \"|\"));\n    println(str::replace(\"aéa\", \"\", \"-\"));\n    println(str::find(\"héllo\", \"é\"));\n    let cn = \"中文测试\";\n    println(len(cn));\n    println(str::slice(cn, 1, 3));\n    println(str::join(str::chars(cn), \",\"));\n    println(str::ord(\"中\"));\n    println(str::chr(20013));\n}\n");
    let out_path = root().join(".ruc").join("test").join("utf8.wasm");
    let (ok, _, err) = run_cli(&["build", "--native", "--target", "wasm32-wasi",
        src.to_str().unwrap(), "-o", out_path.to_str().unwrap()]);
    assert!(ok, "wasm build failed: {}", err);
    if let Ok(ver) = Command::new("wasmtime").arg("--version").output() {
        if ver.status.success() {
            let run = Command::new("wasmtime").arg(&out_path).output().unwrap();
            assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
            assert_eq!(String::from_utf8_lossy(&run.stdout),
                "5\néll\nh|é\n233\né\na|é|,|b\n-a-é-a-\n1\n4\n文测\n中,文,测,试\n20013\n中\n");
        }
    }
}

#[test]
fn wasm时间与环境运行时() {
    let src = temp_file("wasm_time_env.ru",
        "use std::io;\nuse std::time;\nuse std::env;\n#[needs(time, env)]\nfn main() {\n    println(time::format_utc(0));\n    println(time::format_utc(1700000000000));\n    println(env::get(\"WASM_TEST_VAR\"));\n    env::set(\"WASM_TEST_VAR\", \"hello\");\n    println(env::get(\"WASM_TEST_VAR\"));\n    let all = env::all();\n    println(all[\"WASM_TEST_VAR\"]);\n    println(env::cwd());\n    time::sleep_ms(5);\n    println(\"slept\");\n}\n");
    let out_path = root().join(".ruc").join("test").join("time_env.wasm");
    let (ok, _, err) = run_cli(&["build", "--native", "--target", "wasm32-wasi",
        src.to_str().unwrap(), "-o", out_path.to_str().unwrap()]);
    assert!(ok, "wasm build failed: {}", err);
    if let Ok(ver) = Command::new("wasmtime").arg("--version").output() {
        if ver.status.success() {
            let run = Command::new("wasmtime")
                .args(["--env", "WASM_TEST_VAR=fromhost"])
                .arg(&out_path).output().unwrap();
            assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
            assert_eq!(String::from_utf8_lossy(&run.stdout),
                "1970-01-01T00:00:00Z\n2023-11-14T22:13:20Z\nfromhost\nhello\nhello\n.\nslept\n");
        }
    }
}

#[test]
fn wasm文件系统扩展() {
    let src = temp_file("wasm_fs_ext.ru",
        "use std::io;\nuse std::fs;\nuse std::str;\n#[needs(fs, env, process)]\nfn main() {\n    mkdir(\"sub\");\n    write_file(\"a.txt\", \"hello\");\n    append_file(\"a.txt\", \" world\");\n    println(read_file(\"a.txt\"));\n    write_bytes(\"b.bin\", bytes_of(\"xy\"));\n    let b = fs::read_bytes(\"b.bin\");\n    println(len(b));\n    println(text_of(b));\n    let names = list_dir(\".\");\n    println(str::join(names, \",\"));\n    remove_file(\"a.txt\");\n    fs::remove(\"b.bin\");\n    fs::remove(\"sub\");\n    println(file_exists(\"a.txt\"));\n    println(file_exists(\"sub\"));\n}\n");
    let out_path = root().join(".ruc").join("test").join("fs_ext.wasm");
    let (ok, _, err) = run_cli(&["build", "--native", "--target", "wasm32-wasi",
        src.to_str().unwrap(), "-o", out_path.to_str().unwrap()]);
    assert!(ok, "wasm build failed: {}", err);
    if let Ok(ver) = Command::new("wasmtime").arg("--version").output() {
        if ver.status.success() {
            let dir = std::env::temp_dir().join(format!("ruc_wasm_fsext_{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let _ = fs::create_dir_all(&dir);
            let run = Command::new("wasmtime")
                .current_dir(&dir)
                .args(["--dir", dir.to_str().unwrap(), out_path.to_str().unwrap()])
                .output().unwrap();
            let _ = fs::remove_dir_all(&dir);
            assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
            assert_eq!(String::from_utf8_lossy(&run.stdout),
                "hello world\n2\nxy\na.txt,b.bin,sub\nfalse\nfalse\n");
        }
    }
}

#[test]
fn wasm文件系统基础() {
    let src = temp_file("wasm_fs.ru",
        "use std::io;\nuse std::fs;\n#[needs(fs, env, process)]\nfn main() {\n    write_file(\"wasm_fs_test.txt\", \"hello-wasm-fs\");\n    println(file_exists(\"wasm_fs_test.txt\"));\n    println(read_file(\"wasm_fs_test.txt\"));\n}\n");
    let out_path = root().join(".ruc").join("test").join("fs.wasm");
    let (ok, _, err) = run_cli(&["build", "--native", "--target", "wasm32-wasi",
        src.to_str().unwrap(), "-o", out_path.to_str().unwrap()]);
    assert!(ok, "wasm build failed: {}", err);
    if let Ok(ver) = Command::new("wasmtime").arg("--version").output() {
        if ver.status.success() {
            let dir = std::env::temp_dir().join(format!("ruc_wasm_fs_{}", std::process::id()));
            let _ = fs::create_dir_all(&dir);
            let run = Command::new("wasmtime")
                .current_dir(&dir)
                .args(["--dir", dir.to_str().unwrap(), out_path.to_str().unwrap()])
                .output().unwrap();
            let _ = fs::remove_dir_all(&dir);
            assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
            assert_eq!(String::from_utf8_lossy(&run.stdout), "true\nhello-wasm-fs\n");
        }
    }
}

#[test]
fn wasm拒绝网络与任务() {
    let net = temp_file("wasm_net.ru", "use std::net;\n#[needs(net, task)]#[needs(net)] fn main() {\n net::http_get(\"http://x\"); }\n");
    let out = root().join(".ruc").join("test").join("net_should_fail.wasm");
    let (ok, _, err) = run_cli(&["build", "--native", "--target", "wasm32-wasi",
        net.to_str().unwrap(), "-o", out.to_str().unwrap()]);
    assert!(!ok, "wasm net should be rejected");
    assert!(err.contains("std::net") && err.contains("wasm32-wasi"), "unexpected error: {}", err);
    let task = temp_file("wasm_task.ru", "use std::task;\nfn work() -> int { return 1; }\n#[needs(net, task)]#[needs(task)] fn main() {\n let t = task::spawn(\"work\", []); println(str(task::join(t))); }\n");
    let (ok, _, err) = run_cli(&["build", "--native", "--target", "wasm32-wasi",
        task.to_str().unwrap(), "-o", out.to_str().unwrap()]);
    assert!(!ok, "wasm task should be rejected");
    assert!(err.contains("std::task") && err.contains("wasm32-wasi"), "unexpected error: {}", err);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器支持env_get() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let src = temp_file("nc_env_get.ru", "use std::env;\n#[needs(env)]\nfn main() {\n    println(env::get(\"RULANG_TEST_ENV\"));\n    println(env::get(\"RULANG_MISSING_ENV\"));\n}\n");
    let elf = root().join(".ruc").join("test").join("nc_env_get.elf");
    let out = Command::new(&seed).current_dir(root()).args(["build", src.to_str().unwrap(), "-o", elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    make_executable(&elf);
    let run = Command::new(&elf).current_dir(root()).env("RULANG_TEST_ENV", "hello-env").output().unwrap();
    assert!(run.status.success());
    let text = String::from_utf8_lossy(&run.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.first().copied(), Some("hello-env"), "env::get should find RULANG_TEST_ENV");
    assert_eq!(lines.get(1).copied(), Some(""), "missing env var should yield empty string");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器支持env_set_all() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let src = temp_file("nc_env_set_all.ru",
        "use std::env;\n#[needs(env)]\nfn main() {\n    env::set(\"RULANG_SET_TEST\", \"value-世界\");\n    println(env::get(\"RULANG_SET_TEST\"));\n    env::set(\"RULANG_SET_TEST\", \"updated\");\n    env::set(\"RULANG_NUM\", 42);\n    let m = env::all();\n    println(str(has(m, \"RULANG_SET_TEST\")));\n    println(m[\"RULANG_SET_TEST\"]);\n    println(str(has(m, \"RULANG_NUM\")));\n    println(m[\"RULANG_NUM\"]);\n    println(str(has(m, \"RULANG_FROM_OS\")));\n    println(m[\"RULANG_FROM_OS\"]);\n    println(str(has(m, \"RULANG_MISSING\")));\n}\n");
    let elf = root().join(".ruc").join("test").join("nc_env_set_all.elf");
    let out = Command::new(&seed).current_dir(root()).args(["build", src.to_str().unwrap(), "-o", elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    make_executable(&elf);
    let run = Command::new(&elf).current_dir(root())
        .env("RULANG_FROM_OS", "from-os")
        .env_remove("RULANG_SET_TEST")
        .env_remove("RULANG_NUM")
        .env_remove("RULANG_MISSING")
        .output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout),
        "value-世界\ntrue\nupdated\ntrue\n42\ntrue\nfrom-os\nfalse\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器支持time_format_utc() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let src = temp_file("nc_format_utc.ru", "use std::time;\n#[needs(time)]\nfn main() {\n    println(time::format_utc(0));\n    println(time::format_utc(1700000000000));\n    println(time::format_utc(-1));\n}\n");
    let elf = root().join(".ruc").join("test").join("nc_format_utc.elf");
    let out = Command::new(&seed).current_dir(root()).args(["build", src.to_str().unwrap(), "-o", elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    make_executable(&elf);
    let run = Command::new(&elf).current_dir(root()).output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout),
        "1970-01-01T00:00:00Z\n2023-11-14T22:13:20Z\n1969-12-31T23:59:59Z\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器支持宽度转换() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let src = temp_file("nc_width.ru",
        "use std::io;\n#[needs(io)]\nfn main() {\n    println(str(i8(-128)));\n    println(str(u8(255)));\n    println(str(i16(32767)));\n    println(str(u16(65535)));\n    println(str(i32(-2147483648)));\n    println(str(u32(4294967295)));\n    println(str(i64(42)));\n}\n");
    let elf = root().join(".ruc").join("test").join("nc_width.elf");
    let out = Command::new(&seed).current_dir(root()).args(["build", src.to_str().unwrap(), "-o", elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    make_executable(&elf);
    let run = Command::new(&elf).current_dir(root()).output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout),
        "-128\n255\n32767\n65535\n-2147483648\n4294967295\n42\n");
    let bad = temp_file("nc_width_bad.ru", "use std::io;\n#[needs(io)]\nfn main() {\n    println(str(u8(256)));\n}\n");
    let bad_elf = root().join(".ruc").join("test").join("nc_width_bad.elf");
    let out = Command::new(&seed).current_dir(root()).args(["build", bad.to_str().unwrap(), "-o", bad_elf.to_str().unwrap()]).output().unwrap();
    if out.status.success() {
        make_executable(&bad_elf);
        let run = Command::new(&bad_elf).current_dir(root()).output().unwrap();
        assert!(!run.status.success(), "u8(256) 应越界失败");
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器支持安全随机数() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let src = temp_file("nc_rand.ru",
        "use std::io;\nuse std::rand;\nuse std::bytes;\n#[needs(io, rand, bytes)]\nfn main() {\n    var i = 0;\n    var ok = true;\n    while i < 32 {\n        let v = rand::int(-5, 5);\n        if v < -5 || v >= 5 { ok = false; }\n        i = i + 1;\n    }\n    println(str(ok));\n    let b = rand::bytes(8);\n    println(str(len(b)));\n    println(str(bytes::get(b, 0) >= 0));\n}\n");
    let elf = root().join(".ruc").join("test").join("nc_rand.elf");
    let out = Command::new(&seed).current_dir(root()).args(["build", src.to_str().unwrap(), "-o", elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    make_executable(&elf);
    let run = Command::new(&elf).current_dir(root()).output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout), "true\n8\ntrue\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器支持指针与C内存内建() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let src = temp_file("nc_ptr.ru",
        "use std::io;\n#[needs(io)]\nfn main() {\n    let p = malloc(8);\n    println(str(p != null_ptr()));\n    let c = cstr(\"hi\");\n    println(str(c != null_ptr()));\n    free(p);\n    println(\"ok\");\n}\n");
    let elf = root().join(".ruc").join("test").join("nc_ptr.elf");
    let out = Command::new(&seed).current_dir(root()).args(["build", src.to_str().unwrap(), "-o", elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    make_executable(&elf);
    let run = Command::new(&elf).current_dir(root()).output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout), "true\ntrue\nok\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器支持sha256() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let src = temp_file("nc_sha256.ru",
        "use std::io;\nuse std::hash;\n#[needs(io, hash)]\nfn main() {\n    println(hash::sha256(\"\"));\n    println(hash::sha256(\"abc\"));\n    println(hash::sha256(\"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq\"));\n}\n");
    let elf = root().join(".ruc").join("test").join("nc_sha256.elf");
    let out = Command::new(&seed).current_dir(root()).args(["build", src.to_str().unwrap(), "-o", elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    make_executable(&elf);
    let run = Command::new(&elf).current_dir(root()).output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n\
         ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n\
         248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器支持动态any() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let src = temp_file("nc_dynamic_any.ru",
        "use std::io;\nfn describe(v: any) -> str {\n    if type_of(v) == \"int\" { return \"int:\" + str(v); }\n    if type_of(v) == \"bool\" { return \"bool:\" + str(v); }\n    return \"str:\" + str(v);\n}\nfn size_of(v: any) -> int { return len(v); }\nfn kind(v: any) -> str { return type_of(v); }\nfn main() {\n    println(describe(42));\n    println(describe(true));\n    println(describe(\"hi\"));\n    println(str(size_of(\"abcd\")));\n    println(str(size_of([1, 2, 3])));\n    println(kind([1, 2]));\n    println(kind({\"a\": 1}));\n    println(kind(42));\n    println(kind(\"x\"));\n}\n");
    let elf = root().join(".ruc").join("test").join("nc_dynamic_any.elf");
    let out = Command::new(&seed).current_dir(root()).args(["build", src.to_str().unwrap(), "-o", elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    make_executable(&elf);
    let run = Command::new(&elf).current_dir(root()).output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout),
        "int:42\nbool:true\nstr:hi\n4\n3\nlist\nmap\nint\nstr\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器支持任务与通道() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let src = temp_file("nc_tasks.ru",
        "use std::io;\nuse std::task;\nfn producer(ch: int, n: int) -> int {\n    var i = 1;\n    while i <= n { task::send(ch, i * i); i = i + 1; }\n    return n;\n}\nfn square(x: int) -> int { return x * x; }\n#[needs(task)]\nfn main() {\n    let ch = task::chan();\n    let t = task::spawn(\"producer\", [ch, 4]);\n    var total = 0;\n    var i = 0;\n    while i < 4 { total = total + task::recv(ch); i = i + 1; }\n    println(str(total));\n    println(str(task::join(t)));\n    let t2 = task::spawn(\"square\", [9]);\n    let t3 = task::spawn(\"square\", [5]);\n    task::wait_all();\n    println(str(task::join(t2)));\n    println(str(task::join(t3)));\n}\n");
    let elf = root().join(".ruc").join("test").join("nc_tasks.elf");
    let out = Command::new(&seed).current_dir(root()).args(["build", src.to_str().unwrap(), "-o", elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    make_executable(&elf);
    let run = Command::new(&elf).current_dir(root()).output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout), "30\n4\n81\n25\n");
}

#[test]
fn 目标平台矩阵() {
    let (ok, out, err) = run_cli(&["targets"]);
    assert!(ok, "ruc targets 失败：{}", err);
    for t in ["windows-x86_64", "linux-x86_64", "linux-aarch64", "windows-aarch64",
              "macos-x86_64", "macos-aarch64", "aarch64-unknown-none"] {
        assert!(out.contains(t), "矩阵缺少目标 {}：{}", t, out);
    }
    assert!(out.contains("std::task"), "矩阵缺少 std 模块：{}", out);
    assert!(out.contains("compile-error"), "矩阵缺少 compile-error 状态：{}", out);
    assert!(out.contains("std::mmio"), "{}", out);
}

#[test]
fn 裸机编译期能力检查() {
    // 裸机没有线程：task::spawn 必须在编译期报错
    let task = temp_file("bare_task.ru",
        "use std::io;\nuse std::task;\nfn worker() -> int { return 1; }\n#[needs(rand, task)]\nfn main() { let t = task::spawn(\"worker\", []); println(str(task::join(t))); }");
    let (ok, _, err) = run_cli(&["build", "--native", "--target", "aarch64-unknown-none",
        task.to_str().unwrap(), "-o", task.with_extension("elf").to_str().unwrap()]);
    assert!(!ok, "裸机 task::spawn 应编译期报错");
    assert!(err.contains("std::task"), "应指出 std::task：{}", err);

    // 裸机没有熵源：rand::int 必须在编译期报错
    let rand = temp_file("bare_rand.ru",
        "use std::io;\nuse std::rand;\n#[needs(rand, task)]\nfn main() { println(str(rand::int(1, 10))); }");
    let (ok, _, err) = run_cli(&["build", "--native", "--target", "aarch64-unknown-none",
        rand.to_str().unwrap(), "-o", rand.with_extension("elf").to_str().unwrap()]);
    assert!(!ok, "裸机 rand::int 应编译期报错");
    assert!(err.contains("std::rand"), "应指出 std::rand：{}", err);

    // 桌面目标仍可构建随机数程序（与裸机形成对照）
    let (ok, _, err) = run_cli(&["build", "--native", rand.to_str().unwrap(),
        "-o", rand.with_extension("bin").to_str().unwrap()]);
    assert!(ok, "桌面目标应能构建 rand 程序：{}", err);
}

#[test]
fn 原生AOT静态诊断() {
    let supported = temp_file("native_map_supported.ru",
        "use std::json;\n#[needs(net)]\nfn main() { let m = {\"a\": 1}; m[\"b\"] = 2; let r = 0..3; let v = json::parse(\"[1,2]\"); let s = json::stringify(v); println(str(len(m) + len(r) + len(v)) + s); println(str(has(m, \"b\"))); }");
    let exe = supported.with_extension("exe");
    let (ok, _, err) = run_cli(&["build", "--native", supported.to_str().unwrap(), "-o", exe.to_str().unwrap()]);
    assert!(ok, "maps, ranges and json should build natively: {}", err);

    let unsupported = temp_file("native_unsupported.ru",
        "use std::net;\n#[needs(net)]\nfn main() { println(net::http_get(\"http://example.invalid\")); }");
    let exe = unsupported.with_extension("exe");
    let (ok, _, err) = run_cli(&["build", "--native", unsupported.to_str().unwrap(), "-o", exe.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("ruc run"), "应提示改用 VM 模式：{}", err);
}

#[test]
fn 自编译不动点() {
    let (ok, out, err) = run_cli(&["self-host"]);
    assert!(ok, "自举验证失败：{}\n{}", out, err);
    assert!(out.contains("Stage 1 and Stage 0 produce identical bytecode for all examples"), "{}", out);
    assert!(out.contains("PASS: compiler fixed point reached"), "{}", out);
    let b1 = fs::read(root().join("stage1.rubc")).unwrap();
    let b2 = fs::read(root().join("stage2.rubc")).unwrap();
    let b3 = fs::read(root().join("stage3.rubc")).unwrap();
    assert_eq!(b1, b2, "Stage0 与 Stage1 对 Stage1 源码的字节码必须逐字节一致");
    assert_eq!(b2, b3, "stage2 与 stage3 必须逐字节一致");
}

#[test]
fn Stage1支持bench子命令() {
    let stage1 = root().join(".ruc").join("test").join("stage1_bench.rubc");
    let (ok, _, err) = run_cli(&["build", "bootstrap/stage1/main.ru", "-o", stage1.to_str().unwrap()]);
    assert!(ok, "构建 Stage1 失败：{}", err);
    let (ok, out, err) = run_cli(&["run-bc", stage1.to_str().unwrap(), "--", "bench", "examples"]);
    assert!(ok, "Stage1 bench 失败：{}", err);
    assert!(out.contains("bench:"), "{}", out);
    assert!(out.contains("files"), "{}", out);
    let empty = root().join(".ruc").join("test").join("bench_empty");
    fs::create_dir_all(&empty).unwrap();
    let (ok, out, err) = run_cli(&["run-bc", stage1.to_str().unwrap(), "--", "bench", empty.to_str().unwrap()]);
    assert!(!ok, "空目录应报错退出：{}", out);
    assert!(out.contains("no .ru files found"), "{} {}", out, err);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生列表字面量每次求值独立() {
    let src = temp_file("native_list_literal_fresh.ru", r#"
use std::io;
fn pair() -> list { return [1, 2]; }
fn empty() -> list { return []; }
#[needs(io)]
fn main() {
    let a = pair();
    push(a, 3);
    let b = pair();
    let c = empty();
    push(c, 4);
    let d = empty();
    println(str(len(a)) + " " + str(len(b)) + " " + str(len(c)) + " " + str(len(d)));
}
"#);
    let out = root().join(".ruc").join("test").join("native_list_literal_fresh");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), "3 2 1 0\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生自编译不动点() {
    let (ok, out, err) = run_cli(&["self-host", "--native"]);
    assert!(ok, "{}", err);
    assert!(out.contains("native seed == gen1 == gen2"), "{}", out);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生Stage1字节码与Stage0一致() {
    let stage1 = root().join(".ruc").join("test").join("stage1_native_parity");
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if seed.exists() {
        make_executable(&seed);
        let out = Command::new(&seed).current_dir(root())
            .args(["build", "bootstrap/stage1/main.ru", "-o", stage1.to_str().unwrap()]).output().unwrap();
        assert!(out.status.success(), "native seed stage1 build failed: {}", String::from_utf8_lossy(&out.stderr));
    } else {
        let (ok, _, err) = run_cli(&["build", "--native", "bootstrap/stage1/main.ru", "-o", stage1.to_str().unwrap()]);
        assert!(ok, "native stage1 build failed: {}", err);
    }
    make_executable(&stage1);
    for name in ["examples/hello.ru", "std/collections.ru", "bootstrap/stage1/main.ru",
                 "tests/benchmark/t6.ru", "tests/benchmark/t7.ru"] {
        let s0 = root().join(".ruc").join("test").join("parity_s0.rubc");
        let s1 = root().join(".ruc").join("test").join("parity_s1.rubc");
        let (ok, _, err) = run_cli(&["build", name, "-o", s0.to_str().unwrap()]);
        assert!(ok, "stage0 build {} failed: {}", name, err);
        let st = Command::new(&stage1).current_dir(root())
            .args(["build", name, "-o", s1.to_str().unwrap()]).output().unwrap();
        assert!(st.status.success(), "native stage1 build {} failed: {}",
            name, String::from_utf8_lossy(&st.stderr));
        assert_eq!(fs::read(&s0).unwrap(), fs::read(&s1).unwrap(),
            "native stage1 bytecode must match stage0 for {}", name);
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器支持问号与option() {
    // 用固定原生种子重建 native_compiler，再用它编译使用 `?` / option / result 的样例并运行。
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let nc = root().join(".ruc").join("test").join("nc_for_option");
    let st = Command::new(&seed).current_dir(root())
        .args(["build", "bootstrap/native_compiler/main.ru", "-o", nc.to_str().unwrap()]).output().unwrap();
    assert!(st.status.success(), "seed rebuild failed: {}", String::from_utf8_lossy(&st.stderr));
    make_executable(&nc);
    for (name, expected) in [("tests/benchmark/t6.ru", "7"), ("tests/benchmark/t7.ru", "3")] {
        let elf = root().join(".ruc").join("test").join(format!("{}.elf", name.replace('/', "_")));
        let st = Command::new(&nc).current_dir(root())
            .args(["build", name, "-o", elf.to_str().unwrap()]).output().unwrap();
        assert!(st.status.success(), "native_compiler build {} failed: {}",
            name, String::from_utf8_lossy(&st.stderr));
        make_executable(&elf);
        let out = Command::new(&elf).output().unwrap();
        assert!(out.status.success(), "native_compiler output {} failed", name);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected, "{}", name);
    }
}

#[test]
fn Stage1覆盖完整核心语法() {
    let src = r#"
// 综合语法回归：Stage1 与 Stage0 必须逐字节一致
/* 外层 /* 内层嵌套 */ 结束 */
use std::io;
use std::json;
use std::str;

var 全局计数 = 0;
var 全局前缀 = "值";
let 全局表 = {"甲": 1, "乙": 2};

fn 累加(xs: list) -> int {
    var s = 0;
    for x in xs {
        if x % 2 == 0 { continue; }
        if x > 15 { break; }
        s = s + x;
    }
    return s;
}

fn 修改全局(n: int) -> int {
    全局计数 = 全局计数 + n;
    全局前缀 = 全局前缀 + "!";
    return 全局计数;
}

fn 区间和(n: int) -> int {
    var s = 0;
    for i in 0..n {
        s = s + i;
    }
    return s;
}

fn 测试作用域() -> int {
    let a = 1;
    var out = 0;
    if a == 1 {
        let a = 10;
        out = a;
    } else if a == 2 {
        out = 20;
    } else {
        out = 30;
    }
    return out + a;
}

fn 数字与字符() -> str {
    let 十六 = 0x1F;
    let 二进 = 0b1010;
    let 千 = 1_000;
    let 字 = '中';
    return "" + str(十六 + 二进 + 千) + 字 + "\u{4e2d}";
}

#[needs(fs, io, json)]#[needs(io, json)]
fn main() {
    var 未初始化;
    let 数据 = json::parse("[3, 4, 5]");
    let 文本 = json::stringify(数据);
    let xs = [1, 2, 3, 4, 16, 20];
    println("累加=" + str(累加(xs)));
    println("全局=" + str(修改全局(5)) + "," + str(修改全局(2)) + "," + 全局前缀 + "," + str(全局计数));
    println("区间=" + str(区间和(10)));
    println("作用域=" + str(测试作用域()));
    println("数字=" + 数字与字符());
    println("JSON=" + 文本);
    let 空 = 未初始化 + len("如lang");
    println("空=" + str(空));
    let 列表 = [1, 2, 3];
    列表[1] = 9;
    println("列表=" + str(列表) + "，" + get(全局表, "甲") + "");
}
"#;
    let p = temp_file("stage1_full.ru", src);
    let p_s = p.to_str().unwrap();
    let s0 = root().join(".ruc").join("test").join("stage1_full_s0.rubc");
    let s1 = root().join(".ruc").join("test").join("stage1_full_s1.rubc");
    let stage1 = root().join(".ruc").join("test").join("stage1_test.rubc");
    let (ok, _, err) = run_cli(&["build", "bootstrap/stage1/main.ru", "-o", stage1.to_str().unwrap()]);
    assert!(ok, "构建 Stage1 失败：{}", err);
    let (ok, _, err) = run_cli(&["build", p_s, "-o", s0.to_str().unwrap()]);
    assert!(ok, "Stage0 编译失败：{}", err);
    let (ok, _, err) = run_cli(&["run-bc", stage1.to_str().unwrap(), "--", p_s, s1.to_str().unwrap()]);
    assert!(ok, "Stage1 编译失败：{}", err);
    let b0 = fs::read(&s0).unwrap();
    let b1 = fs::read(&s1).unwrap();
    assert_eq!(b0, b1, "Stage1 与 Stage0 对完整核心语法的字节码必须逐字节一致");
    let (ok0, out0, err0) = run_cli(&["run-bc", s0.to_str().unwrap()]);
    let (ok1, out1, err1) = run_cli(&["run-bc", s1.to_str().unwrap()]);
    assert!(ok0, "Stage0 产物执行失败：{}", err0);
    assert!(ok1, "Stage1 产物执行失败：{}", err1);
    assert_eq!(out0, out1, "两份字节码执行输出必须一致");
    assert!(out0.contains("全局=5,7,值!!,7"), "{}", out0);
    assert!(out0.contains("数字=1041中中"), "{}", out0);
}

#[test]
fn Stage1语义诊断使用英文消息() {
    let stage1 = root().join(".ruc").join("test").join("stage1_diag_test.rubc");
    let (ok, _, err) = run_cli(&["build", "bootstrap/stage1/main.ru", "-o", stage1.to_str().unwrap()]);
    assert!(ok, "构建 Stage1 失败：{}", err);
    let cases: &[(&str, &str, &str)] = &[
        ("stage1_bad_var.ru", "#[needs(fs)]
fn main() { println(未知变量); }\n", "semantic: undefined variable `未知变量`"),
        ("stage1_bad_type.ru", "#[needs(fs)]
fn main() { let x: int = \"文字\"; }\n", "semantic: variable `x` is annotated as `int`"),
        ("stage1_bad_arity.ru", "fn f(a: int) -> int { return a; }\n#[needs(fs)]\nfn main() { f(); }\n", "semantic: call to `f` expects 1 arguments, got 0"),
        ("stage1_bad_fn.ru", "#[needs(fs)]
fn main() { 不存在(); }\n", "semantic: undefined function `不存在`"),
        ("stage1_bad_mod.ru", "use foo::bar;\n#[needs(fs)]\nfn main() {}\n", "semantic: unknown standard library module"),
        ("stage1_bad_ret.ru", "fn f() -> int { let x = 1; }\n#[needs(fs)]\nfn main() {}\n", "semantic: function `f` declares return type `int` but its body has no `return` statement"),
        ("stage1_bad_width.ru", "#[needs(fs)]
fn main() { let x: u8 = 300; }\n", "semantic: integer literal 300 does not fit in `u8`"),
        ("stage1_bad_width_assign.ru", "#[needs(fs)]
fn main() { var x: u8 = 1; x = 300; }\n", "semantic: integer literal 300 does not fit in `u8`"),
        ("stage1_bad_width_return.ru", "fn f() -> u8 { return 300; }\n#[needs(fs)]\nfn main() {}\n", "semantic: integer literal 300 does not fit in `u8`"),
        ("stage1_bad_array.ru", "#[needs(fs)]
fn main() { let xs: [u8; 3] = [1, 2]; }\n", "semantic: array type expects 3 elements, got 2"),
    ];
    for (name, src, needle) in cases {
        let p = temp_file(name, src);
        let out_bc = root().join(".ruc").join("test").join(name.replace(".ru", ".rubc"));
        let _ = fs::remove_file(&out_bc);
        let (ok, out, err) = run_cli(&[
            "run-bc", stage1.to_str().unwrap(), "--", p.to_str().unwrap(), out_bc.to_str().unwrap(),
        ]);
        let all = format!("{}{}", out, err);
        assert!(!ok, "Stage1 应拒绝非法源码 {}：{}", name, all);
        assert!(all.contains("line ") && all.contains(", column "), "诊断应带行列 {}：{}", name, all);
        assert!(all.contains(needle), "诊断应说明原因 {}：{}", name, all);
        assert!(!out_bc.exists(), "诊断失败时不应写出字节码 {}", name);
    }
}

#[test]
fn Stage1工具链与IR导出() {
    let stage1 = root().join(".ruc").join("test").join("stage1_cli_test.rubc");
    let (ok, _, err) = run_cli(&["build", "bootstrap/stage1/main.ru", "-o", stage1.to_str().unwrap()]);
    assert!(ok, "构建 Stage1 失败：{}", err);
    let src = r#"
use std::io;
let 全局 = "你好\n\t\"引号\"\\反斜杠";
#[test]
fn 自测() -> unit { }
#[needs(io)]
fn 带参(a: int, 文本: str) -> str {
    return 文本 + str(a);
}
#[needs(fs, io)]#[needs(io)]
fn main() {
    println(全局 + 带参(7, "值"));
}
"#;
    let p = temp_file("stage1_cli.ru", src);
    let p_s = p.to_str().unwrap();
    let s1 = stage1.to_str().unwrap();
    let s0 = root().join(".ruc").join("test").join("stage1_cli_s0.rubc");
    let s1_out = root().join(".ruc").join("test").join("stage1_cli_s1.rubc");
    let (ok, _, err) = run_cli(&["build", p_s, "-o", s0.to_str().unwrap()]);
    assert!(ok, "Stage0 编译失败：{}", err);
    let (ok, out, err) = run_cli(&["run-bc", s1, "--", "build", p_s, "-o", s1_out.to_str().unwrap()]);
    assert!(ok, "Stage1 build 失败：{}{}", out, err);
    assert_eq!(fs::read(&s0).unwrap(), fs::read(&s1_out).unwrap(), "Stage1 build 字节码必须一致");

    let default_out = root().join(".ruc").join("test").join("stage1_cli.rubc");
    let _ = fs::remove_file(&default_out);
    let (ok, out, err) = run_cli(&["run-bc", s1, "--", "build", p_s]);
    assert!(ok, "Stage1 默认输出路径失败：{}{}", out, err);
    assert_eq!(fs::read(&s0).unwrap(), fs::read(&default_out).unwrap(), "Stage1 默认输出应写到同名 .rubc");
    let _ = fs::remove_file(&default_out);

    let (ok, out, err) = run_cli(&["run-bc", s1, "--", "check", p_s]);
    let all = format!("{}{}", out, err);
    assert!(ok, "Stage1 check 应通过：{}", all);
    assert!(all.contains("check passed"), "{}", all);

    for flag in ["--symbols", "--json"] {
        let (ok0, o0, e0) = run_cli(&["ir", p_s, flag]);
        assert!(ok0, "Stage0 ir {} 失败：{}", flag, e0);
        let (ok1, o1, e1) = run_cli(&["run-bc", s1, "--", "ir", p_s, flag]);
        assert!(ok1, "Stage1 ir {} 失败：{}{}", flag, o1, e1);
        assert!(!o0.is_empty(), "Stage0 ir {} 输出为空", flag);
        assert_eq!(o0, o1, "Stage1 与 Stage0 的 ir {} 输出必须逐字节一致", flag);
    }

    let (ok, out, err) = run_cli(&["run-bc", s1, "--", "ir", p_s]);
    let all = format!("{}{}", out, err);
    assert!(!ok, "Stage1 ir 无选项应拒绝：{}", all);
    assert!(all.contains("supports only"), "{}", all);
}

#[test]
fn 两代编译器正确处理全局与局部遮蔽() {
    let p = temp_file("shadow_global.ru", r#"
let 基数 = 10;
var 全局 = 基数 + 2;
fn 修改(全局: int) -> int {
    全局 = 全局 + 1;
    if true {
        var 基数 = 20;
        基数 = 基数 + 2;
        println(str(基数));
    }
    return 全局;
}
#[needs(fs)]
fn main() {
    var 基数 = 30;
    基数 = 基数 + 3;
    println(str(修改(4)) + "," + str(基数) + "," + str(全局));
}
"#);
    let dir = root().join(".ruc").join("test");
    let stage1 = dir.join("shadow_stage1.rubc");
    let seed = dir.join("shadow_seed.rubc");
    let compiled = dir.join("shadow_compiled.rubc");
    let (ok, _, err) = run_cli(&["build", "bootstrap/stage1/main.ru", "-o", stage1.to_str().unwrap()]);
    assert!(ok, "构建 Stage1 失败：{}", err);
    let (ok, _, err) = run_cli(&["build", p.to_str().unwrap(), "-o", seed.to_str().unwrap()]);
    assert!(ok, "Stage0 编译失败：{}", err);
    let (ok, out, err) = run_cli(&["run-bc", stage1.to_str().unwrap(), "--", "build", p.to_str().unwrap(), "-o", compiled.to_str().unwrap()]);
    assert!(ok, "Stage1 编译失败：{}{}", out, err);
    assert_eq!(fs::read(&seed).unwrap(), fs::read(&compiled).unwrap());
    let (ok, out, err) = run_cli(&["run-bc", compiled.to_str().unwrap()]);
    assert!(ok, "执行失败：{}", err);
    assert_eq!(out.replace("\r\n", "\n"), "22\n5,33,12\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生OptionResult运行时() {
    let src = temp_file("native_option_result.ru", r#"
use std::option;
use std::result;

#[needs(io, option, result)]
fn main() {
    let a = option::some(42);
    let b = option::none();
    println(str(option::is_some(a)));
    println(str(option::is_none(b)));
    println(str(option::unwrap(a)));
    println(str(option::unwrap_or(b, 99)));
    let r = result::ok(7);
    let e = result::err(8);
    println(str(result::is_ok(r)));
    println(str(result::is_err(e)));
    println(str(result::unwrap(r)));
    println(str(result::unwrap_or(e, 5)));
    println(str(result::unwrap_err(e)));
}
"#);
    let out = root().join(".ruc").join("test").join("native_option_result");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "true\ntrue\n42\n99\ntrue\ntrue\n7\n5\n8\n");

    let bad = temp_file("native_option_bad.ru", r#"
use std::option;
fn main() {
    let x = option::none();
    println(str(option::unwrap(x)));
}
"#);
    let bad_out = root().join(".ruc").join("test").join("native_option_bad");
    assert!(run_cli(&["build", "--native", bad.to_str().unwrap(), "-o", bad_out.to_str().unwrap()]).0);
    make_executable(&bad_out);
    let native = Command::new(&bad_out).output().unwrap();
    assert!(!native.status.success());
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生OptionResult问号错误传播() {
    let src = temp_file("native_try_question.ru", r#"
use std::option;
use std::result;

fn maybe(mode: int) -> option {
    var o = option::some(4);
    if mode == 0 { o = option::none(); }
    let v = o?;
    return option::some(v + 1);
}

fn inner(mode: int) -> result {
    var r = result::ok(10);
    if mode == 0 { r = result::err(7); }
    let x = r?;
    return result::ok(x + 1);
}

fn outer(mode: int) -> result {
    let v = inner(mode)?;
    return result::ok(v * 2);
}

fn main() {
    let o_ok = maybe(1);
    let o_none = maybe(0);
    println(str(option::is_some(o_ok)));
    println(str(option::unwrap(o_ok)));
    println(str(option::is_none(o_none)));

    let r_ok = outer(1);
    let r_err = outer(0);
    println(str(result::is_ok(r_ok)));
    println(str(result::unwrap(r_ok)));
    println(str(result::is_err(r_err)));
    println(str(result::unwrap_err(r_err)));
}
"#);
    let out = root().join(".ruc").join("test").join("native_try_question");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "true\n5\ntrue\ntrue\n22\ntrue\n7\n");

    let bad = temp_file("native_try_bad.ru", r#"
fn main() {
    let x = 1?;
    println(str(x));
}
"#);
    let (ok, _, err) = run_cli(&["check", bad.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("`?` requires an option or result"), "{}", err);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生Map字面量与索引读写() {
    let src = temp_file("native_map_literal.ru", r#"
use std::io;

fn main() {
    let m = {"a": 1, "b": 2, "c": 3};
    println(str(len(m)));
    println(str(m["a"]));
    m["b"] = 20;
    println(str(m["b"]));
    println(str(m["missing"]));
    println(str(has(m, "a")));
    println(str(has(m, "x")));

    let empty = {};
    println(str(len(empty)));
    empty["k"] = 7;
    println(str(empty["k"]));
    println(str(len(empty)));

    let alias = clone(m);
    alias["d"] = 4;
    println(str(alias["d"]));
    println(str(len(alias)));

    let dup = {"x": 1, "x": 2};
    println(str(len(dup)));
    println(str(dup["x"]));

    let labels = {"one": "一", "two": "二"};
    println(labels["two"]);
    labels["three"] = "三";
    println(labels["three"]);
    println(str(has(labels, "one")));
    println(str(has(labels, "four")));

    let by_id = {1: 10, 2: 20};
    by_id[3] = 30;
    println(str(by_id[2]));
    println(str(len(by_id)));
    println(str(has(by_id, 4)));
}
"#);
    let out = root().join(".ruc").join("test").join("native_map_literal");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "3\n1\n20\n0\ntrue\nfalse\n0\n7\n1\n4\n4\n1\n2\n二\n三\ntrue\nfalse\n20\n3\nfalse\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生Range字面量与列表操作() {
    let src = temp_file("native_range_literal.ru", r#"
use std::io;

fn sum_range(start: int, end: int) -> int {
    let xs = start..end;
    var total = 0;
    for x in xs { total = total + x; }
    return total;
}

fn main() {
    let a = 0..4;
    println(str(len(a)));
    println(str(a[0]));
    println(str(a[3]));
    println(str(sum_range(1, 5)));
    let empty = 3..3;
    println(str(len(empty)));
    let neg = -2..2;
    println(str(neg[0]));
    println(str(neg[3]));
    var acc = 0;
    for v in 1..5 { acc = acc + v; }
    println(str(acc));
}
"#);
    let out = root().join(".ruc").join("test").join("native_range_literal");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "4\n0\n3\n10\n0\n-2\n1\n10\n");

    let bad = temp_file("native_range_bad.ru", "fn main() { let r = 4..2; println(str(len(r))); }");
    let bad_out = root().join(".ruc").join("test").join("native_range_bad");
    assert!(run_cli(&["build", "--native", bad.to_str().unwrap(), "-o", bad_out.to_str().unwrap()]).0);
    make_executable(&bad_out);
    let native = Command::new(&bad_out).output().unwrap();
    assert!(!native.status.success());
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生Map内置接口() {
    let src = temp_file("native_map_api.ru", r#"
use std::io;

fn main() {
    let m = {"b": 2, "a": 1, "c": 3};
    let ks = keys(m);
    println(str(len(ks)));
    println(ks[0]);
    println(ks[1]);
    println(ks[2]);
    println(str(get(m, "a")));
    set(m, "b", 20);
    println(str(m["b"]));
    del(m, "a");
    println(str(len(m)));
    println(str(has(m, "a")));
    println(str(get(m, "a")));

    let by_id = {10: 1, 2: 2, 1: 3};
    let ids = keys(by_id);
    println(ids[0]);
    println(ids[1]);
    println(ids[2]);
    del(by_id, 2);
    println(str(len(by_id)));
    println(str(has(by_id, 2)));

    let xs = [5, 6, 7];
    set(xs, 1, 60);
    println(str(get(xs, 1)));
}
"#);
    let out = root().join(".ruc").join("test").join("native_map_api");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "3\na\nb\nc\n1\n20\n2\nfalse\n0\n1\n10\n2\n2\nfalse\n60\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生JsonParse() {
    let src = temp_file("native_json_parse.ru", r#"
use std::io;
use std::json;

fn main() {
    let v = json::parse("{\"a\":1,\"b\":[true,null,\"x\"],\"c\":{\"d\":2}}");
    println(str(v["a"]));
    println(str(v["b"][0]));
    println(str(v["b"][1]));
    println(str(v["b"][2]));
    println(str(v["c"]["d"]));
    println(str(len(v)));
    println(str(len(v["b"])));
    let s = json::parse("\"hi\\u4f60\\u597d\"");
    println(s);
    println(str(json::parse("-42")));
    println(str(json::parse("3.14")));
    println(str(json::parse("1e3")));
    println(str(json::parse("true")));
    println(str(json::parse("false")));
    println(str(json::parse("null")));
}
"#);
    let out = root().join(".ruc").join("test").join("native_json_parse");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "1\ntrue\nnull\nx\n2\n3\n3\nhi你好\n-42\n3\n1\ntrue\nfalse\nnull\n");

    let bad = temp_file("native_json_bad.ru", r#"
use std::json;
fn main() {
    let v = json::parse("{\"a\":");
    println(str(len(v)));
}
"#);
    let bad_out = root().join(".ruc").join("test").join("native_json_bad");
    assert!(run_cli(&["build", "--native", bad.to_str().unwrap(), "-o", bad_out.to_str().unwrap()]).0);
    make_executable(&bad_out);
    let native = Command::new(&bad_out).output().unwrap();
    assert!(!native.status.success());
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生JsonStringify() {
    let src = temp_file("native_json_stringify.ru", r#"
use std::io;
use std::json;

fn main() {
    let v = json::parse("{\"b\":[1,true,null],\"a\":\"hi\\n\\u4f60\"}");
    println(json::stringify(v));
    println(json::stringify(json::parse("42")));
    println(json::stringify(json::parse("[]")));
    println(json::stringify(json::parse("{}")));
    println(json::stringify(json::parse("{\"z\":1,\"a\":{\"x\":2,\"b\":[3]}}")));
    let escaped = json::parse("\"a\\\"b\\\\c\\t\\u0001\"");
    println(json::stringify(escaped));
}
"#);
    let out = root().join(".ruc").join("test").join("native_json_stringify");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "{\"a\":\"hi\\n你\",\"b\":[1,true,null]}\n42\n[]\n{}\n{\"a\":{\"b\":[3],\"x\":2},\"z\":1}\n\"a\\\"b\\\\c\\t\\u0001\"\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生TimeNowMs() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let src = temp_file("native_time_now.ru", r#"
use std::io;
use std::time;

#[needs(time)]
fn main() {
    let a = time::now_ms();
    let b = time::now_ms();
    println(str(a));
    println(str(b));
    println(str(b >= a));
}
"#);
    let out = root().join(".ruc").join("test").join("native_time_now");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
    let native = Command::new(&out).output().unwrap();
    let after = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
    assert!(native.status.success());
    let text = String::from_utf8_lossy(&native.stdout);
    let lines: Vec<&str> = text.trim().split('\n').collect();
    assert_eq!(lines.len(), 3, "{}", text);
    assert_eq!(lines[2], "true", "{}", text);
    let a: i64 = lines[0].parse().unwrap();
    let b: i64 = lines[1].parse().unwrap();
    assert!(b >= a, "{}", text);
    assert!(a >= before - 60_000 && a <= after + 60_000,
        "now_ms out of expected window: before={}, after={}, a={}, b={}", before, after, a, b);
    assert!(b <= after + 60_000, "{}", text);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生TimeSleepMs() {
    let src = temp_file("native_time_sleep.ru", r#"
use std::io;
use std::time;

#[needs(time)]
fn main() {
    let a = time::now_ms();
    time::sleep_ms(20);
    let b = time::now_ms();
    println(str(b - a));
}
"#);
    let out = root().join(".ruc").join("test").join("native_time_sleep");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    let diff: i64 = String::from_utf8_lossy(&native.stdout).trim().parse().unwrap();
    assert!(diff >= 10, "sleep_ms(20) elapsed too short: {}ms", diff);
    assert!(diff < 5_000, "sleep_ms(20) elapsed unexpectedly long: {}ms", diff);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生TimeNowSec() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let src = temp_file("native_time_now_sec.ru", r#"
use std::io;
use std::time;

#[needs(time)]
fn main() {
    let a = time::now_sec();
    let b = time::now_sec();
    println(str(a));
    println(str(b));
    println(str(b >= a));
}
"#);
    let out = root().join(".ruc").join("test").join("native_time_now_sec");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let native = Command::new(&out).output().unwrap();
    let after = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    assert!(native.status.success());
    let text = String::from_utf8_lossy(&native.stdout);
    let lines: Vec<&str> = text.trim().split('\n').collect();
    assert_eq!(lines.len(), 3, "{}", text);
    assert_eq!(lines[2], "true", "{}", text);
    let a: i64 = lines[0].parse().unwrap();
    let b: i64 = lines[1].parse().unwrap();
    assert!(b >= a, "{}", text);
    assert!(a >= before - 60 && a <= after + 60,
        "now_sec out of expected window: before={}, after={}, a={}, b={}", before, after, a, b);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生TimeFormatUtc() {
    let src = temp_file("native_time_format_utc.ru", r#"
use std::io;
use std::time;

#[needs(time)]
fn main() {
    println(time::format_utc(0));
    println(time::format_utc(-1));
    println(time::format_utc(1700000000000));
    println(time::format_utc(951782400000));
    println(time::format_utc(4102444800000));
}
"#);
    let out = root().join(".ruc").join("test").join("native_time_format_utc");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "1970-01-01T00:00:00Z\n1969-12-31T23:59:59Z\n2023-11-14T22:13:20Z\n2000-02-29T00:00:00Z\n2100-01-01T00:00:00Z\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生EnvCwd() {
    let src = temp_file("native_env_cwd.ru", r#"
use std::io;
use std::env;

#[needs(fs, env)]
fn main() {
    println(env::cwd());
}
"#);
    let out = root().join(".ruc").join("test").join("native_env_cwd");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let expected = fs::canonicalize(root()).unwrap();
    let native = Command::new(&out).current_dir(&expected).output().unwrap();
    assert!(native.status.success());
    let actual = String::from_utf8_lossy(&native.stdout).trim().to_string();
    assert!(!actual.is_empty());
    assert_eq!(actual, expected.to_string_lossy());
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生EnvGet() {
    let src = temp_file("native_env_get.ru", r#"
use std::io;
use std::env;

#[needs(env)]
fn main() {
    println(env::get("RULANG_TEST_ENV"));
    println("[" + env::get("RULANG_MISSING_ENV") + "]");
}
"#);
    let out = root().join(".ruc").join("test").join("native_env_get");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out)
        .env("RULANG_TEST_ENV", "hello-世界")
        .env_remove("RULANG_MISSING_ENV")
        .output()
        .unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), "hello-世界\n[]\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生EnvSet() {
    let src = temp_file("native_env_set.ru", r#"
use std::io;
use std::env;

#[needs(env)]
fn main() {
    env::set("RULANG_SET_TEST", "value-世界");
    println(env::get("RULANG_SET_TEST"));
    env::set("RULANG_SET_TEST", "updated");
    println(env::get("RULANG_SET_TEST"));
    env::set("RULANG_NUM", 42);
    println(env::get("RULANG_NUM"));
    println("[" + env::get("RULANG_NEVER_SET") + "]");
}
"#);
    let out = root().join(".ruc").join("test").join("native_env_set");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out)
        .env_remove("RULANG_SET_TEST")
        .env_remove("RULANG_NUM")
        .env_remove("RULANG_NEVER_SET")
        .output()
        .unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), "value-世界\nupdated\n42\n[]\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生EnvAll() {
    let src = temp_file("native_env_all.ru", r#"
use std::io;
use std::env;

#[needs(env)]
fn main() {
    env::set("RULANG_ALL_TEST", "value-世界");
    let m = env::all();
    println(str(has(m, "RULANG_ALL_TEST")));
    println(m["RULANG_ALL_TEST"]);
    println(str(has(m, "RULANG_FROM_OS")));
    println(m["RULANG_FROM_OS"]);
    println(str(has(m, "RULANG_ALL_MISSING")));
}
"#);
    let out = root().join(".ruc").join("test").join("native_env_all");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out)
        .env("RULANG_FROM_OS", "from-os")
        .env_remove("RULANG_ALL_TEST")
        .env_remove("RULANG_ALL_MISSING")
        .output()
        .unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "true\nvalue-世界\ntrue\nfrom-os\nfalse\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生HashFnv1a() {
    let src = temp_file("native_hash_fnv1a.ru", r#"
use std::io;
use std::hash;

fn main() {
    println(hash::fnv1a(""));
    println(hash::fnv1a("hello"));
    println(hash::fnv1a("你好😀"));
    println(hash::fnv1a(42));
    println(hash::fnv1a(true));
}
"#);
    let out = root().join(".ruc").join("test").join("native_hash_fnv1a");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "cbf29ce484222325\na430d84680aabd0b\n70f279a87009820a\n07ee7e07b4b19223\n5b5c98ef514dbfa5\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生HashSha256() {
    let src = temp_file("native_hash_sha256.ru", r#"
use std::io;
use std::hash;

fn main() {
    println(hash::sha256(""));
    println(hash::sha256("abc"));
    println(hash::sha256("hello"));
    println(hash::sha256("你好😀"));
    println(hash::sha256(42));
    println(hash::sha256("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
}
"#);
    let out = root().join(".ruc").join("test").join("native_hash_sha256");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824\n3fe21f1528f50ff70f66dcc897c54e682d482fb0b40155d0b6b3b90d5dd0c17f\n73475cb40a568e8da8a045ced110137e159f890ac4da883b6b17dc651b3a8049\n2816597888e4a0d3a36b82b83316ab32680eb8f00f8cd3b904d681246d285a0e\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生EncodingHexEncode() {
    let src = temp_file("native_encoding_hex.ru", r#"
use std::io;
use std::encoding;

fn main() {
    println(encoding::hex_encode(""));
    println(encoding::hex_encode("abc"));
    println(encoding::hex_encode("你好"));
    println(encoding::hex_encode(42));
    println(encoding::hex_encode(true));
}
"#);
    let out = root().join(".ruc").join("test").join("native_encoding_hex");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "\n616263\ne4bda0e5a5bd\n3432\n74727565\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生EncodingHexDecode() {
    let src = temp_file("native_encoding_hex_decode.ru", r#"
use std::io;
use std::encoding;
use std::bytes;

fn main() {
    let b = encoding::hex_decode("616263");
    println(str(len(b)));
    println(bytes::to_str(b));
    let u = encoding::hex_decode("e4bda0e5a5bd");
    println(str(len(u)));
    println(bytes::to_str(u));
    println(str(len(encoding::hex_decode(""))));
    println(bytes::to_str(encoding::hex_decode("4A6b")));
}
"#);
    let out = root().join(".ruc").join("test").join("native_encoding_hex_decode");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), "3\nabc\n6\n你好\n0\nJk\n");

    let bad = temp_file("native_encoding_hex_bad.ru", r#"
use std::encoding;
use std::io;
fn main() {
    let b = encoding::hex_decode("0g");
    println(str(len(b)));
}
"#);
    let bad_out = root().join(".ruc").join("test").join("native_encoding_hex_bad");
    assert!(run_cli(&["build", "--native", bad.to_str().unwrap(), "-o", bad_out.to_str().unwrap()]).0);
    make_executable(&bad_out);
    let native = Command::new(&bad_out).output().unwrap();
    assert!(!native.status.success());
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生EncodingBase64Encode() {
    let src = temp_file("native_encoding_base64.ru", r#"
use std::io;
use std::encoding;

fn main() {
    println(encoding::base64_encode(""));
    println(encoding::base64_encode("f"));
    println(encoding::base64_encode("fo"));
    println(encoding::base64_encode("foo"));
    println(encoding::base64_encode("hello"));
    println(encoding::base64_encode("你好"));
    println(encoding::base64_encode(42));
}
"#);
    let out = root().join(".ruc").join("test").join("native_encoding_base64");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "\nZg==\nZm8=\nZm9v\naGVsbG8=\n5L2g5aW9\nNDI=\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生EncodingBase64Decode() {
    let src = temp_file("native_encoding_base64_decode.ru", r#"
use std::io;
use std::encoding;
use std::bytes;

fn main() {
    println(bytes::to_str(encoding::base64_decode("")));
    println(bytes::to_str(encoding::base64_decode("Zg==")));
    println(bytes::to_str(encoding::base64_decode("Zm8=")));
    println(bytes::to_str(encoding::base64_decode("Zm9v")));
    println(bytes::to_str(encoding::base64_decode("aGVsbG8=")));
    println(bytes::to_str(encoding::base64_decode("5L2g5aW9")));
    println(str(len(encoding::base64_decode(" Y W J j\n"))));
    println(bytes::to_str(encoding::base64_decode("YWJj")));
}
"#);
    let out = root().join(".ruc").join("test").join("native_encoding_base64_decode");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout),
        "\nf\nfo\nfoo\nhello\n你好\n3\nabc\n");

    let bad = temp_file("native_encoding_base64_bad.ru", r#"
use std::encoding;
use std::io;
fn main() {
    let b = encoding::base64_decode("!");
    println(str(len(b)));
}
"#);
    let bad_out = root().join(".ruc").join("test").join("native_encoding_base64_bad");
    assert!(run_cli(&["build", "--native", bad.to_str().unwrap(), "-o", bad_out.to_str().unwrap()]).0);
    make_executable(&bad_out);
    let native = Command::new(&bad_out).output().unwrap();
    assert!(!native.status.success());
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生RandInt() {
    let src = temp_file("native_rand_int.ru", r#"
use std::io;
use std::rand;

#[needs(rand)]
fn main() {
    var i = 0;
    while i < 128 {
        println(str(rand::int(-13, 29)));
        i = i + 1;
    }
    println(str(rand_int(0, 2)));
}
"#);
    let out = root().join(".ruc").join("test").join("native_rand_int");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    let values: Vec<i64> = String::from_utf8_lossy(&native.stdout)
        .lines().map(|line| line.parse().unwrap()).collect();
    assert_eq!(values.len(), 129);
    for value in &values[..128] {
        assert!((*value >= -13 && *value < 29), "rand::int value out of range: {}", value);
    }
    assert!(values[128] == 0 || values[128] == 1, "rand_int alias out of range: {}", values[128]);

    let bad = temp_file("native_rand_int_bad.ru", r#"
use std::io;
use std::rand;

#[needs(rand)]
fn main() {
    println(str(rand::int(7, 7)));
}
"#);
    let bad_out = root().join(".ruc").join("test").join("native_rand_int_bad");
    assert!(run_cli(&["build", "--native", bad.to_str().unwrap(), "-o", bad_out.to_str().unwrap()]).0);
    make_executable(&bad_out);
    let native = Command::new(&bad_out).output().unwrap();
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&native.stderr).contains("invalid argument"));

    let (ok, _, err) = run_cli(&["run", bad.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("rand::int(lo, hi) requires hi > lo"), "{}", err);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生RandBytes() {
    let src = temp_file("native_rand_bytes.ru", r#"
use std::io;
use std::rand;
use std::bytes;

#[needs(rand)]
fn main() {
    let a = rand::bytes(64);
    let b = rand::bytes(64);
    println(str(len(a)));
    println(str(len(rand::bytes(0))));
    println(str(len(rand_bytes(7))));
    var same = true;
    var i = 0;
    while i < 64 {
        if bytes::get(a, i) != bytes::get(b, i) {
            same = false;
        }
        i = i + 1;
    }
    println(str(same));
}
"#);
    let out = root().join(".ruc").join("test").join("native_rand_bytes");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), "64\n0\n7\nfalse\n");

    let bad = temp_file("native_rand_bytes_bad.ru", r#"
use std::io;
use std::rand;

#[needs(rand)]
fn main() {
    println(str(len(rand::bytes(-1))));
}
"#);
    let bad_out = root().join(".ruc").join("test").join("native_rand_bytes_bad");
    assert!(run_cli(&["build", "--native", bad.to_str().unwrap(), "-o", bad_out.to_str().unwrap()]).0);
    make_executable(&bad_out);
    let native = Command::new(&bad_out).output().unwrap();
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&native.stderr).contains("invalid argument"));
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生TestingSeed与VM一致() {
    let src = temp_file("native_testing_seed.ru", r#"
use std::io;
use std::rand;
use std::testing;
use std::bytes;

#[needs(rand)]
fn main() {
    testing::seed(12345);
    println(str(rand::int(-1000, 1000)));
    println(str(rand::int(0, 10)));
    let b = rand::bytes(8);
    println(str(bytes::get(b, 0)));
    println(str(bytes::get(b, 3)));
    println(str(bytes::get(b, 7)));
    testing::seed(12345);
    println(str(rand::int(-1000, 1000)));
}
"#);
    let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(vm_ok, "{}", vm_err);
    let out = root().join(".ruc").join("test").join("native_testing_seed");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生RandShuffle与Pick() {
    let src = temp_file("native_rand_shuffle_pick.ru", r#"
use std::io;
use std::rand;
use std::testing;

#[needs(rand)]
fn main() {
    testing::seed(2026);
    let xs = [1, 2, 3, 4, 5, 6];
    shuffle(xs);
    println(str(xs[0]) + "," + str(xs[1]) + "," + str(xs[2]) + "," + str(xs[3]) + "," + str(xs[4]) + "," + str(xs[5]));
    println(str(rand::pick(xs)));
    let words = ["甲", "乙", "丙", "丁"];
    rand::shuffle(words);
    println(words[0] + words[1] + words[2] + words[3]);
    println(rand::pick(words));
}
"#);
    let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(vm_ok, "{}", vm_err);
    let out = root().join(".ruc").join("test").join("native_rand_shuffle_pick");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生CorePanicConcat与IOExit() {
    let src = temp_file("native_core_io.ru", r#"
use std::io;
use std::bytes;

fn main() {
    let a = bytes::from_str("ru");
    let b = bytes::from_str("lang");
    println(bytes::to_str(concat(a, b)));
    exit(7);
    println("unreachable");
}
"#);
    let out = root().join(".ruc").join("test").join("native_core_io");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert_eq!(native.status.code(), Some(7));
    assert_eq!(String::from_utf8_lossy(&native.stdout), "rulang\n");

    let panic_src = temp_file("native_core_panic.ru", r#"
use std::io;

fn main() {
    panic("boom");
}
"#);
    let panic_out = root().join(".ruc").join("test").join("native_core_panic");
    assert!(run_cli(&["build", "--native", panic_src.to_str().unwrap(), "-o", panic_out.to_str().unwrap()]).0);
    make_executable(&panic_out);
    let native = Command::new(&panic_out).output().unwrap();
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&native.stderr).contains("boom"));
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生StrChars() {
    let src = temp_file("native_str_chars.ru", r#"
use std::io;
use std::str;

fn main() {
    let chars = str::chars("a你😀");
    println(str(len(chars)));
    println(str::join(chars, "|"));
    println(str(len(str::chars(""))));
}
"#);
    let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(vm_ok, "{}", vm_err);
    let out = root().join(".ruc").join("test").join("native_str_chars");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生IOInput() {
    use std::io::Write;
    let src = temp_file("native_io_input.ru", r#"
use std::io;

#[needs(process)]
fn main() {
    let first = input("first>");
    let second = input();
    println("[" + first + "|" + second + "]");
}
"#);
    let out = root().join(".ruc").join("test").join("native_io_input");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let mut child = Command::new(&out)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(b"hello\r\nworld\n").unwrap();
    child.stdin.take();
    let native = child.wait_with_output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), "first>[hello|world]\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生IOArgs() {
    let src = temp_file("native_io_args.ru", r#"
use std::io;
use std::str;

fn main() {
    let a = args();
    println(str(len(a)));
    println(str::join(a, "|"));
}
"#);
    let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap(), "--", "alpha", "two words", "你好"]);
    assert!(vm_ok, "{}", vm_err);
    let out = root().join(".ruc").join("test").join("native_io_args");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).args(["alpha", "two words", "你好"]).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生Fs存在性与目录操作() {
    let probe = root().join(".ruc").join("test").join("native_fs_probe_dir");
    let _ = fs::remove_dir_all(&probe);
    let src = temp_file("native_fs_io.ru", r#"
use std::io;
use std::fs;

#[needs(fs)]
fn main() {
    let p = ".ruc/test/native_fs_probe_dir";
    println(str(fs::exists(p)));
    fs::mkdir(p);
    println(str(fs::exists(p)));
    fs::remove(p);
    println(str(fs::exists(p)));
}
"#);
    let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(vm_ok, "{}", vm_err);
    let out = root().join(".ruc").join("test").join("native_fs_io");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out);
    let _ = fs::remove_dir_all(&probe);
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn 原生Fs列出目录() {
    let probe = root().join(".ruc").join("test").join("native_fs_list_probe");
    let _ = fs::remove_dir_all(&probe);
    let src = temp_file("native_fs_list.ru", r#"
use std::io;
use std::fs;
use std::str;

#[needs(fs)]
fn main() {
    let p = ".ruc/test/native_fs_list_probe";
    fs::mkdir(p);
    fs::write_file(p + "/b.txt", "B");
    fs::write_file(p + "/a.txt", "A");
    println(str::join(fs::list_dir(p), ","));
    fs::remove(p + "/a.txt");
    fs::remove(p + "/b.txt");
    fs::remove(p);
}
"#);
    let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(vm_ok, "{}", vm_err);
    let output_name = if cfg!(target_os = "windows") { "native_fs_list.exe" } else { "native_fs_list" };
    let out = root().join(".ruc").join("test").join(output_name);
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    #[cfg(unix)]
    {
        make_executable(&out);
    }
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out);
    let _ = fs::remove_dir_all(&probe);

    #[cfg(target_os = "linux")]
    for target in ["linux-aarch64", "windows", "windows-aarch64", "macos-x86_64", "macos-aarch64"] {
        let cross = root().join(".ruc").join("test").join(format!("native_fs_list_{}", target));
        let (ok, _, err) = run_cli(&["build", "--native", "--target", target,
            src.to_str().unwrap(), "-o", cross.to_str().unwrap()]);
        assert!(ok, "list_dir 必须能为 {} 生成原生产物：{}", target, err);
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生容器显示与VM一致() {
    let src = temp_file("native_display.ru", r#"
use std::io;

fn main() {
    let nums = [3, 1, 2];
    let names = ["乙", "甲"];
    let raw = bytes_of("你好");
    let mapping = {"乙": 2, "甲": 1};
    let indexed = {2: "二", 1: "一"};
    println(str(nums));
    println(str(names));
    println(str(raw));
    println(str([raw]));
    println(str(mapping));
    println(str(indexed));
}
"#);
    let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(vm_ok, "{}", vm_err);
    let out = root().join(".ruc").join("test").join("native_display");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生顶层全局与示例输出一致() {
    let src = root().join("examples").join("native_integer.ru");
    let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(vm_ok, "{}", vm_err);
    let out = root().join(".ruc").join("test").join("native_integer");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生任务通道与VM一致() {
    let src = root().join("examples").join("channels.ru");
    let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(vm_ok, "{}", vm_err);
    let out = root().join(".ruc").join("test").join("native_channels");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生并发任务结果与VM一致() {
    let src = root().join("examples").join("concurrency.ru");
    let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(vm_ok, "{}", vm_err);
    let out = root().join(".ruc").join("test").join("native_concurrency");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    let vm_text = vm_out;
    let native_text = String::from_utf8_lossy(&native.stdout);
    assert_eq!(
        native_text.lines().next(),
        vm_text.lines().next(),
        "并发任务结果必须与 VM 一致"
    );
    assert!(native_text.lines().nth(1).unwrap_or("").starts_with("parallel time = "));
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生动态任务名与VM一致() {
    let src = temp_file("native_task_dynamic.ru", r#"
use std::io;
use std::task;

fn double(x: int) -> int {
    return x * 2;
}

#[needs(task)]
fn main() {
    let name = "dou" + "ble";
    let t = task::spawn(name, [21]);
    println(str(task::join(t)));
}
"#);
    let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(vm_ok, "{}", vm_err);
    let out = root().join(".ruc").join("test").join("native_task_dynamic");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out);

    let bad = temp_file("native_task_missing.ru", r#"
use std::io;
use std::task;

#[needs(task)]
fn main() {
    let name = "no" + "pe";
    let t = task::spawn(name, [1]);
    println(str(task::join(t)));
}
"#);
    let bad_out = root().join(".ruc").join("test").join("native_task_missing");
    assert!(run_cli(&["build", "--native", bad.to_str().unwrap(), "-o", bad_out.to_str().unwrap()]).0);
    make_executable(&bad_out);
    let missing = Command::new(&bad_out).output().unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("task function not found"));
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生任务线程真正并行休眠() {
    let src = temp_file("native_task_parallel.ru", r#"
use std::io;
use std::task;
use std::time;

#[needs(time)]
fn nap(x: int) -> int {
    sleep_ms(120);
    return x;
}

#[needs(task, time)]#[needs(task)]
fn main() {
    let start = now_ms();
    let a = task::spawn("nap", [1]);
    let b = task::spawn("nap", [2]);
    let x = task::join(a);
    let y = task::join(b);
    println(str(now_ms() - start));
    println(str(x + y));
}
"#);
    let out = root().join(".ruc").join("test").join("native_task_parallel");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    let text = String::from_utf8_lossy(&native.stdout);
    let elapsed: i64 = text.lines().next().unwrap().parse().unwrap();
    assert!(elapsed < 200, "线程任务应并行休眠，实际耗时 {} ms", elapsed);
    assert_eq!(text.lines().nth(1), Some("3"));
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生任务重复join报错() {
    let src = temp_file("native_task_join_twice.ru", r#"
use std::io;
use std::task;

fn one() -> int {
    return 1;
}

#[needs(task)]
fn main() {
    let t = task::spawn("one", []);
    println(str(task::join(t)));
    println(str(task::join(t)));
}
"#);
    let out = root().join(".ruc").join("test").join("native_task_join_twice");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&native.stderr).contains("task already joined"));
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生任务wait_all等待结果() {
    let src = temp_file("native_task_wait_all.ru", r#"
use std::io;
use std::task;

#[needs(task)]
fn send_one(ch: int) -> int {
    task::send(ch, 9);
    return 1;
}

#[needs(task)]
fn main() {
    let ch = task::chan();
    let t = task::spawn("send_one", [ch]);
    task::wait_all();
    println(str(task::recv(ch)));
}
"#);
    let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(vm_ok, "{}", vm_err);
    let out = root().join(".ruc").join("test").join("native_task_wait_all");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生Fs读写与追加() {
    let probe = root().join(".ruc").join("test").join("native_fs_rw_probe.txt");
    let _ = fs::remove_file(&probe);
    let src = temp_file("native_fs_rw_io.ru", r#"
use std::io;
use std::fs;
use std::bytes;

#[needs(fs)]
fn main() {
    let p = ".ruc/test/native_fs_rw_probe.txt";
    println(str(write_file(p, "hello")));
    println(read_file(p));
    println(str(write_bytes(p, bytes_of("世界"))));
    println(str(len(std::fs::read_bytes(p))));
    println(str(append_file(p, "!")));
    println(read_file(p));
    println(str(fs::exists(p)));
    fs::remove(p);
    println(str(fs::exists(p)));
}
"#);
    let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(vm_ok, "{}", vm_err);
    let out = root().join(".ruc").join("test").join("native_fs_rw_io");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out);
    let _ = fs::remove_file(&probe);
}

#[test]
fn 字节码加载器拒绝非法输入() {
    let src = temp_file("rubc_validate.ru", r#"
use std::io;
#[needs(fs, io)]#[needs(io)]
fn main() {
    var a = 1;
    if a > 0 { a = a + 1; }
    println(str(a));
}
"#);
    let good = root().join(".ruc").join("test").join("rubc_validate.rubc");
    let (ok, _, err) = run_cli(&["build", src.to_str().unwrap(), "-o", good.to_str().unwrap()]);
    assert!(ok, "build failed: {}", err);
    let base = fs::read(&good).unwrap();
    let (ok, out, _) = run_cli(&["run-bc", good.to_str().unwrap()]);
    assert!(ok, "valid bytecode should run: {}", out);

    fn u32_at(b: &[u8], p: usize) -> usize {
        u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize
    }
    let n_consts = u32_at(&base, 8);
    let mut p = 12usize;
    for _ in 0..n_consts {
        let tag = base[p];
        p += 1;
        match tag {
            0 => p += 8,
            1 => p += 1,
            _ => { let l = u32_at(&base, p); p += 4 + l; }
        }
    }
    let n_funcs = u32_at(&base, p);
    p += 4;
    let mut code_starts = Vec::new();
    let mut code_lens = Vec::new();
    for _ in 0..n_funcs {
        p += 4 + 2 + 2;
        let len = u32_at(&base, p);
        p += 4;
        code_starts.push(p);
        code_lens.push(len);
        p += len * 16;
    }
    let entry_off = p;
    let cs = code_starts[0];
    let clen = code_lens[0];
    let find_op = |op: u8| -> usize {
        for i in 0..clen {
            let off = cs + i * 16;
            if base[off] == op { return off; }
        }
        panic!("opcode {} not found in test bytecode", op);
    };
    let write_bad = |name: &str, bytes: Vec<u8>| -> String {
        let path = root().join(".ruc").join("test").join(name);
        fs::write(&path, bytes).unwrap();
        let (ok, _, err) = run_cli(&["run-bc", path.to_str().unwrap()]);
        assert!(!ok, "{} should be rejected", name);
        err
    };

    let mut b = base.clone();
    b[0] = b'X';
    assert!(write_bad("rubc_bad_magic.rubc", b).contains("RUBC0001"));

    let mut b = base.clone();
    b.push(0);
    assert!(write_bad("rubc_trailing.rubc", b).contains("trailing"));

    let mut b = base.clone();
    b[cs] = 250;
    assert!(write_bad("rubc_bad_op.rubc", b).contains("opcode"));

    let mut b = base.clone();
    let off = find_op(1);
    b[off + 4..off + 8].copy_from_slice(&0xFFFFu32.to_le_bytes());
    assert!(write_bad("rubc_bad_const.rubc", b).contains("constant index"));

    let mut b = base.clone();
    let off = find_op(2);
    b[off + 2..off + 4].copy_from_slice(&0xFFFFu16.to_le_bytes());
    assert!(write_bad("rubc_bad_slot.rubc", b).contains("local slot"));

    let mut b = base.clone();
    let joff = (0..clen).map(|i| cs + i * 16)
        .find(|&off| base[off] == 24 || base[off] == 25).expect("jump instruction");
    b[joff + 4..joff + 8].copy_from_slice(&9999u32.to_le_bytes());
    assert!(write_bad("rubc_bad_jump.rubc", b).contains("jump target"));

    let mut b = base.clone();
    b[entry_off..entry_off + 4].copy_from_slice(&999u32.to_le_bytes());
    assert!(write_bad("rubc_bad_entry.rubc", b).contains("entry function index"));

    // 随机字节输入不应 panic
    let mut rng = 0x9e3779b97f4a7c15u64;
    for i in 0..20 {
        let mut junk = base.clone();
        for _ in 0..3 {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            let idx = (rng as usize) % junk.len();
            junk[idx] ^= (rng >> 8) as u8;
        }
        let path = root().join(".ruc").join("test").join(format!("rubc_junk_{}.rubc", i));
        fs::write(&path, junk).unwrap();
        let _ = run_cli(&["run-bc", path.to_str().unwrap()]);
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 随机程序差分VM与原生() {
    fn next(seed: &mut u64) -> u64 {
        let mut x = *seed;
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        *seed = x;
        x
    }
    fn gen_expr(seed: &mut u64, depth: u32) -> String {
        if depth == 0 {
            return format!("{}", (next(seed) % 30) as i64);
        }
        match next(seed) % 3 {
            0 => format!("({} + {})", gen_expr(seed, depth - 1), gen_expr(seed, depth - 1)),
            1 => format!("({} - {})", gen_expr(seed, depth - 1), gen_expr(seed, depth - 1)),
            _ => format!("({} * {})", gen_expr(seed, depth - 1), gen_expr(seed, depth - 1)),
        }
    }
    let mut seed = 0x1234_5678_9abc_def0u64;
    for case in 0..16 {
        let e1 = gen_expr(&mut seed, 2);
        let e2 = gen_expr(&mut seed, 2);
        let n = (next(&mut seed) % 6) + 1;
        let src_text = format!(r#"
use std::io;
fn helper(x: int) -> int {{
    var s = 0;
    for i in 0..{n} {{
        s = s + x + i;
    }}
    return s;
}}
#[needs(io)]
fn main() {{
    let a = {e1};
    let b = {e2};
    println(str(helper(a) + b));
    if a > b {{ println("gt"); }} else {{ println("le"); }}
    let xs = [a, b, a + b];
    push(xs, helper(b));
    println(str(len(xs)) + ":" + str(xs[0]) + ":" + str(xs[3]));
    var k = 0;
    while k < 3 {{ k = k + 1; }}
    println(str(k));
    let m = {{"k": a, "v": b}};
    m["k"] = m["k"] + 1;
    println(str(m["k"]) + "/" + str(len(m)));
    let s = "x=" + str(a);
    println(s + "|" + str(len(s)));
}}
"#);
        let src = temp_file(&format!("fuzz_case_{}.ru", case), &src_text);
        let (vm_ok, vm_out, vm_err) = run_cli(&["run", src.to_str().unwrap()]);
        assert!(vm_ok, "VM failed on fuzz case {}: {}\n{}", case, vm_err, src_text);
        let exe = root().join(".ruc").join("test").join(format!("fuzz_case_{}", case));
        let (ok, _, err) = run_cli(&["build", "--native", src.to_str().unwrap(), "-o", exe.to_str().unwrap()]);
        assert!(ok, "native build failed on fuzz case {}: {}", case, err);
        make_executable(&exe);
        let native = Command::new(&exe).output().unwrap();
        assert!(native.status.success(), "native failed on fuzz case {}: {}", case, src_text);
        assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out,
            "VM/native mismatch on fuzz case {}\n{}", case, src_text);
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn x64指令编码与objdump对照() {
    if Command::new("objdump").arg("--version").output().is_err() { return; }
    let src = root().join("examples").join("native_bench.ru");
    let out = root().join(".ruc").join("test").join("native_bench_objdump");
    assert!(run_cli(&["build", "--native", "--target", "linux", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    let bytes = fs::read(&out).unwrap();
    assert_eq!(&bytes[0..4], b"\x7fELF");
    let e_phoff = u64::from_le_bytes(bytes[0x20..0x28].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes(bytes[0x36..0x38].try_into().unwrap()) as usize;
    let e_phnum = u16::from_le_bytes(bytes[0x38..0x3a].try_into().unwrap()) as usize;
    let mut seg = None;
    for i in 0..e_phnum {
        let p = e_phoff + i * e_phentsize;
        let p_type = u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap());
        let p_flags = u32::from_le_bytes(bytes[p + 4..p + 8].try_into().unwrap());
        let p_offset = u64::from_le_bytes(bytes[p + 8..p + 16].try_into().unwrap()) as usize;
        let p_filesz = u64::from_le_bytes(bytes[p + 32..p + 40].try_into().unwrap()) as usize;
        if p_type == 1 && (p_flags & 1) != 0 {
            seg = Some(bytes[p_offset..p_offset + p_filesz].to_vec());
            break;
        }
    }
    let seg = seg.expect("executable segment");
    let bin = root().join(".ruc").join("test").join("native_bench_text.bin");
    fs::write(&bin, &seg).unwrap();
    let dump = Command::new("objdump")
        .args(["-D", "-b", "binary", "-m", "i386:x86-64", "--start-address=0x1000", bin.to_str().unwrap()])
        .output().unwrap();
    assert!(dump.status.success(), "objdump failed: {}", String::from_utf8_lossy(&dump.stderr));
    let text = String::from_utf8_lossy(&dump.stdout);
    assert!(!text.contains("(bad)"), "objdump 发现无效指令编码");
    let insns = text.lines().filter(|l| l.contains('\t')).count();
    assert!(insns > 50, "objdump 输出指令过少: {}", insns);
}

#[test]
fn 所有权移动检查与显式克隆() {
    let ok_src = temp_file("move_check_ok.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    let xs = [1, 2];
    let ys = clone(xs);
    push(ys, 3);
    println(str(len(xs)) + " " + str(len(ys)));
}
"#);
    let (ok, out, err) = run_cli(&["run", ok_src.to_str().unwrap()]);
    assert!(ok, "{}", err);
    assert_eq!(out.trim(), "2 3");

    let bad_src = temp_file("move_check_bad.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    let xs = [1, 2];
    let ys = xs;
    push(ys, 3);
    println(str(len(xs)));
}
"#);
    let (ok, _, err) = run_cli(&["check", bad_src.to_str().unwrap()]);
    assert!(!ok, "move should be rejected");
    assert!(err.contains("use of moved value `xs`"), "{}", err);
}

#[test]
fn 借用检查与借用逃逸() {
    let move_bad = temp_file("borrow_move_bad.ru", r#"
fn main() {
    let xs = [1, 2];
    let r = &xs;
    println(len(r));
    let ys = xs;
    println(len(ys));
}
"#);
    let (ok, _, err) = run_cli(&["check", move_bad.to_str().unwrap()]);
    assert!(!ok, "move while borrowed should be rejected");
    assert!(err.contains("cannot move `xs` while it is borrowed"), "{}", err);

    let conflict_bad = temp_file("borrow_conflict_bad.ru", r#"
fn main() {
    let xs = [1, 2];
    let a = &xs;
    let b = &mut xs;
    println(len(a) + len(b));
}
"#);
    let (ok, _, err) = run_cli(&["check", conflict_bad.to_str().unwrap()]);
    assert!(!ok, "mutable borrow while shared borrowed should be rejected");
    assert!(err.contains("cannot mutably borrow `xs` while it is already borrowed"), "{}", err);

    let escape_bad = temp_file("borrow_escape_bad.ru", r#"
fn f() -> list {
    let xs = [1, 2];
    return &xs;
}
fn main() { println(len(f())); }
"#);
    let (ok, _, err) = run_cli(&["check", escape_bad.to_str().unwrap()]);
    assert!(!ok, "borrow escape should be rejected");
    assert!(err.contains("borrow cannot escape"), "{}", err);

    let ok_src = temp_file("borrow_ok.ru", r#"
fn main() {
    let xs = [1, 2];
    if true {
        let r = &xs;
        println(len(r));
    }
    let ys = xs;
    println(len(ys));
}
"#);
    let (ok, out, err) = run_cli(&["run", ok_src.to_str().unwrap()]);
    assert!(ok, "{}", err);
    assert_eq!(out.trim(), "2\n2");
}

#[test]
fn 作用域结束插入容器drop() {
    let src = temp_file("drop_insert.ru", r#"
fn build() -> int {
    let xs = [1, 2];
    let m = {"a": 1};
    if true {
        let ys = [3];
        println(len(ys));
    }
    return len(xs) + len(m);
}
fn main() { println(build()); }
"#);
    let (ok, ir, err) = run_cli(&["ir", src.to_str().unwrap(), "--json"]);
    assert!(ok, "{}", err);
    let drops = ir.matches("DROP").count();
    assert!(drops >= 3, "expected DROP instructions for container locals, got {}", drops);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "{}", err);
    assert_eq!(out.trim(), "1\n3");
}

#[test]
fn 循环体区域化与逃逸分析() {
    let isolated = temp_file("region_isolated.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    for i in 0..10 {
        let s = "line " + str(i);
        println(s);
    }
}
"#);
    let (ok, out, err) = run_cli(&["ir", isolated.to_str().unwrap(), "--json"]);
    assert!(ok, "{}", err);
    assert!(out.contains("REGION_ENTER") && out.contains("REGION_EXIT"),
        "isolated loop should be wrapped in a region");

    let escaping = temp_file("region_escaping.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    var acc = "";
    for i in 0..10 {
        acc = acc + "x";
    }
    println(str(len(acc)));
}
"#);
    let (ok, out, err) = run_cli(&["ir", escaping.to_str().unwrap(), "--json"]);
    assert!(ok, "{}", err);
    assert!(!out.contains("REGION_ENTER"), "escaping loop must not be wrapped in a region");

    let (ok, vm_out, err) = run_cli(&["run", isolated.to_str().unwrap()]);
    assert!(ok, "{}", err);
    assert!(vm_out.contains("line 9"), "{}", vm_out);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生返回值槽与逃逸循环体() {
    let src = temp_file("native_return_slot.ru", r#"
use std::io;
fn greet(n: int) -> str { return "hi " + str(n); }
#[needs(io)]
fn main() {
    var i = 0;
    while i < 5 {
        println(greet(i));
        i = i + 1;
    }
    var acc = "";
    for k in 0..3 {
        acc = acc + "x";
    }
    println(acc + " " + greet(9));
}
"#);
    let (vm_ok, vm_out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(vm_ok, "{}", err);
    let out = root().join(".ruc").join("test").join("native_return_slot");
    assert!(run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).0);
    make_executable(&out);
    let native = Command::new(&out).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), vm_out);
}

#[test]
fn 循环内存有界测量() {
    // 自包含循环：每轮迭代的字符串分配在区域退出时回滚，arena 使用量不随迭代次数增长
    let bounded = temp_file("loop_memory_bounded.ru", r#"
use std::io;
use std::testing;
#[needs(io, testing)]
fn main() {
    let xs = 0..100000;
    let before = testing::arena_used();
    for x in xs {
        let s = "abc" + str(x);
        let n = len(s);
    }
    let after = testing::arena_used();
    println(str(after - before));
}
"#);
    let bin = root().join(".ruc").join("test").join("loop_memory_bounded.bin");
    let (ok, _, err) = run_cli(&["build", "--native", bounded.to_str().unwrap(), "-o", bin.to_str().unwrap()]);
    assert!(ok, "{}", err);
    make_executable(&bin);
    let out = Command::new(&bin).output().unwrap();
    assert!(out.status.success());
    let delta = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert_eq!(delta, "0", "isolated loop must not grow the arena, got {}", delta);

    // 对照组：向循环外累积的循环不区域化，arena 会增长，说明测量本身有效
    let growing = temp_file("loop_memory_growing.ru", r#"
use std::io;
use std::testing;
#[needs(io, testing)]
fn main() {
    let xs = 0..1000;
    let before = testing::arena_used();
    var acc = "";
    for x in xs {
        acc = acc + "x";
    }
    let after = testing::arena_used();
    println(str(after - before));
}
"#);
    let bin2 = root().join(".ruc").join("test").join("loop_memory_growing.bin");
    let (ok, _, err) = run_cli(&["build", "--native", growing.to_str().unwrap(), "-o", bin2.to_str().unwrap()]);
    assert!(ok, "{}", err);
    make_executable(&bin2);
    let out2 = Command::new(&bin2).output().unwrap();
    assert!(out2.status.success());
    let delta2: i64 = String::from_utf8_lossy(&out2.stdout).trim().parse().unwrap_or(-1);
    assert!(delta2 > 0, "escaping loop should grow the arena, got {}", delta2);
}

#[test]
fn 容器分配也受区域回滚() {
    // 循环内新建 list/map 同样被区域回滚（不只字符串）
    let src = temp_file("loop_memory_containers.ru", r#"
use std::io;
use std::testing;
#[needs(io, testing)]
fn main() {
    let xs = 0..100000;
    let before = testing::arena_used();
    for x in xs {
        let tmp = [x, x + 1];
        let n = len(tmp);
    }
    let after = testing::arena_used();
    println(str(after - before));
}
"#);
    let bin = root().join(".ruc").join("test").join("loop_memory_containers.bin");
    let (ok, _, err) = run_cli(&["build", "--native", src.to_str().unwrap(), "-o", bin.to_str().unwrap()]);
    assert!(ok, "{}", err);
    make_executable(&bin);
    let out = Command::new(&bin).output().unwrap();
    assert!(out.status.success());
    let delta = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert_eq!(delta, "0", "isolated loop of container allocations must not grow the arena, got {}", delta);
}

#[test]
fn 返回值不泄漏() {
    // 被调函数在自身区域里分配 80 字节临时串，只返回 4 字节结果：
    // 返回后 arena 只应留下结果本身，临时分配随返回值槽的 promote 一起回收。
    let src = temp_file("native_return_no_leak.ru", r#"
use std::io;
use std::testing;
fn big(i: int) -> str {
    let tmp = "0123456789012345678901234567890123456789" + str(i) + "0123456789012345678901234567890123456789";
    return "ok" + str(len(tmp));
}
#[needs(io, testing)]
fn main() {
    let before = testing::arena_used();
    let s = big(7);
    let after = testing::arena_used();
    println(str(after - before) + " " + s);
}
"#);
    let bin = root().join(".ruc").join("test").join("native_return_no_leak.bin");
    let (ok, _, err) = run_cli(&["build", "--native", src.to_str().unwrap(), "-o", bin.to_str().unwrap()]);
    assert!(ok, "{}", err);
    make_executable(&bin);
    let out = Command::new(&bin).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert_eq!(text, "4 ok81", "returned value must not leak the callee's temporary, got {}", text);
}

#[test]
fn 循环体内局部容器不阻止区域化() {
    let src = temp_file("region_local_container.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    for i in 0..5 {
        let tmp = [];
        push(tmp, i);
        println(str(len(tmp)));
    }
}
"#);
    let (ok, out, err) = run_cli(&["ir", src.to_str().unwrap(), "--json"]);
    assert!(ok, "{}", err);
    assert!(out.contains("REGION_ENTER"), "loop with local container push should be region wrapped");
    let (ok, out2, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "{}", err);
    assert!(out2.contains("1"), "{}", out2);
}

#[test]
fn 外层容器push标量仍区域化() {
    let src = temp_file("region_outer_push_scalar.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    var out = [];
    for i in 0..5 {
        push(out, i);
    }
    println(str(len(out)));
}
"#);
    let (ok, ir, err) = run_cli(&["ir", src.to_str().unwrap(), "--json"]);
    assert!(ok, "{}", err);
    assert!(ir.contains("REGION_ENTER"), "push(scalar) into outer container should stay region wrapped");
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "{}", err);
    assert!(out.contains("5"), "{}", out);
}

fn run_cli_env(args: &[&str], envs: &[(&str, &str)]) -> (bool, String, String) {
    let mut cmd = Command::new(bin());
    cmd.current_dir(root());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.args(args).output().expect("cannot start ruc");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn 包管理与注册表闭环() {
    let base = root().join(".ruc").join("test").join("pm");
    let _ = fs::remove_dir_all(&base);
    let lib = base.join("lib");
    let app = base.join("app");
    let reg = base.join("reg");
    let home = base.join("home");
    fs::create_dir_all(&lib).unwrap();
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&reg).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(lib.join("ru.toml"), "[package]\nname = \"lib\"\nversion = \"0.1.0\"\n").unwrap();
    fs::write(lib.join("lib.ru"), "fn answer() -> int { return 42; }\n").unwrap();
    fs::write(
        app.join("ru.toml"),
        "[package]\nname = \"app\"\nversion = \"1.0.0\"\n\n[dependencies]\nlib = \"0.1\"\n",
    )
    .unwrap();
    fs::write(
        home.join("config.toml"),
        format!("[registries]\ndefault = {{ url = \"{}\" }}\n", reg.display()),
    )
    .unwrap();
    let home_str = home.to_str().unwrap();
    let env = [("RUC_HOME", home_str)];

    let key = base.join("key.txt");
    let (ok, out, err) = run_cli_env(&["keygen", "--email", "dev@example.com", "--out", key.to_str().unwrap()], &env);
    assert!(ok, "keygen failed: {}", err);
    assert!(out.contains("public_key"), "{}", out);

    let (ok, out, err) = run_cli_env(
        &["publish", lib.to_str().unwrap(), "--registry", reg.to_str().unwrap(), "--key", key.to_str().unwrap()],
        &env,
    );
    assert!(ok, "publish failed: {}", err);
    assert!(out.contains("published lib 0.1.0"), "{}", out);

    let index = fs::read_to_string(reg.join("index").join("lib.idx")).unwrap();
    assert!(index.contains("dev@example.com"), "signed index must record identity: {}", index);
    let sig_field: Vec<&str> = index.trim_end_matches('\n').split('\t').collect();
    assert_eq!(sig_field.len(), 7, "index line must be tab-separated: {}", index);
    assert_eq!(sig_field[5].len(), 128, "ed25519 signature must be 128 hex chars");

    let (ok, out, err) = run_cli_env(&["manifest", app.to_str().unwrap(), "--lock"], &env);
    assert!(ok, "lock failed: {}", err);
    assert!(out.contains("ru.lock"), "{}", out);
    let lock = fs::read_to_string(app.join("ru.lock")).unwrap();
    assert!(lock.contains("name = \"lib\""), "{}", lock);
    assert!(lock.contains("source = \"registry+"), "{}", lock);
    assert!(lock.contains(&format!("sha256:{}", sig_field[1])), "{}", lock);

    let (ok, out, err) = run_cli_env(&["tree", app.to_str().unwrap()], &env);
    assert!(ok, "tree failed: {}", err);
    assert!(out.contains("lib 0.1.0"), "{}", out);

    let (ok, out, err) = run_cli_env(&["why", "lib", app.to_str().unwrap()], &env);
    assert!(ok, "why failed: {}", err);
    assert!(out.trim() == "app -> lib", "{}", out);

    let (ok, out, err) = run_cli_env(&["vendor", app.to_str().unwrap()], &env);
    assert!(ok, "vendor failed: {}", err);
    assert!(out.contains("vendored 1"), "{}", out);
    assert!(app.join("vendor").join("lib").join("lib.ru").is_file());

    // 篡改注册表内容后 fetch 必须失败（内容寻址 + 签名校验）
    let store_file = reg.join("store").join(sig_field[1]).join("lib.ru");
    fs::write(&store_file, "fn answer() -> int { return 7; }\n").unwrap();
    let (ok, _, err) = run_cli_env(&["fetch", app.to_str().unwrap()], &env);
    assert!(!ok, "tampered content must be rejected");
    assert!(err.contains("checksum mismatch"), "{}", err);
}

#[test]
fn 构建按依赖图合并依赖源码() {
    let base = root().join(".ruc").join("test").join("pm_build");
    let _ = fs::remove_dir_all(&base);
    let lib = base.join("lib");
    let app = base.join("app");
    fs::create_dir_all(&lib).unwrap();
    fs::create_dir_all(&app).unwrap();
    fs::write(lib.join("ru.toml"), "[package]\nname = \"lib\"\nversion = \"0.1.0\"\n").unwrap();
    fs::write(lib.join("lib.ru"), "fn answer() -> int { return 42; }\n").unwrap();
    fs::write(
        app.join("ru.toml"),
        "[package]\nname = \"app\"\nversion = \"1.0.0\"\n\n[dependencies]\nlib = { path = \"../lib\" }\n",
    )
    .unwrap();
    fs::write(
        app.join("main.ru"),
        "use std::io;\nuse lib;\n#[needs(io)]#[needs(fs, io)]\n\nfn main() {\n    println(str(lib::answer()));\n}\n",
    )
    .unwrap();
    let out = base.join("app.rubc");
    let (ok, _, err) = run_cli(&[
        "build",
        app.join("main.ru").to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(ok, "build with path dependency failed: {}", err);
    let (ok, res, err) = run_cli(&["run-bc", out.to_str().unwrap()]);
    assert!(ok, "{}", err);
    assert_eq!(res.trim(), "42", "dependency function must be callable: {}", res);
}

fn pe_rva_to_off(bytes: &[u8], rva: u32) -> usize {
    let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = pe + 24;
    let opt_size = u16::from_le_bytes(bytes[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let sec = opt + opt_size;
    let count = u16::from_le_bytes(bytes[pe + 6..pe + 8].try_into().unwrap()) as usize;
    for i in 0..count {
        let s = sec + i * 40;
        let va = u32::from_le_bytes(bytes[s + 12..s + 16].try_into().unwrap());
        let vsize = u32::from_le_bytes(bytes[s + 8..s + 12].try_into().unwrap());
        let raw = u32::from_le_bytes(bytes[s + 20..s + 24].try_into().unwrap()) as usize;
        if rva >= va && rva < va + vsize.max(1) {
            return raw + (rva - va) as usize;
        }
    }
    panic!("rva {} not mapped", rva);
}

#[test]
fn windows目标extern生成导入表() {
    let src = temp_file("extern_win.ru", r#"
use std::io;

extern "C" {
    fn abs(x: int) -> int;
}

#[needs(ffi "libc", fs, io)]#[needs(io, ffi "libc")]
fn main() {
    unsafe {
        println(str(abs(-5)));
    }
}
"#);
    let out = root().join(".ruc").join("test").join("extern_win.exe");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--target", "windows", src.to_str().unwrap(), "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "windows PE build failed: {}", err);
    let bytes = fs::read(&out).unwrap();
    let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = pe + 24;
    let import_rva = u32::from_le_bytes(bytes[opt + 112 + 8..opt + 112 + 12].try_into().unwrap());
    let import_size = u32::from_le_bytes(bytes[opt + 112 + 12..opt + 112 + 16].try_into().unwrap());
    assert!(import_rva > 0 && import_size > 0, "PE import directory missing");
    let mut off = pe_rva_to_off(&bytes, import_rva);
    let mut found_dll = false;
    let mut found_symbol = false;
    loop {
        let name_rva = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap());
        let ilt_rva = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        if name_rva == 0 && ilt_rva == 0 {
            break;
        }
        let name_off = pe_rva_to_off(&bytes, name_rva);
        let end = bytes[name_off..].iter().position(|b| *b == 0).unwrap() + name_off;
        let dll = String::from_utf8_lossy(&bytes[name_off..end]).to_string();
        if dll == "msvcrt.dll" {
            found_dll = true;
            let mut thunk = pe_rva_to_off(&bytes, ilt_rva);
            loop {
                let v = u64::from_le_bytes(bytes[thunk..thunk + 8].try_into().unwrap());
                if v == 0 {
                    break;
                }
                let hint_off = pe_rva_to_off(&bytes, v as u32);
                let name_start = hint_off + 2;
                let name_end = bytes[name_start..].iter().position(|b| *b == 0).unwrap() + name_start;
                let sym = String::from_utf8_lossy(&bytes[name_start..name_end]).to_string();
                if sym == "abs" {
                    found_symbol = true;
                }
                thunk += 8;
            }
        }
        off += 20;
    }
    assert!(found_dll, "PE import table must reference msvcrt.dll");
    assert!(found_symbol, "PE import table must import the extern symbol");
}

#[test]
fn windows多库导入按link分组() {
    // G-1：`#[link("user32")]` / `#[link("gdi32")]` 让不同的 extern 走不同的 DLL。
    let src = temp_file("extern_multi_dll.ru", r#"
use std::io;

#[link("user32")]
extern "C" {
    fn MessageBoxW(a: int, b: int, c: int, d: int) -> int;
}

#[link("gdi32")]
extern "C" {
    fn GetStockObject(a: int) -> int;
}

#[needs(io, ffi "user32", ffi "gdi32")]
fn main() {
    unsafe {
        println(str(MessageBoxW(1, 2, 3, 4)));
        println(str(GetStockObject(5)));
    }
}
"#);
    let out = root().join(".ruc").join("test").join("extern_multi_dll.exe");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--target", "windows", src.to_str().unwrap(), "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "multi-DLL PE build failed: {}", err);
    let bytes = fs::read(&out).unwrap();
    let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = pe + 24;
    let import_rva = u32::from_le_bytes(bytes[opt + 112 + 8..opt + 112 + 12].try_into().unwrap());
    let mut off = pe_rva_to_off(&bytes, import_rva);
    let mut dlls: Vec<String> = Vec::new();
    let mut syms: Vec<String> = Vec::new();
    loop {
        let name_rva = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap());
        let ilt_rva = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        if name_rva == 0 && ilt_rva == 0 {
            break;
        }
        let name_off = pe_rva_to_off(&bytes, name_rva);
        let end = bytes[name_off..].iter().position(|b| *b == 0).unwrap() + name_off;
        dlls.push(String::from_utf8_lossy(&bytes[name_off..end]).to_string());
        let mut thunk = pe_rva_to_off(&bytes, ilt_rva);
        loop {
            let v = u64::from_le_bytes(bytes[thunk..thunk + 8].try_into().unwrap());
            if v == 0 {
                break;
            }
            let hint_off = pe_rva_to_off(&bytes, v as u32);
            let name_start = hint_off + 2;
            let name_end = bytes[name_start..].iter().position(|b| *b == 0).unwrap() + name_start;
            syms.push(String::from_utf8_lossy(&bytes[name_start..name_end]).to_string());
            thunk += 8;
        }
        off += 20;
    }
    assert!(dlls.iter().any(|d| d == "user32.dll"), "missing user32.dll: {:?}", dlls);
    assert!(dlls.iter().any(|d| d == "gdi32.dll"), "missing gdi32.dll: {:?}", dlls);
    assert!(!dlls.iter().any(|d| d == "msvcrt.dll"), "linked externs must not fall back to msvcrt: {:?}", dlls);
    assert!(syms.iter().any(|s| s == "MessageBoxW"), "missing MessageBoxW: {:?}", syms);
    assert!(syms.iter().any(|s| s == "GetStockObject"), "missing GetStockObject: {:?}", syms);
}

#[test]
fn Stage1新增new命令() {
    let stage1 = root().join("bootstrap").join("seed_py").join("stage1.rubc");
    let proj = root().join(".ruc").join("test").join("stage1_new_proj");
    let _ = fs::remove_dir_all(&proj);
    let (ok, out, err) = run_cli(&["run-bc", stage1.to_str().unwrap(), "--", "new", proj.to_str().unwrap()]);
    assert!(ok, "{}{}", out, err);
    assert!(out.contains("created"), "{}", out);
    assert!(proj.join("ru.toml").is_file());
    assert!(proj.join("main.ru").is_file());
}

#[test]
fn win64_extern栈传参() {
    // G-2：Win64 前 4 个参数走寄存器，其余放到 [rsp+32 + 8*k]（shadow space 之后）。
    let src = temp_file("extern_win6.ru", r#"
extern "C" {
    fn msgbox(a: int, b: int, c: int, d: int, e: int, f: int) -> int;
}

#[needs(ffi "user32")]
fn main() {
    unsafe {
        msgbox(1, 2, 3, 4, 5, 6);
    }
}
"#);
    let out = root().join(".ruc").join("test").join("extern_win6.exe");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--target", "windows", src.to_str().unwrap(), "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "windows PE build with 6-arg extern failed: {}", err);
    let bytes = fs::read(&out).unwrap();
    let has = |pat: &[u8]| bytes.windows(pat.len()).any(|w| w == pat);
    // mov %r10, 0x20(%rsp) / mov %r10, 0x28(%rsp)
    assert!(has(&[0x4c, 0x89, 0x54, 0x24, 0x20]), "5th argument is not stored at [rsp+32]");
    assert!(has(&[0x4c, 0x89, 0x54, 0x24, 0x28]), "6th argument is not stored at [rsp+40]");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生sqlite3链接验收() {
    let candidates = [
        "/lib/x86_64-linux-gnu/libsqlite3.so.0",
        "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0",
        "/lib64/libsqlite3.so.0",
        "/usr/lib64/libsqlite3.so.0",
    ];
    if !candidates.iter().any(|p| std::path::Path::new(p).exists()) {
        return; // 没有 sqlite3 运行库时跳过
    }
    let src = temp_file("sqlite_ffi.ru", r#"
use std::io;

extern "C" {
    fn sqlite3_libversion_number() -> int;
}

#[needs(io, ffi "sqlite3")]
fn main() {
    unsafe {
        println(str(sqlite3_libversion_number()));
    }
}
"#);
    let out = root().join(".ruc").join("test").join("sqlite_ffi.bin");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--link", "libsqlite3.so.0", src.to_str().unwrap(), "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "sqlite3 link build failed: {}", err);
    make_executable(&out);
    let res = Command::new(&out).output().unwrap();
    assert!(res.status.success(), "sqlite3 call failed: {:?}", res);
    let v: i64 = String::from_utf8_lossy(&res.stdout).trim().parse().unwrap_or(0);
    assert!(v >= 3_000_000, "unexpected sqlite3 version number: {}", v);
}

#[test]
fn macos目标extern生成dyld_bind() {
    let src = temp_file("extern_mac.ru", r#"
use std::io;

extern "C" {
    fn abs(x: int) -> int;
}

#[needs(ffi "libc", fs, io)]#[needs(io, ffi "libc")]
fn main() {
    unsafe {
        println(str(abs(-5)));
    }
}
"#);
    let out = root().join(".ruc").join("test").join("extern_mac.bin");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--target", "macos-x86_64", src.to_str().unwrap(), "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "macos Mach-O build failed: {}", err);
    let bytes = fs::read(&out).unwrap();
    let ncmds = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    let mut p = 32usize;
    let mut dyld_info: Option<(usize, usize)> = None;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap());
        let size = u32::from_le_bytes(bytes[p + 4..p + 8].try_into().unwrap()) as usize;
        if cmd == 0x8000_0022 {
            let bind_off = u32::from_le_bytes(bytes[p + 16..p + 20].try_into().unwrap()) as usize;
            let bind_size = u32::from_le_bytes(bytes[p + 20..p + 24].try_into().unwrap()) as usize;
            dyld_info = Some((bind_off, bind_size));
        }
        p += size;
    }
    let (off, size) = dyld_info.expect("LC_DYLD_INFO_ONLY missing");
    assert!(size > 0, "bind opcodes must not be empty");
    let bind = &bytes[off..off + size];
    let needle = b"abs";
    let found = bind.windows(needle.len()).any(|w| w == needle);
    assert!(found, "bind stream must reference the extern symbol: {:?}", bind);
    let dylib = b"/usr/lib/libSystem.B.dylib";
    let has_dylib = bytes.windows(dylib.len()).any(|w| w == dylib);
    assert!(has_dylib, "LC_LOAD_DYLIB for libSystem missing");
}

#[test]
fn 静态归档解析() {
    let mut bytes = b"!<arch>\n".to_vec();
    let data = b"hello";
    bytes.extend_from_slice(
        format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "member.o/", 0, 0, 0, 0, data.len()).as_bytes(),
    );
    bytes.extend_from_slice(data);
    if data.len() % 2 == 1 {
        bytes.push(b'\n');
    }
    let p = root().join(".ruc").join("test").join("mini.a");
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, &bytes).unwrap();
    let (ok, out, err) = run_cli(&["ar", p.to_str().unwrap(), "--json"]);
    assert!(ok, "ruc ar failed: {}", err);
    assert!(out.contains("member.o"), "{}", out);
    assert!(out.contains("\"size\":5"), "{}", out);

    // 系统里有真实 .a 时，解析其 ELF 符号表
    let real = std::path::Path::new("/usr/lib/x86_64-linux-gnu/libbrotlienc.a");
    if real.exists() {
        let (ok, out, err) = run_cli(&["ar", real.to_str().unwrap()]);
        assert!(ok, "{}", err);
        assert!(out.contains("defined"), "{}", out);
    }
}

fn wait_port_ready(port: u16) {
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 静态归档链接C函数() {
    let gcc_ok = Command::new("gcc").arg("--version").output().map(|o| o.status.success()).unwrap_or(false);
    if !gcc_ok {
        return; // 没有 gcc 时跳过
    }
    let dir = root().join(".ruc").join("test").join("static_link");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("add42.c"), "int add42(int x) { return x + 42; }\n").unwrap();
    let ok = Command::new("gcc")
        .current_dir(&dir)
        .args(["-c", "-O2", "-fno-stack-protector", "-fno-asynchronous-unwind-tables", "-fno-ident",
               "add42.c", "-o", "add42.o"])
        .status().unwrap().success();
    assert!(ok, "gcc -c failed");
    let ok = Command::new("ar").current_dir(&dir).args(["rcs", "libadd42.a", "add42.o"]).status().unwrap().success();
    assert!(ok, "ar failed");
    let src = dir.join("main.ru");
    fs::write(&src, r#"
use std::io;

extern "C" {
    fn add42(x: int) -> int;
}

#[needs(ffi "add42", fs, io)]#[needs(io, ffi "add42")]
fn main() {
    unsafe {
        println(str(add42(8)));
    }
}
"#).unwrap();
    let out = dir.join("main.bin");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--static-lib", dir.join("libadd42.a").to_str().unwrap(),
        src.to_str().unwrap(), "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "static link build failed: {}", err);
    make_executable(&out);
    let res = Command::new(&out).output().unwrap();
    assert!(res.status.success(), "static linked binary failed: {:?}", res);
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "50");

    // 归档里没有该符号时应报未解析错误
    let src2 = dir.join("missing.ru");
    fs::write(&src2, r#"
use std::io;

extern "C" {
    fn no_such_symbol(x: int) -> int;
}

#[needs(ffi "x", fs, io)]#[needs(io, ffi "x")]
fn main() {
    unsafe {
        println(str(no_such_symbol(1)));
    }
}
"#).unwrap();
    let out2 = dir.join("missing.bin");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--static-lib", dir.join("libadd42.a").to_str().unwrap(),
        src2.to_str().unwrap(), "-o", out2.to_str().unwrap(),
    ]);
    assert!(!ok, "missing symbol must fail");
    assert!(err.contains("unresolved static symbol"), "{}", err);
}

#[test]
fn aarch64的elf外部调用结构() {
    let src = temp_file("extern_arm64.ru", r#"
use std::io;

extern "C" {
    fn abs(x: int) -> int;
}

#[needs(ffi "libc", fs, io)]#[needs(io, ffi "libc")]
fn main() {
    unsafe {
        println(str(abs(-5)));
    }
}
"#);
    let out = root().join(".ruc").join("test").join("extern_arm64.elf");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--target", "linux-aarch64", src.to_str().unwrap(), "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "aarch64 extern build failed: {}", err);
    let bytes = fs::read(&out).unwrap();
    let machine = u16::from_le_bytes(bytes[18..20].try_into().unwrap());
    assert_eq!(machine, 183, "ELF machine must be AArch64");
    let has_interp = bytes.windows(b"ld-linux-aarch64.so.1".len()).any(|w| w == b"ld-linux-aarch64.so.1");
    assert!(has_interp, "AArch64 PT_INTERP path missing");
    // 动态重定位表中必须出现 R_AARCH64_JUMP_SLOT（1026 = 0x402）
    let needle = 1026u32.to_le_bytes();
    let mut found = false;
    let mut j = 0usize;
    while j + 16 < bytes.len() {
        if bytes[j + 8..j + 12] == needle {
            found = true;
            break;
        }
        j += 8;
    }
    assert!(found, "R_AARCH64_JUMP_SLOT relocation not found");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器诊断与Stage0对齐() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.is_file() {
        return;
    }
    let cases = [
        "fn main() { let x: u8 = 300; }\n",
        "fn main() { var x: u8 = 1; x = 300; }\n",
        "fn f() -> u8 { return 300; } fn main() {}\n",
        "fn main() { let xs: [u8; 3] = [1, 2]; }\n",
    ];
    for (i, src) in cases.iter().enumerate() {
        let p = temp_file(&format!("diag_align_{}.ru", i), src);
        let (_, s0_out, s0_err) = run_cli(&["check", p.to_str().unwrap()]);
        let native = Command::new(&seed).current_dir(root())
            .args(["check", p.to_str().unwrap()]).output().unwrap();
        let s0 = format!("{}{}", s0_out, s0_err);
        let ns = format!("{}{}", String::from_utf8_lossy(&native.stdout), String::from_utf8_lossy(&native.stderr));
        let s0_line = s0.lines().next().unwrap_or("").trim_start_matches("error: ");
        let ns_line = ns.lines().next().unwrap_or("");
        assert_eq!(s0_line, ns_line, "diagnostic mismatch for case {}", i);
    }
}

#[test]
fn 原子操作内建() {
    let src = temp_file("atomic_builtins.ru", r#"
use std::io;
use std::atomic;

#[needs(io, atomic)]
fn main() {
    let h = std::atomic::new(10);
    println(str(std::atomic::fetch_add(h, 5)));
    println(str(std::atomic::load(h)));
    println(str(std::atomic::compare_exchange(h, 15, 20)));
    println(str(std::atomic::load(h)));
    std::atomic::store(h, 7);
    println(str(std::atomic::load(h)));
    std::atomic::fence();
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "{}{}", out, err);
    let lines: Vec<&str> = out.lines().filter(|l| !l.contains("compiled")).collect();
    assert_eq!(lines, vec!["10", "15", "true", "20", "7"], "{}", out);
}

#[test]
fn 中断属性语法接受() {
    let src = temp_file("interrupt_attr.ru", r#"
use std::io;

#[interrupt]
#[needs(io)]
fn timer_irq() {
    println("irq");
}

#[needs(io)]
fn main() {
    println("ok");
}
"#);
    let (ok, out, err) = run_cli(&["check", src.to_str().unwrap()]);
    assert!(ok, "interrupt attribute should be accepted: {}{}", out, err);
    let (ok, _, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "{}", err);
}

#[test]
fn git源依赖可拉取() {
    let git = std::env::var("RUC_GIT").unwrap_or_else(|_| {
        if Command::new("git").arg("--version").output().map(|o| o.status.success()).unwrap_or(false) {
            "git".to_string()
        } else if std::path::Path::new("/mnt/c/Program Files/Git/cmd/git.exe").exists() {
            "/mnt/c/Program Files/Git/cmd/git.exe".to_string()
        } else {
            String::new()
        }
    });
    if git.is_empty() {
        return; // 没有 git 时跳过
    }
    let base = root().join(".ruc").join("test").join("git_fetch");
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let app = base.join("app");
    let home = base.join("home");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(repo.join("ru.toml"), "[package]\nname = \"glib\"\nversion = \"0.2.0\"\n").unwrap();
    fs::write(repo.join("g.ru"), "fn g() -> int { return 1; }\n").unwrap();
    for args in [
        vec!["init", "-q"],
        vec!["-c", "user.email=a@b.c", "-c", "user.name=x", "add", "-A"],
        vec!["-c", "user.email=a@b.c", "-c", "user.name=x", "commit", "-qm", "init"],
    ] {
        let ok = Command::new(&git).current_dir(&repo).args(&args).status().unwrap().success();
        assert!(ok, "git {:?} failed", args);
    }
    let mut repo_url = repo.to_string_lossy().to_string();
    if let Some(rest) = repo_url.strip_prefix("/mnt/") {
        if rest.len() > 2 && rest.as_bytes()[1] == b'/' {
            let drive = (rest.as_bytes()[0] as char).to_ascii_uppercase();
            repo_url = format!("{}:/{}", drive, &rest[2..]);
        }
    }
    fs::write(
        app.join("ru.toml"),
        format!("[package]\nname = \"gapp\"\nversion = \"1.0.0\"\n\n[dependencies]\nglib = {{ git = \"{}\", rev = \"HEAD\" }}\n", repo_url),
    ).unwrap();
    let (ok, out, err) = run_cli_env(
        &["fetch", app.to_str().unwrap()],
        &[("RUC_GIT", &git), ("RUC_HOME", home.to_str().unwrap())],
    );
    assert!(ok, "git fetch failed: {}{}", out, err);
    assert!(out.contains("fetched 2 packages"), "{}", out);
}

#[test]
fn 外层容器push新对象逃逸提升() {
    let src = temp_file("region_outer_push_new.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    var out = [];
    for i in 0..3 {
        push(out, [i, i + 1]);
    }
    println(str(len(out)));
}
"#);
    let (ok, ir, err) = run_cli(&["ir", src.to_str().unwrap(), "--json"]);
    assert!(ok, "{}", err);
    assert!(ir.contains("REGION_ENTER"), "loop body should be region wrapped: {}", ir);
    assert!(ir.contains("PROMOTE"), "new object push must emit PROMOTE: {}", ir);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "{}{}", out, err);
    assert!(out.contains("3"), "{}", out);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 外层容器新对象提升原生可运行() {
    let src = temp_file("region_outer_push_new_native.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    var out = [];
    for i in 0..3 {
        push(out, "hey");
    }
    println(str(len(out)));
    println(get(out, 0));
    println(get(out, 2));
}
"#);
    let out_path = root().join(".ruc").join("test").join("region_outer_push_new.bin");
    let (ok, _, err) = run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out_path.to_str().unwrap()]);
    assert!(ok, "{}", err);
    make_executable(&out_path);
    let res = Command::new(&out_path).output().unwrap();
    assert!(res.status.success(), "native binary failed: {:?}", res);
    let text = String::from_utf8_lossy(&res.stdout);
    assert_eq!(text.lines().collect::<Vec<_>>(), vec!["3", "hey", "hey"], "{}", text);
}

#[test]
fn http注册表索引可读() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let body = "0.1.0\tabc\t0\tdev@example.com\t\t\t\n";
            let resp = format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    let base = root().join(".ruc").join("test").join("http_registry");
    let _ = fs::remove_dir_all(&base);
    let app = base.join("app");
    let home = base.join("home");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(
        app.join("ru.toml"),
        "[package]\nname = \"app\"\nversion = \"1.0.0\"\n\n[dependencies]\nlib = \"0.1\"\n",
    ).unwrap();
    fs::write(
        home.join("config.toml"),
        format!("[registries]\ndefault = {{ url = \"http://127.0.0.1:{}\" }}\n", port),
    ).unwrap();
    let (ok, out, err) = run_cli_env(
        &["manifest", app.to_str().unwrap(), "--json"],
        &[("RUC_HOME", home.to_str().unwrap())],
    );
    assert!(ok, "http registry manifest failed: {}{}", out, err);
    assert!(out.contains("0.1.0"), "{}", out);
    assert!(out.contains("http://127.0.0.1"), "{}", out);
    let _ = handle.join();
}

#[test]
fn 裸机中断向量表与MMIO样例() {
    for name in ["examples/embedded_uart.ru", "examples/embedded_mmio.ru"] {
        let out = root().join(".ruc").join("test").join(format!("{}.elf", name.replace('/', "_")));
        let (ok, _, err) = run_cli(&[
            "build", "--native", "--target", "aarch64-unknown-none", name, "-o", out.to_str().unwrap(),
        ]);
        assert!(ok, "bare-metal build failed for {}: {}", name, err);
        let bytes = fs::read(&out).unwrap();
        // 向量表位于 .text 内 0x4007F000 处（文件偏移 0x7F000），16 项、每项 0x80 字节。
        let base = 0x7f000usize;
        for i in 0..16 {
            let p = base + i * 0x80;
            assert_eq!(&bytes[p..p + 4], &[0x00, 0x00, 0x00, 0x14],
                "vector table entry {} missing `b .` for {}", i, name);
        }
    }
}

#[test]
fn 裸机测试框架生成测试入口() {
    let elf = root().join(".ruc").join("test").join("embedded_tests.elf");
    let (ok, out, err) = run_cli(&[
        "build", "--tests", "--native", "--target", "aarch64-unknown-none",
        "examples/embedded_tests.ru", "-o", elf.to_str().unwrap(),
    ]);
    assert!(ok, "bare-metal tests build failed: {}{}", out, err);
    let bytes = fs::read(&elf).unwrap();
    assert_eq!(u16::from_le_bytes(bytes[18..20].try_into().unwrap()), 183, "expected aarch64 ELF");
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("ALL TESTS PASSED (3 tests)"), "generated test runner missing from image");
    assert!(text.contains("test arithmetic ... ok"), "test harness output line missing");

    // 在主机上直接运行同一测试入口，确认生成的入口按顺序调用全部 #[test]。
    let host = root().join(".ruc").join("test").join("embedded_tests_host");
    let (ok, out, err) = run_cli(&[
        "build", "--tests", "--native", "examples/embedded_tests.ru", "-o", host.to_str().unwrap(),
    ]);
    assert!(ok, "host test harness build failed: {}{}", out, err);
    make_executable(&host);
    let run = Command::new(&host).current_dir(root()).output().unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    assert_eq!(String::from_utf8_lossy(&run.stdout),
        "test arithmetic ... ok\ntest strings ... ok\ntest recursion ... ok\nALL TESTS PASSED (3 tests)\n");
}

#[test]
fn 裸机BSP源码层驱动串口() {
    let elf = root().join(".ruc").join("test").join("bsp_qemu.elf");
    let (ok, out, err) = run_cli(&[
        "build", "--native", "--target", "aarch64-unknown-none",
        "embedded/bsp_qemu/main.ru", "-o", elf.to_str().unwrap(),
    ]);
    assert!(ok, "BSP build failed: {}{}", out, err);
    let bytes = fs::read(&elf).unwrap();
    assert_eq!(u16::from_le_bytes(bytes[18..20].try_into().unwrap()), 183, "expected aarch64 ELF");
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("rulang bare-metal BSP: PL011 UART driver ok"), "BSP example strings missing");
    assert!(text.contains("answer = "), "BSP example strings missing");
    // path 依赖的 BSP 源码已并入映像（UART 驱动函数被编译）。
    assert!(text.contains("uart_print_int"), "BSP dependency source not bundled");
    assert!(text.contains("uart_putc"), "BSP dependency source not bundled");
}

#[test]
fn 示例工程可发布到注册表() {
    let base = root().join(".ruc").join("test").join("publish_demo");
    let _ = fs::remove_dir_all(&base);
    let reg = base.join("reg");
    let home = base.join("home");
    fs::create_dir_all(&reg).unwrap();
    fs::create_dir_all(&home).unwrap();
    let key = base.join("key.txt");
    let env = [("RUC_HOME", home.to_str().unwrap())];
    let (ok, out, err) = run_cli_env(
        &["keygen", "--email", "demo@example.com", "--out", key.to_str().unwrap()], &env,
    );
    assert!(ok, "keygen failed: {}{}", out, err);
    let (ok, out, err) = run_cli_env(
        &["publish", "examples/demo_project", "--registry", reg.to_str().unwrap(), "--key", key.to_str().unwrap()],
        &env,
    );
    assert!(ok, "publish failed: {}{}", out, err);
    assert!(out.contains("published demo_project 0.1.0"), "{}", out);
    let index = fs::read_to_string(reg.join("index").join("demo_project.idx")).unwrap();
    assert!(index.contains("demo@example.com"), "{}", index);
}

#[test]
fn 中断函数绑定向量表入口() {
    let src = temp_file("irq_binding.ru", r#"
use std::io;

#[interrupt]
#[needs(io)]
fn timer_irq() {
    println("irq");
}

#[needs(fs, io)]#[needs(io)]
fn main() {
    println("ok");
}
"#);
    let out = root().join(".ruc").join("test").join("irq_binding.elf");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--target", "aarch64-unknown-none", src.to_str().unwrap(), "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "bare-metal build with #[interrupt] failed: {}", err);
    let bytes = fs::read(&out).unwrap();
    let word = u32::from_le_bytes(bytes[0x7f000..0x7f004].try_into().unwrap());
    assert_ne!(word, 0x1400_0000, "vector table entry must branch to the #[interrupt] handler");
    assert_eq!(word >> 26, 0x5, "vector table entry must be a B instruction");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 裸机定时器中断存根与向量表() {
    let out = root().join(".ruc").join("test").join("embedded_irq.elf");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--target", "aarch64-unknown-none",
        "examples/embedded_irq.ru", "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "bare-metal IRQ example failed to build: {}", err);
    let bytes = fs::read(&out).unwrap();
    // 向量表 16 项都应是跳向 IRQ 存根的 B 指令（不是 `b .` 自旋占位）。
    for i in 0..16 {
        let p = 0x7f000 + i * 0x80;
        let word = u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap());
        assert_eq!(word >> 26, 0x5, "vector entry {} must be a B instruction", i);
        assert_ne!(word, 0x1400_0000, "vector entry {} must branch to the IRQ stub", i);
    }
    // 存根（0x7f800 起）以 eret 收尾，并包含 `bl handler`。
    let stub = &bytes[0x7f800..0x7f800 + 0x98];
    let eret = u32::from_le_bytes(stub[0x94..0x98].try_into().unwrap());
    assert_eq!(eret, 0xD69F_03E0, "IRQ stub must end with eret");
    let bl_handler = stub.chunks(4).any(|c| u32::from_le_bytes(c.try_into().unwrap()) >> 26 == 0x25);
    assert!(bl_handler, "IRQ stub must call the #[interrupt] handler");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 裸机MMU页表与地址翻译() {
    let out = root().join(".ruc").join("test").join("embedded_mmu.elf");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--target", "aarch64-unknown-none",
        "examples/embedded_mmu.ru", "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "bare-metal MMU example failed to build: {}", err);
    let bytes = fs::read(&out).unwrap();
    // 启动序言应写入 MAIR/TCR/TTBR0/SCTLR 并打开 MMU。
    let head = &bytes[0x1000..0x1000 + 0x200];
    let has = |pat: u32| head.chunks(4).any(|c| u32::from_le_bytes(c.try_into().unwrap()) & 0xFFFF_FFE0 == pat);
    assert!(has(0xD518_A200), "MAIR_EL1 write missing");
    assert!(has(0xD518_2040), "TCR_EL1 write missing");
    assert!(has(0xD518_2000), "TTBR0_EL1 write missing");
    assert!(has(0xD538_1000), "SCTLR_EL1 read missing");
    assert!(has(0xD518_1000), "SCTLR_EL1 write missing");
    assert!(bytes.windows(4).any(|w| w == 0xD5033FDFu32.to_le_bytes()), "isb barrier missing");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 裸机抢占式任务上下文切换() {
    let out = root().join(".ruc").join("test").join("embedded_tasks.elf");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--target", "aarch64-unknown-none",
        "examples/embedded_tasks.ru", "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "bare-metal preemptive tasks example failed to build: {}", err);
    let bytes = fs::read(&out).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("PREEMPTIVE TASKS OK"), "task example strings missing");
    let word = u32::from_le_bytes(bytes[0x7f000..0x7f004].try_into().unwrap());
    assert_eq!(word >> 26, 0x5, "vector entry must be a B instruction");
    assert_ne!(word, 0x1400_0000, "vector entry must branch to the scheduler stub");
    let exit = u32::from_le_bytes(bytes[0x7fe00..0x7fe04].try_into().unwrap());
    assert_eq!(exit, 0x1400_0000, "task exit stub must be `b .`");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器aarch64最小后端() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.exists() {
        return;
    }
    make_executable(&seed);
    let out_dir = root().join(".ruc").join("test");
    fs::create_dir_all(&out_dir).unwrap();
    let out = out_dir.join("aarch64_hello");
    let res = Command::new(&seed).current_dir(root())
        .args(["build", "examples/aarch64_hello.ru", "-o", out.to_str().unwrap(), "--target", "linux-aarch64"])
        .output().unwrap();
    assert!(res.status.success(), "{}{}", String::from_utf8_lossy(&res.stdout), String::from_utf8_lossy(&res.stderr));
    let bytes = fs::read(&out).unwrap();
    assert_eq!(&bytes[..4], &[0x7f, b'E', b'L', b'F']);
    assert_eq!(u16::from_le_bytes(bytes[18..20].try_into().unwrap()), 183, "expected AArch64 ELF");
    make_executable(&out);
    if Command::new("qemu-aarch64").arg("--version").output().map(|o| o.status.success()).unwrap_or(false) {
        let run = Command::new("qemu-aarch64").arg(&out).output().unwrap();
        assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
        assert_eq!(String::from_utf8_lossy(&run.stdout), "Hello from rulang aarch64 backend!\n");
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器aarch64后端子集() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.exists() {
        return;
    }
    make_executable(&seed);
    let dir = root().join(".ruc").join("test").join("a64_subset");
    fs::create_dir_all(&dir).unwrap();
    let cases: Vec<(&str, &str, &str)> = vec![
        ("arith", "use std::io;\n#[needs(io)]#[needs(fs, io)]\n\nfn main() {\n    println(1 + 2 * 3);\n    println(10 - 3);\n    println(20 / 4);\n    println(17 % 5);\n    println(0 - 7);\n}\n", "7\n7\n5\n2\n-7\n"),
        ("locals", "use std::io;\n#[needs(io)]#[needs(fs, io)]\n\nfn main() {\n    var a = 5;\n    let b = a + 3;\n    a = b * 2;\n    println(a);\n    println(b);\n}\n", "16\n8\n"),
        ("branch", "use std::io;\n#[needs(io)]#[needs(fs, io)]\n\nfn main() {\n    var i = 0;\n    var hits = 0;\n    while i < 10 {\n        if i % 2 == 0 { hits = hits + 1; }\n        i = i + 1;\n    }\n    if hits == 5 { println(\"even-five\"); } else { println(\"other\"); }\n}\n", "even-five\n"),
        ("calls", "use std::io;\nfn add(a: int, b: int) -> int { return a + b; }\nfn fib(n: int) -> int { if n < 2 { return n; } return fib(n - 1) + fib(n - 2); }\n#[needs(io)]#[needs(fs, io)]\n\nfn main() {\n    println(add(3, 4));\n    println(fib(10));\n}\n", "7\n55\n"),
        ("strings", "use std::io;\n#[needs(io)]#[needs(fs, io)]\n\nfn main() {\n    let a = \"hello\";\n    let b = \" aarch64\";\n    let s = a + b;\n    println(s);\n    println(len(s));\n    println(\"n=\" + str(42));\n    println(str(0 - 7));\n}\n", "hello aarch64\n13\nn=42\n-7\n"),
    ];
    let have_qemu = Command::new("qemu-aarch64").arg("--version").output().map(|o| o.status.success()).unwrap_or(false);
    for (name, src, expect) in &cases {
        let path = dir.join(format!("{}.ru", name));
        fs::write(&path, src).unwrap();
        let out = dir.join(format!("{}.a64", name));
        let res = Command::new(&seed).current_dir(root())
            .args(["build", path.to_str().unwrap(), "-o", out.to_str().unwrap(), "--target", "linux-aarch64"])
            .output().unwrap();
        assert!(res.status.success(), "{}: {}{}", name, String::from_utf8_lossy(&res.stdout), String::from_utf8_lossy(&res.stderr));
        let bytes = fs::read(&out).unwrap();
        assert_eq!(u16::from_le_bytes(bytes[18..20].try_into().unwrap()), 183, "{}", name);
        make_executable(&out);
        if have_qemu {
            let run = Command::new("qemu-aarch64").arg(&out).output().unwrap();
            assert!(run.status.success(), "{}: {}", name, String::from_utf8_lossy(&run.stderr));
            assert_eq!(String::from_utf8_lossy(&run.stdout), *expect, "{}", name);
        }
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn elf节头表含链接段布局() {
    let src = temp_file("elf_sections.ru", "use std::io;\n#[needs(io)]#[needs(fs, io)]\n\nfn main() {\n    println(\"sections\");\n}\n");
    let out = root().join(".ruc").join("test").join("elf_sections.bin");
    let (ok, _, err) = run_cli(&["build", "--native", src.to_str().unwrap(), "-o", out.to_str().unwrap()]);
    assert!(ok, "{}", err);
    let bytes = fs::read(&out).unwrap();
    let shoff = u64::from_le_bytes(bytes[0x28..0x30].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(bytes[0x3c..0x3e].try_into().unwrap()) as usize;
    let shstrndx = u16::from_le_bytes(bytes[0x3e..0x40].try_into().unwrap()) as usize;
    assert!(shnum >= 5, "expected section headers, got {}", shnum);
    let str_hdr = shoff + shstrndx * 64;
    let str_off = u64::from_le_bytes(bytes[str_hdr + 24..str_hdr + 32].try_into().unwrap()) as usize;
    let str_size = u64::from_le_bytes(bytes[str_hdr + 32..str_hdr + 40].try_into().unwrap()) as usize;
    let shstr = &bytes[str_off..str_off + str_size];
    let mut names = Vec::new();
    for i in 0..shnum {
        let hdr = shoff + i * 64;
        let name_off = u32::from_le_bytes(bytes[hdr..hdr + 4].try_into().unwrap()) as usize;
        let end = shstr[name_off..].iter().position(|b| *b == 0).unwrap() + name_off;
        names.push(String::from_utf8_lossy(&shstr[name_off..end]).to_string());
    }
    for want in [".text", ".rodata", ".data", ".bss", ".shstrtab"] {
        assert!(names.iter().any(|n| n == want), "missing section {} in {:?}", want, names);
    }
}

#[test]
fn cpu特性级别选项() {
    let out = root().join(".ruc").join("test").join("cpu_v3.bin");
    let (ok, stdout, err) = run_cli(&[
        "build", "--native", "--target", "linux-x86_64", "--cpu", "x86-64-v3",
        "examples/hello.ru", "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "{}", err);
    assert!(stdout.contains("cpu x86-64-v3"), "{}", stdout);
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--cpu", "no-such", "examples/hello.ru", "-o", out.to_str().unwrap(),
    ]);
    assert!(!ok, "unknown cpu level must be rejected");
    assert!(err.contains("unknown cpu level"), "{}", err);
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--target", "linux-aarch64", "--cpu", "x86-64",
        "examples/hello.ru", "-o", out.to_str().unwrap(),
    ]);
    assert!(!ok, "arch mismatch must be rejected");
    assert!(err.contains("is for x86_64"), "{}", err);
    let (ok, out2, _) = run_cli(&["targets"]);
    assert!(ok);
    assert!(out2.contains("x86-64-v3"), "{}", out2);
}

#[test]
fn 规格与目标JSON包含cpu级别() {
    let (ok, out, err) = run_cli(&["spec", "--json"]);
    assert!(ok, "{}", err);
    assert!(out.contains("\"cpu_levels\""), "spec json should list cpu levels");
    assert!(out.contains("x86-64-v3"), "spec json should contain x86-64-v3");
    let (ok, out2, err) = run_cli(&["targets", "--json"]);
    assert!(ok, "{}", err);
    assert!(out2.trim_start().starts_with('{'), "targets --json should print JSON: {}", out2);
    assert!(out2.contains("\"cpu_levels\""), "{}", out2);
    assert!(out2.contains("\"host\""), "{}", out2);
}

#[test]
fn cpu架构级别与目标匹配() {
    let out = root().join(".ruc").join("test").join("cpu_arm.bin");
    let (ok, stdout, err) = run_cli(&[
        "build", "--native", "--target", "linux-aarch64", "--cpu", "armv8-a",
        "examples/hello.ru", "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "{}", err);
    assert!(stdout.contains("cpu armv8-a"), "{}", stdout);
}

#[test]
fn 版本选项() {
    let (ok, out, err) = run_cli(&["--version"]);
    assert!(ok, "{}", err);
    assert!(out.starts_with("ruc "), "{}", out);
    let (ok, out2, _) = run_cli(&["version"]);
    assert!(ok);
    assert_eq!(out, out2);
}

#[test]
fn 裸机每核栈读取MPIDR() {
    let out = root().join(".ruc").join("test").join("percore_stack.elf");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--target", "aarch64-unknown-none", "examples/embedded_uart.ru",
        "-o", out.to_str().unwrap(),
    ]);
    assert!(ok, "{}", err);
    let bytes = fs::read(&out).unwrap();
    // `mrs xN, mpidr_el1` 的编码低 5 位是 Rt，故匹配 0xD53800A0 的 0x1F 掩码形式
    let mut found = false;
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        let w = u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
        if w & 0xFFFF_FFE0 == 0xD538_00A0 {
            found = true;
            break;
        }
        i += 4;
    }
    assert!(found, "bare-metal prologue must read MPIDR_EL1 for per-core stack");
}

#[test]
fn vm的arena占用可自省() {
    let src = temp_file("vm_arena_used.ru", r#"
use std::io;
use std::testing;
#[needs(io, testing)]
fn main() {
    let before = testing::arena_used();
    let xs = [1, 2, 3];
    let after = testing::arena_used();
    println(str(after - before));
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "{}{}", out, err);
    let delta: i64 = out.lines().find_map(|l| l.trim().parse().ok()).unwrap_or(0);
    assert!(delta > 0, "VM arena_used should reflect container allocations: {}", out);
}

#[test]
fn 闭源库接口契约生成() {
    let src = temp_file("iface_lib.ru", r#"
/// Adds two numbers.
#[export]
fn add(a: int, b: int) -> int { return a + b; }

#[export]
#[needs(fs)]
fn read_cfg(path: str) -> str {
    return path;
}

fn helper(x: int) -> int { return x; }
"#);
    let (ok, _, err) = run_cli(&["check", src.to_str().unwrap()]);
    assert!(ok, "check with #[export] failed: {}", err);

    let out = root().join(".ruc").join("test").join("iface_lib.rui");
    let (ok, stdout, err) = run_cli(&["build", "--interface", src.to_str().unwrap(), "-o", out.to_str().unwrap()]);
    assert!(ok, "ruc build --interface failed: {}", err);
    let text = fs::read_to_string(&out).unwrap();
    assert!(text.contains("package iface_lib 0.1.0"), "{}", text);
    assert!(text.contains("abi "), "{}", text);
    assert!(text.contains("/// Adds two numbers."), "{}", text);
    assert!(text.contains("fn add(a: int, b: int) -> int"), "{}", text);
    assert!(text.contains("fn read_cfg(path: str) -> str needs { std::fs }"), "{}", text);
    assert!(!text.contains("helper"), "{}", text);
    assert!(stdout.contains("2 exported functions"), "{}", stdout);

    let plain = temp_file("iface_plain.ru", "fn helper2(x: int) -> int { return x; }\n");
    let (ok, _, err) = run_cli(&["build", "--interface", plain.to_str().unwrap()]);
    assert!(!ok && err.contains("#[export]"), "expected #[export] diagnostic, got: {}", err);
}

#[test]
fn 闭源库二进制依赖可编译运行() {
    let base = root().join(".ruc").join("test").join("binlib_case");
    let pkg = base.join("libpkg");
    let app = base.join("app");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&pkg).unwrap();
    fs::create_dir_all(&app).unwrap();

    // 1) 库源码只存在于工作目录之外（模拟闭源：发布包里只有 .rui + .rubc）
    let lib_src = temp_file("binlib_src.ru", r#"
#[export]
fn add(a: int, b: int) -> int { return a + b; }

#[export]
fn greet(name: str) -> str { return "hi " + name; }
"#);
    let (ok, _, err) = run_cli(&["build", "--interface", lib_src.to_str().unwrap(), "-o", pkg.join("lib.rui").to_str().unwrap()]);
    assert!(ok, "build --interface failed: {}", err);
    let (ok, _, err) = run_cli(&["build", lib_src.to_str().unwrap(), "-o", pkg.join("lib.rubc").to_str().unwrap()]);
    assert!(ok, "build lib rubc failed: {}", err);
    fs::write(pkg.join("ru.toml"), "[package]\nname = \"binlib\"\nversion = \"0.1.0\"\nentry = \"lib.rubc\"\ninterface = \"lib.rui\"\n").unwrap();
    // 包目录里没有任何 .ru 源码
    assert!(fs::read_dir(&pkg).unwrap().all(|e| !e.unwrap().path().extension().map(|x| x == "ru").unwrap_or(false)));

    // 2) 应用依赖该闭源库
    fs::write(app.join("ru.toml"), "[package]\nname = \"binlib_app\"\nversion = \"0.1.0\"\nentry = \"main.ru\"\n\n[dependencies]\nbinlib = { path = \"../libpkg\" }\n").unwrap();
    fs::write(app.join("main.ru"), r#"
use binlib;
use std::io;

#[needs(fs, io)]#[needs(io)]
fn main() {
    println(str(binlib::add(2, 40)));
    println(binlib::greet("rulang"));
}
"#).unwrap();
    let main_ru = app.join("main.ru");

    let (ok, _, err) = run_cli(&["check", main_ru.to_str().unwrap()]);
    assert!(ok, "check against .rui failed: {}", err);

    let (ok, out, err) = run_cli(&["run", main_ru.to_str().unwrap()]);
    assert!(ok, "run against .rubc failed: {}{}", out, err);
    assert_eq!(out, "42\nhi rulang\n", "unexpected output: {}", out);

    let out_rubc = app.join("main.rubc");
    let (ok, _, err) = run_cli(&["build", main_ru.to_str().unwrap(), "-o", out_rubc.to_str().unwrap()]);
    assert!(ok, "build with binary dep failed: {}", err);
    let (ok, out2, err) = run_cli(&["run-bc", out_rubc.to_str().unwrap()]);
    assert!(ok, "run-bc failed: {}{}", out2, err);
    assert_eq!(out2, "42\nhi rulang\n", "unexpected run-bc output: {}", out2);

    // 3) 参数个数不对时按 .rui 签名报语义错误
    fs::write(app.join("main.ru"), "use binlib;\n#[needs(fs)]\nfn main() { let x = binlib::add(1); }\n").unwrap();
    let (ok, _, err) = run_cli(&["check", main_ru.to_str().unwrap()]);
    assert!(!ok && err.contains("expects 2 arguments"), "expected arity diagnostic, got: {}", err);
}

#[test]
fn 闭源库接口变更拒绝旧实现() {
    let base = root().join(".ruc").join("test").join("binlib_abi");
    let pkg = base.join("libpkg");
    let app = base.join("app");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&pkg).unwrap();
    fs::create_dir_all(&app).unwrap();

    let lib_src = temp_file("binlib_abi_src.ru", "#[export]\nfn add(a: int, b: int) -> int { return a + b; }\n");
    let (ok, _, err) = run_cli(&["build", "--interface", lib_src.to_str().unwrap(), "-o", pkg.join("lib.rui").to_str().unwrap()]);
    assert!(ok, "{}", err);
    let (ok, _, err) = run_cli(&["build", lib_src.to_str().unwrap(), "-o", pkg.join("lib.rubc").to_str().unwrap()]);
    assert!(ok, "{}", err);
    fs::write(pkg.join("ru.toml"), "[package]\nname = \"binlib\"\nversion = \"0.1.0\"\nentry = \"lib.rubc\"\ninterface = \"lib.rui\"\n").unwrap();
    fs::write(app.join("ru.toml"), "[package]\nname = \"binlib_abi_app\"\nversion = \"0.1.0\"\nentry = \"main.ru\"\n\n[dependencies]\nbinlib = { path = \"../libpkg\" }\n").unwrap();
    fs::write(app.join("main.ru"), "use binlib;\n#[needs(fs)]\nfn main() { let x = binlib::add(1, 2); }\n").unwrap();
    let main_ru = app.join("main.ru");
    let (ok, _, err) = run_cli(&["check", main_ru.to_str().unwrap()]);
    assert!(ok, "{}", err);

    // 接口新增了一个导出函数（ABI 变了），但 .rubc 仍是旧的
    let lib_src2 = temp_file("binlib_abi_src2.ru", "#[export]\nfn add(a: int, b: int) -> int { return a + b; }\n#[export]\nfn extra() -> int { return 1; }\n");
    let (ok, _, err) = run_cli(&["build", "--interface", lib_src2.to_str().unwrap(), "-o", pkg.join("lib.rui").to_str().unwrap()]);
    assert!(ok, "{}", err);
    let (ok, _, err) = run_cli(&["check", main_ru.to_str().unwrap()]);
    assert!(!ok, "stale .rubc should be rejected");
    assert!(err.contains("interface abi mismatch"), "expected abi mismatch diagnostic, got: {}", err);
}

#[test]
fn 原生PE与MachO体积受bss控制() {
    for target in ["windows", "macos"] {
        let out = root().join(".ruc").join("test").join(format!("hello_{}.bin", target));
        let (ok, _, err) = run_cli(&["build", "--native", "--target", target, "examples/hello.ru", "-o", out.to_str().unwrap()]);
        assert!(ok, "build for {} failed: {}", target, err);
        let len = fs::metadata(&out).unwrap().len();
        assert!(len < 200_000, "{} hello world is {} bytes (bss not honored?)", target, len);
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn 静态库导出C_ABI函数可被extern调用() {
    let dir = root().join(".ruc").join("test").join("static_lib_export");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let lib_src = dir.join("libfoo.ru");
    fs::write(&lib_src, r#"
#[export]
fn add(a: int, b: int) -> int { return a + b; }

#[export]
fn fib(n: int) -> int {
    if n < 2 { return n; }
    return fib(n - 1) + fib(n - 2);
}

fn helper(x: int) -> int { return x * 2; }
"#).unwrap();

    let lib = dir.join("libfoo.a");
    let (ok, out, err) = run_cli(&["build", "--lib", lib_src.to_str().unwrap(), "-o", lib.to_str().unwrap()]);
    assert!(ok, "build --lib failed: {}{}", out, err);
    assert!(out.contains("2 exported functions"), "{}", out);

    // 同一份源码生成 .rui：导出签名与静态库一致
    let rui = dir.join("libfoo.rui");
    let (ok, _, err) = run_cli(&["build", "--interface", lib_src.to_str().unwrap(), "-o", rui.to_str().unwrap()]);
    assert!(ok, "build --interface failed: {}", err);
    let text = fs::read_to_string(&rui).unwrap();
    assert!(text.contains("fn add(a: int, b: int) -> int"), "{}", text);
    assert!(text.contains("fn fib(n: int) -> int"), "{}", text);
    assert!(!text.contains("helper"), "{}", text);

    let app = dir.join("app.ru");
    fs::write(&app, r#"
extern "C" {
    fn add(a: int, b: int) -> int;
    fn fib(n: int) -> int;
}

use std::io;

#[needs(ffi "foo", fs, io)]#[needs(io, ffi "foo")]
fn main() {
    unsafe {
        println(str(add(1, 2)));
        println(str(fib(10)));
    }
}
"#).unwrap();
    let bin = dir.join("app");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--static-lib", lib.to_str().unwrap(),
        app.to_str().unwrap(), "-o", bin.to_str().unwrap(),
    ]);
    assert!(ok, "static link build failed: {}", err);
    make_executable(&bin);
    let res = Command::new(&bin).output().unwrap();
    assert!(res.status.success(), "static lib binary failed: {:?}", res);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "3\n55\n");
}

#[test]
fn 闭源库签名与离线验签() {
    let base = root().join(".ruc").join("test").join("sig_case");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let lib_src = base.join("lib.ru");
    fs::write(&lib_src, "#[export]\nfn add(a: int, b: int) -> int { return a + b; }\n").unwrap();
    let rui = base.join("lib.rui");
    let rubc = base.join("lib.rubc");
    let (ok, _, err) = run_cli(&["build", "--interface", lib_src.to_str().unwrap(), "-o", rui.to_str().unwrap()]);
    assert!(ok, "{}", err);
    let (ok, _, err) = run_cli(&["build", lib_src.to_str().unwrap(), "-o", rubc.to_str().unwrap()]);
    assert!(ok, "{}", err);

    let key = base.join("k.key");
    let (ok, out, err) = run_cli(&["keygen", "--email", "t@example.com", "-o", key.to_str().unwrap()]);
    assert!(ok, "{}", err);
    let pubkey = out.lines().find_map(|l| l.strip_prefix("public_key ")).unwrap_or("").to_string();
    assert_eq!(pubkey.len(), 64, "unexpected keygen output: {}", out);

    let sig = base.join("lib.sig");
    let (ok, _, err) = run_cli(&["sign", rui.to_str().unwrap(), rubc.to_str().unwrap(),
        "--key", key.to_str().unwrap(), "-o", sig.to_str().unwrap()]);
    assert!(ok, "sign failed: {}", err);
    let sig_text = fs::read_to_string(&sig).unwrap();
    assert!(sig_text.starts_with("rusig1\n"), "{}", sig_text);
    assert!(sig_text.contains(&pubkey), "{}", sig_text);

    let (ok, out, err) = run_cli(&["verify", rui.to_str().unwrap(), rubc.to_str().unwrap(),
        "--sig", sig.to_str().unwrap()]);
    assert!(ok, "verify failed: {}{}", out, err);
    assert!(out.contains(&pubkey), "{}", out);

    // 公钥不匹配时拒绝
    let (ok, _, err) = run_cli(&["verify", rui.to_str().unwrap(), rubc.to_str().unwrap(),
        "--sig", sig.to_str().unwrap(), "--pub", &"0".repeat(64)]);
    assert!(!ok && err.contains("does not match"), "{}", err);

    // 篡改产物后验签失败
    let mut tampered = fs::read(&rubc).unwrap();
    tampered.push(0);
    let bad = base.join("lib_bad.rubc");
    fs::write(&bad, &tampered).unwrap();
    let bad_named = base.join("lib_bad_dir");
    fs::create_dir_all(&bad_named).unwrap();
    let bad_same_name = bad_named.join("lib.rubc");
    fs::write(&bad_same_name, &tampered).unwrap();
    let (ok, _, err) = run_cli(&["verify", rui.to_str().unwrap(), bad_same_name.to_str().unwrap(),
        "--sig", sig.to_str().unwrap()]);
    assert!(!ok && err.contains("digest mismatch"), "expected digest mismatch, got: {}", err);

    // 发布方声明 signature + pubkey；消费方编译时自动验签
    let pkg = base.join("pkg");
    fs::create_dir_all(&pkg).unwrap();
    fs::copy(&rui, pkg.join("lib.rui")).unwrap();
    fs::copy(&rubc, pkg.join("lib.rubc")).unwrap();
    fs::copy(&sig, pkg.join("lib.sig")).unwrap();
    fs::write(pkg.join("ru.toml"), format!(
        "[package]\nname = \"siglib\"\nversion = \"0.1.0\"\nentry = \"lib.rubc\"\ninterface = \"lib.rui\"\nsignature = \"lib.sig\"\npubkey = \"{}\"\n", pubkey)).unwrap();
    let app = base.join("app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("ru.toml"), "[package]\nname = \"sigapp\"\nversion = \"0.1.0\"\nentry = \"main.ru\"\n\n[dependencies]\nsiglib = { path = \"../pkg\" }\n").unwrap();
    fs::write(app.join("main.ru"), "use siglib;\nuse std::io;\n#[needs(io)]#[needs(fs, io)]\n\nfn main() {\n    println(str(siglib::add(2, 3)));\n}\n").unwrap();
    let main_ru = app.join("main.ru");
    let (ok, out, err) = run_cli(&["run", main_ru.to_str().unwrap()]);
    assert!(ok, "signed dependency run failed: {}{}", out, err);
    assert!(out.starts_with('5'), "{}", out);

    // 篡改 .rui 后依赖验签失败（签名绑定契约 + 产物）
    let mut text = fs::read_to_string(pkg.join("lib.rui")).unwrap();
    text = text.replace("0.1.0", "0.2.0");
    fs::write(pkg.join("lib.rui"), text).unwrap();
    let (ok, _, err) = run_cli(&["check", main_ru.to_str().unwrap()]);
    assert!(!ok && err.contains("signature check failed"), "expected signature failure, got: {}", err);
}

/// P6-9 端到端验收：接口生成 → 闭源库打包（无源码）→ 签名 → 消费方验签、编译、运行、沙箱。
#[test]
fn 闭源库端到端验收() {
    let base = root().join(".ruc").join("test").join("closed_e2e");
    let _ = fs::remove_dir_all(&base);
    let src_dir = base.join("src");
    let pkg = base.join("pkg");
    let app = base.join("app");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&pkg).unwrap();
    fs::create_dir_all(&app).unwrap();

    // 1) 库源码只存在于打包目录之外
    let lib_ru = src_dir.join("mathlib.ru");
    fs::write(&lib_ru, r#"
use std::fs;

/// Adds two numbers.
#[export]
fn add(a: int, b: int) -> int { return a + b; }

#[export]
fn factorial(n: int) -> int {
    if n <= 1 { return 1; }
    return n * factorial(n - 1);
}

#[export]
#[needs(fs)]
fn file_exists(path: str) -> bool {
    return fs::exists(path);
}
"#).unwrap();

    // 2) 打包：只有 .rui 契约 + .rubc 实现 + ru.toml，没有 .ru 源码
    let rui = pkg.join("mathlib.rui");
    let rubc = pkg.join("mathlib.rubc");
    let (ok, _, err) = run_cli(&["build", "--interface", lib_ru.to_str().unwrap(), "-o", rui.to_str().unwrap()]);
    assert!(ok, "interface build failed: {}", err);
    let (ok, _, err) = run_cli(&["build", lib_ru.to_str().unwrap(), "-o", rubc.to_str().unwrap()]);
    assert!(ok, "bytecode build failed: {}", err);
    let rui_text = fs::read_to_string(&rui).unwrap();
    assert!(rui_text.contains("fn add(a: int, b: int) -> int"), "{}", rui_text);
    assert!(rui_text.contains("fn file_exists(path: str) -> bool needs { std::fs }"), "{}", rui_text);

    // 3) 签名：契约 + 产物由同一 ed25519 签名绑定
    let key = base.join("k.key");
    let (ok, out, err) = run_cli(&["keygen", "--email", "e2e@example.com", "-o", key.to_str().unwrap()]);
    assert!(ok, "{}", err);
    let pubkey = out.lines().find_map(|l| l.strip_prefix("public_key ")).unwrap_or("").to_string();
    assert_eq!(pubkey.len(), 64, "{}", out);
    let sig = pkg.join("mathlib.sig");
    let (ok, _, err) = run_cli(&["sign", rui.to_str().unwrap(), rubc.to_str().unwrap(),
        "--key", key.to_str().unwrap(), "-o", sig.to_str().unwrap()]);
    assert!(ok, "sign failed: {}", err);
    let (ok, vout, err) = run_cli(&["verify", rui.to_str().unwrap(), rubc.to_str().unwrap(),
        "--sig", sig.to_str().unwrap()]);
    assert!(ok, "verify failed: {}{}", vout, err);

    fs::write(pkg.join("ru.toml"), format!(
        "[package]\nname = \"mathlib\"\nversion = \"0.1.0\"\nentry = \"mathlib.rubc\"\ninterface = \"mathlib.rui\"\nsignature = \"mathlib.sig\"\npubkey = \"{}\"\n",
        pubkey)).unwrap();
    assert!(
        fs::read_dir(&pkg).unwrap().all(|e| e.unwrap().path().extension().map(|x| x != "ru").unwrap_or(true)),
        "package dir must not contain .ru sources"
    );

    // 4) 消费方工程：只依赖闭源包
    fs::write(app.join("ru.toml"), "[package]\nname = \"closed_app\"\nversion = \"0.1.0\"\nentry = \"main.ru\"\n\n[dependencies]\nmathlib = { path = \"../pkg\" }\n").unwrap();
    fs::write(app.join("main.ru"), r#"
use mathlib;
use std::io;

#[needs(io, fs)]
fn main() {
    println(str(mathlib::add(20, 22)));
    println(str(mathlib::factorial(6)));
    println(str(mathlib::file_exists("examples/hello.ru")));
}
"#).unwrap();
    let main_ru = app.join("main.ru");

    let (ok, _, err) = run_cli(&["check", main_ru.to_str().unwrap()]);
    assert!(ok, "check failed: {}", err);

    let (ok, out, err) = run_cli(&["run", main_ru.to_str().unwrap()]);
    assert!(ok, "run failed: {}{}", out, err);
    assert!(out.starts_with("42\n720\ntrue\n"), "unexpected output: {}", out);

    let app_rubc = app.join("main.rubc");
    let (ok, _, err) = run_cli(&["build", main_ru.to_str().unwrap(), "-o", app_rubc.to_str().unwrap()]);
    assert!(ok, "build failed: {}", err);
    let (ok, out2, err) = run_cli(&["run-bc", app_rubc.to_str().unwrap()]);
    assert!(ok, "run-bc failed: {}{}", out2, err);
    assert!(out2.starts_with("42\n720\ntrue\n"), "unexpected run-bc output: {}", out2);

    // 5) 沙箱仍生效：未授予 std::fs 时拒绝，授权后恢复
    let (ok, _, err) = run_cli(&["run", "--sandbox", main_ru.to_str().unwrap()]);
    assert!(!ok, "sandbox should deny undeclared capability");
    assert!(err.contains("capability denied"), "expected capability diagnostic, got: {}", err);
    let (ok, out3, err) = run_cli(&["run", "--sandbox", "--allow", "std::fs", main_ru.to_str().unwrap()]);
    assert!(ok, "sandbox run with --allow std::fs failed: {}{}", out3, err);
    assert!(out3.starts_with("42\n720\ntrue\n"), "{}", out3);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn 自升级检查与校验失败不改二进制() {
    use std::io::{Read, Write};
    let base = root().join(".ruc").join("test").join("self_update");
    let _ = fs::remove_dir_all(&base);
    let stage = base.join("stage");
    fs::create_dir_all(&stage).unwrap();

    // 造一个假的发布归档：ruc-linux-x86_64.tar.gz 里放 ruc-linux-x86_64
    fs::write(stage.join("ruc-linux-x86_64"), b"NEWBIN").unwrap();
    let archive_path = base.join("ruc-linux-x86_64.tar.gz");
    let ok = Command::new("tar")
        .args(["-czf", archive_path.to_str().unwrap(), "-C", stage.to_str().unwrap(), "ruc-linux-x86_64"])
        .status().unwrap().success();
    assert!(ok, "tar failed");
    let archive = fs::read(&archive_path).unwrap();
    let sha_out = Command::new("sha256sum").arg(&archive_path).output().unwrap();
    let good_sum = String::from_utf8_lossy(&sha_out.stdout).split_whitespace().next().unwrap().to_string();
    let bad_sum = "0".repeat(64);

    // 本地 mock 发布服务
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve = {
        let archive = archive.clone();
        let good_sum = good_sum.clone();
        let bad_sum = bad_sum.clone();
        std::thread::spawn(move || {
            for _ in 0..20 {
                let Ok((mut stream, _)) = listener.accept() else { continue };
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, body): (&str, Vec<u8>) = match path.as_str() {
                    "/latest.json" => ("200 OK", format!(
                        "{{\"tag_name\": \"v9.9.9\", \"assets\": [{{\"name\": \"ruc-linux-x86_64.tar.gz\", \"browser_download_url\": \"http://127.0.0.1:{port}/ruc-linux-x86_64.tar.gz\"}}]}}"
                    ).into_bytes()),
                    "/ruc-linux-x86_64.tar.gz" => ("200 OK", archive.clone()),
                    "/ruc-linux-x86_64.tar.gz.sha256" => ("200 OK", format!("{}  ruc-linux-x86_64.tar.gz\n", good_sum).into_bytes()),
                    "/bad/latest.json" => ("200 OK", format!(
                        "{{\"tag_name\": \"v9.9.9\", \"assets\": [{{\"name\": \"ruc-linux-x86_64.tar.gz\", \"browser_download_url\": \"http://127.0.0.1:{port}/bad/ruc-linux-x86_64.tar.gz\"}}]}}"
                    ).into_bytes()),
                    "/bad/ruc-linux-x86_64.tar.gz" => ("200 OK", archive.clone()),
                    "/bad/ruc-linux-x86_64.tar.gz.sha256" => ("200 OK", format!("{}  ruc-linux-x86_64.tar.gz\n", bad_sum).into_bytes()),
                    _ => ("404 Not Found", b"not found".to_vec()),
                };
                let head = format!("HTTP/1.0 {}\r\nContent-Length: {}\r\n\r\n", status, body.len());
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        })
    };
    let _ = &serve;
    let base_url = format!("http://127.0.0.1:{}", port);

    let (ok, out, err) = run_cli(&["self-update", "--check", "--base", &base_url]);
    assert!(ok, "self-update --check failed: {}{}", out, err);
    assert!(out.contains("current "), "{}", out);
    assert!(out.contains("latest 9.9.9"), "{}", out);

    let target = base.join("ruc");
    fs::write(&target, b"OLD").unwrap();
    let (ok, out, err) = run_cli(&["self-update", "--base", &base_url, "--install-to", target.to_str().unwrap()]);
    assert!(ok, "self-update failed: {}{}", out, err);
    assert_eq!(fs::read(&target).unwrap(), b"NEWBIN");

    // 校验失败时不改动二进制
    let target2 = base.join("ruc2");
    fs::write(&target2, b"ORIGINAL").unwrap();
    let bad_url = format!("{}/bad", base_url);
    let (ok, _, err) = run_cli(&["self-update", "--base", &bad_url, "--install-to", target2.to_str().unwrap()]);
    assert!(!ok, "bad checksum should fail");
    assert!(err.contains("checksum mismatch"), "expected checksum mismatch, got: {}", err);
    assert_eq!(fs::read(&target2).unwrap(), b"ORIGINAL");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持self_update子命令() {
    use std::io::{Read, Write};
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let base = root().join(".ruc").join("test").join("native_self_update");
    let _ = fs::remove_dir_all(&base);
    let stage = base.join("stage");
    fs::create_dir_all(&stage).unwrap();
    fs::write(stage.join("ruc-linux-x86_64"), b"NEWBIN").unwrap();
    let archive_path = base.join("ruc-linux-x86_64.tar.gz");
    let ok = Command::new("tar")
        .args(["-czf", archive_path.to_str().unwrap(), "-C", stage.to_str().unwrap(), "ruc-linux-x86_64"])
        .status().unwrap().success();
    assert!(ok, "tar failed");
    let archive = fs::read(&archive_path).unwrap();
    let sha_out = Command::new("sha256sum").arg(&archive_path).output().unwrap();
    let good_sum = String::from_utf8_lossy(&sha_out.stdout).split_whitespace().next().unwrap().to_string();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve = {
        let archive = archive.clone();
        let good_sum = good_sum.clone();
        std::thread::spawn(move || {
            for _ in 0..20 {
                let Ok((mut stream, _)) = listener.accept() else { continue };
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, body): (&str, Vec<u8>) = match path.as_str() {
                    "/latest.json" => ("200 OK", format!(
                        "{{\"tag_name\": \"v9.9.9\", \"assets\": [{{\"name\": \"ruc-linux-x86_64.tar.gz\", \"browser_download_url\": \"http://127.0.0.1:{port}/ruc-linux-x86_64.tar.gz\"}}]}}"
                    ).into_bytes()),
                    "/ruc-linux-x86_64.tar.gz" => ("200 OK", archive.clone()),
                    "/ruc-linux-x86_64.tar.gz.sha256" => ("200 OK", format!("{}  ruc-linux-x86_64.tar.gz\n", good_sum).into_bytes()),
                    _ => ("404 Not Found", b"not found".to_vec()),
                };
                let head = format!("HTTP/1.0 {}\r\nContent-Length: {}\r\n\r\n", status, body.len());
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        })
    };
    let _ = &serve;
    let base_url = format!("http://127.0.0.1:{}", port);

    let out = Command::new(&seed).current_dir(root())
        .args(["self-update", "--check", "--base", &base_url]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "seed self-update --check failed: {}{}", text, String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("current 0.0.1"), "{}", text);
    assert!(text.contains("latest 9.9.9"), "{}", text);

    let target = base.join("ruc");
    fs::write(&target, b"OLD").unwrap();
    let out = Command::new(&seed).current_dir(root())
        .args(["self-update", "--base", &base_url, "--install-to", target.to_str().unwrap()]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "seed self-update failed: {}{}", text, String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("updated to 9.9.9"), "{}", text);
    assert_eq!(fs::read(&target).unwrap(), b"NEWBIN");
}

#[test]
fn 域名站点与默认注册表() {
    let cname = fs::read_to_string(root().join("site").join("CNAME")).unwrap();
    assert_eq!(cname.trim(), "rulanglabs.com");
    let index = fs::read_to_string(root().join("site").join("index.html")).unwrap();
    assert!(index.contains("rulanglabs.com"), "site should mention the domain");
    assert!(index.contains("github.com/rulang-labs/rulang/releases"), "site should link releases");
    assert!(index.contains("/registry/"), "site should document the registry endpoint");
    let pages = fs::read_to_string(root().join(".github").join("workflows").join("pages.yml")).unwrap();
    assert!(pages.contains("actions/deploy-pages"), "{}", pages);
    assert!(pages.contains("path: site"), "{}", pages);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子与Stage1支持接口生成() {
    let src = temp_file("stage1_iface.ru", r#"
#[export]
fn add(a: int, b: int) -> int { return a + b; }

#[export]
#[needs(fs)]
fn read_cfg(path: str) -> str {
    return path;
}

fn helper(x: int) -> int { return x; }
"#);
    let reference = root().join(".ruc").join("test").join("stage1_iface_ref.rui");
    let (ok, _, err) = run_cli(&["build", "--interface", src.to_str().unwrap(), "-o", reference.to_str().unwrap()]);
    assert!(ok, "stage0 interface failed: {}", err);
    let ref_text = fs::read_to_string(&reference).unwrap();
    assert!(ref_text.contains("fn add(a: int, b: int) -> int"), "{}", ref_text);
    assert!(ref_text.contains("fn read_cfg(path: str) -> str needs { std::fs }"), "{}", ref_text);

    // native seed compiler
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let nc_out = root().join(".ruc").join("test").join("stage1_iface_nc.rui");
    let out = Command::new(&seed).current_dir(root())
        .args(["build", src.to_str().unwrap(), "--interface", "-o", nc_out.to_str().unwrap()])
        .output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(fs::read_to_string(&nc_out).unwrap(), ref_text, "native seed .rui differs from stage0");

    // Stage 1 bytecode seed
    let seed1 = root().join("bootstrap").join("seed_py").join("stage1.rubc");
    let st1_out = root().join(".ruc").join("test").join("stage1_iface_st1.rui");
    let (ok, out1, err1) = run_cli(&["run-bc", seed1.to_str().unwrap(), "--", "build",
        src.to_str().unwrap(), "--interface", "-o", st1_out.to_str().unwrap()]);
    assert!(ok, "stage1 interface failed: {}{}", out1, err1);
    assert_eq!(fs::read_to_string(&st1_out).unwrap(), ref_text, "stage1 .rui differs from stage0");
}

#[test]
fn VM支持option与result内建和问号() {
    let src = temp_file("vm_option.ru", r#"
use std::io;
use std::option;
use std::result;

fn get(n: int) -> option {
    if n > 0 { return some(n); }
    return none();
}

fn bump(n: int) -> option {
    let v = get(n)?;
    return some(v + 1);
}

fn parse_positive(n: int) -> result {
    if n > 0 { return ok(n); }
    return err("negative");
}

#[needs(io)]
fn main() {
    println(str(is_some(some(1))));
    println(str(unwrap(some(7))));
    println(str(is_none(none())));
    println(str(unwrap_or(none(), 42)));
    println(str(unwrap(bump(5))));
    println(str(is_none(bump(0))));
    println(str(is_ok(parse_positive(3))));
    println(str(unwrap_err(parse_positive(-1))));
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "vm option run failed: {}{}", out, err);
    let lines: Vec<&str> = out.lines().take(8).collect();
    assert_eq!(lines, vec!["true", "7", "true", "42", "6", "true", "true", "negative"], "{}", out);
}

 #[test]
fn 函数值与闭包() {
    let src = temp_file("fn_values.ru", r#"
use std::io;

fn add(a: int, b: int) -> int {
    return a + b;
}

fn apply(f: fn, a: int, b: int) -> int {
    return f(a, b);
}

fn make_adder(k: int) -> fn {
    return fn(x: int) -> int { return x + k; };
}

fn main() {
    let f = add;
    println(str(f(2, 3)));
    println(str(apply(add, 10, 20)));
    let add5 = make_adder(5);
    let add10 = make_adder(10);
    println(str(add5(3)));
    println(str(add10(3)));
    println(str(add5(1)));
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "function values failed: {}{}", out, err);
    let lines: Vec<&str> = out.lines().take(5).collect();
    assert_eq!(lines, vec!["5", "30", "8", "13", "6"], "{}", out);

    // 原生后端同样支持函数值 / 闭包（传递、返回、捕获）
    let bin = root().join(".ruc").join("test").join("fn_values.bin");
    let (ok, _, err) = run_cli(&["build", "--native", src.to_str().unwrap(), "-o", bin.to_str().unwrap()]);
    assert!(ok, "native build failed: {}", err);
    make_executable(&bin);
    let res = Command::new(&bin).output().unwrap();
    assert!(res.status.success(), "native function values failed: {:?}", res);
    assert_eq!(String::from_utf8_lossy(&res.stdout), out);
}

#[test]
fn 标准库源码模块按需合并() {
    // P9-3：`use std::iter;` → 合并 std/iter.ru（源码层标准库）
    let src = temp_file("std_iter.ru", r#"
use std::io;
use std::iter;

#[needs(io)]
fn main() {
    println(str(iter::sum([1, 2, 3])));
    println(str(iter::doubled([1, 2])));
    println(str(iter::map_list([1, 2, 3], fn(x: int) -> int { return x * 10; })));
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "std::iter failed: {}{}", out, err);
    let lines: Vec<&str> = out.lines().take(3).collect();
    assert_eq!(lines, vec!["6", "[2, 4]", "[10, 20, 30]"], "{}", out);
}

#[test]
fn 构建缓存与ruc_clean() {
    let src = temp_file("cache_demo.ru", "use std::io;\n#[needs(io)]\nfn main() { println(\"hi\"); }\n");
    let cache = root().join(".ruc").join("test").join("build_cache_dir");
    let _ = fs::remove_dir_all(&cache);
    let cache_arg = cache.to_str().unwrap().to_string();
    let out_path = root().join(".ruc").join("test").join("cache_demo.rubc");

    let (ok, out, err) = run_cli(&["build", src.to_str().unwrap(), "-o", out_path.to_str().unwrap(), "--cache-dir", &cache_arg]);
    assert!(ok, "first build failed: {}{}", out, err);
    assert!(!out.contains("cache hit"), "first build must miss cache: {}", out);
    let first = fs::read(&out_path).unwrap();

    let (ok, out, err) = run_cli(&["build", src.to_str().unwrap(), "-o", out_path.to_str().unwrap(), "--cache-dir", &cache_arg]);
    assert!(ok, "second build failed: {}{}", out, err);
    assert!(out.contains("cache hit"), "second build must hit cache: {}", out);
    assert_eq!(fs::read(&out_path).unwrap(), first);

    // 源码变化后缓存失效
    fs::write(&src, "use std::io;\n#[needs(io)]\nfn main() { println(\"hello\"); }\n").unwrap();
    let (ok, out, err) = run_cli(&["build", src.to_str().unwrap(), "-o", out_path.to_str().unwrap(), "--cache-dir", &cache_arg]);
    assert!(ok, "third build failed: {}{}", out, err);
    assert!(!out.contains("cache hit"), "changed source must miss cache: {}", out);
    assert_ne!(fs::read(&out_path).unwrap(), first);

    let (ok, out, err) = run_cli(&["clean", "--cache-dir", &cache_arg, "--json"]);
    assert!(ok, "clean failed: {}{}", out, err);
    assert!(out.contains("\"removed\":true"), "{}", out);
    assert!(!cache.exists(), "cache dir should be removed");
}

#[test]
fn 函数值签名检查() {
    let good = temp_file("fn_sig_ok.ru", r#"
use std::io;

fn add(a: int, b: int) -> int {
    return a + b;
}

fn main() {
    let f = add;
    println(str(f(2, 3)));
    let g = fn(x: int) -> int { return x * 2; };
    println(str(g(4)));
}
"#);
    let (ok, out, err) = run_cli(&["run", good.to_str().unwrap()]);
    assert!(ok, "fn signature ok case failed: {}{}", out, err);
    let lines: Vec<&str> = out.lines().take(2).collect();
    assert_eq!(lines, vec!["5", "8"], "{}", out);

    let bad = temp_file("fn_sig_bad.ru", r#"
use std::io;

fn add(a: int, b: int) -> int {
    return a + b;
}

fn main() {
    let f = add;
    println(str(f(1)));
    println(str(f(1, "x")));
}
"#);
    let (ok, _, err) = run_cli(&["check", bad.to_str().unwrap()]);
    assert!(!ok, "wrong-arity fn value call must be rejected");
    assert!(err.contains("call to `f` expects 2 arguments, got 1"), "{}", err);
    assert!(err.contains("argument 2 of call to `f` has type `str`"), "{}", err);
}

#[test]
fn for可以遍历any容器() {
    // P12-3：json::parse 返回 any，`for x in arr` / `for k in obj` 直接用
    let src = temp_file("for_any.ru", r#"
use std::io;
use std::json;
#[needs(io)]
fn main() {
    let arr = json::parse("[1, 2, 3]");
    for x in arr { println(str(x)); }
    let obj = json::parse("{\"a\": 1, \"b\": 2}");
    for k in obj { println(str(k)); }
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "for over any failed: {}{}", out, err);
    let lines: Vec<&str> = out.lines().take(5).collect();
    assert_eq!(lines, vec!["1", "2", "3", "a", "b"], "{}", out);
}

#[test]
fn for遍历map得到键() {
    let src = temp_file("for_map.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    let m = {"b": 2, "a": 1};
    for k in m { println(k + "=" + str(m[k])); }
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "for over map failed: {}{}", out, err);
    let lines: Vec<&str> = out.lines().take(2).collect();
    assert_eq!(lines, vec!["a=1", "b=2"], "{}", out);
}

#[test]
fn let不可重新赋值() {
    let src = temp_file("let_immutable.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    let x = 1;
    x = 2;
    println(str(x));
}
"#);
    let (ok, _, err) = run_cli(&["check", src.to_str().unwrap()]);
    assert!(!ok, "assigning to a `let` binding must be rejected");
    assert!(err.contains("cannot assign to immutable variable"), "{}", err);
    let ok_src = temp_file("let_immutable_ok.ru", "fn main() { var x = 1; x = 2; }\n");
    let (ok, _, err) = run_cli(&["check", ok_src.to_str().unwrap()]);
    assert!(ok, "var assignment should be allowed: {}", err);
}

#[test]
fn 无类型标注的全局量从初始化推断() {
    let src = temp_file("global_infer.ru", r#"
let ROUTES = [1, 2, 3];
#[needs(io)]
fn main() {
    var s = 0;
    for r in ROUTES { s = s + r; }
    println(str(s));
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "global inference run failed: {}{}", out, err);
    assert!(out.starts_with("6"), "{}", out);
}

#[test]
fn test函数执行全局初始化() {
    let src = temp_file("test_global_init.ru", r#"
use std::assert;

let GREETING = "hi";

#[test]
fn t_global() {
    assert::eq(GREETING, "hi");
}

fn main() { }
"#);
    let (ok, out, err) = run_cli(&["test", src.to_str().unwrap()]);
    assert!(ok, "ruc test failed: {}{}", out, err);
    assert!(out.contains("1 passed / 1 total"), "{}", out);
}

#[test]
fn check与test加载path依赖() {
    let base = root().join(".ruc").join("test").join("dep_check");
    let _ = fs::remove_dir_all(&base);
    let lib = base.join("lib");
    let app = base.join("app");
    fs::create_dir_all(&lib).unwrap();
    fs::create_dir_all(&app).unwrap();
    fs::write(lib.join("ru.toml"), "[package]\nname = \"myutil\"\nversion = \"0.1.0\"\nentry = \"util.ru\"\n").unwrap();
    fs::write(lib.join("util.ru"), "fn add2(x: int) -> int { return x + 2; }\n").unwrap();
    fs::write(app.join("ru.toml"), "[package]\nname = \"depapp\"\nversion = \"0.1.0\"\nentry = \"main.ru\"\n\n[dependencies]\nmyutil = { path = \"../lib\" }\n").unwrap();
    fs::write(app.join("main.ru"), "use std::assert;\nuse myutil;\n#[test]\nfn t_dep() { assert::eq(myutil::add2(3), 5); }\n#[needs(fs)]\nfn main() { let x = myutil::add2(3); }\n").unwrap();
    let main_ru = app.join("main.ru");
    let (ok, out, err) = run_cli(&["check", main_ru.to_str().unwrap()]);
    assert!(ok, "ruc check should load path deps: {}{}", out, err);
    let (ok, out, err) = run_cli(&["test", main_ru.to_str().unwrap()]);
    assert!(ok, "ruc test should load path deps: {}{}", out, err);
    assert!(out.contains("1 passed / 1 total"), "{}", out);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持target选项生成不同架构可执行文件() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let src = temp_file("nc_target.ru", "use std::io;\n#[needs(io)]#[needs(fs, io)]\n\nfn main() {\n    println(\"target ok\");\n}\n");
    let out_x64 = root().join(".ruc").join("test").join("nc_target_x64.elf");
    let out_arm = root().join(".ruc").join("test").join("nc_target_arm64.elf");
    let run = |args: &[&str]| {
        let out = Command::new(&seed).current_dir(root()).args(args).output().unwrap();
        assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    };
    run(&["build", src.to_str().unwrap(), "-o", out_x64.to_str().unwrap()]);
    run(&["build", src.to_str().unwrap(), "--target", "linux-aarch64", "-o", out_arm.to_str().unwrap()]);
    let x64 = fs::read(&out_x64).unwrap();
    let arm = fs::read(&out_arm).unwrap();
    assert_eq!(&x64[0..4], b"\x7fELF");
    assert_eq!(&arm[0..4], b"\x7fELF");
    assert_eq!(u16::from_le_bytes([x64[18], x64[19]]), 62, "x86-64 e_machine");
    assert_eq!(u16::from_le_bytes([arm[18], arm[19]]), 183, "aarch64 e_machine");
    // x86-64 产物可直接运行
    make_executable(&out_x64);
    let res = Command::new(&out_x64).output().unwrap();
    assert!(res.status.success());
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "target ok");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持build_lib静态库() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let dir = root().join(".ruc").join("test").join("native_lib");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let lib_ru = dir.join("libfoo.ru");
    fs::write(&lib_ru, r#"
#[export]
fn add(a: int, b: int) -> int { return a + b; }

#[export]
fn fib(n: int) -> int {
    if n < 2 { return n; }
    return fib(n - 1) + fib(n - 2);
}

fn helper(x: int) -> int { return x * 2; }
"#).unwrap();
    let lib_a = dir.join("libfoo.a");
    let out = Command::new(&seed).current_dir(root())
        .args(["build", lib_ru.to_str().unwrap(), "--lib", "-o", lib_a.to_str().unwrap()])
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "{}{}", stdout, String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("2 exported functions"), "{}", stdout);

    let app = dir.join("app.ru");
    fs::write(&app, r#"
extern "C" {
    fn add(a: int, b: int) -> int;
    fn fib(n: int) -> int;
}

use std::io;

#[needs(ffi "foo", fs, io)]#[needs(io, ffi "foo")]
fn main() {
    unsafe {
        println(str(add(1, 2)));
        println(str(fib(10)));
    }
}
"#).unwrap();
    let bin = dir.join("app");
    let (ok, _, err) = run_cli(&[
        "build", "--native", "--static-lib", lib_a.to_str().unwrap(),
        app.to_str().unwrap(), "-o", bin.to_str().unwrap(),
    ]);
    assert!(ok, "static link with rulang-built lib failed: {}", err);
    make_executable(&bin);
    let res = Command::new(&bin).output().unwrap();
    assert!(res.status.success(), "static lib binary failed: {:?}", res);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "3\n55\n");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持keygen_sign_verify() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let dir = root().join(".ruc").join("test").join("native_sign");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let key = dir.join("t.key");
    let out = Command::new(&seed).current_dir(root())
        .args(["keygen", "--email", "t@example.com", "-o", key.to_str().unwrap()])
        .output().unwrap();
    let kout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "{}{}", kout, String::from_utf8_lossy(&out.stderr));
    let pubkey_line = kout.lines().find(|l| l.starts_with("public_key ")).expect("no public_key line").to_string();
    let pubkey = pubkey_line.trim_start_matches("public_key ").to_string();
    assert_eq!(pubkey.len(), 64, "{}", kout);
    let keytext = fs::read_to_string(&key).unwrap();
    assert!(keytext.contains("seed = \""), "{}", keytext);

    let data = dir.join("data.txt");
    fs::write(&data, "hello ed25519").unwrap();
    let sig = dir.join("data.sig");
    let out = Command::new(&seed).current_dir(root())
        .args(["sign", data.to_str().unwrap(), "--key", key.to_str().unwrap(), "-o", sig.to_str().unwrap()])
        .output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let sigtext = fs::read_to_string(&sig).unwrap();
    assert!(sigtext.starts_with("rusig1\n"), "{}", sigtext);
    assert!(sigtext.contains(&pubkey), "{}", sigtext);

    let out = Command::new(&seed).current_dir(root())
        .args(["verify", data.to_str().unwrap(), "--sig", sig.to_str().unwrap()])
        .output().unwrap();
    let vout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "{}{}", vout, String::from_utf8_lossy(&out.stderr));
    assert!(vout.contains("ok "), "{}", vout);

    // 与 Stage 0 的 ruc verify 互操作
    let (ok, out, err) = run_cli(&["verify", data.to_str().unwrap(), "--sig", sig.to_str().unwrap()]);
    assert!(ok, "rust ruc verify failed on native-seed signature: {}{}", out, err);
    assert!(out.contains(&pubkey), "{}", out);

    // 篡改内容 → 校验失败
    fs::write(&data, "tampered").unwrap();
    let out = Command::new(&seed).current_dir(root())
        .args(["verify", data.to_str().unwrap(), "--sig", sig.to_str().unwrap()])
        .output().unwrap();
    assert!(!out.status.success(), "tampered data must fail verification");
    assert!(String::from_utf8_lossy(&out.stdout).contains("digest mismatch"), "{}", String::from_utf8_lossy(&out.stdout));
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持doc与explain() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);

    let doc_src = temp_file("native_doc_sample.ru", r#"
/// 示例函数
/// 第二行说明
fn add(a: int, b: int) -> int { return a + b; }

/// 顶层常量
let LIMIT = 10;

/// 可重绑定变量
var counter = 0;

#[test]
/// 测试用例
fn t_add() {
    assert(add(1, 2) == 3);
}
"#);
    let doc_path = doc_src.to_str().unwrap().replace('\\', "/");

    let mut cases: Vec<Vec<String>> = vec![
        vec!["doc".to_string(), "examples/hello.ru".to_string()],
        vec!["doc".to_string(), "examples/hello.ru".to_string(), "--json".to_string()],
        vec!["doc".to_string(), "std/collections.ru".to_string()],
        vec!["doc".to_string(), "std/collections.ru".to_string(), "--json".to_string()],
        vec!["doc".to_string(), doc_path.clone()],
        vec!["doc".to_string(), doc_path.clone(), "--json".to_string()],
    ];
    for args in cases.drain(..) {
        let out = Command::new(&seed).current_dir(root()).args(&args).output().unwrap();
        assert!(out.status.success(), "{:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let (ok, expected, err) = run_cli(&refs);
        assert!(ok, "stage0 doc failed for {:?}: {}", args, err);
        assert_eq!(String::from_utf8_lossy(&out.stdout), expected, "doc output mismatch for {:?}", args);
    }

    for code in ["L001", "l009", "S016", "P001", "L999"] {
        let out = Command::new(&seed).current_dir(root()).args(["explain", code]).output().unwrap();
        assert!(out.status.success(), "explain {} failed", code);
        let (ok, expected, err) = run_cli(&["explain", code]);
        assert!(ok, "stage0 explain {} failed: {}", code, err);
        assert_eq!(String::from_utf8_lossy(&out.stdout), expected, "explain output mismatch for {}", code);
    }

    let out = Command::new(&seed).current_dir(root()).args(["explain", "ZZZ"]).output().unwrap();
    assert!(!out.status.success(), "unknown diagnostic code must exit non-zero");
    assert!(String::from_utf8_lossy(&out.stdout).contains("unknown diagnostic code"), "{}",
        String::from_utf8_lossy(&out.stdout));

    // targets：本编译器支持的目标行必须与 Stage 0 的表格行逐字节一致
    let out = Command::new(&seed).current_dir(root()).args(["targets"]).output().unwrap();
    assert!(out.status.success(), "targets failed: {}", String::from_utf8_lossy(&out.stderr));
    let targets_out = String::from_utf8_lossy(&out.stdout).to_string();
    let (_, stage0_targets, _) = run_cli(&["targets"]);
    for line in targets_out.lines() {
        assert!(stage0_targets.contains(line), "targets line not in stage0 output: {:?}", line);
    }
    assert!(targets_out.contains("linux-aarch64"), "{}", targets_out);

    let out = Command::new(&seed).current_dir(root()).args(["targets", "--json"]).output().unwrap();
    assert!(out.status.success(), "targets --json failed: {}", String::from_utf8_lossy(&out.stderr));
    let targets_json = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(targets_json.contains("\"name\":\"linux-x86_64\",\"arch\":\"x86_64\",\"format\":\"ELF64\",\"os\":\"linux\""), "{}", targets_json);
    assert!(targets_json.contains("\"name\":\"linux-aarch64\""), "{}", targets_json);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持spec子命令() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    for args in [vec!["spec"], vec!["spec", "--json"]] {
        let out = Command::new(&seed).current_dir(root()).args(&args).output().unwrap();
        assert!(out.status.success(), "spec failed: {}", String::from_utf8_lossy(&out.stderr));
        let (ok, expected, err) = run_cli(&args);
        assert!(ok, "stage0 spec failed: {}", err);
        assert_eq!(String::from_utf8_lossy(&out.stdout), expected, "spec output mismatch for {:?}", args);
    }
}

#[test]
fn 原生产物可执行位与profile选项() {
    let out = root().join(".ruc").join("test").join("profile_hello");
    let (ok, o, e) = run_cli(&["build", "--native", "examples/hello.ru", "-o", out.to_str().unwrap()]);
    assert!(ok, "build --native failed: {}{}", o, e);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&out).unwrap().permissions().mode();
        assert!(mode & 0o111 != 0, "native output should be executable (mode {:o})", mode);
    }
    let (ok, o, e) = run_cli(&["build", "--native", "--profile", "release", "examples/hello.ru", "-o", out.to_str().unwrap()]);
    assert!(ok, "build --profile release failed: {}{}", o, e);
    assert!(o.contains("[release]"), "{}", o);
    let (ok, _, e) = run_cli(&["build", "--profile", "bogus", "examples/hello.ru"]);
    assert!(!ok, "unknown profile must fail");
    assert!(e.contains("unknown profile"), "{}", e);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器replace部分匹配() {
    // 回归：native_compiler 的 emit_replace 在「首字节相同但整个模式不同」时曾输出垃圾字节
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let src = temp_file("native_replace_partial.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    println(replace("size_t", "struct", ""));
    println(replace("abc", "abd", ""));
    println(replace("abcd", "abx", ""));
    println(replace("abc", "ab", "-"));
}
"#);
    let exe = root().join(".ruc").join("test").join("native_replace_partial.elf");
    let st = Command::new(&seed).current_dir(root())
        .args(["build", src.to_str().unwrap(), "-o", exe.to_str().unwrap()]).output().unwrap();
    assert!(st.status.success(), "build failed: {}", String::from_utf8_lossy(&st.stderr));
    make_executable(&exe);
    let out = Command::new(&exe).output().unwrap();
    assert!(out.status.success(), "run failed");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines, vec!["size_t", "abc", "abcd", "-c"], "{}", text);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持publish_yank() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let base = root().join(".ruc").join("test").join("publish_yank");
    let pkg = base.join("pkg");
    let reg_a = base.join("reg_a");
    let reg_b = base.join("reg_b");
    for d in [&pkg, &reg_a, &reg_b] {
        let _ = fs::remove_dir_all(d);
    }
    fs::create_dir_all(&pkg).unwrap();
    fs::create_dir_all(&reg_a).unwrap();
    fs::create_dir_all(&reg_b).unwrap();
    fs::write(pkg.join("ru.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n").unwrap();
    fs::write(pkg.join("lib.ru"), "pub fn add(a: int, b: int) -> int { return a + b; }\n").unwrap();
    let key = base.join("pub.key");
    let (ok, o, e) = run_cli(&["keygen", "--email", "t@example.com", "-o", key.to_str().unwrap()]);
    assert!(ok, "keygen failed: {}{}", o, e);

    let args_a = vec!["publish".to_string(), pkg.to_str().unwrap().to_string(),
        "--registry".to_string(), reg_a.to_str().unwrap().to_string(),
        "--key".to_string(), key.to_str().unwrap().to_string()];
    let args_b = vec!["publish".to_string(), pkg.to_str().unwrap().to_string(),
        "--registry".to_string(), reg_b.to_str().unwrap().to_string(),
        "--key".to_string(), key.to_str().unwrap().to_string()];
    let out_a = Command::new(bin()).current_dir(root()).args(&args_a).output().unwrap();
    let out_b = Command::new(&seed).current_dir(root()).args(&args_b).output().unwrap();
    assert!(out_a.status.success() && out_b.status.success(), "publish failed: {} / {}",
        String::from_utf8_lossy(&out_a.stderr), String::from_utf8_lossy(&out_b.stderr));
    assert_eq!(String::from_utf8_lossy(&out_a.stdout), String::from_utf8_lossy(&out_b.stdout));
    assert_eq!(fs::read_to_string(reg_a.join("index").join("demo.idx")).unwrap(),
        fs::read_to_string(reg_b.join("index").join("demo.idx")).unwrap(), "index mismatch after publish");
    let checksum = fs::read_to_string(reg_a.join("index").join("demo.idx")).unwrap();
    let sha = checksum.split('\t').nth(1).unwrap().to_string();
    assert_eq!(fs::read_to_string(reg_a.join("store").join(&sha).join("lib.ru")).unwrap(),
        fs::read_to_string(reg_b.join("store").join(&sha).join("lib.ru")).unwrap(), "store mismatch");

    let yargs_a = vec!["yank".to_string(), "demo@0.1.0".to_string(),
        "--registry".to_string(), reg_a.to_str().unwrap().to_string()];
    let yargs_b = vec!["yank".to_string(), "demo@0.1.0".to_string(),
        "--registry".to_string(), reg_b.to_str().unwrap().to_string()];
    let out_a = Command::new(bin()).current_dir(root()).args(&yargs_a).output().unwrap();
    let out_b = Command::new(&seed).current_dir(root()).args(&yargs_b).output().unwrap();
    assert!(out_a.status.success() && out_b.status.success(), "yank failed: {} / {}",
        String::from_utf8_lossy(&out_a.stderr), String::from_utf8_lossy(&out_b.stderr));
    assert_eq!(String::from_utf8_lossy(&out_a.stdout), String::from_utf8_lossy(&out_b.stdout));
    assert_eq!(fs::read_to_string(reg_a.join("index").join("demo.idx")).unwrap(),
        fs::read_to_string(reg_b.join("index").join("demo.idx")).unwrap(), "index mismatch after yank");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持fetch_update_vendor() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let base = root().join(".ruc").join("test").join("fv_test");
    let side_a = base.join("a");
    let side_b = base.join("b");
    for side in [&side_a, &side_b] {
        let _ = fs::remove_dir_all(side);
        fs::create_dir_all(side.join("proj").join("foo")).unwrap();
        fs::write(side.join("proj").join("ru.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nfoo = { path = \"foo\" }\n").unwrap();
        fs::write(side.join("proj").join("foo").join("ru.toml"), "[package]\nname = \"foo\"\nversion = \"0.2.0\"\n").unwrap();
    }

    let steps: Vec<Vec<&str>> = vec![
        vec!["fetch", "proj"],
        vec!["fetch", "--json", "proj"],
        vec!["update", "proj"],
        vec!["update", "--json", "proj"],
        vec!["vendor", "proj"],
        vec!["vendor", "--json", "proj"],
    ];
    for step in steps {
        let out_a = Command::new(bin()).current_dir(&side_a).args(&step).output().unwrap();
        let out_b = Command::new(&seed).current_dir(&side_b).args(&step).output().unwrap();
        assert!(out_a.status.success() && out_b.status.success(), "{:?} failed: {} / {}",
            step, String::from_utf8_lossy(&out_a.stderr), String::from_utf8_lossy(&out_b.stderr));
        assert_eq!(String::from_utf8_lossy(&out_a.stdout), String::from_utf8_lossy(&out_b.stdout),
            "stdout mismatch for {:?}", step);
        let lock_a = fs::read_to_string(side_a.join("proj").join("ru.lock")).ok();
        let lock_b = fs::read_to_string(side_b.join("proj").join("ru.lock")).ok();
        assert_eq!(lock_a, lock_b, "ru.lock mismatch for {:?}", step);
        let vend_a = fs::read_to_string(side_a.join("proj").join("vendor").join("foo").join("ru.toml")).ok();
        let vend_b = fs::read_to_string(side_b.join("proj").join("vendor").join("foo").join("ru.toml")).ok();
        assert_eq!(vend_a, vend_b, "vendor file mismatch for {:?}", step);
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持add_remove() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let base = root().join(".ruc").join("test").join("add_remove");
    let dir_a = base.join("a");
    let dir_b = base.join("b");
    for d in [&dir_a, &dir_b] {
        let _ = fs::remove_dir_all(d);
        fs::create_dir_all(d.join("foo")).unwrap();
        fs::write(d.join("ru.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"ru0.1\"\nentry = \"main.ru\"\n").unwrap();
        fs::write(d.join("foo").join("ru.toml"), "[package]\nname = \"foo\"\nversion = \"0.2.0\"\n").unwrap();
    }

    let steps: Vec<Vec<&str>> = vec![
        vec!["add", "foo", "--path", "foo"],
        vec!["add", "foo", "--path", "foo", "--json"],
        vec!["remove", "foo"],
        vec!["remove", "foo", "--json"],
    ];
    for step in steps {
        let mut args_a: Vec<String> = step.iter().map(|s| s.to_string()).collect();
        args_a.push(dir_a.to_str().unwrap().to_string());
        let mut args_b: Vec<String> = step.iter().map(|s| s.to_string()).collect();
        args_b.push(dir_b.to_str().unwrap().to_string());
        let out_a = Command::new(bin()).current_dir(root()).args(&args_a).output().unwrap();
        let out_b = Command::new(&seed).current_dir(root()).args(&args_b).output().unwrap();
        assert!(out_a.status.success() && out_b.status.success(), "{:?} failed: {} / {}",
            step, String::from_utf8_lossy(&out_a.stderr), String::from_utf8_lossy(&out_b.stderr));
        assert_eq!(String::from_utf8_lossy(&out_a.stdout), String::from_utf8_lossy(&out_b.stdout),
            "stdout mismatch for {:?}", step);
        assert_eq!(fs::read_to_string(dir_a.join("ru.toml")).unwrap(),
            fs::read_to_string(dir_b.join("ru.toml")).unwrap(), "ru.toml mismatch for {:?}", step);
        assert_eq!(fs::read_to_string(dir_a.join("ru.lock")).unwrap(),
            fs::read_to_string(dir_b.join("ru.lock")).unwrap(), "ru.lock mismatch for {:?}", step);
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器模块展开() {
    // native 种子（rulang 版编译器）也要能展开多文件 mod（与 Stage 0 一致）
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let dir = root().join(".ruc").join("test").join("native_mod");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("calc.ru"), "pub fn add(a: int, b: int) -> int { return a + b; }\nfn secret() -> int { return 7; }\npub fn with_secret(x: int) -> int { return x + self::secret(); }\n").unwrap();
    fs::write(dir.join("words.ru"), "pub fn shout(s: str) -> str { return std::str::upper(s) + \"!\"; }\n").unwrap();
    let main_ru = dir.join("main.ru");
    fs::write(&main_ru, "use std::io;\nmod calc;\nmod words;\nmod inner {\n    pub fn thrice(x: int) -> int { return x * 3; }\n}\nuse calc::add as plus;\nuse words::shout;\n#[needs(io)]#[needs(fs, io)]\n\nfn main() {\n    println(str(plus(1, 2)));\n    println(str(calc::with_secret(1)));\n    println(str(inner::thrice(4)));\n    println(shout(\"hi\"));\n}\n").unwrap();

    let (ok, expected, err) = run_cli(&["run", main_ru.to_str().unwrap()]);
    assert!(ok, "stage0 run failed: {}{}", expected, err);
    let out = Command::new(&seed).current_dir(root())
        .args(["run", main_ru.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "seed run failed: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout), expected, "seed run output mismatch");

    // 再经 native 后端编译成可执行文件并运行
    let exe = dir.join("mod_main.elf");
    let st = Command::new(&seed).current_dir(root())
        .args(["build", main_ru.to_str().unwrap(), "-o", exe.to_str().unwrap()]).output().unwrap();
    assert!(st.status.success(), "seed build failed: {}", String::from_utf8_lossy(&st.stderr));
    make_executable(&exe);
    let out = Command::new(&exe).output().unwrap();
    assert!(out.status.success(), "built mod binary failed");
    assert_eq!(String::from_utf8_lossy(&out.stdout), expected, "built mod output mismatch");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持manifest_tree_why() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let dir = root().join(".ruc").join("test").join("manifest_proj");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("foo").join("bar")).unwrap();
    fs::write(dir.join("ru.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"ru0.1\"\nentry = \"main.ru\"\n\n[dependencies]\nfoo = { path = \"foo\" }\n").unwrap();
    fs::write(dir.join("foo").join("ru.toml"), "[package]\nname = \"foo\"\nversion = \"0.2.0\"\n\n[dependencies]\nbar = { path = \"bar\" }\n").unwrap();
    fs::write(dir.join("foo").join("bar").join("ru.toml"), "[package]\nname = \"bar\"\nversion = \"0.3.0\"\n").unwrap();
    let d = dir.to_str().unwrap().replace('\\', "/");

    let cases: Vec<Vec<String>> = vec![
        vec!["manifest".to_string(), d.clone()],
        vec!["manifest".to_string(), d.clone(), "--json".to_string()],
        vec!["tree".to_string(), d.clone()],
        vec!["why".to_string(), "foo".to_string(), d.clone()],
        vec!["why".to_string(), "bar".to_string(), d.clone()],
    ];
    for args in cases {
        let out = Command::new(&seed).current_dir(root()).args(&args).output().unwrap();
        assert!(out.status.success(), "{:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let (ok, expected, err) = run_cli(&refs);
        assert!(ok, "stage0 failed for {:?}: {}", args, err);
        assert_eq!(String::from_utf8_lossy(&out.stdout), expected, "output mismatch for {:?}", args);
    }

    let out = Command::new(&seed).current_dir(root())
        .args(["why", "nope", &d]).output().unwrap();
    assert!(!out.status.success(), "unknown package must fail");
    assert!(String::from_utf8_lossy(&out.stdout).contains("not in the dependency graph"), "{}",
        String::from_utf8_lossy(&out.stdout));
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持bindgen子命令() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let header = temp_file("native_bindgen_sample.h", "/* sample */\n#include <stddef.h>\nint abs(int x);\nsize_t strlen(const char *s);\nvoid puts(const char *s);\nbool is_ready(void);\nvoid *malloc(size_t n);\nvoid free(void *p);\ntypedef struct { int a; } Foo;\n");
    let path = header.to_str().unwrap().replace('\\', "/");
    for extra in [None, Some("--json")] {
        let mut args = vec!["bindgen".to_string(), path.clone()];
        if let Some(e) = extra { args.push(e.to_string()); }
        let out = Command::new(&seed).current_dir(root()).args(&args).output().unwrap();
        assert!(out.status.success(), "bindgen failed: {}", String::from_utf8_lossy(&out.stderr));
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let (ok, expected, err) = run_cli(&refs);
        assert!(ok, "stage0 bindgen failed: {}", err);
        assert_eq!(String::from_utf8_lossy(&out.stdout), expected, "bindgen output mismatch for {:?}", args);
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持ar子命令() {
    let seed = root().join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    make_executable(&seed);
    let dir = root().join(".ruc").join("test").join("native_ar");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("addlib.ru");
    fs::write(&src, "#[export]\nfn add(a: int, b: int) -> int { return a + b; }\n\n#[export]\nfn mul(a: int, b: int) -> int { return a * b; }\n").unwrap();
    let lib = dir.join("addlib.a");
    let (ok, out, err) = run_cli(&["build", src.to_str().unwrap(), "--lib", "-o", lib.to_str().unwrap()]);
    assert!(ok, "build --lib failed: {}{}", out, err);

    for extra in [None, Some("--json")] {
        let mut args = vec!["ar".to_string(), lib.to_str().unwrap().to_string()];
        if let Some(e) = extra { args.push(e.to_string()); }
        let out = Command::new(&seed).current_dir(root()).args(&args).output().unwrap();
        assert!(out.status.success(), "ar failed: {}", String::from_utf8_lossy(&out.stderr));
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let (ok, expected, err) = run_cli(&refs);
        assert!(ok, "stage0 ar failed: {}", err);
        assert_eq!(String::from_utf8_lossy(&out.stdout), expected, "ar output mismatch for {:?}", args);
    }

    // 非归档文件必须给出诊断并非零退出
    let bad = dir.join("bad.a");
    fs::write(&bad, b"not an archive").unwrap();
    let out = Command::new(&seed).current_dir(root()).args(["ar", bad.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success(), "malformed archive must exit non-zero");
    assert!(String::from_utf8_lossy(&out.stdout).contains("not an ar archive"), "{}",
        String::from_utf8_lossy(&out.stdout));
}

#[test]
fn test里spawn任务可用() {
    let src = temp_file("test_task_spawn.ru", r#"
use std::task;
fn square(x: int) -> int { return x * x; }
#[test]
#[needs(task)]
fn t_task() {
    let t = task::spawn("square", [7]);
    assert(task::join(t) == 49);
}
#[needs(task)]
fn main() { }
"#);
    let (ok, out, err) = run_cli(&["test", src.to_str().unwrap()]);
    assert!(ok, "ruc test with task::spawn failed: {}{}", out, err);
    assert!(out.contains("1 passed / 1 total"), "{}", out);
}

#[test]
fn task_send不影响int变量() {
    let src = temp_file("task_send_int.ru", r#"
use std::io;
use std::task;
#[needs(io, task)]#[needs(io)]
fn main() {
    let ch = task::chan();
    let x = 1;
    task::send(ch, x);
    println(str(x));
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "task::send on int should not mark moved: {}{}", out, err);
    assert!(out.starts_with('1'), "{}", out);
}

#[test]
fn spawn参数个数不匹配报错() {
    let src = temp_file("task_spawn_arity.ru", r#"
use std::task;
fn one(x: int) -> int { return x; }
#[needs(task)]
fn main() {
    let a = task::spawn("one", [1, 2]);
    println(str(task::join(a)));
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(!ok, "spawn with wrong arg count must be rejected");
    assert!(format!("{}{}", out, err).contains("expects 1 argument(s), got 2"), "{}{}", out, err);
}

#[test]
fn wait_all后join仍可取回结果() {
    let src = temp_file("task_wait_then_join.ru", r#"
use std::io;
use std::task;
fn square(x: int) -> int { return x * x; }
#[needs(io, task)]#[needs(io)]
fn main() {
    let t = task::spawn("square", [7]);
    task::wait_all();
    println(str(task::join(t)));
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "wait_all then join failed: {}{}", out, err);
    assert!(out.starts_with("49"), "{}", out);
}

#[test]
fn clamp参数顺序非法报错() {
    let src = temp_file("clamp_bad_minmax.ru", r#"
use std::math;
fn main() { println(str(math::clamp(5, 10, 0))); }
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(!ok, "clamp with min > max must return an error");
    assert!(format!("{}{}", out, err).contains("min <= max"), "{}{}", out, err);
}

#[test]
fn format与eprint与fs扩展() {
    let dir = root().join(".ruc").join("test").join("format_fs");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let a = dir.join("a.txt");
    let b = dir.join("b.txt");
    let c = dir.join("c.txt");
    let pa = a.to_string_lossy().replace('\\', "/");
    let pb = b.to_string_lossy().replace('\\', "/");
    let pc = c.to_string_lossy().replace('\\', "/");
    let src = temp_file("format_fs.ru", &format!(r#"
use std::io;
use std::fs;

#[needs(io, fs)]
fn main() {{
    println(format("x={{}} y={{}} {{{{literal}}}}", 1, "two"));
    eprintln("to stderr");
    write_file("{}", "hello");
    fs::copy("{}", "{}");
    let md = fs::metadata("{}");
    println(str(md["size"]) + " " + str(md["is_dir"]));
    fs::rename("{}", "{}");
}}
"#, pa, pa, pb, pa, pb, pc));
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "run failed: {}{}", out, err);
    assert!(out.contains("x=1 y=two {literal}"), "{}", out);
    assert!(out.contains("5 false"), "{}", out);
    assert!(err.contains("to stderr"), "{}", err);
    assert!(c.is_file(), "rename target should exist");
    assert!(!b.exists(), "rename source should be gone");
}

#[test]
fn sort_reverse_path与str补齐() {
    let src = temp_file("stdlib_batch2.ru", r#"
use std::io;
use std::str;
use std::path;

#[needs(io)]
fn main() {
    println(str(sort([3, 1, 2])));
    println(str(sort(["b", "a", "c"])));
    println(str(reverse([1, 2, 3])));
    println(trim_start("  hi  ") + "|" + trim_end("  hi  ") + "|");
    println(str(lines("a\nb\n")));
    println(repeat("ab", 3));
    println(str(count("banana", "an")));
    println(str(split_whitespace("  x  y\tz ")));
    println("[" + pad_left("7", 3, "0") + "] [" + pad_right("7", 3) + "]");
    println(path::join("/a/b", "c.txt"));
    println(path::basename("/a/b/c.txt") + " " + path::dirname("/a/b/c.txt") + " " + path::extension("c.txt"));
    println(str(path::is_absolute("/x")) + " " + path::normalize("/a/./b/../c"));
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "stdlib batch2 run failed: {}{}", out, err);
    let text = out.clone();
    for want in [
        "[1, 2, 3]", "[a, b, c]", "[3, 2, 1]", "hi  |  hi|", "[a, b]",
        "ababab", "2", "[x, y, z]", "[007] [7  ]",
        "c.txt /a/b txt",
    ] {
        assert!(text.contains(want), "expected `{}` in output:\n{}", want, text);
    }
    // 路径分隔符 / 绝对路径判断与平台有关
    assert!(text.contains("/a/b/c.txt") || text.contains("\\a\\b\\c.txt") || text.contains("/a/b\\c.txt"), "{}", text);
    assert!(text.contains("/a/c"), "{}", text);
}

#[test]
#[cfg(unix)]
fn read_line与文件句柄与process与容器方法和time解析() {
    let dir = root().join(".ruc").join("test").join("stdlib_batch3");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("h.txt");
    let src = temp_file("stdlib_batch3.ru", &format!(r#"
use std::io;
use std::fs;
use std::process;
use std::time;

#[needs(io, fs, process, time)]
fn main() {{
    let xs = [3, 1, 2];
    println(str(index_of(xs, 2)) + " " + str(index_of(xs, 9)));
    insert(xs, 1, 9);
    println(str(xs));
    println(str(remove_at(xs, 1)) + " " + str(xs));
    println(str(sum([1, 2, 3])) + " " + str(list_min([4, 2, 9])) + " " + str(list_max([4, 2, 9])));
    let m = {{"a": 1, "b": 2}};
    println(str(values(m)) + " " + str(items(m)));
    println(str(merge({{"a": 1}}, {{"a": 5, "b": 2}})));
    let r = process::run("echo", ["hi", "there"]);
    println(str(r["code"]) + " " + r["stdout"]);
    println(str(parse_utc("1970-01-01T00:00:00Z")) + " " + str(parse_utc("2024-01-01T00:00:00Z")));
    println(time::format_utc(parse_utc("2024-01-01T00:00:00Z")));
    let h = fs::open("{}", "w");
    fs::write(h, "line1\nline2\n");
    fs::close(h);
    let r = fs::open("{}", "r");
    println(fs::read_line(r) + "|" + fs::read_line(r) + "|" + fs::read_line(r) + "|");
    fs::close(r);
    let r2 = fs::open("{}", "r");
    let all = fs::read_all(r2);
    println(str(len(all)));
    fs::close(r2);
}}
"#, path.display(), path.display(), path.display()));
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "batch3 run failed: {}{}", out, err);
    for want in [
        "2 -1", "[3, 9, 1, 2]", "9 [3, 1, 2]", "6 2 9",
        "[1, 2] [[a, 1], [b, 2]]", "{a: 5, b: 2}", "0 hi there",
        "0 1704067200000", "2024-01-01T00:00:00Z", "line1|line2||", "12",
    ] {
        assert!(out.contains(want), "expected `{}` in:\n{}", want, out);
    }

    // std::io::read_line 从 stdin 逐行读取
    let stdin_src = temp_file("read_line_stdin.ru", r#"
use std::io;
#[needs(fs, io, process, time)]#[needs(io)]
fn main() {
    let a = read_line();
    let b = read_line();
    println("[" + a + "][" + b + "]");
}
"#);
    use std::io::Write as _;
    use std::process::Stdio;
    let mut child = Command::new(bin())
        .current_dir(root())
        .args(["run", stdin_src.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"hello\nworld\n").unwrap();
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "read_line run failed: {}", text);
    assert!(text.contains("[hello][world]"), "{}", text);
}

 #[test]
fn 自引用容器与深嵌套json不爆栈() {
    let cycle = temp_file("cycle_display.ru", r#"
use std::io;
#[needs(io)]
fn main() {
    let xs = [1];
    push(xs, xs);
    println(str(xs));
}
"#);
    let (ok, out, err) = run_cli(&["run", cycle.to_str().unwrap()]);
    assert!(ok, "str on self-referential list should not crash: {}{}", out, err);
    assert!(out.contains("..."), "expected depth-limited output, got: {}", out);

    let cycle_json = temp_file("cycle_json.ru", r#"
use std::io;
use std::json;
#[needs(io, json)]
fn main() {
    let xs = [1];
    push(xs, xs);
    println(json::stringify(xs));
}
"#);
    let (ok, out, err) = run_cli(&["run", cycle_json.to_str().unwrap()]);
    let all = format!("{}{}", out, err);
    assert!(!ok, "stringify of cyclic container must error");
    assert!(all.contains("nesting too deep"), "{}", all);

    let deep = temp_file("deep_json.ru", r#"
use std::io;
use std::json;
#[needs(io, json)]
fn main() {
    var s = "";
    var i = 0;
    while i < 10000 { s = s + "["; i = i + 1; }
    i = 0;
    while i < 10000 { s = s + "]"; i = i + 1; }
    let v = json::parse(s);
    println("parsed");
}
"#);
    let (ok, out, err) = run_cli(&["run", deep.to_str().unwrap()]);
    let all = format!("{}{}", out, err);
    assert!(!ok, "deeply nested json must be rejected");
    assert!(all.contains("nesting too deep"), "{}", all);
}

#[test]
#[cfg(unix)]
fn encoding_utf16_url与process流与format_local() {
    let src = temp_file("stdlib_batch4.ru", r#"
use std::io;
use std::encoding;
use std::process;
use std::time;

#[needs(io, encoding, process, time)]
fn main() {
    let b = utf16_encode("héllo 世界");
    println(str(len(b)));
    println(utf16_decode(b));
    println(url_encode("a b&c=中文"));
    println(url_decode("a+b%26c%3D%E4%B8%AD%E6%96%87"));
    let h = process::start("sh", ["-c", "echo one; echo two"]);
    println(process::read_line(h));
    println(process::read_line(h));
    println(str(process::wait(h)));
    println(time::format_local(parse_utc("2024-01-01T00:00:00Z")));
}
"#);
    let (ok, out, err) = run_cli_env(&["run", src.to_str().unwrap()], &[("TZ", "Asia/Shanghai")]);
    assert!(ok, "batch4 run failed: {}{}", out, err);
    for want in [
        "16", "héllo 世界",
        "a%20b%26c%3D%E4%B8%AD%E6%96%87", "a b&c=中文",
        "one", "two", "0", "2024-01-01T08:00:00",
    ] {
        assert!(out.contains(want), "expected `{}` in:\n{}", want, out);
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn tcp_serve完整请求与host参数() {
    use std::io::Read;
    use std::net::TcpListener;
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let src = temp_file("serve_http.ru", &format!(r#"
use std::io;
use std::net;

fn handler(req: str) -> str {{
    return "len=" + str(len(req));
}}

#[needs(io, net, process, time)]#[needs(io, net)]
fn main() {{
    let n = net::tcp_serve({}, "handler", 1, "0.0.0.0");
    println("served=" + str(n));
}}
"#, port));
    let mut child = Command::new(bin()).current_dir(root())
        .args(["run", src.to_str().unwrap()])
        .stdout(std::process::Stdio::piped())
        .spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(700));
    let body = "hello=1";
    let req = format!(
        "POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
        body.len(), body
    );
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    use std::io::Write as _;
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("len="), "unexpected response: {}", resp);
    let got: usize = resp.trim_start_matches("len=").trim().parse().unwrap_or(0);
    assert_eq!(got, req.len(), "handler should receive the full request (headers + body): {}", resp);
    let _ = child.wait_with_output();
}

#[test]
fn udp套接字收发() {
    let src = temp_file("udp_basic.ru", r#"
use std::io;
use std::net;

#[needs(io, net)]
fn main() {
    let srv = net::udp_bind("127.0.0.1", 0);
    let port = net::local_port(srv);
    let cli = net::udp_bind("127.0.0.1", 0);
    net::set_timeout(srv, 3000);
    println(str(net::udp_send(cli, "127.0.0.1", port, "ping-udp")));
    let m = net::udp_recv(srv, 1024);
    println(m["data"] + " from " + m["host"]);
    net::close(srv);
    net::close(cli);
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "udp test failed: {}{}", out, err);
    assert!(out.contains("8"), "{}", out);
    assert!(out.contains("ping-udp from 127.0.0.1"), "{}", out);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn tcp_socket级listen_accept_open() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let src = temp_file("tcp_socket_api.ru", &format!(r#"
use std::io;
use std::net;

#[needs(io, net, process, time)]#[needs(io, net)]
fn main() {{
    let l = net::tcp_listen("127.0.0.1", {});
    let c = net::tcp_accept(l);
    let req = net::tcp_read(c, 1024);
    net::tcp_write(c, "echo:" + req);
    net::close(c);
    net::close(l);
}}
"#, port));
    let mut child = Command::new(bin()).current_dir(root())
        .args(["run", src.to_str().unwrap()])
        .stdout(std::process::Stdio::piped())
        .spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(700));
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.write_all(b"hi-socket").unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    assert_eq!(resp, "echo:hi-socket");
    let _ = child.wait_with_output();
}

#[test]
fn http头解析() {
    let src = temp_file("http_header_parse.ru", r#"
use std::io;
use std::net;

#[needs(io, net)]
fn main() {
    let text = "POST /api/todo?id=3 HTTP/1.1\r\nHost: localhost:8080\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
    let m = net::parse_http_header(text);
    println(m["method"] + " " + m["path"] + " " + m["version"]);
    let h = m["headers"];
    println(h["host"] + " | " + h["content-type"] + " | " + h["content-length"]);
    println(m["body"]);
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "parse_http_header run failed: {}{}", out, err);
    for want in [
        "POST /api/todo?id=3 HTTP/1.1",
        "localhost:8080 | text/plain | 5",
        "hello",
    ] {
        assert!(out.contains(want), "expected `{}` in:\n{}", want, out);
    }
}

#[test]
fn 正则match_replace与find_all() {
    let src = temp_file("regex_basic.ru", r##"
use std::io;
use std::regex;

#[needs(io, regex)]
fn main() {
    println(str(regex::is_match("hello world", "^hel+o")));
    println(regex::find("xx 123 yy", "[0-9]+"));
    println(str(regex::find_all("a1b22c333", "\\d+")));
    println(regex::replace("a1b22c333", "\\d+", "#"));
    println(regex::replace("foo bar baz", "(foo|bar)", "X"));
    println(str(regex::is_match("ABC", "^[a-z]+$")));
    println(str(regex::is_match("hello", "\\w+$")));
}
"##);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "regex run failed: {}{}", out, err);
    for want in [
        "true", "123", "[1, 22, 333]", "a#b#c#", "X X baz", "false", "true",
    ] {
        assert!(out.contains(want), "expected `{}` in:\n{}", want, out);
    }
}

#[test]
fn mod命名空间与std_collections可用() {
    let dir = root().join(".ruc").join("test").join("mod_ns");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("mathutil.ru"), r#"
pub fn add(a: int, b: int) -> int { return a + b; }

pub fn double(x: int) -> int { return add(x, x); }
"#).unwrap();
    let main_ru = dir.join("main.ru");
    fs::write(&main_ru, r#"
use std::io;
mod mathutil;

#[needs(fs, io)]#[needs(io)]
fn main() {
    println(str(mathutil::add(1, 2)));
    println(str(mathutil::double(5)));
}
"#).unwrap();
    let (ok, out, err) = run_cli(&["run", main_ru.to_str().unwrap()]);
    assert!(ok, "mod run failed: {}{}", out, err);
    assert!(out.starts_with("3\n10"), "{}", out);

    // use std::collections; 现在可用
    let col_ru = dir.join("col.ru");
    fs::write(&col_ru, r#"
use std::io;
use std::collections;

#[needs(fs, io)]#[needs(io)]
fn main() {
    println(str(collections::sort([3, 1, 2])));
    println(str(collections::unique([1, 2, 2, 3])));
    println(str(collections::reverse([1, 2, 3])));
}
"#).unwrap();
    let (ok, out, err) = run_cli(&["run", col_ru.to_str().unwrap()]);
    assert!(ok, "collections run failed: {}{}", out, err);
    for want in ["[1, 2, 3]", "[3, 2, 1]"] {
        assert!(out.contains(want), "expected `{}` in:\n{}", want, out);
    }
}

#[test]
fn mod高级特性pub_use单符号_内联块与super_self() {
    let dir = root().join(".ruc").join("test").join("mod_adv");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("m_math.ru"), r#"
pub fn add(a: int, b: int) -> int { return a + b; }

fn helper(x: int) -> int { return x * 10; }

pub fn with_helper(x: int) -> int { return self::helper(x) + 1; }

pub fn from_root(x: int) -> int { return super::root_fn(x); }
"#).unwrap();
    let main_ru = dir.join("main.ru");
    fs::write(&main_ru, r#"
use std::io;
mod m_math;
use m_math::add;

mod inline1 {
    pub fn twice(x: int) -> int { return x * 2; }
}

fn root_fn(x: int) -> int { return x + 100; }

#[needs(fs, io)]#[needs(io)]
fn main() {
    println(str(add(1, 2)));
    println(str(m_math::add(3, 4)));
    println(str(m_math::with_helper(5)));
    println(str(m_math::from_root(1)));
    println(str(inline1::twice(21)));
}
"#).unwrap();

    let (ok, out, err) = run_cli(&["run", main_ru.to_str().unwrap()]);
    assert!(ok, "mod features run failed: {}{}", out, err);
    let want = ["3", "7", "51", "101", "42"];
    for w in want {
        assert!(out.lines().any(|l| l.trim() == w), "expected line `{}` in:\n{}", w, out);
    }

    // 私有函数不可跨模块调用
    let priv_ru = dir.join("priv.ru");
    fs::write(&priv_ru, "use m_math;\n#[needs(fs)]\nfn main() { let x = m_math::helper(1); }\n").unwrap();
    let (ok, _, err) = run_cli(&["check", priv_ru.to_str().unwrap()]);
    assert!(!ok, "private module fn must not be callable outside");
    assert!(err.contains("helper"), "{}", err);
}

#[test]
fn use单符号as别名() {
    let dir = root().join(".ruc").join("test").join("mod_alias");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("m.ru"), "pub fn add(a: int, b: int) -> int { return a + b; }\npub fn sub(a: int, b: int) -> int { return a - b; }\n").unwrap();
    let main_ru = dir.join("main.ru");
    // use foo::bar as baz 写在 mod 之前（pending 路径）与之后都要生效
    fs::write(&main_ru, "use std::io;\nuse m::add as plus;\nmod m;\nuse m::sub as minus;\n#[needs(fs, io)]#[needs(io)] fn main() { println(str(plus(1, 2))); println(str(minus(5, 1))); }\n").unwrap();
    let (ok, out, err) = run_cli(&["run", main_ru.to_str().unwrap()]);
    assert!(ok, "use as alias run failed: {}{}", out, err);
    assert_eq!(out.lines().filter(|l| l.trim() == "3" || l.trim() == "4").count(), 2, "{}", out);

    // 与本地函数同名时给出明确诊断
    let conflict = dir.join("conflict.ru");
    fs::write(&conflict, "mod m;\nuse m::add;\nfn add(a: int, b: int) -> int { return a * b; }\n#[needs(fs)]\nfn main() { println(str(add(2, 3))); }\n").unwrap();
    let (ok, _, err) = run_cli(&["check", conflict.to_str().unwrap()]);
    assert!(!ok, "conflicting import must fail");
    assert!(err.contains("conflicts with the local function"), "{}", err);
}

#[test]
fn 中文关键字可用() {
    let src = temp_file("zh_keywords.ru", r#"使用 std::io;

函数 add(a: int, b: int) -> int {
    返回 a + b;
}

#[需要(io)]
函数 main() {
    常量 x = add(1, 2);
    变量 总和 = 0;
    变量 i = 0;
    只要 i < 3 {
        总和 = 总和 + x;
        i = i + 1;
    }
    遍历 j 于 0..3 {
        总和 = 总和 + j;
    }
    如果 总和 == 12 {
        println("zh: " + str(总和));
    } 否则 {
        println("fail");
    }
}
"#);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "Chinese keywords failed: {}{}", out, err);
    assert!(out.contains("zh: 12"), "{}", out);
}

#[test]
fn 标准库模块别名() {
    let src = temp_file("use_as_alias.ru", r#"使用 std::json 作为 j;

#[needs(io)]
函数 main() {
    常量 v = j::parse("[1, 2, 3]");
    println(str(len(v)));
    println(j::stringify(v));
}
"#);
    let (ok, _, err) = run_cli(&["check", src.to_str().unwrap()]);
    assert!(ok, "alias check failed: {}", err);
    let (ok, out, err) = run_cli(&["run", src.to_str().unwrap()]);
    assert!(ok, "alias run failed: {}{}", out, err);
    assert!(out.starts_with("3\n[1,2,3]"), "{}", out);
}

#[test]
fn mod示例工程可运行() {
    let (ok, out, err) = run_cli(&["run", "examples/mod_demo/main.ru"]);
    assert!(ok, "mod_demo run failed: {}{}", out, err);
    assert!(out.contains("add=3 fact=120"), "{}", out);
    assert!(out.contains("24"), "{}", out);
    let (ok, out, err) = run_cli(&["test", "examples/mod_demo/main.ru"]);
    assert!(ok, "mod_demo test failed: {}{}", out, err);
    assert!(out.contains("2 passed"), "{}", out);
}

#[test]
fn mod嵌套与use顺序与ir与native兼容() {
    let dir = root().join(".ruc").join("test").join("mod_nested");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("bar.ru"), "pub fn b() -> int { return 2; }\n").unwrap();
    fs::write(dir.join("foo.ru"), "pub fn f() -> int { return 1; }\nmod bar;\npub fn g() -> int { return bar::b() + f(); }\n").unwrap();
    let main_ru = dir.join("main.ru");
    // use 写在 mod 之前也应可用
    fs::write(&main_ru, "use std::io;\nuse foo::f;\nmod foo;\n#[needs(fs, io)]#[needs(io)] fn main() { println(str(foo::g())); println(str(f())); }\n").unwrap();
    let (ok, out, err) = run_cli(&["run", main_ru.to_str().unwrap()]);
    assert!(ok, "nested mod run failed: {}{}", out, err);
    assert!(out.starts_with("3\n1"), "{}", out);

    // ruc ir 与 --native 也能处理 mod
    let (ok, _, err) = run_cli(&["ir", main_ru.to_str().unwrap(), "--symbols"]);
    assert!(ok, "ir with mod failed: {}", err);
    let bin_out = dir.join("main.bin");
    let (ok, _, err) = run_cli(&["build", "--native", main_ru.to_str().unwrap(), "-o", bin_out.to_str().unwrap()]);
    assert!(ok, "native build with mod failed: {}", err);

    // 模块名与 std 模块冲突 → 明确报错
    fs::write(dir.join("io.ru"), "pub fn x() -> int { return 7; }\n").unwrap();
    let bad = dir.join("bad.ru");
    fs::write(&bad, "use std::io;\nmod io;\n#[needs(fs)]\nfn main() { let v = io::x(); }\n").unwrap();
    let (ok, _, err) = run_cli(&["check", bad.to_str().unwrap()]);
    assert!(!ok && err.contains("conflicts with the standard library module"), "{}", err);
}
