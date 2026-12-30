//! rulang 字节码解释器与宿主 VM 的输出对照。
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn 执行(args: &[&str]) -> Vec<u8> {
    let out = Command::new(env!("CARGO_BIN_EXE_ruc"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(args)
        .output()
        .expect("无法启动编译器");
    assert!(out.status.success(), "命令 {:?} 失败：{}\n{}", args,
        String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    out.stdout
}

#[test]
fn 自托管解释器与宿主输出一致() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_vm_test");
    fs::create_dir_all(&dir).unwrap();
    let vm = dir.join("vm.rubc");
    let bc = dir.join("sample.rubc");
    let vm = vm.to_str().unwrap();
    let bc = bc.to_str().unwrap();
    执行(&["build", "bootstrap/vm/main.ru", "-o", vm]);
    for src in [
        "examples/minimal.ru",
        "examples/algo.ru",
        "examples/tests.ru",
    ] {
        执行(&["build", src, "-o", bc]);
        let 宿主 = 执行(&["run-bc", bc, "--", "参数"]);
        let 自托管 = 执行(&["run-bc", vm, "--", bc, "参数"]);
        assert_eq!(宿主, 自托管, "{} 输出不一致", src);
    }
}

#[test]
fn 自托管解释器执行全局量递归与参数() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_vm_recursive");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("sample.ru");
    let vm = dir.join("vm.rubc");
    let bc = dir.join("sample.rubc");
    fs::write(&src, r#"
let 基数 = -1234567890123;
var 全局 = 基数 + 1;
fn 阶乘(n: int) -> int {
    if n <= 1 { return 1; }
    return n * 阶乘(n - 1);
}

fn main() {
    全局 = 全局 + 阶乘(6);
    let 表 = {"值": 全局, "参数": args()};
    println(get(表, "值"), get(表, "参数"));
}
"#).unwrap();
    let vm = vm.to_str().unwrap();
    let bc = bc.to_str().unwrap();
    执行(&["build", "bootstrap/vm/main.ru", "-o", vm]);
    执行(&["build", src.to_str().unwrap(), "-o", bc]);
    assert_eq!(执行(&["run-bc", bc, "--", "中文", "abc"]),
        执行(&["run-bc", vm, "--", bc, "中文", "abc"]));
}

#[test]
fn 自托管解释器运行自编译器() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_vm_compiler");
    fs::create_dir_all(&dir).unwrap();
    let vm = dir.join("vm.rubc");
    let compiler = dir.join("compiler.rubc");
    let seed = dir.join("seed.rubc");
    let result = dir.join("result.rubc");
    let vm = vm.to_str().unwrap();
    let compiler = compiler.to_str().unwrap();
    let seed = seed.to_str().unwrap();
    let result = result.to_str().unwrap();
    执行(&["build", "bootstrap/vm/main.ru", "-o", vm]);
    执行(&["build", "bootstrap/stage1/main.ru", "-o", compiler]);
    执行(&["build", "examples/minimal.ru", "-o", seed]);
    执行(&["run-bc", vm, "--", compiler, "build", "examples/minimal.ru", "-o", result]);
    assert_eq!(fs::read(seed).unwrap(), fs::read(result).unwrap());
}

#[test]
fn 自托管任务与通道值快照() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_vm_tasks");
    fs::create_dir_all(&dir).unwrap();
    let vm = dir.join("vm.rubc");
    let bc = dir.join("sample.rubc");
    let src = dir.join("sample.ru");
    fs::write(&src, r#"
use std::task;
fn 子任务(通道: int, 回复通道: int) -> int {
    needs { std::task }
    let 值 = [1, 2];
    task::send(通道, clone(值));
    set(值, 0, 99);
    let 回复: int = task::recv(回复通道);
    println("子任务", 回复);
    return 回复 + 1;
}
fn main() {
    needs { std::task }
    let 通道 = task::chan();
    let 回复通道 = task::chan();
    let 任务 = task::spawn("子任务", [通道, 回复通道]);
    let 收到: list = task::recv(通道);
    println("主任务", 收到);
    task::send(回复通道, 7);
    println("结果", task::join(任务));
    task::wait_all();
}
"#).unwrap();
    let vm = vm.to_str().unwrap();
    let bc = bc.to_str().unwrap();
    执行(&["build", "bootstrap/vm/main.ru", "-o", vm]);
    执行(&["build", src.to_str().unwrap(), "-o", bc]);
    assert_eq!(执行(&["run-bc", bc]), 执行(&["run-bc", vm, "--", bc]));
    执行(&["build", "examples/channels.ru", "-o", bc]);
    assert_eq!(执行(&["run-bc", bc]), 执行(&["run-bc", vm, "--", bc]));
}

#[test]
fn 自托管嵌套任务与休眠() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_vm_nested");
    fs::create_dir_all(&dir).unwrap();
    let vm = dir.join("vm.rubc");
    let bc = dir.join("sample.rubc");
    let src = dir.join("sample.ru");
    fs::write(&src, r#"
use std::task;
use std::time;
fn 叶(数据: list) -> int {
    needs { std::time }
    time::sleep_ms(5);
    println("叶", 数据);
    return get(数据, 0);
}
fn 中间() -> int {
    needs { std::task }
    let 数据 = [8];
    let t = task::spawn("叶", [数据]);
    set(数据, 0, 9);
    let r: int = task::join(t);
    println("中间", r);
    return r;
}
fn main() {
    needs { std::task }
    task::spawn("中间", []);
    println("主任务");
}
"#).unwrap();
    let vm = vm.to_str().unwrap();
    let bc = bc.to_str().unwrap();
    执行(&["build", "bootstrap/vm/main.ru", "-o", vm]);
    执行(&["build", src.to_str().unwrap(), "-o", bc]);
    assert_eq!(执行(&["run-bc", bc]), 执行(&["run-bc", vm, "--", bc]));
}
