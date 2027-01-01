//! 检查 rulang ELF 映像封装器的固定布局与可复现性。
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn 执行(args: &[&str]) {
    let out = Command::new(env!("CARGO_BIN_EXE_ruc"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn 自托管elf封装可复现() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_elf");
    fs::create_dir_all(&dir).unwrap();
    let code = dir.join("code.bin");
    let first = dir.join("first.elf");
    let second = dir.join("second.elf");
    // Linux x86-64 的 exit(42) 指令序列。
    let machine = [0xb8, 60, 0, 0, 0, 0xbf, 42, 0, 0, 0, 0x0f, 0x05];
    fs::write(&code, machine).unwrap();
    for out in [&first, &second] {
        执行(&["run", "bootstrap/aot_linux_x64/main.ru", "--",
            code.to_str().unwrap(), out.to_str().unwrap()]);
    }
    let image = fs::read(first).unwrap();
    assert_eq!(image, fs::read(second).unwrap());
    assert_eq!(&image[..7], &[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    assert_eq!(u16::from_le_bytes(image[16..18].try_into().unwrap()), 3);
    assert_eq!(u16::from_le_bytes(image[18..20].try_into().unwrap()), 62);
    assert_eq!(u64::from_le_bytes(image[24..32].try_into().unwrap()), 120);
    assert_eq!(u16::from_le_bytes(image[56..58].try_into().unwrap()), 1);
    assert_eq!(&image[120..], &machine);
}

#[test]
fn 自托管整数后端生成elf() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_native");
    fs::create_dir_all(&dir).unwrap();
    let bc = dir.join("input.rubc");
    let first = dir.join("first.elf");
    let second = dir.join("second.elf");
    执行(&["build", "examples/native_integer.ru", "-o", bc.to_str().unwrap()]);
    for out in [&first, &second] {
        执行(&["run", "bootstrap/native_x64/main.ru", "--",
            bc.to_str().unwrap(), out.to_str().unwrap()]);
    }
    let image = fs::read(&first).unwrap();
    assert_eq!(image, fs::read(second).unwrap());
    assert_eq!(&image[..7], &[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    assert_eq!(u16::from_le_bytes(image[18..20].try_into().unwrap()), 62);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&first, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(first).output().unwrap();
        assert!(native.status.success());
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert_eq!(native.stdout, reference.stdout);
    }
}

#[test]
fn 自托管原生文件与参数() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_native_io");
    fs::create_dir_all(&dir).unwrap();
    let source = dir.join("main.ru");
    let bc = dir.join("input.rubc");
    let image = dir.join("program.elf");
    fs::write(&source, r#"
fn main() {
    needs { std::io, std::fs }
    let 参数 = args();
    if len(参数) != 2 { return; }
    let 内容 = read_file(参数[0]);
    write_file(参数[1], 内容);
    append_file(参数[1], "追加");
    if !file_exists(参数[1]) { exit(1); }
    if file_exists(参数[1] + ".不存在") { exit(1); }
    let 临时路径 = 参数[1] + ".删除测试";
    write_file(临时路径, "临时内容");
    remove_file(临时路径);
    if file_exists(临时路径) { exit(1); }
    let 临时目录 = 参数[1] + ".目录测试";
    mkdir(临时目录);
    if !file_exists(临时目录) { exit(1); }
    remove_file(临时目录);
    if file_exists(临时目录) { exit(1); }
    println(read_file(参数[1]));
}
"#).unwrap();
    执行(&["build", source.to_str().unwrap(), "-o", bc.to_str().unwrap()]);
    执行(&["run", "bootstrap/native_x64/main.ru", "--",
        bc.to_str().unwrap(), image.to_str().unwrap()]);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&image, fs::Permissions::from_mode(0o755)).unwrap();
        let input = dir.join("输入.txt");
        let native_out = dir.join("原生.txt");
        let vm_out = dir.join("参考.txt");
        fs::write(&input, "你好，rulang！\n").unwrap();
        let native = Command::new(&image).arg(&input).arg(&native_out).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap(), "--"])
            .arg(&input).arg(&vm_out).output().unwrap();
        assert!(native.status.success());
        assert!(reference.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(fs::read(native_out).unwrap(), fs::read(&vm_out).unwrap());
        assert_eq!(fs::read(&vm_out).unwrap(), "你好，rulang！\n追加".as_bytes());
    }
}

#[test]
fn 自托管整数后端支持to_bool() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_bool");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, "use std::io;\nfn main() {\n    needs { std::io }\n    println(str(bool(5)));\n    println(str(bool(0)));\n    println(str(bool(true)));\n    println(str(bool(\"\")));\n    println(str(bool(\"x\")));\n}\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(), "true\nfalse\ntrue\nfalse\ntrue");
    }
}

#[test]
fn 自托管整数后端支持upper_lower() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_case");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, "use std::io;\nfn main() {\n    needs { std::io }\n    println(upper(\"abC\"));\n    println(lower(\"AbC\"));\n}\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(), "ABC\nabc");
    }
}

#[test]
fn 自托管整数后端支持i64转换() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_i64");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, "use std::io;\nfn main() {\n    needs { std::io }\n    println(str(i64(42)));\n    println(str(std::core::to_i64(7)));\n}\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(), "42\n7");
    }
}

#[test]
fn 自托管整数后端支持sha256() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_sha256");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, "use std::io;\nuse std::hash;\nfn main() {\n    needs { std::io, std::hash }\n    println(sha256(\"\"));\n    println(sha256(\"abc\"));\n    println(hash::sha256(\"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq\"));\n}\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n\
             ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n\
             248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }
}

#[test]
fn 自托管整数后端支持宽度转换() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_width");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, "use std::io;\nfn main() {\n    needs { std::io }\n    println(str(i8(-128)));\n    println(str(u8(255)));\n    println(str(i16(32767)));\n    println(str(u16(65535)));\n    println(str(i32(-2147483648)));\n    println(str(u32(4294967295)));\n    println(str(i64(42)));\n}\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(),
            "-128\n255\n32767\n65535\n-2147483648\n4294967295\n42");
    }
}

#[test]
fn 自托管整数后端支持安全随机数() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_rand");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, "use std::io;\nuse std::rand;\nuse std::bytes;\nfn main() {\n    needs { std::io, std::rand, std::bytes }\n    var i = 0;\n    var ok = true;\n    while i < 32 {\n        let v = rand::int(-5, 5);\n        if v < -5 || v >= 5 { ok = false; }\n        i = i + 1;\n    }\n    println(str(ok));\n    let b = rand::bytes(8);\n    println(str(len(b)));\n    println(str(bytes::get(b, 0) >= 0));\n}\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        assert!(native.status.success());
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(), "true\n8\ntrue");
    }
}

#[test]
fn 自托管整数后端支持list_dir() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_listdir");
    let data = dir.join("data");
    fs::create_dir_all(data.join("cdir")).unwrap();
    fs::write(data.join("b.txt"), "b").unwrap();
    fs::write(data.join("a.txt"), "a").unwrap();
    fs::write(data.join(".hidden"), "h").unwrap();
    let target = data.to_string_lossy().replace('\\', "/");
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, format!(
        "use std::io;\nuse std::fs;\nfn main() {{\n    needs {{ std::io, std::fs }}\n    let xs = fs::list_dir(\"{}\");\n    var i = 0;\n    while i < len(xs) {{\n        println(xs[i]);\n        i = i + 1;\n    }}\n    println(\"count=\" + str(len(xs)));\n}}\n", target)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(),
            ".hidden\na.txt\nb.txt\ncdir\ncount=4");
    }
}

#[test]
fn 自托管整数后端支持json() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_json");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, r#"use std::io;
use std::json;
fn main() {
    needs { std::io, std::json }
    println(json::stringify(json::parse("[1, 2, 3]")));
    println(json::stringify(json::parse("{\"xs\": [1, 2], \"m\": {\"k\": \"v\"}}")));
    println(json::stringify(json::parse("\"a\\nb\\t\\\"q\\\"\"")));
    println(json::stringify(json::parse("\"\\u4e2d\"")));
    println(json::stringify(json::parse("-42")));
    println(json::stringify(json::parse("[true, false, null, \"s\", -3]")));
}
"#).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(),
            "[1,2,3]\n{\"m\":{\"k\":\"v\"},\"xs\":[1,2]}\n\"a\\nb\\t\\\"q\\\"\"\n\"中\"\n-42\n[true,false,null,\"s\",-3]");
    }
}

#[test]
fn 自托管整数后端支持动态any容器() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_dyn");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, r#"use std::io;
fn main() {
    needs { std::io }
    let xs = [];
    push(xs, 1);
    push(xs, "two");
    push(xs, true);
    println(str(len(xs)));
    println(type_of(xs[0]));
    println(type_of(xs[1]));
    println(type_of(xs[2]));
    println(str(xs[0]));
    println(str(xs[1]));
    println(str(xs[2]));
    let m = {};
    set(m, "a", 1);
    set(m, "b", "x");
    println(type_of(m["a"]));
    println(str(m["b"]));
}
"#).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(),
            "3\nint\nstr\nbool\n1\ntwo\ntrue\nint\nx");
    }
}

#[test]
fn 自托管整数后端支持动态any算术与比较() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_dynop");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, r#"use std::io;
fn main() {
    needs { std::io }
    let xs = [];
    push(xs, 9);
    push(xs, 4);
    push(xs, "ab");
    push(xs, "cd");
    let a = xs[0];
    let b = xs[1];
    println(str(a + b));
    println(str(a - b));
    println(str(a * b));
    println(str(a / b));
    println(str(a % b));
    println(str(a == b));
    println(str(a > b));
    println(str(a <= b));
    let s = xs[2];
    let t = xs[3];
    println(str(s + t));
    println(str(s < t));
    println(str(s == t));
    let c = xs[0] + xs[1];
    println(str(c));
}
"#).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(),
            "13\n5\n36\n2\n1\nfalse\ntrue\nfalse\nabcd\ntrue\nfalse\n13");
    }
}

#[test]
fn 自托管整数后端支持any类型守卫窄化() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_narrow");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, r#"use std::io;
use std::json;

// 列表守卫：窄化后可静态下标访问。
fn first(a: any) -> any {
    if type_of(a) == "list" {
        return a[0];
    }
    return -1;
}

// 整数守卫：窄化后走整数加法。
fn bump(x: any) -> any {
    if type_of(x) == "int" {
        return x + 1;
    }
    return 0;
}

// 字典守卫：窄化后按键取值。
fn lookup(m: any) -> any {
    if type_of(m) == "map" {
        return m["k"];
    }
    return "none";
}

// 字符串守卫：窄化后取长度。
fn text_len(s: any) -> int {
    if type_of(s) == "str" {
        return len(s) + 0;
    }
    return 0;
}

fn main() {
    needs { std::io, std::json }
    println(str(first(json::parse("[7, 8, 9]"))));
    println(str(bump(json::parse("41"))));
    println(str(bump(json::parse("\"hi\""))));
    println(str(lookup(json::parse("{\"k\": \"v\"}"))));
    println(str(text_len(json::parse("\"hello\""))));
    println(str(text_len(json::parse("123"))));
}
"#).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(), "7\n42\n0\nv\n5\n0");
    }
}

#[test]
fn 自托管整数后端支持any迭代() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_anyfor");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, r#"use std::io;
use std::json;

// 参数声明为 list，但调用点传入动态值，循环需要运行时按标签分派。
fn total(nums: list) -> int {
    var sum = 0;
    for n in nums { sum = sum + n; }
    return sum;
}

fn joined(words: list) -> str {
    var text = "";
    for w in words { text = text + w; }
    return text;
}

fn main() {
    needs { std::io, std::json }
    println(str(total(json::parse("[1, 2, 3, 4]"))));
    println(joined(json::parse("[\"a\", \"b\", \"c\"]")));
    println(str(total(json::parse("[]"))));
}
"#).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(), "10\nabc\n0");
    }
}

#[test]
fn 自托管整数后端支持any容器下标分派() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_anyindex");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, r#"use std::io;
use std::json;

// 动态字符串迭代：运行时按标签走字符切片。
fn length(s: str) -> int {
    var n = 0;
    for c in s { n = n + 1; }
    return n;
}

// 动态映射取值：运行时按标签走映射查找。
fn pick(m: map) -> any {
    return m["k"];
}

// 异构列表装箱后动态下标：元素需为盒元素。
fn first_of(b: bool) -> any {
    if b { return [1, "a"]; }
    return 5;
}

// 异构映射装箱后动态取值：值需为盒值。
fn pair(b: bool) -> any {
    if b { return {"a": 1, "b": "x"}; }
    return 5;
}

fn main() {
    needs { std::io, std::json }
    println(str(length(json::parse("\"abc\""))));
    println(str(pick(json::parse("{\"k\": 1}"))));
    println(str(first_of(true)[0]));
    println(str(first_of(true)[1]));
    println(str(first_of(false)));
    let r = pair(true);
    println(str(r["a"]));
    println(str(r["b"]));
    println(str(pair(false)));
}
"#).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(), "3\n1\n1\na\n5\n1\nx\n5");
    }
}

#[test]
fn 自托管整数后端支持容器显示与多参输出() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_display");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, r#"use std::io;
fn main() {
    needs { std::io }
    println(str([9, 3, 7]));
    let t = {"乙": 2, "甲": 1};
    println(str(t));
    println(str(keys(t)));
    println(1, 2, 3);
    println("a", 1, true);
}
"#).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(),
            "[9, 3, 7]\n{乙: 2, 甲: 1}\n[乙, 甲]\n1 2 3\na 1 true");
    }
}

#[test]
fn 自托管整数后端支持嵌套any容器() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_anynest");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, r#"use std::io;
use std::bytes;
use std::json;

// 同构列表装箱后动态下标（元素为裸值时需转成盒元素）。
fn nums(b: bool) -> any {
    if b { return [1, 2]; }
    return 5;
}

// 同构映射装箱后动态取值。
fn table(b: bool) -> any {
    if b { return {"x": 7, "y": 8}; }
    return 5;
}

// 字节串装箱后动态下标与 len。
fn raw(s: str) -> any {
    return bytes::from_str(s);
}

// 嵌套：tuple 里套 tuple。
fn nested(b: bool) -> any {
    if b { return [[1, "a"], "b"]; }
    return 5;
}

// 嵌套：record 里套 record 与 tuple。
fn nested_map(b: bool) -> any {
    if b { return {"inner": {"k": 1}, "pair": [2, "z"]}; }
    return 5;
}

// 嵌套：tuple 里套 record。
fn tuple_record(b: bool) -> any {
    if b { return [{"a": 1}, 2]; }
    return 5;
}

fn main() {
    needs { std::io, std::bytes, std::json }
    let v = nums(true);
    println(str(len(v)) + ":" + str(v[0]) + ":" + str(v[1]));
    let t = table(true);
    println(str(t["x"]) + ":" + str(t["y"]));
    let r = raw("abc");
    println(str(len(r)) + ":" + str(r[0]) + ":" + str(r[2]));
    let n = nested(true);
    println(str(n[0][1]) + ":" + str(n[1]));
    let m = nested_map(true);
    println(str(m["inner"]["k"]) + ":" + str(m["pair"][1]));
    let q = tuple_record(true);
    println(str(q[0]["a"]) + ":" + str(q[1]));
}
"#).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
        let native = Command::new(&elf).output().unwrap();
        let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
            .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
        assert!(native.status.success());
        assert_eq!(native.stdout, reference.stdout);
        assert_eq!(String::from_utf8_lossy(&native.stdout).trim(),
            "2:1:2\n7:8\n3:97:99\na:b\n1:z\n1:2");
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 自托管整数后端支持网络() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut s = match stream { Ok(s) => s, Err(_) => continue };
            let mut buf = [0u8; 4096];
            let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(200)));
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
        }
    });
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_net");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, format!(r#"use std::io;
use std::net;
fn main() {{
    needs {{ std::io, std::net }}
    println(net::http_get("http://127.0.0.1:{}/x"));
    println(net::http_post("http://127.0.0.1:{}/y", "data"));
    println(net::tcp_connect("127.0.0.1", {}, "ping"));
}}
"#, port, port, port)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
    let native = Command::new(&elf).output().unwrap();
    let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
        .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
    assert!(native.status.success());
    assert!(reference.status.success());
    assert_eq!(native.stdout, reference.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).starts_with("hello\nhello\nHTTP/1.1 200 OK"));
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 自托管整数后端支持tcp_serve() {
    use std::net::TcpListener;
    use std::time::Duration;
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_serve");
    fs::create_dir_all(&dir).unwrap();
    let serve_src = dir.join("serve.ru");
    let serve_bc = dir.join("serve.rubc");
    let serve_elf = dir.join("serve.elf");
    fs::write(&serve_src, format!(r#"use std::io;
use std::net;
fn serve_handler(req: str) -> str {{
    return "echo:" + req;
}}
fn main() {{
    needs {{ std::io, std::net }}
    let n = net::tcp_serve({}, "serve_handler", 1);
    println("served=" + str(n));
}}
"#, port)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", serve_src.to_str().unwrap(), "-o", serve_bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", serve_bc.to_str().unwrap(), serve_elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&serve_elf, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut child = Command::new(&serve_elf).stdout(std::process::Stdio::piped()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(800));
    let client_src = dir.join("client.ru");
    let client_bc = dir.join("client.rubc");
    let client_elf = dir.join("client.elf");
    fs::write(&client_src, format!(r#"use std::io;
use std::net;
fn main() {{
    needs {{ std::io, std::net }}
    println(net::tcp_connect("127.0.0.1", {}, "hi\n"));
}}
"#, port)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", client_src.to_str().unwrap(), "-o", client_bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", client_bc.to_str().unwrap(), client_elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&client_elf, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let native = Command::new(&client_elf).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout), "echo:hi\n");
    let served = child.wait_with_output().unwrap();
    assert!(String::from_utf8_lossy(&served.stdout).contains("served=1"));
    let mut child2 = Command::new(&serve_elf).stdout(std::process::Stdio::piped()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(800));
    let reference = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run-bc", client_bc.to_str().unwrap()]).output().unwrap();
    assert!(reference.status.success());
    assert_eq!(native.stdout, reference.stdout);
    let _ = child2.wait_with_output();
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持run与run_bc() {
    use std::os::unix::fs::PermissionsExt;
    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.exists() {
        return;
    }
    let _ = fs::set_permissions(&seed, fs::Permissions::from_mode(0o755));
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_run");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    fs::write(&src, r#"use std::io;
fn fib(n: int) -> int {
    if n <= 1 { return n; }
    var a = 0;
    var b = 1;
    var i = 2;
    while i <= n {
        let c = a + b;
        a = b;
        b = c;
        i = i + 1;
    }
    return b;
}
fn main() {
    needs { std::io }
    println(str(fib(10)));
    let xs = [3, 1, 2];
    var sum = 0;
    var i = 0;
    while i < len(xs) {
        sum = sum + xs[i];
        i = i + 1;
    }
    println(str(sum));
    for v in 0..3 { println(str(v)); }
}
"#).unwrap();
    let vm_run = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(vm_run.status.success());
    let seed_run = Command::new(&seed).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(seed_run.status.success(), "{}", String::from_utf8_lossy(&seed_run.stderr));
    assert_eq!(seed_run.stdout, vm_run.stdout);
    assert_eq!(String::from_utf8_lossy(&seed_run.stdout).trim(), "55\n6\n0\n1\n2");
    let built = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(built.status.success());
    let vm_bc = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
    assert!(vm_bc.status.success());
    let seed_bc = Command::new(&seed).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
    assert!(seed_bc.status.success(), "{}", String::from_utf8_lossy(&seed_bc.stderr));
    assert_eq!(seed_bc.stdout, vm_bc.stdout);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生编译器内嵌解释器容器与option支持() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_interp");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    fs::write(&src, r#"use std::io;
fn main() {
    needs { std::io }
    let m = {"a": 1, "b": 2};
    println(str(m["a"]));
    println(str(len(m)));
    println(str(has(m, "a")));
    println(str(keys(m)));
    m["c"] = 3;
    println(str(len(m)));
    del(m, "c");
    println(str(len(m)));
    let xs = [];
    push(xs, 3);
    push(xs, 4);
    xs[0] = 9;
    println(str(xs[0]));
    println(str(pop(xs)));
    println(str(len(xs)));
    println(str(get(m, "b")));
    set(m, "d", 7);
    println(str(len(m)));
}
"#).unwrap();
    let vm = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(vm.status.success());
    let interp = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_compiler/main.ru", "--", "run", src.to_str().unwrap()]).output().unwrap();
    assert!(interp.status.success(), "{}", String::from_utf8_lossy(&interp.stderr));
    assert_eq!(interp.stdout, vm.stdout);
    assert_eq!(String::from_utf8_lossy(&interp.stdout).trim(), "1\n2\ntrue\n[a, b]\n3\n2\n9\n4\n1\n2\n3");
    let opt = dir.join("opt.ru");
    fs::write(&opt, r#"use std::io;
use std::option;
fn pick(xs: list) -> option {
    var o = option::none();
    if len(xs) > 0 { o = option::some(xs[0]); }
    let v = o?;
    return option::some(v);
}
fn main() {
    needs { std::io }
    println(str(option::unwrap(pick([7]))));
}
"#).unwrap();
    let interp_opt = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_compiler/main.ru", "--", "run", opt.to_str().unwrap()]).output().unwrap();
    assert!(interp_opt.status.success(), "{}", String::from_utf8_lossy(&interp_opt.stderr));
    assert_eq!(String::from_utf8_lossy(&interp_opt.stdout).trim(), "7");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子解释器容器显示与VM一致() {
    use std::os::unix::fs::PermissionsExt;
    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.exists() { return; }
    let _ = fs::set_permissions(&seed, fs::Permissions::from_mode(0o755));
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_anydisplay");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    fs::write(&src, r#"use std::io;
fn main() {
    needs { std::io }
    println(str([1, 2]));
    println(str([true, false]));
    let m = {"a": 1, "b": 2};
    println(str(keys(m)));
    println(str(get(keys(m), 0)));
    println(str(m));
}
"#).unwrap();
    let vm = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(vm.status.success());
    let native = Command::new(&seed).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(String::from_utf8_lossy(&native.stdout).trim(), "[1, 2]\n[true, false]\n[a, b]\na\n{a: 1, b: 2}");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持test子命令() {
    use std::os::unix::fs::PermissionsExt;
    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.exists() { return; }
    let _ = fs::set_permissions(&seed, fs::Permissions::from_mode(0o755));
    let vm = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["test", "examples/tests.ru"]).output().unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let native = Command::new(&seed).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["test", "examples/tests.ru"]).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).contains("Tests finished: 3 passed / 3 total"));
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持serve子命令() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::time::Duration;

    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.exists() { return; }
    let _ = fs::set_permissions(&seed, fs::Permissions::from_mode(0o755));

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let mut child = Command::new(&seed)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["serve", "--port", &port.to_string()])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    let request = |line: &str| -> String {
        for _ in 0..100 {
            if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
                stream.write_all(line.as_bytes()).unwrap();
                stream.write_all(b"\n").unwrap();
                let mut out = String::new();
                stream.read_to_string(&mut out).unwrap();
                return out;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("cannot connect to native serve on port {}", port);
    };

    assert_eq!(request("PING"), "OK PONG\n");
    assert_eq!(request("STATS"), "OK hits=0 misses=0 vfs_files=0\n");
    let first = request("COMPILEHEX examples/hello.ru");
    assert!(first.starts_with("OK MISS "), "{}", first);
    let parts: Vec<&str> = first.trim().split(' ').collect();
    assert_eq!(parts.len(), 4, "{}", first);
    assert_eq!(parts[2].parse::<usize>().unwrap(), parts[3].len() / 2);
    assert!(parts[3].starts_with("5255424330303031"), "bytecode header missing");
    let second = request("COMPILEHEX examples/hello.ru");
    assert!(second.starts_with("OK HIT "), "{}", second);
    assert_eq!(second.replace("HIT", "MISS"), first);
    assert_eq!(request("STATS"), "OK hits=1 misses=1 vfs_files=1\n");
    assert_eq!(request("QUIT"), "OK BYE\n");
    assert!(request("BOGUS").starts_with("ERR unknown command"));

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持remote子命令() {
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::time::Duration;

    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.exists() { return; }
    let _ = fs::set_permissions(&seed, fs::Permissions::from_mode(0o755));

    let free_port = || -> u16 {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        port
    };
    let remote_retry = |port: u16| -> String {
        for _ in 0..100 {
            let out = Command::new(&seed)
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .args(["remote", "examples/hello.ru", "--port", &port.to_string()])
                .output()
                .unwrap();
            if out.status.success() {
                return String::from_utf8_lossy(&out.stdout).trim().to_string();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("native remote failed for port {}", port);
    };

    let p1 = free_port();
    let mut server1 = Command::new(&seed)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["serve", "--port", &p1.to_string()])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let first = remote_retry(p1);
    assert!(first.starts_with("server returned examples/hello.ru ("), "{}", first);
    assert!(first.ends_with("compiled and cached)"), "{}", first);
    let second = remote_retry(p1);
    assert!(second.starts_with("server returned examples/hello.ru ("), "{}", second);
    assert!(second.ends_with("cache hit)"), "{}", second);
    let _ = server1.kill();
    let _ = server1.wait();

    let p2 = free_port();
    let mut server2 = Command::new(env!("CARGO_BIN_EXE_ruc"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["serve", "--port", &p2.to_string()])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let interop = remote_retry(p2);
    assert!(interop.starts_with("server returned examples/hello.ru ("), "{}", interop);
    let _ = server2.kill();
    let _ = server2.wait();
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子解释器内建覆盖与VM一致() {
    use std::os::unix::fs::PermissionsExt;
    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.exists() { return; }
    let _ = fs::set_permissions(&seed, fs::Permissions::from_mode(0o755));
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_builtins");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    fs::write(&src, r#"use std::io;
use std::json;
use std::env;

fn main() {
    needs { std::io }
    println(trim("  hi  "));
    println(upper("abc"));
    println(lower("ABC"));
    println(str(find("hello world", "world")));
    println(replace("a-b-c", "-", ":"));
    println(str(starts_with("hello", "he")));
    println(str(ends_with("hello", "lo")));
    println(slice("abcdef", 1, 4));
    println(str(chars("abc")));
    println(str(ord("A")));
    println(chr(65));
    println(str(pow(2, 10)));
    println(str(sqrt(16)));
    println(str(gcd(12, 18)));
    println(str(clamp(15, 0, 10)));
    println(str(int("42")));
    println(str(bool(1)));
    println(text_of(bytes_of("hi")));
    println(json::stringify(json::parse("[1, 2]")));
    println(hex_encode("hi"));
    let decoded = hex_decode("6869");
    println(str(len(decoded)));
    println(text_of(decoded));
    println(str(now_ms() > 0));
    println(str(len(env::cwd()) > 0));
}
"#).unwrap();
    let vm = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let native = Command::new(&seed).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(String::from_utf8_lossy(&native.stdout).trim(),
        "hi\nABC\nabc\n6\na:b:c\ntrue\ntrue\nbcd\n[a, b, c]\n65\nA\n1024\n4\n6\n10\n42\ntrue\nhi\n[1,2]\n6869\n2\nhi\ntrue\ntrue");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子解释器fs与task内建与VM一致() {
    use std::os::unix::fs::PermissionsExt;
    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.exists() { return; }
    let _ = fs::set_permissions(&seed, fs::Permissions::from_mode(0o755));
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_fs_task");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    fs::write(&src, r#"use std::io;
use std::fs;
use std::task;

fn square(x: int) -> int {
    return x * x;
}

fn main() {
    needs { std::io, std::fs, std::task }
    let path = ".ruc/self_fs_task/tmp.txt";
    write_file(path, "hello");
    append_file(path, "-world");
    println(str(file_exists(path)));
    println(read_file(path));
    let entries = list_dir(".ruc/self_fs_task");
    println(str(len(entries) >= 1));
    remove_file(path);
    println(str(file_exists(path)));
    let t1 = task::spawn("square", [7]);
    println(str(task::join(t1)));
    let ch = task::chan();
    task::send(ch, 42);
    println(str(task::recv(ch)));
    task::wait_all();
}
"#).unwrap();
    let vm = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let native = Command::new(&seed).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(String::from_utf8_lossy(&native.stdout).trim(),
        "true\nhello-world\ntrue\nfalse\n49\n42");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子解释器net内建与VM一致() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.exists() { return; }
    let _ = fs::set_permissions(&seed, fs::Permissions::from_mode(0o755));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for stream in listener.incoming().take(6) {
            let mut stream = stream.unwrap();
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let response: Vec<u8> = if req.starts_with("GET ") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
            } else if req.starts_with("POST ") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nposted".to_vec()
            } else {
                b"pong\n".to_vec()
            };
            let _ = stream.write_all(&response);
            let _ = stream.flush();
        }
    });

    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_net");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    fs::write(&src, format!(r#"use std::io;
use std::net;

fn main() {{
    needs {{ std::io, std::net }}
    println(net::tcp_connect("127.0.0.1", {}, "ping\n"));
    println(net::http_get("http://127.0.0.1:{}/hello"));
    println(net::http_post("http://127.0.0.1:{}/data", "body"));
}}
"#, port, port, port)).unwrap();
    let vm = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let native = Command::new(&seed).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    let _ = server.join();
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(String::from_utf8_lossy(&native.stdout).trim(), "pong\n\nok\nposted");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子解释器atomic与定宽转换与VM一致() {
    use std::os::unix::fs::PermissionsExt;
    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.exists() { return; }
    let _ = fs::set_permissions(&seed, fs::Permissions::from_mode(0o755));
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_atomic");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    fs::write(&src, r#"use std::io;
use std::atomic;

fn main() {
    needs { std::io }
    let a = atomic::new(10);
    println(str(atomic::load(a)));
    atomic::store(a, 20);
    println(str(atomic::load(a)));
    println(str(atomic::fetch_add(a, 5)));
    println(str(atomic::load(a)));
    println(str(atomic::compare_exchange(a, 25, 100)));
    println(str(atomic::load(a)));
    atomic::fence();
    println(str(i8(127)));
    println(str(u8(255)));
    println(str(i32(-5)));
    println(str(u32(7)));
    println(str(i64(9)));
    println(str(u64(11)));
}
"#).unwrap();
    let vm = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let native = Command::new(&seed).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(String::from_utf8_lossy(&native.stdout).trim(),
        "10\n20\n20\n25\ntrue\n100\n127\n255\n-5\n7\n9\n11");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 自托管整数后端支持option与result() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_nx_option");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, r#"use std::io;
use std::option;
use std::result;

fn main() {
    needs { std::io }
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
    println(str(result::unwrap_err(e)));
    println(str(result::unwrap_or(e, 5)));
}
"#).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let native = Command::new(&elf).output().unwrap();
    assert!(native.status.success());
    assert_eq!(String::from_utf8_lossy(&native.stdout).trim(),
        "true\ntrue\n42\n99\ntrue\ntrue\n7\n8\n5");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 自托管整数后端支持任务与通道() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_nx_task");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bc = dir.join("input.rubc");
    let elf = dir.join("out.elf");
    fs::write(&src, r#"use std::io;
use std::task;

fn square(x: int) -> int {
    return x * x;
}

fn producer(ch: int, n: int) -> int {
    var i = 0;
    while i < n {
        task::send(ch, clone(i));
        i = i + 1;
    }
    return n;
}

fn main() {
    needs { std::io, std::task }
    let t = task::spawn("square", [7]);
    println(str(task::join(t)));
    let ch = task::chan();
    let p = task::spawn("producer", [ch, 3]);
    var sum = 0;
    var k = 0;
    while k < 3 {
        sum = sum + task::recv(ch);
        k = k + 1;
    }
    println(str(sum));
    println(str(task::join(p)));
    task::wait_all();
}
"#).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bc.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "bootstrap/native_x64/main.ru", "--", bc.to_str().unwrap(), elf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&elf, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let native = Command::new(&elf).output().unwrap();
    assert!(native.status.success());
    let reference = Command::new(env!("CARGO_BIN_EXE_ruc"))
        .args(["run-bc", bc.to_str().unwrap()]).output().unwrap();
    assert!(reference.status.success());
    assert_eq!(native.stdout, reference.stdout);
    assert_eq!(String::from_utf8_lossy(&native.stdout).trim(), "49\n3\n3");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子支持extern调用() {
    use std::os::unix::fs::PermissionsExt;
    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.exists() { return; }
    let _ = fs::set_permissions(&seed, fs::Permissions::from_mode(0o755));
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_extern");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bin = dir.join("out.bin");
    fs::write(&src, r#"use std::io;

extern "C" {
    fn strlen(s: str) -> int;
    fn atoi(s: str) -> int;
}

fn main() {
    needs { std::io, ffi "libc" }
    unsafe {
        println(str(strlen("hello")));
        println(str(atoi("42")));
    }
}
"#).unwrap();
    let out = Command::new(&seed).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bin.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let native = Command::new(&bin).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(String::from_utf8_lossy(&native.stdout).trim(), "5\n42");
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn 原生种子编译器真线程任务与VM一致() {
    use std::os::unix::fs::PermissionsExt;
    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bootstrap").join("native_seed").join("linux-x86_64").join("ruc");
    if !seed.exists() { return; }
    let _ = fs::set_permissions(&seed, fs::Permissions::from_mode(0o755));
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ruc").join("self_seed_threads");
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("input.ru");
    let bin = dir.join("out.bin");
    fs::write(&src, r#"use std::io;
use std::task;

fn square(x: int) -> int { return x * x; }

fn producer(ch: int, n: int) -> int {
    var i = 1;
    while i <= n {
        task::send(ch, i * i);
        i = i + 1;
    }
    return n;
}

fn labeled(x: int) -> str {
    return "n=" + str(x);
}

fn main() {
    needs { std::io, std::task }
    let t = task::spawn("square", [7]);
    println(str(task::join(t)));
    let ch = task::chan();
    let p = task::spawn("producer", [ch, 4]);
    var sum = 0;
    var i = 0;
    while i < 4 {
        sum = sum + task::recv(ch);
        i = i + 1;
    }
    println(str(sum));
    println(str(task::join(p)));
    task::wait_all();
    let s = task::spawn("labeled", [5]);
    println(str(task::join(s)));
}
"#).unwrap();
    let vm = Command::new(env!("CARGO_BIN_EXE_ruc")).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", src.to_str().unwrap()]).output().unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let out = Command::new(&seed).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", src.to_str().unwrap(), "-o", bin.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let native = Command::new(&bin).current_dir(env!("CARGO_MANIFEST_DIR")).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(String::from_utf8_lossy(&native.stdout).trim(), "49\n30\n4\nn=5");

    // 两个 120ms 的睡眠任务必须真正并行执行（串行需要 240ms 以上）。
    let par_src = dir.join("parallel.ru");
    let par_bin = dir.join("parallel.bin");
    fs::write(&par_src, r#"use std::io;
use std::task;
use std::time;

fn nap(x: int) -> int {
    time::sleep_ms(120);
    return x;
}

fn main() {
    needs { std::io, std::task, std::time }
    let start = time::now_ms();
    let a = task::spawn("nap", [1]);
    let b = task::spawn("nap", [2]);
    let x = task::join(a);
    let y = task::join(b);
    println(str(x + y));
    println(str(time::now_ms() - start < 200));
}
"#).unwrap();
    let out = Command::new(&seed).current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", par_src.to_str().unwrap(), "-o", par_bin.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    fs::set_permissions(&par_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let native = Command::new(&par_bin).current_dir(env!("CARGO_MANIFEST_DIR")).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(String::from_utf8_lossy(&native.stdout).trim(), "3\ntrue");
}
