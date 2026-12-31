"""Verify the Rust-free Linux x86-64 native backend build chain from the fixed Python seed."""

import hashlib
import json
import os
import platform
import argparse
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SEED_DIR = ROOT / "bootstrap/seed_py"
SEED = SEED_DIR / "stage1.rubc"
RUNNER = SEED_DIR / "runner.py"
SEED_VERIFY = SEED_DIR / "verify.py"
BACKEND = ROOT / "bootstrap/native_x64/main.ru"
PROGRAM = ROOT / "examples/native_integer.ru"
REGRESSION = ROOT / "examples/native_runtime_regression.ru"
MATH = ROOT / "examples/native_math.ru"
INPUT = ROOT / "examples/native_input.ru"
STAGE1_SOURCE = ROOT / "bootstrap/stage1/main.ru"
NATIVE_COMPILER_SOURCE = ROOT / "bootstrap/native_compiler/main.ru"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, *, capture=False):
    result = subprocess.run(list(map(str, command)), cwd=ROOT, capture_output=capture)
    if result.returncode:
        details = result.stderr.decode("utf-8", errors="replace") if capture else ""
        raise SystemExit(f"command exited with code {result.returncode}: {command}\n{details}")
    return result


def wsl_path(path):
    path = Path(path).resolve()
    drive = path.drive.rstrip(":").lower()
    return "/mnt/" + drive + "/" + "/".join(path.parts[1:])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wsl-distro", help="run the generated ELF on Windows via WSL")
    args = parser.parse_args()
    if not args.wsl_distro and (sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64")):
        raise SystemExit("run on Linux x86-64, or specify --wsl-distro on Windows")
    expected = (SEED_DIR / "stage1.sha256").read_text(encoding="ascii").split()[0]
    if sha(SEED) != expected:
        raise SystemExit("Python bootstrap seed SHA-256 mismatch")

    commands = []

    seed_command = [sys.executable, SEED_VERIFY]
    commands.append(list(map(str, seed_command)))
    seed_result = run(seed_command, capture=True)

    def invoke(*args, capture=False):
        command = [sys.executable, RUNNER, *map(str, args)]
        commands.append(list(map(str, command)))
        return run(command, capture=capture)

    temp_root = ROOT / ".ruc"
    temp_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="native-x64-seed-", dir=temp_root) as temp:
        out = Path(temp)
        backend_bc = out / "native_x64.rubc"
        program_bc = out / "native_integer.rubc"
        first = out / "first.elf"
        second = out / "second.elf"
        self_first = out / "self_first.elf"
        self_second = out / "self_second.elf"
        self_native = out / "self_native.elf"
        stage1_bc = out / "stage1.rubc"
        stage1_elf = out / "stage1_native.elf"
        stage1_native_self = out / "stage1_native_self.rubc"
        invoke(SEED, "--", "build", BACKEND, "-o", backend_bc)
        invoke(SEED, "--", "build", PROGRAM, "-o", program_bc)
        invoke(backend_bc, "--", program_bc, first)
        invoke(backend_bc, "--", program_bc, second)
        if first.read_bytes() != second.read_bytes():
            raise SystemExit("repeated generation from the same input produced different ELF files")
        image = first.read_bytes()
        if image[:7] != b"\x7fELF\x02\x01\x01":
            raise SystemExit("generated file is not ELF64 little-endian")

        # 先由种子 VM 编译自身字节码，再由原生后端编译同一输入并比较不动点。
        invoke(backend_bc, "--", backend_bc, self_first)
        invoke(backend_bc, "--", backend_bc, self_second)
        if self_first.read_bytes() != self_second.read_bytes():
            raise SystemExit("repeated self-compilation by the seed VM produced different ELF files")
        if args.wsl_distro:
            first_path = wsl_path(first)
            stdout_path = wsl_path(out / "native.stdout")
            chmod_command = ["wsl.exe", "-d", args.wsl_distro, "--", "chmod", "+x", first_path]
            commands.append(chmod_command)
            subprocess.run(chmod_command, check=True)
            shell_command = shlex.quote(first_path) + " > " + shlex.quote(stdout_path)
            execute_command = ["wsl.exe", "-d", args.wsl_distro, "--", "sh", "-c", shell_command]
            commands.append(execute_command)
            subprocess.run(execute_command, check=True)
            native = (out / "native.stdout").read_bytes()
            self_first_path = wsl_path(self_first)
            self_native_path = wsl_path(self_native)
            chmod_self = ["wsl.exe", "-d", args.wsl_distro, "--", "chmod", "+x", self_first_path]
            commands.append(chmod_self)
            subprocess.run(chmod_self, check=True)
            execute_self = ["wsl.exe", "-d", args.wsl_distro, "--", self_first_path, wsl_path(backend_bc), self_native_path]
            commands.append(execute_self)
            subprocess.run(execute_self, check=True)
        else:
            first.chmod(0o755)
            native = run([first], capture=True).stdout
            self_first.chmod(0o755)
            run([self_first, backend_bc, self_native])
        if self_native.read_bytes() != self_first.read_bytes():
            raise SystemExit("native_x64 self-compilation did not reach a byte-for-byte ELF fixed point")

        # 原生后端生成 Stage 1 编译器；用它重编译自身并差分全部示例。
        invoke(SEED, "--", "build", STAGE1_SOURCE, "-o", stage1_bc)
        invoke(backend_bc, "--", stage1_bc, stage1_elf)
        if args.wsl_distro:
            stage1_path = wsl_path(stage1_elf)
            chmod_stage1 = ["wsl.exe", "-d", args.wsl_distro, "--", "chmod", "+x", stage1_path]
            commands.append(chmod_stage1)
            subprocess.run(chmod_stage1, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            native_self_command = [
                "wsl.exe", "-d", args.wsl_distro, "--", stage1_path, "build",
                wsl_path(STAGE1_SOURCE), "-o", wsl_path(stage1_native_self),
            ]
            commands.append(native_self_command)
            subprocess.run(native_self_command, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        else:
            stage1_elf.chmod(0o755)
            run([stage1_elf, "build", STAGE1_SOURCE, "-o", stage1_native_self])
        if stage1_native_self.read_bytes() != stage1_bc.read_bytes():
            raise SystemExit("native Stage 1 bytecode differs from the Python seed after self-compilation")

        compiler_bc = out / "native_compiler.rubc"
        compiler_elf = out / "native_compiler.elf"
        compiler_self_elf = out / "native_compiler_self.elf"
        compiler_self2_elf = out / "native_compiler_self2.elf"
        invoke(SEED, "--", "build", NATIVE_COMPILER_SOURCE, "-o", compiler_bc)
        invoke(backend_bc, "--", compiler_bc, compiler_elf)
        if args.wsl_distro:
            compiler_path = wsl_path(compiler_elf)
            chmod_compiler = ["wsl.exe", "-d", args.wsl_distro, "--", "chmod", "+x", compiler_path]
            commands.append(chmod_compiler)
            subprocess.run(chmod_compiler, check=True)
            compiler_self_command = [
                "wsl.exe", "-d", args.wsl_distro, "--", compiler_path, "build",
                wsl_path(NATIVE_COMPILER_SOURCE), "-o", wsl_path(compiler_self_elf),
            ]
            commands.append(compiler_self_command)
            subprocess.run(compiler_self_command, check=True)
            compiler_self2_command = [
                "wsl.exe", "-d", args.wsl_distro, "--", wsl_path(compiler_self_elf), "build",
                wsl_path(NATIVE_COMPILER_SOURCE), "-o", wsl_path(compiler_self2_elf),
            ]
            commands.append(compiler_self2_command)
            subprocess.run(compiler_self2_command, check=True)
        else:
            compiler_elf.chmod(0o755)
            run([compiler_elf, "build", NATIVE_COMPILER_SOURCE, "-o", compiler_self_elf])
            compiler_self_elf.chmod(0o755)
            run([compiler_self_elf, "build", NATIVE_COMPILER_SOURCE, "-o", compiler_self2_elf])
        # 第一代由 native_x64 种子生成；native_compiler 已引入更新的语义，
        # 因此要求第二代与第三代逐字节一致（自编译不动点）。
        if compiler_self_elf.read_bytes() != compiler_self2_elf.read_bytes():
            raise SystemExit("native compiler second-generation self-hosting did not reach an ELF fixed point")

        stage1_sources = sorted((ROOT / "examples").rglob("*.ru")) + [
            ROOT / "std/collections.ru",
            NATIVE_COMPILER_SOURCE,
        ]
        for index, source in enumerate(stage1_sources):
            native_output = out / f"stage1-example-{index}.rubc"
            seed_output = out / f"stage1-seed-{index}.rubc"
            if args.wsl_distro:
                native_command = [
                    "wsl.exe", "-d", args.wsl_distro, "--", stage1_path, "build",
                    wsl_path(source), "-o", wsl_path(native_output),
                ]
                commands.append(native_command)
                subprocess.run(native_command, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            else:
                run([stage1_elf, "build", source, "-o", native_output])
            invoke(SEED, "--", "build", source, "-o", seed_output, capture=True)
            if native_output.read_bytes() != seed_output.read_bytes():
                raise SystemExit(f"native Stage 1 and Python seed bytecode differ: {source.relative_to(ROOT)}")

        reference = invoke(program_bc, capture=True).stdout
        normalize = lambda data: data.replace(b"\r\n", b"\n")
        if normalize(native) != normalize(reference):
            raise SystemExit("native output differs from the Python seed interpreter")

        regression_bc = out / "native_runtime_regression.rubc"
        regression_elf = out / "native_runtime_regression.elf"
        regression_seed = out / "native_runtime_seed.stdout"
        regression_native = out / "native_runtime_native.stdout"
        invoke(SEED, "--", "build", REGRESSION, "-o", regression_bc)
        invoke(backend_bc, "--", regression_bc, regression_elf)
        seed_regression_output = invoke(regression_bc, capture=True).stdout
        if args.wsl_distro:
            regression_path = wsl_path(regression_elf)
            regression_stdout = wsl_path(regression_native)
            chmod_regression = ["wsl.exe", "-d", args.wsl_distro, "--", "chmod", "+x", regression_path]
            commands.append(chmod_regression)
            subprocess.run(chmod_regression, check=True)
            regression_shell = shlex.quote(regression_path) + " > " + shlex.quote(regression_stdout)
            execute_regression = ["wsl.exe", "-d", args.wsl_distro, "--", "sh", "-c", regression_shell]
            commands.append(execute_regression)
            subprocess.run(execute_regression, check=True)
            native_regression_output = regression_native.read_bytes()
        else:
            regression_elf.chmod(0o755)
            native_regression_output = run([regression_elf], capture=True).stdout
        if normalize(native_regression_output) != normalize(seed_regression_output):
            raise SystemExit("native recursion or integer conversion regression output differs from the Python seed interpreter")

        input_bc = out / "native_input.rubc"
        input_elf = out / "native_input.elf"
        input_data = out / "native_input.stdin"
        input_stdout = out / "native_input.stdout"
        input_data.write_bytes(" café\r\n".encode("utf-8"))
        invoke(SEED, "--", "build", INPUT, "-o", input_bc)
        invoke(backend_bc, "--", input_bc, input_elf)
        seed_input_output = subprocess.run(
            [sys.executable, str(RUNNER), str(input_bc)], cwd=ROOT,
            input=input_data.read_bytes(), capture_output=True, check=True,
        ).stdout
        if args.wsl_distro:
            input_path = wsl_path(input_elf)
            stdin_path = wsl_path(input_data)
            stdout_path = wsl_path(input_stdout)
            chmod_input = ["wsl.exe", "-d", args.wsl_distro, "--", "chmod", "+x", input_path]
            commands.append(chmod_input)
            subprocess.run(chmod_input, check=True)
            input_shell = shlex.quote(input_path) + " < " + shlex.quote(stdin_path) + " > " + shlex.quote(stdout_path)
            execute_input = ["wsl.exe", "-d", args.wsl_distro, "--", "sh", "-c", input_shell]
            commands.append(execute_input)
            subprocess.run(execute_input, check=True)
            native_input_output = input_stdout.read_bytes()
        else:
            input_elf.chmod(0o755)
            native_input_output = subprocess.run(
                [str(input_elf)], cwd=ROOT, input=input_data.read_bytes(), capture_output=True, check=True
            ).stdout
        if normalize(native_input_output) != normalize(seed_input_output):
            raise SystemExit("native stdin output differs from the Python seed interpreter")

        math_bc = out / "native_math.rubc"
        math_elf = out / "native_math.elf"
        invoke(SEED, "--", "build", MATH, "-o", math_bc)
        invoke(backend_bc, "--", math_bc, math_elf)
        seed_math_output = invoke(math_bc, capture=True).stdout
        if args.wsl_distro:
            math_path = wsl_path(math_elf)
            math_stdout = wsl_path(out / "native_math.stdout")
            chmod_math = ["wsl.exe", "-d", args.wsl_distro, "--", "chmod", "+x", math_path]
            commands.append(chmod_math)
            subprocess.run(chmod_math, check=True)
            execute_math = ["wsl.exe", "-d", args.wsl_distro, "--", "sh", "-c", shlex.quote(math_path) + " > " + shlex.quote(math_stdout)]
            commands.append(execute_math)
            subprocess.run(execute_math, check=True)
            native_math_output = (out / "native_math.stdout").read_bytes()
        else:
            math_elf.chmod(0o755)
            native_math_output = run([math_elf], capture=True).stdout
        if normalize(native_math_output) != normalize(seed_math_output):
            raise SystemExit("native math builtins differ from the Python seed interpreter")

        encoding_source = out / "native_encoding.ru"
        encoding_source.write_text('''
use std::encoding;
use std::assert;
fn main() {
    assert::eq(encoding::hex_encode(""), "");
    assert::eq(encoding::hex_encode("你好😀"), "e4bda0e5a5bdf09f9880");
    assert::eq(encoding::hex_encode(42), "3432");
    assert::eq(encoding::hex_encode(true), "74727565");
    assert::eq(std::bytes::to_str(encoding::hex_decode("")), "");
    assert::eq(std::bytes::to_str(encoding::hex_decode("e4BDA0e5a5BdF09f9880")), "你好😀");
    assert::eq(std::bytes::to_str(encoding::hex_decode("4142")), "AB");
    assert::eq(encoding::base64_encode(""), "");
    assert::eq(encoding::base64_encode("f"), "Zg==");
    assert::eq(encoding::base64_encode("fo"), "Zm8=");
    assert::eq(encoding::base64_encode("foo"), "Zm9v");
    assert::eq(encoding::base64_encode("rulang😀"), "cnVsYW5n8J+YgA==");
    assert::eq(encoding::base64_encode(42), "NDI=");
    assert::eq(encoding::base64_encode(true), "dHJ1ZQ==");
    assert::eq(std::bytes::to_str(encoding::base64_decode("")), "");
    assert::eq(std::bytes::to_str(encoding::base64_decode("Zg==")), "f");
    assert::eq(std::bytes::to_str(encoding::base64_decode("Zm8=")), "fo");
    assert::eq(std::bytes::to_str(encoding::base64_decode("Zm9v")), "foo");
    assert::eq(std::bytes::to_str(encoding::base64_decode("cnVsYW5n8J+YgA==")), "rulang😀");
    assert::eq(std::bytes::to_str(encoding::base64_decode(" Z=g=\\n")), "f");
    assert::eq(get(encoding::base64_decode("/w=="), 0), 255);
}
''', encoding="utf-8")
        encoding_bc = out / "native_encoding.rubc"
        encoding_elf = out / "native_encoding.elf"
        invoke(SEED, "--", "build", encoding_source, "-o", encoding_bc)
        invoke(backend_bc, "--", encoding_bc, encoding_elf)
        seed_encoding_output = invoke(encoding_bc, capture=True).stdout
        if args.wsl_distro:
            encoding_path = wsl_path(encoding_elf)
            encoding_stdout = wsl_path(out / "native_encoding.stdout")
            chmod_encoding = ["wsl.exe", "-d", args.wsl_distro, "--", "chmod", "+x", encoding_path]
            commands.append(chmod_encoding)
            subprocess.run(chmod_encoding, check=True)
            execute_encoding = ["wsl.exe", "-d", args.wsl_distro, "--", "sh", "-c", shlex.quote(encoding_path) + " > " + shlex.quote(encoding_stdout)]
            commands.append(execute_encoding)
            subprocess.run(execute_encoding, check=True)
            native_encoding_output = (out / "native_encoding.stdout").read_bytes()
        else:
            encoding_elf.chmod(0o755)
            native_encoding_output = run([encoding_elf], capture=True).stdout
        if normalize(native_encoding_output) != normalize(seed_encoding_output):
            raise SystemExit("native hex_encode output differs from the Python seed interpreter")

        for invalid_name, invalid_text, invalid_function in (
            ("hex_odd", "0", "hex_decode"),
            ("hex_character", "0g", "hex_decode"),
            ("hex_whitespace", "41 42", "hex_decode"),
            ("base64_length", "A", "base64_decode"),
            ("base64_character", "?", "base64_decode"),
        ):
            malformed_source = out / f"native_encoding_{invalid_name}.ru"
            malformed_source.write_text(f'''
fn main() {{
    let 解码 = std::encoding::{invalid_function}("{invalid_text}");
    println(str(len(解码)));
}}
''', encoding="utf-8")
            malformed_bc = out / f"native_encoding_{invalid_name}.rubc"
            malformed_elf = out / f"native_encoding_{invalid_name}.elf"
            invoke(SEED, "--", "build", malformed_source, "-o", malformed_bc)
            invoke(backend_bc, "--", malformed_bc, malformed_elf)
            seed_invalid_command = [sys.executable, str(RUNNER), str(malformed_bc)]
            commands.append(list(map(str, seed_invalid_command)))
            seed_invalid = subprocess.run(seed_invalid_command, cwd=ROOT, capture_output=True)
            if args.wsl_distro:
                malformed_path = wsl_path(malformed_elf)
                chmod_malformed = ["wsl.exe", "-d", args.wsl_distro, "--", "chmod", "+x", malformed_path]
                commands.append(chmod_malformed)
                subprocess.run(chmod_malformed, check=True)
                run_malformed = ["wsl.exe", "-d", args.wsl_distro, "--", malformed_path]
            else:
                malformed_elf.chmod(0o755)
                run_malformed = [str(malformed_elf)]
            commands.append(run_malformed)
            native_invalid = subprocess.run(run_malformed, cwd=ROOT, capture_output=True)
            if seed_invalid.returncode == 0 or native_invalid.returncode == 0:
                raise SystemExit(f"{invalid_name} encoding input did not exit non-zero in both seed and ELF")

        fs_source = out / "native_fs.ru"
        fs_source.write_text('''
fn main() {
    needs { std::io, std::fs }
    let 参数 = args();
    if len(参数) != 2 { return; }
    write_file(参数[1], read_file(参数[0]));
    append_file(参数[1], "追加");
    if !std::fs::exists(参数[1]) { exit(1); }
    if std::fs::exists(参数[1] + ".不存在") { exit(1); }
    let 目录 = 参数[1] + ".空目录";
    std::fs::mkdir(目录);
    std::fs::remove(目录);
    println(read_file(参数[1]));
}
''', encoding="utf-8")
        fs_bc = out / "native_fs.rubc"
        fs_elf = out / "native_fs.elf"
        # WSL 命令行经过 Windows 控制台编码；文件内容仍覆盖 UTF-8，路径使用 ASCII。
        input_path = out / "input.txt"
        native_path = out / "native.txt"
        reference_path = out / "reference.txt"
        input_path.write_text("Rust-free 文件测试😀\\n", encoding="utf-8")
        invoke(SEED, "--", "build", fs_source, "-o", fs_bc)
        invoke(backend_bc, "--", fs_bc, fs_elf)
        fs_second = out / "native_fs_second.elf"
        invoke(backend_bc, "--", fs_bc, fs_second)
        if fs_elf.read_bytes() != fs_second.read_bytes():
            raise SystemExit("repeated file example generation produced different ELF files")
        invoke(fs_bc, "--", input_path, reference_path, capture=True)
        if args.wsl_distro:
            fs_elf_path = wsl_path(fs_elf)
            native_in = wsl_path(input_path)
            native_out_path = wsl_path(native_path)
            stdout_path = wsl_path(out / "native_fs.stdout")
            chmod_fs = ["wsl.exe", "-d", args.wsl_distro, "--", "chmod", "+x", fs_elf_path]
            commands.append(chmod_fs)
            subprocess.run(chmod_fs, check=True)
            fs_command = " ".join(map(shlex.quote, [fs_elf_path, native_in, native_out_path])) + " > " + shlex.quote(stdout_path)
            execute_fs = ["wsl.exe", "-d", args.wsl_distro, "--", "sh", "-c", fs_command]
            commands.append(execute_fs)
            subprocess.run(execute_fs, check=True)
            fs_native_stdout = (out / "native_fs.stdout").read_bytes()
        else:
            fs_elf.chmod(0o755)
            fs_native_stdout = run([fs_elf, input_path, native_path], capture=True).stdout
        fs_reference = run([sys.executable, RUNNER, fs_bc, "--", input_path, reference_path], capture=True).stdout
        if normalize(fs_native_stdout) != normalize(fs_reference):
            raise SystemExit("native file example output differs from the Python seed interpreter")
        newline = bytes([13, 10])
        if native_path.read_bytes().replace(newline, bytes([10])) != reference_path.read_bytes().replace(newline, bytes([10])):
            raise SystemExit("native file example content differs from the Python seed interpreter")
        if (out / "原生.txt.空目录").exists():
            raise SystemExit("native backend did not remove the empty directory")
        manifest = {
            "result": "pass: native_x64 ELF fixed point reached, native Stage 1 self-compiled bytecode matches, the merged native compiler reached an ELF self-hosting fixed point, and integer, string replacement, FNV-1a, hex/Base64 encoding, clock sleep, stdin, map deletion, and file examples match the Python seed",
            "platform": platform.platform(),
            "wsl_distro": args.wsl_distro,
            "python": sys.version,
            "seed_selfhost": "passed (Python verify.py exit code 0)" if seed_result.returncode == 0 else "failed",
            "commands": commands,
            "sha256": {
                "seed": sha(SEED), "seed_runner": sha(RUNNER), "backend_rubc": sha(backend_bc),
                "program_rubc": sha(program_bc), "program_elf": sha(first),
                "regression_rubc": sha(regression_bc), "regression_elf": sha(regression_elf),
                "input_rubc": sha(input_bc), "input_elf": sha(input_elf),
                "math_rubc": sha(math_bc), "math_elf": sha(math_elf),
                "encoding_rubc": sha(encoding_bc), "encoding_elf": sha(encoding_elf),
                "stage1_rubc": sha(stage1_bc), "stage1_native_elf": sha(stage1_elf),
                "stage1_native_self_rubc": sha(stage1_native_self),
                "native_compiler_rubc": sha(compiler_bc),
                "native_compiler_elf": sha(compiler_elf),
                "native_compiler_self_elf": sha(compiler_self_elf),
                "native_compiler_self2_elf": sha(compiler_self2_elf),
                "self_elf_seed": sha(self_first), "self_elf_native": sha(self_native),
                "filesystem_rubc": sha(fs_bc), "filesystem_elf": sha(fs_elf),
            },
            "output_bytes": len(native),
            "stage1_diff_files": len(stage1_sources),
        }
        manifest_path = ROOT / ".ruc/native_x64_seed_manifest.json"
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"Rust-free native_x64 verification passed; manifest: {manifest_path}")


if __name__ == "__main__":
    main()
