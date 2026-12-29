"""Cold-start the native compiler from the Python seed and a C11 compiler."""

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SEED = ROOT / "bootstrap/seed_py/stage1.rubc"
RUNNER = ROOT / "bootstrap/seed_py/runner.py"
STAGE1 = ROOT / "bootstrap/stage1/main.ru"
BACKEND = HERE / "main.ru"
RUNTIME = HERE / "runtime.h"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / ".ruc/native_c_bootstrap")
    parser.add_argument("--cc", default=os.environ.get("CC", "cc"))
    parser.add_argument("--wsl-distro", help="invoke a Linux C compiler via WSL")
    args = parser.parse_args()
    out = args.out.resolve()
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"cold-start output directory must be empty: {out}")
    out.mkdir(parents=True, exist_ok=True)
    expected = (SEED.with_suffix(".sha256")).read_text(encoding="ascii").split()[0]
    if sha(SEED) != expected:
        raise SystemExit("bootstrap seed SHA-256 mismatch")
    cc = args.cc
    if not args.wsl_distro:
        import shutil
        cc = shutil.which(args.cc)
        if not cc:
            raise SystemExit("C11 compiler not found; specify one with --cc")
    commands = []
    env = dict(os.environ, PYTHONUTF8="1")

    def run(*cmd):
        cmd = list(map(str, cmd))
        commands.append(cmd)
        subprocess.run(cmd, cwd=ROOT, env=env, check=True)

    def wsl_path(value):
        path = Path(value).resolve()
        if not path.drive:
            raise ValueError(f"WSL file path must be absolute: {path}")
        drive = path.drive.rstrip(":").lower()
        tail = "/".join(path.parts[1:])
        return f"/mnt/{drive}/{tail}"

    def wsl_run(*cmd):
        translated = []
        for item in cmd:
            if isinstance(item, Path):
                translated.append(wsl_path(item))
            else:
                translated.append(str(item))
        full = ["wsl", "-d", args.wsl_distro, "--", *translated]
        commands.append(full)
        subprocess.run(full, cwd=ROOT, env=env, check=True)

    def wsl_output(*cmd, input_data=None):
        translated = [wsl_path(item) if isinstance(item, Path) else str(item) for item in cmd]
        full = ["wsl", "-d", args.wsl_distro, "--", *translated]
        commands.append(full)
        return subprocess.run(full, cwd=ROOT, env=env, input=input_data, capture_output=True, check=True)

    def native_output(*cmd, input_data=None):
        if args.wsl_distro:
            return wsl_output(*cmd, input_data=input_data)
        full = list(map(str, cmd))
        commands.append(full)
        return subprocess.run(full, cwd=ROOT, env=env, input=input_data, capture_output=True, check=True)

    def seed_compile(source, dest):
        run(sys.executable, RUNNER, SEED, "--", "build", source, "-o", dest)

    def native_compile(source, dest):
        if args.wsl_distro:
            wsl_run(stage1, "build", source, "-o", dest)
        else:
            run(stage1, "build", source, "-o", dest)

    def emit(bc, dest):
        if args.wsl_distro:
            wsl_run(backend, bc, dest, RUNTIME)
        else:
            run(backend, bc, dest, RUNTIME)

    def link(source, dest):
        if args.wsl_distro:
            wsl_run(cc, "-std=c11", "-O2", source, "-o", dest)
        else:
            run(cc, "-std=c11", "-O2", source, "-o", dest)

    def identical(a, b):
        if a.read_bytes() != b.read_bytes():
            raise SystemExit(f"artifacts differ: {a} and {b}")

    suffix = ".exe" if os.name == "nt" and not args.wsl_distro else ""
    backend = out / ("native_c" + suffix)
    stage1 = out / ("stage1" + suffix)
    backend_bc, backend_c = out / "native_c.rubc", out / "native_c.c"
    stage1_c = out / "stage1.c"
    seed_compile(BACKEND, backend_bc)
    run(sys.executable, RUNNER, backend_bc, "--", SEED, stage1_c, RUNTIME)
    run(sys.executable, RUNNER, backend_bc, "--", backend_bc, backend_c, RUNTIME)
    link(backend_c, backend)
    link(stage1_c, stage1)
    stage1_next = out / "stage1_next.rubc"
    backend_next = out / "native_c_next.rubc"
    native_compile(STAGE1, stage1_next)
    native_compile(BACKEND, backend_next)
    identical(SEED, stage1_next)
    identical(backend_bc, backend_next)
    emit(stage1_next, out / "stage1_next.c")
    emit(backend_next, out / "native_c_next.c")
    identical(stage1_c, out / "stage1_next.c")
    identical(backend_c, out / "native_c_next.c")
    # GCC records the C input basename in its symbol table, so both generations
    # must be linked from the same stable source path for byte identity.
    stage2 = out / ("stage2" + suffix)
    backend2 = out / ("native_c_stage2" + suffix)
    link(stage1_c, stage2)
    link(backend_c, backend2)
    identical(stage1, stage2)
    identical(backend, backend2)
    stage3 = out / "stage3.rubc"
    backend3 = out / "native_c_stage3.c"
    if args.wsl_distro:
        wsl_run(stage2, "build", STAGE1, "-o", stage3)
        wsl_run(backend2, backend_next, backend3, RUNTIME)
    else:
        run(stage2, "build", STAGE1, "-o", stage3)
        run(backend2, backend_next, backend3, RUNTIME)
    identical(stage1_next, stage3)
    identical(backend_c, backend3)
    # 同一份生成源码重复链接也必须逐字节一致。
    stage1_repeat = out / ("stage1_repeat" + suffix)
    backend_repeat = out / ("native_c_repeat" + suffix)
    link(stage1_c, stage1_repeat)
    link(backend_c, backend_repeat)
    identical(stage1, stage1_repeat)
    identical(backend, backend_repeat)
    example_bc = out / "minimal.rubc"
    native_compile(ROOT / "examples/minimal.ru", example_bc)
    emit(example_bc, out / "minimal.c")
    example = out / ("minimal" + suffix)
    link(out / "minimal.c", example)
    if args.wsl_distro:
        result = wsl_output(example)
    else:
        result = native_output(example)
    if result.stdout.decode("utf-8").strip() != "minimal subset self-compile check: 1+...+10 = 55":
        raise SystemExit("native example output mismatch")

    for source_name in ("native_integer.ru", "native_io.ru", "native_input.ru", "native_env_time.ru", "native_encoding.ru"):
        source = ROOT / "examples" / source_name
        program_bc = out / f"{source.stem}.rubc"
        program_c = out / f"{source.stem}.c"
        program = out / (source.stem + suffix)
        native_compile(source, program_bc)
        emit(program_bc, program_c)
        link(program_c, program)
        input_path = out / "输入数据.txt"
        native_path = out / "原生结果.txt"
        reference_path = out / "参考结果.txt"
        input_path.write_text("甲😀乙\n", encoding="utf-8")
        if source_name == "native_io.ru":
            native_args = (input_path, native_path)
            reference_args = (input_path, reference_path)
        else:
            native_args = ()
            reference_args = ()
        stdin_data = "输入测试😀\n".encode("utf-8") if source_name == "native_input.ru" else None
        if args.wsl_distro:
            result = wsl_output(program, *native_args, input_data=stdin_data)
        else:
            result = native_output(program, *native_args, input_data=stdin_data)
        expected = subprocess.run(
            [sys.executable, RUNNER, program_bc, "--", *map(str, reference_args)],
            cwd=ROOT, env=env, input=stdin_data, capture_output=True, check=True,
        )
        commands.append([sys.executable, str(RUNNER), str(program_bc), "--",
                         *map(str, reference_args)])
        # Windows Python uses CRLF while the Linux C executable uses LF.
        # Compare logical output lines across the Windows-to-WSL bootstrap path.
        normalize_newlines = lambda data: re.sub(rb"\r+\n", b"\n", data)
        if normalize_newlines(result.stdout) != normalize_newlines(expected.stdout):
            raise SystemExit(f"{source_name} native output differs from the bootstrap interpreter")
        if source_name == "native_io.ru" and normalize_newlines(native_path.read_bytes()) != normalize_newlines(reference_path.read_bytes()):
            raise SystemExit("native file I/O result differs from the bootstrap interpreter")
    manifest = {
        "platform": platform.platform(),
        "python": sys.version,
        "cc": (
            subprocess.check_output(["wsl", "-d", args.wsl_distro, "--", cc, "--version"], text=True).splitlines()[0]
            if args.wsl_distro else subprocess.check_output([cc, "--version"], text=True).splitlines()[0]
        ),
        "commands": commands,
        "sha256": {p.name: sha(p) for p in (
            SEED, stage1_next, stage2, backend_c, backend, out / "native_integer.c",
            out / "native_io.c", out / "native_input.c",
        )},
        "result": "Stage 1 and native backend agree across generations; integer, file, environment variable, time, hash, and encoding examples passed native execution",
    }
    (out / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"native cold-start verification passed; artifacts are in {out}")


if __name__ == "__main__":
    main()

