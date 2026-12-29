"""仅依赖 Python 的 Stage 1 冷启动与不动点验证。"""

import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path


directory = Path(__file__).resolve().parent
repository = directory.parent.parent
seed = directory / "stage1.rubc"
interpreter = directory / "runner.py"
source = repository / "bootstrap/stage1/main.ru"


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def run_command(file, *args, capture=False):
    env = dict(os.environ, PYTHONUTF8="1")
    return subprocess.run(
        [sys.executable, str(interpreter), str(file), "--", *map(str, args)],
        cwd=repository, env=env, check=True, capture_output=capture,
    )


def main():
    expected = (directory / "stage1.sha256").read_text(encoding="ascii").split()[0]
    if digest(seed) != expected:
        raise SystemExit("bootstrap seed SHA-256 mismatch")
    with tempfile.TemporaryDirectory(prefix="rulang-bootstrap-") as temp_dir:
        root = Path(temp_dir)
        stage2 = root / "stage2.rubc"
        stage3 = root / "stage3.rubc"
        run_command(seed, "build", source, "-o", stage2)
        run_command(stage2, "build", source, "-o", stage3)
        if seed.read_bytes() != stage2.read_bytes() or stage2.read_bytes() != stage3.read_bytes():
            raise SystemExit("Stage 1, Stage 2, and Stage 3 did not reach a byte-for-byte fixed point")
        example = root / "minimal.rubc"
        example_source = repository / "examples/minimal.ru"
        run_command(stage3, "build", example_source, "-o", example)
        check_output = run_command(stage3, "check", example_source, capture=True).stdout.decode("utf-8").strip()
        if not check_output.startswith("check passed:"):
            raise SystemExit(f"Python bootstrap check output mismatch: {check_output}")
        symbols = run_command(stage3, "ir", example_source, "--symbols", capture=True).stdout.decode("utf-8")
        if "fn main()" not in symbols:
            raise SystemExit("Python bootstrap ir --symbols did not export main")
        ir_json = run_command(stage3, "ir", example_source, "--json", capture=True).stdout.decode("utf-8")
        if '"funcs"' not in ir_json or '"main"' not in ir_json:
            raise SystemExit("Python bootstrap ir --json output is missing the function table")
        output = run_command(example, capture=True).stdout.decode("utf-8").strip()
        if output != "minimal subset self-compile check: 1+...+10 = 55":
            raise SystemExit(f"example output mismatch: {output}")
        print(f"Python bootstrap fixed-point check passed, SHA-256 {digest(stage3)}")


if __name__ == "__main__":
    main()
