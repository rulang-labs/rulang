"""Run the Rust-free Linux CLI using the fixed Python seed and rulang native backend."""

import argparse
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import platform
import re
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SEED_DIR = ROOT / "bootstrap/seed_py"
SEED = SEED_DIR / "stage1.rubc"
RUNNER = SEED_DIR / "runner.py"
BACKEND = ROOT / "bootstrap/native_x64/main.ru"


def run(command):
    return subprocess.run(list(map(str, command)), cwd=ROOT, check=False).returncode


def verify_seed():
    expected = (SEED_DIR / "stage1.sha256").read_text(encoding="ascii").split()[0]
    actual = hashlib.sha256(SEED.read_bytes()).hexdigest()
    if actual != expected:
        raise SystemExit("Python bootstrap seed SHA-256 mismatch")


def stage1(*args):
    return run([sys.executable, RUNNER, SEED, "--", *args])


def build(args):
    source = Path(args.source).resolve()
    output = Path(args.output or source.with_suffix(".elf" if args.native else ".rubc")).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    if not args.native:
        return stage1("build", source, "-o", output)
    with tempfile.TemporaryDirectory(prefix="native-cli-") as temporary:
        temp = Path(temporary)
        backend_bc = temp / "native_x64.rubc"
        source_bc = temp / "input.rubc"
        if stage1("build", BACKEND, "-o", backend_bc):
            return 1
        if stage1("build", source, "-o", source_bc):
            return 1
        return run([sys.executable, RUNNER, backend_bc, "--", source_bc, output])


def new_project(args):
    if not args:
        print("usage: ruc.py new <project-name>", file=sys.stderr)
        return 2
    name = args[0]
    directory = Path(name)
    directory.mkdir(parents=True, exist_ok=True)
    main_source = f'''// {name} —— rulang 工程入口
use std::io;

fn main() {{
    needs {{ std::io }}
    println("Hello, rulang!");
    println("1 + 2 = " + str(1 + 2));
}}
'''
    manifest = f'''# {name} 的 rulang 工程清单
[package]
name = "{name}"
version = "0.1.0"
edition = "ru0.1"
entry = "main.ru"
'''
    (directory / "main.ru").write_text(main_source, encoding="utf-8", newline="\n")
    (directory / "ru.toml").write_text(manifest, encoding="utf-8", newline="\n")
    print(f"Created {directory / 'main.ru'}; run ruc.py build --native to produce a Linux x86-64 ELF")
    return 0


def collect_ru_files(target):
    if target.is_file():
        return [target] if target.suffix == ".ru" else []
    excluded = {"temp", "target", ".ruc", ".git"}
    return sorted(path for path in target.rglob("*.ru") if not any(part in excluded for part in path.parts))


def test_files(args):
    target = Path(args[0] if args else "examples").resolve()
    if not target.exists():
        print(f"test target not found: {target}", file=sys.stderr)
        return 2
    files = collect_ru_files(target)
    passed = 0
    failed = []
    total = 0
    with tempfile.TemporaryDirectory(prefix="native-test-") as temporary:
        temp = Path(temporary)
        for index, source in enumerate(files):
            ir = subprocess.run(
                [sys.executable, RUNNER, SEED, "--", "ir", source, "--symbols"],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
            )
            if ir.returncode:
                failed.append(f"{source}: compilation failed\n{ir.stderr or ir.stdout}")
                continue
            names = re.findall(r"^fn ([^(]+)\(.*  #\[test\]$", ir.stdout, re.MULTILINE)
            if not names:
                continue
            bytecode = temp / f"test-{index}.rubc"
            compile_result = subprocess.run(
                [sys.executable, RUNNER, SEED, "--", "build", source, "-o", bytecode],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
            )
            if compile_result.returncode:
                failed.append(f"{source}: compilation failed\n{compile_result.stderr or compile_result.stdout}")
                continue
            for name in names:
                total += 1
                result = subprocess.run(
                    [sys.executable, RUNNER, bytecode, "--call", name],
                    cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                )
                if result.returncode == 0:
                    passed += 1
                    print(f"  PASS {source}::{name}")
                else:
                    details = (result.stderr or result.stdout).strip()
                    failed.append(f"{source}::{name} — {details}")
                    print(f"  FAIL {source}::{name}: {details}")
    print(f"\nTests finished: {passed} passed / {total} total")
    if failed:
        print(f"{len(failed)} tests failed:\n" + "\n".join(failed), file=sys.stderr)
        return 1
    return 0


def bench(args):
    parser = argparse.ArgumentParser(prog="ruc.py bench")
    parser.add_argument("target", nargs="?", default="examples")
    parser.add_argument("--threads", type=int, default=os.cpu_count() or 1)
    options = parser.parse_args(args)
    if options.threads < 1:
        print("--threads must be greater than 0", file=sys.stderr)
        return 2
    files = collect_ru_files(Path(options.target).resolve())
    if not files:
        print("benchmark target contains no .ru files", file=sys.stderr)
        return 2
    workers = min(options.threads, len(files))
    order = sorted(enumerate(files), key=lambda item: Path(item[1]).stat().st_size, reverse=True)
    bins = [[] for _ in range(workers)]
    loads = [0] * workers
    for item in order:
        slot = min(range(workers), key=lambda index: loads[index])
        bins[slot].append(item)
        loads[slot] += Path(item[1]).stat().st_size

    def compile_bin(worker, items, destination):
        failures = []
        for index, source in items:
            output = destination / f"worker-{worker}-{index}.rubc"
            result = subprocess.run(
                [sys.executable, RUNNER, SEED, "--", "build", source, "-o", output],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
            )
            if result.returncode:
                failures.append(f"{source}: {result.stderr or result.stdout}")
        return failures

    with tempfile.TemporaryDirectory(prefix="native-bench-") as temporary:
        start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [executor.submit(compile_bin, index, batch, Path(temporary))
                       for index, batch in enumerate(bins)]
            failures = [failure for future in futures for failure in future.result()]
        elapsed = max(time.perf_counter() - start, 1e-9)
    print(f"Python seed parallel compile benchmark ({len(files)} .ru files, {workers} workers)")
    print(f"  Compile time: {elapsed * 1000:.1f} ms")
    print(f"  Throughput: {len(files) / elapsed:.2f} files/s")
    if failures:
        print(f"{len(failures)} source files failed to compile:\n" + "\n".join(failures), file=sys.stderr)
        return 1
    return 0


class SeedDaemon:
    def __init__(self):
        self.cache = OrderedDict()
        self.cache_bytes = 0
        self.cache_limit = 32 * 1024 * 1024
        self.lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def compile_path(self, path):
        source_path = Path(path)
        if source_path.stat().st_size > 16 * 1024 * 1024:
            raise ValueError("source exceeds the 16 MiB server limit")
        source = source_path.read_bytes()
        if len(source) > 16 * 1024 * 1024:
            raise ValueError("source exceeds the 16 MiB server limit")
        key = hashlib.sha256(source).digest()
        with self.lock:
            if key in self.cache:
                bytecode = self.cache.pop(key)
                self.cache[key] = bytecode
                self.hits += 1
                return bytecode, True
        with tempfile.TemporaryDirectory(prefix="native-daemon-") as temporary:
            output = Path(temporary) / "module.rubc"
            result = subprocess.run(
                [sys.executable, RUNNER, SEED, "--", "build", path, "-o", output],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
            )
            if result.returncode:
                raise RuntimeError((result.stderr or result.stdout).strip())
            bytecode = output.read_bytes()
        if len(bytecode) <= self.cache_limit:
            with self.lock:
                if key in self.cache:
                    bytecode = self.cache.pop(key)
                    self.cache[key] = bytecode
                    self.hits += 1
                    return bytecode, True
                while self.cache and self.cache_bytes + len(bytecode) > self.cache_limit:
                    _, evicted = self.cache.popitem(last=False)
                    self.cache_bytes -= len(evicted)
                self.cache[key] = bytecode
                self.cache_bytes += len(bytecode)
        with self.lock:
            self.misses += 1
        return bytecode, False


class SeedDaemonHandler(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline(65537)
        if len(line) > 65536 or not line.endswith(b"\n"):
            self.wfile.write("ERR request line too long or incomplete\n".encode())
            return
        command, _, argument = line.decode("utf-8", "replace").rstrip("\r\n").partition(" ")
        daemon = self.server.daemon_state
        if command == "PING":
            self.wfile.write(b"OK PONG\n")
        elif command == "STATS":
            with daemon.lock:
                self.wfile.write(
                    f"OK hits={daemon.hits} misses={daemon.misses} vfs_files={len(daemon.cache)}\n".encode()
                )
        elif command == "COMPILE":
            try:
                bytecode, hit = daemon.compile_path(argument)
                self.wfile.write(f"OK {'HIT' if hit else 'MISS'} {len(bytecode)}\n".encode())
                self.wfile.write(bytecode)
            except (OSError, RuntimeError, ValueError) as error:
                self.wfile.write(("ERR " + str(error).replace("\n", " | ") + "\n").encode("utf-8"))
        elif command == "QUIT":
            self.wfile.write(b"OK BYE\n")
        else:
            self.wfile.write("ERR unknown command; supported: PING / STATS / COMPILE <path> / QUIT\n".encode())


def serve(args):
    parser = argparse.ArgumentParser(prog="ruc.py serve")
    parser.add_argument("--port", type=int, default=7878)
    options = parser.parse_args(args)
    if not 0 < options.port < 65536:
        print("port must be between 1 and 65535", file=sys.stderr)
        return 2
    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True
    server = Server(("127.0.0.1", options.port), SeedDaemonHandler)
    server.daemon_state = SeedDaemon()
    print(f"Python seed compile server listening on 127.0.0.1:{options.port} (content-addressed cache)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def remote(args):
    parser = argparse.ArgumentParser(prog="ruc.py remote")
    parser.add_argument("source")
    parser.add_argument("--port", type=int, default=7878)
    options = parser.parse_args(args)
    import socket
    try:
        with socket.create_connection(("127.0.0.1", options.port), timeout=10) as connection:
            connection.sendall(f"COMPILE {Path(options.source).resolve()}\n".encode())
            stream = connection.makefile("rb")
            line = stream.readline(4097)
            parts = line.decode("utf-8", "replace").strip().split()
            if not parts or parts[0] != "OK" or len(parts) != 3:
                raise RuntimeError(line.decode("utf-8", "replace").strip() or "server did not respond")
            size = int(parts[2])
            if size < 0 or size > 64 * 1024 * 1024:
                raise RuntimeError("server response bytecode length exceeds the limit")
            bytecode = stream.read(size)
            if len(bytecode) != size:
                raise RuntimeError("incomplete bytecode in server response")
        print(f"Server returned {options.source} ({len(bytecode)} bytes, {'cache hit' if parts[1] == 'HIT' else 'compiled and cached'})")
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    if len(sys.argv) < 2:
        print("usage: ruc.py <new|build|check|ir|test|bench|serve|remote|run-bc|run|self-host> ...", file=sys.stderr)
        return 2
    verify_seed()
    command, *rest = sys.argv[1:]
    if command == "new":
        return new_project(rest)
    if command == "test":
        return test_files(rest)
    if command == "bench":
        return bench(rest)
    if command == "serve":
        return serve(rest)
    if command == "remote":
        return remote(rest)
    if command == "build":
        parser = argparse.ArgumentParser(prog="ruc.py build")
        parser.add_argument("--native", action="store_true")
        parser.add_argument("source")
        parser.add_argument("-o", "--output")
        args = parser.parse_args(rest)
        return build(args)
    if command in ("check", "ir"):
        return stage1(command, *rest)
    if command == "run-bc":
        if not rest:
            print("usage: ruc.py run-bc <file.rubc> [-- args...]", file=sys.stderr)
            return 2
        return run([sys.executable, RUNNER, *rest])
    if command == "run":
        if sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64"):
            print("native ELF execution requires Linux x86-64", file=sys.stderr)
            return 2
        if not rest:
            print("usage: ruc.py run <file.elf> [args...]", file=sys.stderr)
            return 2
        return run(rest)
    if command == "self-host":
        parser = argparse.ArgumentParser(prog="ruc.py self-host")
        parser.add_argument("--wsl-distro")
        args = parser.parse_args(rest)
        verify = [sys.executable, ROOT / "bootstrap/native_x64/verify_seed.py"]
        if args.wsl_distro:
            verify.extend(["--wsl-distro", args.wsl_distro])
        return run(verify)
    print("unknown command: " + command, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
