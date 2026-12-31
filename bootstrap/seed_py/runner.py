"""执行 Stage 1 引导字节码所需的独立 Python 解释器。"""

import struct
import sys
import shutil
import os
import time
import base64
import hashlib
import math
from pathlib import Path


def type_name(v):
    return {
        type(None): "unit", bool: "bool", int: "int", str: "str",
        bytes: "bytes", bytearray: "bytes", list: "list", dict: "map",
    }[type(v)]


def display_value(v):
    if v is None:
        return "unit"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (bytes, bytearray)):
        return f"<bytes:{len(v)}>"
    if isinstance(v, list):
        return "[" + ", ".join(map(display_value, v)) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(k + ": " + display_value(v[k]) for k in sorted(v)) + "}"
    return str(v)


def as_int(v):
    if isinstance(v, (int, bool)):
        return int(v)
    if isinstance(v, str):
        return checked_int(int(v.strip(), 10))
    raise ValueError("expected an integer")


def checked_int(v):
    if not -(1 << 63) <= v < (1 << 63):
        raise ValueError("integer overflow")
    return v


def read_bytecode(path):
    data = Path(path).read_bytes()
    pos = 0

    def take(n):
        nonlocal pos
        if n < 0 or pos + n > len(data):
            raise ValueError("unexpected end of bytecode")
        part = data[pos:pos + n]
        pos += n
        return part

    def number(fmt):
        return struct.unpack("<" + fmt, take(struct.calcsize("<" + fmt)))[0]

    if take(8) != b"RUBC0001":
        raise ValueError("invalid bytecode header")
    constants = []
    for _ in range(number("I")):
        tag = number("B")
        if tag == 0:
            value = number("q")
        elif tag == 1:
            value = bool(number("B"))
        elif tag in (2, 3):
            raw = take(number("I"))
            value = raw.decode("utf-8") if tag == 2 else bytearray(raw)
        else:
            raise ValueError("unknown constant tag")
        constants.append(value)
    functions = []
    names = {}
    for _ in range(number("I")):
        name = constants[number("I")]
        params, locals_count, count = struct.unpack("<HHI", take(8))
        code = list(struct.iter_unpack("<BBHIII", take(count * 16)))
        names[name] = len(functions)
        functions.append((name, params, locals_count, code))
    entry = number("I")
    take(number("I") * 8)
    if pos != len(data):
        raise ValueError("trailing data in bytecode")
    return constants, functions, names, entry


aliases = {
    "std::io::args": "args", "std::io::print": "print",
    "std::io::println": "println", "std::io::input": "input", "std::io::exit": "exit",
    "std::fs::read_file": "read_file", "std::fs::read_bytes": "read_bytes",
    "std::fs::write_file": "write_file", "std::fs::write_bytes": "write_bytes",
    "std::fs::append_file": "append_file", "std::fs::exists": "exists",
    "std::fs::list_dir": "list_dir", "std::fs::mkdir": "mkdir",
    "std::fs::remove": "remove",
    "remove_file": "remove",
    "std::env::get": "env_get", "std::env::set": "env_set",
    "std::env::cwd": "cwd", "std::env::all": "env_all",
    "std::time::now_ms": "now_ms", "std::time::now_sec": "now_sec",
    "std::time::sleep_ms": "sleep_ms", "std::time::format_utc": "format_utc",
    "env_get": "env_get", "env_set": "env_set", "now_ms": "now_ms",
    "now_sec": "now_sec", "sleep_ms": "sleep_ms", "format_utc": "format_utc",
    "cwd": "cwd", "env_all": "env_all",
    "std::hash::fnv1a": "fnv1a", "std::hash::sha256": "sha256",
    "std::encoding::base64_encode": "base64_encode",
    "std::encoding::base64_decode": "base64_decode",
    "std::encoding::hex_encode": "hex_encode", "std::encoding::hex_decode": "hex_decode",
    "fnv1a": "fnv1a", "sha256": "sha256", "base64_encode": "base64_encode",
    "base64_decode": "base64_decode", "hex_encode": "hex_encode", "hex_decode": "hex_decode",
    "std::bytes::from_str": "bytes_of", "std::bytes::to_str": "text_of",
    "std::core::to_str": "str", "std::core::to_int": "int",
    "std::core::to_bool": "bool", "std::core::type_of": "type_of",
    "std::core::slice": "slice", "std::core::panic": "panic",
    "std::math::abs": "abs", "std::math::min": "min",
    "std::math::max": "max", "std::math::clamp": "clamp",
    "std::math::pow": "pow", "std::math::gcd": "gcd",
    "std::math::sqrt": "sqrt",
    "std::assert::eq": "assert_eq", "std::assert::that": "assert_that",
    "std::assert::fail": "assert_fail",
}
for module, name_list in {
    "core": "push pop get set keys has del concat",
    "str": "len split join trim chars ord chr starts_with ends_with contains find replace",
    "bytes": "push get set slice concat",
}.items():
    for name in name_list.split():
        aliases[f"std::{module}::{name}"] = name


def key_value(v):
    return display_value(v)


def call_builtin(name, a, argv):
    name = aliases.get(name, name)
    if name == "args":
        return list(argv)
    if name == "env_get":
        return os.environ.get(a[0], "")
    if name == "env_set":
        os.environ[a[0]] = display_value(a[1])
        return None
    if name == "cwd":
        return os.getcwd()
    if name == "env_all":
        return dict(os.environ)
    if name == "now_ms":
        return time.time_ns() // 1_000_000
    if name == "now_sec":
        return time.time_ns() // 1_000_000_000
    if name == "sleep_ms":
        if as_int(a[0]) > 0:
            time.sleep(as_int(a[0]) / 1000)
        return None
    if name == "format_utc":
        days, sod = divmod(as_int(a[0]), 86_400_000)
        hour, sod = divmod(sod, 3_600_000)
        minute, sod = divmod(sod, 60_000)
        second = sod // 1_000
        z = days + 719_468
        era = z // 146_097
        doe = z - era * 146_097
        yoe = (doe - doe // 1_460 + doe // 36_524 - doe // 146_096) // 365
        year = yoe + era * 400
        doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
        mp = (5 * doy + 2) // 153
        day = doy - (153 * mp + 2) // 5 + 1
        month = mp + 3 if mp < 10 else mp - 9
        if month <= 2:
            year += 1
        return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}Z"
    if name == "fnv1a":
        h = 0xCBF29CE484222325
        for b in display_value(a[0]).encode("utf-8"):
            h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
        return f"{h:016x}"
    if name == "sha256":
        return hashlib.sha256(display_value(a[0]).encode("utf-8")).hexdigest()
    if name == "hex_encode":
        return display_value(a[0]).encode("utf-8").hex()
    if name == "hex_decode":
        if not isinstance(a[0], str):
            raise ValueError("hex_decode expects str")
        raw = a[0].encode("utf-8")
        if len(raw) % 2:
            raise ValueError("hex string length must be even")
        output = bytearray()
        for offset in range(0, len(raw), 2):
            pair = raw[offset:offset + 2]
            values = []
            for b in pair:
                if 48 <= b <= 57:
                    values.append(b - 48)
                elif 65 <= b <= 70:
                    values.append(b - 55)
                elif 97 <= b <= 102:
                    values.append(b - 87)
                else:
                    raise ValueError(f"invalid hex character `{chr(b)}`")
            output.append((values[0] << 4) | values[1])
        return output
    if name == "base64_encode":
        return base64.b64encode(display_value(a[0]).encode("utf-8")).decode("ascii")
    if name == "base64_decode":
        if not isinstance(a[0], str):
            raise ValueError("base64_decode expects str")
        clean = [b for b in a[0].encode("utf-8") if b not in (9, 10, 11, 12, 13, 32, 61)]
        if len(clean) % 4 == 1:
            raise ValueError("invalid Base64 length")
        output = bytearray()
        for offset in range(0, len(clean), 4):
            group = clean[offset:offset + 4]
            value = 0
            for b in group:
                if 65 <= b <= 90:
                    digit = b - 65
                elif 97 <= b <= 122:
                    digit = b - 71
                elif 48 <= b <= 57:
                    digit = b + 4
                elif b == 43:
                    digit = 62
                elif b == 47:
                    digit = 63
                else:
                    raise ValueError(f"invalid Base64 character `{chr(b)}`")
                value = (value << 6) | digit
            value <<= (4 - len(group)) * 6
            output.append((value >> 16) & 255)
            if len(group) >= 3:
                output.append((value >> 8) & 255)
            if len(group) >= 4:
                output.append(value & 255)
        return output
    if name in ("print", "println"):
        print(" ".join(map(display_value, a)), end="\n" if name == "println" else "")
        return None
    if name == "input":
        if len(a) > 1:
            raise ValueError("invalid input argument count")
        if a:
            sys.stdout.write(display_value(a[0]))
            sys.stdout.flush()
        return sys.stdin.buffer.readline().decode("utf-8").rstrip("\r\n")
    if name == "exit":
        raise SystemExit(as_int(a[0]))
    if name == "panic":
        raise ValueError(display_value(a[0]))
    if name == "type_of":
        return type_name(a[0])
    if name == "str":
        return display_value(a[0])
    if name == "int":
        return as_int(a[0])
    if name == "bool":
        return bool(a[0])
    if name == "abs":
        value = as_int(a[0])
        if value == -(1 << 63):
            raise ValueError("abs integer overflow")
        return abs(value)
    if name == "min":
        return min(as_int(a[0]), as_int(a[1]))
    if name == "max":
        return max(as_int(a[0]), as_int(a[1]))
    if name == "clamp":
        value, lower, upper = map(as_int, a)
        if lower > upper:
            raise ValueError("clamp lower bound exceeds upper bound")
        return min(max(value, lower), upper)
    if name == "pow":
        base, exponent = map(as_int, a)
        if exponent < 0:
            raise ValueError("pow does not support negative exponents for integers")
        result = 1
        while exponent:
            if exponent & 1:
                result *= base
                if not -(1 << 63) <= result < (1 << 63):
                    raise ValueError("pow integer overflow")
            exponent >>= 1
            if exponent:
                base *= base
                if not -(1 << 63) <= base < (1 << 63):
                    raise ValueError("pow integer overflow")
        return result
    if name == "gcd":
        left, right = map(as_int, a)
        if left == -(1 << 63) or right == -(1 << 63):
            raise ValueError("gcd absolute value overflow")
        left, right = abs(left), abs(right)
        while right:
            left, right = right, left % right
        return left
    if name == "sqrt":
        value = as_int(a[0])
        if value < 0:
            raise ValueError("sqrt argument must be nonnegative")
        return math.isqrt(value)
    if name == "assert_eq":
        if len(a) != 2 or a[0] != a[1]:
            raise ValueError(f"assertion failed: {display_value(a[0])} != {display_value(a[1])}")
        return None
    if name == "assert_that":
        if len(a) != 1 or not bool(a[0]):
            raise ValueError("assertion failed: condition is false")
        return None
    if name == "assert_fail":
        raise ValueError(display_value(a[0]) if a else "explicit failure")
    if name == "len":
        return len(a[0])
    if name == "bytes_of":
        return bytearray(display_value(a[0]).encode("utf-8"))
    if name == "text_of":
        return bytes(a[0]).decode("utf-8", errors="replace")
    if name == "read_file":
        return Path(a[0]).read_bytes().decode("utf-8")
    if name == "read_bytes":
        return bytearray(Path(a[0]).read_bytes())
    if name == "write_file":
        Path(a[0]).write_bytes(a[1].encode("utf-8"))
        return len(a[1].encode("utf-8"))
    if name == "write_bytes":
        Path(a[0]).write_bytes(a[1])
        return len(a[1])
    if name == "append_file":
        data = a[1] if isinstance(a[1], (bytes, bytearray)) else display_value(a[1]).encode("utf-8")
        with Path(a[0]).open("ab") as f:
            f.write(data)
        return len(data)
    if name == "exists":
        return Path(a[0]).exists()
    if name == "list_dir":
        return sorted(p.name for p in Path(a[0]).iterdir())
    if name == "mkdir":
        Path(a[0]).mkdir(parents=True, exist_ok=True)
        return None
    if name == "remove":
        p = Path(a[0])
        if p.is_dir():
            shutil.rmtree(p)
        else:
            p.unlink()
        return None
    if name == "push":
        if isinstance(a[0], dict):
            a[0][key_value(a[1])] = a[1]
        else:
            a[0].append(a[1])
        return len(a[0])
    if name == "pop":
        return a[0].pop() if a[0] else None
    if name == "get":
        return get_index(a[0], a[1])
    if name == "set":
        set_index(a[0], a[1], a[2])
        return None
    if name == "keys":
        return sorted(a[0])
    if name == "has":
        return key_value(a[1]) in a[0] if isinstance(a[0], dict) else a[1] in a[0]
    if name == "del":
        a[0].pop(key_value(a[1]), None)
        return None
    if name == "slice":
        end = min(max(as_int(a[2]), 0), len(a[0]))
        start = min(max(as_int(a[1]), 0), end)
        return a[0][start:end]
    if name == "concat":
        return a[0] + a[1]
    if name == "chars":
        return list(a[0])
    if name == "ord":
        return ord(a[0][0])
    if name == "chr":
        n = as_int(a[0])
        if 0xD800 <= n <= 0xDFFF:
            raise ValueError("invalid Unicode code point")
        return chr(n)
    if name == "trim":
        return a[0].strip()
    if name == "split":
        return a[0].split(a[1]) if a[1] else list(a[0])
    if name == "join":
        return a[1].join(map(display_value, a[0]))
    if name == "starts_with":
        return a[0].startswith(a[1])
    if name == "ends_with":
        return a[0].endswith(a[1])
    if name == "contains":
        return a[1] in a[0]
    if name == "find":
        pos = a[0].find(a[1])
        return -1 if pos < 0 else len(a[0][:pos].encode("utf-8"))
    if name == "replace":
        return a[0].replace(a[1], a[2])
    raise ValueError(f"bootstrap interpreter does not support builtin {name}")


def get_index(obj, key):
    if isinstance(obj, dict):
        return obj.get(key_value(key))
    idx = as_int(key)
    if not 0 <= idx < len(obj):
        raise ValueError("index out of bounds")
    return obj[idx]


def set_index(obj, key, value):
    if isinstance(obj, dict):
        obj[key_value(key)] = value
        return
    idx = as_int(key)
    if not 0 <= idx < len(obj):
        raise ValueError("index out of bounds")
    obj[idx] = value


def run_program(program, argv, call_function=None):
    constants, functions, function_names, entry = program
    globals_ = {}
    stack = []
    region_marks = []
    frames = []

    def enter_frame(function_id, args):
        _, _, count, _ = functions[function_id]
        locals_ = [None] * count
        locals_[:len(args)] = args
        frames.append([function_id, 0, locals_, len(stack)])

    if "$init" in function_names:
        initial = function_names["$init"]
    else:
        initial = None
    if call_function is not None:
        if call_function not in function_names:
            raise ValueError("callable function not found: " + call_function)
        start_points = [initial, function_names[call_function]] if initial is not None else [function_names[call_function]]
    else:
        start_points = [initial, entry] if initial is not None else [entry]
    for start_index in start_points:
        enter_frame(start_index, [])
        while frames:
            current = frames[-1]
            function_id, pc, locals_, depth = current
            op, _, a, b, c, _ = functions[function_id][3][pc]
            current[1] += 1
            if op == 0:
                continue
            if op == 1:
                v = constants[b]
                stack.append(bytearray(v) if isinstance(v, bytearray) else v)
            elif op == 2:
                stack.append(locals_[a])
            elif op == 3:
                locals_[a] = stack.pop()
            elif op == 4:
                stack.append(globals_.get(constants[b]))
            elif op == 5:
                globals_[constants[b]] = stack.pop()
            elif op == 6:
                stack.pop()
            elif op == 7:
                stack.append(stack[-1])
            elif 8 <= op <= 19 and op != 13:
                y, x = stack.pop(), stack.pop()
                if op == 8:
                    if isinstance(x, str) or isinstance(y, str):
                        v = display_value(x) + display_value(y)
                    elif isinstance(x, bytearray) and isinstance(y, bytearray):
                        v = x + y
                    else:
                        v = checked_int(as_int(x) + as_int(y))
                elif op == 9:
                    v = checked_int(as_int(x) - as_int(y))
                elif op == 10:
                    v = checked_int(as_int(x) * as_int(y))
                elif op in (11, 12):
                    x, y = as_int(x), as_int(y)
                    q = abs(x) // abs(y)
                    if (x < 0) != (y < 0):
                        q = -q
                    v = checked_int(q if op == 11 else x - q * y)
                elif op == 14:
                    v = x == y
                elif op == 15:
                    v = x != y
                elif op == 16:
                    v = x < y
                elif op == 17:
                    v = x <= y
                elif op == 18:
                    v = x > y
                else:
                    v = x >= y
                stack.append(v)
            elif op == 13:
                stack.append(checked_int(-as_int(stack.pop())))
            elif op == 20:
                stack.append(not stack.pop())
            elif op == 21:
                key, obj = stack.pop(), stack.pop()
                stack.append(get_index(obj, key))
            elif op == 22:
                value, key, obj = stack.pop(), stack.pop(), stack.pop()
                set_index(obj, key, value)
                stack.append(value)
            elif op == 23:
                stack.append(len(stack.pop()))
            elif op == 24:
                current[1] = b
            elif op in (25, 26):
                if bool(stack.pop()) == (op == 26):
                    current[1] = b
            elif op == 27:
                name = constants[b]
                args = stack[-c:] if c else []
                if c:
                    del stack[-c:]
                if name in function_names:
                    enter_frame(function_names[name], args)
                else:
                    stack.append(call_builtin(name, args, argv))
            elif op == 28:
                result = stack.pop() if stack else None
                if len(stack) != depth:
                    raise ValueError("operand stack imbalance on function return")
                frames.pop()
                if frames:
                    stack.append(result)
            elif op in (29, 30):
                count = c if op == 29 else c * 2
                items = stack[-count:] if count else []
                if count:
                    del stack[-count:]
                if op == 29:
                    stack.append(items)
                else:
                    stack.append({key_value(items[i]): items[i + 1] for i in range(0, count, 2)})
            elif op in (31, 32, 33):
                stack.append(True if op == 31 else False if op == 32 else None)
            elif op == 34:
                end, start = as_int(stack.pop()), as_int(stack.pop())
                if not 0 <= end - start <= 1_000_000:
                    raise ValueError("invalid range length")
                stack.append(list(range(start, end)))
            elif op == 36:
                if stack:
                    stack.pop()
            elif op == 37:
                region_marks.append(len(stack))
            elif op == 38:
                if region_marks:
                    mark = region_marks.pop()
                    if len(stack) > mark:
                        del stack[mark:]
            elif op == 39:
                pass
            else:
                raise ValueError(f"unknown opcode {op}")


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    if len(sys.argv) < 2:
        print("usage: python runner.py <file.rubc> [-- args...]", file=sys.stderr)
        return 1
    args = sys.argv[2:]
    call_function = None
    if args[:1] == ["--call"]:
        if len(args) < 2:
            print("usage: runner.py <file.rubc> --call <function-name>", file=sys.stderr)
            return 2
        call_function = args[1]
        args = args[2:]
    if args[:1] == ["--"]:
        args = args[1:]
    try:
        run_program(read_bytecode(sys.argv[1]), args, call_function)
    except (ValueError, OSError, IndexError, KeyError, TypeError, ZeroDivisionError) as exc:
        print(f"bootstrap interpreter error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
