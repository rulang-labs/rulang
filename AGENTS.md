# AGENTS.md —— rulang 的 AI 协作契约

> 本文件面向编码 Agent（Claude / Codex / WorkBuddy 等）：**写代码前先读这里**。
> rulang 是一门为 AI 时代从零设计的语言，语法正交、无宏、无隐式行为、默认安全。
> 设计依据见 `docs/设计目标.md`。

---

## 1. 三条铁律

1. **命名与文本约定**：编译器、运行时、标准库等核心源码中的函数名、变量名和类型名使用英文 ASCII；核心工具的诊断、用法、状态和生成的示例输出也使用英文。用户 `.ru` 源码仍支持 Unicode 标识符，示例默认用英文并可专门展示中文标识符。行注释 `//`、文档注释 `///` 和设计说明使用简体中文。
2. **显式声明副作用**：任何使用文件、网络、随机数、时间、环境变量、并发的函数，必须在函数体开头写 `needs { std::xxx }`。运行者可用 `--sandbox` 强制校验；未声明的能力会被拒绝。
3. **禁止隐式魔法**：没有宏、proc-macro、隐式类型转换、全局可变状态、指针运算。所有展开与副作用在源码中肉眼可见。

---

## 2. 快速上手

```bash
cd C:/code/rulang
cargo build --offline            # 编译零依赖自举编译器 ruc（约 3 秒）
./target/debug/ruc.exe new demo  # 新建工程（生成 main.ru + ru.toml）
./target/debug/ruc.exe run examples/hello.ru
./target/debug/ruc.exe check examples/hello.ru          # 仅检查中文诊断
./target/debug/ruc.exe ir examples/hello.ru --symbols   # 导出符号表
./target/debug/ruc.exe ir examples/hello.ru --json      # JSON 格式 IR，供 Agent 自省
./target/debug/ruc.exe test examples std                # 执行 #[test]
./target/debug/ruc.exe bench examples --threads 8       # LPT 并行编译基准
./target/debug/ruc.exe serve --port 7878                # 常驻编译服务
./target/debug/ruc.exe remote examples/hello.ru         # 请求常驻服务编译
./target/debug/ruc.exe build --native examples/native_bench.ru -o out.exe  # 原生 AOT（当前平台）
./target/debug/ruc.exe build --native --target linux examples/native_bench.ru -o out.elf  # 交叉生成 Linux 静态 PIE
./target/debug/ruc.exe build --native --target linux-aarch64 examples/native_bench.ru -o out_arm64.elf  # ARM64 Linux
./target/debug/ruc.exe build --native --target macos examples/native_bench.ru -o bench_macos  # 当前主机 macOS（Mach-O + ad-hoc 签名）
./target/debug/ruc.exe self-host                        # 验证自编译不动点
```

文件后缀固定为 `.ru`；字节码产物为 `.rubc`（16B 定长指令，`RUBC0001` 文件头）。
`--native` 支持 `windows`、`linux`、`macos`（当前主机架构）以及 `linux-aarch64`、`windows-aarch64`、`macos-x86_64`、`macos-aarch64` 共 6 个目标，覆盖 x86-64 与 ARM64 的 PE64 / 静态 PIE ELF64 / Mach-O；零外部工具链、零 libc、逐字节可复现、保留 ASLR（macOS 另附 ad-hoc 代码签名）；默认目标为当前主机。
适用子集：`int/bool/str/unit`、局部变量、递归与函数调用、`+ - * / %`、比较、`print/println/str/len`；
溢出/除零/栈深/字符串容量检查仍然生效。遇到 list/map/全局变量/其它内置模块时给出中文诊断并建议改用 `ruc run`（VM 模式）。

---

## 3. 语言速查（Seed 阶段）

| 项目 | 规则 |
|---|---|
| 注释 | `// 行注释`、`/* 可嵌套 /* 块 */ 注释 */`、`/// 文档注释` |
| 标识符 | ASCII 或中文字符、数字、下划线；区分大小写 |
| 类型 | `int`(i64)、`bool`、`str`(UTF-8)、`bytes`、`list`、`map`、`unit`、`any` |
| 变量 | `let x[: T] = e;` 不可重绑定；`var x[: T] = e;` 可重绑定；局部类型可省略 |
| 函数 | `fn 名(a: int, b: str) -> int { ... }`；形参与返回类型**必须**标注 |
| 顶层 | 只允许 `use` / `fn` / `let` / `var`；入口函数名为 `main()`（无参数） |
| 控制流 | `if/else if/else`、`while`、`for i in 0..n`、`for x in list`、`break`、`continue`、`return` |
| 运算符 | `+ - * / %`、`== != < <= > >=`、`&& || !`（后两者短路）、一元 `-`；`str + any` 拼接 |
| 容器 | `[1, 2, 3]`、`{"键": 值}`；下标读写 `a[i]` / `a[i] = v`；`map` 按键有序（确定性） |
| 属性 | `#[test]` 置于 `fn` 前，由 `ruc test` 执行 |
| 副作用 | 函数体内 `needs { std::io, std::fs }`（逗号分隔，分号可选） |
| 模块 | `use std::json;` 后可写 `json::parse(...)` 或全称 `std::json::parse(...)` |

### 最小可运行示例

```ru
// 中文注释示例
use std::io;
use std::json;

/// 统计列表中大于阈值的元素个数
fn count_above(xs: list, 阈值: int) -> int {
    var n = 0;
    for x in xs {
        if x > 阈值 { n = n + 1; }
    }
    return n;
}

fn main() {
    needs { std::io, std::json }
    let 数据 = json::parse("[1, 5, 9, 2]");
    println("符合条件的个数 = " + str(count_above(数据, 3)));
}
```

---

## 4. 内置标准库（零第三方依赖）

用 `use std::<模块>;` 引入，或使用短别名直接调用。

| 模块 | 常用函数 |
|---|---|
| `std::io` | `print` `println` `input` `args` `exit` |
| `std::fs` | `read_file` `write_file` `append_file` `exists` `list_dir` `mkdir` `remove` |
| `std::str` | `len` `split` `join` `trim` `contains` `find` `replace` `upper` `lower` `slice` `chars` `starts_with` `ends_with` `ord` `chr` |
| `std::bytes` | `from_str` `to_str` `push` `get` `set` `concat` `slice` |
| `std::math` | `abs` `min` `max` `pow` `sqrt` `gcd` `clamp` |
| `std::rand` | `int(lo, hi)`（左闭右开）`bytes(n)` `shuffle(list)` `pick(list)` `seed(n)` |
| `std::hash` | `fnv1a` `sha256`（均返回十六进制字符串） |
| `std::encoding` | `base64_encode` `base64_decode` `hex_encode` `hex_decode` |
| `std::json` | `parse` `stringify`（键按字典序确定输出） |
| `std::time` | `now_ms` `now_sec` `sleep_ms` `format_utc(ms)` |
| `std::env` | `get` `set` `cwd` `all` |
| `std::net` | `http_get(url)` `http_post(url, body)` `tcp_connect(host, port, payload)`（仅 http://） |
| `std::task` | `spawn(fn名, [参数...])` `join(任务号)` `wait_all()` `chan()` `send(通道, 值)` `recv(通道)`（结构化并发，退出前自动等待；通道按值快照传递，不共享可变内存） |
| `std::assert` | `eq(a, b)` `that(cond)` `fail(msg)` |
| 通用短别名 | `str()` `int()` `bool()` `type_of()` `push()` `pop()` `get()` `set()` `keys()` `has()` `del()` `assert()` `panic()` |

---

## 5. 安全与性能约束（AI 写代码必须遵守）

- **整数与下标**：所有算术带溢出检查、所有下标带边界检查、除零会报中文错误。不要依赖环绕溢出。
- **确定性**：不要用未声明的随机性；`map` 迭代有序；字符串处理按 Unicode 字符计数（`len`）。
- **最小权限**：`--sandbox` 下只有 `std::io` 与纯计算可用；需要 `std::fs`/`std::net`/`std::rand` 等必须在 `needs` 中声明并由运行者 `--allow` 授权。沙箱会传播到子任务。
- **执行步数预算（fuel）**：`ruc run --fuel N` / `ruc run-bc --fuel N` 限制单次运行最多执行 N 条指令，耗尽即中止并报中文错误（沙箱限流，防死循环与计算放大）；子任务继承同一上限。
- **资源边界**：`0..n` 展开上限 1,000,000；调用栈上限 2048 层；编译缓存软上限 32 MB。
- **面向未来 GPU/原生后端**：不要引入宏、反射、任意指针或不可控外部副作用；保持函数体自包含（函数级独立编译单元）。

---

## 6. 项目结构与自举纪律

```
ru.toml                  # 工程清单（现在固定，暂不拆 Cargo workspace）
docs/设计目标.md          # 设计目标与反向 GPU 约束
src/                     # Stage 0：零外部依赖 Rust 自举编译器
  opcode.rs / ast.rs / lexer.rs / parser.rs / sema.rs / codegen.rs / bc.rs
  value.rs / vm.rs / stdlib.rs / daemon.rs / ir_dump.rs / main.rs
  mc.rs / x64.rs / arm64.rs                                # MachineCode 抽象与 CPU 编码器
  mc.rs / x64.rs / arm64.rs                              # MachineCode 抽象与两种 CPU 指令编码
  pe.rs / elf64.rs / macho.rs / target.rs / native_rt.rs / native.rs  # 映像、ABI 与平台无关 AOT 生成
bootstrap/stage1/main.ru # Stage 1：用 rulang 自己写的编译器
std/                     # 用 rulang 编写的标准库源码层
examples/                # 中文注释示例
tests/                   # 集成测试
temp/                    # blood / rattle / gpucc 参考源码（只读，不要修改）
```

**修改编译器时的自举纪律**：
1. `src/opcode.rs` 的操作码编号与 16B 布局是 Rust 编译器与 `.ru` 自编译器的共同契约，**任何改动必须同步两边**。
2. `src/bc.rs` 的 `.rubc` 序列化顺序、常量池首次出现去重规则不可随意更改；改格式要提升 magic 版本号。
3. 每次改动后运行 `ruc self-host` 验证 `stage1.rubc == stage2.rubc == stage3.rubc`（逐字节不动点），并确认 Stage 1 与 Stage 0 对 `examples/`、`std/collections.ru` 的字节码逐字节一致；当前已达成（Stage 1 自举产物 165,948 B，指纹 `2b173bf843fc8eeb`）。Stage 1 已包含与 Stage 0 对齐的语义检查与行列诊断；词法诊断现已使用英文 ASCII；词法、语法和语义诊断正文现为英文 ASCII；部分 CLI 错误仍待迁移。Stage 1 自托管 `build` / `check` / `ir --symbols` / `ir --json` / `bench` 子命令（`build`/`check`/`ir` 输出与 Stage 0 逐字节一致），改语言语义或工具链输出时须同步 `bootstrap/stage1/main.ru`。
4. 安全基线：`--sandbox` 默认只允许纯计算与 `std::io`，副作用须同时在 `needs` 声明并由 `--allow` 授权。
5. 修改 `src/` 后运行 `cargo test --offline` 与 `ruc test examples std`；不要修改 `temp/` 下参考仓库。

---

## 7. Diagnostic convention

Compiler diagnostics use English ASCII and include source location, category, and explanation, for example `line <n>, column <n>: <category>: <message>`.
Fix the reported source issue instead of bypassing the check. Use `ruc ir --symbols` to inspect available functions and signatures.
