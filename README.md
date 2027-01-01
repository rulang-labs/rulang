# rulang

rulang 是一门面向 AI 时代、从零设计的系统级编程语言：语法正交、无宏、无隐式行为、默认内存安全，
带显式副作用声明（`needs { … }`），并拥有**纯 rulang 编写的自编译编译器**。

## 安装

### 下载预编译二进制

从 [Releases](https://github.com/rulang-labs/rulang/releases) 下载对应平台的压缩包，解压后把 `ruc` 放进 PATH：

```bash
# Linux x86-64
curl -LO https://github.com/rulang-labs/rulang/releases/latest/download/ruc-linux-x86_64.tar.gz
tar -xzf ruc-linux-x86_64.tar.gz
sudo mv ruc-linux-x86_64 /usr/local/bin/ruc
ruc --version
```

Windows 下载 `ruc-windows-x86_64.zip`，macOS（Apple Silicon）下载 `ruc-macos-aarch64.tar.gz`。

### 从源码构建

需要 Rust 工具链（只用于构建 Stage 0 引导编译器）：

```bash
git clone https://github.com/rulang-labs/rulang.git
cd rulang

# debug 版（编译快，产物在 target/debug/ruc）
cargo build --offline
./target/debug/ruc --version

# release 版（优化 + lto + strip，产物在 target/release/ruc）
cargo build --release --offline
./target/release/ruc --version
```

也可以把 debug 版二进制拷进 PATH 直接用：

```bash
cp target/debug/ruc ~/.local/bin/ruc     # 或 sudo cp target/release/ruc /usr/local/bin/ruc
```

## 编译器是用什么写的

- **Stage 0（引导编译器）**：`src/`，用 **Rust** 实现，零外部依赖，负责编译 Stage 1。
- **Stage 1**：`bootstrap/stage1/main.ru`，用 **rulang 自己**写的编译器，由 Stage 0 编译成字节码。
- **纯 rulang 原生编译器**：`bootstrap/native_compiler/main.ru`（含 AArch64 后端），固定种子在
  `bootstrap/native_seed/linux-x86_64/ruc`，可以不依赖 Rust 重建自身。
- `ruc self-host` 验证 Stage 1 编译自身的三代字节码逐字节一致；`ruc self-host --native` 验证原生种子自举不动点。

## Hello World

保存为 `hello.ru`：

```ru
// hello.ru —— 第一个 rulang 程序
use std::io;          // 名字导入：让下面的 println 可以被解析

fn main() {
    needs { std::io } // 副作用声明：声明 main 会用到 std::io 能力
    println("Hello, rulang!");
}
```

> `use` 和 `needs` 是两件事：`use` 只是名字导入（从哪里找 `println`），
> `needs` 是**能力声明**（这个函数允许做哪些副作用，比如文件、网络、随机数）。
> 这样运行时可以用 `--sandbox` / `--allow` 按声明授权，编译器也能在裸机等平台
> 编译期拦掉不支持的能力。

运行：

```bash
ruc run hello.ru
# Hello, rulang!
```

## 简单使用

```ru
use std::io;

/// 计算 1 到 n 的和
fn sum_to(n: int) -> int {
    var total = 0;
    var i = 1;
    while i <= n {
        total = total + i;
        i = i + 1;
    }
    return total;
}

fn main() {
    needs { std::io }
    println("1..=10 = " + str(sum_to(10)));
}

#[test]
fn test_sum() {
    needs { std::io }
    assert(sum_to(4) == 10);
}
```

保存为 `sum.ru` 后：

```bash
ruc run sum.ru                    # 直接运行（不留下文件）：1..=10 = 55
ruc check sum.ru                  # 静态检查（诊断带错误码，可加 --json）
ruc test sum.ru                   # 运行 #[test]

# 生成字节码：-o 可省略，默认写到 sum.rubc
ruc build sum.ru -o sum.rubc
ruc run-bc sum.rubc               # 也可以直接跑字节码文件

# 原生 AOT 可执行文件（零外部工具链，默认写到 sum.out / sum.exe）
ruc build --native sum.ru -o sum
chmod +x sum
./sum
```

> 说明：`ruc build` 是**生成产物**的命令（字节码或原生可执行文件，用 `-o` 指定输出路径）；
> `ruc run` 只在内存里编译并执行，不会写出文件。`--native` 默认扩展名随目标平台变化：
> Linux/macOS 为 `.out`，Windows 为 `.exe`，裸机为 `.elf`，wasm 为 `.wasm`。

一条命令跑示例与自举检查：

```bash
ruc new demo && cd demo           # 新建工程（main.ru + ru.toml）
ruc test examples std             # 跑仓库自带的 #[test]
ruc bench examples --threads 8    # 并行编译基准
ruc self-host                     # 验证自举不动点
```

## 特性一瞥

- 类型：`int` `bool` `str` `bytes` `list` `map` `any` `option` `result` + 定长数组 `[T; N]`
- 控制流：`if/else`、`while`、`for … in …`、`break/continue`；无宏、无隐式转换
- 内存模型：区域栈 + drop、move/借用检查、显式 `clone()`
- 标准库：io / fs / str / bytes / math / rand / hash / sha256 / encoding / json / time / env / net / task / atomic
- 原生后端（零外部工具链，逐字节可复现）：Linux / Windows / macOS × x86-64 / AArch64，
  以及 `wasm32-wasi`、裸机 `aarch64-unknown-none`（GICv2 定时器中断、页表与 MMU、抢占式任务调度）
- 自举：Rust 写的 Stage 0 + rulang 写的 Stage 1，`ruc self-host` 验证 stage1 == stage2 == stage3，
  原生种子 `bootstrap/native_seed/linux-x86_64/ruc` 支持不依赖 Rust 的自编译
- AI 可学习性：`ruc spec --json`、`ruc check --json`（稳定错误码）、`ruc doc`、`SKILL.md`、`docs/cheatsheet.md`

## 文档

- [docs/设计目标.md](docs/设计目标.md) 设计目标
- [docs/cheatsheet.md](docs/cheatsheet.md) 一页速查表
- [docs/开发TODO.md](docs/开发TODO.md) 任务清单与进度
- [docs/系统语言与内存模型.md](docs/系统语言与内存模型.md) 内存模型
- [docs/嵌入式支持.md](docs/嵌入式支持.md) / [docs/操作系统路线.md](docs/操作系统路线.md) 嵌入式与自研 OS
- [docs/何时可以移除Rust.md](docs/何时可以移除Rust.md) 脱离 Rust 的验收标准

## 仓库结构

```
src/                     Stage 0：Rust 写的自举编译器（零依赖）
bootstrap/stage1/        Stage 1：用 rulang 写的编译器
bootstrap/native_compiler/ 纯 rulang 的原生编译器（含 AArch64 后端）
bootstrap/native_seed/   固定原生种子
std/                     rulang 写的标准库源码层（含 std/kernel/*）
examples/                示例（中文注释）
docs/                    设计与路线文档
tests/                   集成测试
```

## 许可证

MIT
