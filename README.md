# rulang

rulang 是一门面向 AI 时代、从零设计的系统级编程语言：语法正交、无宏、无隐式行为、默认内存安全，
带显式副作用声明（`needs { … }`），并拥有**纯 rulang 编写的自编译编译器**。

第一个公开版本：**v0.0.1**（见 [CHANGELOG.md](CHANGELOG.md)）。

## 快速开始

```bash
cargo build --release --offline           # 构建零外部依赖的编译器 ruc
./target/release/ruc new demo && cd demo  # 新建工程
../target/release/ruc run main.ru         # 运行
../target/release/ruc check main.ru       # 静态检查（诊断带错误码）
../target/release/ruc test examples std   # 运行 #[test]
../target/release/ruc build --native examples/native_bench.ru -o out.elf   # 原生 AOT
../target/release/ruc self-host           # 验证自举不动点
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
