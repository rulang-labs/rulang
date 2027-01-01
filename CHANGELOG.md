# Changelog

## v0.0.1（首个公开版本）

### 编译器与自举
- Stage 0（Rust，零外部依赖）与 Stage 1（rulang 自写）编译器；`ruc self-host` 验证
  `stage1 == stage2 == stage3` 逐字节不动点，并与 Stage 0 对 examples / std 字节码一致。
- 纯 rulang 原生编译器 `bootstrap/native_compiler`（Linux x86-64 完整后端）与固定原生种子
  `bootstrap/native_seed/linux-x86_64/ruc`：无需 cargo/rustc 即可重建自身（`ruc self-host --native`）。
- 新增 `native_compiler --target linux-aarch64` AArch64 后端（整数运算、局部变量、
  分支循环、函数调用与递归、字符串拼接、`str()`、`len()`）。

### 语言与运行时
- 内存模型：区域栈 + `OP_DROP`、move / 借用检查、逃逸分析、返回值槽、`clone()`。
- 标准库：`std::io/fs/str/bytes/math/rand/hash/encoding/json/time/env/net/task/atomic`，
  安全随机数（`getrandom`/`getentropy`/`BCryptGenRandom`，裸机编译期报错）。
- 真 OS 线程任务（`clone` + 每线程私有栈/堆 + 自旋锁通道）、`?` 错误传播、Option/Result。
- FFI：`extern "C"`、`unsafe`、`*T`、`needs { ffi "lib" }`、GOT/PLT 动态链接、静态 `.a` 归档、
  C 头文件 bindgen、C 内存 owned/borrowed 规则。

### 目标平台
- 原生 AOT：Linux / Windows / macOS × x86-64 / AArch64（零外部工具链、逐字节可复现）。
- `wasm32-wasi` 后端（容器 / JSON / hash / encoding / fs / 字符串 / 数学 / 时间 / 环境）。
- 裸机 `aarch64-unknown-none`：UART、异常向量表与 `#[interrupt]`、GICv2 + EL1 物理定时器、
  每核栈、抢占式任务调度、三级页表与 MMU、QEMU 回归与 `ruc build --tests` 裸机测试框架。

### 工具链与生态
- CLI：`run / build / check / ir / test / bench / new / serve / remote / self-host / targets /
  spec / explain / doc / manifest / fetch / publish / yank / keygen / tree / why / add / remove /
  update / vendor / bindgen`。
- 包管理：`ru.toml` / `ru.lock`、registry / git / path 依赖、镜像替换、内容寻址缓存、
  ed25519 签名发布。
- AI 可学习性：`ruc spec --json`、`ruc check --json`（稳定错误码 + help/fix）、`ruc doc`、
  `SKILL.md`、`docs/cheatsheet.md`、agent 基准。
- 嵌入式/内核源码层：`std/bsp/pl011.ru`（PL011 UART 驱动）、`std/kernel/alloc.ru`（物理帧
  位图分配器 + bump 堆）、`std/kernel/slab.ru`、`std/kernel/mmu.ru`（三级页表）、
  `std/kernel/sched.ru`（协作式调度器）。
