# WASM 支持准备

> 目标：`wasm32-wasi` 目标（P4-2）。本文记录现状、难点、路线，以及**现在就要做的准备**，
> 避免将来支持 WASM 时大改。

## 1. 现状：原生后端的分层

```
16B IR (bc)  ──codegen──▶  MachineCode (x64/arm64) ──▶ Image (PE/ELF/Mach-O)
                    └──────▶  TargetAbi（syscall / 启动 / fs / time / env / task）
```

- `MachineCode` 是**寄存器机器**抽象（`mov_rr`、`add_rr`、`jcc`…，约 72 个方法）。
- `TargetAbi` 是**操作系统接口**抽象（启动序言、write、exit、fs、time、env、thread…，约 25 个方法）。
- `native_rt.rs` 的运行时（约 8300 行）用 `MachineCode` 写，**与目标无关**；
  它调用 `TargetAbi` 的 `emit_*` 完成 OS 操作。
- `TargetInfo` 表（`src/native.rs`）是目标元数据的唯一来源（由 `ruc targets` 展示）。

## 2. 为什么 WASM 比"再加一个 target"难

| 点 | 现状 | WASM 的不同 |
|---|---|---|
| 指令模型 | 寄存器机器（MachineCode） | **栈机器**（无寄存器，只有 locals / 栈） |
| 指针宽度 | 64 位（`u64` 槽、8B 槽位） | **wasm32：i32 地址**（64 位是 `memory64`，未普及） |
| OS 接口 | 直接 syscall | **WASI import**（fd_write、proc_exit、args_get、environ_get、clock_time_get、random_get、path_open…） |
| 内存 | mmap / VirtualAlloc / 裸机静态区 | **线性内存**（memory.grow 扩容） |
| 加载 | ELF/PE/Mach-O | **wasm 模块**（段、LEB128、类型检查） |

## 3. 两条路线

### 路线 A（推荐）：把 `MachineCode` 实现成 wasm 编码器

把"寄存器"映射到 wasm 的 i64 locals（例如 `A0..A3/FP/SP/…` 各占一个 local），
把"内存"映射到线性内存。这样 `native_rt.rs` 8000 行运行时**基本原样复用**——
它是按 `MachineCode` 写的，新的 `WasmAsm` 一接上就得到全部运行时。

- 需要的编码器：约 72 个方法 → wasm 指令（locals 读写、i64 运算、内存读写、控制流）。
- 内存布局：`.data`（字符串常量、全局槽、arena、栈）放在线性内存里，类似裸机的静态布局。
- **指针宽度**：wasm32 的地址是 i32。可以把指针仍存为 i64（我们的槽位是 8B），
  访问内存前截断为 i32（`i32.wrap_i64`）——需要统一的"取内存地址"辅助函数，
  而不是到处假设 64 位。

### 路线 B：直接给 16B IR 写 wasm 后端

跳过 `MachineCode`，对每条 opcode 直接生成 wasm 指令。代码量可能少一点，
但 `native_rt` 要为 wasm 重写一份（字符串/容器/JSON/fs 等），长期维护两份。

## 4. 现在就要做的准备（避免后期大改）

1. **指针宽度元数据**：`TargetInfo` 增加 `pointer_bits`（现在全部 64），
   wasm 将来填 32。**现在** 把"窗口"定下来：后续所有涉及指针宽度的逻辑都读这个字段。
2. **内存与 syscall 已解耦**：确认运行时只通过 `TargetAbi.emit_*` 接触 OS
   （现状已如此，新增能力必须走 `TargetAbi`，不要在 `native_rt` 里直接发 syscall）。
3. **静态内存布局可用**：裸机目标已经有静态 arena 回退（`MAX_STR_BARE` + 线性数据段），
   wasm 直接沿用这条路径，不需要 mmap。
4. **目标矩阵先立**：`std::net` 在 wasm 上不可用（WASI 没有 socket 预定义），
   将来在 `rejected` 里写原因；`std::task` 先用无线程实现或拒绝。
5. **CI 准备**：`wasmtime` 跑 `ruc build --native --target wasm32-wasi` 的产物并比对输出
   （与其它目标的 CI job 同构）。

## 5. 分阶段

| 阶段 | 内容 | 验收 |
|---|---|---|
| WASM-0 | 设计定稿（本文）；`TargetInfo.pointer_bits` 元数据 | ✅ |
| WASM-2 | `WasmAsm` 编码器骨架 + 最小 wasm 模块（类型/函数/代码/memory 段） | ✅ 最小模块（固定 hello world，`wasm32-wasi` 目标） |
| WASM-2 | `src/wasm.rs` 直接字节码后端 + WASI imports（`fd_write`/`proc_exit`/`args_get`/`environ_get`/`clock_time_get`/`random_get` 等） | ✅ `examples/minimal.ru` 在 wasmtime 输出正确 |
| WASM-3 | std 覆盖（str/bytes/math/json/hash/encoding/time/env/fs），矩阵标注 net/task | ✅ 容器/bytes/JSON/fnv1a/sha256/hex/base64/完整 fs/time/env 与 str/math 已通 |
| WASM-4 | CI `wasm32-wasi` job（wasmtime 执行 + 输出比对） | ✅ `.github/workflows/ci.yml` 的 `wasm-wasi` job |

## 6. 现状结论

- **立即准备**：`pointer_bits` 元数据（本文档 + `src/native.rs`）已经完成；其余准备项已满足
  （syscall 走 `TargetAbi`、静态 arena 可用、目标矩阵机制就位）。
- 真正的 wasm 编码器（WASM-1）与 WASI ABI（WASM-2）是后续独立阶段的工作量（2~3 周量级）。
- 当前 WASM-2/WASM-3 基础已采用直接字节码到 wasm 的后端（`src/wasm.rs`），已导入完整 WASI 基础 ABI
  并在 `wasmtime` 上运行 `examples/minimal.ru`；容器、bytes、JSON、fnv1a/sha256、hex/base64、完整 fs/time/env
  与完整 str/math 运行时已接入，`std::net`/`std::task` 在目标矩阵中明确拒绝。
- 说明：wasm 后端的 `str::len`/`slice`/`chars`/`ord`/`chr`/`split`/`replace` 已按 UTF-8 标量语义与 VM 对齐；
  `upper`/`lower`/`trim` 目前仍按 ASCII 语义处理。wasm fs 的 `mkdir` 为单层创建、`remove` 支持单文件与空目录；
  wasm 的 `std::time::sleep_ms` 使用 `poll_oneoff`，`std::env` 维护进程内影子表（初始值来自 WASI environ），
  `std::env::cwd` 在 WASI preview1 无 getcwd 的情况下返回 `.`。
