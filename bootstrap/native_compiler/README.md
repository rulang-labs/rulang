# rulang 单片原生编译器

此目录提供完全由 rulang 编写的原生编译器：前端来自 `bootstrap/stage1/main.ru`，Linux x86-64 后端来自 `bootstrap/native_x64/main.ru`，合并为单个可执行程序，直接完成：

```text
<input.ru> -> 16B 字节码（进程内） -> Linux x86-64 静态 PIE ELF
```

生成的原生可执行文件不依赖 Rust、Python 或 C 工具链即可运行和编译自身。

## 首次引导

第一次生成原生编译器需要已有的引导种子。以下命令使用现有 Stage 1 编译器（可由 Python 种子或 `ruc` 提供）把本目录源码编译为字节码，再由 rulang 编写的 `native_x64` 后端生成 ELF：

```sh
ruc build bootstrap/native_compiler/main.ru -o .ruc/native_compiler.rubc
ruc build bootstrap/native_x64/main.ru -o .ruc/native_x64.rubc
ruc run-bc .ruc/native_x64.rubc -- .ruc/native_compiler.rubc .ruc/native_compiler.elf
chmod +x .ruc/native_compiler.elf
```

也可以使用 `bootstrap/native_x64/ruc.py` 的无 Rust 引导链完成同样的首次生成。

## 使用

```sh
.ruc/native_compiler.elf check examples/minimal.ru
.ruc/native_compiler.elf build examples/minimal.ru -o minimal.elf
./minimal.elf
```

## 原生自编译不动点

```sh
.ruc/native_compiler.elf build bootstrap/native_compiler/main.ru -o .ruc/native_compiler_self.elf
cmp .ruc/native_compiler.elf .ruc/native_compiler_self.elf
```

比较通过表示原生编译器已经能够独立重编译自身，两代 ELF 逐字节一致。

## 当前边界

- 目标平台目前是 Linux x86-64。
- 首次构建仍需要一个已有的 rulang 引导种子；之后的编译器运行与自举不再需要 Rust 或 Python。
- 运行时动态内存区上限为 256 MiB，足以完成当前规模的单片自编译。
