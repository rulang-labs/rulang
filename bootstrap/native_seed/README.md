# rulang 原生引导种子

`linux-x86_64/ruc` 是固定的 Linux x86-64 原生编译器种子，完全由 rulang 编写的 `bootstrap/native_compiler/main.ru` 生成。它不依赖 Rust、Python 或 C 工具链即可运行。

## 自举验证

在 Linux x86-64 或 WSL 中：

```sh
chmod +x bootstrap/native_seed/linux-x86_64/ruc
bootstrap/native_seed/linux-x86_64/ruc build bootstrap/native_compiler/main.ru -o .ruc/ruc_from_seed
cmp bootstrap/native_seed/linux-x86_64/ruc .ruc/ruc_from_seed
```

`cmp` 通过表示种子能够从源码重建自身，且两代原生 ELF 逐字节一致。

## 校验

更新种子时同时更新 `linux-x86_64/SHA256SUMS`，并在无 Rust、无 Python 的 Linux x86-64 环境中重新执行上述验证。该种子目前只覆盖 Linux x86-64；其他平台需要各自提供固定种子。
