# Python 字节码引导种子

此目录提供独立的 Python 字节码解释器和固定版本的 Stage 1 字节码种子。只需 Python 3.10 或更新版本的标准库，即可从 `bootstrap/stage1/main.ru` 重建编译器字节码并验证不动点。解释器实现 Stage 1 自举所需的指令与内置函数，尚未实现完整标准库或任务调度。

在仓库根目录运行以下命令。

```sh
python bootstrap/seed_py/verify.py
python bootstrap/seed_py/runner.py bootstrap/seed_py/stage1.rubc -- build examples/minimal.ru -o minimal.rubc
python bootstrap/seed_py/runner.py minimal.rubc
```

验证脚本先检查 `stage1.sha256`，再用种子编译 Stage 1 源码两次，逐字节比较三代产物；随后验证 `check`、`ir --symbols`、`ir --json`，并运行新编译器生成的最小示例。Python runner 同时提供纯整数 `std::math::abs/min/max/clamp`，供原生后端数学样例作无 Rust 对照。整个过程无需 Rust、Cargo 或网络。首次提交的种子由仓库的 Stage 0 生成，源文件为 `bootstrap/stage1/main.ru`，大小为 165927 字节。

修改 Stage 1 源码后，用旧种子编译新源码到候选文件，运行候选文件再次编译新源码，确认两份候选产物一致后更新种子与 SHA-256。若新源码需要旧编译器不支持的语法，须先保留一个可由旧种子编译的过渡版本。

此路径验证字节码自举。独立原生工具链、完整运行时和六平台发布仍需通过 [脱离 Rust 验收标准](../../docs/何时可以移除Rust.md) 中的 B、C 级检查。
