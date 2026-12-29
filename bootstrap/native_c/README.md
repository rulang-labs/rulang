# native_c 非 Rust 冷启动

该目录提供一个由 rulang Stage1 编写的 C 源码生成器，以及配套的 C11 动态值运行时。Python 种子只负责读取已提交的 `stage1.rubc` 并执行 Seed 编译器；随后所有编译器和后端的构建均由 rulang 程序完成。

## 冷启动验证

要求 Python 3.10+ 和可用的 C11 编译器。Linux/macOS 可以运行：

```sh
python3 bootstrap/native_c/bootstrap.py --cc cc --out .ruc/native_c_cold
```

Windows 主机可通过 WSL 使用 Linux C 编译器：

```powershell
python bootstrap/native_c/bootstrap.py --wsl-distro Debian --out .ruc/native_c_cold
```

输出目录必须为空。脚本验证种子 SHA-256、Stage1 与 C 后端的字节码再编译、生成 C 源码再生成、链接产物重复性，并对最小程序、整数/字符串、文件与目录操作、标准输入、环境变量、UTC 时间、哈希与编解码程序进行原生运行及 Python Seed 对照。Windows 与 Linux 文本输出行尾（含 Python 在 Windows 上可能产生的重复回车）会规范化后比较；文本文件行尾也会规范化后比较。

种子文件 `../seed_py/stage1.rubc` 当前 SHA-256 为 `d455e393aedba7691ccd40b93324c743c8a1774117c230e0aad6d76d080f4ecc`。Seed 自身只依赖 Python 标准库。冷启动主验证不调用 Rust/Cargo。

## 当前边界

此后端使用 C11 编译器作为链接工具，当前 runtime 还没有完整实现标准库、任务并发和全部 CLI，也没有覆盖所有六个目标平台。它证明了 Python Seed 到 rulang 编写的编译器/后端的非 Rust 引导路径，不代表“可移除 Rust”的全部验收门槛已经通过。

### 安全边界

`native_c` 是历史引导路径与对照实现，不是目标发布运行时。发布工具链应使用 rulang 编写的 `native_x64` 与 `native_compiler`，因为 C runtime 仍属于需要信任的 C 代码：

- C 内存安全不能由编译器保证；当前 `runtime.h` 虽有边界、溢出、除零和栈检查，仍需 ASan/UBSan、差分测试和模糊测试才能提高可信度。
- `bootstrap.py` 仅使用 Python 种子与 C 编译器，不调用 Cargo 或 rustc；Rust 只作为可选的 Stage 0 开发/验证工具，不是 `native_c` 运行时依赖。
- 只有在单机 Linux x86-64 的引导证据需要时保留它；不应把它作为最终用户必须安装的组件。








