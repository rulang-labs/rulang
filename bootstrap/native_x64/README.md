# Linux x86-64 原生编译器

使用 rulang 编写的后端读取 RUBC0001 字节码，分析控制流和栈类型，生成位置无关的 x86-64 机器码及静态 PIE ELF。无 Rust CLI 包装器 `ruc.py` 用固定 Python seed 先把 `.ru` 编译为字节码，再调用 rulang 原生后端生成 ELF。

在仓库根目录运行以下命令。

```powershell
python bootstrap/native_x64/ruc.py new .ruc/hello
python bootstrap/native_x64/ruc.py check examples/native_math.ru
python bootstrap/native_x64/ruc.py build examples/native_math.ru -o .ruc/native_math.rubc
python bootstrap/native_x64/ruc.py run-bc .ruc/native_math.rubc
python bootstrap/native_x64/ruc.py test examples
python bootstrap/native_x64/ruc.py test std
python bootstrap/native_x64/ruc.py bench examples --threads 8
python bootstrap/native_x64/ruc.py serve --port 7878
python bootstrap/native_x64/ruc.py remote examples/native_math.ru --port 7878
python bootstrap/native_x64/ruc.py build --native examples/native_math.ru -o .ruc/native_math.elf
python bootstrap/native_x64/ruc.py self-host --wsl-distro Debian
```

`build --native` 输出 Linux x86-64 ELF；可用 `ruc.py run file.elf` 在 Linux x86-64 直接运行。Windows 主机可通过 Debian WSL 执行生成的 ELF。包装器当前提供 `new`、`build`、`check`、`ir`、`test`、`bench`、`serve`、`remote`、`run-bc`、`run`、`self-host`；`test` 由 Python seed 编译并运行每个 `#[test]` 函数。`bench` 用文件大小做 LPT 负载分配，并行执行 Python seed 编译。`serve`/`remote` 使用与 Rust daemon 相同的本机 TCP 文本协议（`PING`、`STATS`、`COMPILE <path>`、`QUIT`），由 Python seed 编译并按源码内容缓存；服务端源码限制为 16 MiB，缓存上限 32 MiB 并按最近使用顺序淘汰。已验证 Python 与 Rust 客户端都能请求 Python 服务端编译，且重复请求命中缓存。`self-host` 运行固定 seed 与 native ELF 不动点验收。

在 Linux x86-64 上为输出文件添加执行权限后即可运行。当前支持整数、布尔值、字符串、字节容器、同类型列表和字符串键的同类型映射，并对按字面量字段访问的记录推断独立字段类型。函数参数和返回类型按可达调用推断单态类型，支持递归、分支、循环、区间、整数运算、字符串拼接、比较、查找、截取与非重叠全局替换、Unicode 字符与码点转换、`str`、`type_of`（参数类型静态可知时）、`print`、`println`、`input`、`std::hash::fnv1a` 以及 `std::encoding` 的 hex/Base64 编解码。编码接受字符串 UTF-8 字节；hex/Base64 编码也接受整数和布尔值显示文本。解码返回 bytes；hex 解码接受大小写字符，Base64 解码忽略 ASCII 空白和 `=`；非法字符、hex 奇数长度及 Base64 清理后余数为 1 会以非零状态退出。`input` 支持可选提示、UTF-8 输入、EOF 和 CR/LF 行尾裁剪。时间模块目前支持 `now_ms`、`now_sec` 和可处理中断的 `sleep_ms`；`format_utc` 尚未实现。列表与映射支持别名、扩容、读写；映射支持 `has`、`del` 和按字典序返回的 `keys`。字节容器支持读写、追加、截取、合并和 UTF-8 转换。命令行参数和文件读写使用 Linux 系统调用。

在 Windows 主机上使用固定 Python 种子，通过 Debian WSL 执行生成 ELF，并对照种子解释器输出：

```powershell
python bootstrap/native_x64/verify_seed.py --wsl-distro Debian
```

该脚本不调用 Cargo、rustc 或 C 编译器；通过后将命令、版本和 SHA-256 写入 `.ruc/native_x64_seed_manifest.json`。它验证后端 ELF 的重复构建与原生自编译不动点；验证 Stage 1 原生 ELF 能重编译自身且字节码与 Python seed 一致，并对 `examples/` 与 `std/collections.ru` 的 16 个文件做完整差分；还覆盖递归字符串返回、带符号整数转换、abs/min/max/clamp/pow/gcd/sqrt、映射中间键删除与后续查找、整数/布尔值/字符串的 `std::assert::that` 和 `std::assert::eq`、UTF-8 长度/字符列表/切片、字符串查找/裁剪/分割/连接/替换（含空查找串与 Unicode）、FNV-1a（空串、ASCII 与 Unicode）、hex 编解码（空串、大小写、Unicode、奇数长度、非法字符及不忽略空白）、Base64 编解码（填充边界、Unicode、空白/等号过滤、高位字节、非法长度和字符）、码点转换和 bytes 长度/往返、毫秒/秒时钟与睡眠、带提示 UTF-8 标准输入与 CRLF 裁剪，以及文件追加/存在检查、单层目录创建和空目录删除子集，不代表完整 B 级验收。`pow(2, 63)` 与 `gcd(i64::MIN, 1)` 溢出探针已分别确认 Python seed 与原生 ELF 都以非零状态退出。

字符串使用 UTF-8 和长度前缀。动态字符串与容器由进程内 256 MiB 区域分配，生命周期与进程相同。算术溢出、除零、缺失键读取和区域耗尽时退出码为 1。目前尚无详细运行时诊断。

动态任意值、完整标准库操作和任务尚未实现。Stage 1 已通过原生后端生成 Linux x86-64 ELF；该 ELF 对自身源码再编译得到与 Python seed 完全相同的 165,948 字节，并对 `examples/` 与 `std/collections.ru` 共 16 个文件逐字节匹配。映射中间键删除、字符串全局替换与空查找串行为已加入原生回归并通过。Linux 文件能力包括读取、覆盖写入、追加、存在检查、单层目录创建、删除普通文件和删除空目录；递归目录创建与非空目录删除尚未实现。原生运行时诊断和其他平台后端仍不完整。

`cargo test --offline --test self_elf` 验证映像确定性。在 Linux x86-64 测试机上还会执行产物并比较参考 VM 输出。
