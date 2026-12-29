# rulang 脱离 Rust 的验收标准

目标是让使用者和维护者能够用 rulang 源码构建、运行和发布完整工具链，全程无需安装 Rust、Cargo 或链接 Rust 运行库。Rust 源码可以保留为历史引导材料。

## 一、分级判定

| 等级 | 判定 | 当前状态 |
|---|---|---|
| A 字节码编译器自举 | Stage 0 构建 Stage 1，Stage 1 编译自身，连续三代产物逐字节一致 | 已通过 |
| B 独立运行与发布 | 已发布的 rulang 原生工具链能编译自身、运行程序并完成发布，不调用 Rust 工具 | 未通过 |
| C 从源码独立重建 | 使用公开的非 Rust 引导入口，从干净源码重建 B 的全部产物，并验证自举不动点 | 未通过 |

达到 B 后，日常使用与发布可以移除 Rust 依赖。达到 C 后，维护者也可以从源码重建，才可宣称整个项目不再需要 Rust。仅有 A 时仍需要宿主执行环境。

## 二、B 级验收

1. **原生编译器**。用 rulang 编写的后端能把自编译器和运行时源码编译为可独立启动的原生程序。编译过程不得委托 Rust 编译器。编译器必须覆盖自身所用的字符串、字节、列表、映射、全局量、递归和标准库调用。
2. **运行时**。原生程序具备语言规定的值语义、整数运算、字符串与容器操作、函数调用、标准输入输出、文件与其他已公布的标准库能力。任务、通道、值快照和等待行为须通过与参考 VM 的对照测试。实现可以依赖操作系统服务，发布产物不得依赖 Rust 运行时。
3. **工具链**。现有 `build`、`check`、`ir`、`run`、`run-bc`、`test`、`new`、`self-host`、`bench`、`serve`、`remote` 的公开行为均有 rulang 实现或随发行版提供的非 Rust 实现。迁移时以现有 CLI 的参数、退出码、输出和诊断为对照。
4. **目标平台**。Windows、Linux、macOS 的 x86-64 与 AArch64 六个现有目标均能生成可执行产物。每个目标验证映像格式、运行结果与重复构建一致性。跨目标产物需要对应系统上的执行证据。
5. **独立验证**。在未安装 Rust 和 Cargo 的干净环境中，使用发行版工具链从源码构建编译器与运行时。新产物再次构建自身，比较连续两代的字节码和同目标原生产物。运行全部语言、标准库、CLI 与平台测试，并保存命令、版本、产物摘要和退出码。

## 三、C 级验收

1. **引导入口**。公开固定版本的非 Rust 种子及其源码、构建说明和校验值。种子可采用汇编或其他可独立获得的非 Rust 工具链构建。记录所需工具及版本。
2. **冷启动**。清空构建目录与缓存，在无 Rust、无 Cargo、无网络下载的环境中，从种子和源码重建 B 级产物。所需引导材料必须随源码或发布包明确提供。
3. **可复现性**。相同目标和输入连续构建两次，产物逐字节一致。新编译器编译自身后再次编译自身，产物达到不动点。分别记录各目标的摘要。
4. **独立性**。审查构建脚本、发布清单与依赖列表，确认没有调用 Cargo、rustc 或链接 Rust 库。种子来源及更新流程必须可追溯。

## 四、验收证据与当前缺口

当前 `ruc self-host` 验证字节码编译器的三代不动点，并比较示例、标准库与自托管 VM 的字节码。它仍由 Rust 实现的宿主执行。

`bootstrap/seed_py/verify.py` 已提供独立的 Python 引导路径。它检查固定种子的 SHA-256，使用 Python 解释器执行 Stage 1、Stage 2，并逐字节比较 Stage 3。该验证无需 Rust 或网络，覆盖字节码自举。种子由已有 Stage 0 首次生成，后续可通过旧种子更新。

`bootstrap/vm/main.ru` 已实现协作式任务、通道和字节码执行，基础操作仍调用宿主原语。`bootstrap/native_x64/main.ru` 已能生成 Linux x86-64 ELF，支持整数、布尔值、字符串、字节容器、同类型列表与映射，以及按调用推断的单态函数。`bootstrap/aot_linux_x64/main.ru` 提供独立的 ELF 封装工具。

`bootstrap/native_x64/verify_seed.py` 使用固定 Python 种子编译原生后端与整数、文件示例，再由种子 VM 执行后端生成 ELF；通过 `--wsl-distro Debian` 可在 Windows 主机的 Debian WSL 中运行这些 ELF，并和种子 VM 输出比较。`.ruc/native_x64_seed_manifest.json` 记录了命令、版本及种子、字节码和 ELF 的 SHA-256。该验证不调用 Rust 或 C 工具链，覆盖 Linux x86-64 的后端 ELF 不动点和运行样例。脚本现已生成 Stage 1 原生 ELF，验证它重编译 Stage 1 自身得到与 Python seed 相同的 165,948 字节，并对 `examples/` 与 `std/collections.ru` 的 16 个文件逐字节差分。映射中间键删除、整数/布尔值/字符串断言，以及 UTF-8 长度/字符列表/切片、字符串查找/裁剪/分割/连接/替换（含空查找串和 Unicode）、FNV-1a（空串、ASCII 与 Unicode）、码点转换、bytes 长度/往返、毫秒/秒时钟和睡眠，以及带提示 UTF-8 标准输入与 CRLF 裁剪回归也已通过。原生时间模块的 `format_utc` 尚未实现。B 级仍未通过：动态任意值、完整标准库、任务语义、完整 CLI 与六个平台产物尚未覆盖。

`native_x64` 已将递归返回类型改为类型变量收敛，并增加有符号十进制 `int(str)` 解析、记录与 tuple 字段合并。固定 Python 种子构建后端后，后端能生成并运行自身的 ELF；第二代 ELF 与第一代逐字节一致。`verify_seed.py --wsl-distro Debian` 已把该原生自编译不动点加入验收，并记录两代摘要。`examples/native_runtime_regression.ru` 持续验证递归字符串返回、显式正号和 `i64::MIN` 解析；`examples/native_math.ru` 验证 abs/min/max/clamp/pow/gcd/sqrt，平方根样例覆盖最大 i64。`pow(2, 63)` 与 `gcd(i64::MIN, 1)` 溢出探针在 Python seed 与原生 ELF 上都以非零状态退出。整数、Unicode 文件内容、追加、存在性和目录创建删除样例均通过。该结果只覆盖 Linux x86-64 当前后端子集，完整 B/C 验收仍未通过。

`bootstrap/native_x64/ruc.py` 提供不调用 Rust 的初步 CLI：`new`、`check`、`ir`、`build`、`test`、`bench`、`serve`、`remote`、`run-bc`、Linux x86-64 `run` 和 `self-host`；`build --native` 会用 Python seed 编译 `.ru`，再用 rulang 后端输出 ELF。`test` 按 Stage 1 符号表发现 `#[test]` 并调用 Python seed runner；`examples` 与 `std` 当前各 3 项通过。`bench` 以文件大小做 LPT 负载分配，并行运行独立 seed 编译进程。`serve`/`remote` 复用 Rust daemon 的本机 TCP 文本协议，已验证 Python 与 Rust 客户端都可请求 Python 服务端编译；服务端限制源码 16 MiB、缓存 32 MiB 并按最近使用顺序淘汰。`self-host` 调用固定 seed 与 native ELF 不动点验收。数学样例已通过该包装器编译，并在 Debian WSL 成功运行。跨平台目标仍未实现，因此不能据此判定 B 级工具链通过。

新增的 `bootstrap/native_c/main.ru` 与 `runtime.h` 已覆盖动态整数、布尔值、字符串、字节、列表、映射和函数调用。`bootstrap/native_c/bootstrap.py` 使用已固定哈希的 Python 种子冷启动 C 后端与 Stage1，并验证三代 Stage1 字节码固定点、后端再编译、C 源码重生成与重复链接。当前 Windows + Debian WSL 冷启动验证通过，包含整数/Unicode、文件与目录操作、标准输入、环境变量、UTC 时间、哈希和编解码程序与 Seed 对照；产物记录在本地 `.ruc/native_c_cold23/manifest.json`。这一结果证明了单机 Linux x86-64 上的非 Rust 引导链，不是 B/C 级完整验收。

`native_c` 仍依赖外部 C11 编译器链接，未实现完整标准库、任务并发、全部 CLI 和六平台后端；本次文件对照会规范化跨平台文本行尾。Python Seed 是独立可执行入口，但其首次生成仍依赖历史 Stage 0，需继续记录来源和更新流程。

新增的 `bootstrap/native_compiler/main.ru` 将 Stage 1 前端与 Linux x86-64 后端合并为单个 rulang 程序，直接完成 `.ru -> .elf`。使用现有种子生成第一代原生编译器后，该可执行文件在不调用 Rust、Python 或 C 工具链的情况下重编译自身，两代 ELF 逐字节一致（382,074 B）。原生编译器还通过了 `examples/minimal.ru` 的编译与运行验证，并成为 `ruc self-host` 的逐字节对照样本。该结果把“自编译编译器”推进到单一原生可执行文件，但首次引导仍依赖既有种子，且只覆盖 Linux x86-64，不能据此判定 B/C 级完整验收通过。

后续主线采用固定 Python 种子加 rulang 原生后端，避免把 C runtime 作为发布工具链依赖。接下来扩充动态值、标准库与任务语义，补齐 native Stage 1 在 B 级 CLI 中缺少的命令，再为 Windows/macOS 与 AArch64 建立非 Rust 后端；最后在无 Rust、无网络的干净环境运行完整 B 级验收，并记录种子来源与更新流程。现有 `native_c` 产物保留为非 Rust 引导链证据，不作为目标发布 runtime。每项都需要实际产物与测试记录，测试未覆盖的目标保持未通过状态。







