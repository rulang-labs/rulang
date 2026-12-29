# 脱离 Rust 验收 TODO

按 [脱离 Rust 的验收标准](何时可以移除Rust.md) 跟踪。勾选表示该验收条目已有完整证据；局部实现、单平台样例和未对照参考 VM 的功能只记在进度说明，不算整项完成。

## A 级：字节码编译器自举

- [x] Stage 0 构建 Stage 1，Stage 1 连续编译自身，三代字节码逐字节一致。

## B 级：独立运行与发布

- [ ] **原生编译器**：覆盖自编译器和运行时源码使用的字符串、字节、列表、映射、全局量、递归和标准库调用；编译过程不调用 Rust。
  - 进度：Linux x86-64 后端已生成可执行 ELF，Stage1 自编译产物与 Python seed 字节码一致；当前能力仍是子集。
- [ ] **运行时**：实现语言规定的值语义、整数、字符串、容器、调用、标准输入输出、文件及已公布标准库；任务、通道、值快照和等待行为与参考 VM 对照；发行产物无 Rust runtime 依赖。
  - 已覆盖的 native_x64 样例和对应差分以 `bootstrap/native_x64/README.md` 为准；完整标准库和任务语义未完成。
- [ ] **工具链**：`build`、`check`、`ir`、`run`、`run-bc`、`test`、`new`、`self-host`、`bench`、`serve`、`remote` 均有 rulang 或随发行版提供的非 Rust 实现；逐项对照 CLI 参数、退出码、输出和诊断。
  - 进度：Python seed CLI 已提供初步入口；完整行为对照和纯发行实现未完成。
- [ ] **六个平台**：Windows/Linux/macOS 的 x86-64/AArch64 均生成可执行产物；逐目标验证映像、运行结果和重复构建，并提供目标系统执行证据。
  - 进度：当前只验证 Linux x86-64。
- [ ] **独立验证**：在未安装 Rust/Cargo 的干净环境中，用发行版工具链从源码构建编译器和运行时；再构建自身并检查字节码、原生产物不动点；运行全部语言、标准库、CLI 和平台测试，保存命令、版本、摘要和退出码。
  - 进度：Linux x86-64 固定 Python seed 验证记录在 `.ruc/native_x64_seed_manifest.json`；尚非完整 B 级环境与覆盖面。

## C 级：从源码独立重建

- [ ] **固定非 Rust 种子**：公开种子版本、源码、构建说明和校验值，记录所需工具与版本；追溯种子来源和更新过程。
  - 进度：`bootstrap/seed_py/` 有固定哈希种子与验证脚本；历史来源及可追溯更新流程仍需补齐。
- [ ] **冷启动**：清空构建目录与缓存，在无 Rust、Cargo、网络下载的环境中从种子和源码重建全部 B 级产物；引导材料随源码或发行包提供。
  - 进度：Linux x86-64 已由纯 rulang 编写的 native_x64/native_compiler 提供冷启动与自编译证据；历史 C 引导路径已移除，避免引入 C 内存安全风险。B 级仍未通过。
- [ ] **可复现性**：同目标同输入连续构建逐字节一致；新编译器连续自编译达到不动点；为每个目标记录摘要。
  - 进度：Linux x86-64 native_x64 后端和 Stage1 有不动点证据；其余目标未完成。
- [ ] **独立性审查**：审查构建脚本、发布清单和依赖，确认不调用 Cargo/rustc、不链接 Rust 库；记录可审计证据。
  - 进度：已有 Linux x86-64 seed verifier 不调用 Rust/C 编译器；完整仓库构建与发布链审计未完成。

## 最近进展

- [ ] 核心源码英文 ASCII 标识符与英文诊断/CLI 输出迁移；中文注释、说明文档保留，用户 `.ru` 代码允许中文标识符。已迁移 `std/collections.ru`、bootstrap 后端顶层函数名、Python seed runner 标识符，以及 Rust/Python CLI 的主要用法和状态输出。Stage 0/Stage 1 词法、语法和语义诊断正文及 IR token 类型名现为英文 ASCII；native_x64/VM/seed 剩余 locals 和部分 CLI 错误输出仍待迁移。

- [x] `native_x64` 的 `std::encoding::hex_encode`：空串、Unicode、整数和布尔值已加入 Python seed 与 ELF 差分验证。
- [x] `native_x64` 的 `std::encoding::hex_decode`：空串、大小写输入、UTF-8 往返、奇数长度和非法字符非零退出均已对照 Python seed 验证。
- [x] `native_x64` 的 `std::encoding::base64_encode/decode`：填充边界、Unicode、空白与等号过滤、高位字节和非法输入已对照 seed/ELF 验证；Python seed 的规则已与 Rust VM 对齐。
- [x] Stage 1 英文状态输出和 `examples/minimal.ru` 英文结果输出已同步 Stage 0；固定 Python seed 已重建为 165,948 B，三代不动点验证通过。
- [x] Stage 0/Stage 1 词法、语法和语义诊断正文，及错误类别和 IR token 类型名改为英文 ASCII；Stage 1 自举固定点 SHA-256 为 `2b173bf843fc8eeb00982f14074397d4a509640b372b77e13f8a45ef78edab6c`。
- [x] 核心命名与 CLI 输出批次通过 `cargo test --offline`、`ruc test examples std`、`bootstrap/seed_py/verify.py` 和 `bootstrap/native_x64/verify_seed.py --wsl-distro Debian`。

## 后续工作顺序

1. 扩展现有 native_x64 回归，覆盖每项已实现能力的边界条件和错误诊断。
2. 按 native_x64 覆盖清单继续实现已公布标准库，并逐项加入参考 VM 差分。
3. 补齐动态值、全局量和任务语义，确保 Stage1/运行时源码完整可编译。
4. 完成纯非 Rust CLI、六平台后端和干净环境验收，再逐项勾选 B/C 条目。

## 参考资料

- `tmp/study/`：用户放置的 study 资料，仅作只读参考；不得修改。
- `temp/`：仓库已有参考源码目录，按仓库协作约定只读，不得修改。
