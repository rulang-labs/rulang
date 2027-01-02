# rulang 开发 TODO（可直接领取的任务清单）

> 与 `docs/路线图.md` 配套。按 P0 → P1 → P2 … 顺序执行；每条任务尽量独立、可验收。
> 需要更细的功能拆分（做法 / 涉及文件 / 规模）见 `docs/开发任务分解.md`。
> 完成后勾选并注明验证命令/结果。改 `src/` 后固定跑：
> `cargo build --offline && cargo test --offline && ./target/debug/ruc test examples std`。

---

## 当前优先级总览（2027-01-02 重排 · 第二轮）

> 已完成：P0–P3、P4-2/4-3、P5、P6（含 P6-4~P6-9 闭源库全链路）、P7、P9-2/9-6/9-7、标准库缺口 P0/P1/P2 大部分、
> GUI 技术储备 G-1/G-2/G-3、编辑器集成 P12-1/P12-2。
> 近期新增：`use ... as` 别名、G-3 指针内建 + `*p`（VM/原生/自举）、G-2 Win64 栈传参、G-1 多库导入、
> `io::flush` / `io::read_exact`、AArch64 `emit_read_stdin` 修复。
> 排序原则：「先把 rulang 编译器独立（去 Rust）→ 语言能力 / 工程化 → 平台可靠性 → 生态」。

### 第一档：去 Rust 主线（P10）

1. **P10-2** 新语义对齐：`.rui` 闭源依赖、接口 ABI 哈希、ed25519 在 rulang 编译器里重做
2. **P10-3** 六平台原生种子（windows/macos/linux × x86_64/aarch64）
3. **P10-4** 测试搬移 + rulang-only CI job（无 cargo/rustc）
4. **P10-5** 引导链收敛（Python seed 与原生种子二选一）
5. **P10-6** Stage 0 退休（`src/*.rs` 归档/删除）

### 第二档：语言能力与工程化（用户可见收益最大）

1. ✅ **P9-9 函数值 / 闭包**（已完成 2027-01-02，见 P9 节：VM + native 都支持，fn 签名静态检查也有）
2. ✅ **P9-1 构建缓存 `target/`**（已完成 2027-01-02；LRU 上限待做）
3. 🟡 **P9-3 标准库源码拆分到 `std/`**（机制已完成：`use std::<name>` 按需合并 `std/<name>.ru`；内建源码化待做）
4. ~~P12 剩余~~（LSP / MCP 属其他项目内容，暂时搁置；已完成的 P12-1/2/3 保留）
5. **P5 剩余** HTTPS/TLS 拉包与 HTTP 包内容下载
6. **P11 语言对比借鉴**（P11-1 增量缓存、P11-3 轻量契约、P11-7 受限泛型、P11-8 daemon 升级等）

### 第三档：平台可靠性（近期 CI / 实测暴露的坑）

1. **原生 extern/指针在 macOS arm64（SIGBUS）与 Windows x64（0xC0000005）崩溃**（G-3 遗留）
2. **native `option/result` 的 `str()` 输出**与 VM 表示不一致
3. **native_compiler 展开多个较大 mod 报 `runtime error: invalid argument`**
4. **GUI 技术储备剩余**：G-4 结构体布局、G-5 函数指针、G-6 UTF-16、G-7 Windows/macOS 静态库
5. **P4-1 其余五平台后端 + 固定种子**；P4-4 收尾 → P4-5（Cortex-M / RISC-V）

### 第四档：生态与文档（P6 剩余）

1. **P6-1** 官方包第一梯队：TLS + 增强 HTTP（SQLite 等 C 依赖类靠后）
2. **P6-2** 文档站（已上 `rulanglabs.com`）与发布验签流程
3. **P6-3** 3 个真实应用发布验收

### 第五档：长线

1. **P1-2 剩余**：arena 之外的长期回收策略
2. **K4 / K5**：内核对象与文件系统 → 用户态与 syscall
3. **P9-4** 可选 LLVM 后端（开发期优化工具）
4. **P8** GPU（远期）

---

## P0 一致性加固

- [x] **P0-1 原生 Stage 1 字节码对齐**
  - 根因：`src/native.rs` 的 `OP_MAKE_LIST` 对空列表/同质列表字面量返回静态共享表项 `list_ids`，导致同一字面量每次求值共享同一列表（`scan_needs` 返回的 `[]` 被多次调用累积），进而常量池顺序错乱。
  - 修复：`OP_MAKE_LIST` 每次求值调用 `StrNew(SP, 0)` 新建独立列表并按元素 `list_push`；动态列表维持 `json_convert` + `json_make`。
  - 回归：`tests/integration.rs` 新增 `原生列表字面量每次求值独立`、`原生Stage1字节码与Stage0一致`（examples/hello.ru、std/collections.ru、bootstrap/stage1/main.ru）。
  - 验证：`cargo test --offline`、`ruc test examples std` 全绿；原生 Stage 1 编译上述文件与 Stage 0 逐字节一致。

- [x] **P0-2 运行时 id 越界检查**
  - 范围：`str_ptrs_off`、`str_lens_off`、`str_caps_off`、函数表、通道/任务表的所有查表点。
  - 完成：`src/native_rt.rs` 新增 `guard_id`（`id >= count → panic_invalid`），对所有接收 id 的运行时 helper 入口插入 88 处守卫（字符串/字节/列表/映射/json/编码/fs/env 等）。
  - 说明：合法 `.ru` 源码无法产生越界 id，守卫是纵深防御；由 P0-3 拒绝非法 `.rubc`。
  - 验收：全量测试无回归。

- [x] **P0-3 `.rubc` 加载器校验**
  - 完成：`src/bc.rs` 新增 `Bytecode::validate()` 并在 `decode` 中调用：操作码 `<= OP_MAX`、常量索引、全局名常量、跳转目标 ≤ code_len、局部槽位 `< local_count`、CALL 目标常量与参数上限、容器字面量大小上限、效果元数据、entry 索引、尾随字节、数量上限。
  - 测试：`字节码加载器拒绝非法输入`（magic/尾字节/操作码/常量索引/局部槽位/跳转/entry/随机字节 fuzz）。

- [x] **P0-4 差分 fuzz**
  - 完成：`tests/integration.rs` 的 `随机程序差分VM与原生`，固定种子生成 16 个程序（含函数/循环/条件/列表/映射/字符串），VM 与原生比较 stdout 与退出码。
  - CI 的 `cargo test --offline` 自动执行。

- [x] **P0-5 指令编码器对照**
  - 完成：`tests/integration.rs` 的 `x64指令编码与objdump对照`：读取 ELF 可执行段，`objdump -D -b binary -m i386:x86-64` 反汇编，断言无 `(bad)` 且指令数 > 50；无 objdump 时跳过。

---

## P1 内存模型一步到位（核心）

- [x] **P1-0 规范定稿**：`docs/系统语言与内存模型.md`。
- [x] **P1-1 IR 预留**：`src/opcode.rs` 新增 `OP_DROP=36`、`OP_REGION_ENTER=37`、`OP_REGION_EXIT=38`；`bootstrap/stage1/main.ru` 同步；更新 `OP_MAX` 与名称表、文档。
- [ ] **P1-2 VM 区域栈 + drop**：VM 值改为所有权语义（去掉 `Rc<RefCell>` 共享别名）；块/循环/函数调用压 mark，退出回滚；`OP_DROP` 递归释放容器。
  - 已完成：`region_stack` + `REGION_ENTER/EXIT` + `OP_DROP` 基础（`src/vm.rs`，单测 `p1_region_tests`）。
  - 已完成：语义层所有权（move/`clone()`）与 `?` 的移动。
  - 已完成：`Value::Str` 由 `Rc<String>` 改为拥有型 `String`（不可变字符串无需共享别名）。
  - 已完成（部分）：新增 `src/arena.rs`（线程本地 arena，含 `mark`/`rollback`），`Value::Bytes` 改为 arena 句柄 `u32`（`alloc_bytes`/`with_bytes`/`with_bytes_mut`），VM 与 stdlib 的 bytes 读写改走 arena；单测 `bytes_alloc_and_rollback`。
  - 已完成（部分）：`Value::List`/`Value::Map` 也改为 arena 句柄 `u32`（`alloc_list`/`with_list(_mut)`、`alloc_map`/`with_map(_mut)`），`Value` 不再含 `Rc<RefCell<...>>`；VM 区域栈用 `arena::mark`/`rollback` 真正回收槽位，`OP_PROMOTE` 推进当前 mark；单测 `list_map_alloc_and_rollback`、`drop_releases_nested_containers_recursively` 改为 arena 语义。
  - 待做：区域化之外的垃圾回收策略（当前 arena 只随区域回滚回收）。
- [x] **P1-3 原生区域栈**：`native_rt` 的 arena 改为区域栈（`mark/restore`，`OFF_COUNT` 同步回滚）；`OP_REGION_ENTER/EXIT/DROP` 发射机器码。
  - 已完成：`OFF_REGION_SP` + `region_used/region_count` 数组 + `rt_region_enter/exit`；`OP_REGION_*` 机器码；`OP_DROP` 语义（arena 回滚）；单测 `native::p1_region_tests`。
  - 已完成：codegen 与 Stage 1 同步对自包含循环体发射 REGION_ENTER/EXIT（P1-4c）。
- [x] **P1-4 逃逸分析 / 返回值槽**：返回值由调用者提供槽位；赋给外层变量/外层容器时提升到目标区域，无法证明则诊断“不能逃逸”。
  - 已完成：保守逃逸分析 v0（`body_isolated`）→ 循环体区域化。
  - 已完成：原生后端调用者预留返回值槽（调用 str/bytes 返回函数前 `region_enter`，被调方 `promote_str` 复制到 mark）= P1-4a；测试 `原生返回值槽与逃逸循环体`。
  - 已完成 P1-4d：循环体内对**局部容器**的 push/pop/set/del 不再阻止区域化（`body_isolated` 收集循环体声明的变量；Stage 0 与 Stage 1 同步）。测试 `循环体内局部容器不阻止区域化`。
  - 已完成 P1-4e：`push(外层容器, 字面量/变量)` 不产生新堆对象时放行区域化（codegen `is_outer_push_scalar`；Stage 1 token 级同步）。测试 `外层容器push标量仍区域化`。
  - 已完成 P1-4f：外层容器写入新分配对象的逃逸提升——新增 `OP_PROMOTE`（39），codegen 对 `push(外层, [..] | {..} | "str")` 在调用前发射；VM 中为 no-op，原生后端调用 `rt_promote`（复制到 arena 尾部并推进当前区域 mark）；`rt_list_push` 扩容对区域外容器（`id < region_count[mark]`）推进 mark 以保留扩容结果。Stage 1 同步（`call_needs_promote` + token 级 body_isolated），种子已重建（SHA-256 `c0e79f23…`）。测试 `外层容器push新对象逃逸提升`、`外层容器新对象提升原生可运行`。
- [x] **P1-5 所有权检查器（基础）**：move 后使用报错（`sema.rs`）、显式 `clone()` 内建、`task::send` 移动；新增测试 `所有权移动检查与显式克隆`。
  - 已完成 P1-5b/5c：新增 `&`/`&mut` 借用表达式与局部借用检查（借用期间禁止 move、共享/可变借用冲突、借用不得逃逸）；Stage 0 与 Stage 1 同步在块结束和 `return` 前对容器局部量插入 `LOAD; DROP`。测试 `借用检查与借用逃逸`、`作用域结束插入容器drop`。
- [x] **P1-6 内存回归测试**：循环分配有界、容器递归 drop、返回值不泄漏、长跑 `ruc serve` 内存不增长。
  - 已完成：`循环体区域化与逃逸分析`（断言生成 REGION_ENTER/EXIT）。
  - 已完成：`std::testing::arena_used()` 内省（原生返回 arena 已用字节数；VM 返回 arena 近似占用量 via `arena::used_bytes`，测试 `vm的arena占用可自省`）+ 测试 `循环内存有界测量`（区域化循环 delta=0，外层累积对照组 delta>0）。
  - 已完成：长跑 `ruc serve` 内存不增长——内存 VFS 改为带上限的 LRU（64 条目 / 4 MiB，按最久未使用淘汰），单测 `vfs_entries_are_bounded` / `vfs_bytes_are_bounded` / `vfs_reload_same_file_is_a_hit`。
  - 已完成：容器递归 drop——VM 单测 `drop_releases_nested_containers_recursively`（嵌套 list/map 丢弃外层后内层引用计数归零）。
  - 已完成：返回值不泄漏——集成测试 `返回值不泄漏`（被调函数 80 字节临时串在返回后回收，arena 只留 4 字节结果）。
- [x] **P1-7 去掉占位实现**：删除只增不减 arena 语义（保留 mmap 区域），更新文档与测试。
  - 已完成：原生运行时 arena 已由区域栈替代（`OFF_REGION_SP` + mark/restore，`used`/`count` 同步回滚）；`docs/系统语言与内存模型.md` 与 `docs/路线图.md` 中「只增不减 arena」的过时描述已更新；回归测试 `循环内存有界测量` 断言区域化循环 delta=0。

---

## P2 FFI 与系统模式

- [x] **P2-1 语法**：`extern "C" { ... }`、`unsafe { ... }` 调用点、`*T` 指针类型、`null_ptr`、`#[repr(C)]`；解析器/词法/诊断。
  - 已完成：`extern "C" { fn name(params) -> ret; }` 顶层声明（解析 + sema 登记，非 C ABI 报错）、`unsafe { ... }` 语句块（解析 + sema 作用域 + codegen 与普通块一致）、`*T` 指针类型名（sema `known_type_name` 支持）、`#[repr(C)]` 属性放行；测试 `ffi语法解析`。
  - 已完成：`null_ptr()` 内建（VM/原生均返回 0，可赋给 `*T`）；原生后端 extern 调用代码生成：Linux x86-64 通过 GOT 槽间接调用 + 动态链接（PT_PHDR/PT_INTERP/PT_DYNAMIC、.dynstr/.dynsym/SysV hash/.rela.plt、R_X86_64_JUMP_SLOT），测试 `原生extern调用`（调 libc `abs`）。
  - 已完成：`str` 参数经 `rt_cstr`（arena 内复制并补 `\0`）转成 C 串指针再按 ABI 传参；测试 `extern字符串参数经cstr转换`（`strlen("hello")` → 5）。
  - 已完成：Windows PE 导入表与 macOS Mach-O dyld bind 已覆盖（见 P2-3/P2-4）。
  - 限制：AArch64 extern 仍未支持（见 P2-3）；`*T` 指针参数按整数直接传递。
- [x] **P2-2 能力与授权**：`needs { ffi "lib" }`；`--allow ffi:lib`；`--sandbox` 默认拒绝；第三方包不能声明 FFI。
  - 已完成：`needs { ffi "libc" }` 解析（Stage 0 与 Stage 1 同步）；`extern` 调用必须由所在函数声明任意 `ffi:` 能力，否则报语义错误；VM 沙箱在进入声明了 `ffi:*` 的函数时校验 `--allow ffi:<lib>`，未授权默认拒绝。测试 `ffi能力声明与沙箱授权`。
  - 说明：第三方包不能声明 FFI 的约束将在包管理器（P5）落地后统一执行。
- [x] **P2-3 原生代码生成**：C ABI 调用约定（x86-64 SysV/Win64、AArch64 AAPCS）；外部函数调用（PLT/GOT 或导入表）。
  - 已完成：Linux x86-64 extern 经 GOT 槽 + 动态链接（`src/elf64.rs`）；Windows PE 目标 `PeBuilder::add_extern_slot` 生成 IAT 槽并在 `build()` 追加 `msvcrt.dll` 导入描述符/hint-name/INT 表；Win64 extern 调用前预留 32B shadow space（`shadow_space`）；macOS Mach-O 的 extern 通过 `LC_LOAD_DYLIB` + `LC_DYLD_INFO_ONLY` bind 实现。测试 `windows目标extern生成导入表`、`macos目标extern生成dyld_bind`。
  - 已完成：AArch64 extern —— ELF64 动态链接按 `EM_AARCH64` 生成解释器 `/lib/ld-linux-aarch64.so.1` 与 `R_AARCH64_JUMP_SLOT`（1026）重定位，GOT 槽经 `add_extern_slot`；测试 `aarch64的elf外部调用结构`（校验 machine=183、interp 与重定位类型）。
- [x] **P2-4 链接**：Linux ELF 动态链接（先做 x86-64）、静态 `.a`；Windows PE 导入表；macOS dyld。
  - 已完成：ELF 额外共享库 `--link <soname>`（追加 `DT_NEEDED`，可链接多库）；macOS Mach-O `LC_LOAD_DYLIB`（libSystem）+ `LC_DYLD_INFO_ONLY` bind opcodes（`MachOBuilder::add_extern_slot`）；`ar` 静态归档解析（`src/archive.rs`：`!<arch>` 头、长文件名表、ELF64 对象 `.symtab` 符号提取）与 `ruc ar <file.a> [--json]`。
  - 已完成：静态 `.a` 链接（`src/link.rs` + `ruc build --native --static-lib <file.a>`）——按外部符号闭包选对象，把可执行段并入 `.text`、其余可分配段并入 `.data`，应用 `R_X86_64_64/PC32/PLT32/32/32S/PC64` 重定位，回填 GOT 槽；静态链接使用固定基址 ET_EXEC 布局（`LAYOUT_X86_64_STATIC`），未解析符号报 `unresolved static symbol`。
  - 测试：`macos目标extern生成dyld_bind`、`原生sqlite3链接验收`、`静态归档解析`、`静态归档链接C函数`（gcc 编译 C 目标 + ar 打包，链接后运行得 `50`；缺失符号报错）。
- [x] **P2-5 bindgen**：C 头文件 → rulang `extern` 源码（开发期工具，生成物纯 rulang）。
  - 已完成 `ruc bindgen <header.h> [-o out.ru]`：解析函数原型，支持 int/long/short/size_t→int、char*→str、void*→*unit、void→unit、bool→bool；跳过宏、typedef、结构体与内联函数。测试 `c头文件bindgen`。
- [x] **P2-6 安全封装**：raw/safe 双层；C 内存 `owned`/`borrowed` 规则；`cstr` 转换。
  - 已完成：`str` → C 串转换（`rt_cstr`，extern 调用的 str 参数自动转换）。
  - 已完成：显式 `cstr(str) -> *unit` 内建（VM 返回原串，原生返回 NUL 结尾 C 串指针）；测试 `cstr显式转换`、`extern指针参数与cstr转换`。
  - 已完成：raw/safe 双层——sema 强制 extern 调用必须在 `unsafe { ... }` 块内（诊断 `S023`），测试 `extern调用必须在unsafe块内`。
  - 已完成：C 内存所有权——`malloc(n)` / `free(p)` 内建（原生经 GOT 调 libc），`free(p)` 消费 `p`（之后使用报 `use of moved value`）；测试 `free后使用指针报错`、`malloc与free原生`。
- [x] **P2-7 验收**：调用 libc `puts` 与 sqlite3；sandbox 被拒；文档样例入 `examples/`。
  - 已完成：`needs { ffi "libc" }` + `unsafe` 调用 libc `puts`（`fflush` 刷新 stdio），`--sandbox` 未授权时拒绝；测试 `原生ffi调用libc_puts`。Stage 1 尚未支持 extern/unsafe 语法，故样例暂放集成测试而非 `examples/`。
  - 已完成：sqlite3 验收——`ruc build --native --link libsqlite3.so.0` + `sqlite3_libversion_number()`，测试 `原生sqlite3链接验收`（无 `libsqlite3.so.0` 时自动跳过）。

---

## P3 自举完整化

- [x] **P3-1 同步语义**：`bootstrap/native_x64/main.ru`、`bootstrap/native_compiler/main.ru` 支持 P1/P2 新语义。
  - 已完成：Stage 1 与 native_compiler 的前端支持 `?` 与 option/result（`?` token、`OP_TRY`、option/result 内建表与返回类型、`option`/`result` 类型名与 `std::option`/`std::result` 能力名）；`tests/benchmark/t6.ru`、`t7.ru` 的 Stage 0/Stage 1 字节码逐字节一致（并入 `原生Stage1字节码与Stage0一致` 测试）。
  - 已完成：`native_compiler` 后端支持 `OP_TRY` 与 option/result 运行时（二元组 (tag,payload) 表示、some/none/ok/err/is_*/unwrap*/unwrap_or 代码生成、`?` 提前返回）；重建原生种子 `bootstrap/native_seed/linux-x86_64/ruc` + SHA256SUMS，新增测试 `原生编译器支持问号与option`。
  - 已完成：native_compiler 前端同步所有权 move 检查（`let y = x` / `y = x` / `free(x)` / `task::send` 后使用报 `use of moved value`）与 P2 FFI 前端（`extern "C"` 声明、`unsafe { ... }` 块、`*T` 指针类型、`#[repr(C)]`、`null_ptr`/`cstr`/`malloc`/`free` 内建、unsafe 外调用 extern 报错）；重建原生种子；测试 `原生编译器所有权与FFI前端`。
  - 已完成：`native_x64` 后端补齐 `std::time::format_utc`、`std::env::get/set/all/cwd`、`std::mmio` 与 `std::core::null_ptr/cstr/malloc/free`、`std::testing::seed`（Python seed 编译并在 Debian WSL 运行验证）；Stage 1 同步这些内建名与别名。
  - 已完成（部分）：native_x64 补齐 `std::core::to_bool`/`bool(...)` 内建（非零即真，`setne` 实现，测试 `自托管整数后端支持to_bool`）。
  - 已完成（部分）：native_x64 的 `bool(...)` 扩展到 `str`（按长度非空判定）；测试 `自托管整数后端支持to_bool` 覆盖 `""`/`"x"`。
  - 已完成（部分）：native_x64 补齐 `std::str::upper`/`lower`（ASCII 大小写转换 helper，测试 `自托管整数后端支持upper_lower`）。
  - 已完成（部分）：native_x64 的 `std::core::to_i64`/`i64(...)` 恒等转换（测试 `自托管整数后端支持i64转换`）。
  - 已完成（部分）：`std::hash::sha256` 在 native_x64 与 native_compiler 后端实现（手写 SHA-256 机器码与 64 个常量表，输出 64 位小写十六进制）；测试 `自托管整数后端支持sha256`、`原生编译器支持sha256`；重建原生种子（SHA-256 `9365b231…`）。
  - 已完成（部分）：固定宽度转换 `i8/i16/i32/i64/u8/u16/u32/u64` 在 native_x64 与 native_compiler 后端实现（越界走统一失败出口）；测试 `自托管整数后端支持宽度转换`、`原生编译器支持宽度转换`；重建原生种子（SHA-256 `08e0b55e…`）。
  - 已完成（部分）：`null_ptr`/`cstr`/`malloc`/`free` 在 native_compiler 后端实现（与 native_x64 一致，bump 分配）；测试 `原生编译器支持指针与C内存内建`；重建原生种子（SHA-256 `0821f741…`）。
  - 已完成（部分）：`std::rand::int`/`std::rand::bytes` 在 native_x64 与 native_compiler 后端实现（Linux getrandom 系统调用，均匀取值与拒绝采样）；测试 `自托管整数后端支持安全随机数`、`原生编译器支持安全随机数`；重建原生种子（SHA-256 `d614b1ce…`）。
  - 已完成（部分）：`std::fs::list_dir` 在 native_x64 与 native_compiler 后端实现（getdents64 枚举，过滤 `.`/`..` 并按字节序排序，与 VM 一致）；测试 `自托管整数后端支持list_dir`；重建原生种子（SHA-256 `e93802bb…`）。
  - 已完成（部分）：`std::json::parse`/`std::json::stringify` 在 native_x64 与 native_compiler 后端实现（动态 any 盒表示、递归下降解析、转义与 `\uXXXX` UTF-8 编码、键排序输出）；测试 `自托管整数后端支持json`；重建原生种子（SHA-256 `715c8ace…`）。
  - 已完成（部分）：动态 `any` 容器——列表/映射元素类型冲突时合并为 `any` 并以 16 字节盒存储（push/set/索引写入自动装箱，读取后按标签动态分发 `str`/`type_of`/`len`/`print`）；native_x64 补齐 any 运行时（`any_to_str`/`any_type_of`/`any_len`）；测试 `自托管整数后端支持动态any容器`；重建原生种子（SHA-256 `a07777e2…`）。
  - 已完成（部分）：动态 `any` 算术与比较——`+ - * / %` 与 `== != < <= > >=` 在 any 操作数上调用运行时助手（整数/字符串/布尔按标签分派，`+` 支持字符串拼接）；修正多 `any` 形参调用时的实参装箱（按栈偏移就地改写）；测试 `自托管整数后端支持动态any算术与比较`；重建原生种子（SHA-256 `e4231aa6…`）。
  - 已完成（部分）：`std::net`——`tcp_connect`（socket/connect/write/read 系统调用，IPv4）、`http_get`/`http_post`（解析 `http://host[:port]/path`，拼接 HTTP/1.1 请求并剥离响应头返回响应体）；测试 `自托管整数后端支持网络`；重建原生种子（SHA-256 `3a3a8492…`）。
  - 已完成（部分）：`std::net::tcp_serve`——`socket`/`setsockopt(SO_REUSEADDR)`/`bind`/`listen`/`accept`/`read`/`write` 循环，按行读取请求并 stripping 空白，按函数名动态分派调用 handler，写回响应，`max_requests` 计数；x64 后端补齐未调用函数的签名预推断；测试 `自托管整数后端支持tcp_serve`；重建原生种子（SHA-256 `5734bf95…`）。
  - 已完成（部分）：`type_of(x) == "kind"` 作用域类型窄化——两个后端在分析阶段识别紧邻条件跳转的守卫模式，把 `if` 真分支的槽位类型收窄（`int`/`bool`/`str`/`bytes`/`list:any`/`map:any`），代码生成在窄化区间内的变量读取处直接解箱；区间内对槽位重新赋值时放弃窄化以保证安全；`native_x64` 补齐函数返回 `any` 时的返回值装箱；测试 `自托管整数后端支持any类型守卫窄化`；重建原生种子（SHA-256 `58640f1c…`）。
  - 已完成（部分）：修复 `list_dir` 排序插入位置写错槽位（写入 `a[i]` 而非 `a[j]`）导致未按字节序排列的问题，两个后端同步修正；`自托管整数后端支持list_dir` 在任意目录遍历顺序下稳定通过。
  - 已完成（部分）：`for` 迭代动态 `any`——两个后端支持 OP_LEN/OP_INDEX 落在 `any` 容器上（新增 `any_index` 运行时助手，按标签分派列表下标；`len` 调用 `any_len`）；动态算术/比较按需为具体类型操作数装箱（`emit_box_any_operands`）；动态结果写入具体类型槽位时按标签拆箱；`native_x64` 补齐 `merge_types` 的 `any` 吸收与 `assert` 别名；`examples/app_json_stats.ru` 可原生编译运行（`sum = 10`）；测试 `自托管整数后端支持any迭代`；重建原生种子（SHA-256 `9dfd90e4…`）。
  - 已完成（部分）：复查修复——`any_index` 补齐 str（`char_slice` 后装箱）、bytes、map（字符串键）标签分派，动态下标键类型在分析期限定为 int/str；异构列表（`tuple:N`）与异构映射（`record:N`）装箱前分别经 `emit_tuple_to_any_list`/`emit_record_to_any_map` 转成盒元素/盒值容器，避免动态下标/取值把裸值当盒值；同构 `list:T`/`map:T` 装箱前经 `emit_list_to_any_list`/`emit_map_to_any_map` 转成盒元素表示（`list:any`/`map:any` 不重复转换），record 字段表跳过开放记录标记键；全局槽（op 5）写入动态值时同样按标签拆箱；统一失败出口先向 stderr 写 `runtime error: invalid argument` 再退出；`native_x64` 的 `len` 内建分析补上 `any`；测试 `自托管整数后端支持any容器下标分派`、`自托管整数后端支持嵌套any容器`（bytes、同构列表/映射、嵌套 tuple/record，与 VM 输出比对）；重建原生种子（SHA-256 `1d5001b9…`）。
  - 已完成（部分）：`native_compiler` 新增 `bench <directory>` 子命令（逐文件编译并统计字节码字节数与耗时），原生种子可直接 `ruc bench examples`。
  - 已完成（部分）：两个后端补齐 `println`/`print` 多参输出（各实参空格分隔，`println` 末尾换行）、`str(list)`/`str(map)`（列表 `[a, b]`、映射按键排序 `{k: v}`、遍历用排序键）、`now_ms`/`now_sec`/`sleep_ms` 裸别名；修复 `analyze_function` 构造调用实参类型串时多出空元素导致的 `function signature parameter count mismatch`（`let formal_params = [];`）。至此 `examples/` 全部 22 个 `.ru` 文件均可由 `native_compiler` 原生编译且输出与 VM 一致（`algo.ru`、`native_bench.ru`、`native_env_time.ru`、`tests.ru` 均已对照）；测试 `自托管整数后端支持容器显示与多参输出`；重建原生种子（SHA-256 `4605afe8…`）。
  - 已完成：native_x64 补齐 option/result（`some`/`none`/`ok`/`err`/`is_some`/`is_none`/`is_ok`/`is_err`/`unwrap`/`unwrap_err`/`unwrap_or`，二元组表示 + `emit_pair_make` 助手）与 `assert::fail` 别名；此前已含 `json`/`list_dir`/`net`/`env`/`time`/`hash`/`encoding` 等；测试 `自托管整数后端支持option与result`。
  - 已完成：native_x64 任务/通道——分析 `task::spawn` 调用时按被调函数名记录实参类型（`task_param_hints`），预分析未静态调用的函数时据此推断形参类型（此前只能用 `str` 兜底）；移植 `emit_task_run/spawn/chan/send/recv/wait_all/dispatch` 与 6 个内建分支（-98..-104）；测试 `自托管整数后端支持任务与通道`（与 `ruc run-bc` 输出比对）。
  - 已完成：`native_compiler` 后端支持 `extern "C"` 调用——按 `extern_funcs` 识别外部函数并取返回类型；代码生成按 SysV 寄存器 ABI（rdi/rsi/rdx/rcx/r8/r9）传参、`str` 实参经 `emit_cstr_convert` 转 C 串、经 GOT 槽间接调用（`call [rip+disp]`）；新增 `wrap_elf_image_dynamic`（PT_INTERP、PT_PHDR、第二 PT_LOAD、`.dynstr`/`.dynsym`/哈希/`.rela`/`.dynamic`、R_X86_64_JUMP_SLOT）；`skip_needs`/`scan_needs` 接受 `ffi "lib"` 能力声明；堆上限 256MB → 512MB（编译大工程时 arena 不足）；测试 `原生种子支持extern调用`；原生种子 `c71ea4c0…`。P3-1 全部完成。
- [x] **P3-2 std 覆盖**：动态 any、任务/通道、json/hash/encoding/time/env/fs 与诊断文本全部对齐 Stage 0。
  - 已完成：`native_compiler` 后端支持 `std::mmio`（read8/16/32/64、write8/16/32/64、barrier），重建原生种子；测试 `原生编译器支持mmio`。
  - 已完成：`std::testing::seed` 后端 no-op 支持，重建原生种子。
  - 已完成：`std::env::cwd` 后端支持（getcwd syscall + 字符串构造），测试 `原生编译器支持env_cwd`；重建原生种子。
  - 已完成：`std::env::get` 后端支持（扫描初始栈 envp，未找到返回空串），测试 `原生编译器支持env_get`；重建原生种子。
  - 已完成：`std::env::set` 与 `std::env::all` 后端支持（覆盖表叠加 envp、支持标量转字符串），测试 `原生编译器支持env_set_all`；重建原生种子。
  - 已完成：`std::time::format_utc` 后端支持（civil_from_days 日期换算与 20 字节 UTC 字符串），测试 `原生编译器支持time_format_utc`；重建原生种子。
  - 已完成：动态 `any` 支持（显式 `any` 形参装箱、调用边界转换、`type_of`/`str`/`len`/`print` 动态分发），测试 `原生编译器支持动态any`；重建原生种子。
  - 已完成：任务/通道基础支持（`spawn` 入队、`join`/`wait_all`/`recv` 协作式确定性执行，通道 FIFO），测试 `原生编译器支持任务与通道`；`examples/channels.ru`、`examples/concurrency.ru` 可原生构建运行；重建原生种子。
  - 已完成：诊断文本对齐——`native_compiler` 的整数宽度诊断（含 `(range lo..=hi)` 与字面量列号）与数组长度诊断（字面量列号）与 Stage 0 一致；测试 `原生编译器诊断与Stage0对齐`。
  - 已完成：真 OS 线程调度——`spawn` 用 `clone` 起线程（每线程 mmap 私有 64KB 栈 + 1MB 堆，与父线程堆隔离），`join`/`wait_all` 自旋等待并收集结果，通道用自旋锁保护 FIFO 列表；任务结果统一装箱为 `any`（`join` 返回 `any`），无法解析函数名与重复 `join` 写 stderr 后 `exit_group(1)`；失败出口与 `exit`/panic 改用 `exit_group` 以保证线程一并退出；测试 `原生种子编译器真线程任务与VM一致`（含并行休眠计时断言）；重建原生种子 `bootstrap/native_seed/linux-x86_64/ruc`（SHA-256 `c63bc160…`）。
- [x] **P3-3 CLI 对齐**：`build/check/ir/run/run-bc/test/new/self-host/bench/serve/remote`。
  - 已完成：Stage 1 支持 `build/check/ir/new/self-host`。
  - 已完成：Stage 1 新增 `bench <directory>`（`bootstrap/stage1/main.ru` 抽出 `fresh_stage1_state`/`serialize_bytecode`/`bench_directory`，对目录内的 `.ru` 文件逐个编译并统计字节码字节数与耗时）；种子 `bootstrap/seed_py/stage1.rubc` 重建（SHA-256 `d8f83202…`），`ruc self-host` 不动点通过；测试 `Stage1支持bench子命令`。
  - 已完成：`native_compiler` 同步 `bench <directory>`（同样的字节码基准），原生种子支持 `bench`。
  - 已完成：Stage 1 与 `native_compiler` 实现 `run <file.ru>` 与 `run-bc <file.rubc>`：内嵌字节码解释器（栈/槽/帧/全局、PUSH/LOAD/STORE/算术/比较/索引/跳转/调用/返回/容器字面量/区间等指令，print/println/str/len/type_of/assert/math 等内建）；Stage 1 另含 RUBC0001 解码器；`native_x64` 与 `native_compiler` 支持 any 键动态下标（按标签拆箱）。测试 `原生种子支持run与run_bc`（与 VM 输出差分）；`原生Stage1字节码与Stage0一致` 改为用原生种子构建 Stage 1（Rust 原生后端不支持异构列表）；原生种子更新至 `c30dea84…`，Stage 1 字节码种子更新至 `658b0c3a…`。
  - 已完成：`test <file.ru | directory>` 子命令——内嵌解释器新增 `vm_run_from` 按函数入口运行，逐个执行 `#[test]` 函数，输出与 Stage 0 `ruc test` 逐字节一致；解释器补 `split`/`join`/`contains`/`fnv1a`/`sha256` 内建（实参先转 `str`），并修复 `any` 字符串 `len` 返回字节数而非码点数；Stage 1 `vm_builtin` 同步；测试 `原生种子支持test子命令`；原生种子更新至 `efef77aa…`，Stage 1 字节码种子更新至 `a736e009…`。
  - 已完成：`serve [--port N]` 子命令——原生种子实现常驻编译服务（PING / STATS / COMPILEHEX / QUIT，文本协议与 Stage 0 `ruc serve` 对齐，含内存内容寻址缓存与命中计数）；顺带修复 `tcp_serve` 读取循环把 recv 字节数误用 `r8`（残留 4）导致超过 4 字节的请求阻塞的问题（`native_compiler`/`native_x64`）；Stage 1 内建表补 `std::net::tcp_serve`；测试 `原生种子支持serve子命令`；原生种子更新至 `a0fe217b…`，Stage 1 字节码种子更新至 `af839edc…`。
  - 已完成：`remote <file.ru> [--port N]` 子命令——用 `std::net::tcp_connect` 发送 `COMPILEHEX <path>` 文本请求，解析 `OK HIT|MISS <len> <hex>` 并打印与 Stage 0 `ruc remote` 相同的摘要行；与 Stage 0 `ruc serve` 及原生 `serve` 互通；测试 `原生种子支持remote子命令`；原生种子更新至 `ae583db5…`（Stage 1 种子 `af839edc…`，未变化）。
  - 已完成：解释器内建覆盖扩充（`vm_builtin`）：字符串 `trim`/`upper`/`lower`/`find`/`replace`/`starts_with`/`ends_with`/`slice`/`chars`/`ord`/`chr`，数学 `pow`/`sqrt`/`gcd`/`clamp`，转换 `int`/`bool`，字节 `bytes_of`/`text_of`，`assert::fail`，option/result 的 `is_some`/`is_none`/`is_ok`/`is_err`/`unwrap_or`/`unwrap_err`，`json::parse`/`stringify`，`hex_encode`，`time::now_ms`/`now_sec`/`sleep_ms`，`env::get`/`cwd`；为此给 `native_compiler` 补上 `upper`/`lower` 的语义分析与 `emit_ascii_case` 运行时（-103/-104），并新增 `vm_as_int`/`vm_slice` 动态转换助手（避免依赖该后端有缺陷的类型窄化路径）；`stage1` 同步；测试 `原生种子解释器内建覆盖与VM一致`；原生种子更新至 `e55a26a0…`，Stage 1 字节码种子更新至 `8e98d2f8…`。
  - 已完成：修复 `hex_decode` 经 `any` 路径长度错误——解释器改为用 `bytes_of` 逐字节构造结果（与 `bytes_of` 相同的 bytes 布局），不再直接使用 `hex_decode` 助手结果；测试 `原生种子解释器内建覆盖与VM一致` 补 `hex_decode` 的长度与文本校验；原生种子 `8eee39d8…`，Stage 1 种子 `5f1d2621…`。
  - 已完成：修复 `env::cwd` 解释器返回值损坏——`cwd` 内联发射代码把 `mov r13, rdx` 误编码为 `mov rbx, r13`（手写机器码），堆顶指针未推进导致随后装箱覆盖 cwd 字符串；改为 `49 89 d5`（`native_compiler`/`native_x64` 同步）；测试 `原生种子解释器内建覆盖与VM一致` 恢复 `env::cwd` 差分断言；原生种子更新至 `ae3e6a65…`（Stage 1 种子未变）。
  - 已完成：解释器补齐 fs/net/task 内建——fs（`read_file`/`read_bytes`/`write_file`/`append_file`/`exists`/`list_dir`/`mkdir`/`remove`）、net（`tcp_connect`/`http_get`/`http_post`）、task（`spawn`/`join`/`wait_all`/`chan`/`send`/`recv`，`spawn` 通过带实参的 `vm_run_from_args` 同步执行并记录结果）；修复 `emit_list_dir` 未保存/恢复 `r12`/`r15` 导致调用后崩溃（`native_compiler`/`native_x64` 同步）；测试 `原生种子解释器fs与task内建与VM一致`；原生种子 `900337a9…`，Stage 1 种子 `28b48f00…`。
  - 已完成：net 差分测试（`原生种子解释器net内建与VM一致`，用本地 TCP 测试服务器覆盖 `tcp_connect`/`http_get`/`http_post`，无需外网）；解释器补齐 `std::atomic::*`（new/load/store/fetch_add/compare_exchange/fence，`vm_atomics` 列表实现）、定宽转换（i8/i16/i32/i64/u8/u16/u32/u64，`vm_width_check` 范围检查，诊断文本与 Stage 0 一致）、`std::mmio::*`（与 Stage 0 VM 一致报 bare-metal 错误）；`native_compiler`/`stage1` 内建表补 `std::atomic::*`；新增测试 `原生种子解释器atomic与定宽转换与VM一致`；原生种子 `cd9eb46b…`，Stage 1 种子 `5387240d…`。P3-3 全部完成。
  - 已完成：解释器补齐 map 字面量（op 30）、`?`/option/result（op 35 + option/result 内建）、index_set（op 22）、push/pop/get/set/keys/has/del 容器内建；`native_x64`/`native_compiler` 新增 any 下标写入助手 `any_set`（-100/-95）与 any 容器内建分派（按标签拆箱/分派）；测试 `原生编译器内嵌解释器容器与option支持`（与 `ruc run` 输出差分；option/`?` 因为 Stage 0 VM 未实现对应内建，用固定期望校验）。
  - 已完成：`any_to_str`（-73/-81）补齐 tag 4/5（list/map）分派，新增 `any_list_str(-101/-96)` 与 `any_map_str(-102/-97)` 通用盒值转字符串助手，原生种子解释器的 `str([1,2])`/`str([true,false])` 与 `ruc run` 输出一致；测试 `原生种子解释器容器显示与VM一致`。
  - 已完成：解释器 `keys()` 结果显式按 any 装箱（先压入一个 any 值绑定元素类型再填充），并在 `native_compiler`/`native_x64` 的下标读/写路径统一拆箱 any 键（映射字面量 op 30 的键不再把盒指针当字符串存）；多键 `str(keys(m))`、`str(m)` 在原生种子 `run` 与 `ruc run` 逐字节一致；测试 `原生种子解释器容器显示与VM一致` 扩展为多键用例；原生种子重建（SHA-256 `e9a60108…`），Stage 1 字节码种子重建（`2a207642…`）。
  - 种子：`bootstrap/seed_py/stage1.rubc` 304245 字节，SHA-256 `5387240d…`；原生种子 SHA-256 `c71ea4c0…`。
- [x] **P3-5 无 Rust 构建验收**：干净环境（无 cargo/rustc）完成 B 级验收并记录摘要。
  - 已完成：仅用 Python 标准库（`python bootstrap/seed_py/verify.py`）完成字节码自举不动点验证（`stage1.rubc` SHA-256 `c0e79f23b7f5fc5707cf0212eca22691814dc61ed346b09dbe5df1ed1ecd21ab`）；`python bootstrap/seed_py/runner.py` 可在无 Rust 环境编译并运行示例；原生种子链 `bootstrap/native_seed/linux-x86_64/ruc` 亦无需 cargo。
  - 说明：六平台原生种子发布仍属后续工作（P4-1）。
- [x] **P3-4 原生 Stage 1 自编译不动点**：逐字节一致，纳入 CI 与 `self-host`。
  - 已完成：`ruc self-host --native` 在 linux-x86_64 上用固定原生种子生成 gen1、gen1 再生成 gen2，逐字节校验 `seed == gen1 == gen2`，并用 gen2 编译运行 `examples/minimal.ru`；新增测试 `原生自编译不动点`，CI 的 `cargo test --offline` 自动覆盖。

---

## P4 平台与嵌入式

- [ ] **P4-1** 其余五平台（windows/macos × x86-64/arm64、linux arm64）纯 rulang 后端 + 固定种子。
  - 已完成（部分）：`--cpu <level>` 目标 CPU 特性级别（`src/cpu.rs`：x86-64/x86-64-v2/x86-64-v3、armv8-a/armv8.2-a），`ruc targets` 列出；测试 `cpu特性级别选项`。
  - 已完成（部分）：`ruc spec --json` 与 `ruc targets --json` 输出 `cpu_levels`（测试 `规格与目标JSON包含cpu级别`）；
  - 已完成（部分）：x64 编码器 peephole——小立即数用 7 字节 `mov r64, imm32`（符号扩展）替代 10 字节 movabs（`src/x64.rs`，单测 `small_immediate_uses_imm32_form`）。
  - 已完成（部分）：`native_compiler --target linux-aarch64` 最小后端起步——纯 rulang 生成 AArch64 机器码与静态 ELF64（ET_EXEC，基址 0x400000，入口 0x400078），支持字符串常量 `println`/`print`（`svc #0` write=64、退出 93）；新增 `examples/aarch64_hello.ru`，测试 `原生编译器aarch64最小后端`（CI `embedded-qemu` job 安装 qemu-user 后用 `qemu-aarch64` 实跑断言输出）；原生种子重建（`0af46d4b…`）。其余子集（整数/控制流/函数、其余目标）待续。
  - 已完成（部分）：AArch64 后端子集扩充——带标签的 64 位值表示（整数/布尔 `v<<1`、字符串 `ptr|1`）；整数算术 `+ - * / %` 与一元 `-`；比较 `== != < <= > >=` 与 `!`；局部变量 `LOAD/STORE`（x29 帧、16 字节槽）；`JMP`/`JMP_FALSE`/`JMP_TRUE`（前向与后向回填）；函数调用（参数经栈传递、`bl`/`ret` 帧、返回值经 x0，支持递归）；`println`/`print` 按标签动态分派字符串/整数（整数用栈上十进制转换助手）；新增 `examples/aarch64_calc.ru` 与测试 `原生编译器aarch64后端子集`（算术/局部变量/分支循环/函数与递归四组用例；CI 有 qemu-aarch64 时实跑比对输出）；原生种子重建（`f5e6e6c5…`）。
  - 已完成（部分）：AArch64 字符串操作——`+` 在左操作数为带标签字符串时走拼接助手（8 字节对齐的 scratch bump 区，写入 `[len][bytes]`）；`str(int)` 走整数转十进制字符串助手（负数带 `-`，经 `orr x9,#1` 打标签）；`len(str)` 读字符串长度；ELB 段改为可写以承载 scratch 区；`examples/aarch64_calc.ru` 增加 `sum = ` 拼接与 `len("rulang")` 输出；测试用例组补 `strings`（拼接/len/str 正负整数）；原生种子重建（`3d7607eb…`）。
  - 待做：其余内建（`len` 于容器、更多字符串函数）、Windows/macOS 与其余 arm64 目标。
  - 已完成（部分）：`native_compiler` 平台抽象重构——新增 `native_target_table()`（`{name, arch, format, abi}`）与 `resolve_native_target` / `compile_for_target`，`--target` 查表后按 arch 分派（x86_64 → `nx_compile_program`，aarch64 → `a64_compile_program`），format/abil 校验给出明确错误；`docs/新增目标指南.md` 补充纯 rulang 后端的目标表说明；原生种子重建（`9d7b3e4a…`）。
  - 已知限制：`bootstrap/native_x64/verify_seed.py`（Python 种子 → native_x64 → stage1/native_compiler）目前无法编译当前版本的 `native_compiler`（native_x64 的类型推断不支持其中的 `get(bytes, int)` 等用法）；CI `native-toolchain` 暂时改用 Rust 构建的 Stage 0 做自举校验（`ruc self-host --native`），待 native_x64 补上类型推断后恢复。
- [x] **P4-2** WASM：`wasm32-wasi` 目标，syscall 映射 WASI import，CI 用 wasmtime 执行。
  - 已完成 WASM-1：`src/wasm.rs` 最小 wasm 模块生成器（模块头、type/import/function/memory/export/code/data 段），`ruc build --native --target wasm32-wasi` 产出 `hello world` 模块（经 `wasi_snapshot_preview1.fd_write`）；`TargetInfo.pointer_bits: 32`；测试 `wasm最小模块可生成`。
  - 已完成 WASM-2：`src/wasm.rs` 直接字节码 wasm 后端，导入完整 WASI 基础接口（fd_write/proc_exit/args_get/args_sizes_get/environ_get/environ_sizes_get/clock_time_get/random_get），支持整数/布尔/字符串、函数调用、分支循环、字符串拼接、time/rand/print/exit/assert；测试 `wasm最小模块可生成`、`wasm后端编译基础程序`，存在 wasmtime 时自动执行比对。
  - 已完成 WASM-3 基础：容器（list/map 构造、索引、读写、len、push/pop）、bytes（from_str/to_str/get/set/push/slice/len）、JSON（parse/stringify 标量与嵌套容器）、hash（fnv1a/sha256）、encoding（hex/base64 encode/decode）、fs（file_exists/read_file/write_file/append_file/read_bytes/write_bytes/list_dir/mkdir/remove 经 WASI path_open/fd_read/fd_write/path_create_directory/path_unlink_file/path_remove_directory/fd_readdir）、完整 str（len/find/contains/starts_with/ends_with/slice/split/join/replace/upper/lower/trim/chars/ord/chr）、math（abs/min/max/pow/sqrt/gcd/clamp）、time（now_ms/now_sec/sleep_ms/format_utc）与 env（get/set/cwd/all，影子表）已实现；net/task 在 wasm32-wasi 明确拒绝；测试 `wasm容器JSON哈希编码`、`wasm文件系统基础`、`wasm文件系统扩展`、`wasm字符串与数学运行时`、`wasm字符串UTF8语义`、`wasm时间与环境运行时`、`wasm拒绝网络与任务`。
  - 已完成 WASM-4：`.github/workflows/ci.yml` 新增 `wasm-wasi` job，安装 wasmtime v52.0.1 并执行 `cargo test --offline --test integration wasm`，实际运行 wasmtime 校验输出。
  - 已完成 WASM-3 UTF-8 字符语义对齐：`len`/`slice`/`chars`/`ord`/`chr` 按 Unicode 标量处理，空分隔符 `split` 与 `replace` 按字符迭代；测试 `wasm字符串UTF8语义`（`upper`/`lower`/`trim` 仍为 ASCII 语义）。
- [x] **P4-3** 嵌入式 E1：定长数组静态内存布局（替换 bytes 的 arena 方案）+ 索引/写入/len/越界测试。
  - 已完成：`原生定长数组静态布局与边界检查` 覆盖静态布局、索引/写入、len 与越界检查；`examples/fixed_array.ru` 通过。
- [ ] **P4-4** 嵌入式 E2：`#[interrupt]`、向量表、MMIO 样例与 QEMU 回归。
  - 已完成（部分）：`#[interrupt]` 属性语法接受（`src/parser.rs`，测试 `中断属性语法接受`）。
  - 已完成：裸机 AArch64 中断向量表——映像内 0x4007F000（2 KB 对齐）处写入 16 项向量表（每项 0x80 字节，默认入口 `b .`），启动序言用 `MSR VBAR_EL1` 指向该地址（`src/target.rs` 的 `BARE_ARM64_VBAR`、`src/arm64.rs` 的 `set_vbar`）；新增 `examples/embedded_mmio.ru`（PL011 UART MMIO 读/写示例）；测试 `裸机中断向量表与MMIO样例`。
  - 已完成（部分）：CI 的 `embedded-qemu` job 增加 `examples/embedded_mmio.ru` 的 QEMU 构建与运行回归。
  - 已完成：`#[interrupt]` 与向量表入口绑定——codegen 将 `#[interrupt]` 函数名以 `:<name>` 常量写入常量池，原生后端读到后把 16 个向量入口的分支指向该函数入口（无 interrupt 函数时保持 `b .`）；测试 `中断函数绑定向量表入口`。
- [ ] **P4-5** 嵌入式 E3：Cortex-M 与 RISC-V 后端；**E4**：BSP 源码层。

---

## K 系列：自研操作系统（详见 `docs/操作系统路线.md`）

> 目标：用 rulang 自己写操作系统内核，不依赖 libc 与其他语言运行时。
> 缺口表与里程碑细节见 `docs/操作系统路线.md`；K0 已完成（是 E0 的裸机 UART 示例）。

- [x] **K1 异常与驱动**：固定宽度整数、`unsafe`/裸指针、链接段布局（`.text/.rodata/.data/.bss`）、异常向量表 + `#[interrupt]` + 每核栈、UART 驱动封装、panic 处理器、qemu 裸机测试框架。
  - 已完成（部分）：ELF 节头表 `.text/.rodata/.data/.bss/.shstrtab`（`src/elf64.rs`，测试 `elf节头表含链接段布局`）；固定宽度整数、`unsafe`/裸指针、`#[interrupt]` 与向量表、UART panic 处理器已具备。
  - 已完成（部分）：裸机 AArch64 每核栈——启动序言读取 MPIDR_EL1.Aff0，栈顶 = 0x44000000 - core*64KB（测试 `裸机每核栈读取MPIDR`）。
  - 已完成（部分）：qemu 裸机测试框架——`ruc build --tests --native --target aarch64-unknown-none <file.ru>` 生成测试入口（依次调用全部 `#[test]` 并打印 `test <name> ... ok` 与 `ALL TESTS PASSED (n tests)`，输出走 UART）；新增 `examples/embedded_tests.ru`，CI `embedded-qemu` job 增加 QEMU 回归，测试 `裸机测试框架生成测试入口`（主机侧执行同一入口并校验 aarch64 ELF 头与字符串）。
  - 已完成：BSP 源码层——`std/bsp/pl011.ru` 用 rulang 封装 QEMU virt 的 PL011 UART（`uart_init`/`uart_tx_ready`/`uart_putc`/`uart_puts`/`uart_println`/`uart_print_int`），通过 `ru.toml` 的 path 依赖并入固件；示例工程 `embedded/bsp_qemu/`（`ruc build --native --target aarch64-unknown-none embedded/bsp_qemu/main.ru`）在 QEMU 中输出 `rulang bare-metal BSP: PL011 UART driver ok` 与 `answer = 42`；CI `embedded-qemu` job 增加该回归，测试 `裸机BSP源码层驱动串口`。
  - 已完成：GICv2 与 EL1 物理定时器初始化——带 `#[interrupt]` 的裸机程序由启动序言配置 GICD/GICC、使能 INTID 30（PPI 14 定时器）、以 `cntfrq/100`（约 10ms）装载 `CNTP_TVAL_EL0` 并解除 IRQ 屏蔽；向量表 16 项跳转到 IRQ 存根（保存 x0..x18/x30、读 GICC_IAR、写 GICC_EOIR、重装定时器、`bl` 处理函数后 `eret`）；顺带修复 `set_vbar` 的寄存器编码（原先 Rt 被左移 5 位导致非法指令）；新增 `examples/embedded_irq.ru`，在 QEMU 中输出 `timer tick count = 3` 与 `IRQ COUNT OK`；CI `embedded-qemu` job 增加该回归，测试 `裸机定时器中断存根与向量表`。
  - 验收：QEMU 中断计数走 UART；panic 打印位置并停机。（已达成）
- [x] **K2 内存管理**：物理帧分配器、页表 + MMU、内核堆分配器（bump → slab）、地址空间与 MMIO 映射。
  - 已完成（部分）：内核内存分配原语 `std/kernel/alloc.ru`（纯 rulang）——物理帧位图分配器（`frame_init`/`frame_alloc`/`frame_free`/`frame_used`，32 帧一字、位运算以乘除模拟）与 bump 内核堆（`heap_init`/`heap_alloc`/`heap_used`/`heap_reset`，8 字节对齐）；测试 `frame_allocator_bitmap`、`bump_heap_aligned_alloc`（随 `ruc test examples std` 运行）。
  - 已完成（部分）：slab 定长块分配器 `std/kernel/slab.ru`——`slab_init`/`slab_alloc`/`slab_free`/`slab_used`（空闲块表、O(1) 分配回收、重复释放与非法/越界偏移拒绝）与尺寸档位 `slab_class_for`（16/32/64/128/256）；测试 `slab_alloc_free_cycle`、`slab_size_classes`。
  - 已完成（部分）：页表与地址空间映射 `std/kernel/mmu.ru`——AArch64 风格三级页表（L1 1 GiB 块、L2 2 MiB 块、L3 4 KiB 页，每级 512 项），`mmu_table_new`/`mmu_map`/`mmu_lookup`/`mmu_unmap`/`mmu_translate`（含对齐与档位校验、块与页混用不互相干扰）；测试 `mmu_maps_4k_pages`、`mmu_maps_blocks_and_giant_pages`。
  - 已完成：真实 MMU——启动序言在 RAM 顶部（0x43F00000 起）写 L1/L2/L3 三级页表：L1[0] 以 1 GiB 块恒等映射设备区（Device-nGnRnE）、L1[1] 以 1 GiB 块恒等映射 RAM（Normal WB、inner shareable），L1[2]→L2[0]→L3[0] 把 VA 0x80000000 的 4 KiB 页映射到 PA 0x40000000；写 MAIR_EL1（Attr0=0x00、Attr1=0xFF）、TCR_EL1（4 KiB 粒度、T0SZ=25、IPS=40 位、禁用 TTBR1）、TTBR0_EL1，`dsb`/`isb` 后置 SCTLR_EL1.M 打开 MMU；新增 arm64 指令 `read_sctlr`/`write_sctlr`/`write_mair`/`write_tcr`/`write_ttbr0`/`instruction_barrier`/`data_sync_barrier`；新增 `examples/embedded_mmu.ru`（QEMU 输出 `MMU TRANSLATION OK`），CI `embedded-qemu` job 增加该回归，测试 `裸机MMU页表与地址翻译`。
  - 验收：打开 MMU 后内核继续运行；页表映射测试在 QEMU 通过。（已达成）
- [x] **K3 调度与并发**：定时器中断与时钟节拍、调度器（协作 → 抢占）、上下文切换、语言级原子操作（`fetch_add`、`compare_exchange`、fence）。
  - 已完成（部分）：语言级原子操作内建 `std::atomic::new/load/store/fetch_add/compare_exchange/fence`（VM 实现，`sema` 已知能力 `std::atomic`）；测试 `原子操作内建`。
  - 已完成（部分）：时钟节拍——IRQ 存根在每次定时器中断递增固定地址 `0x43F0F000` 的 32 位节拍计数（启动序言清零，rulang 侧用 `mmio::read32` 读取）；新增 `examples/embedded_ticks.ru`（QEMU 输出 `ticks = 5` / `TICK COUNTER OK`），CI `embedded-qemu` job 增加该回归。
  - 已完成（部分）：协作式轮转调度器 `std/kernel/sched.ru`（`sched_init`/`sched_spawn`/`sched_ready`/`sched_pick`/`sched_finish`，任务表 + 轮转指针，跳过已完成任务）；测试 `sched_round_robin_and_finish`、`sched_empty_and_single`。
  - 已完成：抢占式调度与上下文切换——新增 `#[task]` 属性（解析器/语义/代码生成写入 `$task:<name>` 标记）；启动序言调用固定地址 0x4007FC00 的任务初始化例程，为每个任务建立 512 字节现场块（x0..x30、SP、ELR=入口、SPSR=EL1h、独立 64KB 栈、x30=停机桩）；定时器 IRQ 存根保存当前上下文 → GIC 应答/重装定时器/节拍++ → `cur = (cur+1) % count` 轮转 → 恢复下一上下文并 `eret`（含 main 上下文，共 tasks+1 个）；新增 `examples/embedded_tasks.ru`（QEMU 输出 `PREEMPTIVE TASKS OK`），CI `embedded-qemu` job 增加回归，测试 `裸机抢占式任务上下文切换`。
  - Stage 1 与 `native_compiler` 同步接受 `#[interrupt]`/`#[task]`/`#[repr(C)]` 属性并在编译后追加同名标记常量（与 Stage 0 字节码一致）；种子重建：`bootstrap/seed_py/stage1.rubc`（SHA-256 `6c5b24cb…`）、`bootstrap/native_seed/linux-x86_64/ruc`（SHA-256 `1b246571…`）。
  - 验收：两个内核任务交替运行，输出顺序确定。（已达成）
- [ ] **K4 内核对象与文件系统**：句柄表、内存文件系统 / initrd、启动流程、UEFI / 多启动 / 自带 bootloader 三选一。
  - 验收：QEMU 启动后挂载 initrd 并运行第一个用户任务。
- [ ] **K5 用户态与 syscall**：特权级切换（EL0/EL1）、用户地址空间、自研 syscall ABI、简单进程生命周期。
  - 验收：用户态程序通过 syscall 打印并退出，非法访问触发异常。

---

## P5 包管理与注册表

- [x] **P5-1** `ru.toml` / `ru.lock`：解析、锁定、依赖图。
  - 已完成：`src/manifest.rs`（TOML 子集：`[package]`、`[dependencies]`、行内表 `{ path/version/git/rev/registry }`、行注释）与 `ruc manifest [path] [--json] [--lock]`；`ru.lock` 记录 `name/version/source/checksum/deps`，按名称排序、内容寻址校验和（`content_checksum`）；依赖图解析含 path 递归与 registry 依赖。
  - 测试：`包管理与注册表闭环`（锁文件、依赖图、验签与篡改拒绝）。
- [x] **P5-2** 来源：默认/命名/URL registry、git（锁 commit）、path、vendor、镜像替换。
  - 已完成：依赖来源模型 `DepSource::{Registry{version,registry},Git{url,rev},Path}`；`~/.ruc/config.toml` 的 `[registries]`（默认/命名/URL）与 `[source.<name>] replace-with` 镜像替换（`registry_location`）；path 依赖递归；git 依赖锁到 `git+<url>?rev=<rev>`；`ruc vendor` 把依赖拷进 `vendor/`。
  - 限制：registry 目前只支持本地目录（http(s) URL 给出明确错误）；git 只记录不拉取。
  - 测试：`parse_manifest_and_sources`、`config_mirror_and_registry_resolution`、`包管理与注册表闭环`。
- [x] **P5-3** 注册表协议：内容寻址索引 + 静态托管；publish/yank。
  - 已完成：静态目录布局 `index/<name>.idx`（每版一行、Tab 分隔：version/sha256/yanked/email/pubkey/sig/deps）与 `store/<sha256>/` 内容寻址文件；`ruc publish <dir> --registry <dir> --key <file>`、`ruc yank <name>@<version> --registry <dir>`；版本要求解析（`1`、`1.2`、`^0.4`、`=1.2.3`）与 yank 跳过。
  - 测试：`version_requirements`、`包管理与注册表闭环`。
- [x] **P5-4** 身份：邮箱 + ed25519 发布签名（不依赖 GitHub）；可选 OAuth。
  - 已完成：零依赖 ed25519 + SHA-256/SHA-512 实现（`src/ed25519.rs`，RFC 8032 §7.1 向量测试）；`ruc keygen --email <addr>` 生成密钥文件；publish 对内容摘要签名，fetch 用索引中的公钥离线验签；签名失败或内容篡改都拒绝。
  - 未做：可选 OAuth 登录（生态期）。
- [x] **P5-5** 全局内容寻址缓存 + 大小上限；`ruc add/tree/why/update/fetch/vendor`。
  - 已完成：`~/.ruc/cache/<sha256>/` 内容寻址缓存，`trim_cache` 上限 64 MiB 按最近修改时间淘汰；命令 `ruc add` / `ruc remove`（改写 `ru.toml` 并重算锁）、`ruc tree`、`ruc why`（依赖链）、`ruc update`、`ruc fetch`（校验并缓存）、`ruc vendor`。
  - 测试：`包管理与注册表闭环`（publish → lock → tree → why → vendor → 篡改后 fetch 失败）。
- [x] **P5-6** 验收：离线构建、可复现锁文件、自建注册表与镜像可用。
  - 已完成：可复现锁文件、本地自建注册表与镜像替换配置；`ruc build` 按 `ru.toml` 依赖图（`resolve_packages`）把 path / 缓存（registry）依赖的 `.ru` 源码合并到入口源码之前一起编译，依赖函数可直接调用。测试 `构建按依赖图合并依赖源码`。
  - 已完成：git 源拉取——`ruc fetch` 用 `git clone` + `git checkout <rev>` 拉取到 `~/.ruc/cache/git/<hash>`（`RUC_GIT` 环境变量可覆盖 git 可执行文件，测试 `git源依赖可拉取`）。
  - 已完成：HTTP 注册表索引拉取（`http://` 的 `<base>/index/<name>.idx` 经最简 HTTP/1.0 GET 读取，`https` 无 TLS 报错，`ruc fetch` 的包内容下载仍仅限本地目录）；测试 `http注册表索引可读`（本地 mock HTTP 服务）。
  - 待做：HTTPS/TLS 与 HTTP 包内容下载。

---

## P6 生态起步

- [ ] **P6-1** 官方包：SQLite、图像、压缩、TLS、HTTP 增强、GUI 绑定等。
- [ ] **P6-2** 文档站、示例工程、发布/验签流程。
  - 已完成（部分）：示例工程 `examples/demo_project/`（`ru.toml` + `main.ru`，含 `#[test]`）；`ruc publish` 到本地注册表的流程已用小工程验证（测试 `示例工程可发布到注册表`）。
- [ ] **P6-3** 验收：3 个真实应用由 rulang 写成并发布。
  - 已完成（部分）：3 个示例应用 `examples/app_wordcount.ru`（词频统计 + JSON 输出）、`examples/app_json_stats.ru`（JSON 解析求和）、`examples/app_fizzbuzz.ru`（FizzBuzz），各自带 `#[test]`，`ruc test` 通过。
  - 已完成（部分）：`ruc publish examples/demo_project` 到本地注册表（测试 `示例工程可发布到注册表`）。
  - 待做：正式发布到可访问的注册表站点。
- [x] **P6-4** 接口契约 `.rui`：语法与解析、`#[export]` 标记、`ruc build --interface` 从源码生成接口文件（详见 `docs/库分发与二进制包设计.md`）。
  - 已完成：`#[export]` 属性（`src/parser.rs`、`src/ast.rs` 的 `is_export`）；`src/interface.rs` 生成契约（`package <名> <版本>`、`abi <签名 SHA-256 前 16 位>`、`///` 文档、`needs` 效果）与 `parse()` 解析（校验 abi、错误行定位）；`ruc build --interface <file.ru> [-o out.rui]` 输出契约（默认 `<stem>.rui`，版本读同目录 `ru.toml`，默认 0.1.0）。
  - 测试：`interface_roundtrip`、`interface_rejects_bad_abi`、`interface_rejects_bad_line`（单测），`闭源库接口契约生成`（集成测试，含未导出函数诊断）。
  - 说明：Stage 1 / native_compiler 尚未认识 `#[export]` 属性，随 P6-5 一起同步。
- [x] **P6-5** 闭源二进制依赖：`ru.toml` 增加 `interface`/`entry`；`ruc check`/`build` 用 `.rui` 做类型与 `needs` 效果检查，VM 加载 `.rubc` 实现（无源码可编译运行）。
  - 已完成：`ru.toml` 的 `[package] interface = "lib.rui"` 字段（`src/manifest.rs`）；依赖目录声明 `interface` 时只读 `.rui` 与 `entry`（`.rubc`），不再收集 `.ru` 源码。
  - 已完成：`sema::check_with_externs` 登记 `.rui` 外部函数（`use 包名;` 被接受、按签名做参数个数检查、返回类型参与推导）；`bc::Bytecode::link` 把依赖 `.rubc` 链接进主模块（函数名改写为 `std::<包名>::<原名>`，常量池去重合并并重映射 `PUSH_CONST/GLOAD/GSTORE/CALL`）。
  - 已完成：`ruc check`/`run`/`build` 通过 `collect_dependency_bundle` 读入闭源库依赖；`ruc run-bc` 直接跑链接后的字节码。
  - 测试：`闭源库二进制依赖可编译运行`（生成 `.rui`+`.rubc` → 删源码 → 依赖工程 `check`/`run`/`build`/`run-bc` 输出 `42` 与 `hi rulang`；参数个数不对报 `.rui` 签名诊断）。
  - 待做：`needs` 效果超集校验（当前依赖调用的能力约束尚未强制）；Stage 1 / native_compiler 的 `#[export]`/`.rui` 同步。
- [x] **P6-6** 接口哈希即 ABI：产物头写入 `.rui` 内容哈希，加载与构建时不一致直接编译期报错。
  - 已完成：`bc::ABI_TAG`（`\0RUABI01` + 十六进制哈希）后缀；`Bytecode::encode_with_abi` / `bc::abi_of`；`decode` 兼容带后缀与不带后缀的 `.rubc`。
  - 已完成：`ruc build lib.ru -o lib.rubc` 在源码含 `#[export]` 时自动附加 `interface::exported_abi` 计算的签名哈希；消费方读取 `.rubc` 时与 `.rui` 的 `abi` 比对，不一致报 `interface abi mismatch`（缺后缀也报错并提示重建）。
  - 测试：`闭源库接口变更拒绝旧实现`（接口新增导出函数而 `.rubc` 未重建 → `ruc check` 失败并给出 abi mismatch）；`ruc self-host` 不动点仍通过。
- [x] **P6-7** 原生闭源库：`#[export]` 导出 C ABI，`ruc build --lib` 产出 `.a`/`.so`/`.dll` 并以 `.a` 静态链接。
  - 已完成：`ruc build --lib <file.ru> [-o libfoo.a]` —— 新增 `src/library.rs`：把 `#[export]` 函数按 SysV C ABI 编译为 x86-64 机器码（参数 `rdi/rsi/rdx/rcx/r8/r9`、返回值 `rax`），写出 ELF64 可重定位对象（ET_REL，`.text` + `.symtab` 局部/全局符号）再打成 `ar` 归档。
  - 支持子集：`int`/`bool` 参数与返回值、整数算术与比较、局部变量、分支循环、函数调用（含递归）与 `return`；字符串/容器/全局变量给出明确报错。
  - 消费方：`extern "C" { fn add(a: int, b: int) -> int; }` + `ruc build --native --static-lib libfoo.a app.ru -o app`（沿用 P2-4 的静态链接），运行输出与 VM 一致。
  - 测试：`静态库导出C_ABI函数可被extern调用`（同一份源码生成 `.rui` 校验签名、`.a` 静态链接后 `add(1,2)=3`、`fib(10)=55`）。
  - 待做：`.so`/`.dll` 动态库产物与 Windows/macOS 的 C ABI 导出、字符串/容器参数导出。
- [x] **P6-8** 契约与产物共同签名（ed25519），`ruc verify` 离线验签，防替换/降级。
  - 已完成：`src/signature.rs` —— 包摘要 = 按文件名排序后对每个文件 `sha256  名字\n` 拼接再 SHA-256，ed25519 签名绑定「`.rui` 契约 + 实现产物」；签名文本 `rusig1` 头 + `pubkey` / `digest` / `files` / `sig` 五行。
  - 已完成：`ruc sign <file>... --key <keyfile> [-o out.sig]`（默认 `<首个文件>.sig`）与 `ruc verify <file>... --sig <sigfile> [--pub <hex>]`；`ru.toml` 新增 `signature`/`pubkey` 字段，消费方加载闭源库时自动验签，公钥不匹配报 `does not match expected`。
  - 测试：单测 `sign_and_verify_roundtrip`、`tampered_artifact_is_rejected`、`wrong_key_is_rejected`、`order_of_files_does_not_matter`；集成测试 `闭源库签名与离线验签`（CLI 往返、`--pub` 不匹配、篡改产物 digest mismatch、带签名依赖可运行、篡改 `.rui` 后 `ruc check` 报 signature check failed）。
- [x] **P6-9** 验收：发布一个闭源库 + 示例工程，验证「无源码也能编译、运行、`--sandbox` 仍生效」。
  - 已完成：集成测试 `闭源库端到端验收` 覆盖完整链路——`ruc build --interface` 生成 `.rui`（含 `needs { std::fs }`）→ `ruc build` 生成 `.rubc` → `ruc keygen`/`ruc sign` 签名 → `ruc verify` 通过 → 打包目录只留 `.rui`/`.rubc`/`.sig`/`ru.toml`（断言无 `.ru`）→ 消费方工程 `ruc check`/`ruc run`/`ruc build`/`ruc run-bc` 输出 `42`/`720`/`true` → `--sandbox` 未授权时 `capability denied`、`--allow std::fs` 后恢复。
  - 说明：至此 P6 闭源库链路（P6-4 ~ P6-9）完成：契约、二进制依赖、ABI 哈希、C ABI 静态库、签名验签、端到端验收。

### GUI 技术储备（2027-01-02 调研，只做储备，不绑定具体平台 API）

> 通过 Win32 GUI 这条线反推出「语言/FFI 还缺什么」，按能力拆成独立条目，
> 不承诺具体 GUI 方案（老式 Win32 绑定只是其中一种，见 `docs/GUI技术储备.md`）。
> 原则：先把能力做成通用 FFI 能力，GUI 绑定/框架留给生态层。

- [x] **G-1 多库导入**：`extern "C"` 按库分组（`#[link("user32")]`），PE 按库名生成导入描述符。
  - 已完成（2027-01-02）：parser 支持 `#[link("user32")]` 属性（挂在 `extern "C" { ... }` 块前，写入
    `Node::Extern.lib`）；`ExternSig.lib` 经 `compile_target_with_link` 传到 `Gen.extern_libs`；
    `Image::add_extern_slot_in(name, lib)`（PeBuilder 记录每个 extern 的 DLL，未指定时仍为 `msvcrt.dll`），
    `pe.rs` 的 `build()` 按 DLL 名生成 `IMAGE_IMPORT_DESCRIPTOR`（同一 DLL 共用一份名字串）。
    测试 `windows多库导入按link分组`（user32/gdi32 两个链接库分别入库，符号 MessageBoxW/GetStockObject）。
  - 说明：目前每个 extern 一条描述符（IAT 槽按 16B 独立分配，带零终止项）；ELF/Mach-O 仍是符号级 GOT。
- [x] **G-2 extern 栈传参**：Win64 超过 4 个寄存器参数按 ABI 放到 `[rsp+32+8k]`（shadow space 之后）。
  - 已完成（2027-01-02）：`src/native.rs` 的 extern 调用按 ABI 分配 `shadow + 8*溢出参数` 栈空间，前 4 个走
    `rcx/rdx/r8/r9`，第 5 个起写入 `[rsp+32]`、`[rsp+40]`…；调用后恢复栈。非 shadow ABI（SysV/AArch64）
    仍保留 register limit 报错。测试 `win64_extern栈传参`（6 参数 extern 编译到 `--target windows` 并校验机器码里
    的 `mov %r10, 0x20(%rsp)` / `0x28(%rsp)`）。
- [x] **G-3 指针读写**：`unsafe` 内的 `ptr_read_u32/ptr_write_u32`（或 `*p` 解引用），现在只有 `malloc/free/cstr`。
  - 已完成（2027-01-02）：`std::core::ptr_read_u8/u16/u32/u64`、`std::core::ptr_write_u8/u16/u32/u64`（短别名同名）；
    `sema` 要求它们必须在 `unsafe { ... }` 内调用（否则 `call to ... must be inside an \`unsafe\` block`）。
    VM 用一段线性字节区模拟 malloc 出来的原始内存（`Vm::raw_mem`，地址 = `RAW_BASE + 偏移`），原生后端起
    `#[repr(C)]` 无关的裸读写指令（`load_u8/u16/u32/base`、`store_u8/u16/u32/base`）；越界/空指针报错误。
    测试 `指针读写内建与unsafe限制`（VM 与原生输出逐字节一致 + 非 unsafe 报错）。
  - 已完成（2027-01-02）：`*p` 解引用语法糖 —— 一元 `*` 解析为 `UnOp::Deref`，类型检查要求必须在 `unsafe` 块内
    （否则 `dereference \`*p\` must be inside an \`unsafe\` block`），代码生成把读降低为 `ptr_read_u64(p)`、
    把赋值目标 `*p = v` 降低为 `ptr_write_u64(p, v)`（机器字宽 8 字节）。测试并入 `指针读写内建与unsafe限制`。
  - 已完成（2027-01-02）：stage1 / native_compiler 前端同步 `*p`（`compile_prefix` 的 `*` 分支 + `is_assign_stmt`
    的 `*expr =` 扫描 + 赋值语句降低为 `ptr_write_u64`；native_compiler 另加 `unsafe_depth` 检查）。
    种子重建：native `4ea22370…`、stage1 `c202a54f…`（不动点校验通过）。
  - 已完成（2027-01-02）：stage1 补 `unsafe { ... }` 块与 `unsafe_depth` 计数（与 native_compiler 对齐）：
    `*p` 读写与 `ptr_read_*`/`ptr_write_*` 内建在 `unsafe` 外报
    `... must be inside an \`unsafe\` block`；stage1 种子 `9ba6d00f…`。
  - 待做：native_compiler 自带的 VM 模拟器（`ruc run` 由 rulang 编译器执行时）尚未实现该内建
    （原生代码生成已支持）。
- [ ] **G-4 结构体布局**：`#[repr(C)] struct` 的字段布局 + 字段访问（`#[repr(C)]` 目前只被接受，不生成布局）。
- [ ] **G-5 函数指针/回调**：取函数地址（与 P9-9 函数值一起设计；WNDPROC 类回调依赖它）。
- [ ] **G-6 UTF-16 编解码**：`std::encoding::utf16_encode/utf16_decode`（Win32 `W` 系列 API 用）。
- [ ] **G-7 Windows/macOS 静态库链接**：`--static-lib` 目前只有 Linux ELF 实现。

---

## P7 AI 可学习性

- [x] **P7-1** `ruc spec --json`（语法/类型/内建签名/错误码，版本化）。
  - 已完成：`src/spec.rs` + `ruc spec [--json]`，输出 edition、关键字、类型、能力、运算符、内建签名（229 条）、目标表与 `host_target`；集成测试 `语言规范可机读`。诊断错误码（error code）仍待 P7-2。
- [x] **P7-2** `ruc check --json` + 稳定错误码 + `help`/`fix` 字段 + `ruc explain`。
  - 已完成：`src/diag.rs` 诊断码表（`L###` 词法 / `P###` 语法 / `S###` 语义，共 46 条，含 help/fix）；`ruc check --json` 输出 `[{code,category,line,column,message,help,fix}]`；`ruc explain <code>`；`ruc spec --json` 补 `diagnostics` 表。测试：`诊断错误码与JSON输出`。
- [x] **P7-3** `ruc doc`（从 `///` 生成）。
  - 已完成：`src/doc.rs` + `ruc doc <file.ru> [--json]`：扫描 `///` 并关联紧随其后的 `fn` / `let` / `var` / `#[test] fn`，输出 Markdown 或 JSON；不改 lexer token 流；测试 `文档注释生成文档`。
- [x] **P7-4** 一页速查表、`SKILL.md`、agent 基准。
  - 已完成：`docs/cheatsheet.md`（含 10 个可编译示例，测试 `速查表示例可编译` 逐个 `ruc check`）、根目录 `SKILL.md`（命令/语法要点/工作流/常见诊断）、`docs/agent-benchmark.md`（10 个任务 + 验收命令与期望输出）。
- [x] **P7-5** 验收：只给速查表 + spec，AI 一次写出可编译常见程序。
  - 已完成：`tests/benchmark/t1.ru` … `t10.ru` 十个基准任务的参考实现 + 集成测试 `agent基准参考实现` 自动比对期望输出；t6/t7（option/result）走原生后端。
  - 顺带修复：`sema` 的内建返回类型按 canonical 名归并（`split`/`chars`/`keys` → `list`），使 `for x in split(...)` / `keys(m)` 能通过类型检查。

---

## P12 编辑器与 AI 集成（LSP / MCP，2027-01-02 调研）

> 已有机器可读入口：`ruc check --json`、`ruc ir --json`、`ruc spec --json`、`ruc doc`、`ruc explain`、`ruc serve`。
> LSP 给人用、MCP 给 AI 用、CLI+JSON 兜底；三者共用同一份 `--json` 输出。
>
> **2027-01-02 备注**：LSP / MCP 是其他项目的内容，暂不考虑 —— P12 其余条目搁置（已做的 P12-1/P12-2/P12-3 保留）。
> `study/` 目录已删除（属于其他电脑上的测试资料）。

- [x] **P12-1 `io::flush`**：`print` 是缓冲的，不换行发不出去；LSP 回写必须能立即 flush。
  - 已完成（2027-01-02）：`std::io::flush`（短别名 `flush`）内建；VM 刷 stdout/stderr，原生后端直接写
    syscall（无缓冲）故为 no-op。
- [x] **P12-2 `io::read_exact(n)`**（或原始字节 stdin 读取）：LSP 的 `Content-Length` 帧后面紧跟下一帧，
  - 已完成（2027-01-02）：`std::io::read_exact(n) -> str`（短别名 `read_exact`），按 n 字节从 stdin 精确读满；
    VM 走 `stdin().read_exact`，原生后端新增运行时 helper `rt_io_read_exact`（.bss 64KB 缓冲 + 逐字节 `OsRead`）。
  - 顺带修复：AArch64 `emit_read_stdin` 里 `clear(SYSV_ARG0)` 会把 `A0`（同一物理寄存器 x0）清掉，导致
    arm64 原生 `input()`/`read_exact` 读不到 stdin（现在先暂存 len 再搬运）。
  - native_compiler 的 `spec` JSON 已同步（种子 `449eabd6…`）。
- [x] **P12-3 `for` 遍历 `any`**：`let arr = json::parse(...); for d in arr {}` 报
  `for can only iterate over list/str/bytes/map, got any`，需要 `let arr: list = ...` 绕开。
  - 已完成（2027-01-02）：`sema` 的 `for` 迭代类型检查加入 `any`（循环变量类型为 `any`）；
    VM 侧工作正常（`for x in json::parse(...)`、`for k in json::parse("{...}")`）。测试 `for可以遍历any容器`。
  - 注：原生后端 `for k in map` 走 `map_get(int)` 时返回 0（原生 map 目前不支持按下标取键），
    属既有原生运行时缺口，另记。
- [ ] **P12-4 LSP 补全**：`hover`（`ruc doc`）、`definition`（`ir --symbols`）、`completion`（`spec --json`）。
- [ ] **P12-5 MCP server**：用同一份 `--json` 输出包一层（`check`/`ir`/`explain`/`spec` 工具）。
- [ ] **P12-6 tree-sitter 语法 / VS Code 扩展**（纯语法高亮与折叠，可选）。

---

## P9 工程化：构建缓存 / 模块 / 标准库拆分 / 自升级 / 域名

> `ruc` 已经承担 cargo 的角色：`build`、`check`、`test`、`run`、`bench`、`add`/`remove`、`tree`/`why`、
> `update`/`fetch`/`vendor`、`publish`、`lock`。与 cargo 的差距集中在：增量构建缓存、自升级、
> 多文件模块、标准库源码组织。本系列补齐这些。

- [x] **P9-9 函数值 / 闭包**（2027-01-02）：
  - 语法：函数名在表达式位置即函数值（`let f = add;`）；闭包字面量 `fn(x: int) -> int { ... }`；
    类型 `fn`；通过变量调用 `f(1, 2)`。
  - 字节码：新增 `OP_MAKE_FUNC`（b=函数名常量，c=捕获个数）与 `OP_CALL_VALUE`（c=参数个数）；
    函数值运行时是一张 list `[函数名, 捕获值...]`，VM 调用时把捕获值接到参数之后填入帧局部槽。
  - 闭包捕获按值：编译 lambda 时把外层局部变量登记为捕获槽（`capture_slot`），
    创建时压入捕获值（`OP_LOAD` 外层槽）再 `OP_MAKE_FUNC`。
  - 测试 `函数值与闭包`（函数值当参数传、从函数返回、捕获外层变量、两个加法器互不干扰）。
  - 原生后端（`--native`）：`OP_MAKE_FUNC` 构造 json 列表 `[函数名, 捕获值...]`，`OP_CALL_VALUE` 按名字
    在函数表里逐个比较（`json_eq`）后转成直接调用；参数按被调函数声明类型决定是否 `json_convert` 装箱；
    捕获值作为额外参数寄存器传入（`param_count` 含捕获槽，最大 6 个寄存器）；测试 `函数值与闭包` 已覆盖 VM + 原生。
  - 静态检查：函数值类型带签名 `fn(int,int)->int`（`fn_sig_type` / `fn_sig_parts`）；`Var`（函数名）与
    `Lambda` 推断出带签名的 fn 类型；`f(...)` 调用时校验参数个数与每个实参类型，报
    `call to \`f\` expects N arguments, got M (function value has type ...)` /
    `argument k of call to \`f\` has type \`T\`, but the function value expects \`U\``。
    裸 `fn` 注解仍按未知签名（不做检查）。测试 `函数值签名检查`（正例 + 错参数个数 + 错类型）。

- [x] **P9-1** 构建缓存 `target/`：按源文件内容哈希 + 编译器版本哈希缓存 `.rubc` 与原生对象，命中直接复用；`ruc build --cache-dir` 可指定，`ruc clean` 清空。
  - 已完成（2027-01-02）：`cmd_build` 以「编译器版本 + native/目标/配置/cpu/依赖库 + 源码摘要」做内容寻址，
    缓存文件 `<cache-dir>/<key>.rubc|bin`（默认 `.ruc/target`）；命中直接复用并打印 `cache hit`；
    `--cache-dir <dir>` 指定目录，`--no-cache` 跳过缓存；新增 `ruc clean [--cache-dir <dir>] [--json]`。
    测试 `构建缓存与ruc_clean`（首次 miss → 第二次 hit → 改源码后 miss → clean 清空）。
  - 待做：缓存目录上限与 LRU 淘汰（默认 256 MiB）尚未实现；当前按「整文件编译」为粒度，没有做函数级/逐文件增量。
- [x] **P9-2** 多文件模块：`mod foo;` 加载 `foo.ru`，`use pkg::sub::fn` 路径引用；依赖图与 `ruc tree` 一致。（已提前到第一档第 1 项）
  - 已完成（2027-01-02）：`src/parser.rs` 允许 `::` 函数名；`src/main.rs` 增加 `expand_modules`/`mangle_module_text`（源码级模块展开 + 名称改写）并接入 `compile_with_deps`/`cmd_check`/`cmd_test`；`collect_dependency_bundle` 给 path 依赖按包名加 `std::<包名>::` 前缀（不再扁平）；`sema` 放行 `use 用户模块;`；Stage 1 与 native_compiler 增加 `parse_fn_name`（允许 `::`）。`use std::collections;` 可用；设计见 `docs/模块系统设计.md`；测试 `mod命名空间与std_collections可用`；种子重建（native `6b41c573…`、stage1 `0f2e4935…`）。
  - 已完成（同日，模块系统补全）：`pub` 可见性（私有函数改名 `__p__<名>`）、单符号 `use foo::bar;`、内联 `mod foo { }`、`self::`/`super::`；`resolve_callee` 只对 std 模块短名加 `std::`；path 依赖函数视为导出；`std/collections.ru` 与 `std/bsp/pl011.ru` 导出函数标 `pub`；Rust/Stage1/native_compiler 解析器都接受 `pub`；测试 `mod高级特性pub_use单符号_内联块与super_self`；种子重建（native `d43a4070…`、stage1 `879561f1…`）。
  - 验收：一个 3 文件小工程可 `ruc build` 且与单文件等价。
- [x] **P9-3** 标准库源码拆分到 `std/`（`std/io.ru`、`std/json.ru` …，当前为单文件）：构建时按需合并；`ruc test examples std` 不变。
  - 已完成（2027-01-02，机制）：`use std::<name>;` 不再特判 `collections`，只要 `std/<name>.ru` 存在就按需合并并加上
    `std::<name>::` 前缀；`std_source_dir` 改为探测 `std/` 目录本身；`is_std_module_name` 加 `iter`。
    新增源码层标准库 `std/iter.ru`（sum / doubled / map_list）。测试 `标准库源码模块按需合并`。
  - 待做：内建（io/json/fs… 仍在 `src/stdlib.rs`）尚未拆成 `std/*.ru` 源码实现。
- [ ] **P9-4** 可选 LLVM 后端（开发期优化工具，不进入自举链）：把 IR 降到 LLVM IR 生成 `.o`，用于对比 CPU 优化收益；默认仍用自带后端。
  - 验收：至少一个基准在 LLVM 后端下更快，两后端输出一致。
- [ ] **P9-5** 发布流水线增强：多平台二进制、`ruc --version` 带 git commit、CHANGELOG 自动生成。
- [x] **P9-8** 构建配置档（`--profile dev|release`）设计：默认 `dev`（快编译、保留调试信息）；`release` 做内联/常量折叠等优化。**安全语义不随 profile 变化**——溢出检查、边界检查在 release 仍保留（与 Rust 关掉溢出检查的做法不同），需要关闭时必须显式 `--unsafe-checks`。当前无优化器，`--release` 暂为占位（等 P9-4 / 自带 peephole 之后再生效）。
  - 已完成（CLI 部分，2027-01-02）：`ruc build` 接受 `--profile dev|release`（非法值报 `unknown profile`），并提供 `--release` / `--dev` 简写；`release` 时在构建摘要行尾追加 ` [release]`，默认输出保持不变。测试 `原生产物可执行位与profile选项`。
  - 同批顺带：`ruc build --native` 在 Unix 上为产物补上可执行位（不再需要手动 `chmod +x`）。
- [x] **P9-6** 自升级：`ruc self-update [--check]` —— 读 GitHub Release 最新版本、按平台选择产物、下载后校验 `SHA256SUMS`、校验通过再原子替换自身；离线/校验失败时明确报错不覆盖。
  - 已完成：`src/selfupdate.rs`：读 `releases/latest`（`tag_name` + `assets`），按 `OS/ARCH` 选 `ruc-<os>-<arch>.tar.gz|.zip`，下载归档与其 `.sha256`，校验通过后 `tar -xf` 解包并原子替换（先写 `<target>.new` 再 rename，Unix 置 0755）。`https://` 走系统 `curl`，`http://` 用内置最简 HTTP GET（便于离线镜像与测试）。
  - 选项：`--check` 只打印 `current`/`latest`；`--base <url>` 指向镜像（读 `<base>/latest.json`）；`--install-to <path>` 指定替换目标（默认当前可执行文件）。
  - 测试：单测 `asset_name_has_platform_shape`、`json_fields_are_parsed`、`sha256_file_parses`；集成测试 `自升级检查与校验失败不改二进制`（本地 mock 发布服务：`--check` 输出、正常下载替换为 `NEWBIN`、坏校验和报 `checksum mismatch` 且原二进制保持 `ORIGINAL`）。
- [x] **P9-7** 域名 `rulanglabs.com` 落地：
  - 已完成：静态站点 `site/`（`index.html` 落地页：快速开始、下载、文档、注册表与签名说明；`CNAME` = `rulanglabs.com`），GitHub Pages 工作流 `.github/workflows/pages.yml`（push 到 main 且 `site/**` 变化时部署 `site/`）。
  - 已完成：官方注册表入口 `manifest::DEFAULT_REGISTRY = "https://rulanglabs.com/registry"`（`~/.ruc/config.toml` 未配置 default 时回落到它，仍可用 `--registry` 覆盖）；注册表索引拉取支持 `https://`（经系统 `curl`），不再因无 TLS 直接拒绝。
  - 测试：单测 `default_registry_is_rulanglabs`；集成测试 `域名站点与默认注册表`（CNAME、落地页链接、Pages 工作流）。
  - 待用户侧：在 Cloudflare DNS 把 `rulanglabs.com` CNAME 指向 `rulang-labs.github.io`，并在 GitHub 仓库 Settings → Pages 选择 GitHub Actions；注册表内容（`index/*.idx` + `store/<sha256>/`）后续按需发布到该路径。

---

## P11 语言对比借鉴（2027-01-02，变体化落地）

> 依据 `docs/语言对比与借鉴.md`（对比 `temp/blood`、`temp/rattle-main`、`temp/gpucc`）。
> **原则：只借思想、不照搬形态**——每一项都按 rulang「无宏、确定性、可自省、零依赖」的约束做变体。
> 参考：Blood 的增量/服务注入/所有权，Rattle 的契约/小可信核心，gpucc 的 daemon/定长 IR/函数级调度。

- [ ] **P11-1 增量构建缓存（Blood 增量检查的变体）**：`ruc build/check/test` 默认读写 `.ruc/target/`
  内容哈希缓存（key = 源文件内容哈希 + 编译器版本指纹 + 目标三元组 + profile）；
  `ruc test` 按「被测试函数的依赖指纹」跳过不可能变化的测试；`ruc clean` 清空。
  **不同点**：不做语言级 PCH，缓存只是 .rubc/对象文件的纯内容寻址存储，可随时删除、零正确性风险。
- [ ] **P11-2 显式 `#[derive(...)]`（Blood `@derive` 的无宏变体）**：属性只允许一个固定白名单
  （`json` / `eq` / `hash`），编译期展开为**可见的普通函数**（`ruc ir --symbols` 能列出、可被覆盖），
  不做任意代码生成。**不同点**：保持「无宏」，展开物可审计、可 diff。
- [ ] **P11-3 轻量契约（Rattle `requires/ensures` 的变体）**：函数体前可写
  `contract { requires <expr>; ensures <expr>; }`，在 **dev** 下插入运行时断言，编译期对常量实参可折叠，
  **不做形式化证明**；`ruc test` 必开。**不同点**：把证明降级为「断言 + 可测」，零依赖、零学习成本。
- [ ] **P11-4 结构化并发补强（Blood 的 race/parallel/timeout）**：`std::task` 增加
  `race(t1, t2)`、`timeout(n_ms, task)`、作用域块自动等待；保持「通道按值快照」的现有语义。
  **不同点**：不引入 async/await，任务仍是线程 + 通道。
- [ ] **P11-5 测试注入（Blood `provide` 的变体）**：`std::testing::stub("clock", fn)` 级别的最小替身，
  只覆盖 `std::time::now_ms` / `std::rand::int` / `std::env::get`；配合 `needs` 与 `--sandbox` 使用。
  **不同点**：不做完整服务层（layer/di）体系，避免引入隐式全局状态。
- [ ] **P11-6 无生命周期所有权（Blood view/mut/move 的变体）**：在 P1-2 区域/arena 之上补
  `view` 参数语义与「最后一次使用即结束借用」，明确文档化与 VM 的差异；
  **不同点**：不追求完全静态借用检查，保留动态标签作为兜底。
- [ ] **P11-7 受限泛型（不做 trait 的最小版）**：`fn map<T>(xs: list<T>, f: ...)` 仅支持
  「单态化 + 内建约束（整数/字符串/字节）」，无 trait 求解、无关联类型；为闭包（P9-9）铺路。
- [ ] **P11-8 daemon 升级（gpucc 思路的变体）**：`ruc serve` 增加内存 VFS + 函数级指纹缓存 +
  并行前端/后端（LPT 调度已有 `bench` 骨架）；客户端 `ruc remote` 只传哈希。
  **不同点**：仍单机、单进程；不依赖 GPU，先把「函数级独立编译单元」跑满 CPU。
- [ ] **P11-9 内置属性测试（Blood property-based testing 的变体）**：`#[property]` 标注函数，
  `ruc test` 自动用确定性随机输入跑 N 轮并在失败时做 shrinking；随机源走 `std::testing::seed` 保证可复现。
- [ ] **P11-10 `ruc fmt` 与 `ruc check --fix`（Go 的工具化体验）**：固定风格格式化（不改语义），
  `--fix` 只修可安全自动修复的诊断（未使用 `let`、可省略的类型标注等）。**不同点**：格式化不依赖外部工具、不改 AST 以外的东西。
- [ ] **P11-11 wasm32 体积目标（Blood 的 wasm 优势对照）**：`--target wasm32-wasi` 产物 gzip 后目标 < 30 KB
  （hello world）；只做静态段裁剪与共用运行时表，不做 LTO。
- [ ] **P11-12 可信核心清单（Rattle 的思路）**：在 `docs/可信核心.md` 记录「哪些代码产出的产物可被信任」：
  种子哈希、自举不动点、差分测试（VM vs 原生 vs 六平台）矩阵；CI 里做成可查询的表格。

---

## P10 去 Rust：Stage 0 退休（单语言维护）

> 方向：仓库长期只维护 **rulang 源码**；Rust Stage 0 只做“引导材料”，达到对齐后删除。
> 冷门平台不靠 Rust 兜底，而是靠 **由 rulang 编译器自己产出的原生种子二进制**（种子是产物，不是第二种源码）。
> 判定标准见 `docs/何时可以移除Rust.md`（B 级：不装 Rust 也能构建/运行/发布；C 级：从公开非 Rust 种子冷启动重建）。

- [x] **P10-1** Stage 1 / native_compiler CLI 对齐：补齐 Stage 0 现有子命令——`serve`、`remote`、`spec`、`explain`、`doc`、`targets`、`bindgen`、`ar`、`manifest`、`add/remove/tree/why/fetch/update/vendor`、`publish/yank`、`keygen`、`sign`、`verify`、`self-update`、`build --interface/--lib/--native --target`。
  - 已完成（部分）：`bootstrap/stage1/main.ru` 与 `bootstrap/native_compiler/main.ru` 支持 `#[export]` 属性与 `build <file> --interface [-o out.rui]`（签名 + `needs` 效果，abi = 签名文本 SHA-256 前 16 位，与 Stage 0 `src/interface.rs` 输出逐字节一致）；`native_compiler` 已有 `--target`（linux-x86-64 / linux-aarch64），新增测试 `原生种子支持target选项生成不同架构可执行文件` 校验 e_machine（62 / 183）。测试 `原生种子与Stage1支持接口生成`；两处种子已重建（native seed `5db4a38c…`、stage1 seed `1ab2e1a9…`）。
  - 已完成（部分）：`bootstrap/native_compiler/main.ru` 支持 `build <file> --lib [-o libfoo.a]`（rulang 版静态库）：独立于 `emit_function` 的 C ABI 子集代码生成（SysV x86-64：rdi/rsi/rdx/rcx/r8/r9 传参、rax 返回，机器栈求值）、ELF64 `ET_REL` 对象（`.text`/`.symtab` 局部+全局符号/`.strtab`/`.shstrtab`）与 `ar` 归档写出；与 Stage 0 `src/library.rs` 语义对齐（非逐字节相同）。测试 `原生种子支持build_lib静态库`（native 种子产出 `.a` → `ruc build --native --static-lib` 链接 → 输出 `3` / `55`）；native 种子重建 `3452601c…`。
  - 已完成：native_compiler 实现 `keygen` / `sign` / `verify`（rulang 版 ed25519：SHA-512、SHA-256、16 位 limb 域算术 mod 2^255-19、扩展坐标点乘、scalar mod L；与 Stage 0 `src/signature.rs` 的 `rusig1` 文本格式、bundle digest 互操作）。顺带修复两个 native_compiler 编译器 bug：① 参数类型为裸 `list`/`map`（未标元素类型）时 `list_element_type` 直接 panic（`expected list, got list`），现按 `any` 处理；② `$init` 中引用先前全局量时解析到已删除的局部槽位（`local slot is not initialized`），`find_local` 现跳过 `-1` 哨兵。测试 `原生种子支持keygen_sign_verify`（keygen/sign/verify、与 `ruc verify` 互操作、篡改报 digest mismatch）；native 种子重建 `66433cc2…`；`bootstrap/ed25519.ru` 保留为独立 RFC 8032 selftest 版本。
  - 已完成：native_compiler 实现 `doc [--json] <file.ru>` 与 `explain <code>`（rulang 版）：`///` 文档注释扫描生成 Markdown / JSON（含 `fn`/`let`/`var`/`#[test]` 声明名与签名提取），诊断码解释表与 Stage 0 `src/diag.rs` 的 DIAGNOSTICS 同步（50 条，含 L999/P999/S999 兜底）；两条命令的输出与 `ruc`（Rust）逐字节一致。测试 `原生种子支持doc与explain`；native 种子重建 `5ca7791a…`。
  - 已完成：native_compiler 实现 `targets [--json]`：列出本编译器当前可产出的两个原生目标（`linux-x86_64` / `linux-aarch64`，表格行与 Stage 0 逐字节一致）与 cpu_levels（JSON 结构对齐；其余平台目标待 P10-3 六平台种子补齐）；测试 `原生种子支持doc与explain` 内含 targets 断言；native 种子重建 `e32a7d30…`。
  - 已完成：native_compiler 实现 `ar <file.a> [--json]`（rulang 版 ar 解析：`!<arch>` 成员、`//` 长文件名表、ELF64 `.symtab` 符号提取；输出与 Stage 0 逐字节一致）；测试 `原生种子支持ar子命令`；native 种子重建 `0196f56d…`。
  - 已完成：native_compiler 实现 `spec [--json]`：完整语言规范（keyword/type/effect/operator/builtins 336 条/targets/cpu_levels/diagnostics 50 条），与 Stage 0 `src/spec.rs` 输出逐字节一致（`host_target` 按本机运行环境填入）；摘要输出亦逐字节一致。测试 `原生种子支持spec子命令`；native 种子重建 `cf6249c1…`。
  - 已完成：native_compiler 实现 `bindgen <header.h> [-o out.ru] [--json]`（rulang 版 C 头文件 → `extern "C"` 绑定生成，含 `--json` 结构化输出）；Stage 0 `ruc bindgen` 同步新增 `--json`（`src/bindgen.rs` 抽出 `collect()` 供生成与 JSON 共用）。顺带修复 native_compiler `emit_replace` 的运行期 bug（模式首字节相同但整体不匹配时输出垃圾字节：copy 阶段缺少逐字节比较循环）。测试 `原生种子支持bindgen子命令` 与 `原生编译器replace部分匹配`；native 种子重建 `95c80179…`。
  - 已完成：native_compiler 新增 `std::fs::is_dir` 内建（Stage 0 `stdlib.rs` 同步：VM 实现 + `builtin_arities`；native_compiler 侧：类型检查、`builtin_ret_type`、x64 运行期入口 `emit_is_dir`（openat O_DIRECTORY）、VM 解释器分支；内嵌 `spec` 数据同步重生成）；并在其上实现 `manifest [--json] <dir|ru.toml>`、`tree [dir]`、`why <package> [dir]`（ru.toml 子集解析、path 依赖递归解析、内容校验和 `sha256:<hex>`、依赖图 BFS），输出与 Stage 0 逐字节一致。测试 `原生种子支持manifest_tree_why`；native 种子重建 `703a5ba7…`。
  - 已完成：native_compiler 实现 `add` / `remove`（改 `[dependencies]` 依赖行并重写 `ru.lock`），Stage 0 同步新增 `--json`（`add --json` 输出 `{"name":…, "entry":…}`，`remove --json` 输出 `{"name":…}`）；输出、`ru.toml` 与 `ru.lock` 均与 Stage 0 逐字节一致。测试 `原生种子支持add_remove`；native 种子重建 `45a9db99…`。
  - 已完成：native_compiler 实现 `fetch` / `update` / `vendor`（含 `--json`）；Stage 0 同步新增 `--json`（`fetch` → `{"fetched":N,"cache_bytes":X}`、`update` → `{"updated":…}`、`vendor` → `{"vendored":N,"dir":…}`）；`vendor` 用 rulang 递归复制（原生种子 mkdir 不建父目录，先补 vendor 目录）。测试 `原生种子支持fetch_update_vendor`；native 种子重建 `f0ed48df…`。
  - 已完成：native_compiler 实现 `publish` / `yank`（本地注册表）：`mf_checksum_bytes` 复用内容校验和、`key_seed_from_file`/`ed_sign`/`ed_public_key` 生成签名、`mf_index_path`/`mf_read_index`/`mf_write_index`（版本号排序）读写 `index/<name>.idx`、`mf_copy_pkg` 复制到 `store/<sha256>/`；输出、index 与 store 与 Stage 0 逐字节一致。测试 `原生种子支持publish_yank`；native 种子重建 `5bdae5b2…`。
  - 已完成：native_compiler 实现 `self-update`（`--check` / `--base` / `--install-to`）：用 libc `system()` 调
    `curl` 下载 latest.json / 归档 / `.sha256`，`sha256sum` 校验（失败不改二进制），`tar -xf` 解包后 `cp`+`chmod`+`mv`
    原子替换；输出文案与 Stage 0 对齐（`current …` / `latest …` / `already up to date (…)` / `updated to … -> …`）。
    测试 `原生种子支持self_update子命令`；native 种子重建 `c557e2be…`。
  - 验收：同一组命令在 `ruc`（Rust）与 `bootstrap/native_compiler`（rulang）下参数、退出码、输出一致；测试逐条覆盖。
- [ ] **P10-2** 新语义对齐：`#[export]`、`.rui` 接口契约、闭源库依赖（`.rui` + `.rubc` 链接）、接口 ABI 哈希、ed25519 签名/验签全部在 rulang 编译器里实现。
  - 验收：闭源库端到端用例在 rulang 编译器下同样通过（`closure_e2e` 差分）。
- [ ] **P10-3** 六平台种子：windows/macos/linux × x86_64/aarch64 的原生种子由 rulang 编译器生成并随发布提供（`bootstrap/native_seed/<platform>/ruc` + `SHA256SUMS`），替代 Rust 版兜底。
  - 验收：每个平台的种子可独立编译自身达到不动点。
- [ ] **P10-4** 测试搬移：把 `cargo test` 的集成/自举/差分测试转成 `ruc test` 可跑的 rulang 测试或 `bootstrap/` 下的自举自检脚本；CI 增加 “rulang-only” job（无 cargo/rustc）。
  - 验收：CI 在未安装 Rust 的环境里跑通核心测试集。
- [ ] **P10-5** 引导链收敛：`bootstrap/seed_py`（Python）与原生种子二选一或都退役，只保留可审计的最小引导入口。
- [ ] **P10-6** Stage 0 退休：`src/*.rs`、`Cargo.toml` 移入 `archives/stage0-rust/`（或删除）；发布/CI/文档全面改为 rulang 编译器为主。

- 当前缺口（2027-01-02）：`bootstrap/stage1/main.ru` 支持 `build/check/ir/run/run-bc/test/bench/new/self-host`，`bootstrap/native_compiler/main.ru` 增加了 `serve/remote`；其余 CLI 与新语义（interface/lib/sign/verify/self-update 等）仍只在 Rust Stage 0 里。

---

## P8 GPU（远期）

- [x] **P8-1** G1：daemon 缓存/内存 VFS 完善（已有基础）。
  - 已完成：内容寻址缓存 + 32MB 修剪（`maybe_trim_cache`）、内存 VFS 改为带 LRU 上限（64 条目 / 4 MiB）；单测 `vfs_entries_are_bounded` 等。
- [ ] **P8-2** G2：monoid GPU 词法与顺序 oracle 对照。
  - 已完成（部分）：词法分块 oracle 单测 `lexer::monoid_oracle_tests::分块词法与整体词法一致`（在 token 边界的空白处切块后逐块 lex，拼合结果与整段 lex 一致）。
- [ ] **P8-3** G3：GPU 函数级代码生成。
- [ ] **P8-4** G4：常驻 GPU 编译。

---

## 实测反馈修复（2027-01-02）

来自另一台机器的 `ruc 0.0.1` 使用反馈，VM/语义层已修：

- [x] **#1 option/result 在 VM 未注册**：`stdlib.rs` 补 `option/result` 内建（some/none/ok/err/is_*/unwrap*/unwrap_err），VM 用两元素列表 `[tag, payload]` 表示；`OP_TRY`（`?`）实现提前返回。测试 `VM支持option与result内建和问号`。（原生后端 `str(option)` 输出仍与 VM 不一致，待修）
- [x] **#2 `#[test]` 不跑全局初始化**：`cmd_test` 在跑测试函数前先执行 `$init`。测试 `test函数执行全局初始化`。
- [x] **#3 `for k in map` 得到 unit**：VM `index_get` 对 map 的整数下标返回第 i 个键（字典序），`for` 脱糖遍历即可取键。测试 `for遍历map得到键`。
- [x] **#4 `let` 可被重新赋值**：`sema` 作用域改为 `(类型, 可变)`，对 `let` 赋值报 `cannot assign to immutable variable`。测试 `let不可重新赋值`。
- [x] **#5 全局量无类型标注推断成 any**：第二遍对未标注类型的全局量用初始化表达式推断。测试 `无类型标注的全局量从初始化推断`。
- [x] **#9 `for` 循环变量一律当 int**：循环变量类型跟随被迭容器（map→str、str→str、bytes→int、list→any、[T;N]→T）。测试见 `VM支持option与result内建和问号`。
- [x] **#10 `ruc check` / `ruc test` 不加载 path 依赖**：两者改为走 `collect_dependency_bundle`（合并依赖源码 + 外部契约签名）。测试 `check与test加载path依赖`。
- [ ] 已知未修：原生后端 `option/result` 的 `str()` 输出（与 VM 表示不一致）；无函数值/闭包（P9-9）。（`tcp_serve` 的限制已在 2027-01-02 后续批次解决：可绑 host、多线程、超时、完整请求。）
- [ ] 待查：native-compiled 编译器在展开「多个较大 mod 模块」时仍报 `runtime error: invalid argument`（已加入堆耗尽专用诊断 `runtime error: out of memory (heap exhausted)`，但最小复现仍报前者 → 不是堆耗尽，是另一处 guard；拆 main.ru 为 mod 的工作因此暂停，临时产物在 `/tmp/split_attempt2/`）。

### 第二轮实测反馈（2027-01-02）

- [x] **#11 `ruc test` 里 `task::spawn` 报 no bytecode snapshot**：`cmd_test` 给每个测试 Vm 设置 `bc_snapshot`。测试 `test里spawn任务可用`。
- [x] **#12 `task::send` 把 int 变量标成 moved**：仅对拥有所有权的类型（list/map/bytes/array）做 move 标记。测试 `task_send不影响int变量`。
- [x] **#13 `task::spawn` 不校验参数个数**：按目标函数 `param_count` 校验，不匹配报 `expects N argument(s), got M`。测试 `spawn参数个数不匹配报错`。
- [x] **#14 `wait_all()` 之后再 `join` 报错（与原生语义不一致）**：`wait_all` 把结果存入 `joined_results`，之后 `join` 仍可取回。测试 `wait_all后join仍可取回结果`。
- [x] **#16 `math::clamp(v, min, max)` 在 `min > max` 时让宿主 Rust panic**：改为返回错误 `math::clamp requires min <= max`。测试 `clamp参数顺序非法报错`。
- [ ] **#15** 原生 `--native` 并发程序在报告的 WSL2 环境 Segmentation fault：本环境（WSL2 同款）复测 `examples/concurrency.ru` 正常（`task results = 121, 484`），未复现；需在报错机器上进一步定位 `clone` 线程启动。

### 第三轮实测反馈（2027-01-02）

> 报告里的 4.1–4.5、5 与第二轮已修项重复（`b0c0096` 之前版本），本仓库已修；本轮新修：

- [x] **#6.1 自引用容器导致 `str` / `json::stringify` 爆栈**：`Value::to_display`、`value_eq`、`deep_clone` 加 64 层深度上限（超出显示 `...`），`json::stringify` 超深返回错误 `nesting too deep (limit 64)`。测试 `自引用容器与深嵌套json不爆栈`。
- [x] **#6.2 `json::parse` 无嵌套深度限制**：`JsonParser` 深度上限 64，超出报 `JSON nesting too deep (limit 64)`。
- [x] 顺带修复 `native::p1_region_tests` 偶发 `Text file busy`（并行 fork 继承写 fd，重试 ETXTBSY）。
- [x] 后续：`tcp_serve` 限制已解决（host/多线程/超时/完整请求）；仍开放 函数值/闭包（P9-9）、`mod` 命名空间（P9-2）。

---

## 验收命令速查

```bash
cargo build --offline
cargo test --offline
./target/debug/ruc test examples std
./target/debug/ruc check examples/hello.ru
./target/debug/ruc self-host
```

原生自检（Linux x86-64）：

```bash
./target/debug/ruc build --native bootstrap/stage1/main.ru -o /tmp/stage1
/tmp/stage1 check examples/hello.ru
/tmp/stage1 check bootstrap/stage1/main.ru
```
