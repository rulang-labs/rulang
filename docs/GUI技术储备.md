# GUI 技术储备（2027-01-02）

> 本文只是**技术储备清单**：借「在 Windows 上做 GUI 还缺什么」这个视角，反推 rulang 的
> FFI 基础能力缺口。不承诺具体的 GUI 方案或绑定（老式 Win32 绑定只是一种路线，可能不划算），
> 目标是把缺口拆成通用的语言/FFI 能力，按优先级补上；真正的 GUI 绑定留给生态层。
>
> 对应 TODO：`docs/开发TODO.md` 的「GUI 技术储备」小节（G-1 ~ G-7）。

## 1. 现状速览

| 能力 | 现状 |
|---|---|
| Windows 原生目标 | ✅ `windows-x86_64` / `windows-aarch64`（PE64，零外部工具链） |
| FFI 语法 | ✅ `extern "C" { ... }`、`unsafe { ... }`、`*T`、`null_ptr()`/`cstr()`/`malloc`/`free` |
| 能力声明 | ✅ `#[needs(ffi)]` + 沙箱 `--allow ffi:<lib>` |
| 头文件绑定 | ⚠ `ruc bindgen` 只生成函数原型（跳过结构体、宏、typedef） |
| C ABI 静态库 | ⚠ `ruc build --lib` 只产 ELF（Linux），Windows 目标没有 |

## 2. 一个 GUI 骨架需要什么（抽象后）

不管哪个平台的 GUI，基本都需要下面这些能力：

1. 调**多个系统库**里的函数（user32 / gdi32 / kernel32，或 X11 / Cocoa 的等价物）
2. 有些函数参数很多（> 4 个），要能走**栈传参**
3. 传**结构体**并按布局读写字段（窗口类、消息、绘制上下文…）
4. 注册**回调函数指针**（窗口过程、事件处理）
5. 字符串常是 **UTF-16**（Windows `W` 系列）
6. 渲染 / 合成可能需要 **COM / vtable**（Direct2D、DirectWrite、WIC）
7. 打包成**静态库**给别人链接

## 3. 逐项对照：rulang 现在缺什么

| 需要 | 现状 | 结论 |
|---|---|---|
| 多库导入（user32 / gdi32 / kernel32） | ✅ 已支持：`#[link("user32")]` 按库生成导入描述符 | G-1 已完成 |
| 栈传参（Win64 只有 4 个寄存器参数） | ✅ 已支持：第 5 个起写入 `[rsp+32+8k]` | G-2 已完成 |
| 指针读写（往结构体字段写值） | ⚠ 有 `malloc/free/cstr`，无 deref / poke | **G-3** |
| 结构体（`WNDCLASSEXW` / `MSG` / `RECT`…） | ❌ 没有 `struct` 定义（`#[repr(C)]` 只被接受，不生成布局） | **G-4** |
| 函数指针（WNDPROC 回调） | ❌ 没有函数值，也不能取函数地址 | **G-5**（与 P9-9 一起设计） |
| UTF-16 转换 | ❌ 只有 UTF-8 `str` | **G-6** |
| COM / vtable（Direct2D / WIC） | ❌ 不支持 | 很后期 |
| Windows 静态库链接 | ❌ 仅 Linux 实现 | **G-7** |
| 本地 HTTP + 浏览器做 UI（webview） | ❌ native Windows 的 `std::net` 编译期拒绝 | 走 VM 模式可以 |
| 控制台 TUI | ✅ ANSI 转义 + `print` 现在就能做 | 无需新能力 |

## 4. 建议的作用顺序（只做储备，不阻塞当前主线）

1. **G-3 指针读写 + G-4 结构体布局** —— 没有它们连 Win32 结构体都填不出来
2. **G-5 函数指针** —— 回调
3. **G-1 多库导入 + G-2 栈参数** —— 真正调得动系统 API
4. **G-6 UTF-16**
5. 之后再谈 Direct2D / COM、或转身做 webview / TUI

> 底层原则不变：这些能力都属于通用 FFI，不是专门的 GUI 代码；核心源码保持英文 ASCII，
> 不引入宏 / 隐式行为，副作用仍需 `#[needs(...)]` 声明。
