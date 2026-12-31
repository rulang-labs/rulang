---
name: rulang
description: Write, check, run, test and build rulang (.ru) programs; debug rulang diagnostics. Use when the task involves the rulang language, its compiler `ruc`, or this repository.
---

# rulang skill

本技能说明如何用最少上下文写出正确的 rulang 程序与操作 `ruc`。

## 关键命令

| 命令 | 用途 |
|---|---|
| `cargo build --offline` | 构建编译器（约 3 秒） |
| `./target/debug/ruc check x.ru` | 检查语法与语义 |
| `./target/debug/ruc check --json x.ru` | 结构化诊断（code/category/line/column/help/fix） |
| `./target/debug/ruc run x.ru` | 编译并执行（VM） |
| `./target/debug/ruc test examples std` | 跑 `#[test]` |
| `./target/debug/ruc ir x.ru --json` | 看 IR |
| `./target/debug/ruc build --native x.ru -o out` | 原生 AOT |
| `./target/debug/ruc spec --json` | 机器可读语言规范（含诊断码表） |
| `./target/debug/ruc explain <code>` | 解释一个诊断码 |
| `./target/debug/ruc doc x.ru --json` | 从 `///` 生成文档 |
| `./target/debug/ruc self-host` | 自举不动点验证 |

## 语言要点（先看这里，再看文档）

- 文件后缀 `.ru`；入口 `fn main()`；形参和返回类型必须标注。
- 注释 `//`、`/* 可嵌套 /* */ */`、`///` 文档注释。
- `let` 不可重绑定，`var` 可重绑定；`int`(i64)、`bool`、`str`、`bytes`、`list`、`map`、`unit`、`any`、`option`、`result`。
- 无宏、无隐式转换、无全局可变；`map` 按键有序（确定性）。
- 副作用要在函数体开头声明：`needs { std::io }`；`--sandbox` 下只有 `std::io` 与纯计算。
- `std` 开箱即用：`std::io/fs/str/bytes/math/rand/hash/encoding/json/time/env/net/task/assert/mmio`。
- 所有权：`list`/`map`/`bytes` 赋值即 move；要两份用 `clone()`。
- `?` 用于 `option`/`result` 的错误提前返回。
- 并发：`task::spawn("fn名", [参数])` / `task::join(id)` / `task::chan()` …

完整一页版：`docs/cheatsheet.md`；完整规范：`ruc spec --json`。

## 工作流（推荐顺序）

1. 写或改 `.ru` 文件。
2. `./target/debug/ruc check x.ru`；若失败，先看诊断码，`ruc explain <code>` 或对照 `ruc spec --json` 的 `diagnostics`。
3. `./target/debug/ruc run x.ru` 验证行为。
4. 需要 TypeScript 级别的回归：写 `#[test]` 函数，`ruc test <文件或目录>`。
5. 改了 `src/` 后固定跑：`cargo test --offline`、`./target/debug/ruc test examples std`、`./target/debug/ruc self-host`。

## 常见诊断（速记）

- `S016` 使用已移动的值 → 加 `clone()`。
- `S010` 类型标注与初始值不一致 → 改标注或初始值。
- `S003` 未知类型 → 看 `ruc spec --json` 的 `types`。
- `S017` 未定义变量 → 先 `let`/`var` 声明。
- `S012` `for` 只能遍历 list/str/bytes/map。
- `P001` 缺少 token（`;` `{` `}` `(` `)`）。
- `L010` 字符串没闭合。

## 不要做

- 不要引入宏、隐式转换或魔法语法（语言没有）。
- 不要修改 `temp/`（参考仓库，只读）。
- 不要依赖未声明的随机性/时间/文件（会被 `--sandbox` 拒绝）。
- 改 `src/opcode.rs` / 语义 / 工具链输出时要同步 `bootstrap/stage1/main.ru`。
