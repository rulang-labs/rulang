# rulang Agent 基准（从零写可运行程序）

> 目的：衡量"只给 `docs/cheatsheet.md` + `ruc spec --json`，AI 能否一次写出可编译、行为正确的
> rulang 程序"。任务按难度递增，每题都有可自动判分的验收命令与期望输出。
>
> 判定：`ruc check` 通过 + `ruc run` 的 stdout 与"期望输出"逐字一致。
> 全过的合格线：至少 8/10（P7-5 验收目标）。

## 任务列表

| # | 任务 | 验收命令 | 期望输出 |
|---|---|---|---|
| 1 | hello：打印 `Hello, rulang!` | `ruc run t1.ru` | `Hello, rulang!` |
| 2 | 迭代斐波那契：`fib(10)` | `ruc run t2.ru` | `55` |
| 3 | 列表求和：`[1,2,3,4]` 的和 | `ruc run t3.ru` | `10` |
| 4 | 字符串：把 `"a,b,c"` 按 `,` 切开再以 `|` 连接 | `ruc run t4.ru` | `a|b|c` |
| 5 | map：统计 `"a b a"` 各词出现次数，按键有序输出 | `ruc run t5.ru` | `a=2 b=1` |
| 6 | option：`first([])` 返回 `none`，`first([7])` 的 `?` 解包 | `ruc build --native t6.ru -o t6 && ./t6` | `7` |
| 7 | result：除零返回 `err`，正常返回 `ok` | `ruc build --native t7.ru -o t7 && ./t7` | `3` |
| 8 | json：`json::parse("[1,2,3]")` 取长度并 `stringify` | `ruc run t8.ru` | `3 [1,2,3]` |
| 9 | 并发：`task::spawn` 一个 worker 并用 `task::join` 取结果 | `ruc run t9.ru` | `42` |
| 10 | 文件：写文件再读回（`needs { std::fs }` 且 `--sandbox` 默认拒绝） | `ruc run t10.ru` | `ok` |

## 判分方式

```bash
# 对每个 tN.ru：
./target/debug/ruc check tN.ru          # 必须 ok
./target/debug/ruc run tN.ru            # stdout 必须等于期望输出
```

任务 10 需要 `--allow std::fs`（或在非沙箱模式运行），用于验证能力声明：

```bash
./target/debug/ruc run t10.ru --allow std::fs
./target/debug/ruc run --sandbox t10.ru   # 应被拒绝
```

## 参考实现

每个任务的参考实现见 `tests/benchmark/t1.ru` … `t10.ru`，由集成测试 `agent基准参考实现`
自动跑通并比对期望输出（t6/t7 走原生后端：VM 目前还没有 option/result 支持；
因 `?` 尚未在 Stage 1 自举编译器里实现，这些文件放在 `tests/` 而不是 `examples/`，
避免被 `ruc self-host` 的 examples 对照扫到）。

## 参考实现骨架（不直接给答案）

- 任务 2：`var a = 0; var b = 1; while i <= n { ... }`。
- 任务 5：`map` 按键有序，遍历 `keys(m)` 即可确定性输出。
- 任务 6/7：函数返回 `option`/`result`，用 `?` 提前返回。
- 任务 9：`task::spawn("worker", [21])` + `task::join(t)`。

## 记录表（每次评测填）

| 日期 | 模型 | 通过数 | 备注 |
|---|---|---|---|
| 2026-12-31 | 基准骨架建立 | — | 待首次评测 |
