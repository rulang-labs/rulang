# rulang 速查表（一页版）

> 更完整的规范用 `ruc spec --json`，诊断解释用 `ruc explain <code>`，
> 文档注释用 `ruc doc <file.ru>`。

## 最小程序

```ru
use std::io;

fn main() {
    needs { std::io }
    println("Hello, rulang!");
}
```

## 变量与类型

```ru
fn main() {
    let n: int = 42;        // 不可重绑定
    var k = 0;              // 可重绑定，类型可省略
    k = k + 1;
    let s: str = "文本";
    let b: bool = true;
}
```

类型：`int`(i64) `bool` `str` `bytes` `list` `map` `unit` `any` `option` `result`；
固定宽度整数 `i8/i16/i32/i64/u8/u16/u32/u64`。

## 函数

```ru
fn add(a: int, b: int) -> int {
    return a + b;
}

fn main() {
    let x = add(1, 2);
}
```

形参与返回类型必须标注；无返回值写 `fn f(a: int) { ... }`。

## 控制流

```ru
fn main() {
    let xs = [1, 2, 3];
    for x in xs {
        if x > 1 {
            continue;
        }
    }
    var i = 0;
    while i < 3 {
        i = i + 1;
    }
}
```

## 容器

```ru
fn main() {
    let xs = [1, 2, 3];
    let m = {"a": 1, "b": 2};
    xs[0] = 9;
    let v = m["a"];
    let n = len(xs);
}
```

`map` 按键有序（确定性）；整数下标越界会报错。

## 字符串

```ru
fn main() {
    let s = "abc";
    let t = s + "def";
    let parts = split(t, "c");
    let joined = join(parts, "|");
    let up = upper(t);
    let n = len(t);
}
```

## 错误处理（option / result 与 `?`）

```ru
use std::option;

fn first(xs: list) -> option {
    if len(xs) == 0 {
        return option::none();
    }
    return option::some(xs[0]);
}

fn main() {
    let v = first([1, 2])?;
}
```

`?` 在失败时提前返回；要求函数返回类型是 `option` 或 `result`。

## 能力与沙箱

```ru
use std::io;

fn main() {
    needs { std::io }
    println("副作用必须在 needs 里声明");
}
```

`ruc run --sandbox file.ru` 只允许 `std::io` 与纯计算；`--allow std::fs` 放行对应能力。

## 并发（结构化任务）

```ru
use std::io;
use std::task;

fn worker(n: int) -> int {
    needs { std::task }
    return n * 2;
}

fn main() {
    needs { std::io, std::task }
    let t = task::spawn("worker", [21]);
    println(str(task::join(t)));
}
```

## 测试

```ru
use std::assert;

#[test]
fn test_add() {
    assert::eq(1 + 1, 2);
}
```

运行：`ruc test examples std`。

## 常用命令

| 命令 | 作用 |
|---|---|
| `ruc run x.ru` | 编译并运行（VM） |
| `ruc check x.ru` | 只检查，输出诊断 |
| `ruc check --json x.ru` | 结构化诊断（code/category/line/column/help/fix） |
| `ruc ir x.ru --json` | IR / 符号表 |
| `ruc test <dir>` | 执行 `#[test]` |
| `ruc build --native x.ru -o out` | 原生 AOT（当前平台） |
| `ruc targets` | 目标与 std 模块支持矩阵 |
| `ruc spec --json` | 语言规范（关键字/类型/内建/目标/诊断码） |
| `ruc doc x.ru` | 从 `///` 生成文档 |
| `ruc explain S016` | 解释诊断码 |
| `ruc self-host` | 自举不动点验证 |

## 常见错误码

| 码 | 含义 | 修法 |
|---|---|---|
| `S003` | 未知类型 | 看 `ruc spec` 的类型表 |
| `S010` | 变量标注与初始值类型不一致 | 改标注或改初始值 |
| `S016` | 使用已移动的值 | 用 `clone()` 复制 |
| `S017` | 未定义变量 | 用 `let`/`var` 声明 |
| `S012` | `for` 只能遍历 list/str/bytes/map | 换成可遍历容器 |
| `P001` | 少了一个 token | 检查 `;` `{}` `()` |
| `L010` | 字符串未闭合 | 补上 `"` |

完整码表：`ruc spec --json` 的 `diagnostics`。
