// std/iter.ru —— 序列辅助（源码层标准库：`use std::iter;` 时按需合并）
// 这些函数是「源码层标准库」的示范，列出在 std/ 下，不进入内建表。

/// 列表求和（元素转 int）
pub fn sum(xs: list) -> int {
    var total = 0;
    for x in xs {
        total = total + int(x);
    }
    return total;
}

/// 每个元素乘 2（返回新列表）
pub fn doubled(xs: list) -> list {
    let out = [];
    for x in xs {
        push(out, int(x) * 2);
    }
    return out;
}

/// 用函数值 f 做 map（P9-9 函数值）
pub fn map_list(xs: list, f: fn) -> list {
    let out = [];
    for x in xs {
        push(out, f(x));
    }
    return out;
}
