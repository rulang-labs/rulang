// std/collections.ru —— 用 rulang 自身编写的高层集合工具
// 这些函数不依赖任何第三方库，可直接被 AI 作为写法范本学习。
use std::assert;

/// 线性查找：返回下标，未找到返回 -1
fn 查找(xs: list, 目标: any) -> int {
    var i = 0;
    while i < len(xs) {
        if get(xs, i) == 目标 { return i; }
        i = i + 1;
    }
    return -1;
}

/// 归并排序（返回新列表，不修改入参）
fn 归并(left: list, right: list) -> list {
    let out = [];
    var i = 0;
    var j = 0;
    while i < len(left) && j < len(right) {
        if get(left, i) <= get(right, j) {
            push(out, get(left, i));
            i = i + 1;
        } else {
            push(out, get(right, j));
            j = j + 1;
        }
    }
    while i < len(left) {
        push(out, get(left, i));
        i = i + 1;
    }
    while j < len(right) {
        push(out, get(right, j));
        j = j + 1;
    }
    return out;
}

/// 分治排序（稳定、确定性）
fn 排序(xs: list) -> list {
    let n = len(xs);
    if n <= 1 { return xs; }
    let mid = n / 2;
    return 归并(排序(slice(xs, 0, mid)), 排序(slice(xs, mid, n)));
}

/// 去重并保持首次出现顺序
fn 去重(xs: list) -> list {
    let out = [];
    var i = 0;
    while i < len(xs) {
        let v = get(xs, i);
        if 查找(out, v) < 0 { push(out, v); }
        i = i + 1;
    }
    return out;
}

#[test]
fn 测试排序与去重() {
    let 原 = [5, 2, 9, 2, 1, 5];
    assert::eq(排序(原), [1, 2, 2, 5, 5, 9]);
    assert::eq(去重(排序(原)), [1, 2, 5, 9]);
    assert::eq(查找(原, 9), 2);
    assert::eq(查找(原, 42), -1);
}
