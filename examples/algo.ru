// algo.ru —— 容器、循环、递归与内置断言
use std::io;
use std::assert;

/// 快速排序（函数级独立编译单元示例）
fn quicksort(arr: list, lo: int, hi: int) -> unit {
    if lo >= hi { return; }
    let benchmark = get(arr, hi);
    var i = lo;
    var j = lo;
    while j < hi {
        if get(arr, j) < benchmark {
            let temporary = get(arr, i);
            set(arr, i, get(arr, j));
            set(arr, j, temporary);
            i = i + 1;
        }
        j = j + 1;
    }
    let temporary = get(arr, i);
    set(arr, i, get(arr, hi));
    set(arr, hi, temporary);
    quicksort(arr, lo, i - 1);
    quicksort(arr, i + 1, hi);
}

fn main() {
    needs { std::io }
    var array = [9, 3, 7, 1, 8, 2, 5, 4, 6];
    quicksort(array, 0, len(array) - 1);
    println("sorted = " + str(array));

    // 映射与键的确定性顺序
    let table = {"乙": 2, "甲": 1, "丙": 3};
    println("mapping = " + str(table));
    println("keys = " + str(keys(table)));

    // 短路逻辑
    if 1 < 2 && 3 < 4 {
        println("short-circuit AND works");
    }
    if false || true {
        println("short-circuit OR works");
    }
}
