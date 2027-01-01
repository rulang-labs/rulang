// math.ru —— 模块示例：导出函数用 pub，内部辅助函数保持私有。

/// 加法：示例导出函数
pub fn add(a: int, b: int) -> int {
    return a + b;
}

/// 阶乘：内部递归调用私有辅助函数
pub fn factorial(n: int) -> int {
    if n <= 1 { return 1; }
    return n * factorial(n - 1);
}

fn double(x: int) -> int { return x * 2; }

/// 用私有函数组合出的结果
pub fn doubled_add(a: int, b: int) -> int {
    return double(add(a, b));
}

#[test]
fn math_add_works() {
    assert(add(2, 3) == 5);
}
