// tests.ru —— 用 #[test] 为 rulang 程序写测试（ruc test examples）
use std::assert;
use std::hash;
use std::str;

fn 加(a: int, b: int) -> int {
    return a + b;
}

#[test]
fn 测试加法() {
    assert::eq(加(2, 3), 5);
    assert::eq(加(-1, 1), 0);
}

#[test]
fn 测试字符串() {
    assert::eq(join(split("a,b,c", ","), "-"), "a-b-c");
    assert::eq(len("中文"), 2);
    assert::that(contains("rulang", "lang"));
}

#[test]
fn 测试哈希确定性() {
    assert::eq(hash::sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert::eq(len(hash::fnv1a("ru")), 16);
    assert::eq(hash::fnv1a("ru"), hash::fnv1a("ru"));
}

fn main() {
    println("运行 ruc test examples 执行测试");
}
