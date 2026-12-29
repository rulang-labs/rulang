// tests.ru —— 用 #[test] 为 rulang 程序写测试（ruc test examples）
use std::assert;
use std::hash;
use std::str;

fn add(a: int, b: int) -> int {
    return a + b;
}

#[test]
fn test_addition() {
    assert::eq(add(2, 3), 5);
    assert::eq(add(-1, 1), 0);
}

#[test]
fn test_strings() {
    assert::eq(join(split("a,b,c", ","), "-"), "a-b-c");
    assert::eq(len("中文"), 2);
    assert::that(contains("rulang", "lang"));
}

#[test]
fn test_hash_determinism() {
    assert::eq(hash::sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert::eq(len(hash::fnv1a("ru")), 16);
    assert::eq(hash::fnv1a("ru"), hash::fnv1a("ru"));
}

fn main() {
    println("run ruc test examples to execute tests");
}
