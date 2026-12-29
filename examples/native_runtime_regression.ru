// 验证原生递归返回与十进制字符串转整数边界。
use std::assert;
use std::str;
use std::hash;
use std::encoding;

fn recursive_label(depth: int) -> str {
    if depth == 0 { return "递归完成"; }
    return recursive_label(depth - 1);
}

fn main() {
    needs { std::io, std::time }
    println(recursive_label(8));
    println(int("+42"));
    println(int("-9223372036854775808"));
    let mapping = {"首": 1, "中": 2, "尾": 3};
    del(mapping, "中");
    assert::that(len(mapping) == 2);
    assert::eq(has(mapping, "中"), false);
    assert::eq(get(mapping, "尾"), 3);
    assert::eq(str::len("甲乙"), 2);
    assert::eq(std::core::slice("abcdef", 1, 4), "bcd");
    assert::eq(str::find("alphabet", "pha"), 2);
    assert::that(str::contains("alphabet", "bet"));
    assert::that(str::starts_with("alphabet", "alp"));
    assert::that(str::ends_with("alphabet", "bet"));
    assert::eq(str::replace("aaaa", "aa", "b"), "bb");
    assert::eq(str::replace("甲甲", "甲", "乙"), "乙乙");
    assert::eq(str::replace("ab", "", "-"), "-a-b-");
    assert::eq(str::replace("abc", "z", "!"), "abc");
    assert::eq(str::replace("", "", "x"), "x");
    assert::eq(str::replace("abc", "x", ""), "abc");
    assert::eq(str::replace("abab", "ab", ""), "");
    assert::eq(str::trim("  清理\n"), "清理");
    let segment = str::split("a,b,,c", ",");
    assert::eq(len(segment), 4);
    assert::eq(get(segment, 2), "");
    assert::eq(str::join(segment, "/"), "a/b//c");
    assert::eq(str::ord("A"), 65);
    assert::eq(str::chr(65), "A");
    let character = str::chars("甲乙");
    assert::eq(len(character), 2);
    assert::eq(get(character, 1), "乙");
    let bytes = std::bytes::from_str("文本");
    assert::eq(len(bytes), 6);
    assert::eq(std::bytes::to_str(bytes), "文本");
    assert::eq(hash::fnv1a(""), "cbf29ce484222325");
    assert::eq(hash::fnv1a("hello"), "a430d84680aabd0b");
    assert::eq(hash::fnv1a("你好😀"), "70f279a87009820a");
    assert::eq(encoding::hex_encode(""), "");
    assert::eq(encoding::hex_encode("你好"), "e4bda0e5a5bd");
    assert::eq(encoding::hex_encode(42), "3432");
    assert::eq(encoding::hex_encode(true), "74727565");
    let start_time = std::time::now_ms();
    std::time::sleep_ms(2);
    assert::that(std::time::now_ms() >= start_time);
    assert::that(std::time::now_sec() >= 0);
    println(len(mapping));
    println(has(mapping, "中"));
    println(get(mapping, "尾"));
}
