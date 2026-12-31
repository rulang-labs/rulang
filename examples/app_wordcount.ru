// app_wordcount.ru —— 词频统计示例应用
use std::io;
use std::json;

fn word_counts(text: str) -> map {
    let counts = {};
    for w in split(trim(text), " ") {
        if len(w) == 0 { continue; }
        if has(counts, w) { set(counts, w, get(counts, w) + 1); }
        else { set(counts, w, 1); }
    }
    return counts;
}

#[test]
fn wordcount_basic() {
    let c = word_counts("a b a c a");
    assert(get(c, "a") == 3);
    assert(get(c, "b") == 1);
}

fn main() {
    needs { std::io, std::json }
    let c = word_counts("to be or not to be");
    println(json::stringify(c));
}
