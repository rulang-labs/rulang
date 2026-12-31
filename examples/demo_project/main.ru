// demo_project —— P6-2 示例工程入口
use std::io;
use std::json;

fn greet(name: str) -> str {
    return "Hello, " + name + "!";
}

#[test]
fn greet_works() {
    assert(greet("rulang") == "Hello, rulang!");
}

fn main() {
    needs { std::io, std::json }
    println(greet("rulang"));
    println(json::stringify({"answer": 42}));
}
