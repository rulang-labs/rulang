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

#[needs(io, json)]
fn main() {
    println(greet("rulang"));
    println(json::stringify({"answer": 42}));
}
