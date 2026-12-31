// app_fizzbuzz.ru —— FizzBuzz 示例应用
use std::io;

fn fizzbuzz(n: int) -> str {
    if n % 15 == 0 { return "FizzBuzz"; }
    if n % 3 == 0 { return "Fizz"; }
    if n % 5 == 0 { return "Buzz"; }
    return str(n);
}

#[test]
fn fizzbuzz_cases() {
    assert(fizzbuzz(15) == "FizzBuzz");
    assert(fizzbuzz(3) == "Fizz");
    assert(fizzbuzz(7) == "7");
}

fn main() {
    needs { std::io }
    for i in 1..16 { print(fizzbuzz(i) + " "); }
    println("");
}
