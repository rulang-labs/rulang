// Linux 原生标准输入示例。
fn main() {
    needs { std::io }
    println("received: " + input("enter text: "));
}
