// Linux 原生哈希与编码示例。
fn main() {
    needs { std::hash, std::encoding }
    println(fnv1a("rulang"));
    println(sha256("abc"));
    println(sha256("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    println(hex_encode("甲😀"));
    println(text_of(hex_decode(hex_encode("甲😀"))));
    println(base64_encode("rulang😀"));
    println(text_of(base64_decode(base64_encode("rulang😀"))));
    println(base64_encode("f"));
    println(text_of(base64_decode("Zg==")));
    println(text_of(base64_decode("YWJj")));
}
