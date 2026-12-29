// stdlib_tour.ru —— 开箱即用的标准库展示（无需任何第三方依赖）
use std::io;
use std::json;
use std::hash;
use std::encoding;
use std::math;
use std::str;
use std::time;

fn main() {
    needs { std::io, std::json, std::hash, std::encoding, std::math }

    println("=== JSON ===");
    let data = json::parse("{\"名字\":\"如lang\",\"版本\":1,\"特性\":[\"快\",\"安全\"]}");
    println("parsed value = " + str(data));
    println("serialized again = " + json::stringify(data));

    println("=== hashing and encoding ===");
    println("sha256(\"rulang\") = " + hash::sha256("rulang"));
    println("fnv1a(\"rulang\")  = " + hash::fnv1a("rulang"));
    let encoding = encoding::base64_encode("中文与二进制");
    println("base64 = " + encoding);
    println("hex    = " + encoding::hex_encode("ru"));

    println("=== math and strings ===");
    println("sqrt(144) = " + str(math::sqrt(144)));
    println("pow(2, 10) = " + str(math::pow(2, 10)));
    println("gcd(48, 18) = " + str(math::gcd(48, 18)));
    println("joined = " + join(split("a,b,c", ","), "-"));
    println("Chinese character count = " + str(len("如lang语言")));
    println("current UTC = " + format_utc(time::now_ms()));
}
