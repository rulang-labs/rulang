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
    let 数据 = json::parse("{\"名字\":\"如lang\",\"版本\":1,\"特性\":[\"快\",\"安全\"]}");
    println("解析结果 = " + str(数据));
    println("重新序列化 = " + json::stringify(数据));

    println("=== 哈希与编码 ===");
    println("sha256(\"rulang\") = " + hash::sha256("rulang"));
    println("fnv1a(\"rulang\")  = " + hash::fnv1a("rulang"));
    let 编码 = encoding::base64_encode("中文与二进制");
    println("base64 = " + 编码);
    println("hex    = " + encoding::hex_encode("ru"));

    println("=== 数学与字符串 ===");
    println("sqrt(144) = " + str(math::sqrt(144)));
    println("pow(2, 10) = " + str(math::pow(2, 10)));
    println("gcd(48, 18) = " + str(math::gcd(48, 18)));
    println("拼接 = " + join(split("a,b,c", ","), "-"));
    println("中文长度 = " + str(len("如lang语言")));
    println("当前 UTC = " + format_utc(time::now_ms()));
}
