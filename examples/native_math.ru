// 验证原生数学基础函数及有符号边界。
fn main() {
    needs { std::io }
    println(std::math::abs(-42));
    println(std::math::min(-9, 4));
    println(std::math::max(-9, 4));
    println(std::math::clamp(99, -5, 12));
    println(std::math::clamp(-99, -5, 12));
    println(std::math::pow(2, 10));
    println(std::math::pow(0, 0));
    println(std::math::gcd(-48, 18));
    println(std::math::gcd(0, 21));
    println(std::math::sqrt(0));
    println(std::math::sqrt(2));
    println(std::math::sqrt(15));
    println(std::math::sqrt(16));
    println(std::math::sqrt(9223372036854775807));
}
