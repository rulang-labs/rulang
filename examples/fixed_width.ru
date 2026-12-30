use std::assert;

fn add_u32(a: u32, b: u32) -> u32 {
    return a + b;
}

#[test]
fn test_fixed_width_types() {
    assert::eq(add_u32(1, 2), 3);
}

#[test]
fn test_fixed_width_conversions() {
    assert::eq(u8(200), 200);
    assert::eq(i8(-100), -100);
}

fn main() {
    needs { std::io }
    println(str(add_u32(20, 22)));
}
