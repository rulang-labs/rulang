use std::assert;

#[test]
fn test_fixed_array() {
    let values: [u8; 3] = [1, 2, 3];
    assert::eq(values[0], 1);
    assert::eq(values[2], 3);
}

fn main() {
    needs { std::io }
    let values: [u8; 3] = [1, 2, 3];
    println(str(values[0] + values[2]));
}
