use std::collections::HashMap;

pub fn summarize(values: &[i32]) -> i32 {
    let mut acc = 0;
    for &v in values {
        if v > 0 && v < 100 {
            acc += v;
        }
    }
    let _map: HashMap<&str, i32> = HashMap::new();
    match acc {
        0 => 0,
        n => n,
    }
}
