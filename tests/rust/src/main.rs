// Programme Rust sans symboles (tests/rust_functions.lua) : les lignes des « panics » doivent situer ses fonctions.
mod board;

fn main() {
    let words: Vec<String> = std::env::args().collect();
    let cells: Vec<u32> = words.iter().map(|w| w.len() as u32).collect();
    println!("{}", board::score(&cells, words.len()));
    println!("{}", board::ratio(&cells));
    let mut sorted = words.clone();
    sorted.sort();
    println!("{:?} {:?}", sorted, std::fs::read_to_string("/nulle/part"));
}
