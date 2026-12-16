#[inline(never)]
pub fn score(cells: &[u32], at: usize) -> u32 {
    let first = cells[at - 1]; // ligne 3
    let last = cells[cells.len() - at]; // ligne 4
    first * 31 + last
}

#[inline(never)]
pub fn ratio(cells: &[u32]) -> u32 {
    let total: u32 = cells.iter().sum();
    1000 / cells.iter().copied().min().expect("plateau vide") / (total / 100) // ligne 11
}
