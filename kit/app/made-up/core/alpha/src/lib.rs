/// ```
/// assert_eq!(zzmarker_alpha::zzmarker_add(1, 2), 3);
/// ```
pub fn zzmarker_add(left: u32, right: u32) -> u32 {
    left + right
}

#[cfg(test)]
mod tests {
    #[test]
    fn zzmarker_adds() {
        assert_eq!(super::zzmarker_add(2, 2), 4);
    }
}
