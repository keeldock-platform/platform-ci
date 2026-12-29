pub fn zzmarker_double(value: u32) -> u32 {
    value * 2
}

#[cfg(test)]
mod tests {
    #[test]
    fn zzmarker_doubles() {
        assert_eq!(super::zzmarker_double(2), 4);
    }
}
