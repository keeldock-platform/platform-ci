fn main() {
    println!("{}", zzmarker_alpha::zzmarker_add(1, 1));
}

#[cfg(test)]
mod tests {
    #[test]
    fn zzmarker_tool_unit() {
        assert_eq!(zzmarker_alpha::zzmarker_add(1, 2), 3);
    }
}
