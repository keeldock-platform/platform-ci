#[test]
fn zzmarker_with_feature() {
    assert!(cfg!(feature = "extra"));
}
