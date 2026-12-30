#[test]
fn zzmarker_default_feature_on() {
    assert!(cfg!(feature = "def_on"));
}
