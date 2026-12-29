pub fn zzmarker_quadruple(value: u32) -> u32 {
    zzmarker_shared::zzmarker_double(zzmarker_shared::zzmarker_double(value))
}
