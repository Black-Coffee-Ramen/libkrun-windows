#[cfg(target_os = "linux")]
pub static INIT_BINARY: &[u8] = include_bytes!(env!("KRUN_INIT_BINARY_PATH"));

#[cfg(not(target_os = "linux"))]
pub static INIT_BINARY: &[u8] = &[];
