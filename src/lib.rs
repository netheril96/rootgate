#[cfg(not(target_os = "linux"))]
compile_error!("rootgate only supports Linux");

pub mod policy;
pub mod protocol;
pub mod sanitize;
pub mod types;
