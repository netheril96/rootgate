#[cfg(not(target_os = "linux"))]
compile_error!("rootgate only supports Linux");

pub mod types;
