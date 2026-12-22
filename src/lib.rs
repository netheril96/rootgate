#[cfg(not(target_os = "linux"))]
compile_error!("rootgate only supports Linux");

pub mod audit;
pub mod cli;
pub mod client;
pub mod executor;
pub mod operator;
pub mod policy;
pub mod protocol;
pub mod sanitize;
pub mod server;
pub mod socket;
pub mod types;
