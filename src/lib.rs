pub mod argon;

pub use argon::{ArgonParams, KEY_LEN, Key};
pub use argon2_rust::params::Memory;
