pub mod check;
pub mod control;
pub mod door;
pub mod names;
pub mod nets;
pub mod packet;
pub mod plan;
pub mod probe;
pub mod protocol;
pub mod relay;
pub mod resolve;
pub mod run;
pub mod selftest;
pub mod win;

pub fn random() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish()
}