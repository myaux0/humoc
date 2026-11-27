use std::fmt;

use argon2_rust::params::{Memory, ParamsBuilder, TagLen};
use argon2_rust::{Algorithm, Argon2, Error, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;

/// Длина ключа, байт.
pub const KEY_LEN: usize = 32;

/// Параметры Argon2id.
///
/// Обёртка над [`Params`] из `argon2-rust`: параметры валидируются один раз
/// при создании, а не при каждом хешировании.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgonParams(Params);

impl ArgonParams {
    /// 256 MiB, 3 прохода, 4 lane.
    pub const DEFAULT: Self = Self::preset(3, 4, Memory::mib(256));

    /// 64 MiB, 3 прохода, 4 lane.
    pub const LOW: Self = Self::preset(3, 4, Memory::mib(64));

    /// 1 GiB, 3 прохода, 4 lane.
    pub const HIGH: Self = Self::preset(3, 4, Memory::gib(1));

    /// 2 GiB, 1 проход, 4 lane.
    pub const PARANOID: Self = Self::preset(1, 4, Memory::gib(2));

    /// Создаёт параметры и сразу проверяет их корректность.
    pub fn new(iterations: u32, parallelism: u32, memory: Memory) -> Result<Self, Error> {
        Self::builder(iterations, parallelism, memory)
            .build()
            .map(Self)
    }

    /// Хеширует пароль с помощью Argon2id.
    pub fn hash(&self, password: &[u8], salt: &[u8]) -> Result<Key, Error> {
        let mut key = [0; KEY_LEN];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, self.0)
            .hash_into(password, salt, &mut key)?;
        Ok(Key(key))
    }

    const fn preset(iterations: u32, parallelism: u32, memory: Memory) -> Self {
        Self(Self::builder(iterations, parallelism, memory).build_or_panic())
    }

    const fn builder(iterations: u32, parallelism: u32, memory: Memory) -> ParamsBuilder {
        Params::builder()
            .memory(memory)
            .passes(iterations)
            .lanes(parallelism)
            .tag_len(TagLen::bytes(KEY_LEN as u64))
    }
}

impl Default for ArgonParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// 256-битный производный ключ.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key([u8; KEY_LEN]);

impl Key {
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Выводит дочерний ключ через HKDF-SHA256.
    pub fn derive(&self, info: &str) -> Self {
        let hkdf = Hkdf::<Sha256>::from_prk(&self.0)
            .expect("32-byte key is a valid HKDF-SHA256 pseudorandom key");
        let mut key = [0; KEY_LEN];
        hkdf.expand(info.as_bytes(), &mut key)
            .expect("KEY_LEN is a valid HKDF output length");
        Self(key)
    }
}

impl AsRef<[u8]> for Key {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; KEY_LEN]> for Key {
    fn from(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl From<Key> for [u8; KEY_LEN] {
    fn from(key: Key) -> Self {
        key.0
    }
}

impl fmt::LowerHex for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key({self:x})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_rejects_zero_iterations() {
        assert_eq!(
            ArgonParams::new(0, 1, Memory::kib(8)),
            Err(Error::TimeTooSmall)
        );
    }

    #[test]
    fn new_rejects_zero_parallelism() {
        assert_eq!(
            ArgonParams::new(1, 0, Memory::kib(8)),
            Err(Error::LanesTooFew)
        );
    }

    #[test]
    fn new_rejects_too_little_memory() {
        assert_eq!(
            ArgonParams::new(1, 2, Memory::kib(15)),
            Err(Error::MemoryTooLittle)
        );
    }

    #[test]
    fn hash_and_derive_are_deterministic() {
        let params = ArgonParams::new(1, 1, Memory::kib(64)).unwrap();
        let key = params.hash(b"password", b"somesalt").unwrap();

        assert_eq!(key, params.hash(b"password", b"somesalt").unwrap());
        assert_eq!(key.derive("space:main"), key.derive("space:main"));
        assert_ne!(key.derive("space:main"), key.derive("space:other"));
    }
}
