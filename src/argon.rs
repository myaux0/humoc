use std::fmt;

use argon2_rust::params::{Memory, TagLen};
use argon2_rust::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;

pub const fn mem_kib(n: u32) -> u32 {
    n
}

pub const fn mem_mib(n: u32) -> u32 {
    n << 10
}

pub const fn mem_gib(n: u32) -> u32 {
    n << 20
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgonParams {
    pub iterations: u32,
    pub parallelism: u8,
    pub memory: u32,
}

pub const DEFAULT_ARGON_PARAMS: ArgonParams = ArgonParams {
    iterations: 3,
    parallelism: 4,
    memory: mem_mib(256),
};

pub const LOW_ARGON_PARAMS: ArgonParams = ArgonParams {
    iterations: 3,
    parallelism: 4,
    memory: mem_mib(64),
};

pub const HIGH_ARGON_PARAMS: ArgonParams = ArgonParams {
    iterations: 3,
    parallelism: 4,
    memory: mem_gib(1),
};

pub const PARANOID_ARGON_PARAMS: ArgonParams = ArgonParams {
    iterations: 1,
    parallelism: 4,
    memory: mem_gib(2),
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgonError {
    Iterations,
    Parallelism,
    Memory { memory: u32, minimum: u32 },
}

impl fmt::Display for ArgonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            ArgonError::Iterations => {
                write!(f, "argon2: iterations must be >= 1")
            }
            ArgonError::Parallelism => {
                write!(f, "argon2: parallelism must be >= 1")
            }
            ArgonError::Memory { memory, minimum } => write!(
                f,
                "argon2: memory ({memory} KiB) must be at least 8*parallelism ({minimum} KiB)"
            ),
        }
    }
}

impl std::error::Error for ArgonError {}

impl ArgonParams {
    /// Проверяет базовые ограничения Argon2id.
    pub fn validate(&self) -> Result<(), ArgonError> {
        if self.iterations < 1 {
            return Err(ArgonError::Iterations);
        }
        if self.parallelism < 1 {
            return Err(ArgonError::Parallelism);
        }
        let minimum = 8 * u32::from(self.parallelism);
        if self.memory < minimum {
            return Err(ArgonError::Memory {
                memory: self.memory,
                minimum,
            });
        }
        Ok(())
    }

    pub fn hash(&self, password: &[u8], salt: &[u8]) -> Key {
        let params = Params::builder()
            .memory(Memory::kib(u64::from(self.memory)))
            .passes(self.iterations)
            .lanes(u32::from(self.parallelism))
            .tag_len(TagLen::bytes(Key::LEN as u64))
            .build()
            .expect("argon2: invalid params");

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; Key::LEN];
        argon2
            .hash_into(password, salt, &mut out)
            .expect("argon2: hashing failed");
        Key(out)
    }
}

pub fn new_argon_params(
    iterations: u32,
    parallelism: u8,
    memory: u32,
) -> Result<ArgonParams, ArgonError> {
    let params = ArgonParams {
        iterations,
        parallelism,
        memory,
    };
    params.validate()?;
    Ok(params)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Key([u8; Key::LEN]);

impl Key {
    pub const LEN: usize = 32;

    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    pub fn derive(&self, info: &str) -> Key {
        let hkdf = Hkdf::<Sha256>::from_prk(&self.0)
            .expect("key is a valid HKDF-SHA256 pseudorandom key");
        let mut out = [0u8; Self::LEN];
        hkdf.expand(info.as_bytes(), &mut out)
            .expect("32 bytes is a valid HKDF output length");
        Key(out)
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
    fn validate_rejects_zero_iterations() {
        let params = ArgonParams {
            iterations: 0,
            parallelism: 1,
            memory: 8,
        };
        assert_eq!(params.validate(), Err(ArgonError::Iterations));
    }

    #[test]
    fn validate_rejects_too_little_memory() {
        let params = ArgonParams {
            iterations: 1,
            parallelism: 2,
            memory: 15,
        };
        assert_eq!(
            params.validate(),
            Err(ArgonError::Memory {
                memory: 15,
                minimum: 16,
            })
        );
    }

    #[test]
    fn hash_and_derive_are_deterministic() {
        let params = new_argon_params(1, 1, 64).unwrap();
        assert_eq!(
            params.hash(b"password", b"somesalt"),
            params.hash(b"password", b"somesalt")
        );

        let key = params.hash(b"password", b"somesalt");
        assert_eq!(key.derive("space:main"), key.derive("space:main"));
        assert_ne!(key.derive("space:main"), key.derive("space:other"));
    }
}
