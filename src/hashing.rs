//! Checksum hashers for artifact verification.
//!
//! Maps TEA algorithm names to streaming hashers, so digests are computed while a
//! download is written to disk.

use blake2::Blake2b;
use blake2::digest::consts::{U32, U48, U64};
use sha2::Digest;

use crate::error::{Error, Result};
use crate::models::ChecksumAlgorithm;

/// Algorithms considered too weak to rely on; verifying with them logs a warning.
pub(crate) const WEAK_ALGORITHMS: &[ChecksumAlgorithm] = &[ChecksumAlgorithm::Sha1];

/// A streaming hasher for one TEA checksum algorithm.
pub(crate) enum Hasher {
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Sha384(sha2::Sha384),
    Sha512(sha2::Sha512),
    Sha3_256(sha3::Sha3_256),
    Sha3_384(sha3::Sha3_384),
    Sha3_512(sha3::Sha3_512),
    Blake2b256(Blake2b<U32>),
    Blake2b384(Blake2b<U48>),
    Blake2b512(Blake2b<U64>),
    Blake3(Box<blake3::Hasher>),
}

impl Hasher {
    /// A fresh hasher for `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Error::Checksum`] for an algorithm the library does not know.
    pub(crate) fn new(algorithm: &ChecksumAlgorithm) -> Result<Self> {
        Ok(match algorithm {
            ChecksumAlgorithm::Sha1 => Self::Sha1(sha1::Sha1::new()),
            ChecksumAlgorithm::Sha256 => Self::Sha256(sha2::Sha256::new()),
            ChecksumAlgorithm::Sha384 => Self::Sha384(sha2::Sha384::new()),
            ChecksumAlgorithm::Sha512 => Self::Sha512(sha2::Sha512::new()),
            ChecksumAlgorithm::Sha3_256 => Self::Sha3_256(sha3::Sha3_256::new()),
            ChecksumAlgorithm::Sha3_384 => Self::Sha3_384(sha3::Sha3_384::new()),
            ChecksumAlgorithm::Sha3_512 => Self::Sha3_512(sha3::Sha3_512::new()),
            ChecksumAlgorithm::Blake2b256 => Self::Blake2b256(Blake2b::new()),
            ChecksumAlgorithm::Blake2b384 => Self::Blake2b384(Blake2b::new()),
            ChecksumAlgorithm::Blake2b512 => Self::Blake2b512(Blake2b::new()),
            ChecksumAlgorithm::Blake3 => Self::Blake3(Box::new(blake3::Hasher::new())),
            ChecksumAlgorithm::Other(name) => {
                return Err(Error::Checksum {
                    message: format!("unsupported checksum algorithm: {name:?}"),
                    algorithm: Some(name.clone()),
                    expected: None,
                    actual: None,
                });
            }
        })
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha1(h) => h.update(data),
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
            Self::Sha512(h) => h.update(data),
            Self::Sha3_256(h) => h.update(data),
            Self::Sha3_384(h) => h.update(data),
            Self::Sha3_512(h) => h.update(data),
            Self::Blake2b256(h) => h.update(data),
            Self::Blake2b384(h) => h.update(data),
            Self::Blake2b512(h) => h.update(data),
            Self::Blake3(h) => {
                h.update(data);
            }
        }
    }

    /// The lowercase hex digest.
    pub(crate) fn finalize_hex(self) -> String {
        match self {
            Self::Sha1(h) => hex::encode(h.finalize()),
            Self::Sha256(h) => hex::encode(h.finalize()),
            Self::Sha384(h) => hex::encode(h.finalize()),
            Self::Sha512(h) => hex::encode(h.finalize()),
            Self::Sha3_256(h) => hex::encode(h.finalize()),
            Self::Sha3_384(h) => hex::encode(h.finalize()),
            Self::Sha3_512(h) => hex::encode(h.finalize()),
            Self::Blake2b256(h) => hex::encode(h.finalize()),
            Self::Blake2b384(h) => hex::encode(h.finalize()),
            Self::Blake2b512(h) => hex::encode(h.finalize()),
            Self::Blake3(h) => h.finalize().to_hex().to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(algorithm: &ChecksumAlgorithm, data: &[u8]) -> String {
        let mut h = Hasher::new(algorithm).unwrap();
        h.update(data);
        h.finalize_hex()
    }

    #[test]
    fn known_vectors() {
        assert_eq!(
            digest(&ChecksumAlgorithm::Sha1, b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            digest(&ChecksumAlgorithm::Sha256, b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            digest(&ChecksumAlgorithm::Sha3_256, b"abc"),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            digest(&ChecksumAlgorithm::Blake2b256, b"abc"),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
        assert_eq!(
            digest(&ChecksumAlgorithm::Blake3, b"abc"),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
    }

    #[test]
    fn digest_lengths() {
        for (alg, hex_len) in [
            (ChecksumAlgorithm::Sha384, 96),
            (ChecksumAlgorithm::Sha512, 128),
            (ChecksumAlgorithm::Sha3_384, 96),
            (ChecksumAlgorithm::Sha3_512, 128),
            (ChecksumAlgorithm::Blake2b384, 96),
            (ChecksumAlgorithm::Blake2b512, 128),
        ] {
            assert_eq!(digest(&alg, b"abc").len(), hex_len, "{alg}");
        }
    }

    #[test]
    fn unknown_algorithm_is_rejected() {
        let err = Hasher::new(&ChecksumAlgorithm::Other("MD5".into())).err().unwrap();
        assert!(matches!(err, Error::Checksum { algorithm: Some(ref a), .. } if a == "MD5"));
    }
}
