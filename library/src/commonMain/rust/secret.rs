use std::sync::Arc;

use hkdf::Hkdf;
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::ExportedOpaqueError;

/// Longest key `derive` can produce: 255 blocks of SHA-512, the HKDF limit.
const MAX_DERIVED_LENGTH: u32 = 255 * 64;

/// A secret key held by Rust and wiped when the object is closed or collected.
///
/// Keys are not returned as plain byte arrays so that they don't end up in logs: the Kotlin
/// records print the contents of their byte arrays in `toString`. Prefer `derive` and
/// `constant_time_equals` to taking the bytes out.
#[derive(uniffi::Object)]
pub struct SecretKey(Zeroizing<Vec<u8>>);

#[uniffi::export]
impl SecretKey {
    /// Returns a copy of the key bytes, for APIs outside this library. Wipe the copy when no
    /// longer needed.
    pub fn bytes(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    /// The key length in bytes.
    pub fn size(&self) -> u32 {
        self.0.len() as u32
    }

    /// Derives a key of `length` bytes for one purpose, named by `info`, with HKDF-SHA512.
    ///
    /// Use a distinct `info` per purpose, such as `"myapp/v1/encryption"` and
    /// `"myapp/v1/authentication"`, rather than using this key directly for several. The same
    /// key and `info` always give the same result. Fails with `InvalidInput` if `info` is empty
    /// or `length` is 0 or more than 16320.
    pub fn derive(
        &self,
        info: Vec<u8>,
        length: u32,
    ) -> Result<Arc<SecretKey>, ExportedOpaqueError> {
        if info.is_empty() || length == 0 || length > MAX_DERIVED_LENGTH {
            return Err(ExportedOpaqueError::InvalidInput);
        }
        let mut okm = Zeroizing::new(vec![0u8; length as usize]);
        Hkdf::<Sha512>::new(None, &self.0)
            .expand(&info, &mut okm)
            .map_err(|_| ExportedOpaqueError::InvalidInput)?;
        Ok(Arc::new(SecretKey(okm)))
    }

    /// Whether `other` holds the same bytes, compared in constant time so that the comparison
    /// does not reveal how many leading bytes match. Use this instead of `contentEquals`.
    /// Only the lengths are compared in variable time.
    pub fn constant_time_equals(&self, other: Vec<u8>) -> bool {
        let other = Zeroizing::new(other);
        self.0.len() == other.len() && bool::from(self.0.ct_eq(&other))
    }

    /// Whether `other` is the same key, compared in constant time.
    pub fn constant_time_equals_key(&self, other: Arc<SecretKey>) -> bool {
        self.0.len() == other.0.len() && bool::from(self.0.ct_eq(&other.0))
    }
}

/// Moves a secret out of a fixed-size array into a [`SecretKey`], then wipes the array.
pub(crate) fn take_secret(secret: &mut [u8]) -> Arc<SecretKey> {
    let key = Arc::new(SecretKey(Zeroizing::new(secret.to_vec())));
    secret.zeroize();
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_is_deterministic_and_separated_by_info() {
        let key = SecretKey(Zeroizing::new(vec![7u8; 64]));
        let a = key.derive(b"a".to_vec(), 32).unwrap();
        let a2 = key.derive(b"a".to_vec(), 32).unwrap();
        let b = key.derive(b"b".to_vec(), 32).unwrap();
        assert_eq!(a.bytes(), a2.bytes());
        assert_ne!(a.bytes(), b.bytes());
        assert_eq!(a.size(), 32);
    }

    #[test]
    fn derive_rejects_bad_arguments() {
        let key = SecretKey(Zeroizing::new(vec![7u8; 64]));
        assert!(key.derive(Vec::new(), 32).is_err());
        assert!(key.derive(b"a".to_vec(), 0).is_err());
        assert!(key.derive(b"a".to_vec(), MAX_DERIVED_LENGTH + 1).is_err());
        assert!(key.derive(b"a".to_vec(), MAX_DERIVED_LENGTH).is_ok());
    }

    #[test]
    fn constant_time_equals_compares_contents_and_length() {
        let key = SecretKey(Zeroizing::new(vec![1, 2, 3]));
        assert!(key.constant_time_equals(vec![1, 2, 3]));
        assert!(!key.constant_time_equals(vec![1, 2, 4]));
        assert!(!key.constant_time_equals(vec![1, 2]));
    }
}
