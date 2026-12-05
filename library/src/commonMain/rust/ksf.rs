use argon2::{Algorithm, Argon2, Params, Version};

use crate::error::ExportedOpaqueError;

/// Weakest memory cost accepted, in KiB: the OWASP minimum for Argon2id.
const MIN_MEMORY_KIB: u32 = 19 * 1024;
/// Weakest memory cost times iterations accepted: OWASP's 19 MiB with 2 passes.
const MIN_MEMORY_PASSES: u64 = 2 * MIN_MEMORY_KIB as u64;
/// Largest memory cost accepted, in KiB, just under 2 GiB. Larger allocations abort the process
/// on many devices instead of failing.
const MAX_MEMORY_KIB: u32 = (1 << 21) - 1;
const MAX_ITERATIONS: u32 = 64;
const MAX_PARALLELISM: u32 = 64;

/// How the password is stretched with Argon2id before the OPRF, on the client.
///
/// Registration and every later login of an account must use the same setting: another setting
/// fails exactly like a wrong password. The server does not need it, but it is a good place to
/// store which setting an account registered with.
#[derive(Clone, Debug, uniffi::Enum)]
pub enum KeyStretching {
    /// Argon2id with 64 MiB, 3 iterations and 4 lanes. The same as `"memory-constrained"`, the
    /// default of `@serenity-kit/opaque`.
    MemoryConstrained,
    /// Argon2id with custom costs. Memory must be at least 19 MiB, memory times iterations at
    /// least 38 MiB, and memory under 2 GiB.
    Custom {
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    },
}

impl KeyStretching {
    /// Builds the Argon2id instance, or fails with `InvalidInput` for weak or invalid costs.
    pub(crate) fn argon2(&self) -> Result<Argon2<'static>, ExportedOpaqueError> {
        let (memory_kib, iterations, parallelism) = match *self {
            KeyStretching::MemoryConstrained => (1 << 16, 3, 4),
            KeyStretching::Custom {
                memory_kib,
                iterations,
                parallelism,
            } => (memory_kib, iterations, parallelism),
        };
        let acceptable = (MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&memory_kib)
            && (1..=MAX_ITERATIONS).contains(&iterations)
            && (1..=MAX_PARALLELISM).contains(&parallelism)
            && u64::from(memory_kib) * u64::from(iterations) >= MIN_MEMORY_PASSES;
        if !acceptable {
            return Err(ExportedOpaqueError::InvalidInput);
        }
        let params = Params::new(memory_kib, iterations, parallelism, None)
            .map_err(|_| ExportedOpaqueError::InvalidInput)?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn custom(memory_kib: u32, iterations: u32, parallelism: u32) -> KeyStretching {
        KeyStretching::Custom {
            memory_kib,
            iterations,
            parallelism,
        }
    }

    #[test]
    fn memory_constrained_matches_serenity_kit() {
        let argon2 = KeyStretching::MemoryConstrained.argon2().unwrap();
        let params = argon2.params();
        assert_eq!(
            (params.m_cost(), params.t_cost(), params.p_cost()),
            (65536, 3, 4)
        );
    }

    #[test]
    fn accepts_owasp_minimums() {
        assert!(custom(19 * 1024, 2, 1).argon2().is_ok());
        assert!(custom(46 * 1024, 1, 1).argon2().is_ok());
    }

    #[test]
    fn rejects_weak_or_invalid_costs() {
        assert!(custom(19 * 1024 - 1, 4, 1).argon2().is_err());
        assert!(custom(19 * 1024, 1, 1).argon2().is_err());
        assert!(custom(64 * 1024, 0, 1).argon2().is_err());
        assert!(custom(64 * 1024, 3, 0).argon2().is_err());
        assert!(custom(1 << 21, 1, 1).argon2().is_err());
        assert!(custom(64 * 1024, 65, 1).argon2().is_err());
    }
}
