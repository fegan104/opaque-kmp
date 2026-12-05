use opaque_ke::errors::{InternalError, ProtocolError};
use std::fmt;

#[derive(Debug, uniffi::Error)]
#[uniffi::export(Display)]
pub enum ExportedOpaqueError {
    /// A message or stored value was malformed.
    Serialization,
    /// An argument was invalid, such as an empty password.
    InvalidInput,
    /// Authentication failed: wrong password, unknown account, mismatched identities or
    /// context, or a tampered message.
    Verification,
    /// The handshake state was already used.
    InvalidState,
    /// A previous call panicked while holding the handshake state.
    LockPoisoned,
    /// An unexpected internal error, such as a failure of the key stretching function.
    Internal,
}

impl fmt::Display for ExportedOpaqueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExportedOpaqueError::Serialization => write!(f, "Invalid or malformed protocol message"),
            ExportedOpaqueError::InvalidInput => write!(f, "Invalid input"),
            ExportedOpaqueError::Verification => write!(f, "Cryptographic verification failed"),
            ExportedOpaqueError::InvalidState => {
                write!(f, "Handshake state was already consumed or invalid")
            }
            ExportedOpaqueError::LockPoisoned => write!(f, "Internal synchronization error"),
            ExportedOpaqueError::Internal => write!(f, "Internal error"),
        }
    }
}

impl From<ProtocolError> for ExportedOpaqueError {
    fn from(err: ProtocolError) -> Self {
        match err {
            ProtocolError::InvalidLoginError | ProtocolError::ReflectedValueError => {
                ExportedOpaqueError::Verification
            }
            ProtocolError::SerializationError | ProtocolError::SizeError { .. } => {
                ExportedOpaqueError::Serialization
            }
            ProtocolError::LibraryError(err) => match err {
                InternalError::OprfError(voprf::Error::Deserialization) => {
                    ExportedOpaqueError::Serialization
                }
                InternalError::OprfError(voprf::Error::Input | voprf::Error::Info) => {
                    ExportedOpaqueError::InvalidInput
                }
                InternalError::SealOpenHmacError
                | InternalError::OprfError(
                    voprf::Error::ProofVerification | voprf::Error::Protocol,
                ) => ExportedOpaqueError::Verification,
                _ => ExportedOpaqueError::Internal,
            },
            ProtocolError::Custom(_) => ExportedOpaqueError::Internal,
        }
    }
}
