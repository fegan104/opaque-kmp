use std::sync::{Arc, Mutex};

use opaque_ke::{
    CredentialFinalization, CredentialRequest, Identifiers, RegistrationRequest,
    RegistrationUpload, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use rand::rngs::OsRng;

use zeroize::Zeroize;

use crate::secret::{take_secret, SecretKey};
use crate::error::ExportedOpaqueError;
use crate::suite::OpaqueSuite;

/// The server's credential response and the state needed to finish login.
#[derive(uniffi::Record)]
pub struct ServerLoginStartOutput {
    /// Credential response to send to the client.
    pub credential_response: Vec<u8>,
    /// Single-use state to finish login with the client's credential finalization.
    pub state: Arc<ServerLoginState>,
}

/// The result of a finished server login.
#[derive(uniffi::Record)]
pub struct ServerLoginFinishOutput {
    /// Session key shared with the client. Close it when no longer needed.
    pub session_key: Arc<SecretKey>,
}

/// The server's long-term keys: its key-exchange key pair and OPRF seed.
///
/// Generate it once and keep it for as long as any registration made with it should work.
/// Losing it invalidates every password file; leaking it allows offline dictionary attacks on
/// every password file.
#[derive(uniffi::Object)]
pub struct OpaqueServerSetup {
    inner: ServerSetup<OpaqueSuite>,
}

#[uniffi::export]
impl OpaqueServerSetup {
    /// Generates new server keys.
    #[uniffi::constructor]
    pub fn generate() -> Self {
        Self {
            inner: ServerSetup::<OpaqueSuite>::new(&mut OsRng),
        }
    }

    /// Restores server keys saved with `to_bytes`.
    #[uniffi::constructor]
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ExportedOpaqueError> {
        let inner = ServerSetup::<OpaqueSuite>::deserialize(&bytes)?;
        Ok(Self { inner })
    }

    /// Serializes the server keys, private key and OPRF seed included. Store them as a secret.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut serialized = self.inner.serialize();
        let bytes = serialized.to_vec();
        serialized.zeroize();
        bytes
    }

    /// Answers a client's registration request.
    ///
    /// `credential_identifier` names the account; the same value must be passed to
    /// `login_start` for it.
    pub fn registration_start(
        &self,
        registration_request: Vec<u8>,
        credential_identifier: Vec<u8>,
    ) -> Result<Vec<u8>, ExportedOpaqueError> {
        let request = RegistrationRequest::<OpaqueSuite>::deserialize(&registration_request)?;

        let started = ServerRegistration::<OpaqueSuite>::start(
            &self.inner,
            request,
            &credential_identifier,
        )?;

        Ok(started.message.serialize().to_vec())
    }

    /// Turns the client's registration upload into the password file to store for the account.
    pub fn registration_finish(
        &self,
        registration_upload: Vec<u8>,
    ) -> Result<Vec<u8>, ExportedOpaqueError> {
        let upload = RegistrationUpload::<OpaqueSuite>::deserialize(&registration_upload)?;

        let finalized = ServerRegistration::<OpaqueSuite>::finish(upload);
        Ok(finalized.serialize().to_vec())
    }

    /// Answers a client's credential request.
    ///
    /// Pass `None` as `password_file` for an unknown account: the response then looks like a
    /// real one, so that clients cannot learn which accounts exist, and login fails at the end.
    /// The identities and context must match those the client passes to its `finish`.
    pub fn login_start(
        &self,
        password_file: Option<Vec<u8>>,
        credential_request: Vec<u8>,
        credential_identifier: Vec<u8>,
        client_identity: Option<Vec<u8>>,
        server_identity: Option<Vec<u8>>,
        context: Option<Vec<u8>>,
    ) -> Result<ServerLoginStartOutput, ExportedOpaqueError> {
        let request = CredentialRequest::<OpaqueSuite>::deserialize(&credential_request)?;

        let parsed_file = password_file
            .map(|bytes| ServerRegistration::<OpaqueSuite>::deserialize(&bytes))
            .transpose()?;

        let params = ServerLoginParameters {
            context: context.as_deref(),
            identifiers: Identifiers {
                client: client_identity.as_deref(),
                server: server_identity.as_deref(),
            },
        };

        let started = ServerLogin::<OpaqueSuite>::start(
            &mut OsRng,
            &self.inner,
            parsed_file,
            request,
            &credential_identifier,
            params,
        )?;

        Ok(ServerLoginStartOutput {
            credential_response: started.message.serialize().to_vec(),
            state: Arc::new(ServerLoginState {
                inner: Mutex::new(Some(PendingServerLogin {
                    login: started.state,
                    client_identity,
                    server_identity,
                    context,
                })),
            }),
        })
    }
}

/// What `login_start` was given, so that `finish` checks the client against the same values.
struct PendingServerLogin {
    login: ServerLogin<OpaqueSuite>,
    client_identity: Option<Vec<u8>>,
    server_identity: Option<Vec<u8>>,
    context: Option<Vec<u8>>,
}

/// Server state between login start and finish. It can be finished once; any later call, or a
/// call after a failed one, fails with `InvalidState`.
#[derive(uniffi::Object)]
pub struct ServerLoginState {
    inner: Mutex<Option<PendingServerLogin>>,
}

#[uniffi::export]
impl ServerLoginState {
    /// Finishes login with the client's credential finalization. A client that did not know the
    /// password, or used other identities or context, fails with `Verification`.
    pub fn finish(
        &self,
        credential_finalization: Vec<u8>,
    ) -> Result<ServerLoginFinishOutput, ExportedOpaqueError> {
        // Taken before anything can fail, so the state is never reused after an error.
        let pending = self
            .inner
            .lock()
            .map_err(|_| ExportedOpaqueError::LockPoisoned)?
            .take()
            .ok_or(ExportedOpaqueError::InvalidState)?;

        let finalization =
            CredentialFinalization::<OpaqueSuite>::deserialize(&credential_finalization)?;

        let params = ServerLoginParameters {
            context: pending.context.as_deref(),
            identifiers: Identifiers {
                client: pending.client_identity.as_deref(),
                server: pending.server_identity.as_deref(),
            },
        };

        let mut result = pending.login.finish(finalization, params)?;

        Ok(ServerLoginFinishOutput {
            session_key: take_secret(&mut result.session_key),
        })
    }
}
