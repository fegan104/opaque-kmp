use std::sync::{Arc, Mutex};

use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
};
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use argon2::Argon2;

use crate::error::ExportedOpaqueError;
use crate::ksf::KeyStretching;
use crate::secret::{take_secret, SecretKey};
use crate::suite::OpaqueSuite;

/// The first client registration message and the state needed to finish registration.
#[derive(uniffi::Record)]
pub struct ClientRegistrationStartOutput {
    /// Registration request to send to the server.
    pub request: Vec<u8>,
    /// Single-use state to finish registration with the server's response.
    pub state: Arc<ClientRegistrationState>,
}

/// The result of a finished client registration.
#[derive(uniffi::Record)]
pub struct ClientRegistrationFinishOutput {
    /// Registration upload to send to the server.
    pub upload: Vec<u8>,
    /// Secret key known only to the client. Close it when no longer needed.
    pub export_key: Arc<SecretKey>,
}

/// The first client login message and the state needed to finish login.
#[derive(uniffi::Record)]
pub struct ClientLoginStartOutput {
    /// Credential request to send to the server.
    pub credential_request: Vec<u8>,
    /// Single-use state to finish login with the server's response.
    pub state: Arc<ClientLoginState>,
}

/// The result of a finished client login.
#[derive(uniffi::Record)]
pub struct ClientLoginFinishOutput {
    /// Credential finalization to send to the server.
    pub credential_finalization: Vec<u8>,
    /// Session key shared with the server. Close it when no longer needed.
    pub session_key: Arc<SecretKey>,
    /// Secret key known only to the client, the same one registration returned.
    pub export_key: Arc<SecretKey>,
}

fn check_password(password: Vec<u8>) -> Result<Zeroizing<Vec<u8>>, ExportedOpaqueError> {
    let password = Zeroizing::new(password);
    if password.is_empty() {
        return Err(ExportedOpaqueError::InvalidInput);
    }
    Ok(password)
}

/// A started handshake and the password and key stretching it was started with, which `finish`
/// needs again.
/// Keeping it here means the caller passes the password once, and only Rust holds it during the
/// round trip to the server, in memory that is wiped when the state is finished or dropped.
struct Pending<S> {
    state: S,
    password: Zeroizing<Vec<u8>>,
    argon2: Argon2<'static>,
}

/// Client state between registration start and finish. It can be finished once; any later call,
/// or a call after a failed one, fails with `InvalidState`.
#[derive(uniffi::Object)]
pub struct ClientRegistrationState {
    inner: Mutex<Option<Pending<ClientRegistration<OpaqueSuite>>>>,
}

#[uniffi::export]
impl ClientRegistrationState {
    /// Finishes registration with the server's registration response.
    ///
    /// The identities must be the ones used at every later login.
    pub fn finish(
        &self,
        server_response: Vec<u8>,
        client_identity: Option<Vec<u8>>,
        server_identity: Option<Vec<u8>>,
    ) -> Result<ClientRegistrationFinishOutput, ExportedOpaqueError> {
        // Taken before anything can fail, so the state is never reused after an error.
        let pending = self
            .inner
            .lock()
            .map_err(|_| ExportedOpaqueError::LockPoisoned)?
            .take()
            .ok_or(ExportedOpaqueError::InvalidState)?;

        let response = RegistrationResponse::<OpaqueSuite>::deserialize(&server_response)?;

        let params = ClientRegistrationFinishParameters::new(
            Identifiers {
                client: client_identity.as_deref(),
                server: server_identity.as_deref(),
            },
            Some(&pending.argon2),
        );

        let mut result = pending
            .state
            .finish(&mut OsRng, &pending.password, response, params)?;

        Ok(ClientRegistrationFinishOutput {
            upload: result.message.serialize().to_vec(),
            export_key: take_secret(&mut result.export_key),
        })
    }
}

/// Client state between login start and finish. It can be finished once; any later call, or a
/// call after a failed one, fails with `InvalidState`.
#[derive(uniffi::Object)]
pub struct ClientLoginState {
    inner: Mutex<Option<Pending<ClientLogin<OpaqueSuite>>>>,
}

#[uniffi::export]
impl ClientLoginState {
    /// Finishes login with the server's credential response.
    ///
    /// The identities must match those used at registration, and the identities and context
    /// must match those the server passes to `login_start`. A wrong password, or a server that
    /// does not hold this client's registration, fails with `Verification`.
    pub fn finish(
        &self,
        credential_response: Vec<u8>,
        client_identity: Option<Vec<u8>>,
        server_identity: Option<Vec<u8>>,
        context: Option<Vec<u8>>,
    ) -> Result<ClientLoginFinishOutput, ExportedOpaqueError> {
        // Taken before anything can fail, so the state is never reused after an error.
        let pending = self
            .inner
            .lock()
            .map_err(|_| ExportedOpaqueError::LockPoisoned)?
            .take()
            .ok_or(ExportedOpaqueError::InvalidState)?;

        let response = CredentialResponse::<OpaqueSuite>::deserialize(&credential_response)?;

        let params = ClientLoginFinishParameters::new(
            context.as_deref(),
            Identifiers {
                client: client_identity.as_deref(),
                server: server_identity.as_deref(),
            },
            Some(&pending.argon2),
        );

        let mut result = pending
            .state
            .finish(&mut OsRng, &pending.password, response, params)?;

        Ok(ClientLoginFinishOutput {
            credential_finalization: result.message.serialize().to_vec(),
            session_key: take_secret(&mut result.session_key),
            export_key: take_secret(&mut result.export_key),
        })
    }
}

/// Starts registering a password with the server.
///
/// Every login of this account must use the same `key_stretching`.
#[uniffi::export]
pub fn client_registration_start(
    password: Vec<u8>,
    key_stretching: KeyStretching,
) -> Result<ClientRegistrationStartOutput, ExportedOpaqueError> {
    let password = check_password(password)?;
    let argon2 = key_stretching.argon2()?;
    let started = ClientRegistration::<OpaqueSuite>::start(&mut OsRng, &password)?;

    Ok(ClientRegistrationStartOutput {
        request: started.message.serialize().to_vec(),
        state: Arc::new(ClientRegistrationState {
            inner: Mutex::new(Some(Pending {
                state: started.state,
                password,
                argon2,
            })),
        }),
    })
}

/// Starts logging in with a password, with the `key_stretching` the account registered with.
#[uniffi::export]
pub fn client_login_start(
    password: Vec<u8>,
    key_stretching: KeyStretching,
) -> Result<ClientLoginStartOutput, ExportedOpaqueError> {
    let password = check_password(password)?;
    let argon2 = key_stretching.argon2()?;
    let started = ClientLogin::<OpaqueSuite>::start(&mut OsRng, &password)?;

    Ok(ClientLoginStartOutput {
        credential_request: started.message.serialize().to_vec(),
        state: Arc::new(ClientLoginState {
            inner: Mutex::new(Some(Pending {
                state: started.state,
                password,
                argon2,
            })),
        }),
    })
}
