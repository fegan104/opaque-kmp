use std::sync::{Arc, Mutex};

use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
};
use rand::rngs::OsRng;
use zeroize::{Zeroize, Zeroizing};

use crate::error::ExportedOpaqueError;
use crate::suite::OpaqueSuite;

/// The first client registration message and the state needed to finish registration.
#[derive(uniffi::Record)]
pub struct ClientRegistrationStartOutput {
    /// Registration request to send to the server.
    pub request: Vec<u8>,
    /// Single-use state; pass it the same password to finish registration.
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
    /// Single-use state; pass it the same password to finish login.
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

/// A secret key held by Rust and wiped when the object is closed or collected.
///
/// Keys are not returned as plain byte arrays so that they don't end up in logs: the Kotlin
/// records print the contents of their byte arrays in `toString`.
#[derive(uniffi::Object)]
pub struct SecretKey(Zeroizing<Vec<u8>>);

#[uniffi::export]
impl SecretKey {
    /// Returns a copy of the key bytes. Wipe the copy when no longer needed.
    pub fn bytes(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

/// Moves a secret out of a fixed-size array into a [`SecretKey`], then wipes the array.
pub(crate) fn take_secret(secret: &mut [u8]) -> Arc<SecretKey> {
    let key = Arc::new(SecretKey(Zeroizing::new(secret.to_vec())));
    secret.zeroize();
    key
}

fn check_password(password: &[u8]) -> Result<(), ExportedOpaqueError> {
    if password.is_empty() {
        return Err(ExportedOpaqueError::InvalidInput);
    }
    Ok(())
}

/// Client state between registration start and finish. It can be finished once; any later call,
/// or a call after a failed one, fails with `InvalidState`.
#[derive(uniffi::Object)]
pub struct ClientRegistrationState {
    inner: Mutex<Option<ClientRegistration<OpaqueSuite>>>,
}

#[uniffi::export]
impl ClientRegistrationState {
    /// Finishes registration with the server's registration response.
    ///
    /// The identities must be the ones used at every later login.
    pub fn finish(
        &self,
        password: Vec<u8>,
        server_response: Vec<u8>,
        client_identity: Option<Vec<u8>>,
        server_identity: Option<Vec<u8>>,
    ) -> Result<ClientRegistrationFinishOutput, ExportedOpaqueError> {
        let password = Zeroizing::new(password);
        check_password(&password)?;
        // Taken before anything can fail, so the state is never reused after an error.
        let state = self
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
            None,
        );

        let mut result = state.finish(&mut OsRng, &password, response, params)?;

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
    inner: Mutex<Option<ClientLogin<OpaqueSuite>>>,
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
        password: Vec<u8>,
        credential_response: Vec<u8>,
        client_identity: Option<Vec<u8>>,
        server_identity: Option<Vec<u8>>,
        context: Option<Vec<u8>>,
    ) -> Result<ClientLoginFinishOutput, ExportedOpaqueError> {
        let password = Zeroizing::new(password);
        check_password(&password)?;
        // Taken before anything can fail, so the state is never reused after an error.
        let state = self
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
            None,
        );

        let mut result = state.finish(&mut OsRng, &password, response, params)?;

        Ok(ClientLoginFinishOutput {
            credential_finalization: result.message.serialize().to_vec(),
            session_key: take_secret(&mut result.session_key),
            export_key: take_secret(&mut result.export_key),
        })
    }
}

/// Starts registering a password with the server.
#[uniffi::export]
pub fn client_registration_start(
    password: Vec<u8>,
) -> Result<ClientRegistrationStartOutput, ExportedOpaqueError> {
    let password = Zeroizing::new(password);
    check_password(&password)?;
    let started = ClientRegistration::<OpaqueSuite>::start(&mut OsRng, &password)?;

    Ok(ClientRegistrationStartOutput {
        request: started.message.serialize().to_vec(),
        state: Arc::new(ClientRegistrationState {
            inner: Mutex::new(Some(started.state)),
        }),
    })
}

/// Starts logging in with a password.
#[uniffi::export]
pub fn client_login_start(
    password: Vec<u8>,
) -> Result<ClientLoginStartOutput, ExportedOpaqueError> {
    let password = Zeroizing::new(password);
    check_password(&password)?;
    let started = ClientLogin::<OpaqueSuite>::start(&mut OsRng, &password)?;

    Ok(ClientLoginStartOutput {
        credential_request: started.message.serialize().to_vec(),
        state: Arc::new(ClientLoginState {
            inner: Mutex::new(Some(started.state)),
        }),
    })
}
