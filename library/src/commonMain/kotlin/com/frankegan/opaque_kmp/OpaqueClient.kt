package com.frankegan.opaque_kmp

import com.frankegan.opaque_kmp.ffi.ClientLoginState
import com.frankegan.opaque_kmp.ffi.ClientRegistrationState
import com.frankegan.opaque_kmp.ffi.clientLoginStart
import com.frankegan.opaque_kmp.ffi.clientRegistrationStart

/**
 * The client side of OPAQUE: registering a password with a server and logging in with it,
 * without the server ever seeing the password.
 *
 * ```
 * val registration = OpaqueClient.startRegistration(password)
 * val response = send(registration.request)            // server: OpaqueServer.startRegistration
 * val result = registration.finish(response)
 * send(result.upload)                                    // server: OpaqueServer.finishRegistration
 * ```
 */
object OpaqueClient {

    /**
     * Starts registering [password]. Send [ClientRegistration.request] to the server.
     *
     * [password] is wiped when this returns. Every login of this account must use the same
     * [keyStretching].
     *
     * @throws OpaqueException.InvalidInput if [password] is empty or [keyStretching] is too weak
     *   or invalid.
     */
    fun startRegistration(
        password: Password,
        keyStretching: KeyStretching = KeyStretching.MemoryConstrained,
    ): ClientRegistration =
        try {
            val out = opaqueCall { clientRegistrationStart(password.unwrap(), keyStretching.toFfi()) }
            ClientRegistration(RegistrationRequest(out.request), out.state)
        } finally {
            password.wipe()
        }

    /**
     * Starts logging in with [password]. Send [ClientLogin.request] to the server.
     *
     * [password] is wiped when this returns. [keyStretching] must be the one the account
     * registered with.
     *
     * @throws OpaqueException.InvalidInput if [password] is empty or [keyStretching] is too weak
     *   or invalid.
     */
    fun startLogin(
        password: Password,
        keyStretching: KeyStretching = KeyStretching.MemoryConstrained,
    ): ClientLogin =
        try {
            val out = opaqueCall { clientLoginStart(password.unwrap(), keyStretching.toFfi()) }
            ClientLogin(CredentialRequest(out.credentialRequest), out.state)
        } finally {
            password.wipe()
        }
}

/**
 * A started client registration. Finish it once with the server's response; close it to wipe
 * the password early if registration is abandoned.
 */
class ClientRegistration internal constructor(
    /** The message to send to the server. */
    val request: RegistrationRequest,
    private val state: ClientRegistrationState,
) : AutoCloseable {

    /**
     * Finishes registration. Send [RegistrationResult.upload] to the server.
     *
     * [identities] must be the ones used at every later login.
     *
     * @throws OpaqueException.MalformedMessage if [response] is malformed.
     * @throws OpaqueException.AuthenticationFailed if the server's response is invalid.
     * @throws OpaqueException.AlreadyUsed if called again, or after [close].
     */
    fun finish(
        response: RegistrationResponse,
        identities: OpaqueIdentities = OpaqueIdentities(),
    ): RegistrationResult {
        if (state.uniffiIsDestroyed) throw OpaqueException.AlreadyUsed()
        val out = opaqueCall {
            state.finish(response.bytes, identities.client?.bytes, identities.server?.bytes)
        }
        return RegistrationResult(RegistrationUpload(out.upload), SecretKey(out.exportKey))
    }

    override fun close() = state.close()
}

/** The result of a finished registration. */
class RegistrationResult internal constructor(
    /** The message to send to the server. */
    val upload: RegistrationUpload,
    /** A key only this client can derive, at registration and every login. */
    val exportKey: SecretKey,
) : AutoCloseable {
    override fun close() = exportKey.close()
}

/**
 * A started client login. Finish it once with the server's response; close it to wipe the
 * password early if login is abandoned.
 */
class ClientLogin internal constructor(
    /** The message to send to the server. */
    val request: CredentialRequest,
    private val state: ClientLoginState,
) : AutoCloseable {

    /**
     * Finishes login. Send [LoginResult.finalization] to the server, which only accepts the
     * login once it checks that message.
     *
     * [identities] must be the ones used at registration, and [identities] and [context] must
     * match what the server passes to [OpaqueServer.startLogin].
     *
     * @throws OpaqueException.AuthenticationFailed for a wrong password, an unknown account, or a
     *   mismatch in server keys, identities or context.
     * @throws OpaqueException.MalformedMessage if [response] is malformed.
     * @throws OpaqueException.AlreadyUsed if called again, or after [close].
     */
    fun finish(
        response: CredentialResponse,
        identities: OpaqueIdentities = OpaqueIdentities(),
        context: LoginContext? = null,
    ): LoginResult {
        if (state.uniffiIsDestroyed) throw OpaqueException.AlreadyUsed()
        val out = opaqueCall {
            state.finish(
                response.bytes,
                identities.client?.bytes,
                identities.server?.bytes,
                context?.bytes,
            )
        }
        return LoginResult(
            CredentialFinalization(out.credentialFinalization),
            SecretKey(out.sessionKey),
            SecretKey(out.exportKey),
        )
    }

    override fun close() = state.close()
}

/** The result of a finished client login. */
class LoginResult internal constructor(
    /** The message to send to the server. */
    val finalization: CredentialFinalization,
    /** The key shared with the server for this session. */
    val sessionKey: SecretKey,
    /** The same key [RegistrationResult.exportKey] returned. */
    val exportKey: SecretKey,
) : AutoCloseable {
    override fun close() {
        sessionKey.close()
        exportKey.close()
    }
}
