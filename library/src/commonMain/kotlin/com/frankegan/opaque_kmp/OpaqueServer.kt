package com.frankegan.opaque_kmp

import com.frankegan.opaque_kmp.ffi.OpaqueServerSetup
import com.frankegan.opaque_kmp.ffi.ServerLoginState

/**
 * The server side of OPAQUE, holding the server's long-term keys.
 *
 * Create the keys once with [generate], save them with [keys], and restore them with [restore]
 * for as long as any registration made with them should keep working.
 */
class OpaqueServer private constructor(private val setup: OpaqueServerSetup) : AutoCloseable {

    /** The server's keys, to store as a secret and pass to [restore]. */
    fun keys(): ServerKeys = ServerKeys(setup.toBytes())

    /**
     * Answers a client's registration request for the account [id]. The same [id] must be passed
     * to [startLogin] for this account.
     *
     * @throws OpaqueException.MalformedMessage if [request] is malformed.
     */
    fun startRegistration(request: RegistrationRequest, id: CredentialIdentifier): RegistrationResponse =
        RegistrationResponse(opaqueCall { setup.registrationStart(request.bytes, id.bytes) })

    /**
     * Turns the client's registration upload into the password file to store for the account.
     *
     * @throws OpaqueException.MalformedMessage if [upload] is malformed.
     */
    fun finishRegistration(upload: RegistrationUpload): PasswordFile =
        PasswordFile(opaqueCall { setup.registrationFinish(upload.bytes) })

    /**
     * Answers a client's login request for the account [id]. Send [ServerLogin.response] to the
     * client.
     *
     * Pass `null` as [passwordFile] for an unknown account: the response then looks like a real
     * one, so that clients cannot learn which accounts exist, and the login fails at the end.
     *
     * @throws OpaqueException.MalformedMessage if [request] or [passwordFile] is malformed.
     */
    fun startLogin(
        passwordFile: PasswordFile?,
        request: CredentialRequest,
        id: CredentialIdentifier,
        identities: OpaqueIdentities = OpaqueIdentities(),
        context: LoginContext? = null,
    ): ServerLogin {
        val out = opaqueCall {
            setup.loginStart(
                passwordFile?.bytes,
                request.bytes,
                id.bytes,
                identities.client?.bytes,
                identities.server?.bytes,
                context?.bytes,
            )
        }
        return ServerLogin(CredentialResponse(out.credentialResponse), out.state)
    }

    override fun close() = setup.close()

    override fun toString(): String = "OpaqueServer(***)"

    companion object {
        /** Generates new server keys. */
        fun generate(): OpaqueServer = OpaqueServer(OpaqueServerSetup.generate())

        /**
         * Restores server keys saved with [keys].
         *
         * @throws OpaqueException.MalformedMessage if [keys] are malformed.
         */
        fun restore(keys: ServerKeys): OpaqueServer =
            OpaqueServer(opaqueCall { OpaqueServerSetup.fromBytes(keys.bytes) })
    }
}

/** A started server login. Finish it once with the client's finalization. */
class ServerLogin internal constructor(
    /** The message to send to the client. */
    val response: CredentialResponse,
    private val state: ServerLoginState,
) : AutoCloseable {

    /**
     * Finishes login, authenticating the client. Only after this succeeds is the client logged in.
     *
     * @return the key shared with the client for this session.
     * @throws OpaqueException.AuthenticationFailed if the client did not know the password, or
     *   used other identities or context.
     * @throws OpaqueException.MalformedMessage if [finalization] is malformed.
     * @throws OpaqueException.AlreadyUsed if called again, or after [close].
     */
    fun finish(finalization: CredentialFinalization): SecretKey {
        if (state.uniffiIsDestroyed) throw OpaqueException.AlreadyUsed()
        return SecretKey(opaqueCall { state.finish(finalization.bytes) }.sessionKey)
    }

    override fun close() = state.close()
}
