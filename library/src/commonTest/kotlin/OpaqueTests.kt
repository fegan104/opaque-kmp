package com.frankegan.opaque_kmp

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class OpaqueTests {

    private val passwordText = "correct-horse-battery-staple"
    private fun password() = Password.of(passwordText)
    private val id = CredentialIdentifier.of("alice@example.com")

    private fun register(
        server: OpaqueServer,
        password: Password = password(),
        identities: OpaqueIdentities = OpaqueIdentities(),
    ): Pair<PasswordFile, ByteArray> {
        val registration = OpaqueClient.startRegistration(password)
        val response = server.startRegistration(registration.request, id)
        val result = registration.finish(response, identities)
        return server.finishRegistration(result.upload) to result.exportKey.bytes()
    }

    private class Login(val client: LoginResult, val server: ServerLogin)

    private fun login(
        server: OpaqueServer,
        passwordFile: PasswordFile?,
        password: Password = password(),
        clientIdentities: OpaqueIdentities = OpaqueIdentities(),
        clientContext: LoginContext? = null,
        serverIdentities: OpaqueIdentities = clientIdentities,
        serverContext: LoginContext? = clientContext,
    ): Login {
        val login = OpaqueClient.startLogin(password)
        val serverLogin = server.startLogin(passwordFile, login.request, id, serverIdentities, serverContext)
        return Login(login.finish(serverLogin.response, clientIdentities, clientContext), serverLogin)
    }

    private fun Login.serverKey() = server.finish(client.finalization)

    @Test
    fun registrationAndLoginDeriveMatchingKeys() {
        val server = OpaqueServer.generate()
        val (passwordFile, registrationExportKey) = register(server)

        val login = login(server, passwordFile)

        assertTrue(login.client.sessionKey.constantTimeEquals(login.serverKey()))
        assertContentEquals(registrationExportKey, login.client.exportKey.bytes())
        assertFailsWith<OpaqueException.AlreadyUsed> { login.serverKey() }
    }

    @Test
    fun secretsAreRedactedInToString() {
        val server = OpaqueServer.generate()
        val (passwordFile, _) = register(server)
        val login = login(server, passwordFile)

        assertEquals("SecretKey(***)", login.client.sessionKey.toString())
        assertEquals("Password(***)", password().toString())
        assertEquals("ServerKeys(***)", server.keys().toString())
    }

    @Test
    fun startWipesThePassword() {
        val bytes = passwordText.encodeToByteArray()
        OpaqueClient.startLogin(Password(bytes)).close()

        assertTrue(bytes.all { it == 0.toByte() })
    }

    @Test
    fun charArrayPasswordMatchesStringPassword() {
        val text = "pässwörd-€-😀-ok"
        assertContentEquals(text.encodeToByteArray(), Password.of(text.toCharArray()).unwrap())

        val server = OpaqueServer.generate()
        val (passwordFile, _) = register(server, Password.of(text))
        val login = login(server, passwordFile, Password.of(text.toCharArray()))

        assertTrue(login.client.sessionKey.constantTimeEquals(login.serverKey()))
    }

    @Test
    fun sessionKeysDifferPerLogin() {
        val server = OpaqueServer.generate()
        val (passwordFile, _) = register(server)

        val first = login(server, passwordFile).client.sessionKey
        val second = login(server, passwordFile).client.sessionKey

        assertFalse(first.constantTimeEquals(second))
    }

    @Test
    fun wrongPasswordFailsAuthentication() {
        val server = OpaqueServer.generate()
        val (passwordFile, _) = register(server)

        assertFailsWith<OpaqueException.AuthenticationFailed> {
            login(server, passwordFile, Password.of("wrong"))
        }
    }

    @Test
    fun unknownAccountFailsAuthentication() {
        assertFailsWith<OpaqueException.AuthenticationFailed> {
            login(OpaqueServer.generate(), passwordFile = null)
        }
    }

    @Test
    fun otherServerKeysFailAuthentication() {
        val (passwordFile, _) = register(OpaqueServer.generate())

        assertFailsWith<OpaqueException.AuthenticationFailed> {
            login(OpaqueServer.generate(), passwordFile)
        }
    }

    @Test
    fun restoredServerAcceptsExistingRegistrations() {
        val server = OpaqueServer.generate()
        val (passwordFile, _) = register(server)

        val login = login(OpaqueServer.restore(server.keys()), passwordFile)

        assertTrue(login.client.sessionKey.constantTimeEquals(login.serverKey()))
    }

    @Test
    fun matchingIdentitiesAndContextLogIn() {
        val identities = OpaqueIdentities(ClientIdentity.of("alice"), ServerIdentity.of("example.com"))
        val server = OpaqueServer.generate()
        val (passwordFile, _) = register(server, identities = identities)

        val login = login(
            server,
            passwordFile,
            clientIdentities = identities,
            clientContext = LoginContext.of("app-v1"),
        )

        assertTrue(login.client.sessionKey.constantTimeEquals(login.serverKey()))
    }

    @Test
    fun mismatchedIdentitiesFailAuthentication() {
        val server = OpaqueServer.generate()
        val (passwordFile, _) = register(server, identities = OpaqueIdentities(ClientIdentity.of("alice")))

        assertFailsWith<OpaqueException.AuthenticationFailed> {
            login(server, passwordFile, clientIdentities = OpaqueIdentities(ClientIdentity.of("bob")))
        }
    }

    @Test
    fun mismatchedContextFailsAuthentication() {
        val server = OpaqueServer.generate()
        val (passwordFile, _) = register(server)

        assertFailsWith<OpaqueException.AuthenticationFailed> {
            login(
                server,
                passwordFile,
                clientContext = LoginContext.of("app-v1"),
                serverContext = LoginContext.of("app-v2"),
            )
        }
    }

    @Test
    fun tamperedFinalizationFailsAuthentication() {
        val server = OpaqueServer.generate()
        val (passwordFile, _) = register(server)
        val login = login(server, passwordFile)

        val tampered = login.client.finalization.bytes.copyOf()
        tampered[0] = (tampered[0].toInt() xor 1).toByte()

        assertFailsWith<OpaqueException.AuthenticationFailed> {
            login.server.finish(CredentialFinalization(tampered))
        }
    }

    @Test
    fun malformedMessagesAreRejected() {
        val server = OpaqueServer.generate()
        val garbage = byteArrayOf(1, 2, 3)

        assertFailsWith<OpaqueException.MalformedMessage> {
            server.startRegistration(RegistrationRequest(garbage), id)
        }
        assertFailsWith<OpaqueException.MalformedMessage> {
            OpaqueServer.restore(ServerKeys(garbage))
        }
        assertFailsWith<OpaqueException.MalformedMessage> {
            OpaqueClient.startLogin(password()).finish(CredentialResponse(garbage))
        }
    }

    @Test
    fun emptyPasswordIsRejected() {
        assertFailsWith<OpaqueException.InvalidInput> {
            OpaqueClient.startRegistration(Password(ByteArray(0)))
        }
        assertFailsWith<OpaqueException.InvalidInput> {
            OpaqueClient.startLogin(Password.of(""))
        }
    }

    @Test
    fun clientStateIsConsumedEvenWhenFinishFails() {
        val registration = OpaqueClient.startRegistration(password())

        assertFailsWith<OpaqueException.MalformedMessage> {
            registration.finish(RegistrationResponse(byteArrayOf(0)))
        }
        assertFailsWith<OpaqueException.AlreadyUsed> {
            registration.finish(RegistrationResponse(byteArrayOf(0)))
        }
    }

    @Test
    fun finishAfterCloseFailsAsAlreadyUsed() {
        val login = OpaqueClient.startLogin(password())
        login.close()

        assertFailsWith<OpaqueException.AlreadyUsed> {
            login.finish(CredentialResponse(byteArrayOf(0)))
        }
    }

    @Test
    fun derivedKeysAgreeAcrossSidesAndDifferPerPurpose() {
        val server = OpaqueServer.generate()
        val (passwordFile, _) = register(server)
        val login = login(server, passwordFile)
        val serverKey = login.serverKey()

        val clientKey = login.client.sessionKey.derive("test/encryption", 32)
        val otherPurpose = login.client.sessionKey.derive("test/mac", 32)

        assertEquals(32, clientKey.size)
        assertTrue(clientKey.constantTimeEquals(serverKey.derive("test/encryption", 32)))
        assertFalse(clientKey.constantTimeEquals(otherPurpose))
    }

    @Test
    fun deriveRejectsInvalidArguments() {
        val server = OpaqueServer.generate()
        val (passwordFile, _) = register(server)
        val key = login(server, passwordFile).client.sessionKey

        assertFailsWith<OpaqueException.InvalidInput> { key.derive("", 32) }
        assertFailsWith<OpaqueException.InvalidInput> { key.derive("x", 0) }
        assertFailsWith<OpaqueException.InvalidInput> { key.derive("x", -1) }
        assertFailsWith<OpaqueException.InvalidInput> { key.derive("x", 16321) }
    }

    @Test
    fun constantTimeEqualsComparesContents() {
        val server = OpaqueServer.generate()
        val (passwordFile, _) = register(server)
        val key = login(server, passwordFile).client.sessionKey
        val bytes = key.bytes()

        assertTrue(key.constantTimeEquals(bytes))
        assertFalse(key.constantTimeEquals(bytes.copyOf(bytes.size - 1)))
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
        assertFalse(key.constantTimeEquals(bytes))
    }

    @Test
    fun customKeyStretchingLogsIn() {
        val owaspMinimum = KeyStretching.Custom(memoryKiB = 19 * 1024, iterations = 2, parallelism = 1)
        val server = OpaqueServer.generate()
        val registration = OpaqueClient.startRegistration(password(), owaspMinimum)
        val upload = registration.finish(server.startRegistration(registration.request, id)).upload
        val passwordFile = server.finishRegistration(upload)

        val login = OpaqueClient.startLogin(password(), owaspMinimum)
        val serverLogin = server.startLogin(passwordFile, login.request, id)
        val result = login.finish(serverLogin.response)

        assertTrue(result.sessionKey.constantTimeEquals(serverLogin.finish(result.finalization)))
    }

    @Test
    fun mismatchedKeyStretchingFailsAuthentication() {
        val server = OpaqueServer.generate()
        val (passwordFile, _) = register(server)

        val login = OpaqueClient.startLogin(
            password(),
            KeyStretching.Custom(memoryKiB = 19 * 1024, iterations = 2, parallelism = 1),
        )
        val serverLogin = server.startLogin(passwordFile, login.request, id)

        assertFailsWith<OpaqueException.AuthenticationFailed> { login.finish(serverLogin.response) }
    }

    @Test
    fun weakKeyStretchingIsRejected() {
        val weak = listOf(
            KeyStretching.Custom(memoryKiB = 8 * 1024, iterations = 10, parallelism = 1),
            KeyStretching.Custom(memoryKiB = 19 * 1024, iterations = 1, parallelism = 1),
            KeyStretching.Custom(memoryKiB = 64 * 1024, iterations = 0, parallelism = 1),
            KeyStretching.Custom(memoryKiB = 64 * 1024, iterations = 3, parallelism = 0),
            KeyStretching.Custom(memoryKiB = -1, iterations = 3, parallelism = 1),
        )
        for (setting in weak) {
            val password = password()
            assertFailsWith<OpaqueException.InvalidInput>(setting.toString()) {
                OpaqueClient.startLogin(password, setting)
            }
            assertTrue(password.unwrap().all { it == 0.toByte() }, "password wiped on failure")
        }
    }
}
