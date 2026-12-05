package com.frankegan.opaque_kmp

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class OpaqueTests {

    private val password = "correct-horse-battery-staple".encodeToByteArray()
    private val credentialId = "alice@example.com".encodeToByteArray()

    private class Identity(
        val client: ByteArray? = null,
        val server: ByteArray? = null,
        val context: ByteArray? = null,
    )

    private fun register(
        serverSetup: OpaqueServerSetup,
        password: ByteArray,
        identity: Identity = Identity(),
    ): Pair<ByteArray, ByteArray> {
        val start = clientRegistrationStart(password)
        val response = serverSetup.registrationStart(start.request, credentialId)
        val finish = start.state.finish(response, identity.client, identity.server)
        return serverSetup.registrationFinish(finish.upload) to finish.exportKey.bytes()
    }

    private class LoginResult(
        val client: ClientLoginFinishOutput,
        val serverState: ServerLoginState,
    )

    private fun clientLogin(
        serverSetup: OpaqueServerSetup,
        passwordFile: ByteArray?,
        password: ByteArray,
        clientSide: Identity = Identity(),
        serverSide: Identity = clientSide,
    ): LoginResult {
        val start = clientLoginStart(password)
        val serverStart = serverSetup.loginStart(
            passwordFile = passwordFile,
            credentialRequest = start.credentialRequest,
            credentialIdentifier = credentialId,
            clientIdentity = serverSide.client,
            serverIdentity = serverSide.server,
            context = serverSide.context,
        )
        val finish = start.state.finish(
            credentialResponse = serverStart.credentialResponse,
            clientIdentity = clientSide.client,
            serverIdentity = clientSide.server,
            context = clientSide.context,
        )
        return LoginResult(finish, serverStart.state)
    }

    @Test
    fun registrationAndLoginDeriveMatchingKeys() {
        val serverSetup = OpaqueServerSetup.generate()
        val (passwordFile, registrationExportKey) = register(serverSetup, password)

        val login = clientLogin(serverSetup, passwordFile, password)
        val server = login.serverState.finish(login.client.credentialFinalization)

        assertContentEquals(login.client.sessionKey.bytes(), server.sessionKey.bytes())
        assertContentEquals(registrationExportKey, login.client.exportKey.bytes())
        assertFalse(login.client.toString().contains(login.client.sessionKey.bytes().contentToString()))

        assertFailsWith<ExportedOpaqueException.InvalidState> {
            login.serverState.finish(login.client.credentialFinalization)
        }
    }

    @Test
    fun sessionKeysDifferPerLogin() {
        val serverSetup = OpaqueServerSetup.generate()
        val (passwordFile, _) = register(serverSetup, password)

        val first = clientLogin(serverSetup, passwordFile, password).client.sessionKey.bytes()
        val second = clientLogin(serverSetup, passwordFile, password).client.sessionKey.bytes()

        assertFalse(first.contentEquals(second))
    }

    @Test
    fun wrongPasswordFailsVerification() {
        val serverSetup = OpaqueServerSetup.generate()
        val (passwordFile, _) = register(serverSetup, password)

        assertFailsWith<ExportedOpaqueException.Verification> {
            clientLogin(serverSetup, passwordFile, "wrong".encodeToByteArray())
        }
    }

    @Test
    fun unknownAccountFailsVerification() {
        val serverSetup = OpaqueServerSetup.generate()

        assertFailsWith<ExportedOpaqueException.Verification> {
            clientLogin(serverSetup, passwordFile = null, password = password)
        }
    }

    @Test
    fun otherServerKeysFailVerification() {
        val (passwordFile, _) = register(OpaqueServerSetup.generate(), password)

        assertFailsWith<ExportedOpaqueException.Verification> {
            clientLogin(OpaqueServerSetup.generate(), passwordFile, password)
        }
    }

    @Test
    fun restoredServerSetupAcceptsExistingRegistrations() {
        val serverSetup = OpaqueServerSetup.generate()
        val (passwordFile, _) = register(serverSetup, password)
        val restored = OpaqueServerSetup.fromBytes(serverSetup.toBytes())

        val login = clientLogin(restored, passwordFile, password)
        val server = login.serverState.finish(login.client.credentialFinalization)

        assertContentEquals(login.client.sessionKey.bytes(), server.sessionKey.bytes())
    }

    @Test
    fun matchingIdentitiesAndContextLogIn() {
        val identity = Identity(
            client = "alice".encodeToByteArray(),
            server = "example.com".encodeToByteArray(),
            context = "app-v1".encodeToByteArray(),
        )
        val serverSetup = OpaqueServerSetup.generate()
        val (passwordFile, _) = register(serverSetup, password, identity)

        val login = clientLogin(serverSetup, passwordFile, password, identity)
        val server = login.serverState.finish(login.client.credentialFinalization)

        assertContentEquals(login.client.sessionKey.bytes(), server.sessionKey.bytes())
    }

    @Test
    fun mismatchedIdentitiesFailVerification() {
        val registered = Identity(client = "alice".encodeToByteArray())
        val serverSetup = OpaqueServerSetup.generate()
        val (passwordFile, _) = register(serverSetup, password, registered)

        assertFailsWith<ExportedOpaqueException.Verification> {
            clientLogin(serverSetup, passwordFile, password, Identity(client = "bob".encodeToByteArray()))
        }
    }

    @Test
    fun mismatchedContextFailsVerification() {
        val serverSetup = OpaqueServerSetup.generate()
        val (passwordFile, _) = register(serverSetup, password)

        assertFailsWith<ExportedOpaqueException.Verification> {
            clientLogin(
                serverSetup,
                passwordFile,
                password,
                clientSide = Identity(context = "app-v1".encodeToByteArray()),
                serverSide = Identity(context = "app-v2".encodeToByteArray()),
            )
        }
    }

    @Test
    fun tamperedFinalizationFailsVerification() {
        val serverSetup = OpaqueServerSetup.generate()
        val (passwordFile, _) = register(serverSetup, password)
        val login = clientLogin(serverSetup, passwordFile, password)

        val tampered = login.client.credentialFinalization.copyOf()
        tampered[0] = (tampered[0].toInt() xor 1).toByte()

        assertFailsWith<ExportedOpaqueException.Verification> {
            login.serverState.finish(tampered)
        }
    }

    @Test
    fun malformedMessagesFailSerialization() {
        val serverSetup = OpaqueServerSetup.generate()
        val garbage = byteArrayOf(1, 2, 3)

        assertFailsWith<ExportedOpaqueException.Serialization> {
            serverSetup.registrationStart(garbage, credentialId)
        }
        assertFailsWith<ExportedOpaqueException.Serialization> {
            OpaqueServerSetup.fromBytes(garbage)
        }
        assertFailsWith<ExportedOpaqueException.Serialization> {
            clientLoginStart(password).state.finish(garbage, null, null, null)
        }
    }

    @Test
    fun emptyPasswordIsRejected() {
        assertFailsWith<ExportedOpaqueException.InvalidInput> {
            clientRegistrationStart(ByteArray(0))
        }
        assertFailsWith<ExportedOpaqueException.InvalidInput> {
            clientLoginStart(ByteArray(0))
        }
    }

    @Test
    fun clientStateIsConsumedEvenWhenFinishFails() {
        val start = clientRegistrationStart(password)

        assertFailsWith<ExportedOpaqueException.Serialization> {
            start.state.finish(byteArrayOf(0), null, null)
        }
        assertFailsWith<ExportedOpaqueException.InvalidState> {
            start.state.finish(byteArrayOf(0), null, null)
        }
    }

    @Test
    fun derivedKeysAgreeAcrossSidesAndDifferPerPurpose() {
        val serverSetup = OpaqueServerSetup.generate()
        val (passwordFile, _) = register(serverSetup, password)
        val login = clientLogin(serverSetup, passwordFile, password)
        val server = login.serverState.finish(login.client.credentialFinalization)

        val encryption = "test/encryption".encodeToByteArray()
        val clientKey = login.client.sessionKey.derive(encryption, 32u)
        val serverKey = server.sessionKey.derive(encryption, 32u)
        val otherPurpose = login.client.sessionKey.derive("test/mac".encodeToByteArray(), 32u)

        assertEquals(32u, clientKey.size())
        assertTrue(clientKey.constantTimeEqualsKey(serverKey))
        assertFalse(clientKey.constantTimeEqualsKey(otherPurpose))
        assertFalse(clientKey.bytes().contentEquals(login.client.sessionKey.bytes().copyOf(32)))
    }

    @Test
    fun deriveRejectsInvalidArguments() {
        val serverSetup = OpaqueServerSetup.generate()
        val (passwordFile, _) = register(serverSetup, password)
        val key = clientLogin(serverSetup, passwordFile, password).client.sessionKey

        assertFailsWith<ExportedOpaqueException.InvalidInput> { key.derive(ByteArray(0), 32u) }
        assertFailsWith<ExportedOpaqueException.InvalidInput> { key.derive(byteArrayOf(1), 0u) }
        assertFailsWith<ExportedOpaqueException.InvalidInput> { key.derive(byteArrayOf(1), 16321u) }
    }

    @Test
    fun constantTimeEqualsComparesContents() {
        val serverSetup = OpaqueServerSetup.generate()
        val (passwordFile, _) = register(serverSetup, password)
        val key = clientLogin(serverSetup, passwordFile, password).client.sessionKey
        val bytes = key.bytes()

        assertTrue(key.constantTimeEquals(bytes))
        assertFalse(key.constantTimeEquals(bytes.copyOf(bytes.size - 1)))
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
        assertFalse(key.constantTimeEquals(bytes))
    }
}
