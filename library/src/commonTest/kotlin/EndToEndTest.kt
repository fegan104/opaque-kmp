package com.frankegan.opaque_kmp

import kotlin.io.encoding.Base64
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Runs registration and login between a client and a server that share no objects: every request
 * and response is a map of strings, with binary values in Base64, as they would be in JSON over
 * HTTP. The server restores its keys from storage on every request and keeps only password files
 * and pending logins between requests.
 */
class EndToEndTest {

    /** A request failed with an HTTP-like [status]. */
    private class HttpException(val status: Int) : Exception("HTTP $status")

    private fun interface Transport {
        fun send(path: String, body: Map<String, String>): Map<String, String>
    }

    /** A server as a deployment would run it, behind [handle]. */
    private class FakeServer(
        private val secretStore: ByteArray,
        val database: MutableMap<String, String> = mutableMapOf(),
    ) {
        private val pendingLogins = mutableMapOf<String, Pair<String, ServerLogin>>()
        private val sessions = mutableMapOf<String, Pair<String, SecretKey>>()

        /** Every request restores the keys, as a stateless server instance would. */
        private fun opaque() = OpaqueServer.restore(ServerKeys(secretStore.copyOf()))

        fun handle(path: String, body: Map<String, String>): Map<String, String> =
            try {
                route(path, body)
            } catch (e: OpaqueException.AuthenticationFailed) {
                mapOf("status" to "401")
            } catch (e: OpaqueException) {
                mapOf("status" to "400")
            }

        private fun route(path: String, body: Map<String, String>): Map<String, String> {
            fun bytes(key: String) = Base64.decode(body.getValue(key))
            val username = body["username"]
            return when (path) {
                "/register/start" -> opaque().use { server ->
                    val response = server.startRegistration(
                        RegistrationRequest(bytes("request")),
                        CredentialIdentifier.of(username!!),
                    )
                    mapOf("response" to Base64.encode(response.bytes))
                }

                "/register/finish" -> opaque().use { server ->
                    val file = server.finishRegistration(RegistrationUpload(bytes("upload")))
                    database[username!!] = Base64.encode(file.bytes)
                    emptyMap()
                }

                "/login/start" -> opaque().use { server ->
                    val file = database[username!!]?.let { PasswordFile(Base64.decode(it)) }
                    val login = server.startLogin(
                        file,
                        CredentialRequest(bytes("request")),
                        CredentialIdentifier.of(username),
                        context = CONTEXT,
                    )
                    val loginId = Base64.encode(Random.nextBytes(16))
                    pendingLogins[loginId] = username to login
                    mapOf("loginId" to loginId, "response" to Base64.encode(login.response.bytes))
                }

                "/login/finish" -> {
                    // Removed before finishing, so a login can be finished once, even if it fails.
                    val (user, login) = pendingLogins.remove(body.getValue("loginId"))
                        ?: return mapOf("status" to "404")
                    val sessionKey = login.use { it.finish(CredentialFinalization(bytes("finalization"))) }
                    val sessionId = Base64.encode(Random.nextBytes(16))
                    sessions[sessionId] = user to sessionKey
                    mapOf("sessionId" to sessionId)
                }

                "/whoami" -> {
                    val (user, key) = sessions[body.getValue("sessionId")]
                        ?: return mapOf("status" to "404")
                    val expected = key.derive(CONFIRMATION, 32)
                    if (!expected.constantTimeEquals(bytes("confirmation"))) return mapOf("status" to "401")
                    mapOf("username" to user)
                }

                else -> mapOf("status" to "404")
            }
        }
    }

    /** An app's client, which only sees the [transport]. */
    private class FakeClient(private val transport: Transport) {

        private fun call(path: String, body: Map<String, String>): Map<String, String> {
            val response = transport.send(path, body)
            response["status"]?.let { throw HttpException(it.toInt()) }
            return response
        }

        fun register(username: String, password: String) {
            OpaqueClient.startRegistration(Password.of(password.toCharArray())).use { registration ->
                val response = call(
                    "/register/start",
                    mapOf("username" to username, "request" to Base64.encode(registration.request.bytes)),
                )
                registration.finish(RegistrationResponse(Base64.decode(response.getValue("response")))).use {
                    call("/register/finish", mapOf("username" to username, "upload" to Base64.encode(it.upload.bytes)))
                }
            }
        }

        /** Logs in and returns the session ID and the client's session key. */
        fun login(username: String, password: String): Pair<String, SecretKey> =
            startLogin(username, password).complete()

        fun startLogin(username: String, password: String): PendingLogin {
            val login = OpaqueClient.startLogin(Password.of(password.toCharArray()))
            val response = call(
                "/login/start",
                mapOf("username" to username, "request" to Base64.encode(login.request.bytes)),
            )
            return PendingLogin(login, response.getValue("loginId"), response.getValue("response"))
        }

        inner class PendingLogin(
            private val login: ClientLogin,
            val loginId: String,
            /** The server's credential response, in Base64. */
            val response: String,
        ) {
            /** The client's half of finishing: what it would send, and its session key. */
            fun finishLocally(): LoginResult =
                login.use { it.finish(CredentialResponse(Base64.decode(response)), context = CONTEXT) }

            fun complete(): Pair<String, SecretKey> {
                val result = finishLocally()
                val sessionId = sendFinalization(result.finalization).getValue("sessionId")
                result.exportKey.close()
                return sessionId to result.sessionKey
            }

            fun sendFinalization(finalization: CredentialFinalization) =
                call("/login/finish", mapOf("loginId" to loginId, "finalization" to Base64.encode(finalization.bytes)))
        }

        fun whoami(sessionId: String, sessionKey: SecretKey): String {
            val confirmation = sessionKey.derive(CONFIRMATION, 32).use { it.bytes() }
            return call("/whoami", mapOf("sessionId" to sessionId, "confirmation" to Base64.encode(confirmation)))
                .getValue("username")
        }
    }

    private val secretStore = OpaqueServer.generate().use { it.keys().bytes }
    private val server = FakeServer(secretStore)
    private val client = FakeClient(server::handle)

    @Test
    fun registerThenLoginAuthenticatesTheSession() {
        client.register("alice", "correct-horse-battery-staple")

        val (sessionId, sessionKey) = client.login("alice", "correct-horse-battery-staple")

        assertEquals("alice", client.whoami(sessionId, sessionKey))
    }

    @Test
    fun serverStoresNoPassword() {
        client.register("alice", "correct-horse-battery-staple")

        val stored = Base64.decode(server.database.getValue("alice"))
        val password = "correct-horse-battery-staple".encodeToByteArray()
        val containsPassword = (0..stored.size - password.size).any { i ->
            password.indices.all { stored[i + it] == password[it] }
        }
        assertTrue(!containsPassword)
    }

    @Test
    fun wrongPasswordFailsOnTheClient() {
        client.register("alice", "correct-horse-battery-staple")

        assertFailsWith<OpaqueException.AuthenticationFailed> {
            client.login("alice", "Tr0ub4dor&3")
        }
    }

    @Test
    fun unknownUserIsIndistinguishableUntilTheEnd() {
        client.register("alice", "correct-horse-battery-staple")

        val known = client.startLogin("alice", "wrong password")
        val unknown = client.startLogin("mallory", "wrong password")

        // The responses for an existing and a missing account look alike.
        assertEquals(Base64.decode(known.response).size, Base64.decode(unknown.response).size)
        assertFailsWith<OpaqueException.AuthenticationFailed> { known.finishLocally() }
        assertFailsWith<OpaqueException.AuthenticationFailed> { unknown.finishLocally() }
    }

    @Test
    fun serverRestartKeepsAccountsWorking() {
        client.register("alice", "correct-horse-battery-staple")

        val restarted = FakeServer(secretStore.copyOf(), server.database.toMutableMap())
        val (sessionId, sessionKey) = FakeClient(restarted::handle).login("alice", "correct-horse-battery-staple")

        assertEquals("alice", FakeClient(restarted::handle).whoami(sessionId, sessionKey))
    }

    @Test
    fun interleavedLoginsDoNotMixUp() {
        client.register("alice", "alice password")
        client.register("bob", "bob password")

        val alice = client.startLogin("alice", "alice password")
        val bob = client.startLogin("bob", "bob password")
        val (bobSession, bobKey) = bob.complete()
        val (aliceSession, aliceKey) = alice.complete()

        assertEquals("alice", client.whoami(aliceSession, aliceKey))
        assertEquals("bob", client.whoami(bobSession, bobKey))
        // Each session key only works for its own session.
        assertEquals(401, assertFailsWith<HttpException> { client.whoami(aliceSession, bobKey) }.status)
    }

    @Test
    fun finalizationCannotBeReplayed() {
        client.register("alice", "correct-horse-battery-staple")
        val pending = client.startLogin("alice", "correct-horse-battery-staple")
        val result = pending.finishLocally()

        assertNotNull(pending.sendFinalization(result.finalization)["sessionId"])
        assertEquals(404, assertFailsWith<HttpException> { pending.sendFinalization(result.finalization) }.status)
    }

    @Test
    fun finalizationForAnotherLoginIsRejected() {
        client.register("alice", "alice password")
        client.register("bob", "bob password")
        val alice = client.startLogin("alice", "alice password")
        val bob = client.startLogin("bob", "bob password")

        // Alice's finalization sent as Bob's login: the server must not open a session for Bob.
        val aliceResult = alice.finishLocally()
        assertEquals(401, assertFailsWith<HttpException> { bob.sendFinalization(aliceResult.finalization) }.status)
    }

    @Test
    fun tamperingInTransitFailsAuthentication() {
        client.register("alice", "correct-horse-battery-staple")

        val tampering = FakeClient { path, body ->
            val response = server.handle(path, body)
            if (path == "/login/start") {
                val bytes = Base64.decode(response.getValue("response"))
                bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
                response + ("response" to Base64.encode(bytes))
            } else {
                response
            }
        }

        assertFailsWith<OpaqueException.AuthenticationFailed> {
            tampering.login("alice", "correct-horse-battery-staple")
        }
    }

    @Test
    fun malformedRequestsAreRejectedWithoutCrashing() {
        val response = server.handle(
            "/login/start",
            mapOf("username" to "alice", "request" to Base64.encode(byteArrayOf(1, 2, 3))),
        )

        assertEquals("400", response["status"])
        assertNull(response["response"])
    }

    private companion object {
        val CONTEXT = LoginContext.of("opaque-kmp/e2e-test/v1")
        const val CONFIRMATION = "opaque-kmp/e2e-test/confirmation"
    }
}
