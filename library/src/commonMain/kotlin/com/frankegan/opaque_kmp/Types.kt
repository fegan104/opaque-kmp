package com.frankegan.opaque_kmp

import kotlin.jvm.JvmInline

/**
 * A user's password.
 *
 * The bytes are wiped when the password is passed to [OpaqueClient.startRegistration] or
 * [OpaqueClient.startLogin], so a [Password] can be used once. Prefer building it from a
 * `CharArray` or `ByteArray` you can wipe over a `String`, which stays in memory until collected.
 */
@JvmInline
value class Password(private val bytes: ByteArray) {
    override fun toString(): String = "Password(***)"

    /** Overwrites the password bytes with zeros. */
    fun wipe() = bytes.fill(0)

    internal fun unwrap(): ByteArray = bytes

    companion object {
        /** Encodes [text] as UTF-8. */
        fun of(text: String): Password = Password(text.encodeToByteArray())

        /**
         * Encodes [chars] as UTF-8 without making a `String` that could not be wiped. Wipe
         * [chars] afterwards.
         */
        fun of(chars: CharArray): Password = Password(encodeUtf8(chars))
    }
}

/** UTF-8 encoding straight into one array; unpaired surrogates become '?' like in Kotlin. */
private fun encodeUtf8(chars: CharArray): ByteArray {
    var size = 0
    var i = 0
    while (i < chars.size) {
        val c = chars[i]
        size += when {
            c.code < 0x80 -> 1
            c.code < 0x800 -> 2
            c.isHighSurrogate() && i + 1 < chars.size && chars[i + 1].isLowSurrogate() -> { i++; 4 }
            c.isSurrogate() -> 1
            else -> 3
        }
        i++
    }
    val out = ByteArray(size)
    var o = 0
    i = 0
    while (i < chars.size) {
        val c = chars[i]
        val code = c.code
        when {
            code < 0x80 -> out[o++] = code.toByte()
            code < 0x800 -> {
                out[o++] = (0xC0 or (code shr 6)).toByte()
                out[o++] = (0x80 or (code and 0x3F)).toByte()
            }
            c.isHighSurrogate() && i + 1 < chars.size && chars[i + 1].isLowSurrogate() -> {
                val cp = 0x10000 + ((code - 0xD800) shl 10) + (chars[++i].code - 0xDC00)
                out[o++] = (0xF0 or (cp shr 18)).toByte()
                out[o++] = (0x80 or ((cp shr 12) and 0x3F)).toByte()
                out[o++] = (0x80 or ((cp shr 6) and 0x3F)).toByte()
                out[o++] = (0x80 or (cp and 0x3F)).toByte()
            }
            c.isSurrogate() -> out[o++] = '?'.code.toByte()
            else -> {
                out[o++] = (0xE0 or (code shr 12)).toByte()
                out[o++] = (0x80 or ((code shr 6) and 0x3F)).toByte()
                out[o++] = (0x80 or (code and 0x3F)).toByte()
            }
        }
        i++
    }
    return out
}

/** The name of an account on the server, such as a user ID. Not secret. */
@JvmInline
value class CredentialIdentifier(val bytes: ByteArray) {
    companion object {
        fun of(text: String) = CredentialIdentifier(text.encodeToByteArray())
    }
}

/** The client's identity bound into the handshake. Defaults to the client's public key. */
@JvmInline
value class ClientIdentity(val bytes: ByteArray) {
    companion object {
        fun of(text: String) = ClientIdentity(text.encodeToByteArray())
    }
}

/** The server's identity bound into the handshake. Defaults to the server's public key. */
@JvmInline
value class ServerIdentity(val bytes: ByteArray) {
    companion object {
        fun of(text: String) = ServerIdentity(text.encodeToByteArray())
    }
}

/**
 * Identities bound into registration and every later login. Both sides of a login must use the
 * identities the client registered with, or login fails with
 * [OpaqueException.AuthenticationFailed].
 */
class OpaqueIdentities(
    val client: ClientIdentity? = null,
    val server: ServerIdentity? = null,
)

/**
 * Application context bound into a login, such as a protocol name and version. Client and server
 * must pass the same context, or login fails with [OpaqueException.AuthenticationFailed].
 */
@JvmInline
value class LoginContext(val bytes: ByteArray) {
    companion object {
        fun of(text: String) = LoginContext(text.encodeToByteArray())
    }
}

/**
 * The server's long-term keys, private key and OPRF seed included. Store them as a secret:
 * leaking them allows offline dictionary attacks on every [PasswordFile].
 */
@JvmInline
value class ServerKeys(val bytes: ByteArray) {
    override fun toString(): String = "ServerKeys(***)"
}

/**
 * What the server stores for an account after registration. It does not reveal the password,
 * but allows an offline dictionary attack together with the [ServerKeys].
 */
@JvmInline
value class PasswordFile(val bytes: ByteArray)

/** Registration message 1, client to server. */
@JvmInline
value class RegistrationRequest(val bytes: ByteArray)

/** Registration message 2, server to client. */
@JvmInline
value class RegistrationResponse(val bytes: ByteArray)

/** Registration message 3, client to server. */
@JvmInline
value class RegistrationUpload(val bytes: ByteArray)

/** Login message 1, client to server. */
@JvmInline
value class CredentialRequest(val bytes: ByteArray)

/** Login message 2, server to client. */
@JvmInline
value class CredentialResponse(val bytes: ByteArray)

/** Login message 3, client to server. */
@JvmInline
value class CredentialFinalization(val bytes: ByteArray)
