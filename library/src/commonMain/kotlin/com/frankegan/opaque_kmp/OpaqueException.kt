package com.frankegan.opaque_kmp

import com.frankegan.opaque_kmp.ffi.ExportedOpaqueException

/** A failure of an OPAQUE operation. */
sealed class OpaqueException(message: String) : Exception(message) {
    /** A protocol message or stored value was malformed. */
    class MalformedMessage : OpaqueException("Invalid or malformed protocol message")

    /** An argument was invalid, such as an empty password. */
    class InvalidInput : OpaqueException("Invalid input")

    /**
     * Authentication failed: wrong password, unknown account, other server keys, mismatched
     * identities or context, or a tampered message. Deliberately does not say which.
     */
    class AuthenticationFailed : OpaqueException("Authentication failed")

    /** A handshake was finished twice, or finished after a failed attempt or after closing it. */
    class AlreadyUsed : OpaqueException("Handshake state was already used")

    /** An unexpected internal error. */
    class Internal : OpaqueException("Internal error")
}

/** Runs [block], turning the generated binding errors into [OpaqueException]s. */
internal inline fun <T> opaqueCall(block: () -> T): T =
    try {
        block()
    } catch (e: ExportedOpaqueException) {
        throw when (e) {
            is ExportedOpaqueException.Serialization -> OpaqueException.MalformedMessage()
            is ExportedOpaqueException.InvalidInput -> OpaqueException.InvalidInput()
            is ExportedOpaqueException.Verification -> OpaqueException.AuthenticationFailed()
            is ExportedOpaqueException.InvalidState -> OpaqueException.AlreadyUsed()
            is ExportedOpaqueException.LockPoisoned,
            is ExportedOpaqueException.Internal -> OpaqueException.Internal()
        }
    }
