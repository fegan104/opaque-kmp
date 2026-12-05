package com.frankegan.opaque_kmp

import com.frankegan.opaque_kmp.ffi.SecretKey as FfiSecretKey

/**
 * A secret key held by native code and wiped when closed, or when collected if never closed.
 *
 * Prefer [derive] and [constantTimeEquals] to taking the key out with [bytes].
 */
class SecretKey internal constructor(private val key: FfiSecretKey) : AutoCloseable {

    /** The key length in bytes. */
    val size: Int get() = key.size().toInt()

    /**
     * Derives a key of [length] bytes for one purpose, named by [purpose], with HKDF-SHA512.
     *
     * Use a distinct purpose per use, such as `"myapp/v1/encryption"` and
     * `"myapp/v1/authentication"`, rather than using this key directly for several. The same
     * key and purpose always give the same result.
     *
     * @throws OpaqueException.InvalidInput if [purpose] is empty or [length] is not in 1..16320.
     */
    fun derive(purpose: String, length: Int): SecretKey = derive(purpose.encodeToByteArray(), length)

    /** Like [derive], with the purpose as bytes. */
    fun derive(purpose: ByteArray, length: Int): SecretKey {
        if (length !in 1..MAX_DERIVED_LENGTH) throw OpaqueException.InvalidInput()
        return SecretKey(opaqueCall { key.derive(purpose, length.toUInt()) })
    }

    /** Whether [other] is the same key, compared in constant time. */
    fun constantTimeEquals(other: SecretKey): Boolean = key.constantTimeEqualsKey(other.key)

    /**
     * Whether [other] holds the same bytes, compared in constant time so that the comparison does
     * not reveal how many leading bytes match. Use this instead of `contentEquals`.
     */
    fun constantTimeEquals(other: ByteArray): Boolean = key.constantTimeEquals(other)

    /**
     * Returns a copy of the key bytes, for APIs outside this library. Wipe the copy with
     * `fill(0)` when no longer needed.
     */
    fun bytes(): ByteArray = key.bytes()

    /** Wipes the key. */
    override fun close() = key.close()

    override fun toString(): String = "SecretKey(***)"

    private companion object {
        const val MAX_DERIVED_LENGTH = 255 * 64
    }
}
