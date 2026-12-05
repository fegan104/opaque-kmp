package com.frankegan.opaque_kmp

import com.frankegan.opaque_kmp.ffi.KeyStretching as FfiKeyStretching

/**
 * How the client stretches the password with Argon2id, to make guessing it from a stolen
 * password file slow.
 *
 * Registration and every later login of an account must use the same setting: another setting
 * fails with [OpaqueException.AuthenticationFailed], exactly like a wrong password. The server
 * does not need the setting, but it is a good place to store which one each account registered
 * with, next to its [PasswordFile], and to tell the client before login. The setting is not
 * secret. To move an account to a stronger setting, log in with the old one, then register again
 * with the new one.
 */
sealed class KeyStretching {

    /**
     * Argon2id with 64 MiB of memory, 3 iterations and 4 lanes. The same as `"memory-constrained"`,
     * the default of `@serenity-kit/opaque`.
     */
    data object MemoryConstrained : KeyStretching()

    /**
     * Argon2id with custom costs.
     *
     * [memoryKiB] must be at least 19456 (19 MiB) and below 2097152 (2 GiB), [memoryKiB] times
     * [iterations] at least 38912, [iterations] at most 64 and [parallelism] 1 to 64; otherwise
     * [OpaqueClient] fails with [OpaqueException.InvalidInput].
     */
    data class Custom(val memoryKiB: Int, val iterations: Int, val parallelism: Int) : KeyStretching()

    internal fun toFfi(): FfiKeyStretching = when (this) {
        MemoryConstrained -> FfiKeyStretching.MemoryConstrained
        is Custom -> {
            if (memoryKiB < 0 || iterations < 0 || parallelism < 0) throw OpaqueException.InvalidInput()
            FfiKeyStretching.Custom(memoryKiB.toUInt(), iterations.toUInt(), parallelism.toUInt())
        }
    }
}
