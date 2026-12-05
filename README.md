# opaque-kmp

Kotlin Multiplatform bindings for [OPAQUE](https://www.rfc-editor.org/rfc/rfc9807), the password
authentication protocol in which the server never sees the password, not even at registration.
A stolen password database can only be attacked by guessing passwords one at a time against the
server's keys, and every guess costs a full Argon2id run.

The cryptography is [opaque-ke](https://github.com/facebook/opaque-ke) in Rust, called from Kotlin
through [UniFFI](https://mozilla.github.io/uniffi-rs/) and [OxiKT](https://docs.oxikt.dev/).

| Target | Kotlin target |
| --- | --- |
| JVM (macOS, Linux, Windows) | `jvm()` |
| Android | `android` |
| iOS devices and simulator | `iosArm64()`, `iosSimulatorArm64()` |

Both sides of the protocol are included, so the same library serves an app and a Kotlin server.

## Installation

```kotlin
dependencies {
    implementation("com.frankegan:opaque-kmp:0.0.1")
}
```

## Usage

The protocol runs in two flows of three messages each. Every message is a value class wrapping a
`ByteArray`; send its `bytes` however you like, such as Base64 in JSON, and wrap the bytes in the
same type on the other side. The types make it impossible to pass a message to the wrong step.

### Server setup

The server needs one set of long-term keys. Generate them once and store them as a secret:
losing them invalidates every registration, and leaking them allows offline guessing against
every password file.

```kotlin
val server = OpaqueServer.generate()
saveSecret(server.keys().bytes)

// Later, on every start:
val server = OpaqueServer.restore(ServerKeys(loadSecret()))
```

### Registration

```kotlin
// Client
val registration = OpaqueClient.startRegistration(Password.of(passwordChars))
val response: RegistrationResponse = api.startRegistration(registration.request)
val result = registration.finish(response)
api.finishRegistration(result.upload)

// Server
fun startRegistration(request: RegistrationRequest, username: String): RegistrationResponse =
    server.startRegistration(request, CredentialIdentifier.of(username))

fun finishRegistration(upload: RegistrationUpload, username: String) {
    val passwordFile: PasswordFile = server.finishRegistration(upload)
    database.save(username, passwordFile.bytes)
}
```

### Login

```kotlin
// Client
val login = OpaqueClient.startLogin(Password.of(passwordChars))
val response: CredentialResponse = api.startLogin(login.request)
val result = login.finish(response)          // throws AuthenticationFailed for a wrong password
api.finishLogin(result.finalization)
val sessionKey: SecretKey = result.sessionKey

// Server
fun startLogin(request: CredentialRequest, username: String): CredentialResponse {
    val passwordFile = database.load(username)?.let(::PasswordFile)
    val login = server.startLogin(passwordFile, request, CredentialIdentifier.of(username))
    pendingLogins[username] = login
    return login.response
}

fun finishLogin(finalization: CredentialFinalization, username: String): SecretKey =
    pendingLogins.remove(username)!!.finish(finalization)  // throws AuthenticationFailed
```

The user is authenticated only once the server's `finish` succeeds. Both sides then hold the same
session key.

For an unknown username, pass `null` as the password file. The server still answers with a
response that looks real, so the client cannot tell whether the account exists, and the login
fails at the end like a wrong password would.

### Using the keys

`SecretKey` holds its bytes in native memory, wiped on `close()`, and prints as `SecretKey(***)`.
Derive a key per purpose instead of using a session key directly, and compare keys and MACs in
constant time:

```kotlin
result.sessionKey.use { sessionKey ->
    val encryptionKey = sessionKey.derive("myapp/v1/encryption", 32)

    // Compare secrets with constantTimeEquals, never with contentEquals.
    val confirmation = sessionKey.derive("myapp/v1/confirmation", 32)
    check(confirmation.constantTimeEquals(confirmationFromPeer))
}
```

`bytes()` returns a copy for APIs outside this library; overwrite it with `fill(0)` when done.

Registration and every login also return an **export key**, which only the client can compute
from the password. Use it to encrypt data the server must not be able to read.

### Identities and context

By default the handshake binds the client's and server's public keys. To bind names instead, pass
the same `OpaqueIdentities` at registration and at every login, on both sides:

```kotlin
val identities = OpaqueIdentities(ClientIdentity.of("alice"), ServerIdentity.of("example.com"))
```

A `LoginContext`, such as `LoginContext.of("myapp/v1")`, binds the login to your application and
protocol version. Client and server must pass the same one.

### Key stretching

The client stretches the password with Argon2id before anything leaves the device. The default,
`KeyStretching.MemoryConstrained`, uses 64 MiB, 3 iterations and 4 lanes, the same as the
`"memory-constrained"` default of
[@serenity-kit/opaque](https://github.com/serenity-kit/opaque). Stronger or weaker settings can
be passed at registration and login:

```kotlin
val stretching = KeyStretching.Custom(memoryKiB = 128 * 1024, iterations = 3, parallelism = 4)
OpaqueClient.startRegistration(password, stretching)
OpaqueClient.startLogin(password, stretching)
```

Settings below the OWASP minimum (19 MiB with 2 iterations) are rejected.

> [!IMPORTANT]
> An account must log in with the setting it registered with: any other setting fails exactly
> like a wrong password. Store the setting with the account, for example next to its password
> file on the server; it is not secret. To strengthen an account later, log in with the old
> setting, then register again with the new one.

### Errors

Every operation throws a subclass of the sealed `OpaqueException`:

| Exception | Meaning |
| --- | --- |
| `AuthenticationFailed` | Wrong password, unknown account, other server keys, mismatched identities, context or key stretching, or a tampered message. Deliberately does not say which. |
| `MalformedMessage` | A message or stored value could not be parsed. |
| `InvalidInput` | An invalid argument, such as an empty password or weak key stretching. |
| `AlreadyUsed` | A handshake was finished twice, after a failed attempt, or after `close()`. |
| `Internal` | An unexpected internal error. |

## Handling secrets

- **Passwords:** `startRegistration` and `startLogin` wipe the `Password` they are given, so each
  can be used once. Prefer `Password.of(CharArray)`, which encodes without creating a `String`,
  and wipe the `CharArray` too. A `String` cannot be wiped and stays in memory until collected.
- **Keys:** `Password`, `ServerKeys`, `SecretKey` and `OpaqueServer` print as `***`, so they don't
  leak into logs.
- **Closing:** handshakes, results and keys are `AutoCloseable`. Closing them wipes their secrets
  right away; otherwise that happens when they are garbage collected.
- **Limits:** the JVM and Kotlin/Native garbage collectors may copy arrays, so wiping a `ByteArray`
  is best effort. The Rust side wipes what it holds reliably.

## Cipher suite

| Part | Choice |
| --- | --- |
| OPRF | Ristretto255 |
| Key exchange | 3DH with Ristretto255 and SHA-512 |
| Key stretching | Argon2id, configurable (see above) |

The suite is fixed, since changing it invalidates every registration. Compatibility with other
OPAQUE implementations using the same suite, such as @serenity-kit/opaque, has not been tested.

## Building

You need a JDK 17+, [Rust](https://rustup.rs/) and, for iOS, Xcode. Add the Rust targets for the
platforms you build:

```bash
rustup target add aarch64-apple-ios aarch64-apple-ios-sim aarch64-linux-android
```

Run the tests:

```bash
./gradlew :library:jvmTest :library:testAndroidHostTest :library:iosSimulatorArm64Test
```

```bash
cargo test --manifest-path library/Cargo.toml
```

The Rust crate lives in `library/src/commonMain/rust`. The generated low-level bindings are in the
`com.frankegan.opaque_kmp.ffi` package; use the API in `com.frankegan.opaque_kmp` instead.

## License

[Apache 2.0](LICENSE)
