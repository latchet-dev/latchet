# Latchet for Kotlin and Android

An Android app, or any JVM program, joins a private network by calling one
function. The library runs inside your process without VPN permissions, a
virtual network card, or open ports on the phone.

It is a thin layer over the project's C ABI, with a small JNI file in between
and one dependency, `kotlinx-coroutines-core`.

```kotlin
val node = Latchet.up(
    joinKey = joinKey,                                  // a credential: keep it out of source control
    stateDir = File(context.noBackupFilesDir, "latchet").path,  // keeps the key and the identity across runs
)

// Reach a service another member published.
node.dial("api:8000").use { socket ->
    socket.outputStream.write("GET /health HTTP/1.0\r\n\r\n".toByteArray())
    println(socket.inputStream.readBytes().decodeToString())
}

// Publish a port and answer whoever connects.
val listener = node.listen(8000)
listener.connections().collect { socket -> /* ... */ }

// UDP, a local port for tools that know nothing about Latchet, and a proxy.
val udp = node.dialUdp("dns", 53)
val port = node.forward(0, "db", 5432)
val proxy = node.proxy()
```

Use `noBackupFilesDir`: a key that is backed up and restored to another device
makes two devices one node. A new device joins again.

The call signatures are in the [Kotlin reference](../../docs/reference/api-kotlin.md).

## Use it with OkHttp

For a plain `http://` service, forward a local port to it:

```kotlin
val port = node.forward(0, "api", 8000)
val body = client.newCall(Request.Builder().url("http://127.0.0.1:$port/health").build())
    .execute().use { it.body?.string() }
```

Android must permit cleartext traffic to `127.0.0.1` for this.

For `https://` services, `node.proxy()` starts a proxy on `127.0.0.1` that only
your app can use. Point OkHttp at it, and every `https://` request to a member
name goes through the private network (it does not work for `http://` URLs):

```kotlin
val proxy = node.proxy()
val client = OkHttpClient.Builder()
    .proxy(proxy.javaProxy)   // Proxy(HTTP, 127.0.0.1:port)
    .proxyAuthenticator { _, response ->
        response.request.newBuilder().header("Proxy-Authorization", proxy.authorization).build()
    }
    .build()

val body = client.newCall(Request.Builder().url("https://api.latchet.internal:8443/health").build())
    .execute().use { it.body?.string() }
```

## What a phone does to your app

Mobile systems limit what a background app can do, and a node inside the app
lives by the same rules.

- **Background and silent modes.** Tell the node when the app leaves or enters
  the foreground with `node.setPowerMode(PowerMode.BACKGROUND)` and
  `PowerMode.FOREGROUND`. In `PowerMode.SILENT` the node notifies the control
  plane that it is paused, closes its connections cleanly, and emits zero
  packets until you switch back to `FOREGROUND` (for example on an FCM wake
  notification). Latchet does not embed push notification delivery itself.
  When the system freezes the process without `SILENT`, the node neither sends
  nor receives, then reconnects on its own; `node.events()` reports `Resumed`
  followed by `Reconnecting` and `Reconnected`.
- **Changing networks.** Call `node.networkChanged()` from
  `ConnectivityManager.NetworkCallback.onAvailable`, so that a switch between
  Wi-Fi and mobile data is noticed at once.
- **Inbound.** A port published with `listen`, `expose` or `bindUdp` is
  reachable only while the app is running. Nothing can connect to a suspended
  app. If you need something always reachable, run a node on a server and have
  the app dial it.
- **One node per process.** Create the node where it lives as long as the part
  of the app that uses the network (a foreground service, an application
  scope), and close it with `node.shutdown()` when that part ends.
- **State.** Give `stateDir` a directory inside the app's private storage so the
  node keeps its name and key. Without it, use `ephemeral = true` and the node
  gets a new identity on every start.

## Building

You need the Rust toolchain, a C compiler, JDK 17 and Gradle 8.10. For Android
you also need the Android SDK (platform 34) and NDK 27, and the Rust targets
`aarch64-linux-android` and `x86_64-linux-android`.

```sh
# Desktop JVM (Linux x86_64): the jar the tests use
bindings/kotlin/build.sh --jvm
cd bindings/kotlin && gradle :jvm:test :jvm:jar

# Android: arm64-v8a and x86_64 inside one AAR
export ANDROID_HOME=/path/to/android-sdk ANDROID_NDK_HOME=$ANDROID_HOME/ndk/27.2.12479018
bindings/kotlin/build.sh --android
cd bindings/kotlin && gradle :android:assembleRelease
```

The jar lands in `jvm/build/libs/` and the AAR in `android/build/outputs/aar/`.
The native libraries are build products; they are not committed.

`lab/Dockerfile` describes an image with every tool above except the Android
SDK, and `lab/android-sdk.sh` installs the SDK, NDK, emulator and system image
into a directory you can keep between runs. The Android SDK has its own license
that you accept when you run it.

## Tests

`gradle :jvm:test` runs the unit tests anywhere. The network tests need a
control plane, a relay and an echo node; they join with the token in
`LATCHET_JOIN` and run when `LATCHET_LAB=1` is set. They cover joining, a TCP round trip
with a checksum, UDP, forwarding, the proxy, exposing a local service,
cancellation, descriptor leaks, losing the network and a frozen process.

`android/src/androidTest` holds an instrumented test that joins the lab and does
a TCP round trip on a device or emulator; pass the join key with
`-e joinKey <token>`.

## How it works

Control calls block with a deadline, and the library runs them off your thread:
`dial`, `accept`, `up` and the receives are `suspend` functions. A TCP
connection is handed over as a file descriptor of a local socket the library
connects to the encrypted stream, so `inputStream` and `outputStream` are the
operating system's: blocking reads and writes, half-close, no copy per message.
On Android the descriptor is adopted by a `ParcelFileDescriptor`; on a desktop
JVM it becomes a `FileDescriptor`.

Every `LatchetSocket` owns its descriptor and its library handle until you call
`close()`, which releases both exactly once and wakes any thread blocked in a
read. If a coroutine is cancelled while a dial is in flight, the connection is
closed as soon as the dial completes.

UDP has no stream to hand over, so each datagram crosses the boundary in one
call.

Errors are `LatchetException` with the protocol `code`, a sentence about what
happened and a `hint`.

## Platforms

Android 8.0 (API 26) or newer on arm64-v8a and x86_64. The desktop jar is Linux
x86_64 and exists so the library can be tested without a phone. Windows, macOS
and 32-bit Android are not supported in this version.
