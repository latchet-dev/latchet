<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Kotlin SDK quick reference

Package: `dev.latchet` (Apache-2.0), Kotlin 2.0 or newer, JDK 17. Builds an
Android AAR (`arm64-v8a` and `x86_64`, Android 8.0 / API 26+) and a Linux
x86_64 JVM JAR from source; see [Installing an SDK](install-sdk.md).

Calls that wait for the network are `suspend` functions. Connections expose
`InputStream` and `OutputStream`.

## Join

```kotlin
val node = Latchet.up(
    joinKey = BuildConfig.LATCHET_JOIN,                  // or null to read LATCHET_JOIN
    stateDir = File(context.noBackupFilesDir, "latchet").path,   // keeps the key and the identity
    name = "phone-app",                                  // requested on the first registration
    timeout = 30.seconds,                                // default deadline for control calls
)
```

Use `noBackupFilesDir`: a key that is backed up and restored to another device
makes two devices one node. A new device joins again.

Pass either `stateDir` or `ephemeral = true` (`invalid_argument` otherwise).
Keep the join key out of source control and logs. Call `node.shutdown()` from a
coroutine; it suspends.

`name` is a requested name on the first registration. In an unlocked network, if
another node already holds that name, the control plane assigns a numbered
suffix (such as `phone-app-2`) instead of failing; call `node.name()` (or
`node.status().name`) to read the assigned name. In a locked network, a
collision fails with `name_taken`. An SDK node runs inside your app process
without a CLI daemon socket.

## Publish and serve

```kotlin
val listener = node.listen(8000)               // publishes tcp:8000 inside the network
val socket = listener.accept()                 // suspends until a member connects
socket.peer.name                               // who connected
listener.connections().collect { handle(it) }  // or as a flow, until the listener closes

node.expose(8000, "127.0.0.1:8080")            // publish an existing loopback service
```

Closing the listener unpublishes the port and fails a waiting `accept` with
`closed`. `expose` is released by `node.close()`.

## Dial, forward, proxy

```kotlin
val socket = node.dial("db", 5432)             // or node.dial("db:5432")
val routed = node.dialVia("connector1", "10.20.0.5", 5432)

socket.outputStream.write(request)
socket.shutdownOutput()                        // half-close: the peer reads end of stream
val reply = socket.inputStream.readBytes()
socket.waitClosed(10.seconds)                  // the peer's transport has every byte
socket.close()

val port = node.forward(0, "db", 5432)         // 127.0.0.1:<port> -> db:5432; 0 picks a port
val proxy = node.proxy()                       // HTTP CONNECT and SOCKS5 on 127.0.0.1
```

Run blocking `LatchetSocket` reads and writes on `Dispatchers.IO`, and close
every socket when done. `waitClosed` confirms only that the peer's transport
acknowledged every byte you wrote; read `inputStream` to EOF for the peer's
reply.

### OkHttp and other HTTP clients

For a plain `http://` service, forward a local port to it:

```kotlin
val port = node.forward(0, "db", 8080)
client.newCall(Request.Builder().url("http://127.0.0.1:$port/health").build()).execute()
```

Android must permit cleartext traffic to `127.0.0.1` for this.

For `https://` services, `proxy()` returns a `LoopbackProxy` requiring its
credential. It only tunnels, so it does not work for `http://` URLs:

```kotlin
val proxy = node.proxy()
val client = OkHttpClient.Builder()
    .proxy(proxy.javaProxy)                                        // Proxy(HTTP, 127.0.0.1:port)
    .proxyAuthenticator { _, response ->
        response.request.newBuilder().header("Proxy-Authorization", proxy.authorization).build()
    }
    .build()
client.newCall(Request.Builder().url("https://db.latchet.internal:8443/health").build()).execute()
```

For clients that cannot use a proxy, call `node.forward(...)` instead.

## UDP

```kotlin
val listener = node.bindUdp(5353)              // publishes udp:5353 inside the network
val datagram = listener.recvFrom()             // suspends; datagram.data, datagram.peer
listener.sendTo(datagram.peer, datagram.data)  // reply to that member

val socket = node.dialUdp("dns", 53)
val routedUdp = node.dialUdpVia("connector1", "10.20.0.7", 9300)
socket.send(query)
val reply = socket.recv(5.seconds)             // null once the association ended
```

Payloads above `MAX_UDP_PAYLOAD` (65,507 bytes) fail with `frame_too_large`;
unpublished ports fail with `port_not_published`.

## Delegation

```kotlin
val key = node.mintChildKey(listOf("agent"), ttl = 5.minutes)
key.keyId?.let { node.revokeChildKey(it) }

// Token-only convenience wrapper (delegates to mintChildKey):
val token = node.mintJoinToken(listOf("agent"), ttl = 5.minutes)
```

Pass the minted token to the child through its environment; never log or commit it.
`ChildKey.toString()` redacts `token`. Revoking a key blocks further joins and
immediately frees its unused `max_children` slot without disconnecting child nodes
that already joined.

## Observe

```kotlin
val name = node.name()              // assigned node name (may carry a -2 suffix on collision)
val status = node.status()          // state, node id, name, ip6, peers with path and rtt
node.peers()
val routes = node.routes()          // List<RouteInfo> { name, via, targets, ports, standby }
status.peers.map { it.services }    // PeerStatus.services: the ports each peer published
node.networkChanged()               // call from ConnectivityManager's onAvailable
node.ping("db")                     // session round trip, needs no published port
node.whois("127.0.0.1:51234")       // the member behind a connection an exposed service saw
// with both addresses the answer is for exactly this connection
node.whois("127.0.0.1:51234", local = "127.0.0.1:8000")
Latchet.version
Latchet.commit

node.events().collect { event ->
    when (event) {
        is NodeEvent.StateChanged -> ...   // connecting, registered, reconnecting, paused, failed, stopped
        is NodeEvent.Reconnecting -> ...
        is NodeEvent.Reconnected -> ...
        is NodeEvent.Resumed -> ...        // the process was frozen and has just resumed
        is NodeEvent.PeerChanged -> ...
    }
}

node.nativeEvents().collect { event ->
    if (event.kind == "lagged") {
        val snapshot = node.status()       // events were dropped
    }
}
```

`events()` ends when the node closes; `interval` (default `1.seconds`) sets the
clock jump reported as `NodeEvent.Resumed`. `nativeEvents()` emits every native
event; after `"lagged"`, read `node.status()`.

## Mobile

Services published with `listen`, `expose`, or `bindUdp` are reachable only
while the app runs. Update the power mode from your Android lifecycle observer:

```kotlin
ProcessLifecycleOwner.get().lifecycle.addObserver(object : DefaultLifecycleObserver {
    override fun onStart(owner: LifecycleOwner) = node.setPowerMode(PowerMode.FOREGROUND)
    override fun onStop(owner: LifecycleOwner) = node.setPowerMode(PowerMode.BACKGROUND)
})
```

`FOREGROUND` and `BACKGROUND` probe only active peers and match relay
keepalives to NAT lifetime; `BACKGROUND` also closes idle connections.
`PowerMode.SILENT` pauses control registration, closes sessions, and stops all
timers (peers dialing it receive `peer_paused`); call
`node.setPowerMode(PowerMode.FOREGROUND)` when the app wakes (for example from
FCM) to reconnect immediately.

## Errors

Every failure is a `LatchetException` (`IOException`) with `code`, `detail`,
and `hint` (`isTimeout`, `isRetryable`). See [Handling errors](error-codes.md).

## Platforms

Android (`arm64-v8a` and `x86_64`, API 26 or newer) and Linux x86_64 JVM are
supported. Windows and macOS JVMs and 32-bit Android ABIs are not supported.

## Size and memory

<!-- sdk-footprint:kotlin -->
Measured footprint on Android arm64-v8a (`v0.2.0` sizes, `v0.1.0` Android memory, `v0.2.8` Linux JVM memory): **4.2 MiB** APK increment (code and resource shrinking enabled; **4.4 MiB** multi-ABI AAR) and **5.3 MiB** idle PSS increment (`v0.1.0`; 11.6 MiB `VmRSS` on Linux JVM; [size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:kotlin -->
