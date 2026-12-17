# Latchet for iPhone

The app and its Packet Tunnel extension compile the Swift SDK sources with
a separate, flow-limited packet library. The default SDK build stays unchanged.

On an Apple silicon Mac with Xcode 16 or later and the Rust toolchain from
the repository root, install the two iOS targets and build unsigned:

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
bindings/swift/app/build.sh
bindings/swift/app/build.sh iphonesimulator
bindings/swift/app/test.sh
```

For a live test, start the network from the repository root and pass its
directory to the test. It enrolls a node, reopens its saved identity and
sends DNS and TCP packets to the extension's packet adapter.

```sh
scripts/apple-network.sh start "$PWD/target/phone-network"
bindings/swift/app/test.sh "$PWD/target/phone-network"
scripts/apple-network.sh stop "$PWD/target/phone-network"
```

Use a fresh lab network for the eight-sender test. Together with the phone
and echo node it uses the control server's registration allowance for one minute.

```sh
scripts/apple-network.sh start "$PWD/target/phone-pressure"
bindings/swift/app/test.sh "$PWD/target/phone-pressure" pressure
scripts/apple-network.sh stop "$PWD/target/phone-pressure"
```

Open Latchet.xcodeproj after building the library. For an iPhone, select
the same signing team for both targets. Register dev.latchet.phone and
dev.latchet.phone.Tunnel with Packet Tunnel and the shared app group
group.dev.latchet.phone. The simulator substitutes a local switch for the
VPN. Set the scheme's SCREEN environment variable to join, scan, sign,
approval, confirm, connecting, connected, stopping, offline, error or forget to
preview a screen.
