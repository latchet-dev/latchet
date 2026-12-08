// swift-tools-version:5.9
//
// The programs the memory scenario measures on Linux: the Swift node and its
// control. They live in their own package so the library's package stays free
// of lab code. Build with:
//   swift build -c release --scratch-path /swiftbuild-memory -Xlinker -L<bindings/swift>/lib/linux-x86_64
import PackageDescription

let package = Package(
    name: "LatchetMemory",
    dependencies: [
        .package(name: "Latchet", path: "../.."),
    ],
    targets: [
        .executableTarget(
            name: "memory",
            dependencies: [.product(name: "Latchet", package: "Latchet")]
        ),
        .executableTarget(name: "control"),
    ]
)
