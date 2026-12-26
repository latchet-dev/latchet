// swift-tools-version:5.9
//
// The Latchet Swift package: a thin layer over the C ABI in latchet.h.
// The manifest stays on swift-tools-version:5.9 to keep Swift 5 language mode;
// Linux builds require Swift 6.0 or newer.
//
// Two ways to get the native library:
//   - a Latchet.xcframework next to this file, which is what an app release
//     uses (build-xcframework.sh builds it on a Mac);
//   - otherwise the static library in lib/<platform>/ that build.sh produces,
//     which is how Linux builds and the tests run. Tell the linker where it is:
//     swift build -Xlinker -L$PWD/lib/linux-x86_64
import Foundation
import PackageDescription

let here = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let hasXCFramework = FileManager.default.fileExists(atPath: here + "/Latchet.xcframework")

let native: Target = hasXCFramework
    ? .binaryTarget(name: "CLatchet", path: "Latchet.xcframework")
    : .systemLibrary(name: "CLatchet", path: "Sources/CLatchet")

let package = Package(
    name: "Latchet",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [
        .library(name: "Latchet", targets: ["Latchet"]),
    ],
    targets: [
        native,
        .target(name: "Latchet", dependencies: ["CLatchet"]),
        .testTarget(name: "LatchetTests", dependencies: ["Latchet"]),
    ]
)
