// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "WardenStore",
    platforms: [
        .iOS("26.0"),
        .macOS("26.0"),
    ],
    products: [
        .library(name: "WardenStore", targets: ["WardenStore"]),
    ],
    dependencies: [
        .package(path: "../WardenCrypto"),
        .package(path: "../WardenAPI"),
        .package(path: "../WardenSecurity"),
    ],
    targets: [
        .target(name: "WardenStore", dependencies: ["WardenCrypto", "WardenAPI", "WardenSecurity"]),
        .testTarget(name: "WardenStoreTests", dependencies: ["WardenStore"]),
    ]
)
