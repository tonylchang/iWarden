// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "WardenSecurity",
    platforms: [
        .iOS("26.0"),
        .macOS("26.0"),
    ],
    products: [
        .library(name: "WardenSecurity", targets: ["WardenSecurity"]),
    ],
    dependencies: [
        .package(path: "../WardenCrypto"),
    ],
    targets: [
        .target(name: "WardenSecurity", dependencies: ["WardenCrypto"]),
        .testTarget(name: "WardenSecurityTests", dependencies: ["WardenSecurity"]),
    ]
)
