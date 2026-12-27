// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "WardenAPI",
    platforms: [
        .iOS("26.0"),
        .macOS("26.0"),
    ],
    products: [
        .library(name: "WardenAPI", targets: ["WardenAPI"]),
        .library(name: "WardenTestSupport", targets: ["WardenTestSupport"]),
    ],
    dependencies: [
        .package(path: "../WardenCrypto"),
    ],
    targets: [
        .target(name: "WardenAPI", dependencies: ["WardenCrypto"]),
        .target(name: "WardenTestSupport", path: "IntegrationTestSupport"),
        .testTarget(name: "WardenAPITests", dependencies: ["WardenAPI", "WardenTestSupport"]),
    ]
)
