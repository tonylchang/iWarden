// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "WardenPortability",
    platforms: [
        .iOS("26.0"),
        .macOS("26.0"),
    ],
    products: [
        .library(name: "WardenPortability", targets: ["WardenPortability"]),
    ],
    dependencies: [
        .package(path: "../WardenCrypto"),
        .package(path: "../WardenAPI"),
    ],
    targets: [
        .target(name: "WardenPortability", dependencies: ["WardenCrypto", "WardenAPI"]),
        .testTarget(name: "WardenPortabilityTests", dependencies: ["WardenPortability", "WardenCrypto", "WardenAPI",
            .product(name: "WardenTestSupport", package: "WardenAPI")], resources: [.copy("Fixtures")]),
    ]
)
