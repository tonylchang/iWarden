// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "WardenVault",
    platforms: [
        .iOS("26.0"),
        .macOS("26.0"),
    ],
    products: [
        .library(name: "WardenVault", targets: ["WardenVault"]),
    ],
    dependencies: [
        .package(path: "../WardenCrypto"),
        .package(path: "../WardenAPI"),
        .package(path: "../WardenStore"),
        .package(path: "../WardenSecurity"),
        .package(path: "../WardenPasskey"),
        .package(path: "../WardenCLIProtocol"),
    ],
    targets: [
        .target(
            name: "WardenVault",
            dependencies: ["WardenCrypto", "WardenAPI", "WardenStore", "WardenSecurity", "WardenPasskey", "WardenCLIProtocol"],
            resources: [.copy("Resources/public_suffix_list.dat")]
        ),
        .testTarget(
            name: "WardenVaultTests",
            dependencies: ["WardenVault", .product(name: "WardenTestSupport", package: "WardenAPI")],
            // Snapshot references are read via #filePath (the tests run
            // from a checkout), not from the test bundle.
            exclude: ["__Snapshots__"]
        ),
    ]
)
