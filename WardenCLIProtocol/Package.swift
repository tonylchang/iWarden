// swift-tools-version: 6.0
import PackageDescription

// The wire contract shared by the `iwarden` CLI (client) and the iWarden app
// (server). Pure Foundation, no dependencies — its own package so both the
// executable and the app/WardenVault link one definition without either pulling
// in the other. See `docs/design/CLI.md`.
let package = Package(
    name: "WardenCLIProtocol",
    platforms: [
        .iOS("26.0"),
        .macOS("26.0"),
    ],
    products: [
        .library(name: "WardenCLIProtocol", targets: ["WardenCLIProtocol"]),
    ],
    targets: [
        .target(name: "WardenCLIProtocol"),
        .testTarget(name: "WardenCLIProtocolTests", dependencies: ["WardenCLIProtocol"]),
    ]
)
