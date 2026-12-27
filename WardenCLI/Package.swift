// swift-tools-version: 6.0
import PackageDescription

// The `iwarden` command-line tool (macOS only — there is no shell on iOS). The
// wire contract lives in the separate `WardenCLIProtocol` package, shared with
// the app's server side. See `docs/design/CLI.md`.
let package = Package(
    name: "WardenCLI",
    platforms: [.macOS("26.0")],
    products: [
        .executable(name: "iwarden", targets: ["iwarden"]),
    ],
    dependencies: [
        .package(path: "../WardenCLIProtocol"),
        .package(path: "../WardenCrypto"),
    ],
    targets: [
        .executableTarget(
            name: "iwarden",
            dependencies: [
                .product(name: "WardenCLIProtocol", package: "WardenCLIProtocol"),
                .product(name: "WardenCrypto", package: "WardenCrypto"),
            ]
        ),
    ]
)
