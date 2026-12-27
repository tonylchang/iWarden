// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "WardenPasskey",
    platforms: [
        .iOS("26.0"),
        .macOS("26.0"),
    ],
    products: [
        .library(name: "WardenPasskey", targets: ["WardenPasskey"]),
    ],
    targets: [
        // WebAuthn/FIDO2 crypto for a passkey authenticator. Foundation +
        // CryptoKit only — zero third-party dependencies.
        .target(name: "WardenPasskey"),
        .testTarget(name: "WardenPasskeyTests", dependencies: ["WardenPasskey"]),
    ]
)
