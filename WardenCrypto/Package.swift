// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "WardenCrypto",
    platforms: [
        .iOS("26.0"),
        .macOS("26.0"),
    ],
    products: [
        .library(name: "WardenCrypto", targets: ["WardenCrypto"]),
        // Used by scripts/check_crypto_references.sh to cross-check Argon2id
        // and BLAKE2b against the upstream C reference implementations.
        .executable(name: "warden-crypto-vectors", targets: ["WardenCryptoVectors"]),
    ],
    targets: [
        .target(
            name: "WardenCrypto",
            resources: [.copy("Resources/eff_large_wordlist.txt")]
        ),
        .executableTarget(name: "WardenCryptoVectors", dependencies: ["WardenCrypto"]),
        .testTarget(name: "WardenCryptoTests", dependencies: ["WardenCrypto"]),
    ]
)
