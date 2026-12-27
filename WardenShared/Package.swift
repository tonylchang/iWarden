// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "WardenShared",
    platforms: [.iOS("26.0"), .macOS("26.0")],
    products: [.library(name: "WardenShared", targets: ["WardenShared"])],
    targets: [
        .target(name: "WardenShared"),
        .testTarget(name: "WardenSharedTests", dependencies: ["WardenShared"]),
    ]
)
