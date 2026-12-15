// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "MacMemGuard",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "MemGuardCore", targets: ["MemGuardCore"]),
        .executable(name: "memguardd", targets: ["memguardd"]),
        .executable(name: "MacMemGuard", targets: ["MacMemGuardApp"])
    ],
    targets: [
        .target(
            name: "MemGuardCore",
            path: "Sources/MemGuardCore",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .executableTarget(
            name: "memguardd",
            dependencies: ["MemGuardCore"],
            path: "Sources/MemGuardDaemon",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .executableTarget(
            name: "MacMemGuardApp",
            dependencies: ["MemGuardCore"],
            path: "Sources/MacMemGuardApp",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .testTarget(
            name: "MemGuardCoreTests",
            dependencies: ["MemGuardCore"],
            path: "Tests/MemGuardCoreTests",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        )
    ]
)
