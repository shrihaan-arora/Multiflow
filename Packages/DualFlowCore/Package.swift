// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "DualFlowCore",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(
            name: "DualFlowCore",
            targets: ["DualFlowCore"]
        )
    ],
    targets: [
        .target(
            name: "DualFlowCore",
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ],
            linkerSettings: [
                .linkedFramework("Network"),
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("CoreWLAN"),
                .linkedFramework("IOKit")
            ]
        ),
        .testTarget(
            name: "DualFlowCoreTests",
            dependencies: ["DualFlowCore"],
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ]
        )
    ]
)
