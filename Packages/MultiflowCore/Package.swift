// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "MultiflowCore",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(
            name: "MultiflowCore",
            targets: ["MultiflowCore"]
        )
    ],
    targets: [
        .target(
            name: "MultiflowCore",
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
            name: "MultiflowCoreTests",
            dependencies: ["MultiflowCore"],
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ]
        )
    ]
)
