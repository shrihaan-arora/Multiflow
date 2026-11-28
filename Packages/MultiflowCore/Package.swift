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
        ),
        .library(
            name: "MultiflowTransport",
            targets: ["MultiflowTransport"]
        ),
        .executable(
            name: "multiflow-validate",
            targets: ["MultiflowValidate"]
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
        .target(
            name: "MultiflowTransport",
            dependencies: ["MultiflowCore"],
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ],
            linkerSettings: [
                .linkedFramework("Network"),
                .linkedFramework("CryptoKit"),
                .linkedFramework("Security")
            ]
        ),
        .executableTarget(
            name: "MultiflowValidate",
            dependencies: ["MultiflowCore", "MultiflowTransport"],
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ]
        ),
        .testTarget(
            name: "MultiflowCoreTests",
            dependencies: ["MultiflowCore"],
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ]
        ),
        .testTarget(
            name: "MultiflowTransportTests",
            dependencies: ["MultiflowTransport", "MultiflowCore"],
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ]
        )
    ]
)
