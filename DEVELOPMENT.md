# DualFlow Development Guide

## Requirements

- Apple Silicon Mac (tested on `arm64`, macOS 27.0)
- Xcode 27.2+ / Swift 6.4.2+

## Repository Layout

- `Packages/DualFlowCore/`: Modular Swift 6 package containing all networking models, discovery, routing inspection, monitoring, and unit tests.
- `App/`: Native macOS SwiftUI application target (`DualFlow`).
- `DualFlow.xcodeproj`: Xcode project linking local `DualFlowCore`.

## Building & Running Tests

### Run Core Unit Tests (Hardware-Independent)

```bash
swift test --package-path Packages/DualFlowCore
```

### Build Native macOS App via Xcode

```bash
xcodebuild -project DualFlow.xcodeproj -scheme DualFlow -configuration Debug build
```

## Testing Philosophy

Hardware-dependent macOS APIs (`NWPathMonitor`, `SystemConfiguration`, `CoreWLAN`, Darwin `sysctl`, `getifaddrs`) are isolated behind Sendable protocols (`InterfaceDataSource`, `RouteTableReader`). All CI and unit test suites verify behavior using deterministic mock fixtures covering:
- Wi-Fi-only, USB-tether-only, and simultaneous Wi-Fi + USB topologies
- Dynamic BSD interface numbering (never assuming `en0`/`en5`)
- Missing or incomplete IP configurations
- Primary unscoped vs. scoped (`RTF_IFSCOPE`) kernel routes

Live integration verification against real Apple Silicon interfaces is executed locally during milestone validation without persisting private IP addresses or hardware identifiers in tests or git commits.
