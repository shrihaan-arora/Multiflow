# Multiflow Development Guide

## Requirements

- Apple Silicon Mac (`arm64`, macOS 15+ / tested on macOS 27.0)
- Xcode 27.2+ / Swift 6.0+ (Swift 6.4.2)

## Build & Run Commands

### 1. Build Native macOS Application

```bash
xcodebuild -project Multiflow.xcodeproj -scheme Multiflow -configuration Debug build
```

### 2. Run Full Automated Test Suite (`MultiflowCoreTests` + `MultiflowTransportTests`)

```bash
swift test --package-path Packages/MultiflowCore
```

Runs all unit tests, mocked hardware lifecycle scenarios, AEAD tamper/reassembly checks, local `127.0.0.1` UDP loopback relay E2E, and the deterministic simulated benchmark comparison suite.

### 3. Run Physical Network Validation Tool (`multiflow-validate`)

Default safe mode (passive counters + unmetered Wi-Fi probe, cellular probing off):
```bash
swift run --package-path Packages/MultiflowCore multiflow-validate
```

Structured JSON report with explicit cellular probe opt-in and transition watch window (run once iPhone USB-C Personal Hotspot is connected):
```bash
swift run --package-path Packages/MultiflowCore multiflow-validate --json --allow-cellular-probe --watch 10
```

### 4. Local Relay & Simulated Multipath Lab

- **Automated Loopback Relay Test:** Runs `TransportRelay.startLocalLoopbackUDPRelay(port: 0)` on `127.0.0.1` during `MultiflowTransportE2ETests.testLocalLoopbackUDPRelayEndToEnd`.
- **In-App Opt-In Lab:** Open `Multiflow.app` → **Settings** → toggle **Enable Isolated Multipath Transport Proof of Concept** (or enable inside **Scheduling**), then run a simulated transfer or comparison benchmark.
