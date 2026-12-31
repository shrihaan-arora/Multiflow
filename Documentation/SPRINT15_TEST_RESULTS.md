# Sprint 15 verification checkpoint

Clean sprint15/ballistic-integration at 0a0df98. Schemes Multiflow, MultiflowCore, MultiflowTransport, multiflow-validate and MultiflowPacketTunnel.

Baseline PASS on macOS (Debug build, 30 Xcode, 20 core, 26 transport and 4 offline Rust tests). No baseline test failures. Initial restricted shell could neither write Xcode caches nor access loopback. Approved ordinary build and network access resolved both without changing app sandbox settings.

GET / over the existing tunnel returned 200 text/html even with Accept application/json. Observed article cards, SVG history and 60-second expiry. No JSON link advertised.

## Final checkpoint · 25 December 2026

| Result | Evidence |
| --- | --- |
| PASS | Xcode Debug build and Multiflow scheme tests on My Mac, 30 passed. |
| PASS | Swift package, 20 core and 33 transport passed, two live tests skipped by default. Includes 7 new local tests and existing Rust interop. |
| PASS | Existing Rust relay unit tests, 4 passed offline. Rust sources unchanged. |
| PASS | Live dashboard test run separately, HTTP 200, fresh sample with CPU and session count. Debug snapshot showed live HTML values and disconnected UDP side by side. |
| PASS | Local temporary-PSK loopback exercised authenticated heartbeat, test-only shutdown, cancellation and session cleanup. Fixtures covered malformed/missing cards, staleness, disconnection, pin fingerprint, metered exclusion, retry limits and authentication failure. |
| PASS | Three standalone Python assertions for the proposed capacity card. |
| FAIL | No completed build or test failed. |
| PASS | Owner reran testLiveDashboard (0.036 s) and testLiveLAN (18.066 s), zero failures. Production Keychain access, pinned LAN handshake and encrypted heartbeat passed in XCTest. This supersedes the earlier SecurityAgent interruption. |
| BLOCKED | Total disk capacity absent from HTML. |
| NOT TESTED | Independent native GUI authentication and physical cellular connectivity. |
| NOT TESTED | Dell deployment, sustained production reconnect, physical cellular transfers, dual-uplink failover or bonding, VPN routing and prolonged UI polling. |

Existing Xcode test logs warn about duplicate MultiflowCore classes in the app and package framework. The baseline also emitted these warnings. The Debug snapshot logged a Charts axis-anchor warning. No production service, firewall, router, VPN or cellular settings changed.

## Repeat local checks

```sh
xcodebuild -list
xcodebuild -scheme Multiflow -configuration Debug build
xcodebuild -scheme Multiflow -destination 'platform=macOS' test
swift test --package-path Packages/MultiflowCore
(cd Relay/multiflow-relay && cargo test --offline)
git diff --check
```

For a passive Debug snapshot, launch the built app with arguments `--snapshot /tmp/ballistic.png --ballistic`. See [owner actions](SPRINT15_OWNER_ACTIONS.md) for opt-in live tests.
