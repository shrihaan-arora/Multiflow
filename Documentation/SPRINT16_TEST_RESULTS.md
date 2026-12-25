# Sprint 16 verification · 25 December 2026

| Status | Evidence |
| --- | --- |
| PASS | Sprint 15 checkpoint 0c9622f. Debug build, 30 Xcode and 53 local package tests. No baseline failures. |
| PASS | Owner-reported Sprint 15 live dashboard 0.036 s and live pinned LAN XCTest 18.066 s, zero failures. |
| PASS | Sprint 16 Debug build and Multiflow scheme on My Mac, 30/30 including packet tunnel and localhost tests. |
| PASS | Swift package, 22 core plus 39 transport passed. Three opt-in tests skipped by default. Existing real Rust localhost interop, simulated loss, replay, invalid authentication, cancellation, recovery and bounded retry tests passed. |
| PASS | Offline Rust suite, 4/4. No relay source changes. |
| PASS | New live dashboard XCTest 0.025 s. Native Debug snapshots showed an active service, one server session, zero restarts and a disconnected local control. Three fresh samples 15 seconds apart populated CPU, RAM, temperature, sessions and both Ethernet charts. |
| PASS | Real UDP on two loopback sockets, authenticated ACKs and byte limit. Both sockets share lo0. Simulated route, link, address, removal, reattachment, cellular denial, duplicate accounting and state tests passed. |
| BLOCKED | The new 1 MiB Wi-Fi upload runner waited for macOS SecurityAgent and was stopped before a result. This does not invalidate the owner's earlier handshake test. |
| BLOCKED | Live total disk capacity is missing from the page. The optional Capacity GiB card passes fixture tests. Independent cellular ingress to the private IPv4 relay is unavailable. |
| NOT TESTED | GUI Keychain authentication, physical USB plug/unplug, physical dual traffic, external IPv6 ingress, physical failover, live sustained upload and VPN routing. Public TCP checks were tested with mocks to keep verification LAN-only. |
| FAIL | No outstanding failures in completed suites. |

During development a new test failed to compile due to optional chaining on a required probe value. A dual-loopback run exposed a budget race when late replies reopened dispatch after a wave exhausted its allowance. Both were fixed and rerun. Existing duplicate class warnings in the Xcode test host, the TunnelStatusManager annotation warning and Charts axis-anchor warning remain.

## Reproduce

```sh
xcodebuild -scheme Multiflow -configuration Debug build
xcodebuild -scheme Multiflow -destination 'platform=macOS' test
swift test --package-path Packages/MultiflowCore
(cd Relay/multiflow-relay && cargo test --offline)
git diff --check
```

For Debug previews use launch arguments `--snapshot /tmp/mf16.png --ballistic`. Append `--history` for a 34-second history-focused capture that hides the session and upload controls. See [owner checks](SPRINT16_OWNER_ACTIONS.md) for the opt-in commands.
