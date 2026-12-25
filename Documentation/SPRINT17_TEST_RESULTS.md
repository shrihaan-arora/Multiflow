# Sprint 17 verification · 25 December 2026

| Status | Check | Evidence |
| --- | --- | --- |
| PASS | Starting point | Clean sprint16/physical-multipath-readiness at f3ca7b1, parent 0c9622f. Previously reported 61 package, 30 Xcode and 4 Rust passes. |
| PASS | Xcode | Debug build and 30 tests, zero failures. The existing localhost packet suite prefers a sibling development packet-lab executable, present on this Mac. Its results do not establish forwarding in this checkout. |
| PASS | Swift package | 22 core and 42 transport passes, 3 opt-in checks skipped by default. Existing reliability, duplicate, ordering, consent, cancellation and compatibility suites passed. |
| PASS | Rust | 7 offline unit tests and release build. New tests cover malformed pulls, missing authorization, challenge mismatch, cross-path and cross-peer rejection, over-limit and expired grants, tampering, replay and idle expiry. |
| PASS | Cross-language trials | Release client and release Rust on 127.0.0.1 with temporary credentials, ephemeral ports and three repetitions of each mode and socket combination. All 27 stayed within 16 MiB. Return traffic on both socket IDs verified. Removal, reconnection, cancellation and shutdown cleanup passed. All three focused Release tests passed. |
| PASS | Compatibility | Legacy Swift loopback returned a standard ACK only. The download request reported unsupported and a subsequent upload succeeded. Existing Rust upload reconstruction and wrong credential tests passed. |
| PASS | Read-only physical diagnostics | Strict noninteractive SSH, Dell metrics and three bounded SSH reads. See [measurements](SPRINT17_BENCHMARK_RESULTS.md). |
| PASS | UI smoke test | Native Debug snapshot showed direction selector, controls, Wi-Fi status, independent live monitoring and disconnected UDP. No GUI payload transfer claimed. |
| BLOCKED | New live Wi-Fi upload | Requested XCTest started and macOS SecurityAgent waited for credential access. The runner was stopped without approving, bypassing or exporting Keychain contents. The earlier owner-confirmed LAN handshake remains valid. |
| BLOCKED | Physical dual link | No independently reachable relay endpoint established. No iPhone USB device present in the snapshot. |
| NOT TESTED | Production MFD1, GUI Keychain, cellular transfer, physical recovery, public ingress, VPN and Internet forwarding | No production changes, cellular traffic, public listener or system routing activation. |
| FAIL | Outstanding completed-suite failures | None. |

The initial trial exposed budget-stop accounting bias and excess live timeout tasks. Both fixes were retested. Existing duplicate MultiflowCore class diagnostics in the Xcode host and a Swift Charts axis-anchor warning remain. The Rust executable and the Swift tests ran on macOS. A Linux deployment and hardware performance validation remain separate work.

[Commands and prerequisites](SPRINT17_OWNER_ACTIONS.md)
