# Multiflow — Outstanding PR Reconciliation Audit

- **Base `main` Commit:** `d2e01be` (after PR #6 merge)
- **Integration Branch:** `sprint19/pr-reconciliation`

## PR-by-PR Audit

| PR | Branch / Head | Decision | Rationale |
| --- | --- | --- | --- |
| **#1** | `sprint11/macos-integration` (`95a9fd7`) | **CLOSED (Superseded)** | Verified ancestor of `origin/main` (`d2e01be`) via `git merge-base --is-ancestor`. |
| **#4** | `sprint12/ci-reliability-fix` (`8e8a7fc`) | **CLOSED (Superseded)** | Verified ancestor of `origin/main` (`d2e01be`) via `git merge-base --is-ancestor`. |
| **#2** | `codex/relay-retry-send-fail-closed` (`0c98b3f`) | **OPEN — Partially Ported** | Diverged from `main` (which added `Relay/multiflow-relay/src/download.rs` +77 lines in `main.rs`). **Ported** the critical security fix `4f7d96e` (`seen_handshakes` returns `CapacityExceeded` instead of clearing the replay window) plus regression test. Remaining 15 Linux TUN/forwarding/lab commits (`tun.rs`, `tun_worker.rs`, `packet_forwarder.rs`, `r2c_transport.rs`, `localhost_lab.rs`, namespace scripts) require a dedicated Rust reconciliation PR without dropping `download.rs`. |
| **#3** | `ci/macos-integration-checks` (`178679c`) | **OPEN — Superseded by #5/#19 Workflow** | Contains the earlier `macos-integration-ci.yml` draft. Retained open pending review of this PR. |
| **#5** | `ci/sprint12-reliability-validation` (`c20d690`) | **OPEN — CI Workflow Ported** | Its `.github/workflows/macos-integration-ci.yml` (pinned Rust `0c98b3f` + Swift package + 5x `testLocalLoopbackUDPRelayEndToEnd` + full Xcode suite with `xcresulttool` gate) is ported here targeting `main`. The 3 Swift reliability commits in #5's diff vs #3 (`TransportPath.swift`, `ReliabilityAndSchedulerEdgeTests.swift`, `PacketTunnelProvider.swift`) are already in `main`. |
