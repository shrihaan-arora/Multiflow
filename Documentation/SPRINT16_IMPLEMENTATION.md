# Sprint 16 checkpoint

Sprint 15 finalized at 0c9622f after 53 local Swift tests, 30 Xcode tests and the Debug build passed. Working branch sprint16/physical-multipath-readiness. Owner verified live XCTest separately. GUI and cellular verification outstanding.

## Final implementation

The Ballistic screen now has three independent sources of evidence. Interface discovery and OS counters supply local path information. The existing SSH tunnel supplies server monitoring. A client session requires a verified pinned handshake and encrypted response. A server-wide session count cannot establish client identity.

### Files changed

- App/MultiflowApp.swift adds a Debug history snapshot option. App/State/MultiflowAppState.swift and App/UI/Dashboard/DashboardView.swift coordinate foreground checks. SettingsView.swift exposes an opt-out.
- In App/UI/Sections, BallisticView.swift adds connection summaries, route explanations, compact metrics and six Swift Charts. BenchmarkPanel.swift adds cancellable, bounded physical uploads. ConnectionsAndTrafficViews.swift and OverviewView.swift group inactive adapters. In App/UI/Components, ConnectionHealthPanel.swift, NetworkInterfaceCard.swift and NetworkTopologyView.swift use evidence-specific labels. Multiflow.xcodeproj/project.pbxproj registers the new UI file.
- Under Packages/MultiflowCore/Sources/MultiflowCore, Models/NetworkReadiness.swift, NetworkInterfaceInfo.swift and MultiflowState.swift distinguish link and route evidence. InterfaceDiscovery/SystemInterfaceDiscovery.swift reads carrier state and ignores stale services. ConnectionManager/ConnectionManager.swift and NetworkMonitor/{NetworkMonitorService,PathProber}.swift coordinate fresh scoped probes and clear old results.
- Under Sources/MultiflowTransport, BallisticDashboard.swift bounds history to 120 fresh samples and formats uptime. BallisticRelay.swift supports explicit external literals with the same pin. PhysicalBenchmark.swift selects physical paths. BenchmarkMeter.swift records acknowledged payloads and controls traffic. TransportClient.swift checks response identity, propagates cancellation and reports confirmed payloads. TransportPath.swift checks interface index and type.
- Tests/MultiflowCoreTests/InterfaceDiscoveryTests.swift and Tests/MultiflowTransportTests/ReadinessTests.swift cover the new behavior. This document, [readiness](SPRINT16_NETWORK_READINESS.md), [results](SPRINT16_TEST_RESULTS.md), [owner steps](SPRINT16_OWNER_ACTIONS.md) and [routing gaps](SPRINT16_SYSTEM_ROUTING_GAPS.md) form the checkpoint. Run `git diff --name-only 0c9622f HEAD` for paths after commit.

### What sends traffic

TrafficScheduler computes recommendations. ConnectionManager samples real counters and can issue pinned TCP checks. Experimental Transport Lab's comparison uses simulated links. Its readiness action passes no relay target. The separate validator supports real transfers when configured. Ballistic Test and Connect exchange control traffic. The new benchmark sends real v2 UDP frames to the selected endpoint without enabling a VPN.

Each run uses one session with separate sockets. The scheduler dispatches concurrent frames, the relay keeps ordered reassembly and replay checks, and each retry gets a fresh packet sequence. Each successful ACK must match the authenticated session, path, packet and logical sequence. The first confirmed ACK per logical fragment credits useful bytes once per batch. ACKs establish frame receipt, not a server-side file checksum. Rates divide by total run time including setup, recovery and pacing after credential access. Jitter is smoothed absolute RTT variation. ACK loss includes missing or invalid replies. Submitted datagrams plus matched replies include control and retries. This excludes lower-layer headers, unmatched traffic and carrier overhead.

Duration and byte limits stop new work. One full reply is reserved before each send, with room for closure. Late replies can leave unused allowance. Cleanup and in-flight timeouts can extend elapsed time. Local cancellation closes sockets even when no close notification can be sent. The relay may expire that session later. An OS Keychain dialog may require dismissal. No PSK is saved by the benchmark.

Paths are rediscovered between batches approximately once a second. Failed paths lose eligibility, returning paths must pass another authenticated heartbeat. Three session retries use 1/2/4-second backoff. Authentication failures terminate. The failure drill deliberately withdraws the Wi-Fi socket during the middle third and attempts to restore it. Failover time measures withdrawal or detection to the next confirmed surviving-path payload. Paced modes trade peak speed for time coverage. Separate dual authentication, per-path useful bytes and total speed when interpreting results.

Next sprint should prioritize verified independent ingress, a bounded authenticated download and receiver digest, then repeat single and dual tests across the same time windows. Address duplicate package linkage before production signing.
