# Sprint 17 · Development checkpoint

Started from clean f3ca7b1 on sprint17/bidirectional-transport. Read-only SSH verified 100 Mb/s full duplex, no IPv6 default and no global IPv6 address. No production changes.

Rust phase complete. Six offline tests passed and the local release binary built. The LAN upload was stopped while SecurityAgent was pending.

Swift MFD1 negotiation, session-bound downloads and concurrent transfers implemented. First 27 localhost trials exposed in-flight cancellation bias at the cap and timer retention. Added draining and explicit timeout cancellation.

Initial app and all test suites passed. Physical SSH receive samples (Mb/s): 73.099, 91.012, 76.228. No UDP production performance result.

## Final implementation

All work is local. The new Rust code runs only in an isolated development build. The installed Ballistic service has not acquired the new capability. See [results](SPRINT17_BENCHMARK_RESULTS.md), [tests](SPRINT17_TEST_RESULTS.md), [physical constraints](SPRINT17_NETWORK_LIMITATIONS.md), [forwarding](SPRINT17_FORWARDING_ARCHITECTURE.md) and [owner actions](SPRINT17_OWNER_ACTIONS.md).

### Wire contract

MFD1 is an optional encrypted extension to protocol v2. Upload DATA, existing close, heartbeat, frame header, authentication and key derivation stay unchanged. It requires a pinned PSK-authenticated client and session. The relay verifies AEAD and the session replay window before dispatching the extension. All multibyte integers use network byte order.

| Offset in CONTROL plaintext | Meaning |
| --- | --- |
| 0–3 | ASCII MFD1 |
| 4 | 1 requests a grant, 2 pulls one chunk |
| 5–8 | UInt32 requested total useful bytes or chunk size |
| 9–10 | UInt16 requested seconds for the grant |
| 11–26 | The returned 16-byte path challenge on pulls |
| 27–63 | Padding |

The ACK keeps its standard 36-byte prefix. A grant appends the first 27 bytes in the same layout with remaining bytes, original duration and a random challenge. Its 119-byte datagram fits inside the 120-byte request size. A bare authenticated ACK means no grant. The UI stops the selected download or bidirectional run and keeps Upload available. A successful pull appends MFD1, opcode 2 and up to 1,200 fresh random bytes, yielding at most 1,297 UDP payload bytes. Data generation is pull-only. Each response goes only to the peer that issued the authenticated request after proving challenge receipt on that session, path and IP/port pair.

A single session shares at most 512 MiB and 300 seconds across two path slots. Reissuing a grant rotates that slot's challenge without resetting quota or deadline. No queue of download content is retained. Loss consumes quota even if a reply never arrives. The client independently reserves request and worst-case response space for every frame, including setup, retries and closure, across session retries. Quotas are for application protocol traffic. Carrier usage can be higher. Cancellation stops new pulls and closes local sockets. Idle sessions expire on the server. Clients exchange fresh grants on path revalidation.

### Scheduling and measurements

ConnectionManager and the analytical TrafficScheduler retain their read-only roles. Physical modes use the existing interface and consent filters, dynamic rediscovery, heartbeat checks and bounded reconnection. The data-plane scheduler uses the existing latency, jitter, queue, loss, throughput and congestion scores for a bounded download window. A slower secondary receives at most one sample when its RTT exceeds both 45 ms and 4.5 times the fastest RTT or it has repeated failures. Available congestion slots cap assignment. Per-frame throughput estimates now smooth the larger direction of the exchange and ignore tiny heartbeats. These estimates guide scheduling only.

Upload counts each acknowledged logical fragment once per batch. Each download request has a unique packet waiter and replies must pass AEAD, session, type, path, sequence, extension length and replay checks. A missing pull is a missing response. Later pulls carry new data. Bidirectional batches overlap sends and pulls and drain admitted work when reaching a cap. Window barriers can still delay fast paths during a slow timeout. No aggregation benefit is guaranteed.

### File map

- Relay/multiflow-relay/src/main.rs and download.rs implement v2 extension handling, peer challenges, budgets and expiry.
- Packages/MultiflowCore/Sources/MultiflowTransport contains DownloadBenchmark.swift, PhysicalBenchmark.swift, BenchmarkMeter.swift, TransportClient.swift and TransportPath.swift for negotiation, physical modes, accounting, concurrency and timeout cleanup.
- App/UI/Sections/BenchmarkPanel.swift provides direction and path controls, progress, capability feedback, app CPU, peak memory, contribution bars and results. Duration includes setup after Keychain access. Combined Mbps adds useful rates in both directions.
- Packages/MultiflowCore/Tests/MultiflowTransportTests contains DownloadTests.swift and LinuxRelayInteropTests.swift. Six Sprint 17 reports are under Documentation.
