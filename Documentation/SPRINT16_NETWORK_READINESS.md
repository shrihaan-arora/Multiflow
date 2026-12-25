# Sprint 16 · Physical readiness

| Evidence | Interpretation |
| --- | --- |
| BSD name and kernel index | Adapter detected. Names can change on reconnect. |
| Administrative UP and carrier | macOS dynamic Link Active overrides the RUNNING fallback. An inactive port can still be administratively UP. |
| Address | Non-link-local IPv4 and global-scope IPv6 candidates are evaluated separately. IPv6 uses the 2000::/3 range as a scope heuristic. Assignment alone says nothing about ingress. |
| Route | Active scoped or primary default with matching interface name, index and family. LAN mode conservatively requires a matching IPv4 subnet. Routed private networks are outside this policy. |
| Internet | A successful pinned TCP connect proves reachability of that target at that time. Ballistic marks successes stale after 75 seconds. No captive portal or full Internet guarantee. |
| Relay | A UDP response can still fail authentication. Only the pinned handshake and validated heartbeat establish an authenticated link. |
| Dual | Two distinct compatible Wi-Fi and iPhone USB paths qualify for a consent prompt. Two authenticated heartbeat replies in one session establish dual reachability. Check actual contributions separately. |
| Routing | MultiFlow system routing remains disabled. |

The old unknown label included passive-only monitoring with zero probes. In app use, Overview, Connections and Ballistic check eligible unmetered links every 30 seconds while monitoring is running, unless periodic checks are already enabled. Settings permits opting out. A new visible check uses the selected IPv4 target or Cloudflare IPv6 on an IPv6-only route. Metered probing requires explicit action. Debug snapshots skip these checks. OS traffic shown in the chart can include unrelated applications.

## Current limitations and zero-cost sequence

On this Mac, en0 was active and selected for 192.168.86.23. Hardware inventory identified en1/en2 as Thunderbolt, en3/en4 as Ethernet adapters and bridge0 as Thunderbolt Bridge. All were inactive. No iPhone USB adapter or default IPv6 route was present. The owner's prior direct Jio and USB IPv6 results describe another network state.

1. Continue unmetered LAN work and compare reconnect behavior locally. Google Mesh Ethernet and the SSH dashboard forward only establish the observed LAN and monitoring paths. The loopback HTTP forward provides no external UDP ingress.
2. Read Dell addresses, routes and UDP listener families using the owner checklist. Link-local IPv6 on Dell cannot be used across the Internet. Inspect existing Jio and Mesh network information read-only. An address mismatch alone does not identify carrier NAT. Private router WAN addressing can also reflect another local router.
3. If an existing direct connection or borrowed cable becomes available, reassess IPv6 on Dell and both Mac uplinks. A usable global address, return route, IPv6-bound UDP listener and permitted inbound traffic are all necessary. An already externally reachable IPv4 endpoint is another option. If none exists, stop at LAN validation. No router edits, new listeners or forwarding rules are part of this sprint.
4. Use only an owner-controlled endpoint with the existing pinned identity. After separate authorization compare Wi-Fi, USB, simultaneous and failure runs. Disable iPhone Wi-Fi during a future physical trial to establish cellular independence. Compare useful rates and positive contributions on both links against repeated single-link baselines. Avoid claiming Internet bonding from synthetic or LAN results.
