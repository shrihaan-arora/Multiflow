# Network and hardware limits · 25 December 2026

## Observed through read-only SSH

The Mac used en0 as the route to 192.168.86.23 on the local subnet. The Dell reported the following at inspection time.

| Item | Observation |
| --- | --- |
| Ethernet enp19s0 | Up, 100 Mb/s, full duplex |
| IPv4 default | DHCP via 192.168.86.1 |
| IPv6 default / global IPv6 addresses | None / zero |
| multiflow-relay.service | Active, running, zero restarts |
| CPU | 100% idle in one 1-second vmstat interval |
| Thermal zone | 46.5 °C |
| RAM | 3,391 MiB total, 634 MiB used, 2,756 MiB available |
| Root filesystem | df rounded size 98 GiB, used 8.7 GiB, available 85 GiB |

A snapshot does not predict sustained CPU load. The link can carry at most 100 Mb/s in each direction separately, or 12.5 MB/s before framing. All uplinks share that Ethernet connection. At a 1,297-byte UDP payload with 1,200 useful download bytes, an idealized untagged Ethernet IPv4 ceiling is about 88 Mb/s after 8 bytes UDP, 20 IPv4 and 38 Ethernet framing, preamble and gap bytes. Reverse requests, contention, loss, mesh backhaul, CPU and other traffic may lower that figure. A full-duplex sum can exceed 100 Mb/s without improving either direction beyond line rate. The [SSH samples](SPRINT17_BENCHMARK_RESULTS.md) are an independent transport with different overhead. The benchmark generates bytes in memory, so disk speed is not a direct data-plane limit.

## External readiness and zero-cost options

- Keep LAN-only development working with the existing cabling. The private IPv4 endpoint and loopback SSH monitor do not provide independent cellular ingress.
- [Google's IPv6 guide](https://support.google.com/googlehome/answer/6361450) describes downstream address advertisements when the upstream provides a usable prefix. The current Dell lacks both global IPv6 and a default IPv6 route. These observations do not establish the mesh settings or ISP policy. Inspect the mesh WAN, delegated prefix and client status read-only.
- If an existing or borrowed cable becomes available, a future owner-controlled direct Jio Ethernet comparison could isolate the mesh. Confirm address assignment and a working return route. Prior Jio Wi-Fi IPv6 on the Mac does not prove wired prefix delegation or inbound Dell connectivity. Direct connection alone cannot upgrade a 100 Mb/s controller.
- A native IPv6 trial requires usable global addresses on the Dell and both Mac uplinks, matching interface-specific routes, a compatible listener and already-authorized inbound and return traffic. Check prefix stability. For IPv4, verify whether an owner-controlled public endpoint already exists and whether each upstream routes to it. A private LAN address alone cannot diagnose CGNAT. A stable local lease or reservation helps keep a profile valid, but supplies no public reachability.
- A previously authorized, independently reachable owner-controlled host could be considered if one exists. None was established here. Do not copy production secrets. No public service, router change, DNS modification or purchase was made.
- A physical claim requires independent Wi-Fi and USB interfaces, a single authenticated session, two responding endpoints with verified contributions, and repeated comparisons with each equivalent single link. Verify that the phone uses a distinct upstream. A second socket on lo0 proves none of these physical conditions.
