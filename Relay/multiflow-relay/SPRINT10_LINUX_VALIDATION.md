# Relay Linux validation and release gates

## Frozen baseline and current scope

The annotated local tag `baseline/relay-sprint8-d9a5b7d` identifies the verified Sprint 8 implementation. The ordinary `serve` loop remains a benchmark sink; it does not connect a session to `ChannelTun` or open the worker. `localhost_packet_lab.mock_tun_worker: true` is the only UDP-to-worker path, bound to loopback and backed by an in-memory mock. Do not use its static address grants as a production allocator.

## Security and address policy

- Require the existing verified PSK or an allowlisted authenticated client identity before creating any forwarding lease. For multiple clients, bind each lease to a distinct allowlisted identity; a shared PSK alone does not distinguish owners.
- A trusted provisioner must atomically reserve a unique IPv4 `/32` and/or IPv6 `/128`, allowed path IDs, session ID, and identity. Reject zero/multicast/broadcast or otherwise unusable addresses, duplicate claims, and grants without a credential or path. Keep the lease in memory only until close, expiry, or explicit revocation.
- Check C2R source ownership after AEAD, replay filtering, reassembly and IP validation, then again before the worker write. Check R2C destination ownership both when queueing and immediately before encrypted send. Unknown destinations fail closed. Reconnection gets a fresh session, replay window, sequence space and worker permit; old queued commands cannot be inherited.
- On revocation, invalidate worker permits, drain forwarder queues, clear R2C pending frames, and release the lease. A real TUN may still hold kernel packets addressed to a former owner. **Stop and replace the real worker/device before reassigning that address**; the mock lab flushes its own device under the worker I/O lock. Until a production adapter implements this lifecycle, real TUN forwarding stays disabled.
- Use one 1280-byte-or-smaller raw IP packet per authenticated v2 DATA message. The existing R2C ACK only proves authenticated frame receipt, not IP delivery. Retain the bounded retry budget and fresh packet sequence for each retry. Do not log packet payloads, PSKs or session keys.

The Swift client must accept an authenticated, identity-bound assignment for the same IPv4/IPv6 addresses and allowed path IDs; enforce source and destination ownership in its packet adapter; ACK accepted R2C DATA with the existing 36-byte format; and revoke the assignment on close or reconnect. The current contract has **no authenticated address negotiation message**. Production dynamic assignment therefore needs a separately agreed protocol change or trusted out-of-band configuration on both ends. No such wire change is made here.

The frozen Swift snapshot at `0222a43` was copied to a temporary directory without modifying Antigravity's worktree. With `MULTIFLOW_RELAY_BIN` pointing to this branch's Rust debug binary, Xcode passed two selected `LocalhostRelayPacketIntegrationTests`: authenticated IPv4/IPv6 mock-worker round trips with ACKs, and security/revocation/spoofing/reconnect/cancellation. These are **real Swift ↔ Rust UDP tests with a mock TUN**, not Linux kernel TUN or internet egress tests.

## Disposable Ubuntu namespace experiment

Minimum environment: disposable Ubuntu VM, Linux kernel with `/dev/net/tun`, `iproute2`, Python 3, Rust for the separate relay unit suite, and `CAP_NET_ADMIN` to create a network namespace and TUN. `CAP_NET_RAW` is optional for packet capture. Confirm the VM is disposable and no live service uses the reserved `10.77.0.0/24` or `fd77::/64` test ranges. The script rejects non-Linux, non-root, missing device/tools, and absent explicit opt-in. It creates one uniquely named namespace, changes only its loopback/TUN addresses and routes, and compares host routes before/after teardown.

```sh
cd Relay/multiflow-relay
MULTIFLOW_ALLOW_PRIVILEGED_NAMESPACE_TEST=YES \
  bash scripts/verify_linux_tun_namespace.sh
```

The script creates `mf-kernel-probe` inside the namespace with `IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL`, MTU 1280, local `10.77.0.1/32` and `fd77::1/128`, and routes only to `10.77.0.2/32` and `fd77::2/128`. It sends UDP packets from namespace sockets, reads the actual kernel packets from TUN, writes synthetic responses to TUN, and verifies receipt for IPv4 and IPv6. It closes the descriptor and deletes only its namespace even if a check fails. No host route, NAT, firewall, DNS, public listener, or internet egress is configured. Optional debugging is limited to `ip netns exec <name> tcpdump -ni mf-kernel-probe` inside that disposable namespace; do not capture credentials or unrelated traffic.

This probe verifies **kernel TUN I/O**, not Rust `TunWorker` or Swift interoperability. Separately run the ignored Rust `namespace_open_nonblocking_worker_and_cancel` test in an approved namespace to verify Rust device open/cancel. A future privileged end-to-end test must keep a Rust TUN descriptor open while an explicitly configured namespace client sends packets; it must also test no writes after revocation, path loss, worker restart, and address reassignment. None of these privileged tests ran on macOS.

## Release and rollback gates

- Pass `cargo test --locked`, `cargo build --locked`, both UDP smoke scripts, changed-file formatting, Swift↔Rust raw-IP tests, the Linux namespace kernel/TunWorker tests, and physical path-failover tests. Measure p50/p95 latency, throughput, queue occupancy, drops, CPU and RSS under bounded load.
- Review a production-only opt-in flag and localhost/private bind policy, authenticated address provisioner, namespace ownership, socket failures, restart policy, metrics and timeouts. Reject anonymous sessions and public endpoints. Prove no stale packet crosses session boundaries after close/reconnect.
- Before any real internet egress, separately design and approve Linux addressing, routes, DNS, NAT44, IPv6 routed-prefix strategy, firewall default-deny rules, capabilities and service isolation. Mock and namespace tests do not establish internet bonding.
- Roll back by stopping the relay, waiting for the worker thread and TUN descriptor to close, revoking all leases and R2C pending state, and disabling the explicit forwarding option. In a disposable namespace, inspect links/routes, then delete only the named test namespace. Do not reset the frozen Git tag or change host networking as part of software rollback.
