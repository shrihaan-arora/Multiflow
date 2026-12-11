# Linux TUN worker staging (Sprint 7)

`tun_worker.rs` provides a cancellable worker around the existing `TunDevice`. `ChannelTun` implements the existing `PacketTun` interface for `PacketForwarder`: authenticated C2R packets enter a bounded write channel, and TUN packets leave a bounded read channel for destination ownership checks and R2C DATA encoding. The worker owns the descriptor, retries nonblocking `WouldBlock` writes without reordering them, and retains at most one extra read packet when its output channel is full. A fatal device error closes the worker; the forwarder then fails closed. `stop()` joins the worker and prevents later queued writes. Sprint 8 added session-tagged write commands and generation checks, but a production adapter must still stop and replace a real worker/device before reassigning an inner address because kernel TUN packets cannot be attributed to their former session. The queue limit is 1–256 packets and the enforced inner MTU is 1280 bytes, bounding each channel to at most 327,680 packet bytes.

`TunWorker::open_linux` opens `/dev/net/tun` with the existing `IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL` flags and sets `O_NONBLOCK` on its descriptor. It is **not called by `serve`**. No code here assigns addresses, changes routes, enables NAT, or adds a public listener. The default benchmark and localhost echo lab remain unchanged.

## Disposable namespace procedure — documentation only

**Do not run these privileged steps on the host without explicit approval.** On a disposable Linux VM with `iproute2`, Rust, `/dev/net/tun`, and permission to create a network namespace and TUN device:

1. Build the Rust test binary as an ordinary user: `cargo test --locked --no-run` from `Relay/multiflow-relay`.
2. Create a uniquely named disposable network namespace using `ip netns add <unique-name>`. Keep all subsequent network commands under `ip netns exec <unique-name>`. No veth, host route, firewall, or NAT change is needed for the current test.
3. In that namespace, run only the ignored `tun_worker::tests::namespace_open_nonblocking_worker_and_cancel` test binary with `--ignored --exact`. It opens an exclusive TUN named `mf_sprint7`, checks nonblocking read and cancellation, then drops the descriptor. Standard `cargo test --locked` never executes it.
4. Verify the namespace contains no remaining `mf_sprint7` interface after the test process exits. Remove the disposable namespace with `ip netns del <unique-name>` in a guaranteed cleanup step.

The ignored test proves device open/close only. A full privileged namespace packet round trip still needs a test-only Linux driver that provisions authenticated inner addresses and path consent, connects `ChannelTun` to a production `PacketTransport` adapter, and configures an address/route **inside that namespace only**. Do not point the current `serve` mode at a real TUN: it still opens a configured device without forwarding, and the production address contract is incomplete.

## Production prerequisites

- Explicit forwarding opt-in with verified PSK or allowlisted client identity and authenticated per-session IPv4/IPv6 ownership. No anonymous forwarding or shared-PSK multi-client address claims.
- A session-backed `PacketTransport` adapter connecting the UDP loop to `ChannelTun`, with ACK/send-result handling, queue metrics, disconnect/expiry cleanup, and fail-closed worker restart policy.
- Namespace and physical tests for IPv4/IPv6 packets, MTU 1280, path failover, loss/retry, device failure, and shutdown. The macOS client must ACK R2C DATA and enforce the same inner address and path contract.
- Separately reviewed Linux addresses, routes, DNS, firewall/NAT, capabilities, and service deployment. None are configured or enabled by Sprint 7.

## Sprint 8 authenticated mock adapter

`localhost_packet_lab.mock_tun_worker: true` explicitly replaces the in-memory echo device with the same bounded `ChannelTun` used by the Linux worker. It remains loopback-only and uses a mock packet device; it never opens `/dev/net/tun`. The UDP loop supplies only verified, replay-accepted complete DATA messages to `PacketForwarder`. The lab grants a worker permit only after authenticated address assignment. `PacketForwarder` carries the session ID into the worker queue, and the worker checks a session generation under a lock immediately before each nonblocking device write. Revocation removes the grant and both forwarder queues, invalidates queued worker commands, and flushes the mock device while the worker I/O lock is held. Read packets are generation-tagged, so queued returns from before revocation are discarded. Reauthorizing the same ID creates a new write generation. The existing R2C encoder and ACK tracker handle return packets. A real TUN has kernel-owned unread packets; production ownership transfer must stop and replace its worker/device before reassigning an address.

### Opt-in Linux loopback adapter

The localhost lab also accepts `"linux_tun_worker": true` together with a top-level `"tun": {"name": "mf_lab", "mtu": 1280}`. This is Linux-only and requires exactly one assignment with a fixed `session_id`, verified forwarding credentials, and a numeric loopback UDP bind. It is mutually exclusive with `mock_tun_worker`. Startup rejects the initial network namespace by comparing `/proc/self/ns/net` with `/proc/1/ns/net`. The lab passes authenticated, replay-checked DATA through the existing address and queue checks to `TunWorker::open_linux`; return packets use the existing destination check, encrypted R2C DATA, and ACK tracker. It configures no interface address, route, NAT, firewall rule, or public listener. Run it only within an approved disposable namespace with separately reviewed namespace-local addresses and routes.

On close, expiry, or failed grant, the adapter revokes the permit, cancels forwarding, joins the worker, closes the TUN descriptor, and ends the lab. It never reassigns an address while the kernel TUN remains open. A new process and device are required for another owner. The normal `serve` benchmark path is unchanged. This is an integration experiment, not production forwarding: the static assignment must be coordinated out of band with the client, and no production address negotiation or worker restart policy exists.

The ignored `localhost_lab::tests::namespace_real_udp_tun_udp_round_trip_and_revocation` test drives authenticated loopback R2C and C2R UDP through the actual Rust worker and a namespace-local kernel TUN. It creates only `mf_relay_lab` inside the namespace, assigns `10.77.0.1/32`, and routes only `10.77.0.2/32` inside that namespace. A namespace-local UDP socket receives the authenticated client packet and sends a reply; the test checks encrypted R2C DATA, ACK retirement, revocation, worker shutdown, and interface removal. This test does not cover IPv6 or a production client. It is ignored by normal Cargo runs.

From the disposable Ubuntu VM, build as the ordinary user in an isolated project copy with `cargo test --locked --no-run`. Identify the printed unit-test executable, then run only the reviewed wrapper with explicit authorization and an authenticated sudo session:

```sh
cd /tmp/multiflow-relay-sprint13-fix
sudo env MULTIFLOW_ALLOW_PRIVILEGED_NAMESPACE_TEST=YES \
  bash scripts/verify_rust_udp_tun_namespace.sh \
  "$PWD/target/debug/deps/<printed-test-executable>"
```

The wrapper requires Linux, root, `/dev/net/tun`, an absolute executable path, and the opt-in value. It snapshots host IPv4/IPv6 routes, creates a uniquely named namespace, enables only its loopback, and uses an EXIT trap to delete the namespace and compare host routes even when the test fails. SIGINT, SIGTERM, and SIGHUP trigger the same cleanup. It never changes host interfaces, routes, NAT, firewall, or listeners. Do not treat a build or mock test as proof that this privileged kernel test passed.

### Isolated Linux experiment plan (not executed)

Use a disposable Linux VM with a recent kernel, `/dev/net/tun`, `iproute2`, Rust toolchain, and `CAP_NET_ADMIN` **inside a dedicated network namespace**. Keep the relay's UDP listener bound to `127.0.0.1` within that namespace, with a verified PSK or allowlisted identity and explicit, nonconflicting IPv4 `/32` and IPv6 `/128` test grants. Confirm the relay and test client agree on 1280-byte inner MTU and allowed path IDs. No public listener is needed.

1. Record the VM's existing namespaces and routes. Create a uniquely named namespace (`ip netns add <name>`) and execute all subsequent interface and route commands using `ip -n <name>` or `ip netns exec <name>`. Bring up only namespace loopback with `ip -n <name> link set lo up`.
2. Run the ignored device open/cancel test from the preceding section in that namespace. For a later full packet experiment, first add a **test-only driver that keeps the TUN descriptor open** and accepts explicit grants. Only then assign a namespace-local TUN address such as `10.77.0.1/24` and `fd77::1/64`, set its MTU to 1280, bring it up, and add only the inner-prefix routes needed by the test. Check `ip -n <name> route show` and `ip -n <name> -6 route show` before sending packets.
3. Use namespace-local synthetic peers for round trips. DNS is unnecessary for numeric test addresses; if DNS is tested later, use a namespace-specific resolver and ensure queries cannot escape the namespace accidentally. NAT44 requires an explicitly reviewed egress interface, source masquerade rule, reverse route, and forwarding policy; **do not add them for this experiment**. IPv6 should use explicit routed prefixes and return routes rather than implicit NAT66.
4. Keep the namespace firewall default-deny for ingress other than loopback and any deliberately provisioned test links. Verify wrong credentials, spoofed inner sources, unknown destinations, replay, stale paths, timeout, queue saturation, and revocation produce no TUN write or R2C delivery. Measure p50/p95 round-trip latency, throughput, drops, worker queue occupancy, CPU and RSS against the mock lab baseline without logging packet contents or keys.
5. Stop client and relay, wait for the worker to join and its TUN descriptor to close, inspect namespace interfaces/routes/firewall state, then delete only the uniquely named namespace (`ip netns del <name>`). Verify the original VM namespaces and routes are unchanged. This is a namespace experiment, **not** production internet egress.

Before real forwarding can be enabled, the production adapter needs an authenticated address assignment mechanism or securely provisioned identity-bound assignments, an explicit service opt-in, session/path health policy, worker restart policy, namespace ownership, and reviewed route/DNS/NAT/firewall setup. The current `serve` loop still has no `ChannelTun` data plane connection.
