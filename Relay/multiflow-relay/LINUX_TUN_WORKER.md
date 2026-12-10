# Linux TUN worker staging (Sprint 7)

`tun_worker.rs` provides a cancellable worker around the existing `TunDevice`. `ChannelTun` implements the existing `PacketTun` interface for `PacketForwarder`: authenticated C2R packets enter a bounded write channel, and TUN packets leave a bounded read channel for destination ownership checks and R2C DATA encoding. The worker owns the descriptor, retries nonblocking `WouldBlock` writes without reordering them, and retains at most one extra read packet when its output channel is full. A fatal device error closes the worker; the forwarder then fails closed. `stop()` joins the worker and prevents later queued writes. A production adapter must stop and drain the worker when a session is revoked: the current `PacketTun` write API carries packet bytes but no session ID, so this staged worker cannot independently recheck authorization after asynchronous queueing. The queue limit is 1–256 packets and the enforced inner MTU is 1280 bytes, bounding each channel to at most 327,680 packet bytes.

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
