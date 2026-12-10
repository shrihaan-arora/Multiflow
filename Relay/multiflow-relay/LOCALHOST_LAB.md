# Opt-in localhost packet lab

`localhost_packet_lab` runs the normal v2 UDP handshake, authenticated DATA parser, replay window, bounded `PacketForwarder`, R2C encoder, and ACK tracker against an **in-memory IP echo device**. It never opens Linux TUN or changes routes, DNS, NAT, or the firewall. The ordinary `serve` path is unchanged when this JSON field is absent.

Sprint 8 adds optional `"mock_tun_worker": true` inside `localhost_packet_lab`. This runs the same UDP and session pipeline through the bounded, cancellable `ChannelTun` worker using a mock echo device. The field defaults to `false`; neither setting opens a real TUN. Worker permits are installed only after an authenticated address grant and removed on close or expiry.

## Configuration

Use `keygen` to create owner-only key files, then add this object to the relay JSON. The example is for one PSK-backed client whose Swift `TransportClient` chooses a random session ID:

```json
{
  "bind_address": "127.0.0.1:0",
  "identity_key_file": "/private/owner-only/identity.key",
  "psk_file": "/private/owner-only/psk.key",
  "require_psk": true,
  "ip_forwarding_authorization": "verified_credential_only",
  "localhost_packet_lab": {
    "assignments": [{
      "ipv4": "10.77.0.2",
      "ipv6": "fd77::2",
      "allowed_paths": [1]
    }]
  }
}
```

`session_id` may be set in an assignment to pin a test client to one ID. When omitted, the first **verified** session claiming the assignment owns its addresses until close or expiry. A concurrent session cannot claim the same addresses. For multiple assignments, each must specify a different `client_identity_pubkey_hex` that appears in `allowed_client_pubkeys_hex`; the existing signed handshake proves the identity. No address negotiation message is added to v2. Config validation rejects public binds, TUN configuration, inline key material, missing forwarding authorization, invalid or duplicate addresses/IDs, and excessive queue limits. Only loopback peers are processed.

The echo device accepts a validated raw IPv4/IPv6 packet from the assigned source, swaps its source and destination addresses, and returns it to that same authenticated session as one encrypted R2C DATA frame. It is a test backend, not an IP stack or internet forwarding service. The initial packet limit is 1280 bytes. The forwarder, mock device, and R2C tracker each have bounded packet/byte state; lab metrics count dropped packets and failed sends without logging payloads; a failed socket send aborts its prepared R2C frame without reusing a nonce. On close, expiry, or cancellation, pending state and address ownership are released. The relay still ACKs transport receipt even if later IP validation or queueing drops the packet.

## Verification

From `Relay/multiflow-relay`:

```sh
cargo test --locked
cargo build --locked
python3 scripts/verify_udp_relay.py target/debug/multiflow-relay
python3 scripts/verify_localhost_lab.py target/debug/multiflow-relay
```

`cargo test --locked localhost_lab::tests` runs the Rust real-UDP loopback round trips, including IPv4/IPv6, ACKs, retries, spoofing, replay, tampering, competing owners, reconnect, queue bounds, and cancellation. The process smoke checks config gating, loopback startup, an accepted PSK handshake, forged PSK rejection, and rejection of an unassigned session. No root privileges or system network changes are needed.

## macOS integration boundary

At the read-only macOS worktree commit `d073478`, `MultiflowPacketTransportAdapter` has inbound R2C DATA validation, replay/reassembly, address ownership, and an authenticated ACK sender. `TransportClient` exposes an inbound datagram callback and ACK method. The existing `LinuxRelayInteropTests.swift` still sends benchmark payloads and does not prove raw-IP round trips through the adapter. The Rust Sprint 8 test proves real UDP ↔ mock `ChannelTun` with Rust client frames only; no new Swift ↔ Rust run was performed.

A genuine Swift↔Rust IP round trip still needs the macOS team to:

1. Send exactly one validated 1280-byte-or-smaller raw IPv4/IPv6 packet per DATA message, using its assigned inner source address. `sendPayload` currently accepts arbitrary benchmark bytes and may split a large call into multiple messages.
2. Exercise the new live inbound datagram callback, adapter replay/reassembly and `packetFlow` delivery against the Rust localhost mock-worker mode, including authenticated ACKs and reconnects.
3. Provision matching inner addresses and path consent from trusted configuration for the experiment. Production multi-client use needs identity-bound ownership and an agreed authenticated assignment method; the lab's test grants are not a production allocator.

The existing Swift interop test cannot prove R2C or IP packet delivery until it drives the packet adapter. Keep this lab on loopback. Production Linux TUN still requires a session-backed live serve adapter, authenticated address assignment, system address/route policy, endpoint/path health and metered consent, and physical failover tests. NAT and public egress remain out of scope here.
