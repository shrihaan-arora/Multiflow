# Opt-in localhost packet lab

`localhost_packet_lab` runs the normal v2 UDP handshake, authenticated DATA parser, replay window, bounded `PacketForwarder`, R2C encoder, and ACK tracker against an **in-memory IP echo device**. It never opens Linux TUN or changes routes, DNS, NAT, or the firewall. The ordinary `serve` path is unchanged when this JSON field is absent.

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

At Antigravity commit `adeaba0`, `LinuxRelayInteropTests.swift` exercises a real Swift↔Rust **C2R benchmark** handshake and DATA path. It does not send one raw IP packet per DATA message or receive R2C DATA. `TransportClient` selects a random session ID, which the single-assignment lab mode now accepts. `FrameCodec.swift` already represents the same v2 40-byte header, 36-byte ACK payload, AEAD nonce, and fragment fields; no wire change is needed.

A genuine Swift↔Rust IP round trip still needs the macOS adapter to:

1. Send exactly one validated 1280-byte-or-smaller raw IPv4/IPv6 packet per DATA message, using its assigned inner source address. `sendPayload` currently accepts arbitrary benchmark bytes and may split a large call into multiple messages.
2. Route authenticated R2C DATA from `InterfacePinnedUDPPath` to a replay window, ordered reassembly, IP validation, and `TunnelPacketTransport.receivePacket` / `packetFlow`. The current UDP receive loop dispatches only handshake ACK and ACK frames.
3. Send an encrypted 36-byte ACK for each accepted R2C DATA frame, with `ACK.header.stream_sequence` equal to the acknowledged R2C packet sequence and the payload's packet/stream/path fields matching that frame. Do not ACK ACKs. Use a fresh C2R packet sequence from the same directional counter used for other encrypted client frames.
4. Provision inner addresses and path consent from a trusted configuration or an agreed authenticated control exchange. Multi-client production use needs identity-bound ownership. The lab's static/dynamic test assignments are not a production address allocator.

The existing Swift interop test cannot prove R2C or IP packet delivery until those client changes exist. Keep the macOS packet bridge disabled and use this lab only on loopback. Production Linux TUN still requires a cancellable device worker, system address/route policy, endpoint/path health and metered consent, an ACK/send outcome policy, and physical failover tests. NAT and public egress remain out of scope here.
