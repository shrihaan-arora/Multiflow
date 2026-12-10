# Relay packet forwarding contract (Sprints 2–3)

**Status:** Mock bridge only. The production `serve` loop still handles DATA as benchmark bytes and replies with ACKs. It does not pass DATA to TUN or send DATA from TUN. No routes, firewall rules, NAT, addresses, or DNS are configured here.

## Current relay boundary

1. A v2 `HandshakeInit` is accepted only after timestamp, nonce, configured PSK, and configured client-key checks. An accepted session receives directional C2R/R2C keys and a 2048-bit replay window. **Important:** the current default permits a session without a PSK or allowlisted client identity. Such a session must never qualify for packet forwarding.
2. For a DATA datagram, `handle_datagram` looks up the session, verifies the ChaCha20-Poly1305 tag over the full header, rejects a replayed `packet_sequence`, and only then feeds plaintext into bounded `ReassemblyBuffer`. The emitted `Vec<u8>` is currently treated as arbitrary benchmark data and hashed; no inner IP parsing occurs.
3. The current relay emits an encrypted ACK for each accepted frame. This ACK is a transport receipt, **not** proof that a packet was written to TUN or delivered by the internet. The relay does not emit R2C DATA, and the client does not yet have an agreed R2C DATA/ACK delivery path.
4. `TunDevice` can read/write one raw IPv4 or IPv6 packet via Linux `/dev/net/tun` with `IFF_NO_PI`. It validates header lengths and a configured packet-size bound. It is not polled by the serve loop.

## Sprint 3 authorization gate (opt-in, no live forwarding)

`ip_forwarding_authorization` is omitted from default/legacy relay JSON. Its only enabled value is `"verified_credential_only"`. `check-config` and startup reject this setting unless a 32-byte PSK or at least one 32-byte allowlisted client public key is configured. The existing handshake verifies the configured PSK MAC and/or the allowlisted Ed25519 signature before an accepted session is marked forwarding-authorized. A self-signed but unlisted key, an anonymous accepted benchmark session, a bad PSK, or a rejected handshake never gains this status. The status disappears when the session closes or expires. The normal benchmark handshake and ACK behavior remain unchanged when the setting is absent.

```json
"ip_forwarding_authorization": "verified_credential_only"
```

This setting is an **eligibility gate only**. It does not construct `PacketForwarder`, read TUN, send R2C DATA, assign an address, or expose an IP-forwarding endpoint. The test-only DATA sink receives complete messages after AEAD and replay checks; the live sink remains a no-op. The same test sink handles messages emitted after a reassembly gap timeout.

## Existing v2 wire facts (unchanged)

All multi-byte integers in the 40-byte header are big-endian. The entire header is AEAD additional authenticated data for encrypted frames.

| Byte offset | Field | DATA requirement |
| --- | --- | --- |
| 0–1 | magic | `0x4D46` |
| 2 | version | `0x02` |
| 3 | frame type | `0x01` (`DATA`) |
| 4 | flags | encrypted bit `0x01` set |
| 5 | path ID | authenticated path identifier |
| 6 | fragment index | zero-based; less than fragment count |
| 7 | fragment count | `1` to `255` |
| 8–15 | session ID | existing accepted session |
| 16–23 | packet sequence | nonzero, unique for each encrypted frame and retransmission under a directional key |
| 24–31 | stream sequence | relay reassembly expects ordered DATA frames starting at `1` |
| 32–35 | message ID | common across fragments of one message |
| 36–37 | payload length | at most `1324` bytes |
| 38–39 | reserved | zero |

The encrypted datagram is `40-byte header || ciphertext(payload_length) || 16-byte Poly1305 tag`, at most `1380` bytes. The nonce is the directional 4-byte salt followed by the 8-byte packet sequence. The current `ReassemblyBuffer` emits one completed message after ordered fragments; it does not itself define that message as an IP packet.

## Proposed macOS integration agreement (not yet implemented)

- **Packet boundary:** One completed DATA message equals exactly one raw IPv4 or IPv6 packet, with no length prefix or TUN PI header. A packet fitting within `1324` bytes uses one fragment. Larger packets require existing `fragment_index`, `fragment_count`, and common `message_id`; their DATA frames have successive `stream_sequence` values. Both peers must reject malformed IP lengths and packets above the agreed inner MTU. IPv6 jumbograms are unsupported by the current validator.
- **Both directions:** C2R DATA enters the bridge only after session lookup, AEAD verification, replay filtering, and complete reassembly. R2C DATA must use the existing frame format with fresh R2C packet sequences and an independent R2C DATA stream sequence, and the macOS client must decrypt, replay-filter, reassemble, validate, and inject each packet into `packetFlow`. No R2C DATA sender or client receive path is wired yet.
- **Receipts and loss:** The existing 36-byte ACK payload acknowledges a received frame/stream position. The client and relay need to agree how the client ACKs R2C DATA, how retransmission assigns a fresh `packet_sequence` without reusing a nonce, and what an ACK does *not* guarantee about TUN or internet delivery. Queue overflow and invalid packets are dropped; they must not be reported as successfully delivered.
- **Session authorization:** Live forwarding must require a verified PSK or an allowlisted client identity, even though the existing benchmark mode permits anonymous sessions. A session ID in an untrusted header is insufficient. Recheck authorization when dequeuing, and purge queued packets on disconnect, expiry, or cancellation.
- **Address ownership:** Assign each client a unique inner IPv4/IPv6 address (by explicit out-of-band configuration or a separately agreed negotiation). Bind that source address to the authenticated session, reject spoofed C2R source addresses, and map a TUN reply's destination address back to exactly one active session. No address assignment or destination map exists today.
- **Outer path:** Select a live `observed_paths` endpoint for R2C, with path liveness and metered policy understood by both peers. Do not infer a return path from an unauthenticated address alone.

## Comparison with the current macOS transport

- `FrameCodec.swift` already uses the same v2 40-byte header, 1324-byte maximum fragment payload, message IDs, fragment indexes, and independent packet/stream sequences. No wire-field change is needed to *represent* one packet as one DATA message.
- `TransportClient.sendPayload` currently accepts arbitrary bytes. It splits one call into blocks of up to `maxPayloadPerFrame * 200` bytes and gives each block a message ID; an empty call even emits an empty DATA message. A packet-specific caller must submit **exactly one nonempty IP packet per message** and enforce the agreed inner MTU so no packet is split across distinct message IDs. Existing per-frame ACKs do not prove complete packet delivery to TUN.
- `InterfacePinnedUDPPath.handleIncomingDatagram` currently dispatches only handshake ACK and ACK frames. It does not deliver R2C DATA to a decoder or `packetFlow`. The relay also has no R2C DATA sender, client ACK receiver, R2C retransmission coordinator, or egress path choice.
- Antigravity's current `PacketFlowBridge` and `PacketValidator` already read, validate, queue, and write raw IPv4/IPv6 packets with a 1280-byte default limit. `TunnelPacketTransport` is an unimplemented interface, and `PacketTunnelProvider` starts with `enablePacketBridge: false`; the app is not routing live traffic.
- Neither side currently negotiates or provisions a unique inner client address. The mock harness uses fixed IPv4/IPv6 addresses to enforce source ownership and return lookup; production must define that mapping before traffic is accepted.

## Exact dependencies on Antigravity's macOS work

1. Implement Antigravity's existing `TunnelPacketTransport.sendPacket` interface on the authenticated v2 transport: send each `ValidatedIPPacket.rawData` as **one DATA message**, with one message ID across fragments and fresh `packetSequence` on every transmission/retry. `TransportClient.sendPayload` cannot be used as an unrestricted byte stream or with its empty-message behavior.
2. Implement `TunnelPacketTransport.receivePacket` and route R2C DATA from `InterfacePinnedUDPPath` through AEAD/replay validation, ordered reassembly, IP length checks, and `PacketFlowBridge` injection. Define authenticated client ACKs and retry/loss behavior; the current path receive loop dispatches only handshake ACK and ACK.
3. Agree on unique inner IPv4/IPv6 address provisioning and pass assignments to the relay session map. The client must use its assigned source address; the relay must map replies by destination to a still-authorized session.
4. Agree on R2C path selection and metered policy, and distinguish transport ACK from TUN/internet delivery. Keep `PacketTunnelProvider.enablePacketBridge` false until the concrete adapter, relay return path, signing/provisioning, and physical tests pass. The relay's live forwarding adapter remains separate future work.

## Mock bridge and remaining gates

`packet_forwarder.rs` defines separate `PacketTransport` and `PacketTun` interfaces. `PacketForwarder` is disabled by default and is not constructed in the live relay. The in-process harness uses the real handshake, DATA parser, AEAD, replay window, and reassembly, plus mock TUN and mock return network; it opens no sockets. The reverse direction stops at the mock network because R2C wire delivery is not implemented. Tests cover both IP families, authorization, replay, disconnect, source policy, malformed/oversize packets, missing routes, bounded queues, cancellation, and I/O failure. The queue defaults to 256 packets / 512 KiB total and a 1280-byte packet limit; hard configuration caps prevent unbounded allocation.

Before enabling live forwarding, implement and review the macOS agreement above, a production adapter that proves session authorization from the real session table, nonblocking TUN polling or a cancellable worker, R2C encryption/ACK/retransmission, and address ownership. A physical Linux/macOS test must then verify delivery and failover. This Sprint does not perform those steps.
