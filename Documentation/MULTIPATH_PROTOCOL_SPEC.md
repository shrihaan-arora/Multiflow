# Multiflow Multipath Transport Protocol Specification (v1 Draft — Milestone 6)

## 1. Frame Wire Layout

Every UDP datagram transmitted across any Multiflow path (`Wi-Fi`, `iPhone USB`, `Simulated`) carries a single encrypted, authenticated binary frame with an unencrypted routing prefix + authenticated header + AEAD ciphertext payload.

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Magic (0x4D46)              |  Ver  | Type  |     Flags     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           Session ID                          |
|                           (64-bit)                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Path ID    |  Frag Index   |  Frag Count   |   Reserved    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Sequence Number                        |
|                           (64-bit)                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Message / Block ID                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        Payload Length         |    Padding / Future Ext       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
~             AEAD Ciphertext (ChaCha20-Poly1305)               ~
|                + 16-byte Authentication Tag                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Fixed Header Fields (32 bytes, Big-Endian Network Byte Order)
1. **Magic (`UInt16`):** `0x4D46` (`"MF"`) — fast rejection of stray UDP datagrams.
2. **Version (`UInt8`):** Protocol version `0x01`.
3. **Frame Type (`UInt8`):**
   - `0x01` `DATA`: Application / payload chunk.
   - `0x02` `HEARTBEAT`: Lightweight keepalive carrying sender monotonic timestamp (`t_send`) for path RTT measurement.
   - `0x03` `ACK`: Cumulative + selective acknowledgment (`ackSeq`, `sackBitmask`, echoed heartbeat timestamp, observed receive rate).
   - `0x04` `CONTROL`: Session teardown, path drain, or key-rotation notice.
4. **Flags (`UInt8`):**
   - `0x01` `ENCRYPTED`: Payload sealed with ChaCha20-Poly1305 using 32-byte fixed header (with AEAD tag) as Associated Data (`AAD`).
   - `0x02` `DUPLICATE`: Frame intentionally mirrored across multiple paths for latency-critical redundancy.
   - `0x04` `END_OF_MESSAGE`: Marks final fragment of a logical payload block.
5. **Session ID (`UInt64`):** Cryptographically random identifier established during `SessionInit` / `SessionAck`. Allows relay roaming even if a client path changes NAT IP/port.
6. **Path ID (`UInt8`):** Identifies which client uplink (`1 = Wi-Fi`, `2 = iPhone USB`, etc.) carried this frame.
7. **Fragment Index & Count (`UInt8`, `UInt8`):** Enables safe MTU splitting (`<= 1280–1380` bytes per outer datagram) for payloads larger than path MTU without relying on brittle IP fragmentation.
8. **Sequence Number (`UInt64`):** Globally monotonic per-session stream sequence number used for ordering, replay protection, and duplicate detection.
9. **Message / Block ID (`UInt32`):** Groups fragments belonging to one logical payload unit for atomic reassembly.
10. **Payload Length (`UInt16`):** Plaintext payload byte length (`<= maxPayloadBytes`, strictly bounded to prevent oversized buffer allocation).

---

## 2. Cryptographic Construction (`CryptoKit`)

- **Key Agreement:** Ephemeral `Curve25519.KeyAgreement` (X25519) + peer identity signature verification (`Ed25519` or `P-256` ECDSA).
- **Key Derivation:** `HKDF<SHA256>` with domain separation labels:
  - `Multiflow-v1-C2R` -> 256-bit Client-to-Relay ChaCha20-Poly1305 key + 4-byte nonce salt.
  - `Multiflow-v1-R2C` -> 256-bit Relay-to-Client ChaCha20-Poly1305 key + 4-byte nonce salt.
- **Deterministic Nonce Construction (12 bytes):** `nonceSalt (4 bytes) || sequenceNumber.bigEndian (8 bytes)` — prevents nonce reuse across all paths as long as `sequenceNumber` is strictly monotonic per session direction.
- **AEAD Binding:** Full 32-byte frame header is passed as `authenticating` AAD into `ChaChaPoly.seal` / `ChaChaPoly.open` so tampering with `sessionId`, `pathId`, `sequenceNumber`, or `fragmentIndex` fails authentication immediately.

---

## 3. Ordering, Reassembly, Duplicates & Missing Frames

### Reassembly State Machine
- **Replay & Duplicate Filter:** Track `highestDeliveredSeq` and a sliding bitset of seen sequence numbers (`windowSize`, e.g., 512 frames). Any frame with `seq <= highestDeliveredSeq` or already marked in the seen set is dropped cleanly as a duplicate (`duplicateFramesDropped += 1`).
- **Out-of-Order Buffering:** Frames arriving ahead of `nextExpectedSeq` are stored in an ordered map `[UInt64: DecodedFrame]` bounded by `maxBufferedFrames`.
- **Fragmented Message Assembly:** Multi-fragment blocks (`fragmentCount > 1`) wait until all fragments `[0 ..< fragmentCount]` for `messageId` have arrived and been verified before emitting the reconstructed payload byte-for-byte.
- **Reorder Hold Timeout & Gap Skipping:**
  - When a gap exists (`seq > nextExpectedSeq`), a per-gap deadline starts (`reorderTimeoutMs`, e.g., 120 ms).
  - If the missing frame arrives via the slower path before the deadline, the gap closes cleanly and contiguous frames drain immediately.
  - If the deadline expires (frame permanently lost on UDP), the buffer records `missingFramesDetected += 1`, triggers selective NACK/retransmission or advances `nextExpectedSeq` so head-of-line blocking cannot stall the session indefinitely.

---

## 4. Path Lifecycle, Health & Backpressure

1. **Heartbeat & RTT Tracking:** Each active path sends periodic lightweight `HEARTBEAT` frames (`t_send`). Echoed `ACK` computes exact path RTT sample -> EWMA RTT + RFC 3550 jitter.
2. **Path Failure Detection:** If a path misses `consecutiveHeartbeatsBeforeDown` (e.g., 3) or encounters an underlying socket `.failed` / `.cancelled` state, `PathManager` marks the path `.failed` and `TransportPathScheduler` immediately stops assigning new frames to it.
3. **Recovery:** When the underlying interface returns (or heartbeats succeed again), the path transitions `.recovering -> .active` smoothly using slow-start pacing before resuming full weight.
4. **Backpressure:** Each path maintains `maxInflightFrames`; if inflight count exceeds budget (path congested), `TransportPathScheduler` spills frames to the alternate healthy path or signals upper layers to pause writes rather than growing unbounded queues.
