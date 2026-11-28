# Multiflow Multipath Transport Protocol Specification (v2 Hardened — Milestones 8–9)

## 1. Frame Wire Layout (Fixed 40-Byte Header + AEAD Payload)

Every UDP datagram transmitted across any Multiflow path (`Wi-Fi`, `iPhone USB`, `Simulated`, `multiflow-relay`) carries a single binary frame capped at `<= 1380` total bytes.

### Fixed Header Fields (40 bytes, Big-Endian Network Byte Order — Bound as AEAD AAD)
1. **Magic (`UInt16`, `[0..1]`):** `0x4D46` (`"MF"`).
2. **Version (`UInt8`, `[2]`):** Protocol version `0x02`.
3. **Frame Type (`UInt8`, `[3]`):** `0x01` `DATA`, `0x02` `HEARTBEAT`, `0x03` `ACK`, `0x04` `CONTROL`, `0x05` `HANDSHAKE_INIT` (192B), `0x06` `HANDSHAKE_ACK` (186B).
4. **Flags (`UInt8`, `[4]`):** `0x01` `ENCRYPTED`, `0x02` `DUPLICATE` (retransmission/redundant copy), `0x04` `END_OF_MESSAGE`.
5. **Path ID (`UInt8`, `[5]`):** Client path identifier (`1 = Wi-Fi`, `2 = iPhone USB`, etc.).
6. **Fragment Index & Count (`UInt8`, `[6]`; `UInt8`, `[7]`):** Safe MTU fragmentation (`<= 1324` plaintext payload bytes -> max `40 + 1324 + 16 = 1380` wire bytes).
7. **Session ID (`UInt64`, `[8..15]`):** CSPRNG session identifier permitting multi-path roaming across NAT endpoints.
8. **Packet Sequence (`UInt64`, `[16..23]`):** Strictly monotonic per-key wire counter used for `salt(4) || packetSequence(8)` ChaCha20-Poly1305 nonces and 2048-bit sliding `ReplayWindow`. Never reused on retransmissions.
9. **Stream Sequence (`UInt64`, `[24..31]`):** Logical delivery order preserved across retransmissions on `DATA` frames (and carrying `acknowledgedPacketSequence` on `ACK` headers for pipelined demux).
10. **Message ID (`UInt32`, `[32..35]`):** Logical block identifier grouping fragments.
11. **Payload Length (`UInt16`, `[36..37]`):** Strictly validated `<= 1324`.
12. **Reserved (`UInt16`, `[38..39]`):** Must be `0x0000`.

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
