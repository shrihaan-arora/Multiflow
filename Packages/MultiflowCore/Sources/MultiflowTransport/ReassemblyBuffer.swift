import Foundation

/// Outcome emitted whenever `ReassemblyBuffer` ingests a decoded frame or advances past an expired gap.
public struct ReassemblyOutcome: Sendable, Equatable {
    public let emittedMessages: [Data]
    public let deliveredSequences: [UInt64]
    public let droppedDuplicate: Bool
    public let droppedMemoryOrBounds: Bool
    public let outOfOrderBuffered: Bool
    public let skippedMissingSequences: [UInt64]

    public init(
        emittedMessages: [Data] = [],
        deliveredSequences: [UInt64] = [],
        droppedDuplicate: Bool = false,
        droppedMemoryOrBounds: Bool = false,
        outOfOrderBuffered: Bool = false,
        skippedMissingSequences: [UInt64] = []
    ) {
        self.emittedMessages = emittedMessages
        self.deliveredSequences = deliveredSequences
        self.droppedDuplicate = droppedDuplicate
        self.droppedMemoryOrBounds = droppedMemoryOrBounds
        self.outOfOrderBuffered = outOfOrderBuffered
        self.skippedMissingSequences = skippedMissingSequences
    }
}

/// Bounded stream-sequence ordering, duplicate elimination, and fragment reassembly engine.
/// Operates on logical `streamSequence` (separate from per-packet AEAD nonce `packetSequence`).
/// Enforces strict frame count AND byte-level memory budgets plus orphaned fragment cleanup.
public struct ReassemblyBuffer: Sendable {
    private struct BufferedEntry: Sendable {
        let frame: DecodedTransportFrame
        let arrivedAt: Date
    }

    private struct FragmentAssembly: Sendable {
        let totalFragments: Int
        let firstArrivedAt: Date
        var totalBytes: Int = 0
        var chunks: [UInt8: Data] = [:]
        var isComplete: Bool { chunks.count == totalFragments }
    }

    private let maxWindowFrames: Int
    private let maxBufferedBytes: Int
    private let reorderTimeoutSeconds: TimeInterval
    private let maxFragmentAssemblyCount: Int

    private var nextExpectedSequence: UInt64 = 1
    private var seenFutureSequences: Set<UInt64> = []
    private var orderedBuffer: [UInt64: BufferedEntry] = [:]
    private var orderedBufferedBytes: Int = 0
    private var fragmentAssemblies: [UInt32: FragmentAssembly] = [:]
    private var fragmentBufferedBytes: Int = 0
    private var gapDeadline: Date?

    public private(set) var totalDuplicateFramesDropped: UInt64 = 0
    public private(set) var totalMissingFramesSkipped: UInt64 = 0
    public private(set) var totalOutOfOrderFrames: UInt64 = 0
    public private(set) var totalMemoryLimitDrops: UInt64 = 0
    public private(set) var totalReassemblyDelayMilliseconds: Double = 0
    public private(set) var reassembledFrameCount: UInt64 = 0

    public init(
        maxWindowFrames: Int = 512,
        maxBufferedBytes: Int = 2 * 1024 * 1024,
        reorderTimeoutMilliseconds: Double = 120.0,
        maxFragmentAssemblyCount: Int = 128
    ) {
        self.maxWindowFrames = max(16, maxWindowFrames)
        self.maxBufferedBytes = max(64 * 1024, maxBufferedBytes)
        self.reorderTimeoutSeconds = max(0.01, reorderTimeoutMilliseconds / 1000.0)
        self.maxFragmentAssemblyCount = max(8, maxFragmentAssemblyCount)
    }

    public var bufferedFrameCount: Int {
        orderedBuffer.count
    }

    public var totalAllocatedBufferBytes: Int {
        orderedBufferedBytes + fragmentBufferedBytes
    }

    public var currentExpectedSequence: UInt64 {
        nextExpectedSequence
    }

    public var averageReassemblyDelayMilliseconds: Double {
        guard reassembledFrameCount > 0 else { return 0 }
        return totalReassemblyDelayMilliseconds / Double(reassembledFrameCount)
    }

    /// Inserts an authenticated `DecodedTransportFrame`, returning any contiguous reassembled payloads.
    public mutating func insert(_ frame: DecodedTransportFrame, now: Date = Date()) -> ReassemblyOutcome {
        let seq = frame.header.streamSequence
        guard seq > 0 else {
            totalMemoryLimitDrops += 1
            return ReassemblyOutcome(droppedMemoryOrBounds: true)
        }

        // 1. Stream duplicate / replay filter
        if seq < nextExpectedSequence || seenFutureSequences.contains(seq) {
            totalDuplicateFramesDropped += 1
            return ReassemblyOutcome(droppedDuplicate: true)
        }

        // 2. Enforce strict window and byte memory limits before allocation
        let prospectiveBytes = totalAllocatedBufferBytes + frame.payload.count
        if seq >= nextExpectedSequence + UInt64(maxWindowFrames) || prospectiveBytes > maxBufferedBytes {
            if orderedBuffer.count >= maxWindowFrames || prospectiveBytes > maxBufferedBytes {
                let skipped = advanceToMinimumBuffered(forceSkip: true, now: now)
                if seq >= nextExpectedSequence + UInt64(maxWindowFrames) || (totalAllocatedBufferBytes + frame.payload.count) > maxBufferedBytes {
                    totalMemoryLimitDrops += 1
                    return ReassemblyOutcome(droppedMemoryOrBounds: true, skippedMissingSequences: skipped)
                }
                return finishInsert(frame: frame, seq: seq, now: now, preSkipped: skipped)
            }
            totalMemoryLimitDrops += 1
            return ReassemblyOutcome(droppedMemoryOrBounds: true)
        }

        return finishInsert(frame: frame, seq: seq, now: now, preSkipped: [])
    }

    /// Expires stalled reorder gaps and orphaned incomplete multi-fragment assemblies.
    public mutating func flushExpiredGaps(now: Date = Date()) -> ReassemblyOutcome {
        pruneExpiredFragments(now: now)
        guard !orderedBuffer.isEmpty, let deadline = gapDeadline, now >= deadline else {
            return ReassemblyOutcome()
        }
        let skipped = advanceToMinimumBuffered(forceSkip: true, now: now)
        let (emitted, delivered) = drainContiguousFrames(now: now)
        refreshGapDeadline(now: now)
        return ReassemblyOutcome(
            emittedMessages: emitted,
            deliveredSequences: delivered,
            skippedMissingSequences: skipped
        )
    }

    private mutating func finishInsert(
        frame: DecodedTransportFrame,
        seq: UInt64,
        now: Date,
        preSkipped: [UInt64]
    ) -> ReassemblyOutcome {
        let wasOutOfOrder = seq > nextExpectedSequence
        if wasOutOfOrder {
            totalOutOfOrderFrames += 1
        }

        seenFutureSequences.insert(seq)
        orderedBuffer[seq] = BufferedEntry(frame: frame, arrivedAt: now)
        orderedBufferedBytes += frame.payload.count

        var skipped = preSkipped
        if orderedBuffer.count > maxWindowFrames {
            skipped.append(contentsOf: advanceToMinimumBuffered(forceSkip: true, now: now))
        }

        if let deadline = gapDeadline, now >= deadline, orderedBuffer[nextExpectedSequence] == nil {
            skipped.append(contentsOf: advanceToMinimumBuffered(forceSkip: true, now: now))
        }

        let (emitted, delivered) = drainContiguousFrames(now: now)
        refreshGapDeadline(now: now)

        return ReassemblyOutcome(
            emittedMessages: emitted,
            deliveredSequences: delivered,
            droppedDuplicate: false,
            outOfOrderBuffered: wasOutOfOrder && orderedBuffer[seq] != nil,
            skippedMissingSequences: skipped
        )
    }

    private mutating func drainContiguousFrames(now: Date) -> ([Data], [UInt64]) {
        var emitted: [Data] = []
        var delivered: [UInt64] = []

        while let entry = orderedBuffer.removeValue(forKey: nextExpectedSequence) {
            orderedBufferedBytes = max(0, orderedBufferedBytes - entry.frame.payload.count)
            seenFutureSequences.remove(nextExpectedSequence)
            delivered.append(nextExpectedSequence)
            nextExpectedSequence += 1

            let holdDelayMs = max(0, now.timeIntervalSince(entry.arrivedAt) * 1000.0)
            totalReassemblyDelayMilliseconds += holdDelayMs
            reassembledFrameCount += 1

            if entry.frame.header.frameType == .data {
                if let assembled = assembleDataFrame(entry.frame, now: now) {
                    emitted.append(assembled)
                }
            }
        }

        pruneExpiredFragments(now: now)
        return (emitted, delivered)
    }

    private mutating func assembleDataFrame(_ frame: DecodedTransportFrame, now: Date) -> Data? {
        let total = Int(frame.header.fragmentCount)
        if total <= 1 {
            return frame.payload
        }

        let msgId = frame.header.messageId
        var assembly = fragmentAssemblies[msgId] ?? FragmentAssembly(totalFragments: total, firstArrivedAt: now)

        // Malicious or corrupted mixed fragmentCount for existing messageId: discard corrupted assembly safely
        guard assembly.totalFragments == total else {
            fragmentBufferedBytes = max(0, fragmentBufferedBytes - assembly.totalBytes)
            fragmentAssemblies.removeValue(forKey: msgId)
            totalMemoryLimitDrops += 1
            return nil
        }

        if let previous = assembly.chunks[frame.header.fragmentIndex] {
            fragmentBufferedBytes = max(0, fragmentBufferedBytes - previous.count)
            assembly.totalBytes -= previous.count
        }
        assembly.chunks[frame.header.fragmentIndex] = frame.payload
        assembly.totalBytes += frame.payload.count
        fragmentBufferedBytes += frame.payload.count

        if assembly.isComplete {
            fragmentAssemblies.removeValue(forKey: msgId)
            fragmentBufferedBytes = max(0, fragmentBufferedBytes - assembly.totalBytes)
            var full = Data()
            full.reserveCapacity(assembly.totalBytes)
            for idx in 0..<UInt8(total) {
                guard let part = assembly.chunks[idx] else { return nil }
                full.append(part)
            }
            return full
        } else {
            fragmentAssemblies[msgId] = assembly
            while fragmentAssemblies.count > maxFragmentAssemblyCount || totalAllocatedBufferBytes > maxBufferedBytes {
                guard let oldestKey = fragmentAssemblies.min(by: { $0.value.firstArrivedAt < $1.value.firstArrivedAt })?.key else {
                    break
                }
                if let removed = fragmentAssemblies.removeValue(forKey: oldestKey) {
                    fragmentBufferedBytes = max(0, fragmentBufferedBytes - removed.totalBytes)
                }
            }
            return nil
        }
    }

    private mutating func pruneExpiredFragments(now: Date) {
        let maxFragmentAge = max(reorderTimeoutSeconds * 4.0, 2.0)
        let expiredKeys = fragmentAssemblies.compactMap { key, val -> UInt32? in
            now.timeIntervalSince(val.firstArrivedAt) > maxFragmentAge ? key : nil
        }
        for key in expiredKeys {
            if let removed = fragmentAssemblies.removeValue(forKey: key) {
                fragmentBufferedBytes = max(0, fragmentBufferedBytes - removed.totalBytes)
            }
        }
    }

    private mutating func advanceToMinimumBuffered(forceSkip: Bool, now: Date) -> [UInt64] {
        guard forceSkip, let minAvailable = orderedBuffer.keys.min(), minAvailable > nextExpectedSequence else {
            return []
        }
        var skipped: [UInt64] = []
        while nextExpectedSequence < minAvailable {
            skipped.append(nextExpectedSequence)
            seenFutureSequences.remove(nextExpectedSequence)
            totalMissingFramesSkipped += 1
            nextExpectedSequence += 1
        }
        pruneExpiredFragments(now: now)
        return skipped
    }

    private mutating func refreshGapDeadline(now: Date) {
        if orderedBuffer.isEmpty {
            gapDeadline = nil
        } else if gapDeadline == nil {
            gapDeadline = now.addingTimeInterval(reorderTimeoutSeconds)
        }
    }
}
