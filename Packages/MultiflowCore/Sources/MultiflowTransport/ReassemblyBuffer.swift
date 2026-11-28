import Foundation

/// Outcome emitted whenever `ReassemblyBuffer` ingests a decoded frame or advances past an expired gap.
public struct ReassemblyOutcome: Sendable, Equatable {
    public let emittedMessages: [Data]
    public let deliveredSequences: [UInt64]
    public let droppedDuplicate: Bool
    public let outOfOrderBuffered: Bool
    public let skippedMissingSequences: [UInt64]

    public init(
        emittedMessages: [Data] = [],
        deliveredSequences: [UInt64] = [],
        droppedDuplicate: Bool = false,
        outOfOrderBuffered: Bool = false,
        skippedMissingSequences: [UInt64] = []
    ) {
        self.emittedMessages = emittedMessages
        self.deliveredSequences = deliveredSequences
        self.droppedDuplicate = droppedDuplicate
        self.outOfOrderBuffered = outOfOrderBuffered
        self.skippedMissingSequences = skippedMissingSequences
    }
}

/// Bounded sequence-ordering, duplicate-elimination, and fragment-reassembly engine.
/// Handles out-of-order arrivals across paths with unequal latency while preventing
/// unbounded buffering or head-of-line stalls when packets are permanently dropped.
public struct ReassemblyBuffer: Sendable {
    private struct BufferedEntry: Sendable {
        let frame: DecodedTransportFrame
        let arrivedAt: Date
    }

    private struct FragmentAssembly: Sendable {
        let totalFragments: Int
        var chunks: [UInt8: Data] = [:]
        var isComplete: Bool { chunks.count == totalFragments }
    }

    private let maxWindowFrames: Int
    private let reorderTimeoutSeconds: TimeInterval

    private var nextExpectedSequence: UInt64 = 1
    private var seenFutureSequences: Set<UInt64> = []
    private var orderedBuffer: [UInt64: BufferedEntry] = [:]
    private var fragmentAssemblies: [UInt32: FragmentAssembly] = [:]
    private var gapDeadline: Date?

    public private(set) var totalDuplicateFramesDropped: UInt64 = 0
    public private(set) var totalMissingFramesSkipped: UInt64 = 0
    public private(set) var totalOutOfOrderFrames: UInt64 = 0

    public init(maxWindowFrames: Int = 512, reorderTimeoutMilliseconds: Double = 120.0) {
        self.maxWindowFrames = max(16, maxWindowFrames)
        self.reorderTimeoutSeconds = max(0.01, reorderTimeoutMilliseconds / 1000.0)
    }

    public var bufferedFrameCount: Int {
        orderedBuffer.count
    }

    public var currentExpectedSequence: UInt64 {
        nextExpectedSequence
    }

    /// Inserts an authenticated `DecodedTransportFrame`, returning any contiguous reassembled payloads.
    public mutating func insert(_ frame: DecodedTransportFrame, now: Date = Date()) -> ReassemblyOutcome {
        let seq = frame.header.sequenceNumber

        // 1. Replay / duplicate filter for already-delivered sequences
        if seq < nextExpectedSequence || seenFutureSequences.contains(seq) {
            totalDuplicateFramesDropped += 1
            return ReassemblyOutcome(droppedDuplicate: true)
        }

        // 2. Enforce strict upper window bound to prevent unbounded memory growth
        if seq >= nextExpectedSequence + UInt64(maxWindowFrames) {
            // Advance past expired older entries if buffer reached capacity, else drop outlier
            if orderedBuffer.count >= maxWindowFrames {
                let skipped = advanceToMinimumBuffered(forceSkip: true)
                return finishInsert(frame: frame, seq: seq, now: now, preSkipped: skipped)
            }
            return ReassemblyOutcome(droppedDuplicate: false)
        }

        return finishInsert(frame: frame, seq: seq, now: now, preSkipped: [])
    }

    /// Expires stalled gaps whose `reorderTimeoutSeconds` has elapsed so head-of-line loss cannot deadlock.
    public mutating func flushExpiredGaps(now: Date = Date()) -> ReassemblyOutcome {
        guard !orderedBuffer.isEmpty, let deadline = gapDeadline, now >= deadline else {
            return ReassemblyOutcome()
        }
        let skipped = advanceToMinimumBuffered(forceSkip: true)
        let (emitted, delivered) = drainContiguousFrames()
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

        var skipped = preSkipped
        // If buffer still exceeded capacity, advance oldest gap cleanly.
        if orderedBuffer.count > maxWindowFrames {
            skipped.append(contentsOf: advanceToMinimumBuffered(forceSkip: true))
        }

        // Check expired gap deadline before draining
        if let deadline = gapDeadline, now >= deadline, orderedBuffer[nextExpectedSequence] == nil {
            skipped.append(contentsOf: advanceToMinimumBuffered(forceSkip: true))
        }

        let (emitted, delivered) = drainContiguousFrames()
        refreshGapDeadline(now: now)

        return ReassemblyOutcome(
            emittedMessages: emitted,
            deliveredSequences: delivered,
            droppedDuplicate: false,
            outOfOrderBuffered: wasOutOfOrder && orderedBuffer[seq] != nil,
            skippedMissingSequences: skipped
        )
    }

    private mutating func drainContiguousFrames() -> ([Data], [UInt64]) {
        var emitted: [Data] = []
        var delivered: [UInt64] = []

        while let entry = orderedBuffer.removeValue(forKey: nextExpectedSequence) {
            seenFutureSequences.remove(nextExpectedSequence)
            delivered.append(nextExpectedSequence)
            nextExpectedSequence += 1

            if entry.frame.header.frameType == .data {
                if let assembled = assembleDataFrame(entry.frame) {
                    emitted.append(assembled)
                }
            }
        }

        return (emitted, delivered)
    }

    private mutating func assembleDataFrame(_ frame: DecodedTransportFrame) -> Data? {
        let total = Int(frame.header.fragmentCount)
        if total <= 1 {
            return frame.payload
        }

        let msgId = frame.header.messageId
        var assembly = fragmentAssemblies[msgId] ?? FragmentAssembly(totalFragments: total)
        assembly.chunks[frame.header.fragmentIndex] = frame.payload

        if assembly.isComplete {
            fragmentAssemblies.removeValue(forKey: msgId)
            var full = Data()
            for idx in 0..<UInt8(total) {
                guard let part = assembly.chunks[idx] else { return nil }
                full.append(part)
            }
            return full
        } else {
            fragmentAssemblies[msgId] = assembly
            // Bound orphaned incomplete fragment assemblies when frames are permanently lost.
            if fragmentAssemblies.count > 128 {
                let oldestKeys = fragmentAssemblies.keys.sorted().prefix(fragmentAssemblies.count - 128)
                for key in oldestKeys {
                    fragmentAssemblies.removeValue(forKey: key)
                }
            }
            return nil
        }
    }

    private mutating func advanceToMinimumBuffered(forceSkip: Bool) -> [UInt64] {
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
