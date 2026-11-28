import Foundation

/// RFC 6479-style sliding bitmap replay protection window applied to authenticated
/// per-packet sequence numbers before any frame (`data`, `heartbeat`, `ack`, `control`) is processed.
public struct ReplayWindow: Sendable {
    public static let defaultWindowBits: Int = 2048
    private static let wordBits: Int = 64

    private let wordCount: Int
    private var bitmap: [UInt64]
    public private(set) var highestSequence: UInt64 = 0
    public private(set) var rejectedReplayCount: UInt64 = 0

    public init(windowSizeBits: Int = ReplayWindow.defaultWindowBits) {
        let clampedBits = max(64, ((windowSizeBits + 63) / 64) * 64)
        self.wordCount = clampedBits / 64
        self.bitmap = Array(repeating: 0, count: self.wordCount)
    }

    public var capacityBits: Int {
        wordCount * Self.wordBits
    }

    /// Checks whether `sequence` is fresh without mutating state (useful prior to expensive work).
    public func isAcceptable(_ sequence: UInt64) -> Bool {
        guard sequence > 0 else { return false }
        if sequence > highestSequence {
            return true
        }
        let delta = highestSequence - sequence
        if delta >= UInt64(capacityBits) {
            return false
        }
        let bitIndex = Int(sequence % UInt64(capacityBits))
        let wordIdx = bitIndex / Self.wordBits
        let bitMask = UInt64(1) << (bitIndex % Self.wordBits)
        return (bitmap[wordIdx] & bitMask) == 0
    }

    /// Verifies freshness and marks `sequence` as seen. Returns `false` if replayed or stale.
    public mutating func checkAndMark(_ sequence: UInt64) -> Bool {
        guard sequence > 0 else {
            rejectedReplayCount += 1
            return false
        }

        let cap = UInt64(capacityBits)
        if highestSequence == 0 {
            highestSequence = sequence
            setBit(at: Int(sequence % cap))
            return true
        }

        if sequence > highestSequence {
            let shift = sequence - highestSequence
            if shift >= cap {
                for i in 0..<wordCount { bitmap[i] = 0 }
            } else {
                // Clear bits spanned by the newly advanced horizon before setting the new bit
                for step in 1...shift {
                    let clearedSeq = highestSequence + step
                    clearBit(at: Int(clearedSeq % cap))
                }
            }
            highestSequence = sequence
            setBit(at: Int(sequence % cap))
            return true
        }

        let delta = highestSequence - sequence
        if delta >= cap {
            rejectedReplayCount += 1
            return false
        }

        let idx = Int(sequence % cap)
        if testBit(at: idx) {
            rejectedReplayCount += 1
            return false
        }
        setBit(at: idx)
        return true
    }

    private func testBit(at index: Int) -> Bool {
        let word = index / Self.wordBits
        let mask = UInt64(1) << (index % Self.wordBits)
        return (bitmap[word] & mask) != 0
    }

    private mutating func setBit(at index: Int) {
        let word = index / Self.wordBits
        let mask = UInt64(1) << (index % Self.wordBits)
        bitmap[word] |= mask
    }

    private mutating func clearBit(at index: Int) {
        let word = index / Self.wordBits
        let mask = UInt64(1) << (index % Self.wordBits)
        bitmap[word] &= ~mask
    }
}
