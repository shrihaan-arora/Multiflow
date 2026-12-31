import Foundation

/// Backpressure policy when a bounded packet queue reaches capacity.
public enum QueueOverflowPolicy: Sendable, Equatable {
    case rejectNewest
    case dropOldest
}

/// Snapshot of bounded queue occupancy and drop counters.
public struct BoundedQueueStats: Sendable, Equatable {
    public let currentCount: Int
    public let currentBytes: Int
    public let enqueuedCount: UInt64
    public let dequeuedCount: UInt64
    public let droppedCount: UInt64
    public let isClosed: Bool
}

/// Thread-safe, memory-bounded FIFO queue for tunnel packets.
public final class BoundedPacketQueue<Element: Sendable>: @unchecked Sendable {
    public let maxPackets: Int
    public let maxBytes: Int
    public let overflowPolicy: QueueOverflowPolicy

    private let lock = NSLock()
    private var items: [(element: Element, byteCount: Int)] = []
    private var currentBytes: Int = 0
    private var enqueuedCount: UInt64 = 0
    private var dequeuedCount: UInt64 = 0
    private var droppedCount: UInt64 = 0
    private var isClosed: Bool = false

    public init(
        maxPackets: Int = 256,
        maxBytes: Int = 512 * 1024,
        overflowPolicy: QueueOverflowPolicy = .rejectNewest
    ) {
        self.maxPackets = max(1, maxPackets)
        self.maxBytes = max(1, maxBytes)
        self.overflowPolicy = overflowPolicy
    }

    @discardableResult
    public func enqueue(_ element: Element, byteCount: Int) -> Bool {
        let clampedBytes = max(0, byteCount)
        lock.lock()
        defer { lock.unlock() }

        guard !isClosed, clampedBytes <= maxBytes else {
            droppedCount &+= 1
            return false
        }

        if items.count >= maxPackets || (currentBytes + clampedBytes) > maxBytes {
            switch overflowPolicy {
            case .rejectNewest:
                droppedCount &+= 1
                return false
            case .dropOldest:
                while !items.isEmpty && (items.count >= maxPackets || (currentBytes + clampedBytes) > maxBytes) {
                    let evicted = items.removeFirst()
                    currentBytes = max(0, currentBytes - evicted.byteCount)
                    droppedCount &+= 1
                }
            }
        }

        items.append((element, clampedBytes))
        currentBytes += clampedBytes
        enqueuedCount &+= 1
        return true
    }

    public func dequeue() -> Element? {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed, !items.isEmpty else { return nil }
        let next = items.removeFirst()
        currentBytes = max(0, currentBytes - next.byteCount)
        dequeuedCount &+= 1
        return next.element
    }

    public func close() {
        lock.lock()
        isClosed = true
        items.removeAll(keepingCapacity: false)
        currentBytes = 0
        lock.unlock()
    }

    public func reopen() {
        lock.lock()
        isClosed = false
        items.removeAll(keepingCapacity: false)
        currentBytes = 0
        lock.unlock()
    }

    public func stats() -> BoundedQueueStats {
        lock.lock()
        defer { lock.unlock() }
        return BoundedQueueStats(
            currentCount: items.count,
            currentBytes: currentBytes,
            enqueuedCount: enqueuedCount,
            dequeuedCount: dequeuedCount,
            droppedCount: droppedCount,
            isClosed: isClosed
        )
    }
}
