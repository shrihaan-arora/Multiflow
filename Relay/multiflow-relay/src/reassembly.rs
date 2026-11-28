use crate::protocol::FrameHeader;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

#[derive(Debug)]
struct BufferedEntry {
    header: FrameHeader,
    payload: Vec<u8>,
    arrived_at: Instant,
}

#[derive(Debug)]
struct FragmentAssembly {
    total_fragments: usize,
    first_arrived_at: Instant,
    total_bytes: usize,
    chunks: HashMap<u8, Vec<u8>>,
}

#[derive(Debug)]
pub struct ReassemblyBuffer {
    max_window_frames: usize,
    max_buffered_bytes: usize,
    reorder_timeout: Duration,
    max_fragment_assemblies: usize,

    pub next_expected_sequence: u64,
    seen_future: HashSet<u64>,
    ordered_buffer: BTreeMap<u64, BufferedEntry>,
    ordered_bytes: usize,
    fragment_assemblies: HashMap<u32, FragmentAssembly>,
    fragment_bytes: usize,
    gap_deadline: Option<Instant>,

    pub total_duplicates_dropped: u64,
    pub total_missing_skipped: u64,
    pub total_out_of_order: u64,
    pub total_memory_drops: u64,
}

impl ReassemblyBuffer {
    pub fn new(
        max_window_frames: usize,
        max_buffered_bytes: usize,
        reorder_timeout_ms: u64,
    ) -> Self {
        Self {
            max_window_frames: max_window_frames.max(16),
            max_buffered_bytes: max_buffered_bytes.max(64 * 1024),
            reorder_timeout: Duration::from_millis(reorder_timeout_ms.max(10)),
            max_fragment_assemblies: 128,
            next_expected_sequence: 1,
            seen_future: HashSet::new(),
            ordered_buffer: BTreeMap::new(),
            ordered_bytes: 0,
            fragment_assemblies: HashMap::new(),
            fragment_bytes: 0,
            gap_deadline: None,
            total_duplicates_dropped: 0,
            total_missing_skipped: 0,
            total_out_of_order: 0,
            total_memory_drops: 0,
        }
    }

    pub fn allocated_bytes(&self) -> usize {
        self.ordered_bytes + self.fragment_bytes
    }

    #[allow(dead_code)]
    pub fn buffered_count(&self) -> usize {
        self.ordered_buffer.len()
    }

    pub fn insert(&mut self, header: FrameHeader, payload: Vec<u8>, now: Instant) -> Vec<Vec<u8>> {
        let seq = header.stream_sequence;
        if seq == 0 {
            self.total_memory_drops += 1;
            return Vec::new();
        }
        if seq < self.next_expected_sequence || self.seen_future.contains(&seq) {
            self.total_duplicates_dropped += 1;
            return Vec::new();
        }

        let prospective_bytes = self.allocated_bytes() + payload.len();
        if seq >= self.next_expected_sequence + self.max_window_frames as u64 || prospective_bytes > self.max_buffered_bytes {
            if self.ordered_buffer.len() >= self.max_window_frames || prospective_bytes > self.max_buffered_bytes {
                self.advance_to_minimum(now);
                if seq >= self.next_expected_sequence + self.max_window_frames as u64 || (self.allocated_bytes() + payload.len()) > self.max_buffered_bytes {
                    self.total_memory_drops += 1;
                    return Vec::new();
                }
            } else {
                self.total_memory_drops += 1;
                return Vec::new();
            }
        }

        if seq > self.next_expected_sequence {
            self.total_out_of_order += 1;
        }
        self.seen_future.insert(seq);
        self.ordered_bytes += payload.len();
        self.ordered_buffer.insert(
            seq,
            BufferedEntry {
                header,
                payload,
                arrived_at: now,
            },
        );

        if let Some(deadline) = self.gap_deadline {
            if now >= deadline && !self.ordered_buffer.contains_key(&self.next_expected_sequence) {
                self.advance_to_minimum(now);
            }
        }

        let emitted = self.drain_contiguous(now);
        self.refresh_deadline(now);
        emitted
    }

    pub fn flush_expired(&mut self, now: Instant) -> Vec<Vec<u8>> {
        self.prune_expired_fragments(now);
        let Some(deadline) = self.gap_deadline else {
            return Vec::new();
        };
        if now < deadline || self.ordered_buffer.is_empty() {
            return Vec::new();
        }
        self.advance_to_minimum(now);
        let emitted = self.drain_contiguous(now);
        self.refresh_deadline(now);
        emitted
    }

    fn drain_contiguous(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut emitted = Vec::new();
        while let Some(entry) = self.ordered_buffer.remove(&self.next_expected_sequence) {
            self.ordered_bytes = self.ordered_bytes.saturating_sub(entry.payload.len());
            self.seen_future.remove(&self.next_expected_sequence);
            self.next_expected_sequence += 1;
            let _hold_delay = now.saturating_duration_since(entry.arrived_at);

            if let Some(full) = self.assemble_fragment(entry.header, entry.payload, now) {
                emitted.push(full);
            }
        }
        self.prune_expired_fragments(now);
        emitted
    }

    fn assemble_fragment(&mut self, header: FrameHeader, payload: Vec<u8>, now: Instant) -> Option<Vec<u8>> {
        let total = header.fragment_count as usize;
        if total <= 1 {
            return Some(payload);
        }
        let msg_id = header.message_id;
        let entry = self.fragment_assemblies.entry(msg_id).or_insert_with(|| FragmentAssembly {
            total_fragments: total,
            first_arrived_at: now,
            total_bytes: 0,
            chunks: HashMap::new(),
        });
        if entry.total_fragments != total {
            let bad = self.fragment_assemblies.remove(&msg_id);
            if let Some(b) = bad {
                self.fragment_bytes = self.fragment_bytes.saturating_sub(b.total_bytes);
            }
            self.total_memory_drops += 1;
            return None;
        }
        if let Some(old) = entry.chunks.insert(header.fragment_index, payload) {
            entry.total_bytes = entry.total_bytes.saturating_sub(old.len());
            self.fragment_bytes = self.fragment_bytes.saturating_sub(old.len());
        }
        if let Some(added) = entry.chunks.get(&header.fragment_index) {
            entry.total_bytes += added.len();
            self.fragment_bytes += added.len();
        }
        if entry.chunks.len() == total {
            let completed = self.fragment_assemblies.remove(&msg_id)?;
            self.fragment_bytes = self.fragment_bytes.saturating_sub(completed.total_bytes);
            let mut full = Vec::with_capacity(completed.total_bytes);
            for i in 0..(total as u8) {
                full.extend_from_slice(completed.chunks.get(&i)?);
            }
            return Some(full);
        }

        while self.fragment_assemblies.len() > self.max_fragment_assemblies || self.allocated_bytes() > self.max_buffered_bytes {
            let oldest = self
                .fragment_assemblies
                .iter()
                .min_by_key(|(_, a)| a.first_arrived_at)
                .map(|(k, _)| *k);
            let Some(k) = oldest else { break };
            if let Some(removed) = self.fragment_assemblies.remove(&k) {
                self.fragment_bytes = self.fragment_bytes.saturating_sub(removed.total_bytes);
            }
        }
        None
    }

    fn prune_expired_fragments(&mut self, now: Instant) {
        let max_age = (self.reorder_timeout * 4).max(Duration::from_secs(2));
        let expired: Vec<u32> = self
            .fragment_assemblies
            .iter()
            .filter_map(|(k, v)| {
                if now.saturating_duration_since(v.first_arrived_at) > max_age {
                    Some(*k)
                } else {
                    None
                }
            })
            .collect();
        for k in expired {
            if let Some(removed) = self.fragment_assemblies.remove(&k) {
                self.fragment_bytes = self.fragment_bytes.saturating_sub(removed.total_bytes);
            }
        }
    }

    fn advance_to_minimum(&mut self, now: Instant) {
        let Some(&min_key) = self.ordered_buffer.keys().next() else {
            return;
        };
        while self.next_expected_sequence < min_key {
            self.seen_future.remove(&self.next_expected_sequence);
            self.total_missing_skipped += 1;
            self.next_expected_sequence += 1;
        }
        self.prune_expired_fragments(now);
    }

    fn refresh_deadline(&mut self, now: Instant) {
        if self.ordered_buffer.is_empty() {
            self.gap_deadline = None;
        } else if self.gap_deadline.is_none() {
            self.gap_deadline = Some(now + self.reorder_timeout);
        }
    }
}
