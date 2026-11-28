/// RFC 6479-style 2048-bit sliding bitmap anti-replay window.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    words: Vec<u64>,
    highest_sequence: u64,
    pub rejected_count: u64,
}

impl ReplayWindow {
    pub fn new(window_bits: usize) -> Self {
        let clamped_words = (window_bits.max(64) + 63) / 64;
        Self {
            words: vec![0u64; clamped_words],
            highest_sequence: 0,
            rejected_count: 0,
        }
    }

    pub fn capacity_bits(&self) -> u64 {
        (self.words.len() * 64) as u64
    }

    pub fn check_and_mark(&mut self, seq: u64) -> bool {
        if seq == 0 {
            self.rejected_count += 1;
            return false;
        }
        let cap = self.capacity_bits();
        if self.highest_sequence == 0 {
            self.highest_sequence = seq;
            self.set_bit((seq % cap) as usize);
            return true;
        }
        if seq > self.highest_sequence {
            let shift = seq - self.highest_sequence;
            if shift >= cap {
                self.words.fill(0);
            } else {
                for step in 1..=shift {
                    let clear_seq = self.highest_sequence + step;
                    self.clear_bit((clear_seq % cap) as usize);
                }
            }
            self.highest_sequence = seq;
            self.set_bit((seq % cap) as usize);
            return true;
        }

        let delta = self.highest_sequence - seq;
        if delta >= cap {
            self.rejected_count += 1;
            return false;
        }
        let idx = (seq % cap) as usize;
        if self.test_bit(idx) {
            self.rejected_count += 1;
            return false;
        }
        self.set_bit(idx);
        true
    }

    fn test_bit(&self, idx: usize) -> bool {
        (self.words[idx / 64] & (1u64 << (idx % 64))) != 0
    }

    fn set_bit(&mut self, idx: usize) {
        self.words[idx / 64] |= 1u64 << (idx % 64);
    }

    fn clear_bit(&mut self, idx: usize) {
        self.words[idx / 64] &= !(1u64 << (idx % 64));
    }
}
