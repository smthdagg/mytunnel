use super::{read16, read32};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

const OVERHEAD: usize = 28;
const MAX_SIZE: u16 = 1452;
const INTERVAL: Duration = Duration::from_secs(45);

#[derive(Clone, Copy)]
pub(super) struct Shape {
    low: u16,
    high: u16,
    largest: u16,
}
impl Default for Shape {
    fn default() -> Self {
        Self {
            low: 0,
            high: 0,
            largest: 1232,
        }
    }
}
impl Shape {
    pub fn parse(frame: &[u8]) -> Option<Self> {
        let low = read16(frame, 1);
        let high = read16(frame, 3);
        let mtu = read16(frame, 5);
        let largest = if mtu == 0 { 1232 } else { mtu.min(MAX_SIZE) };
        if low > high || largest < 128 || (high != 0 && low == 0) {
            return None;
        }
        if high >= largest && low < 128 {
            return None;
        }
        Some(Self { low, high, largest })
    }
    pub fn max_source(&self) -> usize {
        let limit = if self.high >= self.largest {
            self.low - 1
        } else {
            self.largest
        };
        // FECREPAIR header, length prefix and authenticated outer packet.
        limit as usize - OVERHEAD - 13 - 2
    }
    pub fn apply(&self, frames: &mut Vec<Vec<u8>>) {
        frames.retain_mut(|p| {
            if p.first() == Some(&5) {
                return true;
            }
            let size = (p.len() + OVERHEAD) as u16;
            if size > self.largest {
                return false;
            }
            if (self.low..=self.high).contains(&size) {
                if self.high >= self.largest {
                    return false;
                }
                p.resize(self.high as usize + 1 - OVERHEAD, 0);
            }
            true
        });
    }
    fn config(&self) -> Vec<u8> {
        let mut p = vec![6];
        for n in [self.low, self.high, self.largest] {
            p.extend_from_slice(&n.to_be_bytes())
        }
        p
    }
}

#[derive(Default)]
pub(super) struct Probes {
    id: u32,
    start: Option<Instant>,
    budget: Option<(Instant, usize)>,
    sent: BTreeSet<u16>,
    seen: BTreeSet<u16>,
    pending: Vec<u16>,
    rounds: u8,
}
impl Probes {
    pub fn respond(&mut self, f: &[u8], now: Instant, out: &mut Vec<Vec<u8>>) {
        let Some(entries) = f.get(6..6 + 3 * f[5] as usize) else {
            return;
        };
        let budget = self.budget.get_or_insert((now, 128));
        if now.duration_since(budget.0) >= Duration::from_secs(1) {
            *budget = (now, 128)
        }
        for pair in entries.chunks_exact(3) {
            let size = read16(pair, 0);
            if !(35..=1500).contains(&size) {
                continue;
            }
            for _ in 0..pair[2] {
                if budget.1 == 0 {
                    return;
                }
                let mut reply = vec![5];
                reply.extend_from_slice(&f[1..5]);
                reply.extend_from_slice(&size.to_be_bytes());
                reply.resize(size as usize - OVERHEAD, 0);
                out.push(reply);
                budget.1 -= 1;
            }
        }
    }
    pub fn observe(&mut self, f: &[u8]) {
        let size = read16(f, 5);
        if read32(f, 1) == self.id
            && self.sent.contains(&size)
            && size as usize == f.len() + OVERHEAD
        {
            self.seen.insert(size);
        }
    }
    fn request(&mut self, now: Instant) -> Vec<u8> {
        self.start = Some(now);
        self.rounds += 1;
        self.id = self.id.wrapping_add(1);
        let mut p = vec![4];
        p.extend_from_slice(&self.id.to_be_bytes());
        p.push(self.pending.len() as u8);
        for &size in &self.pending {
            p.extend_from_slice(&size.to_be_bytes());
            p.push(3);
            self.sent.insert(size);
        }
        p
    }
    fn start(&mut self, now: Instant) -> Vec<u8> {
        self.seen.clear();
        self.sent.clear();
        self.rounds = 0;
        self.pending = (128..MAX_SIZE)
            .step_by(64)
            .chain([1232, MAX_SIZE])
            .collect();
        self.request(now)
    }
    // Ask for the midpoint of each success/failure transition until adjacent
    // byte sizes have been tested. Repeat missing sizes first to reduce noise.
    fn refine(&mut self) -> Vec<u16> {
        if self.rounds == 1 {
            return self.sent.difference(&self.seen).copied().collect();
        }
        let sizes: Vec<_> = self.sent.iter().copied().collect();
        sizes
            .windows(2)
            .filter_map(|pair| {
                let (a, b) = (pair[0], pair[1]);
                (b > a + 1 && self.seen.contains(&a) != self.seen.contains(&b))
                    .then_some(a + (b - a) / 2)
            })
            .take(24)
            .collect()
    }
    fn result(&self) -> Option<Shape> {
        let largest = *self.seen.last()?;
        let mut holes = self
            .sent
            .difference(&self.seen)
            .copied()
            .filter(|size| *size < largest);
        let low = holes.next().unwrap_or(0);
        let high = holes.last().unwrap_or(low);
        Some(Shape { low, high, largest })
    }
    pub fn tick(&mut self, now: Instant, rtt: Duration, out: &mut Vec<Vec<u8>>) {
        let Some(t) = self.start else {
            out.push(self.start(now));
            return;
        };
        let elapsed = now.duration_since(t);
        if elapsed > INTERVAL {
            out.push(self.start(now));
            return;
        }
        if self.pending.is_empty() || elapsed < (rtt * 2).max(Duration::from_millis(400)) {
            return;
        }
        self.pending = self.refine();
        if self.rounds <= 8 && !self.pending.is_empty() {
            out.push(self.request(now));
            return;
        }
        self.pending.clear();
        if let Some(result) = self.result() {
            out.push(result.config())
        }
    }
}
