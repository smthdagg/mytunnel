//! Per-session UDP path measurements. All lengths include the transport record
//! and authentication tag, excluding IP and UDP headers. Only feed authenticated
//! acknowledgements and per-path delivery reports to this scheduler.
use std::collections::VecDeque;
use std::time::{Duration, Instant};

const MAX_UDP: usize = 1452;
const SMALL: usize = 64;
const STALE: Duration = Duration::from_secs(3);
const RESCAN: Duration = Duration::from_secs(30);
const MAX_IN_FLIGHT: usize = 16;
const MAX_HOLES: usize = 8;
const MIN_RATE: f64 = 128.0 * 1024.0;
const MAX_RATE: f64 = 125_000_000.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Health,
    Grow,
    Verify,
    Sample,
}

struct Probe {
    id: u64,
    sent: Instant,
    bytes: usize,
    purpose: Purpose,
}

// Keep the largest confirmed packet and a shrinking search interval. Test
// interior lengths separately: a successful large packet doesn't prove that
// a frequently used, smaller packet of a different length will arrive.
struct Sizes {
    mtu: usize,
    upper: usize,
    candidate: usize,
    misses: u8,
    verify_misses: u8,
    observed: usize,
    holes: VecDeque<(usize, u8)>,
    scan: Instant,
}

impl Sizes {
    fn new(now: Instant) -> Self {
        Self {
            mtu: 0,
            upper: MAX_UDP,
            candidate: 1200,
            misses: 0,
            verify_misses: 0,
            observed: 0,
            holes: VecDeque::new(),
            scan: now,
        }
    }

    fn next(&mut self, round: u64, now: Instant) -> (usize, Purpose) {
        if now.duration_since(self.scan) >= RESCAN {
            self.upper = MAX_UDP;
            self.candidate = MAX_UDP;
            self.misses = 0;
            self.scan = now;
        }
        if round.is_multiple_of(3) || round == 2 {
            return (SMALL, Purpose::Health);
        }
        if round % 6 == 4 && (SMALL..self.mtu).contains(&self.observed) {
            return (self.observed, Purpose::Sample);
        }
        if self.candidate > self.mtu && round % 6 != 5 {
            return (self.candidate, Purpose::Grow);
        }
        if self.mtu > SMALL {
            (self.mtu, Purpose::Verify)
        } else {
            (SMALL, Purpose::Health)
        }
    }

    fn success(&mut self, size: usize) {
        self.holes.retain(|&(n, _)| n != size);
        if size >= self.mtu {
            self.verify_misses = 0;
        }
        if size > self.mtu {
            self.mtu = size;
            self.upper = self.upper.max(size);
            if size >= self.candidate {
                self.misses = 0;
                self.advance();
            }
        }
    }

    fn advance(&mut self) {
        self.candidate = if self.upper == MAX_UDP {
            MAX_UDP
        } else {
            (self.mtu + self.upper).div_ceil(2)
        };
    }

    fn miss(&mut self, p: &Probe, now: Instant) {
        match p.purpose {
            Purpose::Grow if p.bytes == self.candidate && p.bytes > self.mtu => {
                self.misses += 1;
                if self.misses >= 2 {
                    self.misses = 0;
                    // Try above the starting size before assuming a monotonic limit.
                    if self.candidate == 1200 && self.upper == MAX_UDP {
                        self.candidate = MAX_UDP;
                    } else {
                        self.upper = p.bytes - 1;
                        self.advance();
                    }
                }
            }
            Purpose::Verify if p.bytes == self.mtu => {
                self.verify_misses += 1;
                if self.verify_misses >= 3 {
                    *self = Self::new(now);
                }
            }
            Purpose::Sample if p.bytes < self.mtu => {
                if let Some((_, misses)) = self.holes.iter_mut().find(|(n, _)| *n == p.bytes) {
                    *misses = misses.saturating_add(1);
                } else {
                    if self.holes.len() == MAX_HOLES {
                        self.holes.pop_front();
                    }
                    self.holes.push_back((p.bytes, 1));
                }
            }
            _ => {}
        }
    }

    fn wire_size(&self, n: usize) -> usize {
        if n < self.mtu
            && self
                .holes
                .iter()
                .any(|&(size, misses)| n == size && misses >= 2)
        {
            self.mtu
        } else {
            n
        }
    }
}

struct Pacer {
    next: Instant,
    rate: f64,
    baseline: Duration,
    refreshed: Instant,
    bytes: usize,
    updated: Instant,
}

impl Pacer {
    fn new(now: Instant) -> Self {
        Self {
            next: now,
            rate: 4.0 * 1024.0 * 1024.0,
            baseline: Duration::MAX,
            refreshed: now,
            bytes: 0,
            updated: now,
        }
    }

    // Adapt only when there was actual load. A rate derived solely from tiny
    // probes would penalize an idle path and distort short transfers.
    fn sample(&mut self, now: Instant, rtt: Duration, loss: f64) {
        if now.duration_since(self.refreshed) >= RESCAN {
            self.baseline = rtt;
            self.refreshed = now;
        }
        self.baseline = self.baseline.min(rtt);
        let elapsed = now.duration_since(self.updated);
        if elapsed < Duration::from_millis(250) {
            return;
        }
        let busy = self.bytes as f64 >= self.rate * elapsed.as_secs_f64() * 0.7;
        let excess = rtt.saturating_sub(self.baseline);
        if self.bytes > 0 && (loss > 0.10 || excess > Duration::from_millis(20)) {
            self.rate = (self.rate * 0.8).max(MIN_RATE);
        } else if busy && excess < Duration::from_millis(8) {
            self.rate = (self.rate * 1.15).min(MAX_RATE);
        }
        self.updated = now;
        self.bytes = 0;
    }

    fn charge(&mut self, bytes: usize, now: Instant) {
        self.bytes = self.bytes.saturating_add(bytes);
        let dt = Duration::from_secs_f64(bytes as f64 / self.rate);
        self.next = (self.next.max(now) + dt).min(now + Duration::from_millis(30));
    }

    fn delay(&self, now: Instant) -> Duration {
        let debt = self.next.saturating_duration_since(now);
        if debt < Duration::from_millis(1) {
            Duration::ZERO
        } else {
            debt
        }
    }
}

struct Path {
    last: Option<Instant>,
    rtt: Duration,
    probe_loss: f64,
    delivery: Option<(Instant, f64)>,
    pending: VecDeque<Probe>,
    sizes: Sizes,
    pacer: Pacer,
    round: u64,
    finish: f64,
}

impl Path {
    fn new(now: Instant) -> Self {
        Self {
            last: None,
            rtt: Duration::ZERO,
            probe_loss: 0.0,
            delivery: None,
            pending: VecDeque::new(),
            sizes: Sizes::new(now),
            pacer: Pacer::new(now),
            round: 0,
            finish: 0.0,
        }
    }

    fn live(&self, now: Instant) -> bool {
        self.last.is_some_and(|t| now.duration_since(t) < STALE) && self.sizes.mtu >= 256
    }

    fn loss(&self, now: Instant) -> f64 {
        self.delivery
            .filter(|(when, _)| now.duration_since(*when) < STALE)
            .map_or(self.probe_loss, |(_, loss)| loss)
    }

    fn weight(&self, now: Instant) -> f64 {
        let cost = (self.rtt.as_secs_f64() + 0.005) * (1.0 + 12.0 * self.loss(now)).powi(2);
        1.0 / cost
    }

    fn expire(&mut self, now: Instant) {
        let timeout = (self.rtt * 3).clamp(Duration::from_millis(750), Duration::from_secs(2));
        while self
            .pending
            .front()
            .is_some_and(|p| now.duration_since(p.sent) >= timeout)
        {
            let p = self.pending.pop_front().expect("front checked");
            if p.purpose == Purpose::Health {
                self.probe_loss = self.probe_loss * 0.875 + 0.125;
            }
            self.sizes.miss(&p, now);
        }
    }

    fn ack(&mut self, id: u64, now: Instant) {
        self.expire(now);
        let Some(index) = self.pending.iter().position(|p| p.id == id) else {
            return;
        };
        let p = self.pending.remove(index).expect("position checked");
        let sample = now.duration_since(p.sent);
        self.rtt = if self.last.is_none() {
            sample
        } else {
            (self.rtt * 7 + sample) / 8
        };
        self.last = Some(now);
        if p.purpose == Purpose::Health {
            self.probe_loss *= 0.875;
        }
        self.sizes.success(p.bytes);
        self.pacer.sample(now, sample, self.loss(now));
    }
}

/// Independent state for one authenticated link. Path IDs are zero-based.
pub struct Paths {
    paths: Vec<Path>,
    serial: u64,
    floor: f64,
    pacing: bool,
}

impl Paths {
    pub fn new(count: usize) -> Self {
        let now = Instant::now();
        Self {
            paths: (0..count).map(|_| Path::new(now)).collect(),
            serial: 0,
            floor: 0.0,
            pacing: false,
        }
    }

    pub fn count(&self) -> usize {
        self.paths.len()
    }

    pub fn set_pacing(&mut self, enabled: bool) {
        self.pacing = enabled;
    }

    /// Send exactly this many UDP payload bytes, including the probe and tag.
    /// The authenticated reply need only echo the returned ID on the same path.
    pub fn probe(&mut self, i: usize) -> (u64, usize) {
        self.probe_at(i, Instant::now())
    }

    fn probe_at(&mut self, i: usize, now: Instant) -> (u64, usize) {
        let path = &mut self.paths[i];
        path.expire(now);
        if path
            .last
            .is_some_and(|last| now.duration_since(last) >= STALE)
        {
            *path = Path::new(now);
        }
        path.round = path.round.wrapping_add(1);
        self.serial = self.serial.wrapping_add(1);
        let (bytes, purpose) = path.sizes.next(path.round, now);
        if path.pending.len() == MAX_IN_FLIGHT {
            path.pending.pop_front();
        }
        path.pending.push_back(Probe {
            id: self.serial,
            sent: now,
            bytes,
            purpose,
        });
        (self.serial, bytes)
    }

    pub fn ack(&mut self, i: usize, id: u64) {
        if let Some(p) = self.paths.get_mut(i) {
            p.ack(id, Instant::now());
        }
    }

    /// Delivery reports count transmitted shards before recovery. Weight short
    /// batches less so a single gap does not immediately dominate a busy link.
    pub fn record_loss(&mut self, i: usize, sent: u64, lost: u64) {
        if sent == 0 || lost > sent {
            return;
        }
        if let Some(p) = self.paths.get_mut(i) {
            let now = Instant::now();
            let alpha = 1.0 - 0.98_f64.powf(sent.min(128) as f64);
            let ratio = lost as f64 / sent as f64;
            p.delivery = Some((now, p.loss(now) * (1.0 - alpha) + ratio * alpha));
        }
    }

    /// Weighted fair queuing in bytes. A path unused during an outage starts at
    /// the current virtual clock, so it can't accumulate a large catch-up burst.
    pub fn pick(&mut self, wire_len: usize, avoid: Option<usize>) -> Option<usize> {
        self.pick_at(wire_len, avoid, Instant::now())
    }

    fn pick_at(&mut self, len: usize, avoid: Option<usize>, now: Instant) -> Option<usize> {
        let mut floor = f64::INFINITY;
        let (i, finish, _, _) = self
            .paths
            .iter()
            .enumerate()
            .filter(|(_, p)| p.live(now) && len <= p.sizes.mtu && len > 0)
            .map(|(i, p)| {
                let start = p.finish.max(self.floor);
                floor = floor.min(start);
                let bytes = p.sizes.wire_size(len);
                let finish = start + bytes as f64 / p.weight(now);
                let wait = if self.pacing {
                    p.pacer.delay(now)
                } else {
                    Duration::ZERO
                };
                (i, finish, wait, avoid == Some(i))
            })
            .min_by(|a, b| a.3.cmp(&b.3).then(a.2.cmp(&b.2)).then(a.1.total_cmp(&b.1)))?;
        let p = &mut self.paths[i];
        self.floor = floor;
        p.finish = finish;
        p.sizes.observed = len;
        if self.pacing {
            p.pacer.charge(p.sizes.wire_size(len), now);
        }
        Some(i)
    }

    /// Pad a repeatedly failing exact length to the largest confirmed size.
    /// The transport must authenticate the original length before removing padding.
    pub fn wire_size(&self, i: usize, len: usize) -> usize {
        self.paths[i].sizes.wire_size(len)
    }

    /// Query after pick. Sleeps are batched into millisecond-scale reservations.
    pub fn delay(&self, i: usize) -> Duration {
        if self.pacing {
            self.paths[i].pacer.delay(Instant::now())
        } else {
            Duration::ZERO
        }
    }

    /// Maximum confirmed UDP payload on at least one live path. Zero means TCP only.
    pub fn mtu(&self) -> usize {
        let now = Instant::now();
        self.paths
            .iter()
            .filter(|p| p.live(now))
            .map(|p| p.sizes.mtu)
            .max()
            .unwrap_or(0)
    }

    pub fn loss(&self) -> f64 {
        let now = Instant::now();
        let (sum, weight) =
            self.paths
                .iter()
                .filter(|p| p.live(now))
                .fold((0.0, 0.0), |(s, w), p| {
                    let share = p.weight(now);
                    (s + share * p.loss(now), w + share)
                });
        if weight > 0.0 { sum / weight } else { 0.0 }
    }

    /// Slowest live path for bounded cross-path reorder and repair timers.
    pub fn rtt(&self) -> Duration {
        let now = Instant::now();
        self.paths
            .iter()
            .filter(|p| p.live(now))
            .map(|p| p.rtt)
            .max()
            .unwrap_or(Duration::from_millis(100))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TICK: Duration = Duration::from_millis(250);

    fn sample(paths: &mut Paths, now: Instant, accept: impl Fn(usize) -> bool) {
        let (id, size) = paths.probe_at(0, now);
        if accept(size) {
            paths.paths[0].ack(id, now + Duration::from_millis(10));
        }
    }

    #[test]
    fn validate_before_using_udp_and_remove_dead_paths() {
        let mut paths = Paths::new(2);
        let now = Instant::now();
        assert_eq!(paths.mtu(), 0);
        assert_eq!(paths.pick_at(300, None, now), None);
        let (id, _) = paths.probe_at(0, now);
        paths.paths[1].ack(id, now + TICK);
        assert_eq!(paths.pick_at(300, None, now + TICK), None);
        paths.paths[0].ack(id, now + TICK);
        paths.paths[0].ack(id, now + TICK * 2);
        assert_eq!(paths.paths[0].rtt, TICK);
        assert_eq!(paths.pick_at(300, Some(0), now + TICK), Some(0));
        assert_eq!(paths.pick_at(300, None, now + TICK + STALE), None);
        assert_eq!(paths.pick_at(1500, None, now + TICK), None);
    }

    #[test]
    fn share_equal_paths_and_diversify_repairs() {
        let mut paths = Paths::new(4);
        let now = Instant::now();
        for i in 0..4 {
            let (id, _) = paths.probe_at(i, now);
            paths.paths[i].ack(id, now + TICK);
        }
        let mut counts = [0; 4];
        for _ in 0..100 {
            counts[paths.pick_at(1000, None, now + TICK).unwrap()] += 1;
        }
        assert_eq!(counts, [25; 4]);
        assert_ne!(paths.pick_at(1000, Some(0), now + TICK), Some(0));
    }

    #[test]
    fn favor_better_rtt_without_starving_slower_routes() {
        let mut paths = Paths::new(2);
        let now = Instant::now();
        for i in 0..2 {
            let (id, _) = paths.probe_at(i, now);
            paths.paths[i].ack(id, now + Duration::from_millis([15, 35][i]));
        }
        let fast = (0..300)
            .filter(|_| paths.pick_at(700, None, now + TICK) == Some(0))
            .count();
        assert!((199..=201).contains(&fast), "{fast}");
    }

    #[test]
    fn feedback_changes_routing_and_expires() {
        let mut paths = Paths::new(2);
        for i in 0..2 {
            let (id, _) = paths.probe(i);
            paths.ack(i, id);
        }
        paths.record_loss(0, 100, 25);
        let now = Instant::now();
        let estimate = paths.paths[0].loss(now);
        assert!((0.2..0.25).contains(&estimate));
        paths.record_loss(0, 10, 11);
        paths.record_loss(0, 0, 0);
        assert_eq!(paths.paths[0].loss(now), estimate);
        let fast = (0..120)
            .filter(|_| paths.pick_at(700, None, now) == Some(1))
            .count();
        assert!(fast > 100);
        assert_eq!(paths.paths[0].loss(now + STALE), 0.0);
    }

    #[test]
    fn failed_size_search_does_not_inflate_delivery_loss() {
        for ceiling in [900, 1232, 1356, 1452] {
            let mut paths = Paths::new(1);
            let now = Instant::now();
            for round in 0..120 {
                sample(&mut paths, now + TICK * round, |n| n <= ceiling);
            }
            let path = &paths.paths[0];
            assert_eq!(path.sizes.mtu, ceiling);
            assert_eq!(path.probe_loss, 0.0);
        }
    }

    #[test]
    fn reconfirm_mtu_after_route_changes() {
        let mut paths = Paths::new(1);
        let now = Instant::now();
        for round in 0..12 {
            sample(&mut paths, now + TICK * round, |_| true);
        }
        assert_eq!(paths.paths[0].sizes.mtu, MAX_UDP);
        for round in 12..160 {
            sample(&mut paths, now + TICK * round, |n| n <= 1200);
        }
        assert_eq!(paths.paths[0].sizes.mtu, 1200);
        for round in 160..300 {
            sample(&mut paths, now + TICK * round, |_| true);
        }
        assert_eq!(paths.paths[0].sizes.mtu, MAX_UDP);
    }

    #[test]
    fn interior_hole_is_padded_until_successfully_retested() {
        let mut paths = Paths::new(1);
        let now = Instant::now();
        for round in 0..24 {
            let time = now + TICK * round;
            sample(&mut paths, time, |n| n != 1100);
            paths.pick_at(1100, None, time + Duration::from_millis(20));
        }
        assert_eq!(paths.wire_size(0, 1100), MAX_UDP);
        assert_eq!(paths.wire_size(0, 1110), 1110);
        for round in 24..32 {
            sample(&mut paths, now + TICK * round, |_| true);
        }
        assert_eq!(paths.wire_size(0, 1100), 1100);
    }

    #[test]
    fn pacing_is_batched_and_responds_to_queue_growth() {
        let mut paths = Paths::new(1);
        let now = Instant::now();
        sample(&mut paths, now, |_| true);
        paths.set_pacing(true);
        let next = now + TICK;
        for _ in 0..3 {
            paths.pick_at(1200, None, next);
            assert_eq!(paths.paths[0].pacer.delay(next), Duration::ZERO);
        }
        paths.pick_at(1200, None, next);
        let pace = &mut paths.paths[0].pacer;
        assert!(pace.delay(next) >= Duration::from_millis(1));
        let old_rate = pace.rate;
        pace.sample(next, Duration::from_millis(60), 0.0);
        assert!(pace.rate < old_rate);
        paths.set_pacing(false);
        assert_eq!(paths.delay(0), Duration::ZERO);
    }
}
