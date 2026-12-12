//! Systematic Cauchy erasure coding for authenticated MyTunnel records.
//! Data is delivered immediately. Each repair is an independent linear
//! combination of the length-prefixed data in one bounded, timed group.
//! The transport is responsible for authentication and application ordering.

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const K: usize = 8;
const MAX_PAYLOAD: usize = 4096;
const HISTORY: u64 = 128;
const FLUSH: Duration = Duration::from_millis(8);
const GRACE: Duration = Duration::from_millis(6);
const RETRY: Duration = Duration::from_millis(32);
const MAX_ROUNDS: u8 = 4;
const END: u8 = 254;
const REQUEST: u8 = 255;
const LAST_ROW: u8 = K as u8 + 4 + MAX_ROUNDS * K as u8 - 1;

// Each product row is contiguous, keeping the active table small even when
// the machine's L1 cache cannot hold the entire multiplication table.
fn products(factor: u8) -> &'static [u8; 256] {
    static TABLE: OnceLock<Vec<[u8; 256]>> = OnceLock::new();
    &TABLE.get_or_init(|| {
        let mut table = vec![[0; 256]; 256];
        for (a, row) in table.iter_mut().enumerate() {
            for (b, value) in row.iter_mut().enumerate() {
                let mut x = a as u8;
                for bit in 0..8 {
                    if b & (1 << bit) != 0 {
                        *value ^= x;
                    }
                    // GF(256) reduced by x^8+x^4+x^3+x^2+1.
                    x = (x << 1) ^ if x & 128 == 0 { 0 } else { 0x1d };
                }
            }
        }
        table
    })[factor as usize]
}

fn inverse(a: u8) -> u8 {
    static INVERSE: OnceLock<[u8; 256]> = OnceLock::new();
    INVERSE.get_or_init(|| {
        std::array::from_fn(|i| products(i as u8).iter().position(|&v| v == 1).unwrap_or(0) as u8)
    })[a as usize]
}

// Cauchy matrix scaled by nonzero column factors so the first repair is XOR.
fn coefficient(row: u8, col: usize) -> u8 {
    if row == K as u8 {
        return 1;
    }
    products(inverse(row ^ col as u8))[K ^ col]
}

fn add_scaled(dst: &mut [u8], src: &[u8], factor: u8) {
    if factor == 0 {
        return;
    }
    if factor == 1 {
        for (d, s) in dst.iter_mut().zip(src) {
            *d ^= s;
        }
    } else {
        let mul = products(factor);
        for (d, &s) in dst.iter_mut().zip(src) {
            *d ^= mul[s as usize];
        }
    }
}

// Reduce a small square matrix while applying identical operations to shards.
fn eliminate(matrix: &mut [[u8; K]], rhs: &mut [Vec<u8>]) -> Option<()> {
    for i in 0..matrix.len() {
        let pivot = (i..matrix.len()).find(|&j| matrix[j][i] != 0)?;
        matrix.swap(i, pivot);
        rhs.swap(i, pivot);
        let scale = matrix[i][i];
        if scale != 1 {
            let mul = products(inverse(scale));
            for b in matrix[i].iter_mut().chain(rhs[i].iter_mut()) {
                *b = mul[*b as usize];
            }
        }
        let row = matrix[i];
        let (above, rest) = rhs.split_at_mut(i);
        let (base, below) = rest.split_first_mut()?;
        let indices = (0..i).chain(i + 1..matrix.len());
        for (j, bytes) in indices.zip(above.iter_mut().chain(below)) {
            let factor = matrix[j][i];
            add_scaled(&mut matrix[j], &row, factor);
            add_scaled(bytes, base, factor);
        }
    }
    Some(())
}

fn profile(loss: f64) -> (usize, usize) {
    if loss >= 0.20 {
        (4, 4)
    } else if loss >= 0.12 {
        (6, 3)
    } else if loss >= 0.06 {
        (8, 2)
    } else if loss >= 0.001 {
        (8, 1)
    } else {
        (8, 0)
    }
}

// Group id, previous/current widths (zero current means still open), row.
// Carrying the previous width lets a receiver request even a wholly lost group.
fn header(id: u64, prev: usize, width: usize, row: u8) -> Vec<u8> {
    let mut frame = Vec::with_capacity(10);
    frame.extend_from_slice(&id.to_be_bytes());
    frame.push(((prev << 4) | width) as u8);
    frame.push(row);
    frame
}

fn payload(block: &[u8]) -> Option<&[u8]> {
    let len = u16::from_be_bytes(block.get(..2)?.try_into().ok()?) as usize;
    if !(1..=MAX_PAYLOAD).contains(&len) {
        return None;
    }
    block.get(2..2 + len)
}

#[derive(Default)]
struct Tx {
    previous: usize,
    blocks: Vec<Vec<u8>>,
    opened: Option<Instant>,
    target: usize,
    redundancy: usize,
    next_row: u8,
    rounds: u8,
}
impl Tx {
    fn repairs(&mut self, id: u64, n: usize) -> Vec<Vec<u8>> {
        let width = self.blocks.len();
        let len = self.blocks.iter().map(Vec::len).max().unwrap_or(0);
        let mut frames = Vec::with_capacity(n);
        for _ in 0..n {
            let row = self.next_row;
            self.next_row += 1;
            let mut frame = header(id, self.previous, width, row);
            frame.resize(10 + len, 0);
            for (col, b) in self.blocks.iter().enumerate() {
                add_scaled(&mut frame[10..], b, coefficient(row, col));
            }
            frames.push(frame);
        }
        frames
    }
}

#[derive(Default)]
struct Rx {
    width: usize,
    blocks: [Option<Vec<u8>>; K],
    rows: Vec<(u8, Vec<u8>)>,
    request_at: Option<Instant>,
    rounds: u8,
    done: bool,
}
impl Rx {
    fn close(&mut self, width: usize, now: Instant) -> bool {
        if self.done
            || width == 0
            || width > K
            || (self.width != 0 && self.width != width)
            || self.blocks[width..].iter().any(Option::is_some)
        {
            return false;
        }
        self.width = width;
        self.request_at.get_or_insert(now + GRACE);
        if self.missing() == 0 {
            self.complete();
        }
        true
    }

    fn missing(&self) -> usize {
        self.blocks[..self.width]
            .iter()
            .filter(|b| b.is_none())
            .count()
    }

    fn complete(&mut self) {
        self.done = true;
        self.request_at = None;
        self.rows.clear();
        self.blocks = Default::default();
    }

    fn reconstruct(&self) -> Option<Vec<Vec<u8>>> {
        let missing: Vec<_> = (0..self.width)
            .filter(|&i| self.blocks[i].is_none())
            .collect();
        let mut matrix = vec![[0; K]; missing.len()];
        let mut rhs = Vec::with_capacity(missing.len());
        for (equation, (row, values)) in matrix.iter_mut().zip(&self.rows) {
            for (col, &index) in missing.iter().enumerate() {
                equation[col] = coefficient(*row, index);
            }
            let mut residual = values.clone();
            for (i, block) in self.blocks.iter().enumerate() {
                if let Some(b) = block {
                    if b.len() > residual.len() {
                        return None;
                    }
                    add_scaled(&mut residual, b, coefficient(*row, i));
                }
            }
            rhs.push(residual);
        }
        eliminate(&mut matrix, &mut rhs)?;
        rhs.iter().map(|b| payload(b).map(<[u8]>::to_vec)).collect()
    }

    fn ingest(&mut self, row: u8, b: &[u8], out: &mut Output) -> usize {
        if self.done {
            return 0;
        }
        if (row as usize) < K {
            let i = row as usize;
            if (self.width > 0 && i >= self.width) || self.blocks[i].is_some() {
                return 0;
            }
            let Some(data) = payload(b) else { return 0 };
            self.blocks[i] = Some(b.to_vec());
            out.packets.push(data.to_vec());
        } else if row != END {
            if self.rows.len() >= K
                || self
                    .rows
                    .iter()
                    .any(|(r, v)| *r == row || v.len() != b.len())
            {
                return 0;
            }
            self.rows.push((row, b.to_vec()));
        }
        let missing = self.missing();
        if self.width == 0 || missing > self.rows.len() {
            return 0;
        }
        if missing > 0 {
            let Some(repaired) = self.reconstruct() else {
                return 0;
            };
            out.packets.extend(repaired);
        }
        self.complete();
        missing
    }
}

/// Payloads for the local application and records to send back to the peer.
#[derive(Default)]
pub struct Output {
    pub packets: Vec<Vec<u8>>,
    pub frames: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub data_sent: u64,
    pub repairs_sent: u64,
    pub recovered: u64,
    pub requests_sent: u64,
}

/// One instance per authenticated, bidirectional transport session.
#[derive(Default)]
pub struct Recovery {
    id: u64,
    group: Tx,
    sent: BTreeMap<u64, Tx>,
    // A small probe can survive while data packets are lost. A request is
    // direct evidence of a deficit in this direction, even on a quiet path.
    demand_floor: f64,
    highest: u64,
    received: BTreeMap<u64, Rx>,
    stats: Stats,
}
impl Recovery {
    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn is_repair(frame: &[u8]) -> bool {
        frame
            .get(9)
            .is_some_and(|&row| (K as u8..=LAST_ROW).contains(&row))
    }

    /// Emit the systematic packet first; parity, if any, follows at group end.
    pub fn push(&mut self, packet: &[u8], loss: f64) -> Vec<Vec<u8>> {
        self.push_at(packet, loss, Instant::now())
    }

    pub fn push_at(&mut self, packet: &[u8], loss: f64, now: Instant) -> Vec<Vec<u8>> {
        if !(1..=MAX_PAYLOAD).contains(&packet.len()) {
            return vec![];
        }
        let g = &mut self.group;
        if g.blocks.is_empty() {
            (g.target, g.redundancy) = profile(loss.max(self.demand_floor));
            self.demand_floor *= 0.9;
            if self.demand_floor < 0.001 {
                self.demand_floor = 0.0;
            }
            g.opened = Some(now);
            g.next_row = K as u8;
        }
        let i = g.blocks.len();
        let width = if i + 1 == g.target { g.target } else { 0 };
        let mut frame = header(self.id, g.previous, width, i as u8);
        frame.reserve(packet.len() + 2);
        frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        frame.extend_from_slice(packet);
        g.blocks.push(frame[10..].to_vec());
        self.stats.data_sent += 1;
        let mut frames = vec![frame];
        if width > 0 {
            frames.extend(self.flush());
        }
        frames
    }

    /// Seal a partial group. An END marker carries no parity.
    pub fn flush(&mut self) -> Vec<Vec<u8>> {
        let mut g = std::mem::take(&mut self.group);
        let width = g.blocks.len();
        if width == 0 {
            self.group = g;
            return vec![];
        }
        let count = (g.redundancy * width).div_ceil(g.target);
        let mut out = g.repairs(self.id, count);
        self.stats.repairs_sent += out.len() as u64;
        if count == 0 && width < g.target {
            out.push(header(self.id, g.previous, width, END));
        }
        self.group.previous = width;
        self.sent.insert(self.id, g);
        self.id += 1;
        if self.sent.len() > HISTORY as usize {
            self.sent.pop_first();
        }
        out
    }

    fn respond(&mut self, id: u64, need: usize) -> Vec<Vec<u8>> {
        let Some(g) = self.sent.get_mut(&id) else {
            return vec![];
        };
        if need == 0 || need > g.blocks.len() || g.rounds >= MAX_ROUNDS {
            return vec![];
        }
        if g.rounds == 0 {
            let sent = g.blocks.len() + (g.next_row - K as u8) as usize;
            let missing = sent - g.blocks.len() + need;
            // Eight successful pseudo-samples limit sensitivity to one
            // isolated request from a sparse or reordered group.
            self.demand_floor = self.demand_floor.max(missing as f64 / (sent + K) as f64);
        }
        g.rounds += 1;
        let frames = g.repairs(id, need);
        self.stats.repairs_sent += frames.len() as u64;
        frames
    }

    pub fn receive(&mut self, frame: &[u8]) -> Output {
        self.receive_at(frame, Instant::now())
    }

    pub fn receive_at(&mut self, frame: &[u8], now: Instant) -> Output {
        let mut out = Output::default();
        if !(10..=MAX_PAYLOAD + 12).contains(&frame.len()) {
            return out;
        }
        let id = u64::from_be_bytes(frame[..8].try_into().unwrap());
        let prev = (frame[8] >> 4) as usize;
        let width = (frame[8] & 15) as usize;
        let row = frame[9];
        let b = &frame[10..];
        if row == REQUEST && b.is_empty() && prev == 0 {
            out.frames = self.respond(id, width);
            return out;
        }
        if !valid(row, width, prev, b) || self.highest.saturating_sub(id) >= HISTORY {
            return out;
        }
        self.highest = self.highest.max(id);
        let oldest = self.highest.saturating_sub(HISTORY - 1);
        while self
            .received
            .first_key_value()
            .is_some_and(|(&k, _)| k < oldest)
        {
            self.received.pop_first();
        }
        if prev > 0 && id > oldest {
            self.received.entry(id - 1).or_default().close(prev, now);
        }
        let group = self.received.entry(id).or_default();
        if width != 0 && !group.close(width, now) {
            return out;
        }
        self.stats.recovered += group.ingest(row, b, &mut out) as u64;
        out
    }

    /// Poll every few milliseconds to flush sparse traffic and request repairs.
    pub fn tick(&mut self) -> Vec<Vec<u8>> {
        self.tick_at(Instant::now())
    }

    pub fn tick_at(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut frames = if self
            .group
            .opened
            .is_some_and(|start| now.saturating_duration_since(start) >= FLUSH)
        {
            self.flush()
        } else {
            vec![]
        };
        for (&id, g) in &mut self.received {
            if !g.request_at.is_some_and(|at| at <= now) || g.rounds >= MAX_ROUNDS {
                continue;
            }
            let need = g.missing().saturating_sub(g.rows.len());
            if need > 0 {
                frames.push(header(id, 0, need, REQUEST));
                g.rounds += 1;
                self.stats.requests_sent += 1;
            }
            g.request_at = Some(now + RETRY);
        }
        frames
    }
}

fn valid(row: u8, width: usize, prev: usize, b: &[u8]) -> bool {
    if width > K || prev > K {
        return false;
    }
    match row {
        r if (r as usize) < K => {
            (width == 0 || width == r as usize + 1)
                && payload(b).is_some_and(|p| p.len() + 2 == b.len())
        }
        END => width > 0 && b.is_empty(),
        r if r <= LAST_ROW => width > 0 && b.len() >= 3,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packets(n: usize) -> Vec<Vec<u8>> {
        (1..=n).map(|i| vec![i as u8; 1 + i * 32]).collect()
    }

    fn encode(tx: &mut Recovery, loss: f64, n: usize) -> Vec<Vec<u8>> {
        packets(n).iter().flat_map(|p| tx.push(p, loss)).collect()
    }

    #[test]
    fn every_recoverable_erasure_pattern_and_lengths() {
        for (k, r, loss) in [
            (8, 0, 0.0),
            (8, 1, 0.01),
            (8, 2, 0.09),
            (6, 3, 0.15),
            (4, 4, 0.25),
        ] {
            let mut tx = Recovery::default();
            let frames = encode(&mut tx, loss, k);
            assert_eq!(frames.len(), k + r);
            assert_eq!(tx.stats().repairs_sent, r as u64);
            assert!(frames[k..].iter().all(|x| Recovery::is_repair(x)));
            for mask in 0u32..1 << (k + r) {
                if mask.count_ones() != r as u32 {
                    continue;
                }
                let mut rx = Recovery::default();
                let mut got = Vec::new();
                for (i, f) in frames.iter().enumerate().rev() {
                    if mask & (1 << i) == 0 {
                        got.extend(rx.receive(f).packets);
                        assert!(rx.receive(f).packets.is_empty());
                    }
                }
                got.sort();
                assert_eq!(got, packets(k), "k={k} r={r} loss mask={mask:b}");
                assert_eq!(
                    rx.stats().recovered,
                    (mask & ((1 << k) - 1)).count_ones() as u64
                );
            }
        }
    }

    #[test]
    fn partial_group_flush_and_idle_repair() {
        let mut tx = Recovery::default();
        let mut rx = Recovery::default();
        let start = Instant::now();
        let frames = tx.push_at(&[42; MAX_PAYLOAD], 0.05, start);
        assert_eq!(frames[0].len(), MAX_PAYLOAD + 12);
        assert!(
            tx.tick_at(start + FLUSH - Duration::from_millis(1))
                .is_empty()
        );
        let repairs = tx.tick_at(start + FLUSH);
        assert_eq!(repairs.len(), 1);
        assert_eq!(rx.receive(&repairs[0]).packets, vec![vec![42; MAX_PAYLOAD]]);
        assert!(rx.receive(&frames[0]).packets.is_empty());
        assert!(tx.tick_at(start + FLUSH * 2).is_empty());
        assert!(tx.push(&[], 1.0).is_empty());
        assert!(tx.push(&[0; MAX_PAYLOAD + 1], 1.0).is_empty());
    }

    #[test]
    fn fresh_repairs_after_lost_parity_and_lost_response() {
        let mut tx = Recovery::default();
        let mut rx = Recovery::default();
        let start = Instant::now();
        let frames = encode(&mut tx, 0.05, 8);
        let mut delivered = Vec::new();
        for f in &frames[3..8] {
            delivered.extend(rx.receive_at(f, start).packets);
        }
        assert!(rx.tick_at(start).is_empty());
        let request = rx.tick_at(start + GRACE);
        assert_eq!(request.len(), 1);
        let first = tx.receive(&request[0]).frames;
        assert_eq!(first.len(), 3);
        delivered.extend(rx.receive(&first[0]).packets);
        let retry = rx.tick_at(start + GRACE + RETRY);
        assert_eq!(retry.len(), 1);
        let second = tx.receive(&retry[0]).frames;
        assert_eq!(second.len(), 2);
        for f in second {
            assert!(!first.contains(&f));
            delivered.extend(rx.receive(&f).packets);
        }
        delivered.sort();
        assert_eq!(delivered, packets(8));
        for _ in 2..MAX_ROUNDS {
            assert!(!tx.receive(&retry[0]).frames.is_empty());
        }
        assert!(tx.receive(&retry[0]).frames.is_empty());
        assert_eq!(rx.stats().requests_sent, 2);
        assert_eq!(rx.stats().recovered, 3);
    }

    #[test]
    fn wholly_missing_group_identified_by_next_record() {
        let mut tx = Recovery::default();
        let mut rx = Recovery::default();
        encode(&mut tx, 0.0, 8);
        let next = tx.push(b"next", 0.0);
        let now = Instant::now();
        assert_eq!(rx.receive_at(&next[0], now).packets, vec![b"next"]);
        let requests = rx.tick_at(now + GRACE);
        assert_eq!(requests.len(), 1);
        let repaired: Vec<_> = tx
            .receive(&requests[0])
            .frames
            .iter()
            .flat_map(|f| rx.receive(f).packets)
            .collect();
        assert_eq!(repaired, packets(8));
    }

    #[test]
    fn request_updates_sender_even_when_probes_report_no_loss() {
        let mut tx = Recovery::default();
        assert_eq!(encode(&mut tx, 0.0, 8).len(), 8);
        tx.receive(&header(0, 0, 1, REQUEST));
        assert_eq!(encode(&mut tx, 0.0, 8).len(), 10);
        for _ in 0..48 {
            encode(&mut tx, 0.0, 8);
        }
        assert_eq!(encode(&mut tx, 0.0, 8).len(), 8);
    }

    #[test]
    fn bounded_state_and_rejected_malformed_records() {
        let mut tx = Recovery::default();
        let mut rx = Recovery::default();
        let first = encode(&mut tx, 0., 8);
        for _ in 0..HISTORY + 1 {
            for f in encode(&mut tx, 0., 8) {
                rx.receive(&f);
            }
        }
        assert_eq!(tx.sent.len(), HISTORY as usize);
        assert_eq!(rx.received.len(), HISTORY as usize);
        assert!(tx.receive(&header(0, 0, 1, REQUEST)).frames.is_empty());
        assert!(rx.receive(&first[0]).packets.is_empty());
        for n in 0..=MAX_PAYLOAD + 13 {
            let mut invalid = vec![255; n];
            if n > 10 {
                invalid[9] = 0;
            }
            let out = rx.receive(&invalid);
            assert!(out.frames.is_empty() && out.packets.is_empty());
        }
        assert_eq!(rx.highest, HISTORY + 1);
    }
}
