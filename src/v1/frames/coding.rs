use super::{gf, read16, read32};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
const MAX_K: usize = 64;
const MAX_REPAIRS: usize = 16;
const MAX_SYMBOL: usize = 2048;
const GROUP: usize = 8;
const HISTORY: usize = 64;

#[derive(Default)]
struct Sent {
    data: Vec<Vec<u8>>,
    last_try: Option<u8>,
}

#[derive(Default)]
pub(super) struct Encoder {
    counter: u32,
    next_seed: u32,
    group: Sent,
    opened: Option<Instant>,
    history: BTreeMap<u32, Sent>,
    pub loss: f64,
    pub desired: usize,
}

fn make_repairs(id: u32, group: &Sent, count: usize, next_seed: &mut u32) -> Vec<Vec<u8>> {
    (0..count)
        .map(|_| {
            *next_seed = next_seed.wrapping_add(1);
            let bytes = gf::encode(&group.data, *next_seed);
            let mut frame = Vec::with_capacity(13 + bytes.len());
            frame.push(8);
            frame.extend_from_slice(&id.to_be_bytes());
            frame.extend_from_slice(&(group.data.len() as u16).to_be_bytes());
            frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            frame.extend_from_slice(&next_seed.to_be_bytes());
            frame.extend(bytes);
            frame
        })
        .collect()
}

impl Encoder {
    pub fn push(&mut self, src: Vec<u8>, now: Instant, out: &mut Vec<Vec<u8>>) {
        self.opened.get_or_insert(now);
        let mut data = Vec::with_capacity(src.len() + 7);
        data.push(7);
        data.extend_from_slice(&self.counter.to_be_bytes());
        data.extend_from_slice(&(self.group.data.len() as u16).to_be_bytes());
        data.extend_from_slice(&src);
        self.group.data.push(src);
        out.push(data);
        if self.group.data.len() == GROUP {
            self.finish(out);
        }
    }
    pub fn tick(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
        if self
            .opened
            .is_some_and(|t| now.duration_since(t) >= Duration::from_millis(12))
        {
            self.finish(out)
        }
    }
    pub fn finish(&mut self, out: &mut Vec<Vec<u8>>) {
        if self.group.data.is_empty() {
            return;
        }
        let count = self.group.data.len();
        // Begin with one repair per full group, then follow peer feedback.
        let proactive = (count as f64 * self.loss * 1.5).ceil() as usize;
        let repairs = proactive
            .max((count * self.desired).div_ceil(GROUP))
            .min(count);
        let block = std::mem::take(&mut self.group);
        out.extend(make_repairs(
            self.counter,
            &block,
            repairs,
            &mut self.next_seed,
        ));
        self.history.insert(self.counter, block);
        self.opened = None;
        self.counter = self.counter.wrapping_add(1);
        self.history
            .remove(&self.counter.wrapping_sub(HISTORY as u32 + 1));
    }
    pub fn nack(&mut self, f: &[u8], out: &mut Vec<Vec<u8>>) {
        let Some(&count) = f.get(1) else { return };
        let Some(entries) = f.get(2..2 + 7 * count as usize) else {
            return;
        };
        let mut budget = MAX_REPAIRS;
        for item in entries.chunks_exact(7) {
            let id = read32(item, 0);
            let Some(group) = self.history.get_mut(&id) else {
                continue;
            };
            let have = read16(item, 4) as usize;
            if group.last_try.is_some_and(|prev| prev >= item[6]) || have > group.data.len() {
                continue;
            }
            group.last_try = Some(item[6]);
            let count = (group.data.len() - have + 1).min(budget);
            out.extend(make_repairs(id, group, count, &mut self.next_seed));
            budget -= count;
            if budget == 0 {
                break;
            }
        }
    }
}

struct Generation {
    symbols: Vec<Option<Vec<u8>>>,
    repairs: Vec<(u32, Vec<u8>)>,
    k: Option<usize>,
    touched: Instant,
    attempts: u8,
}

impl Generation {
    fn new(now: Instant) -> Self {
        Self {
            symbols: Vec::new(),
            repairs: Vec::new(),
            k: None,
            touched: now,
            attempts: 0,
        }
    }
    fn data(&mut self, index: usize, body: &[u8]) -> bool {
        if index >= self.k.unwrap_or(MAX_K) || body.len() > MAX_SYMBOL - 2 {
            return false;
        }
        if self.symbols.len() <= index {
            self.symbols.resize(index + 1, None)
        }
        if self.symbols[index].is_some() {
            return false;
        }
        self.symbols[index] = Some(body.to_vec());
        true
    }
    fn repair(&mut self, f: &[u8]) -> bool {
        let k = read16(f, 4) as usize;
        let size = read16(f, 6) as usize;
        let seed = read32(f, 8);
        if !(1..=MAX_K).contains(&k) || !(2..=MAX_SYMBOL).contains(&size) || f.len() < 12 + size {
            return false;
        }
        if k < self.symbols.len() || self.k.is_some_and(|n| n != k) {
            return false;
        }
        if self.repairs.len() >= MAX_REPAIRS
            || self
                .repairs
                .iter()
                .any(|(s, v)| *s == seed || v.len() != size)
        {
            return false;
        }
        self.k = Some(k);
        self.symbols.resize(k, None);
        self.repairs.push((seed, f[12..12 + size].to_vec()));
        true
    }
    fn decode(&mut self, src: &mut Vec<Vec<u8>>) -> usize {
        if self.k.is_none() {
            return 0;
        }
        let missing: Vec<_> = self
            .symbols
            .iter()
            .enumerate()
            .filter_map(|(i, x)| x.is_none().then_some(i))
            .collect();
        if missing.is_empty()
            || missing.len() > self.repairs.len()
            || !gf::recover(&mut self.symbols, &self.repairs)
        {
            return 0;
        }
        for i in &missing {
            if let Some(x) = &self.symbols[*i] {
                src.push(x.clone())
            }
        }
        self.repairs.clear();
        missing.len()
    }
}

#[derive(Default)]
pub(super) struct Decoder {
    blocks: BTreeMap<u32, Generation>,
    latest: Option<u32>,
    pub recovered: u64,
    pub peer_nack: bool,
}

impl Decoder {
    fn get(&mut self, id: u32, now: Instant) -> Option<&mut Generation> {
        let latest = self.latest.get_or_insert(id);
        if (id.wrapping_sub(*latest) as i32) > 0 {
            *latest = id;
            self.blocks
                .retain(|&old, _| id.wrapping_sub(old) < HISTORY as u32);
        }
        if latest.wrapping_sub(id) >= HISTORY as u32 {
            return None;
        }
        Some(
            self.blocks
                .entry(id)
                .or_insert_with(|| Generation::new(now)),
        )
    }
    pub fn data(&mut self, f: &[u8], inner: &[u8], now: Instant, src: &mut Vec<Vec<u8>>) {
        let id = read32(f, 1);
        let index = read16(f, 5) as usize;
        let Some(group) = self.get(id, now) else {
            return;
        };
        if group.data(index, inner) {
            src.push(inner.to_vec());
            let n = group.decode(src);
            self.recovered += n as u64;
        }
    }
    pub fn repair(&mut self, f: &[u8], now: Instant, src: &mut Vec<Vec<u8>>) {
        if f.len() < 12 {
            return;
        }
        let Some(group) = self.get(read32(f, 0), now) else {
            return;
        };
        if group.repair(f) {
            let n = group.decode(src);
            self.recovered += n as u64;
        }
    }
    pub fn tick(&mut self, now: Instant, rtt: Duration, out: &mut Vec<Vec<u8>>) {
        if !self.peer_nack {
            return;
        }
        let mut msg = vec![13, 0];
        for (&id, g) in &mut self.blocks {
            let wait = if g.attempts == 0 {
                Duration::from_millis(18)
            } else {
                rtt + Duration::from_millis(15)
            };
            if g.attempts >= 3 || now.duration_since(g.touched) < wait {
                continue;
            }
            let have = g.symbols.iter().flatten().count() + g.repairs.len();
            if g.k.is_none() && !g.symbols.iter().any(Option::is_none) {
                continue;
            }
            if g.symbols.iter().all(Option::is_some) {
                continue;
            }
            g.attempts += 1;
            g.touched = now;
            msg[1] += 1;
            msg.extend_from_slice(&id.to_be_bytes());
            msg.extend_from_slice(&(have.min(g.symbols.len()) as u16).to_be_bytes());
            msg.push(g.attempts);
            if msg[1] == 12 {
                break;
            }
        }
        if msg[1] > 0 {
            out.push(msg)
        }
    }
}
