use super::{read16, read32};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

pub(super) fn split(seq: u32, data: &[u8], max: usize) -> Vec<Vec<u8>> {
    if data.len() + 7 <= max {
        let mut p = Vec::with_capacity(data.len() + 7);
        p.push(1);
        p.extend_from_slice(&(data.len() as u16).to_be_bytes());
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(data);
        return vec![p];
    }
    let chunk = max - 13;
    data.chunks(chunk)
        .enumerate()
        .map(|(i, b)| {
            let mut p = Vec::with_capacity(13 + b.len());
            p.push(2);
            p.extend_from_slice(&(seq as u16).to_be_bytes());
            p.extend_from_slice(&seq.to_be_bytes());
            p.extend_from_slice(&((chunk * i) as u16).to_be_bytes());
            p.extend_from_slice(&(data.len() as u16).to_be_bytes());
            p.extend_from_slice(&(b.len() as u16).to_be_bytes());
            p.extend_from_slice(b);
            p
        })
        .collect()
}

/// Discard authenticated padding before computing repair equations.
pub(super) fn trim(f: &[u8]) -> Option<&[u8]> {
    let n = match f.first()? {
        1 if f.len() >= 7 => 7 + read16(f, 1) as usize,
        2 if f.len() >= 13 => 13 + read16(f, 11) as usize,
        _ => return None,
    };
    f.get(..n)
}

struct Pieces {
    started: Instant,
    buffer: Vec<u8>,
    filled: Vec<bool>,
    remaining: usize,
}
impl Pieces {
    fn new(total: usize, now: Instant) -> Self {
        Self {
            started: now,
            buffer: vec![0; total],
            filled: vec![false; total],
            remaining: total,
        }
    }
    fn append(&mut self, offset: usize, data: &[u8]) -> bool {
        for (i, &x) in data.iter().enumerate() {
            let at = offset + i;
            if !self.filled[at] {
                self.filled[at] = true;
                self.buffer[at] = x;
                self.remaining -= 1;
            } else if self.buffer[at] != x {
                return false;
            }
        }
        true
    }
}

#[derive(Default)]
pub(super) struct Stream {
    fragments: HashMap<(u32, u16), Pieces>,
    ready: HashMap<u32, Vec<u8>>,
    next: u32,
    waiting: Option<Instant>,
}
impl Stream {
    fn join(&mut self, seq: u32, f: &[u8], now: Instant) -> Option<Vec<u8>> {
        let key = (seq, read16(f, 1));
        let total = read16(f, 9) as usize;
        let offset = read16(f, 7) as usize;
        let data = &f[13..];
        if data.is_empty() || offset + data.len() > total || total > 65507 {
            return None;
        }
        self.fragments
            .retain(|_, p| now.duration_since(p.started) < Duration::from_secs(2));
        if self.fragments.len() >= 32 && !self.fragments.contains_key(&key) {
            return None;
        }
        let p = self
            .fragments
            .entry(key)
            .or_insert_with(|| Pieces::new(total, now));
        if p.buffer.len() != total || !p.append(offset, data) {
            self.fragments.remove(&key);
            return None;
        }
        if p.remaining != 0 {
            return None;
        }
        self.fragments.remove(&key).map(|p| p.buffer)
    }
    pub fn push(&mut self, p: &[u8], now: Instant) {
        let Some(f) = trim(p) else { return };
        let seq = read32(f, 3);
        if (seq.wrapping_sub(self.next) as i32) < 0 || self.ready.contains_key(&seq) {
            return;
        }
        let data = if f[0] == 1 {
            f[7..].to_vec()
        } else {
            let Some(data) = self.join(seq, f, now) else {
                return;
            };
            data
        };
        self.ready.insert(seq, data);
    }
    pub fn drain(&mut self, now: Instant, rtt: Duration) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let wait = (rtt + Duration::from_millis(35))
            .clamp(Duration::from_millis(40), Duration::from_millis(300));
        while !self.ready.is_empty() {
            if let Some(p) = self.ready.remove(&self.next) {
                out.push(p);
                self.next = self.next.wrapping_add(1);
                continue;
            }
            let since = *self.waiting.get_or_insert(now);
            if self.ready.len() < 256 && now.duration_since(since) < wait {
                break;
            }
            let Some(&first) = self.ready.keys().min_by_key(|n| n.wrapping_sub(self.next)) else {
                break;
            };
            self.next = first;
        }
        if self.ready.is_empty() {
            self.waiting = None;
        }
        out
    }
}
