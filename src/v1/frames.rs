//! Authenticated Tsubasa v1 datagram framing. Reference: PROTOCOL.md §5.
//! Call only after replay and key-phase checks. KEM belongs to the handshake.
#[path = "frames/application.rs"]
mod application;
#[path = "frames/coding.rs"]
mod coding;
#[path = "frames/gf.rs"]
pub mod gf;
#[path = "frames/shape.rs"]
mod shape;

use std::time::{Duration, Instant};

fn read16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}
fn read32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

#[derive(Default)]
pub struct Output {
    pub frames: Vec<Vec<u8>>,
    pub packets: Vec<Vec<u8>>,
}
#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    pub received: u64,
    pub recovered: u64,
    pub repairs_sent: u64,
    pub delivered: u64,
    pub hop_status: Option<[u8; 13]>,
}

#[derive(Clone, Copy, Default)]
struct Report {
    high: u64,
    packets: u64,
    bytes: u64,
    when: u64,
    last: Option<Instant>,
    pending: usize,
    base: Option<(u64, u64)>,
}
impl Report {
    fn note(&mut self, counter: u64, bytes: usize, micros: u64) {
        if counter >= self.high {
            self.high = counter;
            self.when = micros;
        }
        self.packets += 1;
        self.bytes += bytes as u64;
    }
    fn ack(&mut self, path: u8, now: Instant, micros: u64, force: bool) -> Option<Vec<u8>> {
        self.pending += 1;
        if !force
            && self.pending < 16
            && self
                .last
                .is_some_and(|t| now.duration_since(t) < Duration::from_millis(20))
        {
            return None;
        }
        self.pending = 0;
        self.last = Some(now);
        let mut p = vec![10, path];
        for x in [self.high, self.packets, self.bytes, self.when] {
            p.extend_from_slice(&x.to_be_bytes())
        }
        let held = micros.saturating_sub(self.when).min(u32::MAX as u64) as u32;
        p.extend_from_slice(&held.to_be_bytes());
        Some(p)
    }
    fn sample(&mut self) -> (u64, u64) {
        let Some((high, count)) = self.base.replace((self.high, self.packets)) else {
            return (0, 0);
        };
        if self.high >> 56 != high >> 56 {
            return (0, 0);
        }
        let n = self.high - high;
        (n, n.saturating_sub(self.packets - count))
    }
}

pub struct Frames {
    epoch: Instant,
    rtt: Duration,
    seq: u32,
    rx: coding::Decoder,
    tx: coding::Encoder,
    stream: application::Stream,
    shape: shape::Shape,
    probes: shape::Probes,
    reports: [Report; 16],
    stats: Stats,
    feedback: Option<Instant>,
    loss: f64,
}

impl Default for Frames {
    fn default() -> Self {
        let mut tx = coding::Encoder::default();
        tx.desired = 1;
        Self {
            epoch: Instant::now(),
            rtt: Duration::from_millis(100),
            seq: 0,
            rx: Default::default(),
            tx,
            stream: Default::default(),
            shape: Default::default(),
            probes: Default::default(),
            reports: [Report::default(); 16],
            stats: Stats::default(),
            feedback: None,
            loss: 0.0,
        }
    }
}

impl Frames {
    pub fn set_rtt(&mut self, rtt: Duration) {
        self.rtt = rtt.clamp(Duration::from_millis(1), Duration::from_secs(2));
    }
    pub fn set_loss(&mut self, loss: f64) {
        if loss.is_finite() {
            self.tx.loss = loss.clamp(0.0, 1.0)
        }
    }
    pub fn stats(&self) -> Stats {
        self.stats
    }
    fn shape_output(&mut self, frames: &mut Vec<Vec<u8>>) {
        self.shape.apply(frames);
        self.stats.repairs_sent += frames.iter().filter(|p| p.first() == Some(&8)).count() as u64;
    }
    pub fn send(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        if data.len() > 65507 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let now = Instant::now();
        for src in application::split(self.seq, data, self.shape.max_source()) {
            self.tx.push(src, now, &mut out);
        }
        self.seq = self.seq.wrapping_add(1);
        self.shape_output(&mut out);
        out
    }
    fn decode(&mut self, f: &[u8], now: Instant) {
        let mut src = Vec::new();
        match f[0] {
            1 | 2 => self.stream.push(f, now),
            7 if f.len() >= 7 => {
                if let Some(inner) = application::trim(&f[7..]) {
                    self.rx.data(f, inner, now, &mut src)
                }
            }
            8 => self.rx.repair(&f[1..], now, &mut src),
            12 if f.len() >= 9 => {
                let end = 9 + read16(f, 7) as usize;
                let Some(data) = f.get(9..end) else { return };
                if let Some(inner) = application::trim(data) {
                    self.rx.data(f, inner, now, &mut src)
                }
                self.rx.repair(&f[end..], now, &mut src);
            }
            _ => {}
        }
        for p in src {
            self.stream.push(&p, now)
        }
        self.stats.recovered = self.rx.recovered;
    }
    fn control(&mut self, f: &[u8], now: Instant, out: &mut Vec<Vec<u8>>) {
        match f[0] {
            4 if f.len() >= 6 => self.probes.respond(f, now, out),
            5 if f.len() >= 7 => self.probes.observe(f),
            6 if f.len() >= 7 => {
                if let Some(shape) = shape::Shape::parse(f) {
                    self.tx.finish(out);
                    self.shape = shape;
                }
            }
            9 if f.len() >= 6 => {
                self.tx.desired = usize::from(read16(f, 1)).min(8);
                self.set_loss(f64::from(read16(f, 3)) / 65535.0);
                self.rx.peer_nack = f[5] & 1 != 0;
            }
            11 if f.len() >= 14 => self.stats.hop_status = f[1..14].try_into().ok(),
            13 => self.tx.nack(f, out),
            _ => {}
        }
    }
    pub fn receive(&mut self, f: &[u8], path: u8, counter: u64, wire_len: usize) -> Output {
        let mut out = Output::default();
        if f.is_empty() || path >= 16 || f.len() > 65507 {
            return out;
        }
        let now = Instant::now();
        let micros = now.duration_since(self.epoch).as_micros() as u64;
        self.stats.received += 1;
        let report = &mut self.reports[path as usize];
        report.note(counter, wire_len, micros);
        if f[0] != 10
            && let Some(p) = report.ack(path, now, micros, f[0] == 3)
        {
            out.frames.push(p);
        }
        match f[0] {
            1 | 2 | 7 | 8 | 12 => self.decode(f, now),
            _ => self.control(f, now, &mut out.frames),
        }
        self.shape_output(&mut out.frames);
        out.packets = self.drain();
        out
    }
    pub fn drain(&mut self) -> Vec<Vec<u8>> {
        let packets = self.stream.drain(Instant::now(), self.rtt);
        self.stats.delivered += packets.len() as u64;
        packets
    }
    fn feedback(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
        if self
            .feedback
            .is_some_and(|t| now.duration_since(t) < Duration::from_millis(500))
        {
            return;
        }
        let (seen, missing) = self
            .reports
            .iter_mut()
            .map(Report::sample)
            .fold((0u64, 0u64), |(n, m), (s, l)| {
                (n.saturating_add(s), m.saturating_add(l))
            });
        let mut repairs = 1u16;
        if seen >= 8 {
            self.loss = 0.6 * self.loss + 0.4 * missing as f64 / seen as f64;
            repairs = if self.loss < 0.005 {
                0
            } else {
                (self.loss * 12.0).ceil().min(8.0) as u16
            };
        }
        let mut p = vec![9];
        p.extend_from_slice(&repairs.to_be_bytes());
        p.extend_from_slice(&((65535.0 * self.loss) as u16).to_be_bytes());
        p.push(1);
        self.feedback = Some(now);
        out.push(p);
    }
    pub fn tick(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let now = Instant::now();
        self.tx.tick(now, &mut out);
        self.rx.tick(now, self.rtt, &mut out);
        self.probes.tick(now, self.rtt, &mut out);
        self.feedback(now, &mut out);
        self.shape_output(&mut out);
        out
    }
}
