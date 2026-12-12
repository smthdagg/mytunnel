// Experimental 2+1 XOR groups, for encrypted UDP payloads on trusted links only.
use super::Mode;
use std::collections::BTreeMap;
#[derive(Default)]
pub struct Codec {
    seq: u64,
    first: Vec<u8>,
    groups: BTreeMap<u64, [Option<Vec<u8>>; 3]>,
}
fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    (0..a.len().max(b.len()))
        .map(|i| a.get(i).unwrap_or(&0) ^ b.get(i).unwrap_or(&0))
        .collect()
}
impl Codec {
    pub fn process(&mut self, data: &[u8], mode: Mode, out: bool) -> Vec<Vec<u8>> {
        match (mode, out) {
            (Mode::Raw, _) => vec![data.to_vec()],
            (Mode::Client, true) | (Mode::Server, false) => self.encode(data),
            _ => self.decode(data),
        }
    }
    fn encode(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        if data.len() > super::MAX - 11 {
            return vec![];
        }
        let group = (self.seq / 2).to_be_bytes();
        let index = (self.seq % 2) as u8;
        self.seq = self.seq.wrapping_add(1);
        let block = [&(data.len() as u16).to_be_bytes()[..], data].concat();
        let frame = [&group[..], &[index], &block].concat();
        if index == 0 {
            self.first = block;
            return vec![frame];
        }
        vec![
            frame,
            [&group[..], &[2], &xor(&self.first, &block)].concat(),
        ]
    }
    fn decode(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        if data.len() < 11 || data[8] > 2 {
            return vec![];
        }
        let id = u64::from_be_bytes(data[..8].try_into().unwrap());
        if self
            .groups
            .last_key_value()
            .is_some_and(|(&last, _)| last.saturating_sub(id) >= 64)
        {
            return vec![];
        }
        self.groups.retain(|&k, _| id.saturating_sub(k) < 64);
        let slots = self.groups.entry(id).or_default();
        let index = data[8] as usize;
        if slots[index].is_some() {
            return vec![];
        }
        slots[index] = Some(data[9..].to_vec());
        let mut result = vec![];
        for i in 0..2 {
            if slots[i].is_none() {
                let (Some(other), Some(parity)) = (&slots[1 - i], &slots[2]) else {
                    continue;
                };
                slots[i] = Some(xor(other, parity));
            } else if i != index {
                continue;
            }
            let b = slots[i].as_ref().unwrap();
            let len = u16::from_be_bytes([b[0], b[1]]) as usize;
            if let Some(p) = b.get(2..2 + len) {
                result.push(p.to_vec())
            }
        }
        result
    }
}
#[test]
fn loss_and_reordering() {
    for lost in 0..3 {
        let mut enc = Codec::default();
        let frames = [enc.encode(b"one"), enc.encode(b"longer")].concat();
        let mut dec = Codec::default();
        let mut got = vec![];
        for i in [2, 1, 0, 2, 1, 0] {
            if i != lost {
                got.extend(dec.decode(&frames[i]))
            }
        }
        got.sort();
        assert_eq!(got, vec![b"longer".to_vec(), b"one".to_vec()]);
    }
}

#[test]
fn malformed_and_stale_frames() {
    let mut dec = Codec::default();
    for n in 0..20 {
        assert!(dec.decode(&vec![255; n]).is_empty());
    }
    let mut enc = Codec::default();
    let old = enc.encode(b"test");
    for _ in 0..200 {
        for p in enc.encode(b"x") {
            dec.decode(&p);
        }
    }
    assert!(dec.groups.len() <= 64);
    assert!(dec.decode(&old[0]).is_empty());
}
