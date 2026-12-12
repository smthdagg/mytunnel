use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::Aead};
pub struct Channel {
    cipher: ChaCha20Poly1305,
    counter: u64,
    seen: u128,
}
fn nonce(seq: u64) -> [u8; 12] {
    let mut n = [0; 12];
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}
impl Channel {
    pub fn new(key: &[u8]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            counter: 0,
            seen: 0,
        }
    }
    pub fn seal(&mut self, p: &[u8]) -> Vec<u8> {
        self.counter = self.counter.checked_add(1).expect("session exhausted");
        let ciphertext = self
            .cipher
            .encrypt(&nonce(self.counter).into(), p)
            .expect("bounded record");
        [&self.counter.to_be_bytes()[..], &ciphertext].concat()
    }
    pub fn open(&mut self, p: &[u8]) -> Option<Vec<u8>> {
        let seq = u64::from_be_bytes(p.get(..8)?.try_into().ok()?);
        let age = self.counter.saturating_sub(seq);
        if age >= 128 || self.seen & (1 << age) != 0 && seq <= self.counter {
            return None;
        }
        let plain = self.cipher.decrypt(&nonce(seq).into(), &p[8..]).ok()?;
        if seq > self.counter {
            self.seen <<= (seq - self.counter).min(127);
            if seq - self.counter >= 128 {
                self.seen = 0;
            }
            self.counter = seq;
        }
        self.seen |= 1 << age;
        Some(plain)
    }
}
#[test]
fn replay() {
    let mut a = Channel::new(&[1; 32]);
    let mut b = Channel::new(&[1; 32]);
    let x = a.seal(b"x");
    let y = a.seal(b"y");
    let mut bad = x.clone();
    bad[1] ^= 1;
    assert!(b.open(&bad).is_none());
    assert!(b.open(&y).is_some());
    assert!(b.open(&x).is_some());
    assert!(b.open(&y).is_none());
}
