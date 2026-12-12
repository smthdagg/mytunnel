use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
#[derive(Default)]
pub struct Order {
    next: u64,
    queue: BTreeMap<u64, (Instant, Vec<u8>)>,
}
impl Order {
    pub fn push(&mut self, p: Vec<u8>) {
        if p.len() < 9 {
            return;
        }
        let id = u64::from_be_bytes(p[..8].try_into().unwrap());
        if id >= self.next {
            self.queue
                .entry(id)
                .or_insert_with(|| (Instant::now(), p[8..].to_vec()));
        }
    }
    pub fn pop(&mut self) -> Option<Vec<u8>> {
        let (&id, (t, _)) = self.queue.first_key_value()?;
        if id != self.next && self.queue.len() < 512 && t.elapsed() < Duration::from_millis(150) {
            return None;
        }
        self.next = id.saturating_add(1);
        self.queue.pop_first().map(|(_, (_, p))| p)
    }
}
#[test]
fn order() {
    let mut q = Order::default();
    let frame = |i: u64| [&i.to_be_bytes()[..], b"x"].concat();
    q.push(frame(1));
    assert!(q.pop().is_none());
    q.push(frame(0));
    assert!(q.pop().is_some());
    assert!(q.pop().is_some());
    q.push(frame(0));
    assert!(q.pop().is_none())
}
