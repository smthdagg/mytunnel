use super::*;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::{collections::HashMap, time::Instant};
use tokio::{net::UdpSocket, sync::mpsc};
type Parts = HashMap<(u32, u16, String), (Instant, Vec<Option<Bytes>>)>;
fn parse(mut b: Bytes, parts: &mut Parts) -> Option<(u32, String, Bytes)> {
    if b.len() < 9 {
        return None;
    }
    let sid = b.get_u32();
    let pid = b.get_u16();
    let idx = b.get_u8() as usize;
    let count = b.get_u8() as usize;
    if idx >= count {
        return None;
    }
    let n = 1 << (b[0] >> 6);
    if b.len() < n {
        return None;
    }
    let len = b.get_uint(n) & ((1u64 << (8 * n - 2)) - 1);
    if len > 320 || len > b.len() as u64 {
        return None;
    }
    let addr = String::from_utf8(b.split_to(len as usize).to_vec()).ok()?;
    if count == 1 {
        return Some((sid, addr, b));
    }
    let key = (sid, pid, addr.clone());
    parts.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(5));
    if parts.len() >= 32 && !parts.contains_key(&key) {
        return None;
    }
    let (_, p) = parts
        .entry(key.clone())
        .or_insert_with(|| (Instant::now(), vec![None; count]));
    if p.len() != count {
        return None;
    }
    p[idx] = Some(b);
    if p.iter().any(Option::is_none) {
        return None;
    }
    let payload = parts
        .remove(&key)?
        .1
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .concat();
    (payload.len() <= 65507).then(|| (sid, addr, payload.into()))
}
fn frames(sid: u32, pid: u16, addr: &str, data: &[u8], max: usize) -> Vec<Bytes> {
    let Some(size) = max.checked_sub(10 + addr.len()).filter(|s| *s > 0) else {
        return vec![];
    };
    let count = data.len().div_ceil(size);
    if count > 255 {
        return vec![];
    }
    data.chunks(size)
        .enumerate()
        .map(|(i, d)| {
            let mut b = BytesMut::new();
            b.put_u32(sid);
            b.put_u16(pid);
            b.put_u8(i as u8);
            b.put_u8(count as u8);
            if addr.len() < 64 {
                b.put_u8(addr.len() as u8);
            } else {
                b.put_u16(0x4000 | addr.len() as u16);
            }
            b.extend_from_slice(addr.as_bytes());
            b.extend_from_slice(d);
            b.freeze()
        })
        .collect()
}
async fn session(
    c: Connection,
    sid: u32,
    addr: String,
    mut rx: mpsc::Receiver<Bytes>,
) -> Result<()> {
    eprintln!("received udp");
    let dst = timeout(LIMIT, resolve(&addr)).await??;
    let sock = UdpSocket::bind(if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
    sock.connect(dst).await?;
    let mut buf = vec![0; 65536];
    let mut pid = 0u16;
    loop {
        tokio::select! {
        p=rx.recv()=>if let Some(d)=p{sock.send(&d).await?;}else{return Ok(())},
        n=sock.recv(&mut buf)=>{
        eprintln!("sending udp");
        pid=pid.wrapping_add(1);
        for b in frames(sid,pid,&dst.to_string(),&buf[..n?],c.max_datagram_size().context("datagrams disabled")?){c.send_datagram(b)?;}
        },
        _=tokio::time::sleep(Duration::from_secs(60))=>return Ok(())
        }
    }
}
pub async fn run(c: Connection) -> Result<()> {
    let mut parts = Parts::new();
    let mut flows: HashMap<(u32, String), mpsc::Sender<Bytes>> = HashMap::new();
    let mut jobs = tokio::task::JoinSet::new();
    loop {
        let b = tokio::select! {b=c.read_datagram()=>b?,Some(_)=jobs.join_next()=>{flows.retain(|_,tx|!tx.is_closed());continue}};
        eprintln!("udp header {:?}", &b[..b.len().min(9)]);
        let Some((sid, addr, payload)) = parse(b, &mut parts) else {
            continue;
        };
        let k = (sid, addr.clone());
        if !flows.contains_key(&k) && flows.len() < 32 {
            let (tx, rx) = mpsc::channel(8);
            flows.insert(k.clone(), tx);
            jobs.spawn(session(c.clone(), sid, addr, rx));
        }
        if let Some(tx) = flows.get(&k) {
            let _ = tx.try_send(payload);
        }
    }
}
#[test]
fn fragmented() {
    let mut parts = Parts::new();
    let original = vec![42; 4096];
    let mut packets = frames(1, 2, "8.8.8.8:53", &original, 1200);
    packets.reverse();
    let got: Vec<_> = packets
        .into_iter()
        .filter_map(|p| parse(p, &mut parts))
        .collect();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].2.as_ref(), original);
    for n in 0..12 {
        assert!(parse(vec![255; n].into(), &mut parts).is_none())
    }
}
