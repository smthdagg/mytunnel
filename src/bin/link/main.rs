// A single-peer link with two UDP paths and a mutually authenticated TLS control stream.
use anyhow::{Context, Result, ensure};
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::mpsc,
};
mod crypto;
use mytunnel::{MAX, Mode, fec};
mod order;
mod tls;
struct Path {
    socket: UdpSocket,
    addr: Option<SocketAddr>,
    last: Option<Instant>,
    pending: Option<Instant>,
    loss: f64,
    rtt: f64,
    round: u64,
}
impl Path {
    fn healthy(&self) -> bool {
        self.last
            .is_some_and(|t| t.elapsed() < Duration::from_secs(3))
    }
    fn score(&self) -> f64 {
        self.loss * 1000.0 + self.rtt
    }
    async fn send(&self, tx: &mut crypto::Channel, data: &[u8]) -> Result<()> {
        if let Some(dst) = self.addr {
            self.socket.send_to(&tx.seal(data), dst).await?;
        }
        Ok(())
    }
    async fn probe(&mut self, tx: &mut crypto::Channel) -> Result<()> {
        if self.pending.is_some() {
            self.loss = self.loss * 0.8 + 0.2
        }
        self.round += 1;
        self.pending = Some(Instant::now());
        self.send(tx, &[&[1u8][..], &self.round.to_be_bytes()].concat())
            .await
    }
    fn ack(&mut self, id: &[u8]) {
        if id != self.round.to_be_bytes() {
            return;
        }
        if let Some(t) = self.pending.take() {
            self.last = Some(Instant::now());
            self.rtt = 0.75 * self.rtt + 250.0 * t.elapsed().as_secs_f64();
            self.loss *= 0.8;
        }
    }
}
async fn path(server: bool, addr: SocketAddr) -> Result<Path> {
    let socket = UdpSocket::bind(if server {
        addr
    } else if addr.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    })
    .await?;
    Ok(Path {
        socket,
        addr: (!server).then_some(addr),
        last: None,
        pending: None,
        loss: 0.0,
        rtt: 0.0,
        round: 0,
    })
}
struct Link {
    paths: [Path; 2],
    tx: crypto::Channel,
    rx: crypto::Channel,
    codec: fec::Codec,
    mode: Mode,
    order: order::Order,
    seq: u64,
    server: bool,
}
impl Link {
    async fn receive(&mut self, i: usize, src: SocketAddr, packet: &[u8]) -> Result<()> {
        let Some(p) = self.rx.open(packet) else {
            return Ok(());
        };
        let path = &mut self.paths[i];
        if self.server {
            path.addr = Some(src)
        }
        match p.split_first() {
            Some((1, id)) if id.len() == 8 => {
                path.send(&mut self.tx, &[&[2][..], id].concat()).await?
            }
            Some((2, id)) => path.ack(id),
            Some((3, frame)) => {
                for payload in self.codec.process(frame, self.mode, self.server) {
                    self.order.push(payload)
                }
            }
            _ => {}
        }
        Ok(())
    }
    async fn send(
        &mut self,
        w: &mut (impl tokio::io::AsyncWrite + Unpin),
        data: &[u8],
    ) -> Result<()> {
        let packet = [&self.seq.to_be_bytes()[..], data].concat();
        self.seq += 1;
        let best = (0..2)
            .filter(|&i| self.paths[i].healthy())
            .min_by(|&a, &b| self.paths[a].score().total_cmp(&self.paths[b].score()));
        let Some(i) = best.filter(|_| data.len() <= 1350) else {
            w.write_u16(packet.len() as u16).await?;
            w.write_all(&packet).await?;
            w.flush().await?;
            return Ok(());
        };
        for (index, p) in self
            .codec
            .process(&packet, self.mode, !self.server)
            .into_iter()
            .enumerate()
        {
            if index > 0 && self.paths[i].loss < 0.02 {
                continue;
            }
            let j = if index > 0 && self.paths[1 - i].healthy() {
                1 - i
            } else {
                i
            };
            self.paths[j]
                .send(&mut self.tx, &[&[3u8][..], &p].concat())
                .await?;
        }
        Ok(())
    }
}
async fn reader(mut r: impl tokio::io::AsyncRead + Unpin, tx: mpsc::Sender<Vec<u8>>) -> Result<()> {
    loop {
        let n = r.read_u16().await? as usize;
        ensure!((9..=MAX + 8).contains(&n));
        let mut b = vec![0; n];
        r.read_exact(&mut b).await?;
        tx.send(b).await?;
    }
}
async fn run(
    mut link: Link,
    tls: tls::Secure,
    app: UdpSocket,
    mut peer: Option<SocketAddr>,
) -> Result<()> {
    let (r, mut w) = tokio::io::split(tls);
    let (tx, mut rx) = mpsc::channel(32);
    let read = reader(r, tx);
    tokio::pin!(read);
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    let mut flush = tokio::time::interval(Duration::from_millis(10));
    let (mut a, mut b, mut buf) = ([0; MAX], [0; MAX], [0; MAX + 1]);
    loop {
        tokio::select! {
        result=&mut read=>return result,
        Some(p)=rx.recv()=>link.order.push(p),
        _=tick.tick()=>for path in &mut link.paths{path.probe(&mut link.tx).await?},
        _=flush.tick()=>{},
        result=link.paths[0].socket.recv_from(&mut a)=>{let(n,src)=result?;link.receive(0,src,&a[..n]).await?;},
        result=link.paths[1].socket.recv_from(&mut b)=>{let(n,src)=result?;link.receive(1,src,&b[..n]).await?;},
        result=app.recv_from(&mut buf)=>{
        let (n,src)=result?;
        if n==0||n>MAX||peer.is_some_and(|p|p!=src){continue}
        peer=Some(src);link.send(&mut w,&buf[..n]).await?;
        }
        }
        while let Some(p) = link.order.pop() {
            if let Some(dst) = peer {
                app.send_to(&p, dst).await?;
            }
        }
    }
}
#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    ensure!(
        args.len() == 8,
        "link client|server APP_ADDR LINK_ADDR CA CERT KEY SERVER_NAME"
    );
    let server = match args[1].as_str() {
        "server" => true,
        "client" => false,
        _ => anyhow::bail!("invalid role"),
    };
    let app: SocketAddr = args[2].parse()?;
    let addr: SocketAddr = args[3].parse()?;
    ensure!(app.ip().is_loopback() && app.port() > 0 && addr.port() > 0);
    let second = SocketAddr::new(
        addr.ip(),
        addr.port().checked_add(1).context("invalid port")?,
    );
    let paths = [path(server, addr).await?, path(server, second).await?];
    let socket = UdpSocket::bind(if server {
        SocketAddr::new(app.ip(), 0)
    } else {
        app
    })
    .await?;
    let (tls, keys) = tls::handshake(server, addr, &args[4..]).await?;
    let (a, b) = keys.split_at(32);
    let (tx, rx) = if server { (b, a) } else { (a, b) };
    let link = Link {
        paths,
        tx: crypto::Channel::new(tx),
        rx: crypto::Channel::new(rx),
        mode: if server { Mode::Server } else { Mode::Client },
        codec: Default::default(),
        order: Default::default(),
        seq: 0,
        server,
    };
    run(link, tls, socket, server.then_some(app)).await
}
