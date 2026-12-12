// A single-peer link with two UDP paths and a mutually authenticated TLS control stream.
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::mpsc,
};
mod crypto;
use mytunnel::{MAX, paths::Paths, recovery::Recovery};
mod order;
mod tls;
struct Path {
    socket: UdpSocket,
    addr: Option<SocketAddr>,
}
impl Path {
    async fn send(&self, tx: &mut crypto::Channel, data: &[u8]) -> Result<()> {
        if let Some(dst) = self.addr {
            self.socket.send_to(&tx.seal(data), dst).await?;
        }
        Ok(())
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
    })
}
struct Link {
    paths: [Path; 2],
    tx: crypto::Channel,
    rx: crypto::Channel,
    codec: Recovery,
    scheduler: Paths,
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
            Some((1, id)) if id.len() >= 8 => {
                path.send(&mut self.tx, &[&[2][..], &id[..8]].concat())
                    .await?
            }
            Some((2, id)) if id.len() == 8 => {
                self.scheduler.ack(i, u64::from_be_bytes(id.try_into()?))
            }
            Some((4, b)) if b.len() >= 2 => {
                let len = u16::from_be_bytes([b[0], b[1]]) as usize;
                if let Some(frame) = b.get(2..2 + len) {
                    let out = self.codec.receive(frame);
                    for payload in out.packets {
                        self.order.push(payload)
                    }
                    self.emit(out.frames).await?;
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
        if self.scheduler.mtu() < packet.len() + 39 {
            w.write_u16(packet.len() as u16).await?;
            w.write_all(&packet).await?;
            w.flush().await?;
            return Ok(());
        }
        let frames = self.codec.push(&packet, self.scheduler.loss());
        self.emit(frames).await
    }
    async fn emit(&mut self, frames: Vec<Vec<u8>>) -> Result<()> {
        let mut last = None;
        for frame in frames {
            let size = frame.len() + 27;
            let avoid = if Recovery::is_repair(&frame) {
                last
            } else {
                None
            };
            let Some(i) = self.scheduler.pick(size, avoid) else {
                continue;
            };
            let mut msg = vec![4];
            msg.extend_from_slice(&(frame.len() as u16).to_be_bytes());
            msg.extend(frame);
            msg.resize(self.scheduler.wire_size(i, size) - 24, 0);
            let delay = self.scheduler.delay(i);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await
            }
            self.paths[i].send(&mut self.tx, &msg).await?;
            last = Some(i);
        }
        Ok(())
    }
    async fn probe(&mut self) -> Result<()> {
        for (i, path) in self.paths.iter().enumerate() {
            let (id, len) = self.scheduler.probe(i);
            let mut msg = vec![1];
            msg.extend(id.to_be_bytes());
            msg.resize(len - 24, 0);
            path.send(&mut self.tx, &msg).await?;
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
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut flush = tokio::time::interval(Duration::from_millis(5));
    let (mut a, mut b, mut buf) = ([0; MAX], [0; MAX], [0; MAX + 1]);
    loop {
        tokio::select! {
        result=&mut read=>return result,
        Some(p)=rx.recv()=>link.order.push(p),
        _=tick.tick()=>link.probe().await?,
        _=flush.tick()=>{let frames=link.codec.tick();link.emit(frames).await?;},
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
        {
            let local = std::env::var("MYTUNNEL_APP_BIND")
                .unwrap_or_else(|_| SocketAddr::new(app.ip(), 0).to_string())
                .parse::<SocketAddr>()?;
            ensure!(local.ip().is_loopback());
            local
        }
    } else {
        app
    })
    .await?;
    let (tls, keys) = tls::handshake(server, addr, &args[4..]).await?;
    let (a, b) = keys.split_at(32);
    let (tx, rx) = if server { (b, a) } else { (a, b) };
    let mut link = Link {
        paths,
        tx: crypto::Channel::new(tx),
        rx: crypto::Channel::new(rx),
        codec: Default::default(),
        scheduler: Paths::new(2),
        order: Default::default(),
        seq: 0,
        server,
    };
    link.scheduler
        .set_pacing(std::env::var("MYTUNNEL_PACING").as_deref() == Ok("1"));
    run(link, tls, socket, server.then_some(app)).await
}
