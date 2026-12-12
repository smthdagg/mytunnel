//! UDP adapter for the Tsubasa v1 framing and hybrid handshake.
use anyhow::{Result, ensure};
use mytunnel::v1::{
    crypto::{Acceptor, Initiator, Secret, Session},
    frames::Frames,
};
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, time::timeout};

async fn handshake(
    socket: &UdpSocket,
    remote: SocketAddr,
    server: bool,
    key: &Secret,
    accept: &mut Acceptor,
) -> Result<(Session, SocketAddr)> {
    let mut buf = [0; 4096];
    if server {
        loop {
            let (n, src) = socket.recv_from(&mut buf).await?;
            if n == 128
                && let Ok((s, reply)) = accept.accept(key, &buf[..n], true)
            {
                socket.send_to(&reply, src).await?;
                return Ok((s, src));
            }
        }
    }
    loop {
        let (init, request) = Initiator::begin(key, true)?;
        socket.send_to(&request, remote).await?;
        if let Ok(Ok((n, src))) =
            timeout(Duration::from_millis(800), socket.recv_from(&mut buf)).await
            && src == remote
            && let Ok(mut s) = init.finish(&buf[..n])
        {
            for p in s.exchange(None)? {
                socket.send_to(&p, src).await?;
            }
            return Ok((s, src));
        }
    }
}

struct Tunnel<'a> {
    socket: &'a UdpSocket,
    app: &'a UdpSocket,
    session: Session,
    frames: Frames,
    peer: Option<SocketAddr>,
    routes: [Option<SocketAddr>; 16],
    server: bool,
    next: usize,
}
impl Tunnel<'_> {
    async fn send(&mut self, frames: Vec<Vec<u8>>, path: Option<usize>) -> Result<()> {
        for f in frames {
            let i = path.unwrap_or_else(|| {
                self.next = (self.next + 1) % 16;
                (0..16)
                    .map(|j| (j + self.next) % 16)
                    .find(|&j| self.routes[j].is_some())
                    .unwrap_or(0)
            });
            if let Some(dst) = self.routes[i] {
                self.socket
                    .send_to(&self.session.seal(i as u8, &f)?, dst)
                    .await?;
            }
        }
        Ok(())
    }
    async fn deliver(&self, packets: Vec<Vec<u8>>) -> Result<()> {
        if let Some(peer) = self.peer {
            for p in packets {
                self.app.send_to(&p, peer).await?;
            }
        }
        Ok(())
    }
    async fn input(&mut self, b: &[u8], src: SocketAddr) -> Result<bool> {
        let Ok((path, f)) = self.session.open(b) else {
            return Ok(false);
        };
        let i = path as usize;
        if i >= 16 {
            return Ok(false);
        }
        self.routes[i] = Some(src);
        if f.first() == Some(&14) {
            for p in self.session.exchange(Some(&f))? {
                self.socket.send_to(&p, src).await?;
            }
        } else if self.session.ready() {
            let counter = u64::from_be_bytes(b[4..12].try_into()?);
            let output = self.frames.receive(&f, path, counter, b.len());
            self.send(output.frames, Some(i)).await?;
            self.deliver(output.packets).await?;
        }
        Ok(true)
    }
    async fn run(&mut self) -> Result<()> {
        let mut net = [0; 65536];
        let mut local = [0; 65536];
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        let mut last = Instant::now();
        let mut retry = last;
        let mut keep = last;
        loop {
            tokio::select! {
            packet=self.socket.recv_from(&mut net)=>{
            let (n,src)=packet?;
            if self.input(&net[..n],src).await?{last=Instant::now();}
            },
            packet=self.app.recv_from(&mut local),if self.session.ready()=>{
            let(n,src)=packet?;
            if self.peer.is_none_or(|p|p==src)&&n>0{
            self.peer=Some(src);
            let frames=self.frames.send(&local[..n]);self.send(frames,None).await?;
            }
            },
            _=tick.tick()=>{
            if last.elapsed()>Duration::from_secs(if self.session.ready(){45}else{6}){return Ok(())}
            if self.session.ready(){
            let mut frames=self.frames.tick();
            if keep.elapsed()>Duration::from_secs(5){frames.push(vec![3]);keep=Instant::now();}
            self.send(frames,None).await?;
            let packets=self.frames.drain();self.deliver(packets).await?;
            }else if !self.server&&retry.elapsed()>Duration::from_millis(300){
            for p in self.session.exchange(None)?{self.socket.send_to(&p,self.routes[0].unwrap()).await?;}
            retry=Instant::now();
            }
            }
            }
        }
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let a: Vec<_> = std::env::args().collect();
    ensure!(
        a.len() == 5,
        "v1 client|server APP_ADDR WIRE_ADDR PASSWORD_FILE"
    );
    let server = match a[1].as_str() {
        "client" => false,
        "server" => true,
        _ => anyhow::bail!("unknown role"),
    };
    let local: SocketAddr = a[2].parse()?;
    let remote: SocketAddr = a[3].parse()?;
    ensure!(local.ip().is_loopback() && local.port() > 0 && remote.port() > 0);
    let password = std::fs::read_to_string(&a[4])?;
    ensure!(password.trim().len() >= 24);
    let key = Secret::derive(password.trim().as_bytes())?;
    let app = UdpSocket::bind(if server {
        SocketAddr::new(local.ip(), 0)
    } else {
        local
    })
    .await?;
    let socket = UdpSocket::bind(if server {
        remote
    } else if remote.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    })
    .await?;
    let mut accept = Acceptor::default();
    loop {
        let (session, dst) = handshake(&socket, remote, server, &key, &mut accept).await?;
        let mut routes = [None; 16];
        routes[0] = Some(dst);
        let mut tunnel = Tunnel {
            socket: &socket,
            app: &app,
            session,
            frames: Frames::default(),
            peer: server.then_some(local),
            routes,
            server,
            next: 0,
        };
        if let Err(e) = tunnel.run().await {
            eprintln!("session ended: {e}")
        }
    }
}
