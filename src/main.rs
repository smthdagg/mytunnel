use mytunnel::{MAX, Mode, fec};
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::UdpSocket, sync::mpsc, time::sleep};
type Packet = Box<[u8]>;

async fn session(
    front: Arc<UdpSocket>,
    peer: SocketAddr,
    target: SocketAddr,
    mut input: mpsc::Receiver<Packet>,
    mode: Mode,
) -> io::Result<()> {
    let back = UdpSocket::bind("0.0.0.0:0").await?;
    back.connect(target).await?;
    let mut buf = [0; MAX + 1];
    let mut codec = fec::Codec::default();
    loop {
        tokio::select! {
          packet=input.recv()=>match packet {
            Some(data)=>for p in codec.process(&data,mode,true){back.send(&p).await?;},
            None=>return Ok(())
          },
          result=back.recv(&mut buf)=>{
            let n=result?;
            if n<=MAX {for p in codec.process(&buf[..n],mode,false){front.send_to(&p,peer).await?;}}
          },
          _=sleep(Duration::from_secs(120))=>return Ok(())
        }
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let [_, bind, dest, kind] = args.as_slice() else {
        return Err("usage: mytunnel bind:port target:port raw|client|server".into());
    };
    let mode = match kind.as_str() {
        "raw" => Mode::Raw,
        "client" => Mode::Client,
        "server" => Mode::Server,
        _ => return Err("bad mode".into()),
    };
    let listen: SocketAddr = bind.parse()?;
    let target: SocketAddr = dest.parse()?;
    if !target.is_ipv4()
        || target.port() == 0
        || listen.port() == target.port()
        || (!matches!(mode, Mode::Raw) && !listen.ip().is_loopback())
    {
        return Err("use IPv4 upstream, distinct ports and loopback for experimental FEC".into());
    }
    let front = Arc::new(UdpSocket::bind(listen).await?);
    let mut peers: HashMap<SocketAddr, mpsc::Sender<Packet>> = HashMap::new();
    let mut buf = [0; MAX + 1];
    let mut cleanup = tokio::time::interval(Duration::from_secs(5));
    loop {
        let (n, peer) = tokio::select! {
        result=front.recv_from(&mut buf)=>result?,
        _=cleanup.tick()=>{peers.retain(|_,tx|!tx.is_closed());continue}
        };
        if n == 0 || n > MAX {
            continue;
        }
        if peers.get(&peer).is_none_or(|tx| tx.is_closed()) {
            if peers.len() >= 512 {
                continue;
            }
            let (tx, rx) = mpsc::channel(64);
            peers.insert(peer, tx);
            let socket = front.clone();
            tokio::spawn(async move {
                if let Err(e) = session(socket, peer, target, rx, mode).await {
                    eprintln!("relay: {e}")
                }
            });
        }
        // Drop on backpressure so one stalled session cannot block other clients.
        let _ = peers[&peer].try_send(buf[..n].into());
    }
}
