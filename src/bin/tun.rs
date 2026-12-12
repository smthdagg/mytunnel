//! Linux TUN to authenticated link adapters. All UDP endpoints are fixed and local.
//! Address assignment and kernel routing are intentionally left to the operator.

#[cfg(any(target_os = "linux", test))]
mod routing {
    use anyhow::{Context, Result, ensure};
    use std::{
        collections::HashMap,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    };

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Role {
        Client,
        Gateway,
    }

    pub struct Router {
        pub name: String,
        pub bind: SocketAddr,
        role: Role,
        owners: HashMap<IpAddr, SocketAddr>,
    }

    fn unicast(ip: IpAddr) -> bool {
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return false;
        }
        match ip {
            IpAddr::V4(v) => !v.is_link_local() && (1..224).contains(&v.octets()[0]),
            IpAddr::V6(v) => !v.is_unicast_link_local() && v.to_ipv4_mapped().is_none(),
        }
    }

    // With IFF_NO_PI a datagram must contain exactly one layer-3 packet.
    // Higher layer validation and checksums are handled by the kernel.
    fn endpoints(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
        if packet.len() > mytunnel::MAX {
            return None;
        }
        let (src, dst): (IpAddr, IpAddr) = match packet.first()? >> 4 {
            4 if packet.len() >= 20 => {
                let header = usize::from(packet[0] & 15) * 4;
                let size = u16::from_be_bytes([packet[2], packet[3]]) as usize;
                if !(20..=packet.len()).contains(&header) || packet.len() != size {
                    return None;
                }
                (
                    Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?).into(),
                    Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?).into(),
                )
            }
            6 if packet.len() >= 40 => {
                let size = u16::from_be_bytes([packet[4], packet[5]]) as usize;
                if size + 40 != packet.len() {
                    return None;
                }
                (
                    Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?).into(),
                    Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?).into(),
                )
            }
            _ => return None,
        };
        (unicast(src) && unicast(dst)).then_some((src, dst))
    }

    impl Router {
        pub fn parse(args: &[String]) -> Result<Self> {
            let [mode, name, bind, peers @ ..] = args else {
                anyhow::bail!("tun client|gateway IFACE LOCAL_UDP PEER_UDP=IP[,IP] ...")
            };
            let role = match mode.as_str() {
                "client" => Role::Client,
                "gateway" => Role::Gateway,
                _ => anyhow::bail!("expected client or gateway"),
            };
            ensure!(
                (1..=15).contains(&name.len())
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "invalid interface name"
            );
            ensure!(
                (1..=64).contains(&peers.len()) && (role == Role::Gateway || peers.len() == 1),
                "expected one client endpoint or 1..64 gateway endpoints"
            );
            let bind: SocketAddr = bind.parse()?;
            ensure!(
                bind.ip().is_loopback() && bind.port() != 0,
                "use a fixed loopback bind"
            );
            let mut owners = HashMap::new();
            for spec in peers {
                let (addr, ips) = spec.split_once('=').context("expected PEER_UDP=IP[,IP]")?;
                let peer: SocketAddr = addr.parse()?;
                ensure!(
                    peer.ip() == bind.ip() && peer.port() != 0 && peer != bind,
                    "use distinct ports on the same loopback IP"
                );
                ensure!(
                    !owners.values().any(|p| *p == peer),
                    "duplicate peer endpoint"
                );
                for ip in ips.split(',') {
                    let ip: IpAddr = ip.parse()?;
                    ensure!(unicast(ip), "use a unicast tunnel address");
                    ensure!(owners.insert(ip, peer).is_none(), "duplicate IP assignment");
                }
            }
            Ok(Self {
                name: name.clone(),
                bind,
                role,
                owners,
            })
        }

        // Kernel -> client link (assigned source) or gateway link (assigned destination).
        pub fn route(&self, packet: &[u8]) -> Option<SocketAddr> {
            let (src, dst) = endpoints(packet)?;
            let key = match self.role {
                Role::Client => src,
                Role::Gateway => dst,
            };
            self.owners.get(&key).copied()
        }

        // Link -> kernel. Gateway clients cannot spoof each other or communicate
        // directly through the gateway's TUN interface.
        pub fn accepts(&self, peer: SocketAddr, packet: &[u8]) -> bool {
            let Some((src, dst)) = endpoints(packet) else {
                return false;
            };
            match self.role {
                Role::Client => self.owners.get(&dst) == Some(&peer),
                Role::Gateway => {
                    self.owners.get(&src) == Some(&peer) && !self.owners.contains_key(&dst)
                }
            }
        }
    }
}

#[cfg(any(target_os = "linux", all(unix, test)))]
mod adapter {
    use super::routing::Router;
    use anyhow::{Context, Result, ensure};
    use std::{
        fs::File,
        io::{Read, Write},
    };
    use tokio::{
        io::{Interest, unix::AsyncFd},
        net::UdpSocket,
    };

    #[cfg(target_os = "linux")]
    pub fn attach(name: &str) -> Result<File> {
        use std::{
            fs::OpenOptions,
            io,
            os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
        };
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")
            .context("opening /dev/net/tun")?;
        // SAFETY: Linux ifreq consists of a byte array and a C union. Both
        // permit zero initialization. The validated name leaves a trailing NUL.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        ensure!(name.len() < req.ifr_name.len(), "interface name too long");
        for (slot, b) in req.ifr_name.iter_mut().zip(name.bytes()) {
            *slot = b as libc::c_char;
        }
        req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        // SAFETY: TUNSETIFF takes a writable ifreq pointer valid for the
        // duration of the call. The opened descriptor remains owned by file.
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut req) } < 0 {
            return Err(io::Error::last_os_error()).context("attaching TUN interface");
        }
        Ok(file)
    }

    pub async fn run(router: Router, file: File, udp: UdpSocket) -> Result<()> {
        // SAFETY: AsyncFd owns the File until it unregisters the descriptor.
        // The adapter never replaces, closes, or shares the underlying fd.
        let tun = unsafe { AsyncFd::register(file) }?;
        let (mut ip, mut net) = ([0; mytunnel::MAX + 1], [0; mytunnel::MAX + 1]);
        loop {
            tokio::select! {
                n=tun.async_io(Interest::READABLE,|mut f|f.read(&mut ip))=>{
                    let n=n.context("TUN read")?;
                    ensure!(n!=0,"TUN closed");
                    if let Some(peer)=router.route(&ip[..n]) {
                        udp.send_to(&ip[..n],peer).await.context("link send")?;
                    }
                }
                d=udp.recv_from(&mut net)=>{
                    let (n,peer)=d.context("link receive")?;
                    if router.accepts(peer,&net[..n]) {
                        let written=tun.async_io(Interest::WRITABLE,|mut f|f.write(&net[..n]))
                            .await.context("TUN write")?;
                        ensure!(written==n,"incomplete TUN packet");
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let router = routing::Router::parse(&std::env::args().skip(1).collect::<Vec<_>>())?;
    let udp = tokio::net::UdpSocket::bind(router.bind).await?;
    let file = adapter::attach(&router.name)?;
    adapter::run(router, file, udp).await
}

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("this TUN adapter requires Linux")
}

#[cfg(test)]
mod tests {
    use super::routing::Router;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    fn args(role: &str, peers: &[&str]) -> Vec<String> {
        [role, "mt0", "127.0.0.1:32000"]
            .into_iter()
            .chain(peers.iter().copied())
            .map(String::from)
            .collect()
    }
    fn v4(src: &str, dst: &str) -> [u8; 20] {
        let mut p = [0; 20];
        p[0] = 0x45;
        p[3] = 20;
        p[12..16].copy_from_slice(&src.parse::<Ipv4Addr>().unwrap().octets());
        p[16..].copy_from_slice(&dst.parse::<Ipv4Addr>().unwrap().octets());
        p
    }
    fn v6(src: &str, dst: &str) -> [u8; 40] {
        let mut p = [0; 40];
        p[0] = 0x60;
        p[6] = 59;
        p[8..24].copy_from_slice(&src.parse::<Ipv6Addr>().unwrap().octets());
        p[24..].copy_from_slice(&dst.parse::<Ipv6Addr>().unwrap().octets());
        p
    }
    const A: &str = "127.0.0.1:32002=10.84.0.2,fd84::2";
    const B: &str = "127.0.0.1:32003=10.84.0.3,fd84::3";

    #[cfg(unix)]
    #[tokio::test]
    async fn packet_pump_pins_udp_endpoint_and_drops_spoofed_packets() -> anyhow::Result<()> {
        use std::{
            os::{fd::OwnedFd, unix::net::UnixDatagram},
            time::Duration,
        };
        use tokio::{net::UdpSocket, time::timeout};
        let (device, kernel) = UnixDatagram::pair()?;
        device.set_nonblocking(true)?;
        kernel.set_nonblocking(true)?;
        let kernel = tokio::net::UnixDatagram::from_std(kernel)?;
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let bind = udp.local_addr()?;
        let spec = format!("{}=10.84.0.2", peer.local_addr()?);
        let router = Router::parse(&["gateway".into(), "mt0".into(), bind.to_string(), spec])?;
        let task = tokio::spawn(super::adapter::run(
            router,
            OwnedFd::from(device).into(),
            udp,
        ));
        let mut buf = [0; 128];
        let outbound = v4("10.84.0.1", "10.84.0.2");
        kernel.send(&outbound).await?;
        let (n, src) = timeout(Duration::from_secs(2), peer.recv_from(&mut buf)).await??;
        assert_eq!(src, bind);
        assert_eq!(&buf[..n], &outbound);
        let inbound = v4("10.84.0.2", "10.84.0.1");
        peer.send_to(&v4("10.84.0.3", "10.84.0.1"), bind).await?;
        peer.send_to(&inbound, bind).await?;
        let n = timeout(Duration::from_secs(2), kernel.recv(&mut buf)).await??;
        assert_eq!(&buf[..n], &inbound);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        Ok(())
    }

    #[test]
    fn multi_peer_route_and_spoof_checks() {
        let router = Router::parse(&args("gateway", &[A, B])).unwrap();
        let a: SocketAddr = "127.0.0.1:32002".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:32003".parse().unwrap();
        assert_eq!(router.name, "mt0");
        assert_eq!(router.bind.port(), 32000);
        assert_eq!(router.route(&v4("10.84.0.1", "10.84.0.2")), Some(a));
        assert_eq!(router.route(&v6("fd84::1", "fd84::3")), Some(b));
        assert_eq!(router.route(&v4("10.84.0.1", "10.84.0.4")), None);
        assert!(router.accepts(a, &v4("10.84.0.2", "10.84.0.1")));
        assert!(router.accepts(b, &v6("fd84::3", "fd84::1")));
        assert!(!router.accepts(b, &v4("10.84.0.2", "10.84.0.1")));
        assert!(!router.accepts(a, &v6("fd84::3", "fd84::1")));
        assert!(!router.accepts(a, &v4("10.84.0.2", "10.84.0.3")));
    }

    #[test]
    fn client_pins_source_and_return_addresses() {
        let router = Router::parse(&args("client", &[A])).unwrap();
        let a = "127.0.0.1:32002".parse().unwrap();
        assert_eq!(router.route(&v6("fd84::2", "fd84::1")), Some(a));
        assert_eq!(router.route(&v4("10.84.0.3", "10.84.0.1")), None);
        assert!(router.accepts(a, &v4("10.84.0.1", "10.84.0.2")));
        assert!(!router.accepts(a, &v4("10.84.0.1", "10.84.0.3")));
        assert!(!router.accepts(
            "127.0.0.1:9999".parse().unwrap(),
            &v4("10.84.0.1", "10.84.0.2")
        ));
    }

    #[test]
    fn malformed_and_ambiguous_input_is_rejected() {
        let router = Router::parse(&args("client", &[A])).unwrap();
        let mut p = v4("10.84.0.2", "10.84.0.1");
        for len in 0..20 {
            assert!(router.route(&p[..len]).is_none());
        }
        for (i, b) in [(0, 0x44), (0, 0x4f), (3, 21), (0, 0x50)] {
            let mut q = p;
            q[i] = b;
            assert!(router.route(&q).is_none());
        }
        p[16] = 224;
        assert!(router.route(&p).is_none());
        let mut q = v6("fd84::2", "fd84::1");
        q[5] = 1;
        assert!(router.route(&q).is_none());
        assert!(router.route(&v6("fd84::2", "::ffff:127.0.0.1")).is_none());
        assert!(Router::parse(&args("gateway", &[A, "127.0.0.1:32003=10.84.0.2"])).is_err());
        assert!(Router::parse(&args("client", &[A, B])).is_err());
        assert!(Router::parse(&args("client", &["192.0.2.1:2222=10.84.0.2"])).is_err());
        assert!(Router::parse(&args("client", &["127.0.0.1:32000=10.84.0.2"])).is_err());
    }
}
