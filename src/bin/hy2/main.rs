use anyhow::{Context, Result, ensure};
use quinn::{Connection, RecvStream, SendStream, crypto::rustls::QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Semaphore,
    time::timeout,
};
mod udp;
const LIMIT: Duration = Duration::from_secs(10);

fn public(a: &SocketAddr) -> bool {
    if matches!(a.port(), 0 | 25 | 465 | 587) {
        return false;
    }
    match a.ip().to_canonical() {
        std::net::IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && (18..20).contains(&b))
                || (a == 192 && b == 0 && c == 0))
        }
        std::net::IpAddr::V6(ip) => {
            ip.segments()[0] & 0xe000 == 0x2000
                && !matches!(
                    ip.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..]
                )
        }
    }
}
async fn resolve(addr: &str) -> Result<SocketAddr> {
    let mut choices = tokio::net::lookup_host(addr)
        .await?
        .filter(public)
        .collect::<Vec<_>>();
    choices.sort_by_key(SocketAddr::is_ipv6);
    choices.into_iter().next().context("no public destination")
}
async fn varint(r: &mut RecvStream) -> Result<usize> {
    let b = r.read_u8().await?;
    let mut v = (b & 63) as u64;
    for _ in 1..(1 << (b >> 6)) {
        v = v * 256 + r.read_u8().await? as u64;
    }
    Ok(v.try_into()?)
}
async fn connect(r: &mut RecvStream) -> Result<TcpStream> {
    ensure!(varint(r).await? == 0x401);
    let len = varint(r).await?;
    ensure!((1..=320).contains(&len));
    let mut addr = vec![0; len];
    r.read_exact(&mut addr).await?;
    let pad = varint(r).await?;
    ensure!(pad <= 4096);
    r.read_exact(&mut vec![0; pad]).await?;
    Ok(TcpStream::connect(resolve(std::str::from_utf8(&addr)?).await?).await?)
}
async fn relay(mut w: SendStream, mut r: RecvStream) -> Result<()> {
    let Ok(Ok(mut tcp)) = timeout(LIMIT, connect(&mut r)).await else {
        w.write_all(&[1, 0, 0]).await?;
        w.finish()?;
        return Ok(());
    };
    w.write_all(&[0, 0, 0]).await?;
    let (mut down, mut up) = tcp.split();
    tokio::try_join!(
        async {
            tokio::io::copy(&mut r, &mut up).await?;
            up.shutdown().await
        },
        async {
            tokio::io::copy(&mut down, &mut w).await?;
            w.shutdown().await
        }
    )?;
    Ok(())
}
async fn serve(c: Connection, key: Arc<String>) -> Result<()> {
    let mut h3 = h3::server::builder()
        .enable_datagram(true)
        .max_field_section_size(16384)
        .build::<_, bytes::Bytes>(h3_quinn::Connection::new(c.clone()))
        .await?;
    let (req, mut stream) = timeout(LIMIT, async {
        h3.accept()
            .await?
            .context("closed")?
            .resolve_request()
            .await
            .map_err(anyhow::Error::from)
    })
    .await??;
    let valid = req.method() == "POST"
        && req.uri().path() == "/auth"
        && req.uri().host() == Some("hysteria")
        && req
            .headers()
            .get("hysteria-auth")
            .is_some_and(|v| bool::from(v.as_bytes().ct_eq(key.as_bytes())));
    let reply = http::Response::builder();
    if !valid {
        stream.send_response(reply.status(404).body(())?).await?;
        stream.finish().await?;
        let _ = timeout(Duration::from_secs(1), c.closed()).await;
        return Ok(());
    }
    stream
        .send_response(
            reply
                .status(233)
                .header("hysteria-udp", "true")
                .header("hysteria-cc-rx", "auto")
                .body(())?,
        )
        .await?;
    stream.finish().await?;
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(udp::run(c.clone()));
    loop {
        tokio::select! {
        pair=c.accept_bi()=>{let (w,r)=pair?;if tasks.len()<129{tasks.spawn(relay(w,r));}},
        Some(result)=tasks.join_next()=>{if let Err(e)=result{eprintln!("task: {e}")}}
        }
    }
}
#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let [_, bind, cert, pem, pass] = args.as_slice() else {
        anyhow::bail!("hy2 BIND CERT KEY PASSWORD_FILE")
    };
    let key = Arc::new(std::fs::read_to_string(pass)?.trim().to_owned());
    ensure!(
        (24..=256).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_graphic()),
        "use 24-256 printable ASCII characters"
    );
    #[allow(deprecated)] // Explicit ring provider for portable TLS 1.3 builds, no PQ claims.
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(
        CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?,
        PrivateKeyDer::from_pem_file(pem)?,
    )?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(128u32.into())
        .max_concurrent_uni_streams(8u32.into())
        .max_idle_timeout(Some(Duration::from_secs(60).try_into()?));
    config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(config, bind.parse()?)?;
    let slots = Arc::new(Semaphore::new(64));
    while let Some(incoming) = endpoint.accept().await {
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let key = key.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok(Ok(c)) = timeout(LIMIT, incoming).await
                && let Err(e) = serve(c, key).await
                && e.downcast_ref::<quinn::ConnectionError>().is_none()
            {
                eprintln!("session ended: {e}")
            }
        });
    }
    Ok(())
}
#[test]
fn restrict_destinations() {
    for addr in [
        "127.0.0.1:80",
        "10.0.0.2:443",
        "169.254.169.254:80",
        "[::ffff:192.168.1.1]:80",
        "[::1]:1",
        "[fc00::1]:53",
        "1.1.1.1:25",
    ] {
        assert!(!public(&addr.parse().unwrap()));
    }
    assert!(public(&"1.1.1.1:443".parse().unwrap()))
}
