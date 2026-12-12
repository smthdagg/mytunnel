# MyTunnel

[中文指南](docs/zh-CN.md) · [Transport design](docs/transport.md) · [Security](SECURITY.md) · [MIT](LICENSE)

MyTunnel is an independent Rust project inspired by the packet recovery and path selection ideas in [Tsubasa](https://github.com/AFK-in-RL/tsubasa). It has two separate network interfaces.

| Binary | Use | Peer |
| --- | --- | --- |
| `hy2` | Authenticated HTTP/3 ingress for TCP and UDP proxy traffic | Hysteria 2 client |
| `link` | Experimental two-path UDP tunnel with mTLS, adaptive Cauchy repairs, reordering and TCP fallback | Another MyTunnel link |
| `v1` | Hybrid UDP interoperability | Tsubasa v1 |
| `tun` | [Linux TUN adapter](docs/tun.md) | Local tunnel |
| `mytunnel` | Diagnostic UDP forwarder and local loss harness | Fixed upstream or local test pair |

The public server follows the [Hysteria 2 wire specification](https://v2.hysteria.network/docs/developers/Protocol/). Standard clients use QUIC directly. Link enhancements require a paired deployment. The separate v1 executable supports Tsubasa v1 hybrid UDP sessions. Link uses its own transport format and requires matching versions on both ends. It contains no vendored Tsubasa implementation. Its MIT license covers original MyTunnel code. Upstream Tsubasa retains its [own license](https://github.com/AFK-in-RL/tsubasa/blob/main/LICENSE), and dependencies retain their respective licenses.

## Build and verify

Use current stable Rust, Cargo, a C toolchain, Python 3 and OpenSSL. The tests use loopback ports 39801–39802 and 39855–39857.

```sh
cargo build --locked
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python3 scripts/loss.py
python3 scripts/link.py
cargo build --release --locked
```

## Run a server

Use a DNS name and a matching, trusted TLS certificate chain. Keep the key and the password outside the checkout. This example generates a new secret only if the file does not exist. Allow UDP 8443 through your own firewall and any provider NAT. Run as an unprivileged user.

```sh
umask 077
test -e /secure/password || openssl rand -hex 32 > /secure/password
target/release/hy2 '[::]:8443' /secure/fullchain.pem /secure/privkey.pem /secure/password
```

Use 0.0.0.0:8443 for IPv4-only hosts. For systemd, install the binary under /usr/local/bin, place the three files under /etc/mytunnel, review [the unit](examples/hy2.service) and install it as /etc/systemd/system/mytunnel-hy2.service. It requires systemd credential and namespace support. Run `systemctl daemon-reload` and `systemctl enable --now mytunnel-hy2`. Restart after certificate or password changes. Use `journalctl -u mytunnel-hy2` for diagnosis and `systemctl disable --now mytunnel-hy2` to stop the service.

## Clients

Replace every placeholder privately. Use a URL-safe random hex password or percent-encode the user info. Keep TLS verification on. Use square brackets around IPv6 literals. Never publish a populated link.

```text
hysteria2://PASSWORD@proxy.example.org:8443/?sni=proxy.example.org&insecure=0#MyTunnel
```

- Mihomo / Clash Meta — edit [the YAML example](examples/mihomo.yaml) and run `mihomo -f /private/config.yaml`. Test with `curl --proxy http://127.0.0.1:10809 https://example.com/`. Legacy Clash lacks this protocol.
- Shadowrocket — import the URI or add a Hysteria 2 profile with the same host, port, password and SNI.
- v2rayN — import the URI and select a Hysteria 2 capable core. The original V2Ray core alone is insufficient.

Mihomo was exercised against IPv4 and IPv6 endpoints with certificate verification, HTTPS, UDP DNS with retries and incorrect passwords. Shadowrocket and v2rayN subscription representations were checked separately. GUI interoperability remains unverified.

## Scope

This is an early release. The server supports one password, automatic QUIC congestion control and bounded UDP fragmentation. No port hopping, obfuscation extensions, bandwidth guarantees, per-user quotas, IP routing or TUN device are included. Apply host egress rules and monitoring before sharing access. See [the transport guide](docs/transport.md) for the independent link, its constraints and test methodology.

## Interoperability and measurements

Use `v1 client 127.0.0.1:18443 192.0.2.1:9443 /secure/password` opposite `v1 server 127.0.0.1:8443 0.0.0.0:9443 /secure/password`. Use identical random hex secrets of at least 24 characters. This adapter requires the hybrid exchange and handles one session at a time. It does not provide the upstream raw TCP carrier or optional outer wrapper. After building release binaries and the Go reference as in [benchmarks](docs/benchmark.md), run `python3 scripts/interop.py`. This checks UDP echoes in both directions, separately from the Link impairment benchmark.
