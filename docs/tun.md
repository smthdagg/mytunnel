# Linux TUN adapter

The `tun` binary transfers unicast IPv4 and IPv6 packets between an existing Linux TUN interface and a local MyTunnel Link process. The gateway can map up to 64 dedicated link endpoints to one interface. The adapter validates packet versions, lengths, address assignments and loopback endpoints before writing packets to the kernel. It drops direct traffic between assigned gateway clients.

The adapter uses ordinary, unencrypted loopback UDP. Run each adapter and its links in a trusted network namespace. Local ports alone cannot authenticate other local processes. Use an isolated host or namespace when other users or applications are untrusted. Never expose these ports externally. The remote transport must authenticate the correct peer for **each** assignment. In the dedicated listener example below, use a separate CA per client. A shared CA trusted by all listeners would allow one client to authenticate on another client's listener.

## Topology

| Component | Gateway | Client A |
| --- | --- | --- |
| Interface | mt0, 10.84.0.1, fd84::1 | mt0, 10.84.0.2, fd84::2 |
| Local adapter | 127.0.0.1:32000 | 127.0.0.1:31000 |
| Local link socket | 127.0.0.1:32002 | 127.0.0.1:31002 |
| Remote transport | Dedicated Link listener | Link client |

## Lab setup

Build with `cargo build --release --locked --bin tun --bin link` on Linux. Use two isolated Linux test machines with a free interface name, reachable link endpoints, a private CA, and role-specific certificates as described in [the transport guide](transport.md). Set a valid DNS SAN for the gateway certificate. The following commands assume both binaries are on the PATH. Substitute your own gateway address for the documentation address.

On each host, an administrator can provision a persistent TUN device owned by the unprivileged service account. Run these commands from the intended account using sudo. Check for existing interfaces and overlapping subnets before proceeding. These examples leave the default route unchanged.

```sh
sudo ip tuntap add dev mt0 mode tun user "$(id -u)"
sudo ip link set dev mt0 mtu 1280 up
```

On the gateway, configure only this test subnet.

```sh
sudo ip address add 10.84.0.1/24 dev mt0
sudo ip -6 address add fd84::1/64 dev mt0 nodad
tun gateway mt0 127.0.0.1:32000 127.0.0.1:32002=10.84.0.2,fd84::2
```

Run the associated link in a second terminal on the gateway.

```sh
MYTUNNEL_APP_BIND=127.0.0.1:32002 link server 127.0.0.1:32000 0.0.0.0:9443 ca.crt server.crt server.key link.example.org
```

On client A, assign its addresses and run the adapter.

```sh
sudo ip address add 10.84.0.2/24 dev mt0
sudo ip -6 address add fd84::2/64 dev mt0 nodad
tun client mt0 127.0.0.1:31000 127.0.0.1:31002=10.84.0.2,fd84::2
```

Run the corresponding client link separately.

```sh
link client 127.0.0.1:31002 192.0.2.1:9443 ca.crt client.crt client.key link.example.org
```

Initiate traffic from the client. For a second client, add `127.0.0.1:32003=10.84.0.3,fd84::3` to the gateway command, start another dedicated authenticated server with that local bind and nonoverlapping external ports, and adjust the second client's assignments. Keep each tunnel address unique.

The adapter leaves host routes, DNS, forwarding, firewall policy and NAT under administrator control. The sample provides a private routed link to the gateway. Internet egress additionally requires explicit kernel forwarding, suitable routes or NAT, and an egress firewall that isolates private infrastructure and other clients. Apply an input firewall on the gateway to restrict which services clients may access. Keep the transport peer reachable outside the TUN route.

## Verification and cleanup

`cargo test --locked --bin tun` tests IPv4 and IPv6 routing, address ownership, invalid configuration, malformed packets, and peer isolation entirely in userspace. On Unix it runs the forwarding loop against a datagram socket pair and real loopback UDP sockets. These tests require no privileges and create no host interfaces.

For a separate Linux integration check, run these commands on the client after both processes on each host are running.

```sh
ip route get 10.84.0.1
ping -I mt0 -c 3 10.84.0.1
ping -6 -I mt0 -c 3 fd84::1
ip -s link show dev mt0
```

Missing replies can indicate incorrect source assignments, a port mismatch, a blocked transport, or a host ICMP firewall. The adapter accepts exact addresses only and rejects multicast, link-local, unspecified and oversized packets. Stop both processes before removing a test device. Only if you created mt0 exclusively for this lab, use `sudo ip tuntap del dev mt0 mode tun` on each test host.
