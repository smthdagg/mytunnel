# Paired transport

A client accepts one local UDP source and the server forwards to one fixed loopback service. Use a dedicated private CA and role-specific certificates with clientAuth and serverAuth EKUs. The server certificate needs a DNS SAN matching the last client argument. Every client certificate issued by this CA for client authentication is trusted. Keep the CA private key offline. The server takes the same final positional argument for CLI symmetry and ignores it.

```sh
# Server next to an existing UDP service on 127.0.0.1:8443
link server 127.0.0.1:8443 0.0.0.0:9443 ca.crt server.crt server.key link.example.org
# Client next to the local UDP application. Replace the documentation IP.
link client 127.0.0.1:18443 192.0.2.1:9443 ca.crt client.crt client.key link.example.org
```

Point the local UDP application at 127.0.0.1:18443. For a nested Hy2 connection retain the original Hy2 certificate name as SNI. Allow TCP 9443 and UDP 9443–9444 between peers. Each link accepts one authenticated connection. Restart both processes after disconnect or a local source port change. Use a supervisor for retries. TCP must work for initial negotiation and remain connected.

## Data plane

1. Mutual TLS 1.3 establishes identity and derives 64 bytes with exporter label `EXPORTER-MyTunnel-v1`. The client uses the first half to send and the server uses the second half. Each direction shares a monotonic nonce counter across its two UDP sockets. Each UDP record has a big-endian 64-bit counter followed by ChaCha20-Poly1305 ciphertext and tag. Nonces are four zero bytes followed by the counter. A 128-record replay window accepts limited reordering.
2. Each port probes every 250 ms. The scheduler samples delivery and usable packet sizes and distributes traffic across healthy ports. Set MYTUNNEL_PACING=1 to enable pacing.
3. Adaptive Cauchy groups use up to eight data and four proactive repair records. Incomplete groups flush after 8 ms. A missing record can trigger up to four rounds of additional repairs. An entirely missing final group may remain undetected.
4. The reorder buffer releases gaps after 150 ms or 512 entries. Packets that exceed the measured UDP ceiling use TLS. The application limit is 2048 bytes. Both ends must run the new version.

## Validation

The local loss harness sends 200 application datagrams and removes one frame in each three-frame group in both directions, including reordering. The expected result is 200 recovered round trips from 600 total frames with 200 dropped. This tests the fixed XOR codec in isolation. It does not establish recovery rates for random or burst loss. The link harness issues short-lived test certificates and sends mixed payload sizes over the two processes, exercising encrypted UDP and TLS records. No public throughput or latency guarantee is made.

The diagnostic binary accepts `mytunnel LISTEN UPSTREAM raw|client|server`. Use loopback sockets only. Its raw mode forwards to a fixed IPv4 destination with no authentication. Its client and server modes exercise the unencrypted codec independently. Never expose this harness to untrusted sources.
