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
2. Encrypted probe and acknowledgement messages carry a round number. Every 500 ms each peer samples both ports. The preferred healthy path minimizes smoothed RTT in milliseconds plus 1000 times the probe loss estimate. These are port pairs, which may share one physical route.
3. Each payload carries an application sequence number. UDP frames are grouped in pairs with lengths and zero padding for XOR. At an estimated probe loss of 2% or more on the selected path, the sender transmits a repair frame after the second data frame, preferably over the other healthy path. One missing frame per complete group is recoverable. A trailing unpaired packet gets no repair. Probe loss is only an estimate of data loss.
4. Receivers suppress duplicates and buffer gaps for about 25 ms or 64 queued messages. UDP payloads over 1350 bytes, or traffic without a healthy UDP path for three seconds, use two-byte length-prefixed records inside the TLS stream. Application payloads above 2048 bytes are dropped. TCP head-of-line blocking is possible. There is no retransmission of earlier lost UDP data when paths switch.

## Validation

The local loss harness sends 200 application datagrams and removes one frame in each three-frame group in both directions, including reordering. The expected result is 200 recovered round trips from 600 total frames with 200 dropped. This tests the fixed XOR codec in isolation. It does not establish recovery rates for random or burst loss. The link harness issues short-lived test certificates and sends mixed payload sizes over the two processes, exercising encrypted UDP and TLS records. No public throughput or latency guarantee is made.

The diagnostic binary accepts `mytunnel LISTEN UPSTREAM raw|client|server`. Use loopback sockets only. Its raw mode forwards to a fixed IPv4 destination with no authentication. Its client and server modes exercise the unencrypted codec independently. Never expose this harness to untrusted sources.
