# Reproducing the transport comparison

[benchmark.py](../scripts/benchmark.py) runs real binaries and a loopback UDP echo service. It measures the optional paired transport. A standard Hysteria 2 client connecting straight to `hy2` does not pass through this code.

## Setup

Use Python 3.9+ on macOS or Linux, OpenSSL, stable Rust and an unused block of loopback ports starting at 39240. The full comparison also requires Go 1.27.3 or newer and an independent checkout of [Tsubasa at f0f31f8](https://github.com/AFK-in-RL/tsubasa/tree/f0f31f8680cc0699f670bd738abbc19ed4fce3aa). Check the [upstream noncommercial license](https://github.com/AFK-in-RL/tsubasa/blob/f0f31f8680cc0699f670bd738abbc19ed4fce3aa/LICENSE) before using those binaries. The repository does not redistribute them.

Run this from the repository root for a standalone comparison with unprotected UDP.

```sh
cargo build --release --locked --bin link
python3 scripts/benchmark.py --impl udp current
```

For the full four-way experiment, use a fresh ignored directory under target. Set TSUBASA_DIR to the upstream checkout and check its commit first. Fetch the original MyTunnel commit if using a shallow clone.

```sh
git -C "$TSUBASA_DIR" rev-parse HEAD
mkdir -p target/bench/v01
git archive 5cf95a392be6866f3ba3cd78f85cec82b4d10af4 | tar -x -C target/bench/v01
cargo build --manifest-path target/bench/v01/Cargo.toml --release --locked --bin link
OUT="$PWD/target/bench"
(cd "$TSUBASA_DIR" && go build -mod=readonly -o "$OUT/" ./cmd/tsubasa-client ./cmd/tsubasa-server)
python3 scripts/benchmark.py >target/bench/results.jsonl
```

Each JSON line contains a complete result for one test. Use `--verbose` for child logs. A process exit during a run, a missing initial clean echo or a corrupt payload fails the test. Test termination stops the processes abruptly and can emit a TLS shutdown message in verbose mode.

## Workload

The runner generates temporary credentials and starts a new pair for each case. Tsubasa uses the default UDP client and server with FEC enabled and two client source ports. Each MyTunnel pair uses the same two-path setting, with an extra TCP socket carrying mutual TLS. The proxy preserves each UDP source-port mapping and applies 10 ms of scheduling delay in each direction. TCP bytes get the same delay. Packet drops apply only to UDP, which matters if a link switches to TLS. A loopback TCP stream cannot reproduce the retransmission cost of TCP on a lossy WAN.

After a successful clean echo, the runner warms up the tested profile for 3 seconds at 20 packets/s, then waits 200 ms. The measured run sends 600 sequence-numbered payloads at 200 packets/s, alternating 256 and 1,000 bytes. Each one must return byte-for-byte within the run plus a final one-second drain. Loss is the proportion of application requests without a unique matching echo. Percentiles include only responses that arrived. Duplicates are counted separately. The 10% figure applies **per direction**, so unprotected end-to-end echo loss is expected to approach 19%.

| Profile | Relay behavior |
| --- | --- |
| clean | No intentional drops |
| random | Independent 10% loss on each directional stream, seed 2718 |
| burst | Three consecutive drops every 30 datagrams, phase offset by stream |
| asymmetric | 30% loss on path one and 1% on path two |
| blackout | All UDP dropped after the initial clean handshake |
| mtu | Drop UDP payloads larger than 900 bytes |
| reorder | Delay every fifth UDP datagram by another 25 ms |

The first three profiles run by default. Use `--profiles asymmetric blackout mtu reorder` to exercise the other cases. The seed controls the drop sequence for each path and direction. OS scheduling, traffic distribution, path probes and internal timers change which data sees each drop. Repeat with additional seeds and longer runs before drawing conclusions.

The byte column includes all UDP payloads entering the relay, including probes, repairs and dropped datagrams, plus encrypted TCP stream bytes, in both directions during measurement and drain. It divides that sum by unique completed echoes. Headers below the socket layer are excluded. CPU time in the JSON is combined child user and kernel time from launch through shutdown, including key derivation, negotiation, warm-up and idle work. It excludes Python and external certificate generation. There are no child processes for the UDP control. These tests do not measure peak throughput or isolate language efficiency.

## Measurements

Local arm64 macOS run with Rust 1.97.1, Go 1.27.5, Python 3.9.6 and the defaults above. The implementation and profile selectors allow the rows to run separately on the same host. Latency figures are milliseconds.

| Profile | Implementation | Echoes / 600 | p50 | p95 | Bytes per echo | Pair CPU ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: |

## Local sample, 200 pps, 10 ms delay each way

|Profile|v0.1 returned|Go returned / p95 ms|Link 0.2 returned / p95 ms|Go / Link wire bytes per echo|
|---|---|---|---|---|
|Clean|600|600 / 22.46|600 / 21.39|see raw results|
|Random|542|600 / 39.85|600 / 63.97|3134 / 2408|
|Burst|521|600 / 84.28|600 / 78.32|2898 / 2571|

Each run sent 600 samples. An earlier two-retry Link run returned 597 in the burst case. The final build uses four retries. These single runs are sensitive to timing and different packet counts. They do not establish general performance superiority. The v1 compatibility binary and direct Hy2 connections were outside this benchmark.
