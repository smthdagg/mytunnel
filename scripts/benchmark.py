"""Compare real tunnel processes on isolated loopback sockets with seeded loss."""
import argparse
import heapq
import itertools
import json
import math
import os
import random
import resource
import secrets
import selectors
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from link import certificates

HOST = "127.0.0.1"
clock = time.monotonic
PROFILES = ("clean", "random", "burst", "asymmetric", "blackout", "mtu", "reorder")
IMPLEMENTATIONS = ("udp", "v01", "go", "current")


def address(port):
    return f"{HOST}:{port}"


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def command(implementation, role, args):
    base = args.port
    app = address(base + (1 if role == "client" else 0))
    wire = address(base + (2 if role == "client" else 4))
    if implementation == "go":
        cmd = [str(args.go_dir.resolve() / ("tsubasa-" + role)), "-fec"]
        if role == "client":
            return cmd + ["-listen", app, "-server", wire, "-paths", "2"]
        return cmd + ["-listen", wire, "-upstream", app]
    exe = args.v01 if implementation == "v01" else args.current
    return [str(exe.resolve()), role, app, wire, "ca.crt", role + ".crt",
            role + ".key", "localhost"]


class Trace:
    """One seeded packet stream per direction and path, including control traffic."""

    def __init__(self, profile, seed):
        self.profile = profile
        self.rng = [random.Random(seed + i) for i in range(4)]
        self.packets = [0] * 4
        self.dropped = self.udp_bytes = self.tcp_bytes = 0

    def drop(self, stream, length):
        self.packets[stream] += 1
        self.udp_bytes += length
        if self.profile == "mtu":
            lose = length > 900
        elif self.profile == "burst":
            lose = (self.packets[stream] + stream * 11) % 30 < 3
        else:
            rate = {"clean": 0, "random": .10, "blackout": 1, "reorder": 0,
                    "asymmetric": .30 if stream < 2 else .01}[self.profile]
            lose = self.rng[stream].random() < rate
        self.dropped += int(lose)
        return lose

    def jitter(self, stream):
        return .025 if self.profile == "reorder" and self.packets[stream] % 5 == 0 else 0


class Relay:
    """UDP front sockets and per-source back sockets preserve Go's source-port paths."""

    def __init__(self, stack, args, impl):
        self.stack, self.args, self.impl = stack, args, impl
        self.sel = stack.enter_context(selectors.DefaultSelector())
        self.pending = []
        self.order = itertools.count()
        self.peers = {}
        self.trace = Trace("clean", args.seed)
        self.procs = []
        self.seen = {}
        self.sent = {}
        self.duplicates = 0
        self.ready = False
        self.echo = self.udp(args.port, lambda data, src: self.echo.sendto(data, src))
        self.app = self.udp(0, self.received)
        self.target = (HOST, args.port + (2 if impl == "udp" else 1))
        self.front = [self.udp(args.port + 2, lambda data, src: self.forward(0, data, src))]
        if impl in ("v01", "current"):
            self.front.append(self.udp(args.port + 3, lambda d, s: self.forward(1, d, s)))
            listener = stack.enter_context(socket.socket())
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((HOST, args.port + 2))
            listener.listen()
            self.sel.register(listener, selectors.EVENT_READ, self.accept)

    def udp(self, port, cb):
        sock = self.stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sock.bind((HOST, port))
        self.sel.register(sock, selectors.EVENT_READ, lambda s: cb(*s.recvfrom(65535)))
        return sock

    def accept(self, listener):
        left = self.stack.enter_context(listener.accept()[0])
        right = self.stack.enter_context(socket.create_connection((HOST, self.args.port + 4), 3))
        for rx, tx in ((left, right), (right, left)):
            rx.settimeout(3)
            self.sel.register(rx, selectors.EVENT_READ, lambda s, dst=tx: self.stream(s, dst))

    def stream(self, sock, dst):
        data = sock.recv(65536)
        if not data:
            raise RuntimeError("TLS control connection closed")
        self.trace.tcp_bytes += len(data)
        self.later(dst.sendall, data)

    def later(self, fn, *values, jitter=0):
        due = clock() + self.args.delay_ms / 1000 + jitter
        heapq.heappush(self.pending, (due, next(self.order), fn, values))

    def forward(self, index, data, src):
        key = (index, src)
        if key not in self.peers:
            if len(self.peers) >= 16:
                raise RuntimeError("unexpected number of local paths")
            path = len(self.peers) % 2 if self.impl == "go" else index

            def reply(response, peer):
                if peer == dest and not self.trace.drop(path * 2 + 1, len(response)):
                    self.later(self.front[index].sendto, response, src,
                               jitter=self.trace.jitter(path * 2 + 1))

            dest = (HOST, self.args.port + (0 if self.impl == "udp" else 4 + index))
            self.peers[key] = (self.udp(0, reply), dest, path)
        back, dest, path = self.peers[key]
        if not self.trace.drop(path * 2, len(data)):
            self.later(back.sendto, data, dest, jitter=self.trace.jitter(path * 2))

    def received(self, data, src):
        if src != self.target:
            raise RuntimeError("unexpected echo source")
        if data == b"warmup":
            self.ready = True
            return
        seq = int.from_bytes(data[:8], "big")
        if seq not in self.sent or data != payload(seq):
            raise RuntimeError("corrupted or unknown payload")
        if seq in self.seen:
            self.duplicates += 1
        else:
            self.seen[seq] = (clock() - self.sent[seq]) * 1000

    def pump(self, until):
        while clock() < until:
            while self.pending and self.pending[0][0] <= clock():
                _, _, fn, values = heapq.heappop(self.pending)
                fn(*values)
            deadline = min(until, self.pending[0][0]) if self.pending else until
            for key, _ in self.sel.select(max(0, deadline - clock())):
                key.data(key.fileobj)
        if any(p.poll() is not None for p in self.procs):
            raise RuntimeError(f"{self.impl} exited unexpectedly. Retry with --verbose")

    def connect(self, directory):
        if self.impl != "udp":
            env = dict(os.environ, TSUBASA_PASSWORD=secrets.token_hex(32))
            for role in ("server", "client"):
                proc = subprocess.Popen(command(self.impl, role, self.args), cwd=directory,
                                        env=env, stdout=subprocess.DEVNULL,
                                        stderr=None if self.args.verbose else subprocess.DEVNULL)
                self.stack.callback(stop, proc)
                self.procs.append(proc)
                self.pump(clock() + .35)
        limit = clock() + 20
        while not self.ready:
            if clock() >= limit:
                raise TimeoutError(f"{self.impl} never returned a clean echo")
            self.app.sendto(b"warmup", self.target)
            self.pump(clock() + .1)

    def measure(self, profile):
        args = self.args
        self.trace = Trace(profile, args.seed + 100)
        for _ in range(round(args.warmup * 20)):
            self.app.sendto(b"warmup", self.target)
            self.pump(clock() + .05)
        self.pump(clock() + .2)
        self.trace = Trace(profile, args.seed)
        start = clock()
        for seq in range(args.count):
            self.pump(start + seq / args.rate)
            self.sent[seq] = clock()
            self.app.sendto(payload(seq), self.target)
        self.pump(clock() + args.drain)
        times = sorted(self.seen.values())
        duration = self.sent[args.count - 1] - start + 1 / args.rate
        trace = self.trace
        return dict(implementation=self.impl, profile=profile, delivered=len(times),
                    sent=args.count, duplicates=self.duplicates,
                    loss_pct=round(100 * (1 - len(times) / args.count), 3),
                    p50_ms=percentile(times, .50), p95_ms=percentile(times, .95),
                    offered_pps=round(args.count / duration, 1),
                    udp_frames=trace.packets, udp_dropped=trace.dropped,
                    udp_bytes=trace.udp_bytes, tcp_bytes=trace.tcp_bytes,
                    bytes_per_echo=round((trace.tcp_bytes + trace.udp_bytes) / len(times))
                    if times else None)


def payload(seq):
    size = (256, 1000)[seq % 2]
    return seq.to_bytes(8, "big") + bytes([seq % 251]) * (size - 8)


def percentile(times, rank):
    return round(times[math.ceil(len(times) * rank) - 1], 2) if times else None


def child_cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--verbose", action="store_true", help="show tunnel process logs")
    cli.add_argument("--impl", nargs="+", choices=IMPLEMENTATIONS, default=IMPLEMENTATIONS)
    cli.add_argument("--profiles", nargs="+", choices=PROFILES, default=PROFILES[:3])
    cli.add_argument("--count", type=int, default=600)
    cli.add_argument("--rate", type=int, default=200)
    cli.add_argument("--seed", type=int, default=2718)
    cli.add_argument("--delay-ms", type=float, default=10)
    cli.add_argument("--warmup", type=float, default=3)
    cli.add_argument("--drain", type=float, default=1)
    cli.add_argument("--port", type=int, default=39240)
    cli.add_argument("--go-dir", type=Path, default=Path("target/bench"))
    cli.add_argument("--v01", type=Path, default=Path("target/bench/v01/target/release/link"))
    cli.add_argument("--current", type=Path, default=Path("target/release/link"))
    args = cli.parse_args()
    if not (1 <= args.count <= 1_000_000 and 1 <= args.rate <= 100_000
            and 1024 <= args.port <= 65530 and 0 <= args.delay_ms <= 1000
            and 0 <= args.warmup <= 120 and 0 < args.drain <= 60):
        cli.error("invalid sample size, rate, port or duration")
    with tempfile.TemporaryDirectory() as tmp:
        if set(args.impl) & {"v01", "current"}:
            certificates(tmp)
        for profile in args.profiles:
            for impl in args.impl:
                before = child_cpu()
                with ExitStack() as stack:
                    relay = Relay(stack, args, impl)
                    relay.connect(tmp)
                    result = relay.measure(profile)
                result["total_child_cpu_ms"] = round((child_cpu() - before) * 1000, 1)
                print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
