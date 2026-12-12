"""Exercise both Rust processes with deterministic bidirectional packet loss."""
import socket
import subprocess
import time
from contextlib import ExitStack

with ExitStack() as stack:
    def endpoint():
        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sock.bind(('127.0.0.1', 0))
        sock.settimeout(2)
        return sock

    app, link, echo = endpoint(), endpoint(), endpoint()
    def start(port, target, mode):
        proc = subprocess.Popen(['target/debug/mytunnel', f'127.0.0.1:{port}',
                                 '127.0.0.1:%d' % target.getsockname()[1], mode])
        stack.callback(proc.wait)
        stack.callback(proc.terminate)
        return ('127.0.0.1', port)

    client = start(39801, link, 'client')
    server = start(39802, echo, 'server')
    time.sleep(1)
    def forward(dest):
        frames = [link.recvfrom(2048) for _ in range(3)]
        for i in (2, 1):
            link.sendto(frames[i][0], dest)
        return frames[0][1]

    for i in range(100):
        packets = [i.to_bytes(2, 'big'), b'x' * 1300]
        for p in packets:
            app.sendto(p, client)
        source = forward(server)
        for _ in packets:
            p, addr = echo.recvfrom(2048)
            echo.sendto(p, addr)
        forward(source)
        assert sorted(app.recv(2048) for _ in packets) == packets
    print('200/200 payloads received, 200/600 wire frames dropped')
