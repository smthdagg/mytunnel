"""Cross-test independently built v1 and upstream executables on loopback."""
import os
import secrets
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from contextlib import ExitStack


def check(client, server):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        password = secrets.token_hex(32)
        key = root / "key"
        key.write_text(password)
        start = time.monotonic()
        for role, impl, port in [('server', server, 39770), ('client', client, 39771)]:
            app = f"127.0.0.1:{port}"
            wire = '127.0.0.1:39772'
            cmd = ['target/release/v1', role, app, wire, str(key)]
            if impl == 'go':
                cmd = ['target/bench/tsubasa-'+role, '-fec', '-listen']
                cmd += [wire, '-upstream', app] if role == 'server' else [app, '-server', wire]
            proc = subprocess.Popen(cmd, env=dict(os.environ, TSUBASA_PASSWORD=password),
                                    stderr=subprocess.DEVNULL)
            stack.callback(proc.wait)
            stack.callback(proc.terminate)
            time.sleep(.5)
        echo = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        echo.bind(('127.0.0.1', 39770))
        app = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        echo.settimeout(5)
        app.settimeout(5)
        for size in (50, 1000, 1200, 128, 512):
            data = secrets.token_bytes(size)
            app.sendto(data, ('127.0.0.1', 39771))
            msg, addr = echo.recvfrom(4096)
            assert data == msg
            echo.sendto(msg, addr)
            assert app.recv(4096) == data
        print(client, server, '5/5', round(time.monotonic()-start, 2), flush=True)


for pair in [('rust','go'), ('go','rust'), ('rust','rust')]:
    check(*pair)
