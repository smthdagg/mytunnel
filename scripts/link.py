"""Exercise the mTLS link with ephemeral keys, without a public network."""
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path


def certificates(tmp):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=tmp, check=True, stderr=subprocess.DEVNULL)

    Path(tmp, "ca.cnf").write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n[ext]\n"
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
    )
    openssl("req", "-x509", "-config", "ca.cnf", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "ca.key", "-out", "ca.crt", "-days", "1", "-subj", "/CN=TestCA")
    for role in ["client", "server"]:
        Path(tmp, "ext").write_text(
            f"subjectAltName=DNS:localhost\nextendedKeyUsage={role}Auth\n"
            "basicConstraints=critical,CA:FALSE\n"
        )
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", role+".key",
                "-out", "req", "-subj", "/CN="+role)
        openssl("x509", "-req", "-in", "req", "-CA", "ca.crt", "-CAkey", "ca.key",
                "-CAcreateserial", "-out", role+".crt", "-days", "1", "-extfile", "ext")


def main():
    with ExitStack() as stack:
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        certificates(tmp)
        echo = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        echo.bind(("127.0.0.1", 0))
        app = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        for sock in (app, echo):
            sock.settimeout(3)
        for role, port in [("server", echo.getsockname()[1]), ("client", 39855)]:
            proc = subprocess.Popen([str(Path("target/debug/link").resolve()), role,
                                     f"127.0.0.1:{port}", "127.0.0.1:39856", "ca.crt",
                                     role+".crt", role+".key", "localhost"], cwd=tmp)
            stack.callback(proc.wait)
            stack.callback(proc.terminate)
            time.sleep(.5)
            assert proc.poll() is None
        time.sleep(1.5)
        for size in (100, 1200, 1150, 2048, 50):
            payload = b"x" * size
            app.sendto(payload, ("127.0.0.1", 39855))
            packet, src = echo.recvfrom(4096)
            assert payload == packet
            echo.sendto(packet, src)
            assert app.recv(4096) == payload
        print("Encrypted link round trips passed")


if __name__ == "__main__":
    main()
