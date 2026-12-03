"""Run an isolated TLS RustFS bucket at the host signed by the Backblaze clients."""
import argparse
import base64
from contextlib import contextmanager
import os
from pathlib import Path
import select
import signal
import socket
import socketserver
import subprocess
import threading
import time

REGION = "keptino-test"
HOST = f"s3.{REGION}.backblazeb2.com"
BUCKET = "mobile-interop-bucket"
ACCESS = "test-key-id"
SECRET = "test-app-key"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Tunnel(socketserver.StreamRequestHandler):
    """A CONNECT tunnel to this fixture only. RustFS terminates and verifies TLS/S3."""
    def handle(self):
        self.connection.settimeout(10)
        request = self.rfile.readline(1024).split()
        if len(request) != 3 or request[:2] != [b"CONNECT", f"{self.server.host}:443".encode()]:
            return
        while self.rfile.readline(4096) not in (b"\r\n", b""):
            pass
        with socket.create_connection(("127.0.0.1", self.server.storage_port)) as upstream:
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            peers = [upstream, self.connection]
            while True:
                ready, _, _ = select.select(peers, [], [], 60)
                if not ready:
                    return
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    (upstream if source is self.connection else self.connection).sendall(data)


class Fixture:
    def __init__(self, directory, port, host, region):
        self.directory = Path(directory)
        self.port = port
        self.host = host
        self.region = region

    def request(self, method, key="", body=None):
        url = f"https://{self.host}/{BUCKET}" + ("/" + key if key else "")
        command = ["curl", "--silent", "--show-error", "--fail", "--noproxy", "",
                   "--proxy", f"http://127.0.0.1:{self.port}", "--cacert", str(self.directory / "ca.pem"),
                   "--aws-sigv4", f"aws:amz:{self.region}:s3", "--user", f"{ACCESS}:{SECRET}", "-X", method]
        if body is not None:
            command += ["--data-binary", "@-"]
        return subprocess.run([*command, url], input=body, capture_output=True, check=True).stdout

    def args(self):
        return dict(s3ProxyPort=str(self.port),
                    s3Ca=base64.b64encode((self.directory / "ca.pem").read_bytes()).decode())


@contextmanager
def fixture(directory, host=HOST, region=REGION):
    directory = Path(directory)
    tls = directory / "tls"
    tls.mkdir()
    (directory / "volume").mkdir()
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=directory, check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Keptino test CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={host}", "-keyout", "tls/rustfs_key.pem", "-out", "server.csr")
    (directory / "extensions").write_text(f"subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "2",
            "-extfile", "extensions", "-out", "tls/rustfs_cert.pem")
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Tunnel) as proxy, (directory / "rustfs.log").open("w") as log:
        proxy.daemon_threads = True
        proxy.storage_port = free_port()
        proxy.host = host
        client = Fixture(directory, proxy.server_address[1], host, region)
        command = ["rustfs", "--address", f"127.0.0.1:{proxy.storage_port}", "--console-address",
                   f"127.0.0.1:{free_port()}", "--region", region, "--tls-path", str(tls), str(directory / "volume")]
        with subprocess.Popen(command, stdout=log, stderr=log, env=dict(os.environ,
                              RUSTFS_ACCESS_KEY=ACCESS, RUSTFS_SECRET_KEY=SECRET)) as proc:
            worker = threading.Thread(target=proxy.serve_forever, daemon=True)
            worker.start()
            try:
                for _ in range(150):
                    if proc.poll() is not None:
                        raise RuntimeError((directory / "rustfs.log").read_text()[-3000:])
                    try:
                        with socket.create_connection(("127.0.0.1", proxy.storage_port), timeout=.2):
                            pass
                        client.request("PUT", body=b"")
                        break
                    except (OSError, subprocess.CalledProcessError):
                        time.sleep(.1)
                else:
                    raise RuntimeError("RustFS bucket setup failed: " + (directory / "rustfs.log").read_text()[-3000:])
                yield client
            finally:
                proc.terminate()
                proxy.shutdown()
                worker.join()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", required=True, type=Path)
    args = parser.parse_args()
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    with fixture(args.dir) as client:
        print(f"127.0.0.1:{client.port}", flush=True)
        stop.wait()
