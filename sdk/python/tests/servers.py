"""Local TLS servers and proxies for the transport tests: certificates from a test CA,
a gateway stand-in that records what reached it, a CONNECT proxy that tunnels, and one
that opens TLS itself (inspection)."""

import datetime
import hashlib
import ipaddress
import socket
import socketserver
import ssl
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


@dataclass
class Cert:
    cert_pem: bytes
    key_pem: bytes
    der: bytes

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.der).hexdigest()

    def context(self, tmp: Path, name: str) -> ssl.SSLContext:
        c, k = tmp / f"{name}.crt", tmp / f"{name}.key"
        c.write_bytes(self.cert_pem)
        k.write_bytes(self.key_pem)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(c, k)
        return ctx


class CA:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pc-gateway-verify test CA")])
        now = datetime.datetime.now(datetime.timezone.utc)
        self.cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(self.key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False)
            .sign(self.key, hashes.SHA256())
        )
        self.pem = self.cert.public_bytes(serialization.Encoding.PEM)

    def issue(self, *names: str, crl: str | None = None) -> Cert:
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        sans = []
        for n in names:
            try:
                sans.append(x509.IPAddress(ipaddress.ip_address(n)))
            except ValueError:
                sans.append(x509.DNSName(n))
        builder = x509.CertificateBuilder()
        if crl:
            dp = x509.DistributionPoint([x509.UniformResourceIdentifier(crl)], None, None, None)
            builder = builder.add_extension(x509.CRLDistributionPoints([dp]), critical=False)
        cert = (
            builder.subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .issuer_name(self.cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(self.key, hashes.SHA256())
        )
        return Cert(
            cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
            cert.public_bytes(serialization.Encoding.DER),
        )

    def client_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ctx.load_verify_locations(cadata=self.pem.decode())
        return ctx


class _Threaded(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


@dataclass
class Gateway:
    """An https server for `name`. Every connection presents the next of `contexts`
    (round robin: replicas behind one name). Records each request line it read, and
    each connection on which TLS finished but no request came."""

    contexts: list
    routes: dict = field(default_factory=dict)  # path -> (status, body)
    delays: dict = field(default_factory=dict)  # path -> seconds to wait before answering
    requests: list = field(default_factory=list)
    silent: list = field(default_factory=list)  # connections that sent no request

    def start(self, plain=False):
        """plain: http, not https (no certificate is presented)."""
        gw = self
        counter = [0]
        lock = threading.Lock()

        class Handler(socketserver.StreamRequestHandler):
            def setup(self):
                if plain:
                    return super().setup()
                with lock:
                    ctx = gw.contexts[counter[0] % len(gw.contexts)]
                    counter[0] += 1
                try:
                    self.request = ctx.wrap_socket(self.request, server_side=True)
                except (ssl.SSLError, OSError):
                    self.request = None
                    return
                super().setup()

            def handle(self):
                if self.request is None:
                    return
                served = 0
                while True:
                    try:
                        line = self.rfile.readline(65536)
                    except (ssl.SSLError, OSError):
                        line = b""
                    if not line:
                        if not served:
                            gw.silent.append(True)
                        return
                    method, path, _ = line.decode().split(" ", 2)
                    length = 0
                    while True:
                        h = self.rfile.readline(65536)
                        if h in (b"\r\n", b"\n", b""):
                            break
                        k, _, v = h.decode().partition(":")
                        if k.strip().lower() == "content-length":
                            length = int(v.strip())
                    if length:
                        self.rfile.read(length)
                    gw.requests.append((method, path))
                    time.sleep(gw.delays.get(path, 0))
                    status, body = gw.routes.get(path, (200, b'{"object":"list","data":[]}'))
                    self.wfile.write(
                        f"HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {len(body)}\r\n\r\n".encode() + body
                    )
                    self.wfile.flush()
                    served += 1

            def finish(self):
                if self.request is not None:
                    try:
                        super().finish()
                    except OSError:
                        pass

        self.server = _Threaded(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def _pipe(a: socket.socket, b: socket.socket):
    def one(src, dst):
        try:
            while True:
                d = src.recv(65536)
                if not d:
                    break
                dst.sendall(d)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    t = threading.Thread(target=one, args=(b, a), daemon=True)
    t.start()
    one(a, b)
    t.join(5)


@dataclass
class Proxy:
    """An HTTP CONNECT proxy. targets maps 'host:port' to a local port. With `inspect`
    (a server SSLContext), it opens the client's TLS itself, as TLS inspection does,
    and records what it read. With `tls` (a server SSLContext), clients reach the proxy
    itself over TLS (an https:// proxy)."""

    targets: dict
    inspect: ssl.SSLContext | None = None
    tls: ssl.SSLContext | None = None
    connects: list = field(default_factory=list)
    heads: list = field(default_factory=list)  # each request's headers, lines
    inspected: list = field(default_factory=list)

    def start(self):
        px = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                sock = self.request
                if px.tls is not None:
                    try:
                        sock = px.tls.wrap_socket(sock, server_side=True)
                    except (ssl.SSLError, OSError):
                        return
                f = sock.makefile("rb")
                line = f.readline().decode()
                head = []
                while (h := f.readline()) not in (b"\r\n", b"\n", b""):
                    head.append(h.decode().strip())
                px.heads.append(head)
                method, target, _ = line.split(" ", 2)
                px.connects.append((method, target))
                if method != "CONNECT" or target not in px.targets:
                    sock.sendall(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n")
                    return
                sock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if px.inspect is not None:
                    try:
                        t = px.inspect.wrap_socket(sock, server_side=True)
                        px.inspected.append(t.recv(65536))
                    except (ssl.SSLError, OSError):
                        px.inspected.append(b"")
                    return
                up = socket.create_connection(("127.0.0.1", px.targets[target]))
                _pipe(sock, up)

        self.server = _Threaded(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
