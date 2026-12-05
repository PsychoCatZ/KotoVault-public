"""Short-lived certificates for the IPv4 loopback fixture only."""
import base64
import secrets
import shutil
import socket
import ssl
import subprocess
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, build_opener


class StandTLS:
    def __init__(self, directory, openssl):
        self.directory = directory
        self.openssl = openssl
        for authority in ("api", "mesh"):
            self._openssl(
                "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                "-subj", f"/CN=KotoVault local {authority} CA",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", f"{authority}-ca.key", "-out", f"{authority}-ca.pem",
            )
        for node in ("a", "b", "c"):
            self._identity(node, "api", "api", f"api-{node}", "serverAuth", server=True)
            self._identity(node, "peer", "mesh", f"peer-{node}", "serverAuth,clientAuth", server=True)
            self._identity(node, "etcd", "mesh", f"etcd-{node}", "serverAuth", server=True)
            self._identity(node, "client", "mesh", f"api-client-{node}", "clientAuth")
        self._identity("operator", "client", "mesh", "operator", "clientAuth")
        self.opener = build_opener(ProxyHandler({}), HTTPSHandler(context=self.context("api")))

    def _openssl(self, *args):
        subprocess.run(
            [str(self.openssl), *args], cwd=self.directory, check=True, timeout=15,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )

    def _identity(self, folder, name, authority, subject, usage, *, server=False):
        directory = self.directory / folder
        directory.mkdir(exist_ok=True)
        if authority == "mesh" and not (directory / "mesh-ca.pem").exists():
            shutil.copyfile(self.directory / "mesh-ca.pem", directory / "mesh-ca.pem")
        base = f"{folder}/{name}"
        extensions = directory / f"{name}.ext"
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage={usage}\n"
            + ("subjectAltName=IP:127.0.0.1\n" if server else ""), encoding="ascii",
        )
        self._openssl("req", "-new", "-newkey", "ec", "-pkeyopt",
                      "ec_paramgen_curve:prime256v1", "-nodes", "-subj", f"/CN={subject}",
                      "-keyout", base + ".key", "-out", base + ".csr")
        self._openssl("x509", "-req", "-in", base + ".csr", "-days", "1",
                      "-CA", f"{authority}-ca.pem", "-CAkey", f"{authority}-ca.key",
                      "-set_serial", f"0x{secrets.token_hex(16)}",
                      "-extfile", base + ".ext", "-out", base + ".pem")

    def context(self, authority, client_dir=None, identity="client"):
        context = ssl.create_default_context(cafile=self.directory / f"{authority}-ca.pem")
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if client_dir is not None:
            path = self.directory / client_dir
            context.load_cert_chain(path / f"{identity}.pem", path / f"{identity}.key")
        return context

    def trust(self, authority):
        return base64.b64encode((self.directory / f"{authority}-ca.pem").read_bytes()).decode("ascii")

    def verify_transport(self, api, backend, peer):
        def exchange(endpoint, context, hostname="127.0.0.1"):
            port = urlsplit(endpoint).port
            with socket.create_connection(("127.0.0.1", port), timeout=4) as raw:
                with context.wrap_socket(raw, server_hostname=hostname) as connection:
                    connection.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                    return connection.recv(1024)

        assert exchange(backend, self.context("mesh", "operator")).startswith(b"HTTP/")
        assert exchange(peer, self.context("mesh", "b", "peer")).startswith(b"HTTP/")
        for endpoint, context in [
            (backend, self.context("mesh")),
            (peer, self.context("mesh")),
            (peer, self.context("mesh", "operator")),
        ]:
            try:
                reply = exchange(endpoint, context)
            except ssl.SSLError:
                continue
            if reply:
                raise AssertionError("mTLS accepted a connection without the right role")
        try:
            exchange(api, self.context("api"), hostname="wrong.kotovault.test")
        except ssl.SSLCertVerificationError:
            pass
        else:
            raise AssertionError("API accepted a hostname missing from the certificate")
        print("PASS: mTLS requires a certificate with the correct role; API hostname verified", flush=True)


def git_openssl():
    git = shutil.which("git.exe")
    if git is None:
        raise RuntimeError("Git for Windows with OpenSSL is required")
    return (Path(git).resolve().parent.parent / "usr/bin/openssl.exe").resolve(strict=True)
