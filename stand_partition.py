"""Loopback-only mTLS relays for isolating live etcd peers on the stand."""
import select
import socket
import socketserver
import ssl
import threading
from contextlib import ExitStack, contextmanager
from urllib.parse import urlsplit


class PeerPartition:
    def __init__(self):
        self.groups = (frozenset("abc"),)

    def split(self, *groups):
        self.groups = tuple(map(frozenset, groups))

    def connected(self, source, target):
        return any(source in group and target in group for group in self.groups)

    @contextmanager
    def relay(self, advertised, upstream, target, tls):
        gate = self
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.verify_mode = ssl.CERT_REQUIRED
        server_tls.load_verify_locations(tls.directory / "mesh-ca.pem")
        identity = tls.directory / target
        server_tls.load_cert_chain(identity / "peer.pem", identity / "peer.key")
        clients = {source: tls.context("mesh", source, "peer") for source in "abc"}

        class Relay(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    self.request.settimeout(3)
                    with ExitStack() as stack:
                        incoming = stack.enter_context(server_tls.wrap_socket(self.request, server_side=True))
                        name = next(
                            (value for group in incoming.getpeercert()["subject"]
                             for attribute, value in group if attribute == "commonName"), "",
                        )
                        source = name.removeprefix("peer-")
                        if name != f"peer-{source}" or source not in clients or not gate.connected(source, target):
                            return
                        raw = stack.enter_context(socket.create_connection(upstream, timeout=3))
                        outgoing = stack.enter_context(clients[source].wrap_socket(raw, server_hostname=upstream[0]))
                        sockets = (incoming, outgoing)
                        while gate.connected(source, target):
                            ready = [sock for sock in sockets if sock.pending()]
                            if not ready:
                                ready, _, _ = select.select(sockets, [], [], 0.1)
                            for sock in ready:
                                data = sock.recv(65536)
                                if not data or not gate.connected(source, target):
                                    return
                                peer = outgoing if sock is incoming else incoming
                                peer.sendall(data)
                except OSError:
                    # Handshake rejection, partition, and peer shutdown all close the stream.
                    return

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

        port = urlsplit(advertised).port
        with Server(("127.0.0.1", port), Relay) as server:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                yield
            finally:
                server.shutdown()
                worker.join()
