"""Run the Windows loopback stand against an already built kotovault.exe."""
import base64
import hashlib
import io
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from nacl import bindings, pwhash
from nacl.exceptions import CryptoError
from backup_agent import verified_payload
from stand_tls import StandTLS, git_openssl
from stand_partition import PeerPartition


HTTP = build_opener(ProxyHandler({}))
PHRASE = "synthetic stand sign-in only"
MASTER = b"synthetic stand master password only"
VAULT_ID = secrets.token_bytes(16)


def pack(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def b64(value):
    return base64.b64encode(value).decode("ascii")


def unb64(value):
    return base64.b64decode(value, validate=True)


def seal(key, purpose, value):
    nonce = secrets.token_bytes(24)
    return nonce + bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
        value, b"KotoVault/v1/" + VAULT_ID + purpose, nonce, key
    )


def opened(key, purpose, envelope):
    return bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
        envelope[24:], b"KotoVault/v1/" + VAULT_ID + purpose, envelope[:24], key
    )


def wrapping_key(master, salt):
    return pwhash.argon2id.kdf(32, master, salt, opslimit=3, memlimit=64 * 1024**2)


def subkey(root, index):
    # libsodium crypto_kdf's BLAKE2b construction, with separate subkey IDs.
    return hashlib.blake2b(
        key=root, digest_size=32, salt=index.to_bytes(8, "little"), person=b"KotoVlt1"
    ).digest()


def request(url, path, *, token=None, data=None, method=None, opener=HTTP):
    call = Request(url + path, data=data, method=method)
    if token:
        call.add_header("Authorization", "Bearer " + token)
    if data is not None:
        call.add_header("Content-Type", "application/json")
    with opener.open(call, timeout=7) as reply:
        return json.load(reply)


def expect_http(status, callback):
    try:
        callback()
    except HTTPError as error:
        if error.code == status:
            return
        raise
    raise AssertionError(f"expected HTTP {status}")


def login(url, *, opener=HTTP):
    return request(url, "/v1/login", data=pack({"phrase": PHRASE}), opener=opener)["token"]


def bundle(wraps, root, sequence, previous, records):
    manifest = pack({"sequence": sequence, "previous": previous, "records": records})
    return pack({**wraps, "manifest": b64(seal(subkey(root, 1), b"manifest", manifest))})


def unlock(state, master):
    envelope = json.loads(unb64(state["manifest"]))
    root = opened(
        wrapping_key(master, unb64(envelope["salt"])),
        b"master",
        unb64(envelope["master"]),
    )
    manifest = json.loads(opened(subkey(root, 1), b"manifest", unb64(envelope["manifest"])))
    if set(state["records"]) != set(manifest["records"]):
        raise ValueError("incomplete vault snapshot")
    records = {}
    for record_id, descriptor in manifest["records"].items():
        cipher = unb64(state["records"][record_id])
        if hashlib.sha256(cipher).hexdigest() != descriptor["sha256"]:
            raise ValueError("record envelope mismatch")
        context = b"record/" + bytes.fromhex(record_id) + descriptor["version"].to_bytes(8, "big")
        records[record_id] = json.loads(opened(subkey(root, 2), context, cipher))
    return root, records


def write(url, token, body, *, opener=HTTP):
    return request(url, "/v1/vault", token=token, data=body, method="PUT", opener=opener)["revision"]


def wait_ready(url, process, name, *, opener=HTTP):
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError(f"stand node {name} exited with code {process.returncode}")
        try:
            expect_http(401, lambda: request(url, "/v1/vault", opener=opener))
            return
        except (URLError, TimeoutError):
            time.sleep(0.2)
    raise RuntimeError(f"stand node {name} readiness timed out")


def stop(process):
    if process.poll() is None:
        process.terminate()
    process.wait(timeout=10)


def ports(count=9):
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


def initialize(url, token, *, recovery=None, opener=HTTP):
    salt = secrets.token_bytes(16)
    root = secrets.token_bytes(32)
    if recovery is None:
        recovery = secrets.token_bytes(32)
    wraps = {
        "salt": b64(salt),
        "master": b64(seal(wrapping_key(MASTER, salt), b"master", root)),
        "recovery": b64(seal(recovery, b"recovery", root)),
    }
    empty = bundle(wraps, root, 0, None, {})
    seed = pack({"id": secrets.token_hex(16), "base": 0, "manifest": b64(empty)})
    write(url, token, seed, opener=opener)
    return wraps, empty


def exercise(urls, nodes):
    a, b, c = urls
    expect_http(401, lambda: request(a, "/v1/login", data=pack({"phrase": "wrong"})))
    token = login(a)
    wraps, empty = initialize(a, token)

    state = request(b, "/v1/vault", token=token)
    try:
        unlock(state, b"incorrect synthetic master")
    except CryptoError:
        pass
    else:
        raise AssertionError("incorrect master authenticated")
    root, records = unlock(state, MASTER)
    assert not records
    print("PASS: login on A, session and unlock on B")

    entry = {
        "title": "Стендовая запись KotoVault",
        "content": "synthetic-private-key-marker\r\n  line two\n",
        "project": "KotoVault synthetic",
        "tags": ["test"],
        "comment": "Вымышленная запись",
    }
    record_id = secrets.token_hex(16)
    context = b"record/" + bytes.fromhex(record_id) + (1).to_bytes(8, "big")
    record = seal(subkey(root, 2), context, pack(entry))
    manifest = bundle(
        wraps, root, 1, hashlib.sha256(empty).hexdigest(),
        {record_id: {"version": 1, "sha256": hashlib.sha256(record).hexdigest()}},
    )
    mutation = pack({
        "id": secrets.token_hex(16), "base": state["revision"],
        "manifest": b64(manifest), "record_id": record_id, "record": b64(record),
    })
    committed = write(b, token, mutation)

    read_token = login(c)
    saved = request(c, "/v1/vault", token=read_token)
    assert saved["revision"] == committed
    assert unlock(saved, MASTER)[1] == {record_id: entry}
    for wire_object in [unb64(saved["manifest"]), unb64(saved["records"][record_id])]:
        assert b"synthetic-private-key-marker" not in wire_object
        assert entry["title"].encode() not in wire_object
    print("PASS: save on B, fresh login and exact multiline read on C")

    stop(nodes[1])
    assert write(c, token, mutation) == committed
    readable = request(a, "/v1/vault", token=read_token)
    assert readable["revision"] == committed
    assert unlock(readable, MASTER)[1] == {record_id: entry}
    print("PASS: B stopped, receipt replay on C and confirmed read on A")


def exercise_failover(urls, nodes, directory, dart, index):
    initialize(urls[0], login(urls[0]))
    addresses = ",".join([urls[index], *(url for i, url in enumerate(urls) if i != index)])
    first_operation = "write" if index == 1 else "read"
    client_dir = Path(__file__).resolve().parent / "client"
    process = subprocess.Popen(
        [str(dart), "run", "tool/failover_probe.dart", addresses, VAULT_ID.hex(),
         str(directory), first_operation],
        cwd=client_dir,
    )
    try:
        deadline = time.monotonic() + 90
        while not (directory / "ready").exists():
            if process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("Dart client did not save its initial entry")
            time.sleep(0.1)
        stop(nodes[index])
        (directory / "stopped").touch()
        if process.wait(timeout=55) != 0:
            raise RuntimeError("Dart client failed after the preferred node stopped")
        print(f"PASS: node {'ABC'[index]} stopped, first operation {first_operation}, "
              "both records read from the surviving quorum", flush=True)
    finally:
        stop(process)


@contextmanager
def stand_proxy(upstream, writes=None, *, drop_write_reply=False, tls=None, rewrite=None,
                interrupt_write=None):
    class Proxy(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def payload(self):
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                chunks = bytearray()
                while True:
                    size = int(self.rfile.readline(128).split(b";", 1)[0].strip(), 16)
                    if not size:
                        if self.rfile.readline(128) != b"\r\n":
                            raise ValueError("unexpected chunked trailer")
                        return bytes(chunks)
                    if size < 0 or len(chunks) + size > 900 * 1024:
                        raise ValueError("invalid test payload size")
                    chunks.extend(self.rfile.read(size))
                    if self.rfile.read(2) != b"\r\n":
                        raise ValueError("invalid test chunk")
            length = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(length) if length else None

        def forward(self):
            body = self.payload()
            headers = {
                name: self.headers[name]
                for name in ("Authorization", "Content-Type") if name in self.headers
            }
            host = urlsplit(upstream).netloc
            upstream_connection = (
                HTTPSConnection(host, timeout=7, context=tls.context("api"))
                if tls else HTTPConnection(host, timeout=7)
            )
            with closing(upstream_connection) as connection:
                if self.command == "PUT" and interrupt_write is not None and not writes:
                    connection.putrequest(self.command, self.path)
                    for name, value in headers.items():
                        connection.putheader(name, value)
                    connection.putheader("Content-Length", str(len(body)))
                    connection.endheaders(body[:len(body) // 2])
                    connection.close()
                    interrupt_write()
                    writes.append((body, headers.get("Authorization"), None, None))
                    self.close_connection = True
                    self.connection.shutdown(socket.SHUT_RDWR)
                    return
                connection.request(self.command, self.path, body, headers)
                reply = connection.getresponse()
                content = reply.read()
                status = reply.status
                content_type = reply.getheader("Content-Type", "application/octet-stream")
            if self.command == "PUT" and writes is not None:
                writes.append((body, headers.get("Authorization"), status, content))
                if drop_write_reply and len(writes) == 1 and status == 200:
                    self.close_connection = True
                    self.connection.shutdown(socket.SHUT_RDWR)
                    return
            if rewrite is not None and self.command == "GET" and status == 200:
                content = rewrite(self.path, content)
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        do_GET = do_POST = do_PUT = forward

    with HTTPServer(("127.0.0.1", 0), Proxy) as server:
        if tls:
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
            tls_context.load_cert_chain(tls.directory / "a/api.pem", tls.directory / "a/api.key")
            server.socket = tls_context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            yield f"{'https' if tls else 'http'}://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join()


def exercise_lost_reply(urls, dart, *, before_commit=False, tls=None):
    opener = tls.opener if tls else HTTP
    token = login(urls[0], opener=opener)
    initialize(urls[0], token, opener=opener)
    baseline = request(urls[2], "/v1/vault", token=token, opener=opener)

    def check_before_retry():
        # A received an unfinished HTTP body. Keep the frontend connection
        # open until C confirms that the shared snapshot is still unchanged.
        assert request(urls[2], "/v1/vault", token=token, opener=opener) == baseline
        print("PASS: A received only part of the PUT; C is unchanged before retry", flush=True)

    first_writes, retries = [], []
    with stand_proxy(urls[0], first_writes, tls=tls, drop_write_reply=not before_commit,
                     interrupt_write=check_before_retry if before_commit else None) as first, \
            stand_proxy(urls[1], retries, tls=tls) as second:
        client_dir = Path(__file__).resolve().parent / "client"
        trust = [tls.trust("api")] if tls else []
        subprocess.run(
            [str(dart), "run", "tool/lost_reply_probe.dart",
             ",".join((first, second, urls[2])), VAULT_ID.hex(), *trust],
            cwd=client_dir, check=True, timeout=105,
        )

    assert len(first_writes) == len(retries) == 1, "expected exactly one initial PUT and one retry"
    initial_body, initial_session, initial_status, initial_receipt = first_writes[0]
    retry_body, retry_session, retry_status, retry_receipt = retries[0]
    assert initial_body == retry_body and initial_session == retry_session, "retry changed request"
    assert retry_status == 200, "the second server must confirm the operation"
    if before_commit:
        assert initial_status is None and initial_receipt is None
    else:
        assert initial_status == 200, "the first server must confirm the operation"
        assert initial_receipt == retry_receipt, "retry must return the original receipt"
    operation = json.loads(initial_body)
    receipt = json.loads(retry_receipt)
    snapshot = request(urls[2], "/v1/vault", token=token, opener=opener)
    assert snapshot["revision"] == receipt["revision"], "manifest revision changed on retry"
    _, entries = unlock(snapshot, MASTER)
    assert list(entries) == [operation["record_id"]], "expected exactly one persisted record"
    assert entries[operation["record_id"]]["content"] == "synthetic lost reply\r\n  second line\n"
    if before_commit:
        assert receipt["revision"] > baseline["revision"]
        print("PASS: B committed the unchanged retry; C has exactly one record", flush=True)
    else:
        print(f"PASS: A committed revision {receipt['revision']}, response dropped, "
              "B returned the identical receipt, C has one record at the same revision", flush=True)


def exercise_write_interruption(executable, dart):
    stand_dir = Path(__file__).resolve().parent / ".koto-stand"
    stand_dir.mkdir(exist_ok=True)
    with stand_directory(stand_dir) as directory:
        tls = StandTLS(Path(directory), git_openssl())
        with working_cluster(executable, tls=tls) as (urls, _, _, _, _, _):
            exercise_lost_reply(urls, dart, before_commit=True, tls=tls)


@contextmanager
def stand_directory(root):
    directory = tempfile.TemporaryDirectory(prefix="kotovault-stand-", dir=root)
    try:
        yield directory.name
    finally:
        for attempt in range(6):
            try:
                directory.cleanup()
                break
            except OSError as error:
                if getattr(error, "winerror", None) not in (5, 32, 145) or attempt == 5:
                    raise
                time.sleep(0.25)


def exercise_consistency(urls, etcd, nodes, start_node, directory, dart):
    initialize(urls[0], login(urls[0]))
    process = subprocess.Popen(
        [str(dart), "run", "tool/consistency_probe.dart", ",".join(urls),
         VAULT_ID.hex(), str(directory)],
        cwd=Path(__file__).resolve().parent / "client",
    )

    def wait_marker(name):
        deadline = time.monotonic() + 90
        while not (directory / name).exists():
            if process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"Consistency probe did not reach {name}")
            time.sleep(0.1)

    try:
        wait_marker("ready")
        stop(nodes[1])
        stop(nodes[2])
        (directory / "no-quorum").touch()
        wait_marker("checked")
        second = start_node(1)
        wait_ready(urls[1], second, "b")
        (directory / "quorum-restored").touch()
        if process.wait(timeout=45) != 0:
            raise RuntimeError("Client did not recover after quorum was restored")
        expected = request(urls[0], "/v1/vault", token=login(urls[0]))
        _, records = unlock(expected, MASTER)
        assert len(records) == 1 and next(iter(records.values()))["content"] == "after quorum"
        third = start_node(2)
        wait_ready(urls[2], third, "c")
        # Serializable range reads that member's own applied state.
        query = pack({"key": b64(b"/kotovault/v1/manifest"), "serializable": True})
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            result = request(etcd[2], "/v3/kv/range", data=query)
            rows = result.get("kvs", [])
            if rows and int(rows[0]["mod_revision"]) == expected["revision"]:
                assert rows[0]["value"] == expected["manifest"]
                record_id, ciphertext = next(iter(expected["records"].items()))
                local_record = request(etcd[2], "/v3/kv/range", data=pack({
                    "key": b64(f"/kotovault/v1/records/{record_id}".encode()),
                    "serializable": True,
                }))["kvs"][0]
                assert local_record["value"] == ciphertext
                assert int(local_record["mod_revision"]) == expected["revision"]
                break
            time.sleep(0.25)
        else:
            raise AssertionError("C did not apply the confirmed manifest")
        print("PASS: restarted C applied the confirmed manifest and record locally", flush=True)
    finally:
        stop(process)


@contextmanager
def working_cluster(executable, *, backup_auth=None, with_account=True, tls=None, partition=None,
                    pilot=False):
    allocated = ports(12 if partition else 9)
    scheme = "https" if tls else "http"
    urls = [f"{scheme}://127.0.0.1:{port}" for port in allocated[:3]]
    etcd = [f"{scheme}://127.0.0.1:{port}" for port in allocated[3:6]]
    peers = [f"{scheme}://127.0.0.1:{port}" for port in allocated[6:9]]
    names = ("a", "b", "c")
    initial = ",".join(f"{name}={peer}" for name, peer in zip(names, peers))
    common = ["-endpoints", ",".join(etcd)]
    shared = [*common, "-tls-dir", str(tls.directory / "operator")] if tls else [
        *common, "-insecure-local-stand"]
    pilot_flags = ["-pilot"] if pilot else []
    shared += pilot_flags
    backup_flags = (["-backup-auth-file", str(backup_auth), "-vault-id", VAULT_ID.hex()]
                    if backup_auth is not None else [])
    cluster = secrets.token_hex(16)
    stand_dir = Path(__file__).resolve().parent / ".koto-stand"
    stand_dir.mkdir(exist_ok=True)
    with stand_directory(stand_dir) as directory, ExitStack() as stack:
        if partition:
            for name, peer, port in zip(names, peers, allocated[9:]):
                stack.enter_context(partition.relay(peer, ("127.0.0.1", port), name, tls))

        def start_node(index):
            name = names[index]
            flags = [*common, "-tls-dir", str(tls.directory / name), *pilot_flags] if tls else shared
            if partition:
                # With client RPC confined to the local member, the API cannot
                # bypass a peer partition through its remote etcd endpoints.
                flags = ["-endpoints", etcd[index], "-tls-dir", str(tls.directory / name),
                         "-peer-listen", f"{scheme}://127.0.0.1:{allocated[9 + index]}"]
            output = stack.enter_context(open(Path(directory) / f"{name}.log", "a+"))
            process = subprocess.Popen(
                [str(executable), *flags, *backup_flags, "-name", name,
                 "-dir", str(Path(directory) / name), "-api", urls[index].split("//")[1],
                 "-peer", peers[index], "-etcd", etcd[index], "-peers", initial,
                 "-cluster-token", cluster],
                stdout=output, stderr=subprocess.STDOUT,
            )
            stack.callback(stop, process)
            return process

        nodes = [start_node(index) for index in range(len(names))]
        try:
            for url, process, name in zip(urls, nodes, names):
                wait_ready(url, process, name, opener=tls.opener if tls else HTTP)
            if tls:
                tls.verify_transport(urls[0], etcd[0], peers[0])
            if with_account:
                subprocess.run([str(executable), *shared, "-bootstrap"],
                               input=PHRASE.encode(), check=True, timeout=15)
            yield urls, etcd, nodes, start_node, Path(directory), shared
        except Exception:
            for name in names:
                details = (Path(directory) / f"{name}.log").read_text(
                    encoding="utf-8", errors="replace"
                )
                if details:
                    print(f"Node {name}:\n{details[-3000:]}", file=sys.stderr)
            raise


def run(executable, serve=False, dart=None, failed_index=None, lost_reply=False, consistency=False):
    with working_cluster(executable) as (urls, etcd, nodes, start_node, directory, _):
        if consistency:
            exercise_consistency(urls, etcd, nodes, start_node, directory, dart)
        elif lost_reply:
            exercise_lost_reply(urls, dart)
        elif dart is not None:
            exercise_failover(urls, nodes, directory, dart, failed_index)
        elif serve:
            initialize(urls[0], login(urls[0]))
            print(json.dumps({"urls": urls, "vaultId": VAULT_ID.hex()}), flush=True)
            while all(process.poll() is None for process in nodes):
                time.sleep(0.5)
            raise RuntimeError("stand member exited")
        else:
            exercise(urls, nodes)


def append_backup_fixture(url, token, title, content, *, opener=HTTP,
                          project="Backup test", tags=("synthetic",), comment="fixture"):
    state = request(url, "/v1/vault", token=token, opener=opener)
    body = fixture_mutation(state, title, content, project, tags, comment)
    return write(url, token, body, opener=opener)


def fixture_mutation(state, title, content, project="", tags=(), comment=""):
    envelope = json.loads(unb64(state["manifest"]))
    root, _ = unlock(state, MASTER)
    manifest = json.loads(opened(subkey(root, 1), b"manifest", unb64(envelope["manifest"])))
    record_id = secrets.token_hex(16)
    context = b"record/" + bytes.fromhex(record_id) + (1).to_bytes(8, "big")
    cipher = seal(subkey(root, 2), context, pack({
        "title": title, "content": content, "project": project,
        "tags": tags, "comment": comment,
    }))
    manifest["records"][record_id] = {"version": 1, "sha256": hashlib.sha256(cipher).hexdigest()}
    updated = bundle(envelope, root, manifest["sequence"] + 1,
                     hashlib.sha256(unb64(state["manifest"])).hexdigest(), manifest["records"])
    return pack({
        "id": secrets.token_hex(16), "base": state["revision"], "manifest": b64(updated),
        "record_id": record_id, "record": b64(cipher),
    })


def backup_and_restore(executable, flutter, android_device=None, adb=None, *, pilot=False):
    project = Path(__file__).resolve().parent
    stand_dir = project / ".koto-stand"
    stand_dir.mkdir(exist_ok=True)
    with stand_directory(stand_dir) as work:
        work = Path(work)
        tls = StandTLS(work, git_openssl())
        reserves = [work / name for name in ("R1", "R2")]
        digests = []
        for reserve in reserves:
            reserve.mkdir()
            token = secrets.token_hex(32)
            (reserve / "token").write_text(token, encoding="ascii")
            digests.append(hashlib.sha256(token.encode()).hexdigest())
        auth = work / "approved-digests"
        auth.write_text("\n".join(digests), encoding="ascii")

        def capture(url, reserve, history="history"):
            output = subprocess.check_output(
                [sys.executable, str(project / "backup_agent.py"), "--endpoint", url,
                 "--token-file", str(reserve / "token"), "--vault-id", VAULT_ID.hex(),
                 "--destination", str(reserve / history), "--ca-file", str(work / "api-ca.pem"),
                 *(["--pilot"] if pilot else [])],
                text=True, timeout=15,
            )
            return Path(output.strip())

        opener = tls.opener
        with working_cluster(executable, backup_auth=auth, tls=tls, pilot=pilot) as (urls, _, _, _, _, _):
            token = login(urls[0], opener=opener)
            initialize(urls[0], token, recovery=b"K" * 32, opener=opener)
            expect_http(401, lambda: request(urls[0], "/v1/backup/export", token=token, opener=opener))
            for url, reserve in zip(urls, reserves):
                backup_token = (reserve / "token").read_text(encoding="ascii")
                expect_http(401, lambda: request(url, "/v1/vault", token=backup_token, opener=opener))
            first_revision = append_backup_fixture(urls[0], token, "Backup one", "first\r\n  line\n", opener=opener)
            previous = [capture(url, reserve) for url, reserve in zip(urls, reserves)]
            final_revision = append_backup_fixture(urls[1], token, "Backup two", "second\n  line\r\n", opener=opener)
            archives = [capture(url, reserve) for url, reserve in zip(urls, reserves)]
        print("PASS: original cluster stopped; R1 and R2 each hold two revisions", flush=True)

        for reserve, earlier, latest in zip(reserves, previous, archives):
            assert len(list((reserve / "history").glob("*.json"))) == 2
            assert json.loads(verified_payload(earlier, VAULT_ID.hex()))["revision"] == first_revision
            assert json.loads(verified_payload(latest, VAULT_ID.hex()))["revision"] == final_revision
        # A damaged checksum must fail before anything is sent to the restore command.
        bad = work / "damaged.json"
        altered = json.loads(archives[0].read_text(encoding="utf-8"))
        altered["sha256"] = "0" * 64
        bad.write_text(json.dumps(altered), encoding="utf-8")
        try:
            verified_payload(bad, VAULT_ID.hex())
        except ValueError:
            pass
        else:
            raise AssertionError("corrupt archive passed validation")

        for reserve, archive in zip(reserves, archives):
            with working_cluster(executable, with_account=False, backup_auth=auth, tls=tls,
                                 pilot=pilot) as (urls, _, _, _, _, shared):
                payload = verified_payload(archive, VAULT_ID.hex())
                subprocess.run([str(executable), *shared, "-restore", "-vault-id", VAULT_ID.hex()],
                               input=payload, check=True, timeout=15)
                subprocess.run([str(executable), *shared, "-bootstrap"],
                               input=b"fresh restored stand sign-in only", check=True, timeout=15)
                def sign_in(url, phrase):
                    return request(url, "/v1/login", data=pack({"phrase": phrase}), opener=opener)["token"]

                def snapshot(url, session):
                    return request(url, "/v1/vault", token=session, opener=opener)

                for url in urls:
                    expect_http(401, lambda: snapshot(url, token))
                    expect_http(401, lambda: login(url, opener=opener))

                def open_client(device, phase):
                    with ExitStack() as stack:
                        addresses = ",".join(urls)
                        if device != "windows":
                            android_urls = [urls[1], urls[0], urls[2]] if pilot else [urls[1]]
                            addresses = ",".join(android_urls)
                            for url in android_urls:
                                port = f"tcp:{urlsplit(url).port}"
                                subprocess.run([str(adb), "-s", device, "reverse", port, port], check=True, timeout=10)
                                stack.callback(subprocess.run, [str(adb), "-s", device, "reverse", "--remove", port],
                                               check=True, timeout=10)
                        subprocess.run([
                            str(flutter), "test", "--no-pub", "-d", device,
                            "integration_test/backup_restore_test.dart",
                            f"--dart-define=KOTO_VAULT_ID={VAULT_ID.hex()}",
                            f"--dart-define=KOTO_URLS={addresses}",
                            f"--dart-define=KOTO_TLS_CA_PEM_B64={tls.trust('api')}",
                            f"--dart-define=KOTO_RESTORE_SOURCE={reserve.name}",
                            f"--dart-define=KOTO_RESTORE_PHASE={phase}",
                            f"--dart-define=KOTO_PILOT={'true' if pilot else 'false'}",
                        ], cwd=project / "client", check=True, timeout=240)

                open_client(android_device or "windows", "open")
                print(f"PASS: fresh client opened both records restored from {reserve.name}", flush=True)
                if not android_device:
                    continue
                restored_phrase = "fresh restored stand sign-in only"
                reset_phrase = "synthetic reset restored sign-in"
                old_session = sign_in(urls[0], restored_phrase)
                before = snapshot(urls[2], old_session)
                subprocess.run([str(executable), *shared, "-reset-login"],
                               input=reset_phrase.encode(), check=True, timeout=15)
                for url in urls:
                    expect_http(401, lambda: sign_in(url, restored_phrase))
                    expect_http(401, lambda: snapshot(url, old_session))
                new_session = sign_in(urls[2], reset_phrase)
                assert snapshot(urls[2], new_session) == before
                open_client("windows", "recover")
                open_client(android_device, "verify")
                after = snapshot(urls[2], new_session)
                assert after["manifest"] != before["manifest"]
                assert all(after["records"][key] == value for key, value in before["records"].items())
                assert len(after["records"]) == 3
                for url, destination in zip(urls, reserves):
                    latest = capture(url, destination, history=f"rehearsal-{reserve.name}")
                    exported = json.loads(verified_payload(latest, VAULT_ID.hex()))
                    assert all(exported[key] == after[key] for key in ("revision", "manifest", "records"))
                print(f"PASS: {reserve.name} reset login, recovered master, cross-device write and both new exports", flush=True)


def exercise_access(executable, flutter, android_device, adb):
    with working_cluster(executable) as (urls, _, _, _, _, shared):
        token = login(urls[0])
        initialize(urls[0], token, recovery=b"K" * 32)
        append_backup_fixture(urls[0], token, "Access recovery fixture",
                              "synthetic recovery\r\n  second line\n")
        before = request(urls[0], "/v1/vault", token=token)
        project = Path(__file__).resolve().parent

        def flutter_test(device, phase, addresses):
            subprocess.run(
                [str(flutter), "test", "--no-pub", "-d", device,
                 "integration_test/access_recovery_test.dart",
                 f"--dart-define=KOTO_VAULT_ID={VAULT_ID.hex()}",
                 f"--dart-define=KOTO_URLS={addresses}",
                 f"--dart-define=KOTO_ACCESS_PHASE={phase}"],
                cwd=project / "client", check=True, timeout=360,
            )

        port = f"tcp:{urlsplit(urls[1]).port}"
        subprocess.run([str(adb), "-s", android_device, "reverse", port, port],
                       check=True, timeout=10)
        try:
            flutter_test(android_device, "new-device", urls[1])
        finally:
            subprocess.run([str(adb), "-s", android_device, "reverse", "--remove", port],
                           check=True, timeout=10)

        subprocess.run([str(executable), *shared, "-reset-login"],
                       input=b"synthetic reset sign-in only", check=True, timeout=15)
        for url in urls:
            expect_http(401, lambda: request(url, "/v1/vault", token=token))
            expect_http(401, lambda: login(url))
        new_token = request(urls[2], "/v1/login",
                            data=pack({"phrase": "synthetic reset sign-in only"}))["token"]
        assert request(urls[2], "/v1/vault", token=new_token) == before
        print("PASS: login reset revoked the old session and preserved the snapshot", flush=True)

        flutter_test("windows", "recover", ",".join(urls))
        after = request(urls[2], "/v1/vault", token=new_token)
        assert after["records"] == before["records"], "recovery changed record ciphertext"
        assert after["manifest"] != before["manifest"]
        print("PASS: recovery replaced the master envelope and preserved record ciphertext", flush=True)


def exercise_initial_setup(executable, flutter):
    with working_cluster(executable) as (urls, _, _, _, _, _):
        project = Path(__file__).resolve().parent
        subprocess.run(
            [str(flutter), "test", "--no-pub", "-d", "windows",
             "integration_test/initial_setup_test.dart",
             f"--dart-define=KOTO_VAULT_ID={VAULT_ID.hex()}",
             f"--dart-define=KOTO_URLS={','.join(urls)}",
             f"--dart-define=KOTO_CAPTURE_PYTHON={sys.executable}",
             f"--dart-define=KOTO_CAPTURE_PROBE={project / 'client/tool/windows_capture_probe.py'}"],
            cwd=project / "client", check=True, timeout=240,
        )


def exercise_tls(executable, flutter, android_device, adb, *, pilot=False):
    project = Path(__file__).resolve().parent
    stand_dir = project / ".koto-stand"
    stand_dir.mkdir(exist_ok=True)
    with stand_directory(stand_dir) as directory:
        tls = StandTLS(Path(directory), git_openssl())
        devices = ("windows", android_device, "windows") if pilot else ("windows", android_device)
        for selected, device in enumerate(devices):
            with working_cluster(executable, tls=tls, pilot=pilot) as (urls, _, nodes, _, _, _):
                initialize(urls[0], login(urls[0], opener=tls.opener), opener=tls.opener)
                survivor = urls[(selected + 1) % len(urls)]
                observer = login(survivor, opener=tls.opener)
                ordered = [urls[selected], *(url for i, url in enumerate(urls) if i != selected)]
                with ExitStack() as stack:
                    if device != "windows":
                        for url in urls:
                            port = f"tcp:{urlsplit(url).port}"
                            subprocess.run([str(adb), "-s", device, "reverse", port, port],
                                           check=True, timeout=10)
                            stack.callback(subprocess.run, [str(adb), "-s", device, "reverse", "--remove", port],
                                           check=True, timeout=10)
                    process = subprocess.Popen(
                        [str(flutter), "test", "--no-pub", "-d", device,
                         "integration_test/tls_failover_test.dart",
                         f"--dart-define=KOTO_VAULT_ID={VAULT_ID.hex()}",
                         f"--dart-define=KOTO_URLS={','.join(ordered)}",
                         f"--dart-define=KOTO_TLS_CA_PEM_B64={tls.trust('api')}",
                         f"--dart-define=KOTO_WRONG_TLS_CA_PEM_B64={tls.trust('mesh')}",
                         f"--dart-define=KOTO_PILOT={'true' if pilot else 'false'}"],
                        cwd=project / "client",
                    )
                    stack.callback(stop, process)
                    deadline = time.monotonic() + 300
                    while True:
                        if process.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError(f"{device} did not save its initial HTTPS entry")
                        saved = request(survivor, "/v1/vault", token=observer, opener=tls.opener)
                        if saved["records"]:
                            break
                        time.sleep(0.5)
                    stop(nodes[selected])
                    if process.wait(timeout=55) != 0:
                        raise RuntimeError(f"{device} did not recover from the node failure")
                    final = request(survivor, "/v1/vault", token=observer, opener=tls.opener)
                    assert len(final["records"]) == 2, "expected two records in the surviving quorum"
                    print(f"PASS: {device} rejected the wrong CA and read/wrote after node {'ABC'[selected]} stopped",
                          flush=True)


def exercise_idle_lock(executable, flutter, android_device, adb, *, lifecycle=False, clipboard=False):
    project = Path(__file__).resolve().parent
    stand_dir = project / ".koto-stand"
    stand_dir.mkdir(exist_ok=True)
    with stand_directory(stand_dir) as directory:
        tls = StandTLS(Path(directory), git_openssl())
        with working_cluster(executable, tls=tls) as (urls, _, _, _, _, _):
            token = login(urls[0], opener=tls.opener)
            initialize(urls[0], token, opener=tls.opener)
            title = "Lifecycle lock fixture" if lifecycle else "Idle lock fixture"
            content = "synthetic lifecycle lock" if lifecycle else "synthetic idle lock"
            if clipboard:
                title, content = "Clipboard fixture", "synthetic clipboard"
            append_backup_fixture(urls[0], token, title,
                                  content + "\r\n  second line\n", opener=tls.opener)
            for device, url in zip(("windows", android_device), urls):
                with ExitStack() as stack:
                    if device != "windows":
                        port = f"tcp:{urlsplit(url).port}"
                        subprocess.run([str(adb), "-s", device, "reverse", port, port],
                                       check=True, timeout=10)
                        stack.callback(subprocess.run, [str(adb), "-s", device, "reverse", "--remove", port],
                                       check=True, timeout=10)
                    test = "lifecycle_lock_test.dart" if lifecycle else "idle_lock_test.dart"
                    if clipboard:
                        test = "clipboard_test.dart"
                    # The probe targets the Windows test app's HWND, never the desktop session.
                    args = [
                        str(flutter), "test", "--no-pub", "-d", device, f"integration_test/{test}",
                        f"--dart-define=KOTO_VAULT_ID={VAULT_ID.hex()}",
                        f"--dart-define=KOTO_URL={url}",
                        f"--dart-define=KOTO_TLS_CA_PEM_B64={tls.trust('api')}",
                    ]
                    if lifecycle and device == "windows":
                        args += [f"--dart-define=KOTO_LIFECYCLE_PYTHON={sys.executable}",
                                 f"--dart-define=KOTO_LIFECYCLE_PROBE={project / 'client/tool/windows_lifecycle_probe.py'}"]
                    if lifecycle and device != "windows":
                        process = subprocess.Popen(args, cwd=project / "client")
                        stack.callback(stop, process)
                        background_android(adb, device, process, urls[2], token, tls.opener)
                        if process.wait(timeout=45) != 0:
                            raise RuntimeError("Android did not lock after backgrounding")
                    else:
                        subprocess.run(args, cwd=project / "client", check=True, timeout=300)


def background_android(adb, device, process, url, token, opener):
    deadline = time.monotonic() + 270
    while True:
        if process.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError("Android did not open the record before backgrounding")
        if len(request(url, "/v1/vault", token=token, opener=opener)["records"]) == 2:
            break
        time.sleep(0.5)

    def shell(*args):
        return subprocess.check_output([str(adb), "-s", device, "shell", *args],
                                       text=True, timeout=10)

    package = "rf.kotification.kotovault"

    def foreground():
        return any(package in line for line in shell("dumpsys", "activity", "activities").splitlines()
                   if "topResumedActivity" in line or "mResumedActivity" in line)

    assert foreground(), "KotoVault must be in the foreground before pressing Home"
    shell("input", "keyevent", "KEYCODE_HOME")
    for _ in range(20):
        if not foreground():
            break
        time.sleep(0.2)
    else:
        raise RuntimeError("KotoVault did not move to the background")
    time.sleep(0.7)
    shell("am", "start", "-n", f"{package}/.MainActivity")
    for _ in range(20):
        if foreground():
            break
        time.sleep(0.2)
    else:
        raise RuntimeError("KotoVault did not return to the foreground")
    print("PASS: ADB sent Home, observed KotoVault leave foreground, and resumed the activity", flush=True)


def exercise_search_delete(executable, flutter, android_device, adb, *, multiline=False):
    project = Path(__file__).resolve().parent
    stand_dir = project / ".koto-stand"
    stand_dir.mkdir(exist_ok=True)
    with stand_directory(stand_dir) as directory:
        tls = StandTLS(Path(directory), git_openssl())
        with working_cluster(executable, tls=tls) as (urls, _, _, _, _, _):
            token = login(urls[0], opener=tls.opener)
            initialize(urls[0], token, opener=tls.opener)
            append_backup_fixture(urls[0], token, "Архив Атлас", "synthetic violet",
                                  opener=tls.opener)
            append_backup_fixture(urls[0], token, "Рабочая запись", "synthetic remaining",
                                  opener=tls.opener)
            seed = request(urls[2], "/v1/vault", token=token, opener=tls.opener)
            _, initial = unlock(seed, MASTER)
            removed_id = next(key for key, entry in initial.items() if entry["title"] == "Архив Атлас")

            test = "multiline_clipboard_test.dart" if multiline else "search_delete_test.dart"

            def args(device, url):
                return [str(flutter), "test", "--no-pub", "-d", device,
                        f"integration_test/{test}",
                        f"--dart-define=KOTO_VAULT_ID={VAULT_ID.hex()}",
                        f"--dart-define=KOTO_URL={url}",
                        f"--dart-define=KOTO_TLS_CA_PEM_B64={tls.trust('api')}"]

            with ExitStack() as stack:
                port = f"tcp:{urlsplit(urls[1]).port}"
                subprocess.run([str(adb), "-s", android_device, "reverse", port, port],
                               check=True, timeout=10)
                stack.callback(subprocess.run, [str(adb), "-s", android_device, "reverse", "--remove", port],
                               check=True, timeout=10)
                windows = subprocess.Popen(args("windows", urls[0]), cwd=project / "client")
                stack.callback(stop, windows)
                deadline = time.monotonic() + 180
                while True:
                    if windows.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("Windows did not reach the search checkpoint")
                    snapshot = request(urls[2], "/v1/vault", token=token, opener=tls.opener)
                    if len(snapshot["records"]) == 3:
                        break
                    time.sleep(0.5)
                subprocess.run(args(android_device, urls[1]), cwd=project / "client",
                               check=True, timeout=200)
                if windows.wait(timeout=20) != 0:
                    raise RuntimeError("Windows integration test failed")

            final = request(urls[2], "/v1/vault", token=token, opener=tls.opener)
            _, records = unlock(final, MASTER)
            if multiline:
                expected = "synthetic α\r\n\r\n  indented  \n\tlast\n"
                for title in ("Multiline Windows", "Multiline Android"):
                    assert [entry["content"] for entry in records.values()
                            if entry["title"] == title] == [expected]
                print("PASS: the shared vault preserved both multiline values", flush=True)
                return
            assert removed_id not in records
            assert {entry["title"] for entry in records.values()} == {
                "Рабочая запись", "Search observer ready",
                "Новая запись Windows",
            }
            print("PASS: automatic refresh showed saves and confirmed deletions in both directions", flush=True)


def exercise_refresh_integrity(executable, flutter, android_device, adb):
    project = Path(__file__).resolve().parent
    stand_dir = project / ".koto-stand"
    stand_dir.mkdir(exist_ok=True)
    with stand_directory(stand_dir) as directory:
        tls = StandTLS(Path(directory), git_openssl())
        with working_cluster(executable, tls=tls) as (urls, _, _, _, _, _):
            token = login(urls[0], opener=tls.opener)
            initialize(urls[0], token, opener=tls.opener)

            def version(title, content):
                append_backup_fixture(urls[0], token, title, content, opener=tls.opener)
                return request(urls[2], "/v1/vault", token=token, opener=tls.opener)

            initial = version("Подтверждённая запись", "synthetic confirmed secret")
            first = version("Запись после повреждения", "synthetic first update")
            second = version("Запись после неполной выдачи", "synthetic second update")
            existing_id = next(iter(initial["records"]))
            damaged = {**first, "records": first["records"].copy()}
            cipher = unb64(damaged["records"][existing_id])
            damaged["records"][existing_id] = b64(cipher[:-1] + bytes([cipher[-1] ^ 1]))
            incomplete = {**second, "records": second["records"].copy()}
            del incomplete["records"][existing_id]

            for device, upstream in (("windows", urls[0]), (android_device, urls[1])):
                # The first two snapshots are read during sign-in and unlock.
                # Each rejected poll is followed by a valid response at the same revision.
                responses = deque([initial, initial, damaged, first, incomplete, second])

                def rewrite(path, payload):
                    if not responses:
                        return payload
                    if path == "/v1/vault/revision":
                        return pack({"revision": responses[0]["revision"]})
                    if path == "/v1/vault":
                        return pack(responses.popleft())
                    return payload

                with stand_proxy(upstream, tls=tls, rewrite=rewrite) as address, ExitStack() as stack:
                    if device == android_device:
                        port = f"tcp:{urlsplit(address).port}"
                        subprocess.run([str(adb), "-s", device, "reverse", port, port],
                                       check=True, timeout=10)
                        stack.callback(subprocess.run, [str(adb), "-s", device, "reverse", "--remove", port],
                                       check=True, timeout=10)
                    subprocess.run([
                        str(flutter), "test", "--no-pub", "-d", device,
                        "integration_test/refresh_integrity_test.dart",
                        f"--dart-define=KOTO_VAULT_ID={VAULT_ID.hex()}",
                        f"--dart-define=KOTO_URL={address}",
                        f"--dart-define=KOTO_TLS_CA_PEM_B64={tls.trust('api')}",
                    ], cwd=project / "client", check=True, timeout=200)
                assert not responses, f"{device} did not receive all fixture responses"
                print(f"PASS: {device} rejected damaged and incomplete snapshots, then recovered", flush=True)


def exercise_trace_audit(executable, flutter, android_device, adb):
    project = Path(__file__).resolve().parent
    stand_dir = project / ".koto-stand"
    stand_dir.mkdir(exist_ok=True)
    markers = {field: "KotoAudit-" + secrets.token_hex(18)
               for field in ("title", "content", "project", "tag", "comment")}
    patterns = [
        pattern
        for marker in markers.values()
        for pattern in (marker.encode(), marker.encode("utf-16-le"),
                        marker.encode("utf-16-be"), base64.b64encode(marker.encode()))
    ]

    def scan(stream, area):
        tail = b""
        overlap = max(map(len, patterns)) - 1
        while chunk := stream.read(1024 * 1024):
            block = tail + chunk
            if any(pattern in block for pattern in patterns):
                raise RuntimeError(f"Synthetic plaintext found in {area}")
            tail = block[-overlap:]

    def scan_directory(directory, area):
        def fail(error):
            raise error

        count = 0
        for folder, directories, files in directory.walk(on_error=fail):
            directories[:] = [
                name for name in directories
                if not ((folder / name).is_junction() or (folder / name).is_symlink())
            ]
            for name in files:
                path = folder / name
                if path.is_file() and not path.is_symlink():
                    with path.open("rb") as stream:
                        scan(stream, area)
                    count += 1
        return count

    with stand_directory(stand_dir) as directory:
        work = Path(directory)
        tls = StandTLS(work, git_openssl())
        with working_cluster(executable, tls=tls) as (urls, _, nodes, _, data, _):
            token = login(urls[0], opener=tls.opener)
            initialize(urls[0], token, opener=tls.opener)
            append_backup_fixture(
                urls[0], token, markers["title"], markers["content"], opener=tls.opener,
                project=markers["project"], tags=(markers["tag"],), comment=markers["comment"],
            )
            package = "rf.kotification.kotovault"
            device_adb = [str(adb), "-s", android_device]

            def read_snapshot():
                return request(urls[2], "/v1/vault", token=token, opener=tls.opener)

            def collect_android():
                android_uid = subprocess.check_output(
                    [*device_adb, "shell", "run-as", package, "id", "-u"], timeout=10,
                ).strip().decode("ascii")
                if not android_uid.isdecimal():
                    raise RuntimeError("Could not resolve the Android app UID")
                logs = subprocess.check_output(
                    [*device_adb, "logcat", "-d", "--uid", android_uid], timeout=20,
                )
                scan(io.BytesIO(logs), "Android application logcat")
                app_data = subprocess.check_output(
                    [*device_adb, "exec-out", "run-as", package, "tar", "-cf", "-", "."], timeout=30,
                )
                count = 0
                with tarfile.open(fileobj=io.BytesIO(app_data), mode="r:") as archive:
                    for member in archive:
                        if member.isfile():
                            with archive.extractfile(member) as stream:
                                scan(stream, "Android private application files")
                            count += 1
                return count, len(logs)

            profile = work / "windows-profile"
            profile.mkdir()
            windows_env = os.environ.copy()
            for name in ("APPDATA", "LOCALAPPDATA", "TEMP", "TMP"):
                path = profile / name
                path.mkdir()
                windows_env[name] = str(path)

            for device, url in zip(("windows", android_device), urls):
                with ExitStack() as stack:
                    revision = read_snapshot()["revision"]
                    if device != "windows":
                        port = f"tcp:{urlsplit(url).port}"
                        subprocess.run([*device_adb, "reverse", port, port], check=True, timeout=10)
                        stack.callback(subprocess.run, [*device_adb, "reverse", "--remove", port],
                                       check=True, timeout=10)
                    logfile = work / f"{device}.log"
                    with logfile.open("wb") as stream:
                        process = subprocess.Popen([
                            str(flutter), "test", "--no-pub", "-d", device,
                            "integration_test/trace_audit_test.dart",
                            f"--dart-define=KOTO_VAULT_ID={VAULT_ID.hex()}",
                            f"--dart-define=KOTO_URL={url}",
                            f"--dart-define=KOTO_TLS_CA_PEM_B64={tls.trust('api')}",
                        ], cwd=project / "client", env=windows_env if device == "windows" else None,
                            stdout=stream, stderr=subprocess.STDOUT)
                        stack.callback(stop, process)
                        if device != "windows":
                            deadline = time.monotonic() + 210
                            while read_snapshot()["revision"] == revision and process.poll() is None:
                                if time.monotonic() >= deadline:
                                    raise RuntimeError("Android did not save the audit fixture")
                                time.sleep(0.25)
                            if process.poll() is None:
                                time.sleep(1)
                                android_count, android_log_bytes = collect_android()
                        result = process.wait(timeout=240)
                    with logfile.open("rb") as stream:
                        scan(stream, f"{device} test log")
                    if result:
                        print(logfile.read_text(encoding="utf-8", errors="replace")[-3500:])
                        raise RuntimeError(f"{device} trace scenario failed")
                    assert read_snapshot()["revision"] > revision
                    print(f"PASS: {device} opened, edited and locked the fixture", flush=True)

            final = read_snapshot()
            _, entries = unlock(final, MASTER)
            assert list(entries.values()) == [{
                "title": markers["title"], "content": markers["content"],
                "project": markers["project"], "tags": [markers["tag"]],
                "comment": markers["comment"],
            }]
            scan(io.BytesIO(pack(final)), "encrypted API response")
            for node in nodes:
                stop(node)
            print(f"PASS: server files and logs scanned ({scan_directory(data, 'server data')} files)")
            windows_count = scan_directory(profile, "Windows test profile")
            runner = project / "client/build/windows/x64/runner/Debug"
            windows_count += scan_directory(runner, "Windows runner output")
            print(f"PASS: Windows files scanned ({windows_count} files)")
            print(f"PASS: Android private files and logcat scanned ({android_count} files, {android_log_bytes} log bytes)")


def exercise_partition(executable, go):
    stand_dir = Path(__file__).resolve().parent / ".koto-stand"
    stand_dir.mkdir(exist_ok=True)
    with stand_directory(stand_dir) as directory:
        work = Path(directory)
        probe = work / "replica_probe.exe"
        subprocess.run([str(go), "build", "-o", str(probe), "./tools/replica_probe"],
                       cwd=Path(__file__).resolve().parent, check=True, timeout=90)
        tls = StandTLS(work, git_openssl())
        partition = PeerPartition()
        with working_cluster(executable, tls=tls, partition=partition) as (urls, etcd, nodes, _, _, _):
            opener = tls.opener
            token = login(urls[0], opener=opener)
            initialize(urls[0], token, opener=opener)

            def read(url):
                return request(url, "/v1/vault", token=token, opener=opener)

            def reject(url, attempted):
                expect_http(503, lambda: read(url))
                expect_http(503, lambda: write(url, token, attempted, opener=opener))

            def local_row(url, key):
                payload = subprocess.check_output(
                    [str(probe), url, str(work / "operator"), key], timeout=5,
                )
                return json.loads(payload) or []

            baseline = read(urls[0])
            isolated_write = fixture_mutation(baseline, "Isolated C", "synthetic rejected")
            partition.split("ab", "c")
            time.sleep(0.3)
            reject(urls[2], isolated_write)
            assert read(urls[0]) == baseline
            assert read(urls[1]) == baseline
            revision = append_backup_fixture(urls[1], token, "Majority", "synthetic majority", opener=opener)
            expected = read(urls[0])
            assert expected["revision"] == revision and read(urls[1]) == expected
            assert [record["content"] for record in unlock(expected, MASTER)[1].values()] == ["synthetic majority"]
            rows = local_row(etcd[2], "/kotovault/v1/manifest")
            assert rows and int(rows[0]["mod_revision"]) == baseline["revision"]
            print("PASS: A/B read and committed; isolated C rejected read and write", flush=True)

            partition.split("a", "b", "c")
            time.sleep(0.3)
            attempted = [fixture_mutation(expected, f"Isolated {name}", "synthetic rejected") for name in "ABC"]
            with ThreadPoolExecutor(max_workers=3) as executor:
                futures = [executor.submit(reject, url, body) for url, body in zip(urls, attempted)]
                for future in futures:
                    future.result()
            assert all(node.poll() is None for node in nodes)
            print("PASS: all three live members rejected reads and writes in 1+1+1", flush=True)

            partition.split("abc")
            record_id, ciphertext = next(iter(expected["records"].items()))

            deadline = time.monotonic() + 20
            for index, url in enumerate(urls):
                while True:
                    rows = local_row(etcd[index], "/kotovault/v1/manifest")
                    if rows and int(rows[0]["mod_revision"]) == revision:
                        assert rows[0]["value"] == expected["manifest"]
                        assert local_row(etcd[index], f"/kotovault/v1/records/{record_id}")[0]["value"] == ciphertext
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f"Peer {index} did not catch up locally")
                    time.sleep(0.25)
                while True:
                    try:
                        assert read(url) == expected
                        break
                    except HTTPError as error:
                        if error.code != 503 or time.monotonic() >= deadline:
                            raise
            append_backup_fixture(urls[2], token, "After healing", "synthetic healed", opener=opener)
            for url in urls:
                confirmed = unlock(read(url), MASTER)[1]
                assert {record["content"] for record in confirmed.values()} == {
                    "synthetic majority", "synthetic healed",
                }
            assert all(node.poll() is None for node in nodes)
            print("PASS: connectivity restored without restarts; each local replica applied the majority write", flush=True)


def serve_tls(executable):
    stand_dir = Path(__file__).resolve().parent / ".koto-stand"
    stand_dir.mkdir(exist_ok=True)
    with stand_directory(stand_dir) as directory:
        tls = StandTLS(Path(directory), git_openssl())
        with working_cluster(executable, tls=tls) as (urls, _, nodes, _, _, _):
            initialize(urls[0], login(urls[0], opener=tls.opener), opener=tls.opener)
            print(json.dumps({"urls": urls, "vaultId": VAULT_ID.hex(),
                              "tlsCaPemB64": tls.trust("api")}), flush=True)
            while all(process.poll() is None for process in nodes):
                time.sleep(0.5)
            raise RuntimeError("stand member exited")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--serve", action="store_true")
    mode.add_argument("--failover", type=Path, metavar="DART_EXE")
    mode.add_argument("--lost-reply", type=Path, metavar="DART_EXE")
    mode.add_argument("--interrupt-write", type=Path, metavar="DART_EXE")
    mode.add_argument("--partition", type=Path, metavar="GO_EXE")
    mode.add_argument("--consistency", type=Path, metavar="DART_EXE")
    mode.add_argument("--backup-restore", type=Path, metavar="FLUTTER_BAT")
    mode.add_argument("--access-recovery", type=Path, metavar="FLUTTER_BAT")
    mode.add_argument("--initial-setup", type=Path, metavar="FLUTTER_BAT")
    mode.add_argument("--tls-failover", type=Path, metavar="FLUTTER_BAT")
    mode.add_argument("--idle-lock", type=Path, metavar="FLUTTER_BAT")
    mode.add_argument("--lifecycle-lock", type=Path, metavar="FLUTTER_BAT")
    mode.add_argument("--clipboard", type=Path, metavar="FLUTTER_BAT")
    mode.add_argument("--search-delete", type=Path, metavar="FLUTTER_BAT")
    mode.add_argument("--multiline-clipboard", type=Path, metavar="FLUTTER_BAT")
    mode.add_argument("--refresh-integrity", type=Path, metavar="FLUTTER_BAT")
    mode.add_argument("--trace-audit", type=Path, metavar="FLUTTER_BAT")
    mode.add_argument("--serve-tls", action="store_true")
    parser.add_argument("--android-device")
    parser.add_argument("--adb", type=Path)
    parser.add_argument("--pilot", action="store_true", help="use the explicit TLS pilot profile")
    options = parser.parse_args()
    if options.backup_restore and bool(options.android_device) != bool(options.adb):
        parser.error("backup restore requires both --android-device and --adb for the two-device rehearsal")
    if (options.access_recovery or options.tls_failover or options.idle_lock or options.lifecycle_lock
            or options.clipboard or options.search_delete or options.refresh_integrity
            or options.multiline_clipboard or options.trace_audit) and (
                not options.android_device or not options.adb):
        parser.error("this mode requires --android-device and --adb")
    try:
        executable = options.executable.resolve(strict=True)
        if options.trace_audit:
            exercise_trace_audit(executable, options.trace_audit.resolve(strict=True),
                                 options.android_device, options.adb.resolve(strict=True))
        elif options.refresh_integrity:
            exercise_refresh_integrity(executable, options.refresh_integrity.resolve(strict=True),
                                       options.android_device, options.adb.resolve(strict=True))
        elif options.search_delete or options.multiline_clipboard:
            flutter = options.search_delete or options.multiline_clipboard
            exercise_search_delete(executable, flutter.resolve(strict=True),
                                   options.android_device, options.adb.resolve(strict=True),
                                   multiline=bool(options.multiline_clipboard))
        elif options.idle_lock or options.lifecycle_lock or options.clipboard:
            flutter = options.idle_lock or options.lifecycle_lock or options.clipboard
            exercise_idle_lock(executable, flutter.resolve(strict=True),
                               options.android_device, options.adb.resolve(strict=True),
                               lifecycle=bool(options.lifecycle_lock), clipboard=bool(options.clipboard))
        elif options.serve_tls:
            serve_tls(executable)
        elif options.tls_failover:
            exercise_tls(executable, options.tls_failover.resolve(strict=True),
                         options.android_device, options.adb.resolve(strict=True), pilot=options.pilot)
        elif options.initial_setup:
            exercise_initial_setup(executable, options.initial_setup.resolve(strict=True))
        elif options.access_recovery:
            exercise_access(executable, options.access_recovery.resolve(strict=True),
                            options.android_device, options.adb.resolve(strict=True))
        elif options.backup_restore:
            backup_and_restore(executable, options.backup_restore.resolve(strict=True),
                               options.android_device, options.adb.resolve(strict=True) if options.adb else None,
                               pilot=options.pilot)
        elif options.consistency:
            run(executable, dart=options.consistency.resolve(strict=True), consistency=True)
        elif options.partition:
            exercise_partition(executable, options.partition.resolve(strict=True))
        elif options.interrupt_write:
            exercise_write_interruption(executable, options.interrupt_write.resolve(strict=True))
        elif options.lost_reply:
            run(executable, dart=options.lost_reply.resolve(strict=True), lost_reply=True)
        elif options.failover:
            dart = options.failover.resolve(strict=True)
            for index in range(3):
                run(executable, dart=dart, failed_index=index)
        else:
            run(executable, options.serve)
    except KeyboardInterrupt:
        pass
