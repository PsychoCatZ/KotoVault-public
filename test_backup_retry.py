import hashlib
import json
import socket
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError

from backup_agent import pull, verified_payload
from backup_health import last_archive
from stand_smoke import (
    MASTER, VAULT_ID, append_backup_fixture, initialize, login, pack, request,
    unlock, working_cluster,
)

TOKEN = "b" * 64


class BackupRetryTest(unittest.TestCase):
    def test_disconnect_then_archive_within_freshness_budget(self):
        with tempfile.TemporaryDirectory() as work:
            auth = Path(work) / "backup-digests"
            auth.write_text(hashlib.sha256(TOKEN.encode()).hexdigest(), encoding="ascii")
            executable = Path(".koto-tools/kotovault-retry-test.exe").resolve(strict=True)
            vault = VAULT_ID.hex()
            with working_cluster(executable, backup_auth=auth) as (urls, *_):
                token = login(urls[0])
                initialize(urls[0], token)
                append_backup_fixture(urls[0], token, "Retry fixture", "synthetic retry record")
                export = request(urls[1], "/v1/backup/export", token=TOKEN)
                archived = self.run_export(0, vault, pack(export))
                _, entries = unlock(json.loads(archived), MASTER)
                self.assertEqual([entry["content"] for entry in entries.values()],
                                 ["synthetic retry record"])

    def test_bad_credentials_are_not_retried(self):
        self.run_export(401)

    def test_incomplete_response_body_is_retried(self):
        vault = "a" * 32
        self.run_export("partial", vault, pack({
            "format": 1, "vault_id": vault, "revision": 18,
            "manifest": "AA==", "records": {},
        }))

    def run_export(self, first_status, vault="a" * 32, payload=b""):
        requests = []

        class ExportHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.headers.get("Authorization"))
                if len(requests) == 1:
                    if first_status == "partial":
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload[:len(payload) // 2])
                    elif first_status:
                        self.send_error(first_status)
                    else:
                        self.close_connection = True
                        self.connection.shutdown(socket.SHUT_RDWR)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_):
                pass

        with tempfile.TemporaryDirectory() as work, ThreadingHTTPServer(
                ("127.0.0.1", 0), ExportHandler) as server:
            path = Path(work)
            token_file = path / "token"
            token_file.write_text(TOKEN, encoding="ascii")
            history = path / "history"
            endpoint = f"http://127.0.0.1:{server.server_port}"
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                # The hourly export starts 60 minutes after the previous point.
                prior = datetime.now(timezone.utc) - timedelta(minutes=60)
                if first_status == 401:
                    with self.assertRaises(HTTPError) as failure:
                        pull(endpoint, token_file, vault, history)
                    self.assertEqual(failure.exception.code, 401)
                    self.assertEqual(requests, [f"Bearer {TOKEN}"])
                    self.assertFalse(history.exists())
                else:
                    archive = pull(endpoint, token_file, vault, history)
                    self.assertEqual(requests, [f"Bearer {TOKEN}"] * 2)
                    self.assertEqual(list(history.iterdir()), [archive])
                    self.assertEqual(verified_payload(archive, vault), payload)
                    received = datetime.fromisoformat(json.loads(archive.read_bytes())["received_at"])
                    self.assertGreaterEqual(received - prior, timedelta(minutes=60, seconds=2))
                    self.assertLess(received - prior, timedelta(minutes=65))
                    age, errors = last_archive(history, vault, datetime.now(timezone.utc))
                    self.assertLess(age, timedelta(minutes=65))
                    self.assertEqual(errors, 0)
                    print(f"PASS: gap between usable copies was {(received - prior).total_seconds():.2f}s")
                    return verified_payload(archive, vault)
            finally:
                server.shutdown()
                worker.join()


if __name__ == "__main__":
    unittest.main()
