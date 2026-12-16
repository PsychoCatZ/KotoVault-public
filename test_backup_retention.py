import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import backup_retention


VAULT = "a" * 32


class RetentionArchiveIdentityTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(work.cleanup)
        self.history = Path(work.name)
        now = datetime.now(timezone.utc)
        self.kept = self.archive(now - timedelta(minutes=1))
        self.candidates = [
            self.archive(now - timedelta(days=100)),
            self.archive(now - timedelta(days=101)),
        ]

    def archive(self, stamp):
        payload = json.dumps({
            "format": 1, "vault_id": VAULT, "revision": 1,
            "manifest": "AA==", "records": {},
        }).encode()
        path = self.history / f"{stamp:%Y%m%dT%H%M%S%fZ}-r1-0123456789abcdef.json"
        path.write_text(json.dumps({
            "format": 1, "received_at": stamp.isoformat(),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "payload": base64.b64encode(payload).decode("ascii"),
        }), encoding="ascii")
        return path

    def apply_after(self, change):
        plan = backup_retention.plan

        def plan_then_change(*args):
            result = plan(*args)
            self.assertEqual(result[0], [self.kept.name])
            self.assertEqual([path for path, _ in result[1]], self.candidates)
            change(self.candidates[-1])
            return result

        args = ["backup_retention.py", "--history", str(self.history), "--vault-id", VAULT, "--apply"]
        with patch.object(sys, "argv", args), patch.object(backup_retention, "plan", plan_then_change):
            backup_retention.main()

    def test_atime_only_change_allows_deletion(self):
        original_lstat = Path.lstat
        adjusted = {}

        def change(path):
            # Model the stat result after a read, without touching ctime via utime on POSIX.
            previous = original_lstat(path)
            _, (values, extras) = previous.__reduce__()
            atime = previous.st_atime_ns + 2_000_000_000
            values = (*values[:7], atime // 1_000_000_000, *values[8:])
            adjusted[path] = os.stat_result(values, {
                **extras, "st_atime": atime / 1_000_000_000, "st_atime_ns": atime,
            })

        with patch.object(Path, "lstat", lambda path: adjusted.get(path) or original_lstat(path)):
            self.apply_after(change)
        self.assertEqual(list(self.history.iterdir()), [self.kept])

    def test_replacement_aborts_before_any_deletion(self):
        def replace(path):
            replacement = path.with_suffix(".tmp")
            replacement.write_bytes(path.read_bytes())
            info = path.stat()
            os.utime(replacement, ns=(info.st_atime_ns, info.st_mtime_ns))
            replacement.replace(path)

        self.assert_aborts(replace)

    def test_in_place_change_aborts_before_any_deletion(self):
        def edit(path):
            info = path.stat()
            data = path.read_bytes()
            path.write_bytes(data.replace(b'"format": 1', b'"format": 2', 1))
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + 1_000_000))

        self.assert_aborts(edit)

    def assert_aborts(self, change):
        with self.assertRaisesRegex(RuntimeError, "archive changed during retention planning"):
            self.apply_after(change)
        self.assertEqual(set(self.history.iterdir()), {self.kept, *self.candidates})
