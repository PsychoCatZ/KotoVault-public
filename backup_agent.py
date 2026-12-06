"""Pull or validate a KotoVault loopback-stand archive."""
import argparse
import base64
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import ssl
import sys
import tempfile
import time
from datetime import datetime, timezone
from http.client import IncompleteRead
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener


EXPORT_LIMIT = 1024 * 1024
ARCHIVE_LIMIT = 2 * EXPORT_LIMIT
RETRY_DELAYS = (2, 5)
TRANSIENT_ERRNOS = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, socket.EAI_AGAIN}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def export_metadata(payload, vault_id):
    if len(payload) > EXPORT_LIMIT:
        raise ValueError("export exceeds stand limit")
    export = json.loads(payload)
    if (set(export) != {"format", "vault_id", "revision", "manifest", "records"}
            or export["format"] != 1
            or not re.fullmatch(r"[a-f0-9]{32}", vault_id)
            or export["vault_id"] != vault_id
            or type(export["revision"]) is not int or export["revision"] <= 0):
        raise ValueError("incorrect export metadata")
    return export


def download_export(opener, request):
    for delay in (*RETRY_DELAYS, None):
        try:
            with opener.open(request, timeout=7) as reply:
                payload = reply.read(EXPORT_LIMIT + 1)
                if reply.length and len(payload) <= EXPORT_LIMIT:
                    raise IncompleteRead(payload, reply.length)
                return payload
        except HTTPError as error:
            error.close()
            if delay is None or error.code not in (502, 503, 504):
                raise
        except (URLError, ConnectionError, TimeoutError, IncompleteRead) as error:
            cause = error.reason if isinstance(error, URLError) else error
            transient = isinstance(cause, (ConnectionError, TimeoutError, IncompleteRead)) or (
                isinstance(cause, OSError) and cause.errno in TRANSIENT_ERRNOS
            )
            if delay is None or not transient:
                raise
        print(f"Temporary KotoVault export failure. Retrying in {delay}s.", file=sys.stderr)
        time.sleep(delay)


def pull(endpoint, token_file, vault_id, destination, ca_file=None, *, pilot=False):
    url = urlsplit(endpoint)
    expected_scheme = "https" if ca_file else "http"
    valid_host = bool(url.hostname) if pilot else url.hostname == "127.0.0.1" and bool(url.port)
    if (pilot and not ca_file
            or url.scheme != expected_scheme or not valid_host or url.port == 0
            or url.username is not None or url.path not in ("", "/")
            or url.query or url.fragment):
        raise ValueError("invalid endpoint for the selected backup profile")
    token = token_file.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{64}", token):
        raise ValueError("invalid backup token file")
    handlers = [ProxyHandler({}), NoRedirect()]
    if ca_file:
        handlers.append(HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))
    opener = build_opener(*handlers)
    payload = download_export(opener, Request(
        endpoint.rstrip("/") + "/v1/backup/export",
        headers={"Authorization": f"Bearer {token}"},
    ))
    export = export_metadata(payload, vault_id)
    now = datetime.now(timezone.utc)
    archive = {
        "format": 1,
        "received_at": now.isoformat(),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "payload": base64.b64encode(payload).decode("ascii"),
    }
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / f"{now:%Y%m%dT%H%M%S%fZ}-r{export['revision']}-{secrets.token_hex(8)}.json"
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination,
                                         prefix=".incoming-", delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(archive, handle, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return target


def verified_payload(path, vault_id):
    with path.open("rb") as handle:
        raw = handle.read(ARCHIVE_LIMIT + 1)
    if len(raw) > ARCHIVE_LIMIT:
        raise ValueError("archive exceeds stand limit")
    archive = json.loads(raw)
    if set(archive) != {"format", "received_at", "sha256", "payload"} or archive["format"] != 1:
        raise ValueError("incorrect archive format")
    payload = base64.b64decode(archive["payload"], validate=True)
    if not hmac.compare_digest(archive["sha256"], hashlib.sha256(payload).hexdigest()):
        raise ValueError("archive checksum mismatch")
    export_metadata(payload, vault_id)
    return payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--token-file", required=True, type=Path)
    parser.add_argument("--vault-id", required=True)
    parser.add_argument("--destination", required=True, type=Path)
    parser.add_argument("--ca-file", type=Path)
    parser.add_argument("--pilot", action="store_true")
    options = parser.parse_args()
    print(pull(options.endpoint, options.token_file, options.vault_id, options.destination,
               options.ca_file, pilot=options.pilot))
