"""Exercise the backup capacity boundary on an isolated three-node TLS stand."""
import hashlib
import json
import secrets
import subprocess
import sys
from pathlib import Path

from stand_smoke import (
    MASTER, PHRASE, VAULT_ID, StandTLS, b64, bundle, expect_http, git_openssl,
    initialize, login, opened, pack, request, seal, stand_directory,
    subkey, unb64, unlock, working_cluster, write,
)


def mutation(state, root, record_id, content):
    wire = unb64(state["manifest"])
    envelope = json.loads(wire)
    manifest = json.loads(opened(subkey(root, 1), b"manifest", unb64(envelope["manifest"])))
    records = manifest["records"]
    version = records.get(record_id, {}).get("version", 0) + 1
    purpose = b"record/" + bytes.fromhex(record_id) + version.to_bytes(8, "big")
    cipher = seal(subkey(root, 2), purpose, pack({"title": "Synthetic", "content": content}))
    records[record_id] = {"version": version, "sha256": hashlib.sha256(cipher).hexdigest()}
    updated = bundle(envelope, root, manifest["sequence"] + 1, hashlib.sha256(wire).hexdigest(), records)
    return pack({
        "id": secrets.token_hex(16), "base": state["revision"], "manifest": b64(updated),
        "record_id": record_id, "record": b64(cipher),
    })


def exercise(executable, tls, auth, backup_tokens, *, count_limit, reproduce):
    with working_cluster(executable, backup_auth=auth, tls=tls, pilot=True) as (urls, *_):
        primary, peer, reader = urls
        token = login(primary, opener=tls.opener)
        initialize(primary, token, opener=tls.opener)

        def snapshot():
            return request(reader, "/v1/vault", token=token, opener=tls.opener)

        def export(url, backup_token):
            return request(url, "/v1/backup/export", token=backup_token, opener=tls.opener)

        state = snapshot()
        root, _ = unlock(state, MASTER)
        for _ in range(120 if count_limit else 12):
            body = mutation(state, root, secrets.token_hex(16), "x" * (1 if count_limit else 62000))
            receipt = write(primary, token, body, opener=tls.opener)
            state = snapshot()
        assert write(peer, token, body, opener=tls.opener) == receipt

        record_id = secrets.token_hex(16)
        if not count_limit:
            write(primary, token, mutation(state, root, record_id, "short"), opener=tls.opener)
            state = snapshot()
        crossing = mutation(state, root, record_id, "y" * (1 if count_limit else 64000))
        backups = [export(url, key) for url, key in zip(urls[1:], backup_tokens)]
        assert backups[0] == backups[1]
        assert backups[0]["revision"] == state["revision"]

        if reproduce:
            confirmed = write(primary, token, crossing, opener=tls.opener)
            assert snapshot()["revision"] == confirmed
            for url, key in zip(urls[1:], backup_tokens):
                expect_http(413, lambda: export(url, key))
        else:
            for url in (primary, peer):
                expect_http(413, lambda: write(url, token, crossing, opener=tls.opener))
            assert snapshot() == state
            assert [export(url, key) for url, key in zip(urls[1:], backup_tokens)] == backups

    if not reproduce:
        _, expected_records = unlock(state, MASTER)
        for backup in backups:
            with working_cluster(executable, with_account=False, tls=tls, pilot=True) as (
                urls, _, _, _, _, flags
            ):
                subprocess.run([str(executable), *flags, "-restore", "-vault-id", VAULT_ID.hex()],
                               input=pack(backup), check=True, timeout=15)
                subprocess.run([str(executable), *flags, "-bootstrap"],
                               input=PHRASE.encode(), check=True, timeout=15)
                token = login(urls[0], opener=tls.opener)
                restored = request(urls[2], "/v1/vault", token=token, opener=tls.opener)
                assert unlock(restored, MASTER)[1] == expected_records
    print(("Record count" if count_limit else "Export size on edit") + (
        ": write confirmed; both exports rejected" if reproduce
        else ": write rejected; both exports restored and decrypted"
    ), flush=True)


if __name__ == "__main__":
    executable = Path(sys.argv[1]).resolve(strict=True)
    folder = Path(__file__).resolve().parent / ".koto-stand"
    folder.mkdir(exist_ok=True)
    with stand_directory(folder) as directory:
        work = Path(directory)
        tls = StandTLS(work, git_openssl())
        auth = work / "backup-auth"
        tokens = [secrets.token_hex(32) for _ in range(2)]
        auth.write_text("\n".join(hashlib.sha256(token.encode()).hexdigest() for token in tokens),
                        encoding="ascii")
        for count_limit in (True, False):
            exercise(executable, tls, auth, tokens, count_limit=count_limit,
                     reproduce="--reproduce" in sys.argv[2:])
