"""Verify the latest KotoVault archive and the outcome of the latest export."""
import argparse
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backup_agent import ARCHIVE_LIMIT, verified_payload


def last_archive(history, vault, now):
    damaged = 0
    for path in sorted(history.glob("*.json"), reverse=True):
        try:
            verified_payload(path, vault)
            with path.open("rb") as stream:
                archive = json.loads(stream.read(ARCHIVE_LIMIT + 1))
            received = datetime.fromisoformat(archive["received_at"])
            if received.tzinfo is None or received > now + timedelta(seconds=30):
                raise ValueError("invalid archive timestamp")
            return max(timedelta(0), now - received), damaged
        except (ValueError, TypeError, KeyError, OSError):
            damaged += 1
    return None, damaged


def check(history, vault, export_unit, max_age):
    if not history.is_dir():
        return ["archive directory is missing"]
    result = subprocess.run(
        ["systemctl", "show", export_unit, "-p", "Result", "--value"],
        text=True, capture_output=True, timeout=5,
    )
    export_result = result.stdout.strip()
    errors = []
    if result.returncode or not export_result:
        errors.append("latest export result unavailable")
    elif export_result != "success":
        errors.append(f"latest export failed ({export_result})")
    age, damaged = last_archive(history, vault, datetime.now(timezone.utc))
    if damaged:
        errors.append(f"most recent archive candidates failed validation ({damaged})")
    if age is None:
        errors.append("no usable archive")
    elif age > timedelta(minutes=max_age):
        errors.append(f"last usable archive is stale ({int(age.total_seconds())} seconds)")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", required=True, type=Path)
    parser.add_argument("--vault-id", required=True)
    parser.add_argument("--export-unit", default="kotovault-pilot-backup.service")
    parser.add_argument("--max-age-minutes", default=65, type=int)
    args = parser.parse_args()
    if args.max_age_minutes < 1:
        parser.error("maximum age must be positive")
    errors = check(args.history, args.vault_id, args.export_unit, args.max_age_minutes)
    if errors:
        print("KotoVault backup unhealthy: " + "; ".join(errors), file=sys.stderr)
        return 1
    print("KotoVault backup healthy")
    return 0


if __name__ == "__main__":
    sys.exit(main())
