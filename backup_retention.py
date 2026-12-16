"""Plan or apply calendar retention to verified KotoVault archives."""
import argparse
import json
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backup_agent import ARCHIVE_LIMIT, verified_payload


ARCHIVE_NAME = re.compile(r"\d{8}T\d{12}Z-r[1-9]\d*-[0-9a-f]{16}\.json")


def archive_identity(info):
    # Reading an archive can update atime without changing the file.
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
        info.st_uid, info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def plan(history, vault, now):
    day = now.replace(hour=0, minute=0, second=0, microsecond=0)
    hour = now.replace(minute=0, second=0, microsecond=0)
    week = day - timedelta(days=day.weekday())
    tiers = (
        (hour - timedelta(hours=47), lambda t: t.replace(minute=0, second=0, microsecond=0)),
        (day - timedelta(days=29), lambda t: t.date()),
        (week - timedelta(weeks=11), lambda t: t.date() - timedelta(days=t.weekday())),
    )
    selected = [set() for _ in tiers]
    keep, remove, review, usable = [], [], [], []
    for path in sorted(history.glob("*.json"), reverse=True):
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or not ARCHIVE_NAME.fullmatch(path.name):
                raise ValueError("unexpected archive path")
            verified_payload(path, vault)
            with path.open("rb") as stream:
                stamp = datetime.fromisoformat(json.loads(stream.read(ARCHIVE_LIMIT + 1))["received_at"])
            if stamp.tzinfo is None or stamp > now:
                raise ValueError("invalid archive timestamp")
            stamp = stamp.astimezone(timezone.utc)
            if not path.name.startswith(stamp.strftime("%Y%m%dT%H%M%S%fZ-")):
                raise ValueError("filename timestamp differs from metadata")
            usable.append((stamp, path, archive_identity(info)))
        except (ValueError, KeyError, TypeError, OSError):
            review.append(path.name)
    for index, (stamp, path, identity) in enumerate(sorted(usable, reverse=True)):
        retain = index == 0
        for (cutoff, bucket), used in zip(tiers, selected):
            if stamp >= cutoff:
                key = bucket(stamp)
                if key not in used:
                    retain = True
                    used.add(key)
        if retain:
            keep.append(path.name)
        else:
            remove.append((path, identity))
    return keep, remove, review


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", required=True, type=Path)
    parser.add_argument("--vault-id", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--apply-listed", nargs="+")
    args = parser.parse_args()
    if not args.history.is_dir() or args.history.is_symlink():
        parser.error("history must be an existing directory")
    kept, remove, review = plan(args.history, args.vault_id, datetime.now(timezone.utc))
    deleted = []
    if args.apply or args.apply_listed:
        candidates = {path.name: (path, identity) for path, identity in remove}
        names = args.apply_listed or list(candidates)
        if not kept or any(name not in candidates for name in names):
            raise RuntimeError("archive selection changed or no usable copy remains")
        for name in names:
            path, identity = candidates[name]
            if archive_identity(path.lstat()) != identity:
                raise RuntimeError("archive changed during retention planning")
        for name in names:
            candidates[name][0].unlink()
            deleted.append(name)
    print(json.dumps({"keep": kept, "candidates": [p.name for p, _ in remove],
                      "review": review, "deleted": deleted}))


if __name__ == "__main__":
    main()
