"""Offline synthetic evidence custody and checkpoint verification."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys

GENESIS = "0" * 64
IDENTIFIER = re.compile(r"[a-zA-Z0-9_-]{1,64}")
DIGEST = re.compile(r"[a-f0-9]{64}")


def checksum(blob):
    return sha256(blob).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def file_digest(path):
    h = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def identifier(value):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ValueError("IDs must use 1 to 64 ASCII letters, digits, underscores or hyphens")
    return value


def source_path(root, relative):
    if not isinstance(relative, str) or "\\" in relative or ":" in relative:
        raise ValueError("invalid evidence path")
    p = PurePosixPath(relative)
    if p.is_absolute() or str(p) != relative or any(x in (".", "..") for x in p.parts) or not p.parts:
        raise ValueError("evidence path must be canonical and relative")
    base = root.resolve()
    live = base
    for part in p.parts:
        live = live / part
        if live.is_symlink():
            raise ValueError("symbolic links are not permitted")
    if not live.is_file() or not live.resolve().is_relative_to(base):
        raise ValueError("evidence must be a regular file inside the source directory")
    return live


def read_log(path):
    raw = path.read_bytes()
    if raw and not raw.endswith(b"\n"):
        raise ValueError("journal ends with an incomplete record")
    records, previous, known = [], GENESIS, {}
    for index, row in enumerate(raw.splitlines(), 1):
        pair = json.loads(row)
        event, digest = pair["event"], pair["hash"]
        if (type(event["seq"]) is not int or event["seq"] != index or event["previous"] != previous
                or not hmac.compare_digest(checksum(canonical(event)), digest)):
            raise ValueError(f"journal chain failed at row {index}")
        if set(event) != {"seq","previous","case","evidence","action","value","actor","at"} or set(pair) != {"event","hash"}:
            raise ValueError("unexpected custody event fields")
        case, eid = identifier(event["case"]), identifier(event["evidence"])
        identifier(event["actor"])
        dt = datetime.fromisoformat(event["at"])
        if dt.tzinfo is None:
            raise ValueError("event timestamp lacks zone")
        key = (case, eid)
        action, value = event["action"], event["value"]
        if action == "ingest":
            if key in known or not DIGEST.fullmatch(value):
                raise ValueError("duplicate evidence ID or invalid digest")
            known[key] = {"digest": value, "holder": event["actor"]}
        elif action == "transfer":
            target = identifier(value)
            if key not in known or known[key]["holder"] != event["actor"] or target == event["actor"]:
                raise ValueError("invalid custody transfer")
            known[key]["holder"] = target
        else:
            raise ValueError("unknown custody action")
        records.append(pair)
        previous = digest
    return records, known


def head(records, count=None):
    count = len(records) if count is None else count
    return {"format": 1, "count": count, "head": records[count-1]["hash"] if count else GENESIS}


def append(path, records, *, action, case, eid, actor, value):
    tips = head(records)
    event = {"seq": tips["count"]+1, "previous": tips["head"], "case": case, "evidence": eid,
             "action": action, "value": value, "actor": actor, "at": datetime.now(timezone.utc).isoformat()}
    row = {"event": event, "hash": checksum(canonical(event))}
    with path.open("ab") as handle:
        handle.write(canonical(row)+b"\n")
        handle.flush()
        os.fsync(handle.fileno())
    return row


@contextmanager
def single_writer(root):
    lock = root / "writer.lock"
    with lock.open("x"):
        pass
    try:
        yield
    finally:
        lock.unlink()


def verify(root, checkpoint):
    records, known = read_log(root / "custody.jsonl")
    for data in known.values():
        if file_digest(source_path(root / "objects", data["digest"])) != data["digest"]:
            raise ValueError("content-addressed evidence failed verification")
    if checkpoint:
        saved = json.loads(checkpoint.read_text(encoding="utf-8"))
        n = saved["count"]
        if type(n) is not int or not 0 <= n <= len(records) or saved != head(records, n):
            raise ValueError("independent checkpoint does not match this journal")
    return {"verified": True, "checkpoint_verified": checkpoint is not None,
            "journal": head(records), "inventory": [
                {"case": c, "evidence": e, **d} for (c,e),d in sorted(known.items())]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("vault", type=Path)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    add = sub.add_parser("ingest")
    for cmd in (add,):
        cmd.add_argument("case",type=identifier); cmd.add_argument("evidence",type=identifier)
    add.add_argument("actor",type=identifier); add.add_argument("source",type=Path); add.add_argument("file")
    t = sub.add_parser("transfer")
    for k in ("case","evidence","actor","target"):
        t.add_argument(k,type=identifier)
    c = sub.add_parser("checkpoint"); c.add_argument("output",type=Path)
    v = sub.add_parser("verify"); v.add_argument("--checkpoint",type=Path)
    r = sub.add_parser("history"); r.add_argument("case",type=identifier)
    a = p.parse_args()
    try:
        journal, objects = a.vault/"custody.jsonl", a.vault/"objects"
        if a.command == "init":
            a.vault.mkdir()
            objects.mkdir()
            journal.touch()
            result = {"initialized": True}
        else:
            with single_writer(a.vault):
                rows, known = read_log(journal)
                if a.command == "ingest":
                    if (a.case,a.evidence) in known:
                        raise ValueError("duplicate case/evidence ID")
                    data = source_path(a.source, a.file).read_bytes()
                    digest = checksum(data)
                    dest = objects/digest
                    if dest.exists():
                        if file_digest(source_path(objects,digest)) != digest:
                            raise ValueError("existing blob digest mismatch")
                    else:
                        with dest.open("xb") as h:
                            h.write(data); h.flush(); os.fsync(h.fileno())
                    result = append(journal,rows,action="ingest",case=a.case,eid=a.evidence,actor=a.actor,value=digest)
                elif a.command == "transfer":
                    if known.get((a.case,a.evidence),{}).get("holder") != a.actor or a.actor == a.target:
                        raise ValueError("transfer requires current custodian and different target")
                    result = append(journal,rows,action="transfer",case=a.case,eid=a.evidence,actor=a.actor,value=a.target)
                elif a.command == "checkpoint":
                    verify(a.vault,None)
                    if a.output.resolve().is_relative_to(a.vault.resolve()):
                        raise ValueError("store checkpoint outside the vault")
                    result = head(rows)
                    with a.output.open("x",encoding="utf-8") as h:
                        json.dump(result,h,indent=2,sort_keys=True)
                elif a.command == "history":
                    result = {"case":a.case,"events":[r for r in rows if r["event"]["case"]==a.case]}
                else:
                    result = verify(a.vault,a.checkpoint)
        print(json.dumps(result,indent=2,sort_keys=True))
        return 0
    except (OSError, TypeError, KeyError, ValueError) as exc:
        print(f"Vault error: {exc}",file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
