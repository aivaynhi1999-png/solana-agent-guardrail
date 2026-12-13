"""Tamper-evident, hash-chained JSONL audit log."""
import hashlib
import json
import os

GENESIS = "0" * 64


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class AuditLog:
    def __init__(self, path: str):
        self.path = path
        self.prev = GENESIS
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        self.prev = json.loads(line)["hash"]

    def append(self, record: dict) -> str:
        body = {"prev_hash": self.prev, "record": record}
        h = hashlib.sha256(_canon(body).encode()).hexdigest()
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(_canon({**body, "hash": h}) + "\n")
        self.prev = h
        return h


def verify_chain(path: str) -> tuple:
    """Return (ok, n_records, first_bad_line or None)."""
    prev, n = GENESIS, 0
    with open(path, encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            body = {"prev_hash": row.get("prev_hash"), "record": row.get("record")}
            if row.get("prev_hash") != prev or hashlib.sha256(_canon(body).encode()).hexdigest() != row.get("hash"):
                return False, n, i
            prev, n = row["hash"], n + 1
    return True, n, None
