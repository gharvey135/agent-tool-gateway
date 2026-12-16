"""Append-only, hash-chained audit log.

Each entry stores the hash of the previous entry, and its own hash covers
that link plus every field. Editing, deleting or reordering any entry breaks
the chain from that point on, and `verify` reports where.

With GATEWAY_AUDIT_HMAC_KEY set, hashes are HMAC-SHA256 under that key, so
someone with write access to the file but not the key cannot rebuild a
consistent chain after tampering. Without a key the chain still detects
accidental damage and naive edits, but not a determined rewrite.

Truncating the newest entries cannot be detected from the file alone; ship
the head hash somewhere else (a SIEM, a ticket, object storage with object
lock) if that matters.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

GENESIS = "0" * 64


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def args_digest(args) -> str:
    return hashlib.sha256(canonical(args)).hexdigest()


def _entry_hash(body: dict, key: bytes | None) -> str:
    data = canonical(body)
    if key:
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


@dataclass
class VerifyResult:
    ok: bool
    checked: int
    head: str
    first_bad_seq: int | None = None
    reason: str | None = None

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "checked": self.checked,
            "head": self.head,
            "first_bad_seq": self.first_bad_seq,
            "reason": self.reason,
        }


def verify_entries(entries: Iterable[dict], hmac_key: str | None = None) -> VerifyResult:
    key = hmac_key.encode() if hmac_key else None
    prev = GENESIS
    checked = 0
    for expected_seq, entry in enumerate(entries, start=1):
        seq = entry.get("seq")
        if seq != expected_seq:
            return VerifyResult(False, checked, prev, expected_seq,
                                f"sequence gap: expected {expected_seq}, found {seq}")
        if entry.get("prev_hash") != prev:
            return VerifyResult(False, checked, prev, seq, "prev_hash does not match previous entry")
        body = {k: v for k, v in entry.items() if k != "hash"}
        if not hmac.compare_digest(_entry_hash(body, key), str(entry.get("hash", ""))):
            return VerifyResult(False, checked, prev, seq, "entry hash mismatch (contents altered)")
        prev = entry["hash"]
        checked += 1
    return VerifyResult(True, checked, prev)


def read_entries(path: str | Path) -> list[dict]:
    entries = []
    with open(path, encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                entries.append({"seq": None, "_unparseable_line": line_no})
    return entries


def verify_file(path: str | Path, hmac_key: str | None = None) -> VerifyResult:
    return verify_entries(read_entries(path), hmac_key)


class AuditLog:
    def __init__(self, path: str | None = None, hmac_key: str | None = None,
                 clock: Callable[[], datetime] | None = None) -> None:
        self.path = path
        self._key = hmac_key.encode() if hmac_key else None
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self.entries: list[dict] = []
        if path and os.path.exists(path):
            self.entries = read_entries(path)
            result = verify_entries(self.entries, hmac_key)
            if not result.ok:
                raise RuntimeError(f"refusing to append to a broken audit chain: {result.reason} "
                                   f"at seq {result.first_bad_seq}")
        elif path:
            Path(path).parent.mkdir(parents=True, exist_ok=True)

    @property
    def head(self) -> str:
        return self.entries[-1]["hash"] if self.entries else GENESIS

    def append(self, **fields) -> dict:
        with self._lock:
            body = {
                "seq": len(self.entries) + 1,
                "ts": self._clock().isoformat(),
                **fields,
                "prev_hash": self.head,
            }
            entry = {**body, "hash": _entry_hash(body, self._key)}
            self.entries.append(entry)
            if self.path:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, sort_keys=True, default=str) + "\n")
            return entry

    def verify(self) -> VerifyResult:
        if self.path:
            return verify_file(self.path, self._key.decode() if self._key else None)
        return verify_entries(self.entries, self._key.decode() if self._key else None)
