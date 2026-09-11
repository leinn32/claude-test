"""Append-only JSONL audit log with SHA-256 hash chaining.

Design for WORM migration: each line is self-verifying (hash covers the
canonical JSON of every field except ``hash``, plus ``prev_hash``). Moving the
file to object-lock/WORM storage later needs no format change; a periodic
anchor (write the head hash to an external notary or a Tracecat case) is the
only addition. See docs/architecture.md#audit.

Writer opens the file in append mode only and never seeks. There is no delete
or update API on purpose.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from schemas.alert import canonical_json
from schemas.audit_event import AuditEvent

GENESIS = "0" * 64


def _event_hash(fields: dict[str, Any]) -> str:
    body = {k: v for k, v in fields.items() if k != "hash"}
    return hashlib.sha256(canonical_json(body).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | os.PathLike[str], *, run_id: str, tenant_id: str):
        self.path = Path(path)
        self.run_id = run_id
        self.tenant_id = tenant_id
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._head = self._recover_head()

    # -- recovery -------------------------------------------------------
    def _recover_head(self) -> tuple[int, str]:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS
        last: dict[str, Any] | None = None
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = json.loads(line)
        if last is None:
            return 0, GENESIS
        return int(last["seq"]) + 1, str(last["hash"])

    # -- write ----------------------------------------------------------
    def append(
        self,
        *,
        agent: str,
        event_type: str,
        payload: dict[str, Any] | None = None,
        model: str | None = None,
        evidence_sha256: str | None = None,
    ) -> AuditEvent:
        with self._lock:
            fields: dict[str, Any] = {
                "seq": self._seq,
                "ts": datetime.now(timezone.utc).isoformat(),
                "tenant_id": self.tenant_id,
                "run_id": self.run_id,
                "agent": agent,
                "event_type": event_type,
                "model": model,
                "evidence_sha256": evidence_sha256,
                "payload": payload or {},
                "prev_hash": self._head,
            }
            fields["hash"] = _event_hash(fields)
            event = AuditEvent.model_validate(fields)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(canonical_json(fields) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._seq += 1
            self._head = fields["hash"]
            return event

    @property
    def head_hash(self) -> str:
        return self._head

    # -- read -----------------------------------------------------------
    def iter_events(self) -> Iterator[AuditEvent]:
        if not self.path.exists():
            return iter(())
        return (AuditEvent.model_validate(json.loads(l)) for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip())

    def verify(self) -> tuple[bool, str]:
        return verify_chain(self.path)


def verify_chain(path: str | os.PathLike[str]) -> tuple[bool, str]:
    """Return (ok, message). Detects edits, deletions, reordering and truncation-in-the-middle."""
    p = Path(path)
    if not p.exists():
        return False, "audit file missing"
    prev = GENESIS
    expected_seq = 0
    n = 0
    with p.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                return False, f"line {lineno}: invalid json ({e})"
            if rec.get("seq") != expected_seq:
                return False, f"line {lineno}: seq {rec.get('seq')} != expected {expected_seq}"
            if rec.get("prev_hash") != prev:
                return False, f"line {lineno}: prev_hash mismatch"
            if _event_hash(rec) != rec.get("hash"):
                return False, f"line {lineno}: hash mismatch (content modified)"
            prev = rec["hash"]
            expected_seq += 1
            n += 1
    return True, f"ok: {n} events, head {prev[:12]}"
