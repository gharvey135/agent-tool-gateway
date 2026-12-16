"""Per-process state: rate-limit windows, idempotency records, cumulative ledgers, approvals.

Everything here is in memory. A multi-replica deployment would move these to
Redis or Postgres; the interfaces are small on purpose so that swap is local.
"""

from __future__ import annotations

import secrets
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .auth import Principal


class SlidingWindowLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, now: float, max_calls: int, window_seconds: int) -> bool:
        hits = self._hits[key]
        while hits and hits[0] <= now - window_seconds:
            hits.popleft()
        if len(hits) >= max_calls:
            return False
        hits.append(now)
        return True


@dataclass
class IdempotencyRecord:
    tool: str
    args_hash: str
    status_code: int
    body: dict
    approval_id: str | None = None


class IdempotencyStore:
    def __init__(self) -> None:
        self._records: dict[tuple[str, str], IdempotencyRecord] = {}

    def get(self, agent: str, key: str) -> IdempotencyRecord | None:
        return self._records.get((agent, key))

    def put(self, agent: str, key: str, record: IdempotencyRecord) -> None:
        self._records[(agent, key)] = record


class CumulativeLedger:
    """Running totals of a numeric argument (e.g. refund amount) per key within a time window."""

    def __init__(self) -> None:
        self._rows: list[tuple[float, str, str, str, float]] = []  # ts, rule id, tool, key, amount

    def total(self, rule_id: str, key: str, now: float, window_seconds: int) -> float:
        return sum(a for ts, rid, _, k, a in self._rows
                   if rid == rule_id and k == key and ts > now - window_seconds)

    def record(self, rule_id: str, tool: str, key: str, amount: float, now: float) -> None:
        self._rows.append((now, rule_id, tool, key, amount))


PENDING, APPROVED, DENIED, EXPIRED = "pending", "approved", "denied", "expired"


@dataclass
class Approval:
    id: str
    tool: str
    args: dict
    requested_by: Principal
    rule: str
    reason: str
    created_at: datetime
    expires_at: datetime
    idempotency_key: str | None
    request_id: str
    status: str = PENDING
    decided_by: str | None = None
    decided_at: datetime | None = None
    note: str | None = None
    result: Any = None
    redactions: int = 0

    def view(self, include_args: bool = True) -> dict:
        data = {
            "approval_id": self.id,
            "status": self.status,
            "tool": self.tool,
            "rule": self.rule,
            "reason": self.reason,
            "requested_by": {"agent": self.requested_by.agent, "user": self.requested_by.user,
                             "role": self.requested_by.role},
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "decided_by": self.decided_by,
            "decided_at": self.decided_at.isoformat() if self.decided_at else None,
            "note": self.note,
        }
        if include_args:
            data["args"] = self.args
        if self.status == APPROVED:
            data["result"] = self.result
            data["redactions"] = self.redactions
        return data


@dataclass
class ApprovalQueue:
    items: dict[str, Approval] = field(default_factory=dict)

    def create(self, *, tool: str, args: dict, principal: Principal, rule: str, reason: str,
               now: datetime, ttl_seconds: int, idempotency_key: str | None, request_id: str) -> Approval:
        approval = Approval(
            id=f"apr_{secrets.token_hex(8)}",
            tool=tool,
            args=args,
            requested_by=principal,
            rule=rule,
            reason=reason,
            created_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
            idempotency_key=idempotency_key,
            request_id=request_id,
        )
        self.items[approval.id] = approval
        return approval

    def get(self, approval_id: str) -> Approval | None:
        return self.items.get(approval_id)

    def expire_stale(self, now: datetime) -> list[Approval]:
        expired = []
        for item in self.items.values():
            if item.status == PENDING and now >= item.expires_at:
                item.status = EXPIRED
                expired.append(item)
        return expired

    def pending(self) -> list[Approval]:
        return [a for a in self.items.values() if a.status == PENDING]
