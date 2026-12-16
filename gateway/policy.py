"""Declarative policy: which agent, acting for which role, may call which tool, and how.

The policy file is data, not code. Constraints use a small fixed vocabulary
(field comparisons and named checks) so nothing in the file is ever evaluated
as Python. The loader validates structure up front and fails loudly on typos,
because a silently ignored rule is worse than a gateway that will not start.
"""

from __future__ import annotations

import operator
from dataclasses import dataclass, field
from datetime import datetime, time
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import yaml

DENY, REQUIRE_APPROVAL = "deny", "require_approval"
ON_FAIL = (DENY, REQUIRE_APPROVAL)

OPS = {
    "<=": operator.le,
    "<": operator.lt,
    ">=": operator.ge,
    ">": operator.gt,
    "==": operator.eq,
    "!=": operator.ne,
    "in": lambda a, b: a in b,
    "not_in": lambda a, b: a not in b,
}
CHECKS = ("same_region",)


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Hours:
    start: time
    end: time
    tz: str = "UTC"

    def contains(self, now: datetime) -> bool:
        local = now.astimezone(ZoneInfo(self.tz)).time()
        if self.start <= self.end:
            return self.start <= local < self.end
        return local >= self.start or local < self.end  # window crosses midnight


@dataclass(frozen=True)
class RateLimit:
    max_calls: int
    window_seconds: int


@dataclass(frozen=True)
class Rule:
    id: str
    on_fail: str
    field: str | None = None
    op: str | None = None
    value: Any = None
    check: str | None = None


@dataclass(frozen=True)
class Cumulative:
    id: str
    field: str
    key: str  # an argument name, or "caller" for the human the agent acts for
    max_total: float
    window_seconds: int
    on_fail: str


@dataclass(frozen=True)
class RolePolicy:
    tools: tuple[str, ...]
    hours: Hours | None = None


@dataclass(frozen=True)
class AgentPolicy:
    name: str
    rate_limit: RateLimit
    roles: dict[str, RolePolicy]


@dataclass(frozen=True)
class ToolPolicy:
    rules: tuple[Rule, ...] = ()
    cumulative: tuple[Cumulative, ...] = ()
    hours: Hours | None = None


@dataclass(frozen=True)
class Policy:
    agents: dict[str, AgentPolicy]
    tools: dict[str, ToolPolicy]
    approver_roles: tuple[str, ...]
    approval_ttl_seconds: int
    auditor_roles: tuple[str, ...] = field(default=())

    def tool_policy(self, name: str) -> ToolPolicy:
        return self.tools.get(name, ToolPolicy())

    def tool_names(self) -> set[str]:
        names = set(self.tools)
        for agent in self.agents.values():
            for role in agent.roles.values():
                names.update(role.tools)
        return names


# --- parsing --------------------------------------------------------------------------

def _require(mapping: dict, key: str, where: str) -> Any:
    if not isinstance(mapping, dict) or key not in mapping:
        raise PolicyError(f"{where}: missing required key '{key}'")
    return mapping[key]


def _check_keys(mapping: dict, allowed: set[str], where: str) -> None:
    unknown = set(mapping) - allowed
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {sorted(unknown)}")


def _parse_time(value: str, where: str) -> time:
    try:
        return time.fromisoformat(str(value))
    except ValueError as exc:
        raise PolicyError(f"{where}: bad time '{value}'") from exc


def _parse_hours(raw: dict | None, where: str) -> Hours | None:
    if raw is None:
        return None
    _check_keys(raw, {"start", "end", "tz"}, where)
    tz = raw.get("tz", "UTC")
    try:
        ZoneInfo(tz)
    except Exception as exc:  # noqa: BLE001 - any zoneinfo failure is a config error
        raise PolicyError(f"{where}: unknown timezone '{tz}'") from exc
    return Hours(
        start=_parse_time(_require(raw, "start", where), where),
        end=_parse_time(_require(raw, "end", where), where),
        tz=tz,
    )


def _parse_rate_limit(raw: dict, where: str) -> RateLimit:
    _check_keys(raw, {"max_calls", "window_seconds"}, where)
    limit = RateLimit(int(_require(raw, "max_calls", where)), int(_require(raw, "window_seconds", where)))
    if limit.max_calls < 1 or limit.window_seconds < 1:
        raise PolicyError(f"{where}: rate limit values must be positive")
    return limit


def _parse_rule(raw: dict, where: str) -> Rule:
    _check_keys(raw, {"id", "on_fail", "field", "op", "value", "check"}, where)
    rule = Rule(
        id=str(_require(raw, "id", where)),
        on_fail=raw.get("on_fail", DENY),
        field=raw.get("field"),
        op=raw.get("op"),
        value=raw.get("value"),
        check=raw.get("check"),
    )
    where = f"{where} ({rule.id})"
    if rule.on_fail not in ON_FAIL:
        raise PolicyError(f"{where}: on_fail must be one of {ON_FAIL}")
    if rule.check is not None:
        if rule.check not in CHECKS:
            raise PolicyError(f"{where}: unknown check '{rule.check}', expected one of {CHECKS}")
        if rule.field or rule.op:
            raise PolicyError(f"{where}: a rule uses either 'check' or 'field/op/value', not both")
    else:
        if not rule.field or rule.op not in OPS or "value" not in raw:
            raise PolicyError(f"{where}: field rules need 'field', 'op' (one of {list(OPS)}) and 'value'")
    return rule


def _parse_cumulative(raw: dict, where: str) -> Cumulative:
    _check_keys(raw, {"id", "field", "key", "max_total", "window_seconds", "on_fail"}, where)
    item = Cumulative(
        id=str(_require(raw, "id", where)),
        field=str(_require(raw, "field", where)),
        key=str(_require(raw, "key", where)),
        max_total=float(_require(raw, "max_total", where)),
        window_seconds=int(_require(raw, "window_seconds", where)),
        on_fail=raw.get("on_fail", REQUIRE_APPROVAL),
    )
    if item.on_fail not in ON_FAIL:
        raise PolicyError(f"{where} ({item.id}): on_fail must be one of {ON_FAIL}")
    return item


def parse_policy(raw: dict) -> Policy:
    if not isinstance(raw, dict):
        raise PolicyError("policy root must be a mapping")
    _check_keys(raw, {"version", "defaults", "agents", "tools"}, "policy")
    if raw.get("version") != 1:
        raise PolicyError("policy: only version 1 is supported")

    defaults = raw.get("defaults") or {}
    _check_keys(defaults, {"rate_limit", "approval_ttl_seconds", "approver_roles", "auditor_roles"}, "defaults")
    default_rl = _parse_rate_limit(defaults.get("rate_limit", {"max_calls": 60, "window_seconds": 60}),
                                   "defaults.rate_limit")

    agents: dict[str, AgentPolicy] = {}
    for name, body in (_require(raw, "agents", "policy") or {}).items():
        where = f"agents.{name}"
        _check_keys(body, {"description", "rate_limit", "roles"}, where)
        roles = {}
        for role_name, role_body in (_require(body, "roles", where) or {}).items():
            rwhere = f"{where}.roles.{role_name}"
            _check_keys(role_body, {"tools", "hours"}, rwhere)
            roles[role_name] = RolePolicy(
                tools=tuple(_require(role_body, "tools", rwhere)),
                hours=_parse_hours(role_body.get("hours"), f"{rwhere}.hours"),
            )
        rl = _parse_rate_limit(body["rate_limit"], f"{where}.rate_limit") if "rate_limit" in body else default_rl
        agents[name] = AgentPolicy(name=name, rate_limit=rl, roles=roles)

    tools: dict[str, ToolPolicy] = {}
    for name, body in (raw.get("tools") or {}).items():
        where = f"tools.{name}"
        body = body or {}
        _check_keys(body, {"rules", "cumulative", "hours"}, where)
        tools[name] = ToolPolicy(
            rules=tuple(_parse_rule(r, f"{where}.rules") for r in body.get("rules") or []),
            cumulative=tuple(_parse_cumulative(c, f"{where}.cumulative") for c in body.get("cumulative") or []),
            hours=_parse_hours(body.get("hours"), f"{where}.hours"),
        )

    ids = [r.id for t in tools.values() for r in t.rules] + [c.id for t in tools.values() for c in t.cumulative]
    duplicates = {i for i in ids if ids.count(i) > 1}
    # The same rule id may legitimately appear on several tools (e.g. a shared region rule),
    # so duplicates are allowed only when the definitions are identical.
    for dup in duplicates:
        defs = {repr((r.on_fail, r.field, r.op, r.value, r.check))
                for t in tools.values() for r in t.rules if r.id == dup}
        if len(defs) > 1:
            raise PolicyError(f"rule id '{dup}' is defined differently in more than one place")

    return Policy(
        agents=agents,
        tools=tools,
        approver_roles=tuple(defaults.get("approver_roles", ["duty_manager"])),
        approval_ttl_seconds=int(defaults.get("approval_ttl_seconds", 900)),
        auditor_roles=tuple(defaults.get("auditor_roles", defaults.get("approver_roles", ["duty_manager"]))),
    )


def load_policy(path: str | Path) -> Policy:
    with open(path, encoding="utf-8") as fh:
        return parse_policy(yaml.safe_load(fh))
