"""The decision pipeline. Framework-agnostic: the HTTP and MCP layers both call into this.

Order of checks for a tool call (first failure wins, every outcome is audited):

  1. tool exists                       -> 404 unknown-tool
  2. caller is an agent token          -> 403 agents-only
  3. agent and role are in the policy  -> 403 unknown-agent / role-not-granted
  4. tool granted to this role         -> 403 tool-not-granted
  5. per-agent rate limit              -> 429 rate-limit
  6. JSON Schema on arguments          -> 422 schema
  7. idempotency key on writes         -> 400 idempotency-key-required / 409 idempotency-key-reuse / replay
  8. allowed hours (role, then tool)   -> 403 outside-allowed-hours
  9. argument rules                    -> deny, or escalate to approval
 10. cumulative limits                 -> deny, or escalate to approval
 11. destructive effect                -> always escalate to approval
 12. dry run                           -> report the decision, execute nothing
 13. execute, redact output, record
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

import jsonschema

from . import policy as P
from .audit import AuditLog, args_digest
from .auth import AuthError, Principal, verify_token
from .backends import NotFound, Store
from .config import Settings
from .redaction import redact
from .state import (APPROVED, DENIED, EXPIRED, PENDING, ApprovalQueue, CumulativeLedger,
                    IdempotencyRecord, IdempotencyStore, SlidingWindowLimiter)
from .tools import DESTRUCTIVE, READ, ToolSpec, build_registry


@dataclass
class Outcome:
    status_code: int
    body: dict


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Gateway:
    def __init__(self, policy: P.Policy, settings: Settings, store: Store | None = None,
                 clock: Callable[[], datetime] | None = None, audit: AuditLog | None = None) -> None:
        self.policy = policy
        self.settings = settings
        self.clock = clock or _utcnow
        self.store = store or Store()
        self.registry: dict[str, ToolSpec] = build_registry(self.store)
        unknown = self.policy.tool_names() - set(self.registry)
        if unknown:
            raise P.PolicyError(f"policy references unknown tool(s): {sorted(unknown)}")
        self.audit = audit or AuditLog(settings.audit_path, settings.audit_hmac_key, self.clock)
        self.limiter = SlidingWindowLimiter()
        self.idempotency = IdempotencyStore()
        self.ledger = CumulativeLedger()
        self.approvals = ApprovalQueue()

    # --- identity -----------------------------------------------------------------------

    def authenticate(self, token: str | None) -> Principal:
        if not token:
            self._audit_auth_failure("missing bearer token")
            raise AuthError("missing bearer token")
        try:
            return verify_token(self.settings.jwt_secret, token, now=self.clock(),
                                issuer=self.settings.issuer, audience=self.settings.audience)
        except AuthError as exc:
            self._audit_auth_failure(str(exc))
            raise

    def _audit_auth_failure(self, detail: str) -> None:
        self.audit.append(event="auth", request_id=_rid(), agent=None, user=None, role=None,
                          tool=None, args_sha256=None, decision="unauthenticated",
                          rule="valid-signed-token", detail=detail)

    # --- discovery ----------------------------------------------------------------------

    def _role_policy(self, principal: Principal) -> P.RolePolicy | None:
        if principal.kind != "agent":
            return None
        agent = self.policy.agents.get(principal.agent or "")
        return agent.roles.get(principal.role) if agent else None

    def catalog(self, principal: Principal) -> list[ToolSpec]:
        role = self._role_policy(principal)
        if not role:
            return []
        return [self.registry[name] for name in role.tools if name in self.registry]

    # --- the call path --------------------------------------------------------------------

    def call(self, principal: Principal, tool: str, args: Any, idempotency_key: str | None = None,
             dry_run: bool = False) -> Outcome:
        rid = _rid()
        now = self.clock()
        dry_run = dry_run or self.settings.dry_run
        digest = args_digest(args)

        def record(decision: str, rule: str | None, detail: str | None = None) -> None:
            self.audit.append(event="tool_call", request_id=rid, agent=principal.agent,
                              user=principal.user, role=principal.role, tool=tool,
                              args_sha256=digest, decision=decision, rule=rule, detail=detail,
                              dry_run=dry_run)

        def refuse(status: int, decision: str, rule: str, reason: str) -> Outcome:
            record(decision, rule, reason)
            return Outcome(status, {"request_id": rid, "tool": tool, "decision": decision,
                                    "rule": rule, "reason": reason})

        spec = self.registry.get(tool)
        if spec is None:
            return refuse(404, "deny", "unknown-tool", f"no tool named '{tool}'")
        if principal.kind != "agent":
            return refuse(403, "deny", "agents-only", "only agent tokens may call tools")
        agent_policy = self.policy.agents.get(principal.agent or "")
        if agent_policy is None:
            return refuse(403, "deny", "unknown-agent", f"agent '{principal.agent}' is not in the policy")
        role_policy = agent_policy.roles.get(principal.role)
        if role_policy is None:
            return refuse(403, "deny", "role-not-granted",
                          f"agent '{principal.agent}' may not act for role '{principal.role}'")
        if tool not in role_policy.tools:
            return refuse(403, "deny", "tool-not-granted",
                          f"role '{principal.role}' via '{principal.agent}' may not call '{tool}'")

        rl = agent_policy.rate_limit
        if not self.limiter.allow(principal.agent or "", now.timestamp(), rl.max_calls, rl.window_seconds):
            return refuse(429, "rate_limited", "rate-limit",
                          f"more than {rl.max_calls} calls in {rl.window_seconds}s for agent '{principal.agent}'")

        if not isinstance(args, dict):
            return refuse(422, "invalid", "schema", "arguments must be a JSON object")
        errors = sorted(jsonschema.Draft202012Validator(spec.input_schema).iter_errors(args),
                        key=lambda e: list(e.path))
        if errors:
            first = errors[0]
            where = "/".join(str(p) for p in first.path) or "(root)"
            return refuse(422, "invalid", "schema", f"{where}: {first.message}")

        if spec.effect != READ:
            if not idempotency_key:
                return refuse(400, "invalid", "idempotency-key-required",
                              f"'{tool}' is a {spec.effect} tool; send an Idempotency-Key")
            existing = self.idempotency.get(principal.agent or "", idempotency_key)
            if existing is not None:
                if existing.tool != tool or existing.args_hash != digest:
                    return refuse(409, "conflict", "idempotency-key-reuse",
                                  "idempotency key was already used with different arguments")
                record("replayed", "idempotency-replay", f"original request {existing.body.get('request_id')}")
                return self._replay(existing)

        hours_rule = self._check_hours(role_policy, self.policy.tool_policy(tool), now)
        if hours_rule:
            return refuse(403, "deny", hours_rule[0], hours_rule[1])

        escalation: tuple[str, str] | None = None
        tool_policy = self.policy.tool_policy(tool)
        for rule in tool_policy.rules:
            passed, reason = self._evaluate_rule(rule, spec, args, principal)
            if passed:
                continue
            if rule.on_fail == P.DENY:
                return refuse(403, "deny", rule.id, reason)
            escalation = escalation or (rule.id, reason)

        for limit in tool_policy.cumulative:
            amount = args.get(limit.field)
            if not isinstance(amount, (int, float)):
                continue
            key = self._cumulative_key(limit, principal, args)
            spent = self.ledger.total(limit.id, key, now.timestamp(), limit.window_seconds)
            if spent + amount > limit.max_total:
                reason = (f"{limit.field} {spent:g} already used + {amount:g} requested exceeds "
                          f"{limit.max_total:g} per {limit.window_seconds}s for {limit.key}={key}")
                if limit.on_fail == P.DENY:
                    return refuse(403, "deny", limit.id, reason)
                escalation = escalation or (limit.id, reason)

        if spec.effect == DESTRUCTIVE and escalation is None:
            escalation = ("destructive-requires-approval", f"'{tool}' is irreversible")

        if dry_run:
            would = "pending_approval" if escalation else "allow"
            rule_id = escalation[0] if escalation else None
            record("dry_run", rule_id, f"would {would}")
            return Outcome(200, {"request_id": rid, "tool": tool, "decision": "dry_run",
                                 "would": would, "rule": rule_id,
                                 "reason": escalation[1] if escalation else None, "effect": spec.effect})

        if escalation:
            approval = self.approvals.create(tool=tool, args=args, principal=principal, rule=escalation[0],
                                             reason=escalation[1], now=now,
                                             ttl_seconds=self.policy.approval_ttl_seconds,
                                             idempotency_key=idempotency_key, request_id=rid)
            record("pending_approval", escalation[0], f"{escalation[1]}; approval {approval.id}")
            body = {"request_id": rid, "tool": tool, "decision": "pending_approval", "rule": escalation[0],
                    "reason": escalation[1], "effect": spec.effect,
                    "approval": {"approval_id": approval.id, "status": approval.status,
                                 "expires_at": approval.expires_at.isoformat()}}
            if idempotency_key:
                self.idempotency.put(principal.agent or "", idempotency_key,
                                     IdempotencyRecord(tool, digest, 202, body, approval.id))
            return Outcome(202, body)

        outcome = self._execute(spec, args, principal, rid, "allow", None)
        if spec.effect != READ and idempotency_key:
            self.idempotency.put(principal.agent or "", idempotency_key,
                                 IdempotencyRecord(tool, digest, outcome.status_code, outcome.body))
        return outcome

    def _execute(self, spec: ToolSpec, args: dict, principal: Principal, rid: str,
                 decision: str, rule: str | None) -> Outcome:
        now = self.clock()
        digest = args_digest(args)
        try:
            raw = spec.run(args)
        except NotFound as exc:
            self.audit.append(event="tool_call", request_id=rid, agent=principal.agent, user=principal.user,
                              role=principal.role, tool=spec.name, args_sha256=digest, decision="error",
                              rule=rule, detail=str(exc), dry_run=False)
            return Outcome(404, {"request_id": rid, "tool": spec.name, "decision": "error",
                                 "rule": rule, "reason": str(exc)})
        result, redactions = redact(raw)
        for limit in self.policy.tool_policy(spec.name).cumulative:
            amount = args.get(limit.field)
            if isinstance(amount, (int, float)):
                self.ledger.record(limit.id, spec.name, self._cumulative_key(limit, principal, args),
                                   float(amount), now.timestamp())
        self.audit.append(event="tool_call", request_id=rid, agent=principal.agent, user=principal.user,
                          role=principal.role, tool=spec.name, args_sha256=digest, decision=decision,
                          rule=rule, detail=f"executed; {redactions} redaction(s)", dry_run=False)
        return Outcome(200, {"request_id": rid, "tool": spec.name, "decision": decision, "rule": rule,
                             "effect": spec.effect, "result": result, "redactions": redactions})

    def _replay(self, record: IdempotencyRecord) -> Outcome:
        if record.approval_id:
            approval = self.approvals.get(record.approval_id)
            if approval:
                self.approvals.expire_stale(self.clock())
                body = dict(record.body)
                body["approval"] = approval.view(include_args=False)
                return Outcome(record.status_code, {**body, "replayed": True})
        return Outcome(record.status_code, {**record.body, "replayed": True})

    # --- rule helpers -------------------------------------------------------------------

    @staticmethod
    def _check_hours(role: P.RolePolicy, tool: P.ToolPolicy, now: datetime) -> tuple[str, str] | None:
        for scope, hours in (("role", role.hours), ("tool", tool.hours)):
            if hours and not hours.contains(now):
                return ("outside-allowed-hours",
                        f"{scope} allowed {hours.start:%H:%M}-{hours.end:%H:%M} {hours.tz}")
        return None

    @staticmethod
    def _evaluate_rule(rule: P.Rule, spec: ToolSpec, args: dict, principal: Principal) -> tuple[bool, str]:
        if rule.check == "same_region":
            region = spec.region_of(args)
            # Unknown resources and out-of-region resources get the same answer, so the
            # gateway cannot be used to enumerate which ids exist in other regions.
            if region is None or region != principal.region:
                return False, f"resource is not in caller region '{principal.region}' or does not exist"
            return True, ""
        if rule.field not in args:
            return True, ""  # optional field not supplied; rule does not apply
        actual = args[rule.field]
        try:
            ok = P.OPS[rule.op](actual, rule.value)
        except TypeError:
            ok = False
        return ok, f"{rule.field}={actual!r} fails {rule.op} {rule.value!r}"

    @staticmethod
    def _cumulative_key(limit: P.Cumulative, principal: Principal, args: dict) -> str:
        if limit.key == "caller":
            return principal.user
        return str(args.get(limit.key))

    # --- approvals ----------------------------------------------------------------------

    def _is_approver(self, principal: Principal) -> bool:
        return principal.kind == "human" and principal.role in self.policy.approver_roles

    def list_approvals(self, principal: Principal) -> Outcome:
        if not self._is_approver(principal):
            return Outcome(403, {"decision": "deny", "rule": "approver-role-required",
                                 "reason": "only human approvers can list the queue"})
        self._expire()
        return Outcome(200, {"approvals": [a.view() for a in self.approvals.pending()]})

    def get_approval(self, principal: Principal, approval_id: str) -> Outcome:
        self._expire()
        approval = self.approvals.get(approval_id)
        if approval is None:
            return Outcome(404, {"decision": "error", "rule": None, "reason": "no such approval"})
        requester = approval.requested_by
        own = principal.kind == "agent" and (principal.agent, principal.user) == (requester.agent, requester.user)
        if not (own or self._is_approver(principal)):
            return Outcome(403, {"decision": "deny", "rule": "approval-not-visible",
                                 "reason": "not the requester or an approver"})
        return Outcome(200, approval.view(include_args=self._is_approver(principal)))

    def decide(self, principal: Principal, approval_id: str, approve: bool, note: str | None = None) -> Outcome:
        rid = _rid()
        approval = self.approvals.get(approval_id)

        def record(decision: str, rule: str | None, detail: str) -> None:
            self.audit.append(event="approval_decision", request_id=rid, agent=principal.agent,
                              user=principal.user, role=principal.role,
                              tool=approval.tool if approval else None,
                              args_sha256=args_digest(approval.args) if approval else None,
                              decision=decision, rule=rule, detail=detail, approval_id=approval_id)

        def refuse(status: int, rule: str, reason: str) -> Outcome:
            record("deny", rule, reason)
            return Outcome(status, {"request_id": rid, "decision": "deny", "rule": rule, "reason": reason})

        if approval is None:
            return refuse(404, "unknown-approval", "no such approval")
        if principal.kind != "human":
            return refuse(403, "approver-must-be-human", "agent tokens cannot approve or deny calls")
        if principal.role not in self.policy.approver_roles:
            return refuse(403, "approver-role-required", f"role '{principal.role}' cannot approve")
        if principal.user == approval.requested_by.user:
            return refuse(403, "no-self-approval", "the user the agent acted for cannot approve the same call")
        self._expire()
        if approval.status == EXPIRED:
            return refuse(410, "approval-expired", f"approval expired at {approval.expires_at.isoformat()}")
        if approval.status != PENDING:
            return refuse(409, "approval-already-decided", f"approval is already {approval.status}")

        approval.decided_by = principal.user
        approval.decided_at = self.clock()
        approval.note = note
        if not approve:
            approval.status = DENIED
            record("denied_by_approver", approval.rule, note or "")
            return Outcome(200, approval.view())

        approval.status = APPROVED
        record("approved", approval.rule, note or "")
        spec = self.registry[approval.tool]
        outcome = self._execute(spec, approval.args, approval.requested_by, approval.request_id,
                                "allow_after_approval", approval.rule)
        approval.result = outcome.body.get("result")
        approval.redactions = outcome.body.get("redactions", 0)
        if outcome.status_code != 200:
            approval.result = {"error": outcome.body.get("reason")}
        return Outcome(200, approval.view())

    def _expire(self) -> None:
        for item in self.approvals.expire_stale(self.clock()):
            self.audit.append(event="approval_decision", request_id=_rid(), agent=None, user=None, role=None,
                              tool=item.tool, args_sha256=args_digest(item.args), decision="expired",
                              rule=item.rule, detail=f"approval {item.id} expired unanswered",
                              approval_id=item.id)

    # --- audit --------------------------------------------------------------------------

    def verify_audit(self, principal: Principal) -> Outcome:
        if principal.kind != "human" or principal.role not in self.policy.auditor_roles:
            return Outcome(403, {"decision": "deny", "rule": "auditor-role-required",
                                 "reason": "only human auditors can verify the log"})
        return Outcome(200, self.audit.verify().as_dict())


def _rid() -> str:
    return f"req_{uuid.uuid4().hex[:12]}"
