"""Test harness shared by the pytest suite and the scenario eval.

Wraps the FastAPI app in a TestClient with a controllable clock, and mints
tokens for the cast of agents and people used in the scenarios.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from .app import create_app
from .auth import mint_token
from .backends import Store
from .config import DEFAULT_POLICY, Settings

TEST_SECRET = "test-only-secret-not-for-production-0123456789"
DEFAULT_NOW = datetime(2026, 12, 16, 14, 0, tzinfo=timezone.utc)  # a Wednesday afternoon


class Clock:
    def __init__(self, now: datetime = DEFAULT_NOW) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs) -> None:
        self.now = self.now + timedelta(**kwargs)


class Harness:
    def __init__(self, *, now: datetime = DEFAULT_NOW, audit_path: str | None = None,
                 audit_hmac_key: str | None = None, dry_run: bool = False,
                 policy_path: str = DEFAULT_POLICY) -> None:
        self.clock = Clock(now)
        self.store = Store()
        self.settings = Settings(jwt_secret=TEST_SECRET, policy_path=policy_path, audit_path=audit_path,
                                 audit_hmac_key=audit_hmac_key, dry_run=dry_run)
        self.app = create_app(self.settings, store=self.store, clock=self.clock)
        self.gateway = self.app.state.gateway
        self.client = TestClient(self.app)

    # --- tokens -------------------------------------------------------------------------
    def token(self, *, user: str, role: str, region: str, agent: str | None = None,
              ttl_seconds: int = 900, now: datetime | None = None, secret: str = TEST_SECRET) -> str:
        return mint_token(secret, user=user, role=role, region=region, agent=agent,
                          ttl_seconds=ttl_seconds, now=now or self.clock())

    def front_desk(self, user: str = "u-alice", region: str = "west") -> str:
        return self.token(agent="concierge-bot", user=user, role="front_desk", region=region)

    def manager_agent(self, user: str = "u-mia", region: str = "west") -> str:
        return self.token(agent="concierge-bot", user=user, role="duty_manager", region=region)

    def analyst(self, user: str = "u-raj", region: str = "west") -> str:
        return self.token(agent="reporting-bot", user=user, role="analyst", region=region)

    def approver(self, user: str = "u-mia", region: str = "west") -> str:
        return self.token(user=user, role="duty_manager", region=region)

    # --- calls --------------------------------------------------------------------------
    @staticmethod
    def _auth(token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    def call(self, token: str, tool: str, args, key: str | None = None, dry_run: bool = False):
        body = {"args": args, "dry_run": dry_run}
        if key:
            body["idempotency_key"] = key
        return self.client.post(f"/v1/tools/{tool}/call", json=body, headers=self._auth(token))

    def approve(self, token: str, approval_id: str, note: str | None = None):
        return self.client.post(f"/v1/approvals/{approval_id}/approve", json={"note": note},
                                headers=self._auth(token))

    def deny(self, token: str, approval_id: str, note: str | None = None):
        return self.client.post(f"/v1/approvals/{approval_id}/deny", json={"note": note},
                                headers=self._auth(token))

    def get(self, token: str, path: str):
        return self.client.get(path, headers=self._auth(token))

    def mcp(self, token: str, method: str, params: dict | None = None, msg_id: int = 1):
        return self.client.post("/mcp", json={"jsonrpc": "2.0", "id": msg_id, "method": method,
                                              "params": params or {}}, headers=self._auth(token))
