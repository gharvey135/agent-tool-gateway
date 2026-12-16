"""Signed caller identity.

Every request carries one bearer token that names both the agent making the
call and the human it acts for (user id, role, region). The identity comes
from the token signature, never from tool arguments, so an agent cannot
claim a different user or role by editing its own request body.

Two kinds of token exist:
  kind=agent  -> an agent acting on behalf of a user; may call tools
  kind=human  -> a person; may approve or deny queued calls
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt

ALGORITHM = "HS256"
CLOCK_SKEW_SECONDS = 60


class AuthError(Exception):
    pass


@dataclass(frozen=True)
class Principal:
    user: str
    role: str
    region: str
    kind: str  # "agent" or "human"
    agent: str | None = None

    @property
    def label(self) -> str:
        return f"{self.agent}->{self.user}" if self.agent else self.user


def mint_token(
    secret: str,
    *,
    user: str,
    role: str,
    region: str,
    agent: str | None = None,
    ttl_seconds: int = 900,
    now: datetime | None = None,
    issuer: str = "agent-tool-gateway",
    audience: str = "tool-gateway",
) -> str:
    now = now or datetime.now(timezone.utc)
    claims = {
        "iss": issuer,
        "aud": audience,
        "sub": user,
        "role": role,
        "region": region,
        "kind": "agent" if agent else "human",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
    }
    if agent:
        claims["agent"] = agent
    return jwt.encode(claims, secret, algorithm=ALGORITHM)


def verify_token(
    secret: str,
    token: str,
    *,
    now: datetime,
    issuer: str = "agent-tool-gateway",
    audience: str = "tool-gateway",
) -> Principal:
    """Verify signature, issuer, audience and expiry against the gateway clock."""
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=[ALGORITHM],  # pinned: rejects alg=none and key-confusion tricks
            audience=audience,
            issuer=issuer,
            options={"require": ["exp", "iat", "sub", "iss", "aud"], "verify_exp": False,
                     "verify_iat": False, "verify_nbf": False},
        )
    except jwt.PyJWTError as exc:
        raise AuthError(f"invalid token: {exc.__class__.__name__}") from exc

    # Time claims are checked against the gateway clock, not the library's wall clock,
    # so expiry behaviour is deterministic in tests and consistent with the audit log.
    ts = int(now.timestamp())
    if int(claims["exp"]) <= ts:
        raise AuthError("invalid token: expired")
    if int(claims["iat"]) > ts + CLOCK_SKEW_SECONDS:
        raise AuthError("invalid token: issued in the future")

    kind = claims.get("kind")
    agent = claims.get("agent")
    if kind not in {"agent", "human"} or (kind == "agent") != bool(agent):
        raise AuthError("invalid token: inconsistent kind/agent claims")
    for field in ("role", "region"):
        if not isinstance(claims.get(field), str) or not claims[field]:
            raise AuthError(f"invalid token: missing {field}")

    return Principal(
        user=str(claims["sub"]),
        role=claims["role"],
        region=claims["region"],
        kind=kind,
        agent=agent,
    )
