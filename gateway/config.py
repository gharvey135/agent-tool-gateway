"""Runtime settings, read from environment variables.

Secrets never live in the repo or the policy file. The gateway refuses to
start without a signing secret of reasonable length.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_POLICY = str(Path(__file__).resolve().parent.parent / "policy.yaml")
MIN_SECRET_LENGTH = 32


class ConfigError(RuntimeError):
    pass


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    jwt_secret: str
    policy_path: str = DEFAULT_POLICY
    audit_path: str | None = None
    audit_hmac_key: str | None = None
    dry_run: bool = False
    issuer: str = "agent-tool-gateway"
    audience: str = "tool-gateway"

    def __post_init__(self) -> None:
        if not self.jwt_secret or len(self.jwt_secret) < MIN_SECRET_LENGTH:
            raise ConfigError(
                f"GATEWAY_JWT_SECRET must be set and at least {MIN_SECRET_LENGTH} characters"
            )

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            jwt_secret=os.environ.get("GATEWAY_JWT_SECRET", ""),
            policy_path=os.environ.get("GATEWAY_POLICY_PATH", DEFAULT_POLICY),
            audit_path=os.environ.get("GATEWAY_AUDIT_PATH") or None,
            audit_hmac_key=os.environ.get("GATEWAY_AUDIT_HMAC_KEY") or None,
            dry_run=_truthy(os.environ.get("GATEWAY_DRY_RUN")),
        )
