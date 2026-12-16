"""Command line helpers.

  python -m gateway.cli mint-token --agent concierge-bot --user u-alice --role front_desk --region west
  python -m gateway.cli mint-token --user u-mia --role duty_manager --region west     # human approver
  python -m gateway.cli verify-audit data/audit.jsonl
  python -m gateway.cli check-policy policy.yaml
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .audit import verify_file
from .auth import mint_token
from .backends import Store
from .config import DEFAULT_POLICY, MIN_SECRET_LENGTH
from .policy import PolicyError, load_policy
from .tools import build_registry


def _mint(ns: argparse.Namespace) -> int:
    secret = os.environ.get("GATEWAY_JWT_SECRET", "")
    if len(secret) < MIN_SECRET_LENGTH:
        print(f"GATEWAY_JWT_SECRET must be set (>= {MIN_SECRET_LENGTH} chars)", file=sys.stderr)
        return 2
    print(mint_token(secret, user=ns.user, role=ns.role, region=ns.region, agent=ns.agent,
                     ttl_seconds=ns.ttl))
    return 0


def _verify(ns: argparse.Namespace) -> int:
    key = os.environ.get("GATEWAY_AUDIT_HMAC_KEY") or None
    result = verify_file(ns.path, key)
    print(json.dumps(result.as_dict(), indent=2))
    return 0 if result.ok else 1


def _check(ns: argparse.Namespace) -> int:
    try:
        policy = load_policy(ns.path)
    except (PolicyError, OSError) as exc:
        print(f"policy invalid: {exc}", file=sys.stderr)
        return 1
    unknown = policy.tool_names() - set(build_registry(Store()))
    if unknown:
        print(f"policy invalid: unknown tool(s) {sorted(unknown)}", file=sys.stderr)
        return 1
    print(f"policy ok: {len(policy.agents)} agent(s), {len(policy.tools)} tool polic(ies)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gateway")
    sub = parser.add_subparsers(dest="command", required=True)

    m = sub.add_parser("mint-token", help="mint a dev token (agent token if --agent is given)")
    m.add_argument("--user", required=True)
    m.add_argument("--role", required=True)
    m.add_argument("--region", required=True)
    m.add_argument("--agent")
    m.add_argument("--ttl", type=int, default=900)
    m.set_defaults(func=_mint)

    v = sub.add_parser("verify-audit", help="verify the hash chain of an audit log file")
    v.add_argument("path")
    v.set_defaults(func=_verify)

    c = sub.add_parser("check-policy", help="validate a policy file")
    c.add_argument("path", nargs="?", default=DEFAULT_POLICY)
    c.set_defaults(func=_check)

    ns = parser.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    raise SystemExit(main())
