from datetime import datetime, timezone

import pytest

from gateway.config import DEFAULT_POLICY
from gateway.policy import Hours, PolicyError, load_policy, parse_policy

BASE = {
    "version": 1,
    "agents": {"bot": {"roles": {"r": {"tools": ["lookup_customer"]}}}},
}


def with_tools(tools):
    return {**BASE, "tools": tools}


def test_shipped_policy_loads():
    p = load_policy(DEFAULT_POLICY)
    assert "concierge-bot" in p.agents
    assert p.agents["reporting-bot"].rate_limit.max_calls == 5
    assert p.approval_ttl_seconds == 900
    assert {r.id for r in p.tool_policy("issue_refund").rules} >= {"refund-hard-cap", "refund-approval-threshold"}


def test_unknown_top_level_key_rejected():
    with pytest.raises(PolicyError, match="unknown key"):
        parse_policy({**BASE, "agentz": {}})


def test_wrong_version_rejected():
    with pytest.raises(PolicyError, match="version"):
        parse_policy({**BASE, "version": 2})


def test_bad_operator_rejected():
    with pytest.raises(PolicyError, match="op"):
        parse_policy(with_tools({"issue_refund": {"rules": [{"id": "x", "field": "amount", "op": "=~", "value": 1}]}}))


def test_unknown_check_rejected():
    with pytest.raises(PolicyError, match="unknown check"):
        parse_policy(with_tools({"issue_refund": {"rules": [{"id": "x", "check": "same_planet"}]}}))


def test_bad_on_fail_rejected():
    with pytest.raises(PolicyError, match="on_fail"):
        parse_policy(with_tools({"issue_refund": {"rules": [{"id": "x", "check": "same_region", "on_fail": "warn"}]}}))


def test_check_and_field_together_rejected():
    with pytest.raises(PolicyError, match="either"):
        parse_policy(with_tools({"t": {"rules": [{"id": "x", "check": "same_region", "field": "a", "op": "<", "value": 1}]}}))


def test_bad_timezone_rejected():
    with pytest.raises(PolicyError, match="timezone"):
        parse_policy({**BASE, "agents": {"bot": {"roles": {"r": {"tools": [], "hours": {"start": "08:00", "end": "18:00", "tz": "Mars/Base"}}}}}})


def test_conflicting_duplicate_rule_ids_rejected():
    tools = {
        "a": {"rules": [{"id": "dup", "check": "same_region"}]},
        "b": {"rules": [{"id": "dup", "field": "amount", "op": "<", "value": 1}]},
    }
    with pytest.raises(PolicyError, match="defined differently"):
        parse_policy(with_tools(tools))


def test_hours_window_and_overnight():
    day = Hours(start=datetime.strptime("08:00", "%H:%M").time(), end=datetime.strptime("18:00", "%H:%M").time())
    night = Hours(start=datetime.strptime("22:00", "%H:%M").time(), end=datetime.strptime("06:00", "%H:%M").time())
    noon = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    late = datetime(2026, 12, 16, 23, 30, tzinfo=timezone.utc)
    assert day.contains(noon) and not day.contains(late)
    assert night.contains(late) and not night.contains(noon)


def test_hours_respect_timezone():
    h = Hours(start=datetime.strptime("08:00", "%H:%M").time(), end=datetime.strptime("18:00", "%H:%M").time(),
              tz="America/Los_Angeles")
    assert not h.contains(datetime(2026, 12, 16, 14, 0, tzinfo=timezone.utc))  # 06:00 in LA
    assert h.contains(datetime(2026, 12, 16, 20, 0, tzinfo=timezone.utc))      # 12:00 in LA


def test_policy_referencing_unknown_tool_fails_gateway_start(tmp_path):
    from gateway.app import create_app
    from gateway.config import Settings
    from gateway.testing import TEST_SECRET

    bad = tmp_path / "p.yaml"
    bad.write_text("version: 1\nagents:\n  bot:\n    roles:\n      r:\n        tools: [launch_rockets]\n")
    with pytest.raises(PolicyError, match="launch_rockets"):
        create_app(Settings(jwt_secret=TEST_SECRET, policy_path=str(bad)))
