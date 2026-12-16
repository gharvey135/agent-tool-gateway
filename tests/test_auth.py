from datetime import timedelta

import jwt
import pytest

from gateway.auth import AuthError, mint_token, verify_token
from gateway.config import ConfigError, Settings
from gateway.testing import DEFAULT_NOW, TEST_SECRET

NOW = DEFAULT_NOW


def test_round_trip_agent_token():
    token = mint_token(TEST_SECRET, user="u-alice", role="front_desk", region="west", agent="concierge-bot", now=NOW)
    p = verify_token(TEST_SECRET, token, now=NOW)
    assert (p.user, p.role, p.region, p.kind, p.agent) == ("u-alice", "front_desk", "west", "agent", "concierge-bot")


def test_human_token_has_no_agent():
    p = verify_token(TEST_SECRET, mint_token(TEST_SECRET, user="u-mia", role="duty_manager", region="west", now=NOW), now=NOW)
    assert p.kind == "human" and p.agent is None


def test_wrong_secret_rejected():
    token = mint_token("x" * 40, user="u", role="r", region="west", agent="a", now=NOW)
    with pytest.raises(AuthError):
        verify_token(TEST_SECRET, token, now=NOW)


def test_expired_rejected():
    token = mint_token(TEST_SECRET, user="u", role="r", region="west", agent="a", ttl_seconds=60, now=NOW)
    with pytest.raises(AuthError, match="expired"):
        verify_token(TEST_SECRET, token, now=NOW + timedelta(seconds=61))


def test_future_issued_rejected():
    token = mint_token(TEST_SECRET, user="u", role="r", region="west", agent="a", now=NOW + timedelta(hours=1))
    with pytest.raises(AuthError, match="future"):
        verify_token(TEST_SECRET, token, now=NOW)


def test_alg_none_rejected():
    ts = int(NOW.timestamp())
    token = jwt.encode({"iss": "agent-tool-gateway", "aud": "tool-gateway", "sub": "u", "role": "r", "region": "west",
                        "kind": "agent", "agent": "a", "iat": ts, "exp": ts + 60}, key=None, algorithm="none")
    with pytest.raises(AuthError):
        verify_token(TEST_SECRET, token, now=NOW)


def test_wrong_audience_rejected():
    token = mint_token(TEST_SECRET, user="u", role="r", region="west", agent="a", now=NOW, audience="other")
    with pytest.raises(AuthError):
        verify_token(TEST_SECRET, token, now=NOW)


def test_inconsistent_kind_rejected():
    ts = int(NOW.timestamp())
    token = jwt.encode({"iss": "agent-tool-gateway", "aud": "tool-gateway", "sub": "u", "role": "r", "region": "west",
                        "kind": "human", "agent": "a", "iat": ts, "exp": ts + 60}, TEST_SECRET, algorithm="HS256")
    with pytest.raises(AuthError, match="inconsistent"):
        verify_token(TEST_SECRET, token, now=NOW)


def test_settings_require_strong_secret():
    with pytest.raises(ConfigError):
        Settings(jwt_secret="short")


def test_settings_from_env(monkeypatch):
    monkeypatch.setenv("GATEWAY_JWT_SECRET", TEST_SECRET)
    monkeypatch.setenv("GATEWAY_DRY_RUN", "true")
    s = Settings.from_env()
    assert s.dry_run is True and s.audit_path is None
