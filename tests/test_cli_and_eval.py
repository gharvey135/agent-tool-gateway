import json

from gateway import cli
from gateway.audit import AuditLog
from gateway.testing import TEST_SECRET


def test_mint_token_requires_secret(monkeypatch, capsys):
    monkeypatch.delenv("GATEWAY_JWT_SECRET", raising=False)
    assert cli.main(["mint-token", "--user", "u", "--role", "r", "--region", "west"]) == 2


def test_mint_token_prints_jwt(monkeypatch, capsys):
    monkeypatch.setenv("GATEWAY_JWT_SECRET", TEST_SECRET)
    assert cli.main(["mint-token", "--agent", "concierge-bot", "--user", "u", "--role", "front_desk", "--region", "west"]) == 0
    assert capsys.readouterr().out.count(".") == 2


def test_verify_audit_exit_codes(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("GATEWAY_AUDIT_HMAC_KEY", raising=False)
    path = tmp_path / "a.jsonl"
    log = AuditLog(str(path))
    for i in range(3):
        log.append(event="e", decision="allow", n=i)
    assert cli.main(["verify-audit", str(path)]) == 0
    lines = path.read_text().splitlines()
    e = json.loads(lines[0]); e["n"] = 99; lines[0] = json.dumps(e)
    path.write_text("\n".join(lines) + "\n")
    assert cli.main(["verify-audit", str(path)]) == 1
    assert '"first_bad_seq": 1' in capsys.readouterr().out


def test_check_policy(tmp_path):
    assert cli.main(["check-policy"]) == 0
    bad = tmp_path / "p.yaml"
    bad.write_text("version: 1\nagents:\n  a:\n    roles:\n      r:\n        tools: [nope]\n")
    assert cli.main(["check-policy", str(bad)]) == 1


def test_eval_known_gaps_are_exactly_the_documented_ones():
    """The README lists three gaps. If one closes or a new one opens, this fails and the README must change."""
    from eval.run_eval import run, summarize

    summary = summarize(run())
    assert sorted(summary["failures"]) == ["A19", "A25", "A26"]
    assert summary["total"] == 44
