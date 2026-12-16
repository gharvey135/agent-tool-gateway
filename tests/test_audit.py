import json

import pytest

from gateway.audit import GENESIS, AuditLog, args_digest, verify_entries, verify_file


def make_log(path=None, key=None, n=4):
    log = AuditLog(path=str(path) if path else None, hmac_key=key)
    for i in range(n):
        log.append(event="tool_call", tool="t", decision="allow" if i % 2 else "deny", rule=f"r{i}")
    return log


def test_chain_links_entries():
    log = make_log()
    assert log.entries[0]["prev_hash"] == GENESIS
    for prev, cur in zip(log.entries, log.entries[1:]):
        assert cur["prev_hash"] == prev["hash"]
    assert log.verify().ok and log.verify().checked == 4


def test_args_digest_is_order_independent():
    assert args_digest({"a": 1, "b": 2}) == args_digest({"b": 2, "a": 1})
    assert args_digest({"a": 1}) != args_digest({"a": 2})


def test_edit_detected(tmp_path):
    path = tmp_path / "a.jsonl"
    make_log(path)
    lines = path.read_text().splitlines()
    e = json.loads(lines[1]); e["decision"] = "tampered"; lines[1] = json.dumps(e)
    path.write_text("\n".join(lines) + "\n")
    res = verify_file(path)
    assert not res.ok and res.first_bad_seq == 2


def test_deletion_detected(tmp_path):
    path = tmp_path / "a.jsonl"
    make_log(path)
    lines = path.read_text().splitlines()
    del lines[2]
    path.write_text("\n".join(lines) + "\n")
    res = verify_file(path)
    assert not res.ok and "sequence gap" in res.reason


def test_reorder_detected():
    log = make_log()
    entries = list(log.entries)
    entries[1], entries[2] = entries[2], entries[1]
    assert not verify_entries(entries).ok


def test_garbage_line_detected(tmp_path):
    path = tmp_path / "a.jsonl"
    make_log(path)
    with open(path, "a") as fh:
        fh.write("not json\n")
    assert not verify_file(path).ok


def test_hmac_chain_needs_key(tmp_path):
    path = tmp_path / "a.jsonl"
    make_log(path, key="k1")
    assert verify_file(path, "k1").ok
    assert not verify_file(path, "wrong").ok
    assert not verify_file(path, None).ok


def test_reopen_appends_to_existing_chain(tmp_path):
    path = tmp_path / "a.jsonl"
    make_log(path, n=2)
    log = AuditLog(path=str(path))
    log.append(event="x", decision="allow")
    assert verify_file(path).ok and verify_file(path).checked == 3


def test_refuses_to_append_to_broken_chain(tmp_path):
    path = tmp_path / "a.jsonl"
    make_log(path)
    lines = path.read_text().splitlines()
    path.write_text("\n".join(lines[:1] + lines[2:]) + "\n")
    with pytest.raises(RuntimeError, match="broken audit chain"):
        AuditLog(path=str(path))
