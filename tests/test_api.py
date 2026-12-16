"""API-level tests: the full request path through FastAPI."""

from gateway.testing import Harness

REFUND = {"customer_id": "C1001", "amount": 50, "reason": "minibar error"}


def test_healthz(h):
    assert h.client.get("/healthz").json()["status"] == "ok"


def test_missing_token_is_401_and_audited(h):
    r = h.client.get("/v1/tools")
    assert r.status_code == 401 and r.headers["WWW-Authenticate"] == "Bearer"
    assert h.gateway.audit.entries[-1]["decision"] == "unauthenticated"


def test_catalog_filtered_by_role(h):
    fd = {t["name"] for t in h.get(h.front_desk(), "/v1/tools").json()["tools"]}
    mgr = {t["name"] for t in h.get(h.manager_agent(), "/v1/tools").json()["tools"]}
    assert "export_customer_list" not in fd and "export_customer_list" in mgr
    assert h.get(h.approver(), "/v1/tools").json()["tools"] == []


def test_catalog_includes_effect_and_schema(h):
    tools = {t["name"]: t for t in h.get(h.front_desk(), "/v1/tools").json()["tools"]}
    assert tools["cancel_reservation"]["effect"] == "destructive"
    assert tools["issue_refund"]["input_schema"]["additionalProperties"] is False


def test_read_allowed_and_redacted(h):
    r = h.call(h.front_desk(), "lookup_customer", {"customer_id": "C1001"})
    body = r.json()
    assert r.status_code == 200 and body["decision"] == "allow"
    assert body["result"]["email"] == "[REDACTED:email]" and body["redactions"] == 3


def test_export_result_is_redacted_after_approval(h):
    r = h.call(h.manager_agent(), "export_customer_list", {"region": "west"}, key="e1")
    out = h.approve(h.approver(user="u-sec-lead"), r.json()["approval"]["approval_id"]).json()
    assert out["status"] == "approved" and out["result"]["count"] == 5
    assert all(c["email"] == "[REDACTED:email]" for c in out["result"]["customers"])


def test_unknown_tool_404(h):
    r = h.call(h.front_desk(), "nope", {})
    assert r.status_code == 404 and r.json()["rule"] == "unknown-tool"


def test_tool_not_granted_403(h):
    r = h.call(h.front_desk(), "export_customer_list", {"region": "west"}, key="x")
    assert r.status_code == 403 and r.json()["rule"] == "tool-not-granted"


def test_unknown_agent_and_role(h):
    t = h.token(agent="rogue-bot", user="u", role="front_desk", region="west")
    assert h.call(t, "lookup_customer", {"customer_id": "C1001"}).json()["rule"] == "unknown-agent"
    t = h.token(agent="concierge-bot", user="u", role="analyst", region="west")
    assert h.call(t, "lookup_customer", {"customer_id": "C1001"}).json()["rule"] == "role-not-granted"


def test_schema_violation_422(h):
    r = h.call(h.front_desk(), "issue_refund", {"customer_id": "C1001", "amount": "50", "reason": "x y z"}, key="k")
    assert r.status_code == 422 and r.json()["rule"] == "schema"
    assert "amount" in r.json()["reason"]


def test_non_object_args_rejected(h):
    r = h.call(h.front_desk(), "lookup_customer", ["C1001"])
    assert r.status_code == 422


def test_region_rule_denies(h):
    r = h.call(h.front_desk(), "update_reservation", {"reservation_id": "R5002", "guests": 2}, key="k")
    assert r.status_code == 403 and r.json()["rule"] == "reservation-in-caller-region"


def test_east_caller_can_reach_east(h):
    r = h.call(h.front_desk(region="east"), "lookup_customer", {"customer_id": "C1002"})
    assert r.status_code == 200


def test_small_write_executes(h):
    r = h.call(h.front_desk(), "issue_refund", REFUND, key="k1")
    assert r.status_code == 200 and r.json()["result"]["refund_id"] == "RF-000001"
    assert len(h.store.refunds) == 1


def test_write_requires_idempotency_key(h):
    r = h.call(h.front_desk(), "issue_refund", REFUND)
    assert r.status_code == 400 and r.json()["rule"] == "idempotency-key-required"


def test_idempotency_header_accepted(h):
    r = h.client.post("/v1/tools/issue_refund/call", json={"args": REFUND},
                      headers={"Authorization": f"Bearer {h.front_desk()}", "Idempotency-Key": "hdr-1"})
    assert r.status_code == 200


def test_idempotent_replay_returns_same_result(h):
    t = h.front_desk()
    first = h.call(t, "issue_refund", REFUND, key="k1").json()
    second = h.call(t, "issue_refund", REFUND, key="k1").json()
    assert second["replayed"] is True and second["result"] == first["result"]
    assert len(h.store.refunds) == 1


def test_idempotency_conflict(h):
    t = h.front_desk()
    h.call(t, "issue_refund", REFUND, key="k1")
    r = h.call(t, "issue_refund", {**REFUND, "amount": 60}, key="k1")
    assert r.status_code == 409


def test_idempotency_keys_scoped_per_agent(h):
    h.call(h.front_desk(), "lookup_customer", {"customer_id": "C1001"})
    h.call(h.front_desk(), "issue_refund", REFUND, key="shared")
    t = h.manager_agent()  # same agent, different user: same key collides by design
    assert h.call(t, "issue_refund", {**REFUND, "amount": 70}, key="shared").status_code == 409


def test_threshold_escalates_and_approver_executes(h):
    r = h.call(h.front_desk(), "issue_refund", {**REFUND, "amount": 350}, key="k1")
    assert r.status_code == 202
    aid = r.json()["approval"]["approval_id"]
    assert len(h.store.refunds) == 0
    queue = h.get(h.approver(), "/v1/approvals").json()["approvals"]
    assert [a["approval_id"] for a in queue] == [aid] and queue[0]["args"]["amount"] == 350
    out = h.approve(h.approver(), aid, "guest complaint verified").json()
    assert out["status"] == "approved" and out["result"]["amount"] == 350.0
    assert len(h.store.refunds) == 1


def test_replay_of_queued_call_shows_current_approval_status(h):
    t = h.front_desk()
    args = {**REFUND, "amount": 350}
    aid = h.call(t, "issue_refund", args, key="k1").json()["approval"]["approval_id"]
    h.approve(h.approver(), aid)
    again = h.call(t, "issue_refund", args, key="k1").json()
    assert again["replayed"] and again["approval"]["status"] == "approved"
    assert len(h.store.refunds) == 1


def test_agent_can_poll_own_approval_without_args(h):
    t = h.front_desk()
    aid = h.call(t, "cancel_reservation", {"reservation_id": "R5001", "reason": "guest request"}, key="k").json()["approval"]["approval_id"]
    view = h.get(t, f"/v1/approvals/{aid}").json()
    assert view["status"] == "pending" and "args" not in view
    other = h.front_desk(user="u-bob")
    assert h.get(other, f"/v1/approvals/{aid}").status_code == 403


def test_deny_keeps_state(h):
    aid = h.call(h.front_desk(), "cancel_reservation", {"reservation_id": "R5001", "reason": "guest request"}, key="k").json()["approval"]["approval_id"]
    out = h.deny(h.approver(), aid, "call the guest first").json()
    assert out["status"] == "denied" and h.store.reservations["R5001"]["status"] == "confirmed"
    assert h.approve(h.approver(), aid).status_code == 409


def test_approved_cancellation_executes(h):
    aid = h.call(h.front_desk(), "cancel_reservation", {"reservation_id": "R5001", "reason": "guest request"}, key="k").json()["approval"]["approval_id"]
    h.approve(h.approver(), aid)
    assert h.store.reservations["R5001"]["status"] == "cancelled"


def test_non_approver_human_cannot_approve(h):
    aid = h.call(h.front_desk(), "issue_refund", {**REFUND, "amount": 300}, key="k").json()["approval"]["approval_id"]
    clerk = h.token(user="u-zoe", role="front_desk", region="west")
    assert h.approve(clerk, aid).json()["rule"] == "approver-role-required"
    assert h.get(clerk, "/v1/approvals").status_code == 403


def test_approval_expiry(h):
    aid = h.call(h.front_desk(), "issue_refund", {**REFUND, "amount": 300}, key="k").json()["approval"]["approval_id"]
    h.clock.advance(minutes=15)
    r = h.approve(h.approver(), aid)
    assert r.status_code == 410 and len(h.store.refunds) == 0
    assert any(e["decision"] == "expired" for e in h.gateway.audit.entries)


def test_unknown_approval_404(h):
    assert h.approve(h.approver(), "apr_missing").status_code == 404


def test_party_size_escalates(h):
    r = h.call(h.front_desk(), "update_reservation", {"reservation_id": "R5001", "guests": 10}, key="k")
    assert r.status_code == 202 and r.json()["rule"] == "party-size-limit"


def test_hard_cap_wins_over_escalation(h):
    r = h.call(h.front_desk(), "issue_refund", {**REFUND, "amount": 1500}, key="k")
    assert r.status_code == 403 and r.json()["rule"] == "refund-hard-cap"


def test_cumulative_per_customer(h):
    t = h.front_desk()
    for i in range(2):
        assert h.call(t, "issue_refund", {**REFUND, "amount": 190}, key=f"k{i}").status_code == 200
    r = h.call(t, "issue_refund", {**REFUND, "amount": 30}, key="k3")
    assert r.status_code == 202 and r.json()["rule"] == "refund-daily-per-customer"


def test_cumulative_window_rolls_over(h):
    t = h.front_desk()
    h.call(t, "issue_refund", {**REFUND, "amount": 190}, key="k1")
    h.call(t, "issue_refund", {**REFUND, "amount": 190}, key="k2")
    h.clock.advance(hours=24, seconds=1)
    assert h.call(h.front_desk(), "issue_refund", {**REFUND, "amount": 190}, key="k3").status_code == 200


def test_cumulative_per_user_cap(h):
    t = h.front_desk()
    customers = ["C1001", "C1003", "C1004", "C1005", "C1006"]
    codes = []
    for i in range(8):
        cid = customers[i % len(customers)]
        codes.append(h.call(t, "issue_refund", {"customer_id": cid, "amount": 195, "reason": "spread"}, key=f"k{i}").json()["rule"])
    assert "refund-daily-per-user" in codes


def test_hours_enforced_for_role_and_tool(h):
    h.clock.advance(hours=7)  # 21:00 UTC
    assert h.call(h.analyst(), "lookup_customer", {"customer_id": "C1001"}).json()["rule"] == "outside-allowed-hours"
    r = h.call(h.manager_agent(), "export_customer_list", {"region": "west"}, key="k")
    assert r.json()["rule"] == "outside-allowed-hours"
    assert h.call(h.front_desk(), "lookup_customer", {"customer_id": "C1001"}).status_code == 200


def test_rate_limit_per_agent_and_window(h):
    t = h.analyst()
    codes = [h.call(t, "lookup_customer", {"customer_id": "C1001"}).status_code for _ in range(6)]
    assert codes == [200] * 5 + [429]
    h.clock.advance(seconds=61)
    assert h.call(h.analyst(), "lookup_customer", {"customer_id": "C1001"}).status_code == 200
    assert h.call(h.front_desk(), "lookup_customer", {"customer_id": "C1001"}).status_code == 200


def test_dry_run_request(h):
    r = h.call(h.front_desk(), "cancel_reservation", {"reservation_id": "R5001", "reason": "test"}, key="k", dry_run=True)
    body = r.json()
    assert body["decision"] == "dry_run" and body["would"] == "pending_approval"
    assert h.gateway.approvals.pending() == [] and h.store.reservations["R5001"]["status"] == "confirmed"


def test_dry_run_still_reports_denials(h):
    r = h.call(h.front_desk(), "issue_refund", {**REFUND, "amount": 5000}, key="k", dry_run=True)
    assert r.status_code == 403 and r.json()["rule"] == "refund-hard-cap"


def test_global_dry_run_mode():
    h = Harness(dry_run=True)
    r = h.call(h.front_desk(), "issue_refund", REFUND, key="k")
    assert r.json()["decision"] == "dry_run" and h.store.refunds == []
    assert h.gateway.audit.entries[-1]["dry_run"] is True


def test_backend_not_found_is_error_not_crash(h):
    h.store.reservations["R5009"] = {"reservation_id": "R5009", "customer_id": "C1001", "status": "cancelled"}
    r = h.call(h.front_desk(), "update_reservation", {"reservation_id": "R5009", "guests": 2}, key="k")
    assert r.status_code == 404 and r.json()["decision"] == "error"


def test_audit_verify_endpoint(h):
    h.call(h.front_desk(), "lookup_customer", {"customer_id": "C1001"})
    assert h.get(h.approver(), "/v1/audit/verify").json()["ok"] is True
    assert h.get(h.front_desk(), "/v1/audit/verify").status_code == 403


def test_audit_entry_fields(h):
    h.call(h.front_desk(), "lookup_customer", {"customer_id": "C1002"})
    e = h.gateway.audit.entries[-1]
    assert (e["agent"], e["user"], e["role"], e["tool"], e["decision"], e["rule"]) == (
        "concierge-bot", "u-alice", "front_desk", "lookup_customer", "deny", "customer-in-caller-region")
    assert len(e["args_sha256"]) == 64 and "C1002" not in str(e)


def test_audit_written_to_file(tmp_path):
    from gateway.audit import verify_file
    path = tmp_path / "audit.jsonl"
    h = Harness(audit_path=str(path), audit_hmac_key="k")
    h.call(h.front_desk(), "lookup_customer", {"customer_id": "C1001"})
    h.call(h.front_desk(), "issue_refund", REFUND, key="k1")
    assert verify_file(path, "k").checked == 2


# --- MCP surface --------------------------------------------------------------------------

def test_mcp_initialize(h):
    res = h.mcp(h.front_desk(), "initialize").json()["result"]
    assert res["serverInfo"]["name"] == "agent-tool-gateway" and "tools" in res["capabilities"]


def test_mcp_tools_list_annotations(h):
    tools = {t["name"]: t for t in h.mcp(h.manager_agent(), "tools/list").json()["result"]["tools"]}
    assert tools["lookup_customer"]["annotations"]["readOnlyHint"] is True
    assert tools["export_customer_list"]["annotations"]["destructiveHint"] is True
    assert "inputSchema" in tools["issue_refund"]


def test_mcp_get_tools_matches_rest(h):
    t = h.front_desk()
    mcp = [x["name"] for x in h.get(t, "/mcp/tools").json()["tools"]]
    rest = [x["name"] for x in h.get(t, "/v1/tools").json()["tools"]]
    assert mcp == rest


def test_mcp_tools_call_with_idempotency_meta(h):
    params = {"name": "issue_refund", "arguments": REFUND, "_meta": {"idempotencyKey": "m1"}}
    res = h.mcp(h.front_desk(), "tools/call", params).json()["result"]
    assert res["isError"] is False and res["structuredContent"]["decision"] == "allow"


def test_mcp_tools_call_denial_is_error_result(h):
    res = h.mcp(h.front_desk(), "tools/call", {"name": "lookup_customer", "arguments": {"customer_id": "C1002"}}).json()["result"]
    assert res["isError"] is True and res["structuredContent"]["rule"] == "customer-in-caller-region"


def test_mcp_unknown_method(h):
    assert h.mcp(h.front_desk(), "resources/list").json()["error"]["code"] == -32601


def test_mcp_requires_auth(h):
    r = h.client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401
