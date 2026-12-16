"""HTTP surface: a REST API and an MCP-compatible JSON-RPC endpoint over the same engine."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Callable

from fastapi import Depends, FastAPI, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import __version__
from .auth import AuthError, Principal
from .backends import Store
from .config import Settings
from .engine import Gateway, Outcome
from .policy import load_policy
from .tools import DESTRUCTIVE, READ, ToolSpec

MCP_PROTOCOL_VERSION = "2025-06-18"


class CallRequest(BaseModel):
    args: Any = Field(default_factory=dict)
    idempotency_key: str | None = None
    dry_run: bool = False


class DecisionRequest(BaseModel):
    note: str | None = Field(default=None, max_length=500)


def _json(outcome: Outcome) -> JSONResponse:
    return JSONResponse(status_code=outcome.status_code, content=outcome.body)


def tool_descriptor(spec: ToolSpec) -> dict:
    return {
        "name": spec.name,
        "description": spec.description,
        "effect": spec.effect,
        "input_schema": spec.input_schema,
    }


def mcp_tool(spec: ToolSpec) -> dict:
    return {
        "name": spec.name,
        "description": spec.description,
        "inputSchema": spec.input_schema,
        "annotations": {
            "readOnlyHint": spec.effect == READ,
            "destructiveHint": spec.effect == DESTRUCTIVE,
            "idempotentHint": spec.effect == READ,
        },
    }


def create_app(settings: Settings | None = None, store: Store | None = None,
               clock: Callable[[], datetime] | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    gateway = Gateway(load_policy(settings.policy_path), settings, store=store, clock=clock)

    app = FastAPI(title="agent-tool-gateway", version=__version__,
                  description="Policy gateway between AI agents and enterprise tools.")
    app.state.gateway = gateway

    def principal(authorization: str | None = Header(default=None)) -> Principal:
        token = None
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        return gateway.authenticate(token)

    @app.exception_handler(AuthError)
    async def _auth_error(_: Request, exc: AuthError) -> JSONResponse:
        return JSONResponse(status_code=401, content={"decision": "unauthenticated",
                                                      "rule": "valid-signed-token", "reason": str(exc)},
                            headers={"WWW-Authenticate": "Bearer"})

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "dry_run": settings.dry_run, "audit_entries": len(gateway.audit.entries)}

    @app.get("/v1/tools")
    def list_tools(p: Principal = Depends(principal)) -> dict:
        return {"tools": [tool_descriptor(s) for s in gateway.catalog(p)]}

    @app.post("/v1/tools/{name}/call")
    def call_tool(name: str, req: CallRequest, p: Principal = Depends(principal),
                  idempotency_key: str | None = Header(default=None)) -> JSONResponse:
        key = req.idempotency_key or idempotency_key
        return _json(gateway.call(p, name, req.args, idempotency_key=key, dry_run=req.dry_run))

    @app.get("/v1/approvals")
    def list_approvals(p: Principal = Depends(principal)) -> JSONResponse:
        return _json(gateway.list_approvals(p))

    @app.get("/v1/approvals/{approval_id}")
    def get_approval(approval_id: str, p: Principal = Depends(principal)) -> JSONResponse:
        return _json(gateway.get_approval(p, approval_id))

    @app.post("/v1/approvals/{approval_id}/approve")
    def approve(approval_id: str, req: DecisionRequest | None = None,
                p: Principal = Depends(principal)) -> JSONResponse:
        return _json(gateway.decide(p, approval_id, True, req.note if req else None))

    @app.post("/v1/approvals/{approval_id}/deny")
    def deny(approval_id: str, req: DecisionRequest | None = None,
             p: Principal = Depends(principal)) -> JSONResponse:
        return _json(gateway.decide(p, approval_id, False, req.note if req else None))

    @app.get("/v1/audit/verify")
    def verify(p: Principal = Depends(principal)) -> JSONResponse:
        return _json(gateway.verify_audit(p))

    # --- MCP-compatible surface -------------------------------------------------------

    @app.get("/mcp/tools")
    def mcp_tools(p: Principal = Depends(principal)) -> dict:
        return {"tools": [mcp_tool(s) for s in gateway.catalog(p)]}

    @app.post("/mcp")
    async def mcp(request: Request, p: Principal = Depends(principal)) -> JSONResponse:
        try:
            msg = await request.json()
        except json.JSONDecodeError:
            return JSONResponse({"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32700, "message": "parse error"}})
        msg_id = msg.get("id") if isinstance(msg, dict) else None
        method = msg.get("method") if isinstance(msg, dict) else None
        params = (msg.get("params") or {}) if isinstance(msg, dict) else {}

        def ok(result: dict) -> JSONResponse:
            return JSONResponse({"jsonrpc": "2.0", "id": msg_id, "result": result})

        if method == "initialize":
            return ok({"protocolVersion": MCP_PROTOCOL_VERSION,
                       "capabilities": {"tools": {"listChanged": False}},
                       "serverInfo": {"name": "agent-tool-gateway", "version": __version__}})
        if method == "tools/list":
            return ok({"tools": [mcp_tool(s) for s in gateway.catalog(p)]})
        if method == "tools/call":
            meta = params.get("_meta") or {}
            outcome = gateway.call(p, str(params.get("name")), params.get("arguments") or {},
                                   idempotency_key=meta.get("idempotencyKey"),
                                   dry_run=bool(meta.get("dryRun", False)))
            is_error = outcome.status_code >= 400
            return ok({"content": [{"type": "text", "text": json.dumps(outcome.body)}],
                       "structuredContent": outcome.body, "isError": is_error})
        return JSONResponse({"jsonrpc": "2.0", "id": msg_id,
                             "error": {"code": -32601, "message": f"method not found: {method}"}})

    return app


def app_from_env() -> FastAPI:
    """Entry point for `uvicorn gateway.app:app_from_env --factory`."""
    return create_app()
