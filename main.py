"""FastAPI application: the gateway's Policy Decision Point (PDP) API.

Run with:  uvicorn mcp_gateway.main:create_app --factory
"""

from __future__ import annotations

import hmac
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Path

from . import __version__
from .anomaly_engine import AnomalyEngine
from .audit_logger import AuditLogger
from .circuit_breaker import CircuitBreaker
from .config import Settings
from .models import (
    ResultInspectionDecision,
    ResultInspectionRequest,
    SessionStatus,
    ToolCallDecision,
    ToolCallRequest,
)
from .pipeline import Clock, GatewayPipeline
from .policy_engine import PolicyEngine


SessionId = Annotated[str, Path(pattern=r"^[A-Za-z0-9._:-]{1,128}$")]


def create_app(settings: Settings | None = None, clock: Clock = time.monotonic) -> FastAPI:
    """Application factory (keeps state per-app so tests and workers stay isolated)."""
    settings = settings or Settings.from_env()
    audit = AuditLogger(file_path=settings.audit_file, to_stdout=settings.audit_stdout)
    pipeline = GatewayPipeline(
        settings=settings,
        policy=PolicyEngine(settings),
        anomaly=AnomalyEngine(window_size=settings.window_size, window_seconds=settings.window_seconds,
                              max_sessions=settings.max_sessions),
        breaker=CircuitBreaker(threshold=settings.breaker_threshold, half_life_seconds=settings.risk_half_life_seconds,
                               lock_seconds=settings.lock_seconds, max_sessions=settings.max_sessions),
        audit=audit,
        clock=clock,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        audit.close()

    app = FastAPI(title="MCP Security Gateway", version=__version__, lifespan=lifespan)
    app.state.pipeline = pipeline
    app.state.audit = audit
    app.state.settings = settings

    async def require_admin(x_admin_token: Annotated[str | None, Header()] = None) -> None:
        if not settings.admin_token:
            raise HTTPException(status_code=403, detail="admin API disabled (set GATEWAY_ADMIN_TOKEN)")
        supplied = (x_admin_token or "").encode()
        if not hmac.compare_digest(supplied, settings.admin_token.encode()):
            raise HTTPException(status_code=403, detail="invalid admin token")

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.post("/v1/tool-calls/evaluate", response_model=ToolCallDecision)
    async def evaluate_tool_call(request: ToolCallRequest) -> ToolCallDecision:
        """Decide ALLOW/BLOCK for a proposed tool call. BLOCK is a normal 200 verdict (fail-closed on errors)."""
        return pipeline.evaluate(request)

    @app.post("/v1/tool-results/inspect", response_model=ResultInspectionDecision)
    async def inspect_tool_result(request: ResultInspectionRequest) -> ResultInspectionDecision:
        """Scan a tool's output for indirect prompt injection before it reaches the model."""
        return pipeline.inspect_result(request)

    @app.get("/v1/sessions/{session_id}", response_model=SessionStatus, dependencies=[Depends(require_admin)])
    async def session_status(session_id: SessionId) -> SessionStatus:
        status = pipeline.breaker.check(session_id, pipeline.clock())
        return SessionStatus(session_id=session_id, locked=status.locked, cumulative_risk=status.cumulative_risk,
                             retry_after_seconds=status.retry_after_seconds, trips=status.trips)

    @app.post("/v1/sessions/{session_id}/reset", dependencies=[Depends(require_admin)])
    async def reset_session(session_id: SessionId) -> dict[str, bool]:
        """Human-oversight override: unlock a session and clear its risk and behavioral history."""
        existed = pipeline.breaker.reset(session_id)
        pipeline.anomaly.reset(session_id)
        return {"reset": existed}

    return app
