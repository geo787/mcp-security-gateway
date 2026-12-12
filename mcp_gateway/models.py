"""Pydantic v2 schemas shared by every layer of the gateway."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, StrictStr, field_validator

MAX_DEPTH = 8
MAX_NODES = 5_000
MAX_TOTAL_CHARS = 256_000


class Role(StrEnum):
    """Caller roles used for tool allowlisting."""

    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


class Decision(StrEnum):
    """Final gateway verdict for a tool call."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"


class RuleHit(BaseModel):
    """One triggered detection rule, with enough detail to explain the decision."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    layer: int = Field(ge=1, le=3)
    score: float = Field(ge=0)
    hard: bool = False  # hard rules block regardless of the numeric risk
    detail: str


def _check_structure(value: Any) -> None:
    """Reject pathological JSON payloads (depth bombs, huge trees, non-JSON types)."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    nodes = chars = 0
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if depth > MAX_DEPTH:
            raise ValueError(f"arguments nested deeper than {MAX_DEPTH} levels")
        if nodes > MAX_NODES:
            raise ValueError(f"arguments contain more than {MAX_NODES} nodes")
        if isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str):
                    raise ValueError("argument keys must be strings")
                chars += len(key)
                stack.append((child, depth + 1))
        elif isinstance(item, list):
            stack.extend((child, depth + 1) for child in item)
        elif isinstance(item, str):
            chars += len(item)
        elif item is not None and not isinstance(item, (bool, int, float)):
            raise ValueError(f"unsupported argument type: {type(item).__name__}")
        if chars > MAX_TOTAL_CHARS:
            raise ValueError(f"arguments exceed {MAX_TOTAL_CHARS} characters")


class ToolCallRequest(BaseModel):
    """Envelope for a single MCP ``tools/call`` request submitted for inspection.

    In production ``role`` must come from an authenticated identity (JWT/mTLS claim),
    not from the request body; the PoC accepts it in the body for simplicity.
    """

    model_config = ConfigDict(extra="forbid")

    session_id: StrictStr = Field(pattern=r"^[A-Za-z0-9._:-]{1,128}$")
    role: Role
    tool_name: StrictStr = Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
    arguments: dict[str, Any] = Field(default_factory=dict)

    @field_validator("arguments")
    @classmethod
    def _bounded_arguments(cls, value: dict[str, Any]) -> dict[str, Any]:
        _check_structure(value)
        return value


class ToolCallDecision(BaseModel):
    """Gateway response for a tool call."""

    request_id: str
    session_id: str
    tool_name: str
    decision: Decision
    risk_score: float
    session_risk: float
    risk_breakdown: dict[str, float]
    triggered_rules: list[RuleHit]
    reason: str
    session_locked: bool
    latency_ms: float


class ResultInspectionRequest(BaseModel):
    """Untrusted tool output to scan for indirect prompt injection before the LLM sees it."""

    model_config = ConfigDict(extra="forbid")

    session_id: StrictStr = Field(pattern=r"^[A-Za-z0-9._:-]{1,128}$")
    tool_name: StrictStr = Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
    content: StrictStr = Field(max_length=MAX_TOTAL_CHARS * 4)


class ResultInspectionDecision(BaseModel):
    """Verdict on a tool result."""

    request_id: str
    session_id: str
    decision: Decision
    risk_score: float
    session_risk: float
    triggered_rules: list[RuleHit]
    reason: str
    session_locked: bool
    latency_ms: float


class SessionStatus(BaseModel):
    """Operator view of a session's circuit-breaker state."""

    session_id: str
    locked: bool
    cumulative_risk: float
    retry_after_seconds: float | None
    trips: int


class AuditRecord(BaseModel):
    """Tamper-evident audit entry (each record hashes its predecessor)."""

    timestamp: str
    request_id: str
    session_id: str
    role: str
    tool_name: str
    decision: Decision
    risk_score: float
    session_risk: float
    triggered_rules: list[RuleHit]
    reason: str
    latency_ms: float
    arguments_sha256: str
    prev_hash: str
    record_hash: str = ""
