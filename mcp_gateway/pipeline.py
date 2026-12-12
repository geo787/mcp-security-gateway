"""Orchestrates the three layers into a single, ordered decision pipeline.

Order of operations for a tool call:
  0. Session lock check (Layer 3) - locked sessions are rejected immediately.
  1. Deterministic policy (Layer 1).
  2. Behavioral anomaly scoring (Layer 2), skipped when Layer 1 already hard-blocked.
  3. Risk aggregation -> per-call verdict; cumulative risk -> circuit breaker (Layer 3).
  4. Allowed calls are committed to the session's behavioral window.
  5. Explainable audit record.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable

from .anomaly_engine import AnomalyEngine
from .audit_logger import AuditLogger, canonical_sha256
from .circuit_breaker import BreakerStatus, CircuitBreaker
from .config import Settings
from .models import (
    Decision,
    ResultInspectionDecision,
    ResultInspectionRequest,
    RuleHit,
    ToolCallDecision,
    ToolCallRequest,
)
from .policy_engine import PolicyEngine

Clock = Callable[[], float]


class GatewayPipeline:
    """Evaluates tool calls and tool results against all security layers."""

    def __init__(
        self,
        settings: Settings,
        policy: PolicyEngine,
        anomaly: AnomalyEngine,
        breaker: CircuitBreaker,
        audit: AuditLogger,
        clock: Clock = time.monotonic,
    ) -> None:
        self._settings = settings
        self._policy = policy
        self._anomaly = anomaly
        self._breaker = breaker
        self._audit = audit
        self._clock = clock

    @property
    def breaker(self) -> CircuitBreaker:
        return self._breaker

    @property
    def anomaly(self) -> AnomalyEngine:
        return self._anomaly

    @property
    def clock(self) -> Clock:
        return self._clock

    # ------------------------------------------------------------------ tool calls

    def evaluate(self, request: ToolCallRequest) -> ToolCallDecision:
        """Return an ALLOW/BLOCK decision for a proposed MCP tool call."""
        started = time.perf_counter()
        now = self._clock()
        request_id = uuid.uuid4().hex
        args_hash = canonical_sha256(request.arguments)

        status = self._breaker.check(request.session_id, now)
        if status.locked:
            hit = RuleHit(rule_id="SESSION_LOCKED", layer=3, score=0, hard=True,
                          detail=self._lock_detail(status))
            return self._finish(request, request_id, started, args_hash, [hit], 100.0, status,
                                {"base": 0.0, "policy": 0.0, "anomaly": 0.0}, True, "blocked: session is locked by the circuit breaker")

        policy = self._policy.evaluate(request)
        hits = list(policy.hits)
        anomaly_score = 0.0
        if not policy.hard_block:
            anomaly = self._anomaly.evaluate(request.session_id, request.tool_name, now)
            hits.extend(anomaly.hits)
            anomaly_score = anomaly.score

        policy_score = min(100.0, sum(h.score for h in policy.hits))
        call_risk = min(100.0, policy.base_risk + policy_score + anomaly_score)
        blocked = policy.hard_block or call_risk >= self._settings.block_threshold
        reason = self._explain(blocked, call_risk, hits)

        status = self._breaker.record(request.session_id, call_risk, now)
        if status.tripped_now:
            blocked = True
            hits.append(RuleHit(rule_id="CIRCUIT_BREAKER_TRIPPED", layer=3, score=0, hard=True,
                                detail=f"cumulative session risk {status.cumulative_risk:.0f} >= "
                                       f"threshold {self._settings.breaker_threshold:.0f}; session locked"))
            reason = (reason if reason.startswith("blocked") else "blocked") + "; session locked by circuit breaker"

        if not blocked:
            self._anomaly.record(request.session_id, request.tool_name, now)

        breakdown = {"base": policy.base_risk, "policy": policy_score, "anomaly": anomaly_score}
        return self._finish(request, request_id, started, args_hash, hits, call_risk, status, breakdown, blocked, reason)

    # ------------------------------------------------------------------ tool results

    def inspect_result(self, request: ResultInspectionRequest) -> ResultInspectionDecision:
        """Scan untrusted tool output for indirect prompt injection before the model sees it."""
        started = time.perf_counter()
        now = self._clock()
        request_id = uuid.uuid4().hex
        audit_tool = f"{request.tool_name}#result"
        args_hash = canonical_sha256(request.content)

        status = self._breaker.check(request.session_id, now)
        if status.locked:
            hits = [RuleHit(rule_id="SESSION_LOCKED", layer=3, score=0, hard=True, detail=self._lock_detail(status))]
            return self._finish_result(request, request_id, started, args_hash, audit_tool, hits, 100.0, status, True,
                                       "blocked: session is locked by the circuit breaker")

        scan = self._policy.scan_untrusted_text(request.content)
        hits = list(scan.hits)
        risk = min(100.0, sum(h.score for h in hits))
        blocked = scan.hard_block or risk >= self._settings.block_threshold
        reason = self._explain(blocked, risk, hits)
        status = self._breaker.record(request.session_id, risk, now)
        if status.tripped_now:
            hits.append(RuleHit(rule_id="CIRCUIT_BREAKER_TRIPPED", layer=3, score=0, hard=True,
                                detail=f"cumulative session risk {status.cumulative_risk:.0f} >= "
                                       f"threshold {self._settings.breaker_threshold:.0f}; session locked"))
            blocked = True
            reason = (reason if reason.startswith("blocked") else "blocked") + "; session locked by circuit breaker"
        return self._finish_result(request, request_id, started, args_hash, audit_tool, hits, risk, status, blocked, reason)

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _lock_detail(status: BreakerStatus) -> str:
        retry = f"retry in {status.retry_after_seconds:.0f}s" if status.retry_after_seconds is not None else "operator reset required"
        return f"session locked (cumulative risk {status.cumulative_risk:.0f}); {retry}"

    def _explain(self, blocked: bool, call_risk: float, hits: list[RuleHit]) -> str:
        ids = ", ".join(h.rule_id for h in hits)
        if not blocked:
            return f"allowed (risk {call_risk:.0f}; flagged: {ids})" if hits else "allowed"
        hard = [h.rule_id for h in hits if h.hard]
        if hard:
            return "blocked by deterministic rule(s): " + ", ".join(hard)
        return f"blocked: call risk {call_risk:.0f} >= block threshold {self._settings.block_threshold:.0f} ({ids})"

    def _finish(self, request: ToolCallRequest, request_id: str, started: float, args_hash: str, hits: list[RuleHit],
                call_risk: float, status: BreakerStatus, breakdown: dict[str, float], blocked: bool, reason: str) -> ToolCallDecision:
        decision = Decision.BLOCK if blocked else Decision.ALLOW
        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        risk = round(call_risk, 2)
        self._audit.log(request_id=request_id, session_id=request.session_id, role=request.role.value,
                        tool_name=request.tool_name, decision=decision, risk_score=risk,
                        session_risk=status.cumulative_risk, triggered_rules=hits, reason=reason,
                        latency_ms=latency_ms, arguments_sha256=args_hash)
        return ToolCallDecision(request_id=request_id, session_id=request.session_id, tool_name=request.tool_name,
                                decision=decision, risk_score=risk, session_risk=status.cumulative_risk,
                                risk_breakdown={k: round(v, 2) for k, v in breakdown.items()}, triggered_rules=hits,
                                reason=reason, session_locked=status.locked, latency_ms=latency_ms)

    def _finish_result(self, request: ResultInspectionRequest, request_id: str, started: float, args_hash: str,
                       audit_tool: str, hits: list[RuleHit], risk: float, status: BreakerStatus, blocked: bool,
                       reason: str) -> ResultInspectionDecision:
        decision = Decision.BLOCK if blocked else Decision.ALLOW
        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        risk = round(risk, 2)
        self._audit.log(request_id=request_id, session_id=request.session_id, role="n/a", tool_name=audit_tool,
                        decision=decision, risk_score=risk, session_risk=status.cumulative_risk, triggered_rules=hits,
                        reason=reason, latency_ms=latency_ms, arguments_sha256=args_hash)
        return ResultInspectionDecision(request_id=request_id, session_id=request.session_id, decision=decision,
                                        risk_score=risk, session_risk=status.cumulative_risk, triggered_rules=hits,
                                        reason=reason, session_locked=status.locked, latency_ms=latency_ms)
