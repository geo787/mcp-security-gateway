"""Layer 3b: structured, explainable, tamper-evident audit logging.

Each decision becomes one JSON line containing ``session_id``, ``tool_name``, ``risk_score``,
``triggered_rules``, ``decision`` and ``latency_ms`` (plus context). Records form a SHA-256
hash chain (``prev_hash`` -> ``record_hash``) so deletion or modification is detectable.
Raw arguments are never logged, only their SHA-256, so secrets cannot leak into logs.

Writes go through a ``QueueHandler``/``QueueListener`` pair so request handling never
blocks on disk or stdout I/O.
"""

from __future__ import annotations

import hashlib
import json
import logging
import queue
import sys
import threading
from collections import deque
from collections.abc import Sequence
from datetime import UTC, datetime
from logging.handlers import QueueHandler, QueueListener
from typing import Any

from .models import AuditRecord, Decision, RuleHit

GENESIS_HASH = "0" * 64


def canonical_sha256(payload: Any) -> str:
    """SHA-256 of a canonical (sorted, compact) JSON encoding."""
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _record_digest(record: AuditRecord) -> str:
    return canonical_sha256(record.model_dump(mode="json", exclude={"record_hash"}))


class AuditLogger:
    """Hash-chained JSON audit logger."""

    def __init__(self, *, file_path: str | None = None, to_stdout: bool = True, keep_recent: int = 1000) -> None:
        self._lock = threading.Lock()
        self._last_hash = GENESIS_HASH
        self._recent: deque[AuditRecord] = deque(maxlen=keep_recent)
        self._closed = False

        self._logger = logging.getLogger(f"mcp_gateway.audit.{id(self):x}")
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        log_queue: queue.SimpleQueue[logging.LogRecord] = queue.SimpleQueue()
        self._logger.addHandler(QueueHandler(log_queue))

        self._handlers: list[logging.Handler] = []
        if to_stdout:
            self._handlers.append(logging.StreamHandler(sys.stdout))
        if file_path:
            self._handlers.append(logging.FileHandler(file_path, encoding="utf-8"))
        for handler in self._handlers:
            handler.setFormatter(logging.Formatter("%(message)s"))
        self._listener = QueueListener(log_queue, *self._handlers, respect_handler_level=True)
        self._listener.start()

    def log(
        self,
        *,
        request_id: str,
        session_id: str,
        role: str,
        tool_name: str,
        decision: Decision,
        risk_score: float,
        session_risk: float,
        triggered_rules: Sequence[RuleHit],
        reason: str,
        latency_ms: float,
        arguments_sha256: str,
    ) -> AuditRecord:
        """Append one decision to the chain and emit it as a JSON line."""
        with self._lock:
            record = AuditRecord(
                timestamp=datetime.now(UTC).isoformat(timespec="milliseconds"),
                request_id=request_id,
                session_id=session_id,
                role=role,
                tool_name=tool_name,
                decision=decision,
                risk_score=risk_score,
                session_risk=session_risk,
                triggered_rules=list(triggered_rules),
                reason=reason,
                latency_ms=latency_ms,
                arguments_sha256=arguments_sha256,
                prev_hash=self._last_hash,
            )
            record = record.model_copy(update={"record_hash": _record_digest(record)})
            self._last_hash = record.record_hash
            self._recent.append(record)
        if not self._closed:
            self._logger.info(record.model_dump_json())
        return record

    @property
    def recent(self) -> list[AuditRecord]:
        """Most recent records kept in memory (for tests and diagnostics)."""
        with self._lock:
            return list(self._recent)

    @staticmethod
    def verify_chain(records: Sequence[AuditRecord], expected_prev: str = GENESIS_HASH) -> bool:
        """Verify that ``records`` form an unbroken, unmodified hash chain."""
        prev = expected_prev
        for record in records:
            if record.prev_hash != prev or record.record_hash != _record_digest(record):
                return False
            prev = record.record_hash
        return True

    def close(self) -> None:
        """Flush queued records and release file handles (idempotent)."""
        if self._closed:
            return
        self._closed = True
        self._listener.stop()
        for handler in self._handlers:
            handler.flush()
            if isinstance(handler, logging.FileHandler):
                handler.close()
