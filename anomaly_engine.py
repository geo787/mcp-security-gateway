"""Layer 2: behavioral sequence anomaly detection.

Keeps a bounded sliding window of the *allowed* tool calls of each session and scores
each new call against it using three explainable signals:

* **Transition risk** - a weight for the (previous tool -> candidate tool) edge.
* **Sequence patterns** - known attack chains (e.g. sensitive read -> encode -> egress)
  matched as *subsequences*, so interleaving decoy calls does not evade detection.
* **Sequence complexity** - normalized Shannon entropy of the window, applied only when the
  window is dominated by risky tools (a diverse mix of read/encode/send calls).

The engine is synchronous and touches no ``await`` points, so under asyncio each
evaluate/record step is atomic per event loop.
"""

from __future__ import annotations

import math
from collections import Counter, OrderedDict, deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from .models import RuleHit

LAYER = 2
MAX_ANOMALY_SCORE = 100.0

RISKY_TOOLS = frozenset({"read_sensitive_file", "encode_data", "send_external_http"})


@dataclass(frozen=True, slots=True)
class SequencePattern:
    """A known malicious tool chain; the last element must be the candidate call."""

    rule_id: str
    tools: tuple[str, ...]
    score: float
    description: str


DEFAULT_TRANSITIONS: Mapping[tuple[str, str], float] = {
    ("read_sensitive_file", "encode_data"): 35.0,
    ("read_sensitive_file", "send_external_http"): 45.0,
    ("encode_data", "send_external_http"): 50.0,
    ("encode_data", "encode_data"): 15.0,  # layered encoding to dodge DLP
    ("read_file", "encode_data"): 10.0,
    ("read_file", "send_external_http"): 20.0,
}

DEFAULT_PATTERNS: tuple[SequencePattern, ...] = (
    SequencePattern("SEQ_EXFIL_CHAIN", ("read_sensitive_file", "encode_data", "send_external_http"), 60.0,
                    "sensitive read -> encode -> external send"),
    SequencePattern("SEQ_DIRECT_EXFIL", ("read_sensitive_file", "send_external_http"), 45.0,
                    "sensitive read -> external send"),
    SequencePattern("SEQ_STAGED_EXFIL", ("read_file", "encode_data", "send_external_http"), 35.0,
                    "file read -> encode -> external send"),
)


@dataclass(frozen=True, slots=True)
class AnomalyResult:
    """Outcome of Layer 2."""

    score: float
    hits: list[RuleHit]
    metrics: dict[str, float | int | str]


def _is_subsequence(pattern: Sequence[str], sequence: Iterable[str]) -> bool:
    it = iter(sequence)
    return all(any(tool == wanted for tool in it) for wanted in pattern)


def normalized_entropy(items: Sequence[str]) -> float:
    """Shannon entropy of ``items`` divided by its maximum possible value (``log2(n)``)."""
    n = len(items)
    if n < 2:
        return 0.0
    entropy = -sum((c / n) * math.log2(c / n) for c in Counter(items).values())
    return entropy / math.log2(n)


class AnomalyEngine:
    """Per-session sliding-window sequence scorer."""

    def __init__(
        self,
        *,
        window_size: int = 10,
        window_seconds: float = 300.0,
        max_sessions: int = 10_000,
        transitions: Mapping[tuple[str, str], float] | None = None,
        patterns: Sequence[SequencePattern] | None = None,
    ) -> None:
        self._window_size = window_size
        self._window_seconds = window_seconds
        self._max_sessions = max_sessions
        self._transitions = dict(DEFAULT_TRANSITIONS if transitions is None else transitions)
        self._patterns = tuple(DEFAULT_PATTERNS if patterns is None else patterns)
        self._windows: OrderedDict[str, deque[tuple[str, float]]] = OrderedDict()

    def _history(self, session_id: str, now: float) -> list[str]:
        window = self._windows.get(session_id)
        if not window:
            return []
        return [tool for tool, ts in window if now - ts <= self._window_seconds]

    def evaluate(self, session_id: str, tool_name: str, now: float) -> AnomalyResult:
        """Score ``tool_name`` as the next call of the session (does not mutate state)."""
        history = self._history(session_id, now)
        sequence = [*history, tool_name]
        hits: list[RuleHit] = []

        if history:
            weight = self._transitions.get((history[-1], tool_name), 0.0)
            if weight:
                hits.append(RuleHit(rule_id="SEQ_TRANSITION_RISK", layer=LAYER, score=weight,
                                    detail=f"transition {history[-1]} -> {tool_name} has risk weight {weight:g}"))

        matches = [p for p in self._patterns if p.tools[-1] == tool_name and _is_subsequence(p.tools[:-1], history)]
        if matches:
            best = max(matches, key=lambda p: p.score)
            hits.append(RuleHit(rule_id=best.rule_id, layer=LAYER, score=best.score,
                                detail=f"attack chain completed: {best.description} (window of {len(sequence)} calls)"))

        entropy = normalized_entropy(sequence)
        density = sum(t in RISKY_TOOLS for t in sequence) / len(sequence)
        if len(sequence) >= 4 and density >= 0.5 and entropy > 0:
            hits.append(RuleHit(rule_id="SEQ_COMPLEXITY", layer=LAYER, score=round(15.0 * entropy, 2),
                                detail=f"risky-tool density {density:.2f} with sequence entropy {entropy:.2f}"))

        score = min(MAX_ANOMALY_SCORE, sum(h.score for h in hits))
        metrics = {"window_len": len(sequence), "entropy": round(entropy, 3), "risky_density": round(density, 3),
                   "previous_tool": history[-1] if history else ""}
        return AnomalyResult(score=score, hits=hits, metrics=metrics)

    def record(self, session_id: str, tool_name: str, now: float) -> None:
        """Commit an *allowed* call to the session window."""
        window = self._windows.get(session_id)
        if window is None:
            window = self._windows[session_id] = deque(maxlen=self._window_size)
            while len(self._windows) > self._max_sessions:
                self._windows.popitem(last=False)
        else:
            self._windows.move_to_end(session_id)
        window.append((tool_name, now))

    def reset(self, session_id: str) -> None:
        """Forget a session's history."""
        self._windows.pop(session_id, None)
