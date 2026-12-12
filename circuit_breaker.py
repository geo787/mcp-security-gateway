"""Layer 3a: per-session circuit breaker with time-decayed cumulative risk.

Every evaluated call (allowed or blocked) adds its risk to the session total. The total
decays exponentially (configurable half-life) so occasional noise is forgiven while
sustained or bursty misbehavior is not. When the total reaches the threshold the session
is *locked*: all further calls are blocked until the lock expires or an operator resets it.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass


@dataclass(slots=True)
class _State:
    risk: float = 0.0
    updated_at: float = 0.0
    locked_at: float | None = None
    trips: int = 0


@dataclass(frozen=True, slots=True)
class BreakerStatus:
    """Snapshot of a session's breaker state."""

    locked: bool
    cumulative_risk: float
    tripped_now: bool = False
    retry_after_seconds: float | None = None
    trips: int = 0


class CircuitBreaker:
    """Tracks cumulative risk per session and locks sessions that exceed the threshold."""

    def __init__(self, *, threshold: float, half_life_seconds: float, lock_seconds: float, max_sessions: int = 10_000) -> None:
        self._threshold = threshold
        self._half_life = half_life_seconds
        self._lock_seconds = lock_seconds
        self._max_sessions = max_sessions
        self._sessions: OrderedDict[str, _State] = OrderedDict()

    # ------------------------------------------------------------------ public API

    def check(self, session_id: str, now: float) -> BreakerStatus:
        """Return the current state without mutating risk (expires stale locks)."""
        state = self._sessions.get(session_id)
        if state is None:
            return BreakerStatus(locked=False, cumulative_risk=0.0)
        self._expire_lock(state, now)
        if state.locked_at is None:
            self._decay(state, now)
        return self._status(state, now)

    def record(self, session_id: str, risk: float, now: float) -> BreakerStatus:
        """Add ``risk`` to the session; lock it if the threshold is reached."""
        state = self._get_or_create(session_id, now)
        self._expire_lock(state, now)
        if state.locked_at is not None:
            return self._status(state, now)
        self._decay(state, now)
        state.risk += risk
        tripped = state.risk >= self._threshold
        if tripped:
            state.locked_at = now
            state.trips += 1
        return self._status(state, now, tripped_now=tripped)

    def reset(self, session_id: str) -> bool:
        """Operator override (human oversight): clear lock and risk. Returns whether state existed."""
        return self._sessions.pop(session_id, None) is not None

    # ------------------------------------------------------------------ internals

    def _get_or_create(self, session_id: str, now: float) -> _State:
        state = self._sessions.get(session_id)
        if state is None:
            state = self._sessions[session_id] = _State(updated_at=now)
            while len(self._sessions) > self._max_sessions:
                # Prefer evicting idle sessions; never let churn evict a locked session first.
                victim = next((k for k, s in self._sessions.items() if s.locked_at is None and k != session_id), None)
                del self._sessions[victim if victim is not None else next(iter(self._sessions))]
        else:
            self._sessions.move_to_end(session_id)
        return state

    def _decay(self, state: _State, now: float) -> None:
        if self._half_life > 0 and now > state.updated_at:
            state.risk *= 0.5 ** ((now - state.updated_at) / self._half_life)
        state.updated_at = max(state.updated_at, now)

    def _expire_lock(self, state: _State, now: float) -> None:
        if state.locked_at is not None and self._lock_seconds > 0 and now - state.locked_at >= self._lock_seconds:
            state.locked_at = None
            state.risk = 0.0
            state.updated_at = now

    def _status(self, state: _State, now: float, tripped_now: bool = False) -> BreakerStatus:
        locked = state.locked_at is not None
        retry = None
        if locked and self._lock_seconds > 0:
            retry = max(0.0, self._lock_seconds - (now - (state.locked_at or now)))
        return BreakerStatus(locked=locked, cumulative_risk=round(state.risk, 2), tripped_now=tripped_now,
                             retry_after_seconds=retry, trips=state.trips)
