"""Runtime configuration, overridable through ``GATEWAY_*`` environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable gateway settings.

    Risk is expressed on a 0-100 scale. A call is blocked when its own risk reaches
    ``block_threshold``; a session is locked when its (time-decayed) cumulative risk
    reaches ``breaker_threshold``.
    """

    block_threshold: float = 70.0
    breaker_threshold: float = 100.0
    risk_half_life_seconds: float = 300.0  # 0 disables decay
    lock_seconds: float = 900.0  # 0 = locked until an operator resets the session
    window_size: int = 10
    window_seconds: float = 300.0
    max_sessions: int = 10_000
    workspace_root: str = "/workspace"
    confidential_root: str = "/var/data/confidential"
    egress_allowlist: tuple[str, ...] = ("api.internal.example.com",)
    audit_file: str | None = None
    audit_stdout: bool = True
    admin_token: str | None = None

    def __post_init__(self) -> None:
        if not 0 < self.block_threshold <= 100:
            raise ValueError("block_threshold must be in (0, 100]")
        if self.breaker_threshold <= 0:
            raise ValueError("breaker_threshold must be > 0")
        if self.window_size < 2:
            raise ValueError("window_size must be >= 2")
        if self.max_sessions < 1:
            raise ValueError("max_sessions must be >= 1")

    @classmethod
    def from_env(cls) -> Settings:
        """Build settings from ``GATEWAY_*`` environment variables."""
        env = os.environ.get
        defaults = cls()
        allowlist = env("GATEWAY_EGRESS_ALLOWLIST")
        return cls(
            block_threshold=float(env("GATEWAY_BLOCK_THRESHOLD", defaults.block_threshold)),
            breaker_threshold=float(env("GATEWAY_BREAKER_THRESHOLD", defaults.breaker_threshold)),
            risk_half_life_seconds=float(env("GATEWAY_RISK_HALF_LIFE_SECONDS", defaults.risk_half_life_seconds)),
            lock_seconds=float(env("GATEWAY_LOCK_SECONDS", defaults.lock_seconds)),
            window_size=int(env("GATEWAY_WINDOW_SIZE", defaults.window_size)),
            window_seconds=float(env("GATEWAY_WINDOW_SECONDS", defaults.window_seconds)),
            max_sessions=int(env("GATEWAY_MAX_SESSIONS", defaults.max_sessions)),
            workspace_root=env("GATEWAY_WORKSPACE_ROOT", defaults.workspace_root).rstrip("/"),
            confidential_root=env("GATEWAY_CONFIDENTIAL_ROOT", defaults.confidential_root).rstrip("/"),
            egress_allowlist=tuple(h.strip().lower() for h in allowlist.split(",") if h.strip())
            if allowlist is not None
            else defaults.egress_allowlist,
            audit_file=env("GATEWAY_AUDIT_FILE") or None,
            audit_stdout=env("GATEWAY_AUDIT_STDOUT", "1") not in {"0", "false", "False"},
            admin_token=env("GATEWAY_ADMIN_TOKEN") or None,
        )
