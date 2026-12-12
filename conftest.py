from __future__ import annotations

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from mcp_gateway.config import Settings
from mcp_gateway.main import create_app


class FakeClock:
    """Deterministic monotonic clock for decay / lock-expiry tests."""

    def __init__(self) -> None:
        self.t = 1_000.0

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def app(clock: FakeClock):
    application = create_app(Settings(admin_token="test-admin", audit_stdout=False), clock=clock)
    yield application
    application.state.audit.close()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://gateway") as c:
        yield c
