import pytest

from backend.models.target import Target
from backend.scanner.scope import ScopeController
from backend.scanner.http_client import AsyncHTTPClient
from backend.core.exceptions import ScopeViolationError


@pytest.mark.asyncio
async def test_http_client():
    target = Target(
        url="http://127.0.0.1:8000",
        authorized=True
    )

    scope = ScopeController(target)

    async with AsyncHTTPClient(scope) as client:
        response = await client.get(target.url)

        assert response.status_code == 200
        assert "ThreatLens" in response.text
        assert client.requests_sent == 1


@pytest.mark.asyncio
async def test_out_of_scope_request():
    target = Target(
        url="http://127.0.0.1:8000",
        authorized=True
    )

    scope = ScopeController(target)

    async with AsyncHTTPClient(scope) as client:
        with pytest.raises(ScopeViolationError):
            await client.get("https://example.com")

        assert client.requests_sent == 0


def test_unauthorized_target():
    target = Target(
        url="http://127.0.0.1:8000"
    )

    with pytest.raises(ScopeViolationError):
        ScopeController(target)


def test_external_destination():
    target = Target(
        url="https://example.com",
        authorized=True
    )

    client = AsyncHTTPClient(ScopeController(target))

    with pytest.raises(ScopeViolationError):
        client.validate_destination(target.url)