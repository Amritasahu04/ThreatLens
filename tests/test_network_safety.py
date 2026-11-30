import pytest
from backend.models.target import Target
from backend.scanner.scope import ScopeController
from backend.scanner.http_client import AsyncHTTPClient
from backend.core.exceptions import ScopeViolationError

@pytest.mark.parametrize('url',['http://localhost:8001/','http://example.invalid/','http://127.0.0.2/','http://169.254.169.254/','http://[::ffff:127.0.0.1]/'])
def test_destination_denied_without_network(url):
    client=AsyncHTTPClient(ScopeController(Target(url=url,authorized=True)))
    with pytest.raises(ScopeViolationError):
        client.validate_destination(url)

@pytest.mark.asyncio
async def test_cross_origin_and_unsafe_method():
    from backend.core.exceptions import RequestError
    target=Target(url='http://127.0.0.1:8001/',authorized=True)
    async with AsyncHTTPClient(ScopeController(target)) as client:
        with pytest.raises(ScopeViolationError):
            await client.get('http://127.0.0.1:8000/')
        with pytest.raises(RequestError):
            await client.request(target.url,'POST')
        assert client.requests_sent==0
