import pytest
import httpx

from backend.models.target import Target
from backend.models.scan import ScanStatus
from backend.modules.base import BaseModule
from backend.modules.security_headers import SecurityHeadersModule
from backend.scanner.engine import ScannerEngine
from backend.scanner.http_client import ScanResponse


def create_response():
    return ScanResponse(
        url="http://127.0.0.1:8000/",
        status_code=200,
        headers=httpx.Headers({
            "content-type": "text/html"
        }),
        content=b"<html>ThreatLens Test</html>",
        elapsed=0.01
    )


def test_module_registration():
    engine = ScannerEngine()

    engine.register_module(SecurityHeadersModule())

    assert len(engine.list_modules()) == 1


def test_duplicate_registration():
    engine = ScannerEngine()

    engine.register_module(SecurityHeadersModule())

    with pytest.raises(ValueError):
        engine.register_module(SecurityHeadersModule())


@pytest.mark.asyncio
async def test_security_headers():
    module = SecurityHeadersModule()

    target = Target(
        url="http://127.0.0.1:8000",
        authorized=True
    )

    response = create_response()

    findings = await module.analyze(target, response)

    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-693"


@pytest.mark.asyncio
async def test_deduplication():
    module = SecurityHeadersModule()

    target = Target(
        url="http://127.0.0.1:8000",
        authorized=True
    )

    findings = await module.analyze(
        target, create_response()
    )

    duplicates = findings + findings

    unique = ScannerEngine.deduplicate(duplicates)

    assert len(unique) == 1


@pytest.mark.asyncio
async def test_unauthorized_scan():
    engine = ScannerEngine()

    target = Target(
        url="http://127.0.0.1:8000",
        authorized=False
    )

    result = await engine.scan(target)

    assert result.status == ScanStatus.FAILED
    assert result.requests_sent == 0


@pytest.mark.asyncio
async def test_complete_scan():
    engine = ScannerEngine()

    engine.register_module(SecurityHeadersModule())

    target = Target(
        url="http://127.0.0.1:8000/docs",
        authorized=True
    )

    result = await engine.scan(target)

    assert result.status == ScanStatus.COMPLETED
    assert result.requests_sent == 1
    assert result.total_findings >= 1
    assert result.duration is not None


@pytest.mark.asyncio
async def test_module_failure_isolation():

    class FailingModule(BaseModule):
        name = "failing_module"

        async def analyze(self, target, response):
            raise RuntimeError("Test failure")

    engine = ScannerEngine()

    engine.register_module(FailingModule())
    engine.register_module(SecurityHeadersModule())

    target = Target(
        url="http://127.0.0.1:8000/docs",
        authorized=True
    )

    result = await engine.scan(target)

    assert result.status == ScanStatus.COMPLETED
    assert len(result.errors) == 1
    assert result.total_findings >= 1