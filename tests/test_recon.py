import pytest
import httpx

from backend.models.target import Target
from backend.models.scan import ScanStatus

from backend.scanner.engine import ScannerEngine
from backend.scanner.fingerprint import (
    TechnologyFingerprinter
)
from backend.scanner.http_client import ScanResponse

from backend.modules.security_headers import (
    SecurityHeadersModule
)


def test_server_fingerprinting():

    response = ScanResponse(
        url="http://127.0.0.1:8001/",
        status_code=200,
        headers=httpx.Headers({
            "server": "uvicorn",
            "content-type": "text/html"
        }),
        content=b"<html></html>",
        elapsed=0.01
    )

    technologies = TechnologyFingerprinter().detect(
        response
    )

    assert any(
        technology.name == "uvicorn"
        for technology in technologies
    )


def test_frontend_fingerprinting():

    response = ScanResponse(
        url="http://127.0.0.1:8001/",
        status_code=200,
        headers=httpx.Headers({
            "content-type": "text/html"
        }),
        content=b"""
        <script src="/static/jquery.min.js"></script>
        """,
        elapsed=0.01
    )

    technologies = TechnologyFingerprinter().detect(
        response
    )

    assert any(
        technology.name == "jQuery"
        for technology in technologies
    )


@pytest.mark.asyncio
async def test_complete_recon_scan():

    engine = ScannerEngine()

    engine.register_module(
        SecurityHeadersModule()
    )

    result = await engine.scan(
        Target(
            url="http://127.0.0.1:8001",
            authorized=True
        ),
        crawl=True
    )

    assert result.status == ScanStatus.COMPLETED
    assert result.recon is not None

    assert result.recon.pages_crawled == 7
    assert result.recon.total_endpoints == 9
    assert result.recon.total_forms == 3
    assert result.recon.total_parameters == 2
    assert result.recon.external_links == 1

    assert result.requests_sent == 7
    assert result.total_findings == 6

    assert any(
        technology.name == "uvicorn"
        for technology in result.recon.technologies
    )