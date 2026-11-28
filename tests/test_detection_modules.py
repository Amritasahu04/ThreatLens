import pytest
import httpx

from backend.models.target import Target
from backend.models.scan import ScanStatus
from backend.scanner.http_client import ScanResponse
from backend.scanner.engine import ScannerEngine

from backend.modules.registry import ModuleRegistry
from backend.modules.browser_security import BrowserSecurityModule
from backend.modules.cookie_security import CookieSecurityModule
from backend.modules.information_disclosure import (
    InformationDisclosureModule
)
from backend.modules.transport_security import (
    TransportSecurityModule
)
from backend.modules.form_security import FormSecurityModule


def create_response(
    url="https://127.0.0.1:8001/",
    headers=None,
    body="",
    status=200
):

    return ScanResponse(
        url=url,
        status_code=status,
        headers=httpx.Headers(headers or {}),
        content=body.encode(),
        elapsed=0.01
    )


async def analyze(module, response):

    target = Target(
        url=response.url,
        authorized=True
    )

    return await module.analyze(target, response)


def test_registry():

    modules = ModuleRegistry.get_modules()

    assert len(modules) == 6
    assert len({module.name for module in modules}) == 6


def test_default_module_loading():

    engine = ScannerEngine(load_defaults=True)

    assert len(engine.list_modules()) == 6


@pytest.mark.asyncio
async def test_browser_security():

    response = create_response(
        headers={"content-type": "text/html"}
    )

    findings = await analyze(
        BrowserSecurityModule(), response
    )

    assert len(findings) == 3


@pytest.mark.asyncio
async def test_secure_browser_headers():

    response = create_response(
        headers={
            "content-type": "text/html",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "strict-transport-security": "max-age=31536000"
        }
    )

    findings = await analyze(
        BrowserSecurityModule(), response
    )

    assert findings == []


@pytest.mark.asyncio
async def test_insecure_cookie():

    response = create_response(
        headers={
            "set-cookie": "session=test-token"
        }
    )

    findings = await analyze(
        CookieSecurityModule(), response
    )

    assert len(findings) == 3

    for finding in findings:
        assert "test-token" not in finding.model_dump_json()


@pytest.mark.asyncio
async def test_secure_cookie():

    response = create_response(
        headers={
            "set-cookie": (
                "session=test-token; Secure; "
                "HttpOnly; SameSite=Lax"
            )
        }
    )

    findings = await analyze(
        CookieSecurityModule(), response
    )

    assert findings == []


@pytest.mark.asyncio
async def test_information_disclosure():

    response = create_response(
        headers={"server": "ExampleServer/1.2.3"}
    )

    findings = await analyze(
        InformationDisclosureModule(), response
    )

    assert len(findings) == 1


@pytest.mark.asyncio
async def test_debug_exposure():

    response = create_response(
        headers={"content-type": "text/html"},
        status=500,
        body="Traceback (most recent call last)"
    )

    findings = await analyze(
        InformationDisclosureModule(), response
    )

    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-209"


@pytest.mark.asyncio
async def test_http_transport():

    response = create_response(
        url="http://127.0.0.1:8001/"
    )

    findings = await analyze(
        TransportSecurityModule(), response
    )

    assert len(findings) == 1


@pytest.mark.asyncio
async def test_mixed_content():

    response = create_response(
        headers={"content-type": "text/html"},
        body='<script src="http://example.com/app.js"></script>'
    )

    findings = await analyze(
        TransportSecurityModule(), response
    )

    assert len(findings) == 1
    assert findings[0].title == "Potential Mixed Content"


@pytest.mark.asyncio
async def test_insecure_form():

    response = create_response(
        headers={"content-type": "text/html"},
        body="""
            <form method="GET"
                  action="http://127.0.0.1:8001/login">
                <input type="password" name="password">
            </form>
        """
    )

    findings = await analyze(
        FormSecurityModule(), response
    )

    assert len(findings) == 2


@pytest.mark.asyncio
async def test_secure_form():

    response = create_response(
        headers={"content-type": "text/html"},
        body="""
            <form method="POST" action="/login">
                <input type="password" name="password">
            </form>
        """
    )

    findings = await analyze(
        FormSecurityModule(), response
    )

    assert findings == []


@pytest.mark.asyncio
async def test_full_detection_scan():

    engine = ScannerEngine(load_defaults=True)

    result = await engine.scan(
        Target(
            url="http://127.0.0.1:8001",
            authorized=True
        ),
        crawl=True
    )

    assert result.status == ScanStatus.COMPLETED
    assert not result.errors
    assert result.requests_sent == 7
    assert result.total_findings == 27