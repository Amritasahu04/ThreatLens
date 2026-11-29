import pytest

from backend.models.target import Target
from backend.models.scan import ScanResult, ScanStatus

from backend.models.finding import (
    Finding,
    Severity,
    VerificationStatus
)

from backend.models.correlation import CorrelationStatus

from backend.correlation.engine import ThreatChain
from backend.scanner.engine import ScannerEngine


BASE_URL = "http://127.0.0.1:8001/"


def create_finding(
    module,
    title,
    url=BASE_URL,
    status=VerificationStatus.VERIFIED
):

    return Finding(
        module=module,
        title=title,
        description="Test security observation.",
        category="test",
        url=url,
        severity=Severity.LOW,
        verification_status=status
    )


def create_scan(findings=None):

    return ScanResult(
        target=Target(
            url=BASE_URL,
            authorized=True
        ),
        findings=findings or []
    )


def browser_findings():

    return [
        create_finding(
            "security_headers",
            "Missing Content Security Policy"
        ),
        create_finding(
            "browser_security",
            "Missing MIME Sniffing Protection"
        )
    ]


def test_browser_correlation():

    result = ThreatChain().analyze(
        create_scan(browser_findings())
    )

    assert result.summary.total == 1
    assert result.correlations[0].rule_id == "TC-001"

    assert result.correlations[0].status == (
        CorrelationStatus.SUPPORTED
    )


def test_single_finding():

    result = ThreatChain().analyze(
        create_scan(browser_findings()[:1])
    )

    assert result.summary.total == 0


def test_different_endpoints():

    findings = browser_findings()
    findings[1].url = BASE_URL + "login"

    result = ThreatChain().analyze(
        create_scan(findings)
    )

    assert result.summary.total == 0


def test_false_positive_exclusion():

    findings = browser_findings()

    findings[0].verification_status = (
        VerificationStatus.FALSE_POSITIVE
    )

    result = ThreatChain().analyze(
        create_scan(findings)
    )

    assert result.summary.total == 0


def test_inconclusive_correlation():

    findings = browser_findings()

    findings[1].verification_status = (
        VerificationStatus.INCONCLUSIVE
    )

    result = ThreatChain().analyze(
        create_scan(findings)
    )

    assert result.summary.needs_review == 1
    assert result.summary.supported == 0


def test_stable_correlation_id():

    engine = ThreatChain()

    first = engine.analyze(
        create_scan(browser_findings())
    )

    second = engine.analyze(
        create_scan(browser_findings())
    )

    assert (
        first.correlations[0].id
        == second.correlations[0].id
    )


def test_authentication_transport():

    findings = [
        create_finding(
            "transport_security",
            "Unencrypted HTTP Connection"
        ),
        create_finding(
            "form_security",
            "Insecure Password Form: Form 1"
        )
    ]

    result = ThreatChain().analyze(
        create_scan(findings)
    )

    assert result.summary.total == 1
    assert result.correlations[0].rule_id == "TC-002"
    assert result.correlations[0].priority == "high"


def test_same_cookie_correlation():

    findings = [
        create_finding(
            "cookie_security",
            "Missing HttpOnly Attribute: session"
        ),
        create_finding(
            "cookie_security",
            "Missing or Invalid SameSite Attribute: session"
        )
    ]

    result = ThreatChain().analyze(
        create_scan(findings)
    )

    assert result.summary.total == 1
    assert result.correlations[0].rule_id == "TC-004"


def test_different_cookies():

    findings = [
        create_finding(
            "cookie_security",
            "Missing HttpOnly Attribute: session"
        ),
        create_finding(
            "cookie_security",
            "Missing or Invalid SameSite Attribute: preferences"
        )
    ]

    result = ThreatChain().analyze(
        create_scan(findings)
    )

    assert result.summary.total == 0


def test_empty_scan():

    result = ThreatChain().analyze(create_scan())

    assert result.summary.total == 0
    assert result.correlations == []


@pytest.mark.asyncio
async def test_complete_threatchain_scan():

    engine = ScannerEngine(load_defaults=True)

    result = await engine.scan(
        Target(
            url=BASE_URL,
            authorized=True
        ),
        crawl=True
    )

    assert result.status == ScanStatus.COMPLETED
    assert not result.errors
    assert result.correlation is not None

    summary = result.correlation.summary

    assert summary.total == 14
    assert summary.supported == 6
    assert summary.needs_review == 8

    assert summary.priority_distribution["high"] == 2
    assert summary.priority_distribution["medium"] == 12

    assert result.requests_sent == 7

    for correlation in result.correlation.correlations:

        assert len(correlation.finding_ids) >= 2
        assert correlation.reasoning
        assert correlation.limitations
        assert correlation.graph_node_ids


@pytest.mark.asyncio
async def test_correlation_disabled():

    engine = ScannerEngine(
        load_defaults=True,
        enable_correlation=False
    )

    result = await engine.scan(
        Target(
            url=BASE_URL,
            authorized=True
        )
    )

    assert result.status == ScanStatus.COMPLETED
    assert result.correlation is None
    assert result.attack_surface is not None