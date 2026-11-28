import pytest
import httpx

from backend.models.finding import (
    Finding,
    Severity,
    Confidence,
    VerificationStatus
)
from backend.models.target import Target
from backend.models.scan import ScanStatus

from backend.scanner.http_client import ScanResponse
from backend.scanner.engine import ScannerEngine

from backend.verification.engine import ThreatVerify
from backend.verification.fingerprint import (
    FindingFingerprinter
)


BASE_URL = "http://127.0.0.1:8001/"


def create_finding():

    return Finding(
        title="Missing Content Security Policy",
        description="CSP header is absent.",
        category="security_misconfiguration",
        module="security_headers",
        url=BASE_URL,
        severity=Severity.LOW,
        cwe_id="CWE-693"
    )


def create_response(headers=None):

    default_headers = {
        "content-type": "text/html"
    }

    default_headers.update(headers or {})

    return ScanResponse(
        url=BASE_URL,
        status_code=200,
        headers=httpx.Headers(default_headers),
        content=b"<html>ThreatVerify Test</html>",
        elapsed=0.01
    )


def test_verified_finding():

    result = ThreatVerify().verify(
        create_finding(),
        create_response()
    )

    assert result.verification_status == (
        VerificationStatus.VERIFIED
    )

    assert result.confidence == Confidence.HIGH
    assert result.verification.confidence_score == 95


def test_false_positive():

    response = create_response({
        "content-security-policy": "default-src 'self'"
    })

    result = ThreatVerify().verify(
        create_finding(),
        response
    )

    assert result.verification_status == (
        VerificationStatus.FALSE_POSITIVE
    )

    assert result.verification.confidence_score == 0


def test_missing_response():

    result = ThreatVerify().verify(
        create_finding(),
        None
    )

    assert result.verification_status == (
        VerificationStatus.INCONCLUSIVE
    )


def test_mismatched_response():

    response = create_response()
    response.url = BASE_URL + "different"

    result = ThreatVerify().verify(
        create_finding(),
        response
    )

    assert result.verification_status == (
        VerificationStatus.INCONCLUSIVE
    )


def test_unsupported_finding():

    finding = create_finding()
    finding.title = "Unknown Security Issue"

    result = ThreatVerify().verify(
        finding,
        create_response()
    )

    assert result.verification_status == (
        VerificationStatus.INCONCLUSIVE
    )


def test_stable_fingerprint():

    first = create_finding()
    second = create_finding()

    assert first.id != second.id

    assert (
        FindingFingerprinter.generate(first)
        == FindingFingerprinter.generate(second)
    )


def test_different_fingerprints():

    first = create_finding()
    second = create_finding()

    second.url = BASE_URL + "login"

    assert (
        FindingFingerprinter.generate(first)
        != FindingFingerprinter.generate(second)
    )


def test_original_finding_preserved():

    finding = create_finding()

    result = ThreatVerify().verify(
        finding,
        create_response()
    )

    assert finding.verification is None
    assert finding.fingerprint is None

    assert result.verification is not None
    assert result.fingerprint is not None


def test_verification_summary():

    verifier = ThreatVerify()

    verified = verifier.verify(
        create_finding(),
        create_response()
    )

    contradicted = verifier.verify(
        create_finding(),
        create_response({
            "content-security-policy": "default-src 'self'"
        })
    )

    inconclusive = verifier.verify(
        create_finding(),
        None
    )

    summary = verifier.summarize([
        verified,
        contradicted,
        inconclusive
    ])

    assert summary.total == 3
    assert summary.verified == 1
    assert summary.false_positive == 1
    assert summary.inconclusive == 1


@pytest.mark.asyncio
async def test_complete_verified_scan():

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
    assert result.verification_summary is not None

    assert result.total_findings == 27
    assert result.verification_summary.total == 27
    assert result.verification_summary.verified == 19
    assert result.verification_summary.inconclusive == 8
    assert result.verification_summary.false_positive == 0

    assert all(
        finding.fingerprint
        for finding in result.findings
    )

    assert all(
        finding.verification is not None
        for finding in result.findings
    )


@pytest.mark.asyncio
async def test_verification_disabled():

    engine = ScannerEngine(
        load_defaults=True,
        enable_verification=False
    )

    result = await engine.scan(
        Target(
            url=BASE_URL,
            authorized=True
        )
    )

    assert result.status == ScanStatus.COMPLETED
    assert result.verification_summary is None

    assert all(
        finding.verification is None
        for finding in result.findings
    )