import pytest

from backend.models.target import Target
from backend.models.scan import ScanResult, ScanStatus

from backend.models.finding import (
    Finding,
    Severity,
    VerificationStatus
)

from backend.models.recon import ReconResult, Technology

from backend.models.remediation import RemediationPriority

from backend.models.correlation import (
    RiskCorrelation,
    CorrelationStatus,
    ThreatChainResult
)

from backend.remediation.knowledge_base import (
    RULES,
    get_rule
)

from backend.remediation.engine import ThreatFix

from backend.remediation.prioritizer import (
    RemediationPrioritizer
)

from backend.scanner.engine import ScannerEngine

from backend.database.connection import Database
from backend.database.repository import ScanRepository


BASE_URL = "http://127.0.0.1:8001/"


def create_finding(
    module="security_headers",
    title="Missing Content Security Policy",
    url=BASE_URL,
    severity=Severity.LOW,
    status=VerificationStatus.VERIFIED
):

    return Finding(
        title=title,
        module=module,
        url=url,
        severity=severity,
        verification_status=status,
        description="Test security observation.",
        category="test",
        remediation="Review the security configuration."
    )


def create_scan(findings=None):

    return ScanResult(
        target=Target(
            url=BASE_URL,
            authorized=True
        ),
        status=ScanStatus.COMPLETED,
        findings=findings or []
    )


def test_knowledge_base():

    assert len(RULES) == 13

    assert len({
        rule.id for rule in RULES
    }) == 13


def test_rule_matching():

    rule = get_rule(create_finding())

    assert rule is not None
    assert rule.id == "TF-001"


def test_cookie_rule_matching():

    finding = create_finding(
        module="cookie_security",
        title="Missing HttpOnly Attribute: session"
    )

    rule = get_rule(finding)

    assert rule.id == "TF-006"


def test_grouped_remediation():

    scan = create_scan([
        create_finding(),
        create_finding(
            url=BASE_URL + "login"
        )
    ])

    result = ThreatFix().generate(scan)

    assert result.summary.total_tasks == 1
    assert result.summary.findings_covered == 2
    assert len(result.tasks[0].affected_endpoints) == 2


def test_false_positive_exclusion():

    scan = create_scan([
        create_finding(
            status=VerificationStatus.FALSE_POSITIVE
        )
    ])

    result = ThreatFix().generate(scan)

    assert result.summary.total_tasks == 0


def test_unknown_finding():

    scan = create_scan([
        create_finding(
            module="custom_module",
            title="Unknown Security Observation"
        )
    ])

    result = ThreatFix().generate(scan)

    assert result.summary.total_tasks == 1
    assert result.tasks[0].requires_review
    assert result.tasks[0].instructions


def test_unverified_finding():

    scan = create_scan([
        create_finding(
            status=VerificationStatus.INCONCLUSIVE
        )
    ])

    result = ThreatFix().generate(scan)

    assert result.tasks[0].requires_review
    assert result.summary.review_required == 1


def test_priority_scoring():

    findings = [
        create_finding(
            severity=Severity.HIGH
        )
    ]

    score, priority, reasoning = (
        RemediationPrioritizer.calculate(
            findings,
            []
        )
    )

    assert score == 85
    assert priority == RemediationPriority.HIGH
    assert reasoning


def test_correlation_priority():

    finding = create_finding()

    scan = create_scan([finding])

    scan.correlation = ThreatChainResult(
        correlations=[
            RiskCorrelation(
                id="test-correlation",
                rule_id="TC-001",
                title="Related observations",
                description="Test correlation",
                endpoint=BASE_URL,
                priority="medium",
                status=CorrelationStatus.SUPPORTED,
                finding_ids=[finding.id]
            )
        ]
    )

    task = ThreatFix().generate(scan).tasks[0]

    assert task.priority_score == 40
    assert task.correlation_ids == [
        "test-correlation"
    ]


def test_technology_specific_examples():

    scan = create_scan([
        create_finding(
            module="browser_security",
            title="Missing MIME Sniffing Protection"
        )
    ])

    scan.recon = ReconResult(
        technologies=[
            Technology(
                name="uvicorn",
                category="Web Server"
            )
        ]
    )

    task = ThreatFix().generate(scan).tasks[0]

    assert any(
        example.language == "python"
        for example in task.examples
    )


def test_stable_task_id():

    first = ThreatFix().generate(
        create_scan([create_finding()])
    )

    second = ThreatFix().generate(
        create_scan([create_finding()])
    )

    assert (
        first.tasks[0].id
        == second.tasks[0].id
    )


def test_empty_scan():

    result = ThreatFix().generate(
        create_scan()
    )

    assert result.tasks == []
    assert result.summary.total_tasks == 0


def test_remediation_persistence(tmp_path):

    repository = ScanRepository(
        Database(tmp_path / "test.db")
    )

    scan = create_scan([
        create_finding()
    ])

    scan.remediation = ThreatFix().generate(scan)

    repository.save(scan)

    loaded = repository.get(scan.id)

    assert loaded.remediation is not None

    assert (
        loaded.remediation.summary.total_tasks == 1
    )


@pytest.mark.asyncio
async def test_complete_threatfix_scan():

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

    assert result.remediation is not None

    summary = result.remediation.summary

    assert summary.total_tasks == 5
    assert summary.findings_covered == 27
    assert summary.affected_endpoints == 7

    assert result.requests_sent == 7

    for task in result.remediation.tasks:

        assert task.instructions
        assert task.validation_steps
        assert task.finding_ids


@pytest.mark.asyncio
async def test_remediation_disabled():

    engine = ScannerEngine(
        load_defaults=True,
        enable_remediation=False
    )

    result = await engine.scan(
        Target(
            url=BASE_URL,
            authorized=True
        )
    )

    assert result.status == ScanStatus.COMPLETED
    assert result.remediation is None
    assert result.correlation is not None