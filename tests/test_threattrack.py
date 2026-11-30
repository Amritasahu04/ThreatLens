import pytest

from datetime import datetime, timezone, timedelta

from backend.database.connection import Database
from backend.database.repository import ScanRepository

from backend.models.target import Target
from backend.models.scan import ScanResult, ScanStatus

from backend.models.finding import (
    Finding,
    Severity,
    VerificationStatus
)

from backend.models.tracking import (
    LifecycleStatus,
    ModuleCoverage
)

from backend.tracking.comparator import ScanComparator
from backend.tracking.engine import ThreatTrack

from backend.scanner.engine import ScannerEngine


BASE_URL = "http://127.0.0.1:8001/"


@pytest.fixture
def repository(tmp_path):

    database = Database(
        tmp_path / "test_threatlens.db"
    )

    return ScanRepository(database)


def create_finding():

    return Finding(
        title="Missing Content Security Policy",
        description="Test security observation.",
        category="security_misconfiguration",
        module="security_headers",
        url=BASE_URL,
        severity=Severity.LOW,
        cwe_id="CWE-693",
        verification_status=VerificationStatus.VERIFIED
    )


def create_scan(
    findings=None,
    seconds=0,
    covered=True
):

    scan = ScanResult(
        target=Target(
            url=BASE_URL,
            authorized=True
        ),
        status=ScanStatus.COMPLETED,
        created_at=(
            datetime.now(timezone.utc)
            + timedelta(seconds=seconds)
        ),
        findings=findings or []
    )

    if covered:

        scan.module_coverage.append(
            ModuleCoverage(
                url=BASE_URL,
                module="security_headers",
                version="1.0.0"
            )
        )

    return scan


def test_database_initialization(repository):

    assert repository.database.path.exists()


def test_save_and_retrieve(repository):

    scan = create_scan([create_finding()])

    repository.save(scan)

    loaded = repository.get(scan.id)

    assert loaded is not None
    assert loaded.id == scan.id
    assert loaded.total_findings == 1


def test_missing_scan(repository):

    assert repository.get("nonexistent") is None


def test_duplicate_save(repository):

    scan = create_scan()

    repository.save(scan)
    repository.save(scan)

    assert len(repository.history(BASE_URL)) == 1


def test_scan_history(repository):

    first = create_scan()
    second = create_scan(seconds=1)

    repository.save(first)
    repository.save(second)

    history = repository.history(BASE_URL)

    assert len(history) == 2
    assert history[0].id == second.id


def test_baseline_scan(repository):

    tracker = ThreatTrack(repository)

    scan = tracker.record(
        create_scan([create_finding()])
    )

    assert scan.tracking.is_baseline
    assert scan.tracking.summary.new == 1


def test_persistent_finding():

    previous = create_scan([create_finding()])

    current = create_scan(
        [create_finding()],
        seconds=1
    )

    result = ScanComparator().compare(
        current,
        previous
    )

    assert result.summary.persistent == 1
    assert result.summary.new == 0


def test_new_finding():

    previous = create_scan()

    current = create_scan(
        [create_finding()],
        seconds=1
    )

    result = ScanComparator().compare(
        current,
        previous
    )

    assert result.summary.new == 1


def test_resolved_finding():

    previous = create_scan([create_finding()])

    current = create_scan(seconds=1)

    result = ScanComparator().compare(
        current,
        previous
    )

    assert result.summary.resolved == 1

    assert result.changes[0].status == (
        LifecycleStatus.RESOLVED
    )


def test_insufficient_coverage():

    previous = create_scan([create_finding()])

    current = create_scan(
        seconds=1,
        covered=False
    )

    result = ScanComparator().compare(
        current,
        previous
    )

    assert result.summary.resolved == 0
    assert result.summary.not_retested == 1


def test_changed_module_version():

    previous = create_scan([create_finding()])

    current = create_scan(seconds=1)

    current.module_coverage[0].version = "2.0.0"

    result = ScanComparator().compare(
        current,
        previous
    )

    assert result.summary.not_retested == 1


def test_scan_errors_prevent_resolution():

    previous = create_scan([create_finding()])

    current = create_scan(seconds=1)

    current.errors.append("Module execution failed.")

    result = ScanComparator().compare(
        current,
        previous
    )

    assert result.summary.resolved == 0
    assert result.summary.not_retested == 1


def test_recurring_finding(repository):

    tracker = ThreatTrack(repository)

    tracker.record(
        create_scan([create_finding()])
    )

    second = tracker.record(
        create_scan(seconds=1)
    )

    assert second.tracking.summary.resolved == 1

    third = tracker.record(
        create_scan(
            [create_finding()],
            seconds=2
        )
    )

    assert third.tracking.summary.recurring == 1


def test_false_positive_exclusion():

    finding = create_finding()

    finding.verification_status = (
        VerificationStatus.FALSE_POSITIVE
    )

    result = ScanComparator().compare(
        create_scan([finding])
    )

    assert result.summary.total == 0


def test_different_targets():

    previous = create_scan()

    current = create_scan(seconds=1)

    current.target = Target(
        url="http://127.0.0.1:8000/",
        authorized=True
    )

    with pytest.raises(ValueError):

        ScanComparator().compare(
            current,
            previous
        )


def test_failed_scan(repository):

    tracker = ThreatTrack(repository)

    scan = create_scan()
    scan.status = ScanStatus.FAILED

    result = tracker.record(scan)

    assert result.tracking is None
    assert repository.get(scan.id) is not None
    assert repository.history(BASE_URL) == []


def test_delete_scan(repository):

    scan = create_scan()

    repository.save(scan)

    assert repository.delete(scan.id)
    assert repository.get(scan.id) is None
    assert not repository.delete(scan.id)


def test_security_trends(repository):

    tracker = ThreatTrack(repository)

    tracker.record(
        create_scan([create_finding()])
    )

    tracker.record(
        create_scan(seconds=1)
    )

    trends = tracker.trends(BASE_URL)

    assert len(trends) == 2
    assert trends[0]["findings"] == 1
    assert trends[1]["findings"] == 0


@pytest.mark.asyncio
async def test_complete_threattrack_scan(repository):

    scanner = ScannerEngine(
        load_defaults=True
    )

    tracker = ThreatTrack(repository)

    target = Target(
        url=BASE_URL,
        authorized=True
    )

    first = await tracker.scan(
        scanner,
        target,
        crawl=True
    )

    assert first.status == ScanStatus.COMPLETED
    assert not first.errors
    assert first.total_findings == 27
    assert first.tracking.summary.new == 27
    assert first.module_coverage

    second = await tracker.scan(
        scanner,
        target,
        crawl=True
    )

    assert second.status == ScanStatus.COMPLETED
    assert second.tracking.summary.persistent == 27
    assert second.tracking.summary.new == 0

    assert len(tracker.get_history(BASE_URL)) == 2

    saved = tracker.get_scan(second.id)

    assert saved.attack_surface is not None
    assert saved.correlation is not None
    assert saved.verification_summary is not None
    assert saved.tracking is not None