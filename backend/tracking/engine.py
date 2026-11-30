import asyncio

from backend.database.repository import ScanRepository
from backend.models.scan import ScanStatus
from backend.tracking.comparator import ScanComparator


class ThreatTrack:

    def __init__(self, repository=None):

        self.repository = (
            repository if repository is not None
            else ScanRepository()
        )

        self.comparator = ScanComparator()

    def record(self, scan):

        # Avoid comparing a scan against itself.
        existing = self.repository.get(scan.id)

        if existing is not None:
            return existing

        if scan.status != ScanStatus.COMPLETED:

            self.repository.save(scan)
            return scan

        history = self.repository.history(
            scan.target.url,
            limit=500
        )

        history = [
            old_scan
            for old_scan in history
            if (
                old_scan.id != scan.id
                and old_scan.created_at < scan.created_at
            )
        ]

        previous = history[0] if history else None

        scan.tracking = self.comparator.compare(
            current=scan,
            previous=previous,
            history=history
        )

        self.repository.save(scan)

        return scan

    async def scan(
        self,
        scanner,
        target,
        crawl=False
    ):

        result = await scanner.scan(
            target,
            crawl=crawl
        )

        return await asyncio.to_thread(
            self.record,
            result
        )

    def get_history(self, target_url, limit=50):

        return self.repository.history(
            target_url,
            limit=limit
        )

    def get_scan(self, scan_id):

        return self.repository.get(scan_id)

    def trends(self, target_url, limit=50):

        history = self.get_history(
            target_url,
            limit
        )

        trends = []

        for scan in reversed(history):

            changes = (
                scan.tracking.summary.model_dump()
                if scan.tracking else {}
            )

            trends.append({
                "scan_id": scan.id,
                "date": scan.created_at.isoformat(),
                "findings": len(scan.actionable_findings),
                "severity": {
                    severity: sum(
                        finding.severity.value == severity
                        for finding in scan.actionable_findings
                    )
                    for severity in (
                        "critical",
                        "high",
                        "medium",
                        "low",
                        "info"
                    )
                },
                "changes": changes
            })

        return trends