from backend.models.finding import VerificationStatus
from backend.models.scan import ScanStatus

from backend.models.tracking import (
    LifecycleStatus,
    TrackedFinding,
    TrackingSummary,
    ThreatTrackResult
)

from backend.verification.fingerprint import (
    FindingFingerprinter
)


class ScanComparator:

    @staticmethod
    def finding_key(finding):

        fingerprint = (
            finding.fingerprint
            or FindingFingerprinter.generate(finding)
        )

        return fingerprint, finding.url

    def finding_map(self, scan):

        return {
            self.finding_key(finding): finding
            for finding in scan.findings
            if finding.verification_status
            != VerificationStatus.FALSE_POSITIVE
        }

    @staticmethod
    def coverage_versions(scan, finding):

        return {
            item.version
            for item in scan.module_coverage
            if (
                item.url == finding.url
                and item.module == finding.module
            )
        }

    def comparable_coverage(
        self,
        previous,
        current,
        finding
    ):

        if (
            previous.status != ScanStatus.COMPLETED
            or current.status != ScanStatus.COMPLETED
            or previous.errors
            or current.errors
        ):
            return False

        old_versions = self.coverage_versions(
            previous, finding
        )

        new_versions = self.coverage_versions(
            current, finding
        )

        return bool(
            old_versions
            and old_versions == new_versions
        )

    @staticmethod
    def create_change(
        key,
        finding,
        status,
        explanation,
        previous=None,
        current=None
    ):

        return TrackedFinding(
            fingerprint=key[0],
            title=finding.title,
            url=finding.url,
            module=finding.module,
            severity=finding.severity.value,
            status=status,
            explanation=explanation,
            previous_finding_id=(
                previous.id if previous else None
            ),
            current_finding_id=(
                current.id if current else None
            )
        )

    def compare(
        self,
        current,
        previous=None,
        history=None
    ):

        if current.status != ScanStatus.COMPLETED:

            raise ValueError(
                "Only completed scans can be compared."
            )

        if (
            previous is not None
            and previous.target.url != current.target.url
        ):

            raise ValueError(
                "Scan targets must match."
            )

        current_map = self.finding_map(current)

        previous_map = (
            self.finding_map(previous)
            if previous is not None else {}
        )

        # Previously resolved findings in older reports.
        resolved_keys = set()

        for scan in history or []:

            if scan.target.url != current.target.url:
                continue

            if scan.tracking is None:
                continue

            for change in scan.tracking.changes:

                if change.status == LifecycleStatus.RESOLVED:

                    resolved_keys.add((
                        change.fingerprint,
                        change.url
                    ))

        changes = []

        for key, finding in current_map.items():

            old = previous_map.get(key)

            if old is not None:

                status = LifecycleStatus.PERSISTENT

                explanation = (
                    "The finding is present in both scans."
                )

            elif key in resolved_keys:

                status = LifecycleStatus.RECURRING

                explanation = (
                    "A previously resolved observation "
                    "has been detected again."
                )

            else:

                status = LifecycleStatus.NEW

                explanation = (
                    "Not present in the previous report."
                    if previous is not None
                    else "Recorded in the initial baseline."
                )

            changes.append(self.create_change(
                key,
                finding,
                status,
                explanation,
                previous=old,
                current=finding
            ))

        for key, finding in previous_map.items():

            if key in current_map:
                continue

            if self.comparable_coverage(
                previous,
                current,
                finding
            ):

                status = LifecycleStatus.RESOLVED

                explanation = (
                    "The same detection module and version "
                    "completed testing on this endpoint "
                    "without reporting the observation. "
                    "Permanent remediation is not proven."
                )

            else:

                status = LifecycleStatus.NOT_RETESTED

                explanation = (
                    "Comparable successful detection "
                    "coverage could not be established."
                )

            changes.append(self.create_change(
                key,
                finding,
                status,
                explanation,
                previous=finding
            ))

        # Preserve unresolved observations across scan gaps.
        if previous is not None and previous.tracking:

            known_keys = {
                (item.fingerprint, item.url)
                for item in changes
            }

            for old_change in previous.tracking.changes:

                key = (
                    old_change.fingerprint,
                    old_change.url
                )

                if (
                    old_change.status
                    == LifecycleStatus.NOT_RETESTED
                    and key not in known_keys
                ):

                    carried = old_change.model_copy(
                        deep=True
                    )

                    carried.explanation = (
                        "Previously untested observation "
                        "requires another comparable scan."
                    )

                    changes.append(carried)
                    known_keys.add(key)

        changes.sort(
            key=lambda item: (
                item.status.value,
                item.url,
                item.title
            )
        )

        return ThreatTrackResult(
            previous_scan_id=(
                previous.id if previous else None
            ),
            current_scan_id=current.id,
            is_baseline=previous is None,
            changes=changes,
            summary=self.summarize(changes)
        )

    @staticmethod
    def summarize(changes):

        summary = TrackingSummary(
            total=len(changes)
        )

        for change in changes:

            name = change.status.value

            setattr(
                summary,
                name,
                getattr(summary, name) + 1
            )

        return summary