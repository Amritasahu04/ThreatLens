from enum import Enum
from uuid import uuid4
from datetime import datetime, timezone
from backend.models.verification import VerificationSummary
from pydantic import BaseModel, Field
from backend.models.graph import AttackSurfaceGraph
from backend.models.target import Target
from backend.models.finding import Finding, Severity
from backend.models.recon import ReconResult
from backend.models.remediation import ThreatFixResult
from backend.models.correlation import ThreatChainResult
from backend.models.tracking import (
    ModuleCoverage,
    ThreatTrackResult
)
class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanResult(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))

    target: Target
    recon: ReconResult | None = None
    verification_summary: VerificationSummary | None = None
    attack_surface: AttackSurfaceGraph | None = None
    correlation: ThreatChainResult | None = None
    tracking: ThreatTrackResult | None = None
    remediation: ThreatFixResult | None = None

    module_coverage: list[ModuleCoverage] = Field(
        default_factory=list
    )
    module_coverage: list[ModuleCoverage] = Field(
        default_factory=list
    )
    status: ScanStatus = ScanStatus.PENDING

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    started_at: datetime | None = None
    completed_at: datetime | None = None

    endpoints_discovered: list[str] = Field(
        default_factory=list
    )

    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)

    requests_sent: int = Field(default=0, ge=0)

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def actionable_findings(self) -> list[Finding]:

        return [
            finding
            for finding in self.findings
            if finding.verification_status.value
            != "false_positive"
        ]

    @property
    def duration(self) -> float | None:
        if self.started_at and self.completed_at:
            return (
                self.completed_at - self.started_at
            ).total_seconds()

        return None

    def severity_summary(self) -> dict[str, int]:
        summary = {
            severity.value: 0 for severity in Severity
        }

        for finding in self.findings:
            summary[finding.severity.value] += 1

        return summary