from enum import Enum

from pydantic import BaseModel, Field


class LifecycleStatus(str, Enum):

    NEW = "new"
    PERSISTENT = "persistent"
    RESOLVED = "resolved"
    RECURRING = "recurring"
    NOT_RETESTED = "not_retested"


class ModuleCoverage(BaseModel):

    url: str
    module: str
    version: str


class TrackedFinding(BaseModel):

    fingerprint: str
    title: str
    url: str
    module: str
    severity: str

    status: LifecycleStatus
    explanation: str

    previous_finding_id: str | None = None
    current_finding_id: str | None = None


class TrackingSummary(BaseModel):

    total: int = 0
    new: int = 0
    persistent: int = 0
    resolved: int = 0
    recurring: int = 0
    not_retested: int = 0


class ThreatTrackResult(BaseModel):

    previous_scan_id: str | None = None
    current_scan_id: str

    is_baseline: bool = False

    changes: list[TrackedFinding] = Field(
        default_factory=list
    )

    summary: TrackingSummary = Field(
        default_factory=TrackingSummary
    )

    engine_version: str = "1.0.0"