from enum import Enum
from uuid import uuid4
from datetime import datetime, timezone
from backend.models.verification import VerificationResult
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class VerificationStatus(str, Enum):
    SUSPECTED = "suspected"
    VERIFIED = "verified"
    INCONCLUSIVE = "inconclusive"
    FALSE_POSITIVE = "false_positive"


class Evidence(BaseModel):
    description: str
    request_method: str = "GET"
    response_status: int | None = None
    matched_pattern: str | None = None
    details: dict[str, str] = Field(default_factory=dict)


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))

    title: str
    description: str
    category: str
    module: str
    url: str

    severity: Severity
    confidence: Confidence = Confidence.LOW

    verification_status: VerificationStatus = (
        VerificationStatus.SUSPECTED
    )

    cwe_id: str | None = None
    cvss_score: float | None = Field(
        default=None, ge=0, le=10
    )

    evidence: list[Evidence] = Field(default_factory=list)

    impact: str = ""
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    fingerprint: str | None = None
    verification: VerificationResult | None = None
    discovered_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )