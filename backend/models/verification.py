from enum import Enum
from datetime import datetime, timezone

from pydantic import BaseModel, Field


class EvidenceOutcome(str, Enum):
    SUPPORTS = "supports"
    CONTRADICTS = "contradicts"
    INSUFFICIENT = "insufficient"


class ValidationCheck(BaseModel):

    rule: str
    outcome: EvidenceOutcome
    explanation: str


class VerificationResult(BaseModel):

    confidence_score: int = Field(
        default=0, ge=0, le=100
    )

    checks: list[ValidationCheck] = Field(
        default_factory=list
    )

    reasoning: list[str] = Field(
        default_factory=list
    )

    verified_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    engine_version: str = "1.0.0"


class VerificationSummary(BaseModel):

    total: int = 0
    verified: int = 0
    suspected: int = 0
    inconclusive: int = 0
    false_positive: int = 0

    average_confidence: float = 0.0