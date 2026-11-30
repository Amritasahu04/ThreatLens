from enum import Enum

from pydantic import BaseModel, Field


class RemediationPriority(str, Enum):

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class RemediationEffort(str, Enum):

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    UNKNOWN = "unknown"


class ImplementationExample(BaseModel):

    technology: str
    language: str
    code: str
    explanation: str


class RemediationTask(BaseModel):

    id: str
    rule_id: str

    title: str
    description: str

    priority: RemediationPriority
    priority_score: int = Field(ge=0, le=100)

    effort: RemediationEffort

    affected_endpoints: list[str] = Field(
        default_factory=list
    )

    finding_ids: list[str] = Field(
        default_factory=list
    )

    correlation_ids: list[str] = Field(
        default_factory=list
    )

    instructions: list[str] = Field(
        default_factory=list
    )

    examples: list[ImplementationExample] = Field(
        default_factory=list
    )

    validation_steps: list[str] = Field(
        default_factory=list
    )

    references: list[str] = Field(
        default_factory=list
    )

    reasoning: list[str] = Field(
        default_factory=list
    )

    requires_review: bool = False


class RemediationSummary(BaseModel):

    total_tasks: int = 0
    findings_covered: int = 0
    affected_endpoints: int = 0
    quick_wins: int = 0
    review_required: int = 0

    priority_distribution: dict[str, int] = Field(
        default_factory=dict
    )


class ThreatFixResult(BaseModel):

    tasks: list[RemediationTask] = Field(
        default_factory=list
    )

    summary: RemediationSummary = Field(
        default_factory=RemediationSummary
    )

    engine_version: str = "1.0.0"