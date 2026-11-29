from enum import Enum

from pydantic import BaseModel, Field


class CorrelationStatus(str, Enum):
    SUPPORTED = "supported"
    NEEDS_REVIEW = "needs_review"


class RiskCorrelation(BaseModel):

    id: str
    rule_id: str

    title: str
    description: str
    endpoint: str

    priority: str
    status: CorrelationStatus

    finding_ids: list[str] = Field(default_factory=list)
    graph_node_ids: list[str] = Field(default_factory=list)

    reasoning: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    remediation: list[str] = Field(default_factory=list)


class CorrelationSummary(BaseModel):

    total: int = 0
    supported: int = 0
    needs_review: int = 0

    priority_distribution: dict[str, int] = Field(
        default_factory=dict
    )


class ThreatChainResult(BaseModel):

    correlations: list[RiskCorrelation] = Field(
        default_factory=list
    )

    summary: CorrelationSummary = Field(
        default_factory=CorrelationSummary
    )

    engine_version: str = "1.0.0"