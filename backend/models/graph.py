from enum import Enum

from pydantic import BaseModel, Field


class NodeType(str, Enum):
    TARGET = "target"
    ENDPOINT = "endpoint"
    FORM = "form"
    PARAMETER = "parameter"
    TECHNOLOGY = "technology"
    FINDING = "finding"


class EdgeType(str, Enum):
    CONTAINS = "contains"
    LINKS_TO = "links_to"
    HAS_FORM = "has_form"
    HAS_PARAMETER = "has_parameter"
    USES_TECHNOLOGY = "uses_technology"
    HAS_FINDING = "has_finding"
    SUBMITS_TO = "submits_to"


class GraphNode(BaseModel):

    id: str
    label: str
    type: NodeType

    severity: str | None = None

    metadata: dict = Field(default_factory=dict)


class GraphEdge(BaseModel):

    id: str
    source: str
    target: str
    type: EdgeType

    metadata: dict = Field(default_factory=dict)


class GraphStatistics(BaseModel):

    total_nodes: int = 0
    total_edges: int = 0

    node_distribution: dict[str, int] = Field(
        default_factory=dict
    )

    edge_distribution: dict[str, int] = Field(
        default_factory=dict
    )

    affected_endpoints: int = 0
    isolated_nodes: int = 0

    severity_distribution: dict[str, int] = Field(
        default_factory=dict
    )


class AttackSurfaceGraph(BaseModel):

    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)

    statistics: GraphStatistics = Field(
        default_factory=GraphStatistics
    )

    schema_version: str = "1.0.0"