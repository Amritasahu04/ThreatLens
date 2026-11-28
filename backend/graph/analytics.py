from collections import Counter

from backend.models.graph import (
    AttackSurfaceGraph,
    GraphStatistics,
    NodeType,
    EdgeType
)


class GraphAnalytics:

    @staticmethod
    def analyze(
        graph: AttackSurfaceGraph
    ) -> GraphStatistics:

        node_counts = Counter(
            node.type.value
            for node in graph.nodes
        )

        edge_counts = Counter(
            edge.type.value
            for edge in graph.edges
        )

        severity_counts = Counter(
            node.severity
            for node in graph.nodes
            if (
                node.type == NodeType.FINDING
                and node.severity is not None
            )
        )

        affected_endpoints = {
            edge.source
            for edge in graph.edges
            if edge.type == EdgeType.HAS_FINDING
        }

        connected_nodes = set()

        for edge in graph.edges:

            connected_nodes.add(edge.source)
            connected_nodes.add(edge.target)

        isolated_nodes = sum(
            1
            for node in graph.nodes
            if node.id not in connected_nodes
        )

        return GraphStatistics(
            total_nodes=len(graph.nodes),
            total_edges=len(graph.edges),
            node_distribution=dict(node_counts),
            edge_distribution=dict(edge_counts),
            affected_endpoints=len(affected_endpoints),
            isolated_nodes=isolated_nodes,
            severity_distribution={
                severity: severity_counts.get(severity, 0)
                for severity in (
                    "critical",
                    "high",
                    "medium",
                    "low",
                    "info"
                )
            }
        )