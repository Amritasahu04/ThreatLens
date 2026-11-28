from backend.models.graph import AttackSurfaceGraph
from backend.models.scan import ScanResult

from backend.graph.builder import GraphBuilder
from backend.graph.analytics import GraphAnalytics
from backend.graph.exporter import GraphExporter


class ThreatMap:

    def __init__(self):

        self.analytics = GraphAnalytics()
        self.exporter = GraphExporter()

    def generate(
        self,
        scan: ScanResult
    ) -> AttackSurfaceGraph:

        graph = GraphBuilder().build(scan)

        graph.statistics = self.analytics.analyze(
            graph
        )

        return graph

    def export(
        self,
        graph: AttackSurfaceGraph,
        format: str = "json"
    ) -> str | dict:

        if format == "json":
            return self.exporter.to_json(graph)

        if format == "cytoscape":
            return self.exporter.to_cytoscape(graph)

        raise ValueError(
            f"Unsupported graph export format: {format}"
        )