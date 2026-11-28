from backend.models.graph import AttackSurfaceGraph


class GraphExporter:

    @staticmethod
    def to_json(
        graph: AttackSurfaceGraph
    ) -> str:

        return graph.model_dump_json(indent=2)

    @staticmethod
    def to_cytoscape(
        graph: AttackSurfaceGraph
    ) -> dict:

        nodes = [
            {
                "data": node.model_dump(mode="json")
            }
            for node in graph.nodes
        ]

        edges = [
            {
                "data": edge.model_dump(mode="json")
            }
            for edge in graph.edges
        ]

        return {
            "elements": {
                "nodes": nodes,
                "edges": edges
            },
            "statistics": graph.statistics.model_dump(
                mode="json"
            ),
            "schema_version": graph.schema_version
        }