import hashlib
import json

from urllib.parse import urlsplit, parse_qsl

from backend.models.graph import (
    AttackSurfaceGraph,
    GraphNode,
    GraphEdge,
    NodeType,
    EdgeType
)

from backend.models.finding import VerificationStatus
from backend.models.scan import ScanResult


class GraphBuilder:

    def __init__(self):
        self.nodes = {}
        self.edges = {}

    @staticmethod
    def generate_id(*parts) -> str:

        value = json.dumps(
            parts,
            separators=(",", ":"),
            ensure_ascii=False
        )

        return hashlib.sha256(
            value.encode("utf-8")
        ).hexdigest()[:32]

    @staticmethod
    def safe_label(url: str) -> str:

        parsed = urlsplit(url)

        path = parsed.path or "/"

        parameters = sorted({
            name
            for name, _ in parse_qsl(
                parsed.query,
                keep_blank_values=True
            )
        })

        if parameters:
            path += "?" + "&".join(parameters)

        return path

    def add_node(
        self,
        node_type: NodeType,
        identity: str,
        label: str,
        metadata=None,
        severity=None
    ) -> str:

        node_id = self.generate_id(
            node_type.value,
            identity
        )

        if node_id not in self.nodes:

            self.nodes[node_id] = GraphNode(
                id=node_id,
                label=label,
                type=node_type,
                severity=severity,
                metadata=metadata or {}
            )

        return node_id

    def add_edge(
        self,
        source: str,
        target: str,
        edge_type: EdgeType
    ):

        if (
            source not in self.nodes
            or target not in self.nodes
        ):
            raise ValueError(
                "Graph edge references an unknown node."
            )

        edge_id = self.generate_id(
            source,
            target,
            edge_type.value
        )

        if edge_id not in self.edges:

            self.edges[edge_id] = GraphEdge(
                id=edge_id,
                source=source,
                target=target,
                type=edge_type
            )

    def add_endpoint(
        self,
        url: str,
        root_id: str,
        metadata=None,
        method="GET"
    ) -> str:

        node_id = self.add_node(
            NodeType.ENDPOINT,
            f"{method}:{url}",
            self.safe_label(url),
            metadata={
                "method": method,
                **(metadata or {})
            }
        )

        self.add_edge(
            root_id,
            node_id,
            EdgeType.CONTAINS
        )

        return node_id

    def build(
        self,
        scan: ScanResult
    ) -> AttackSurfaceGraph:

        self.nodes.clear()
        self.edges.clear()

        endpoint_map = {}

        root_id = self.add_node(
            NodeType.TARGET,
            scan.target.url,
            scan.target.hostname,
            metadata={
                "scheme": scan.target.scheme,
                "port": scan.target.port
            }
        )

        if scan.recon is not None:

            for endpoint in scan.recon.endpoints:

                node_id = self.add_endpoint(
                    endpoint.url,
                    root_id,
                    metadata={
                        "status_code": endpoint.status_code,
                        "content_type": endpoint.content_type,
                        "depth": endpoint.depth,
                        "fetched": endpoint.fetched
                    },
                    method=endpoint.method
                )

                endpoint_map[endpoint.url] = node_id

            for endpoint in scan.recon.endpoints:

                endpoint_id = endpoint_map[endpoint.url]

                parent_id = endpoint_map.get(
                    endpoint.discovered_from
                )

                if parent_id is not None:

                    self.add_edge(
                        parent_id,
                        endpoint_id,
                        EdgeType.LINKS_TO
                    )

                for parameter in endpoint.query_parameters:

                    parameter_id = self.add_node(
                        NodeType.PARAMETER,
                        f"{endpoint_id}:{parameter}",
                        parameter,
                        metadata={
                            "location": "query"
                        }
                    )

                    self.add_edge(
                        endpoint_id,
                        parameter_id,
                        EdgeType.HAS_PARAMETER
                    )

                for index, form in enumerate(
                    endpoint.forms, start=1
                ):

                    form_id = self.add_node(
                        NodeType.FORM,
                        f"{endpoint_id}:form:{index}",
                        f"{form.method} Form {index}",
                        metadata={
                            "method": form.method,
                            "in_scope": form.in_scope,
                            "field_count": len(form.fields)
                        }
                    )

                    self.add_edge(
                        endpoint_id,
                        form_id,
                        EdgeType.HAS_FORM
                    )

                    if form.in_scope:

                        action_id = self.add_endpoint(
                            form.action,
                            root_id,
                            metadata={
                                "fetched": False,
                                "source": "form_action"
                            },
                            method=form.method
                        )

                        self.add_edge(
                            form_id,
                            action_id,
                            EdgeType.SUBMITS_TO
                        )

                    for field in form.fields:

                        field_id = self.add_node(
                            NodeType.PARAMETER,
                            f"{form_id}:{field.name}",
                            field.name,
                            metadata={
                                "location": "form",
                                "field_type": field.field_type,
                                "required": field.required
                            }
                        )

                        self.add_edge(
                            form_id,
                            field_id,
                            EdgeType.HAS_PARAMETER
                        )

            for technology in scan.recon.technologies:

                technology_id = self.add_node(
                    NodeType.TECHNOLOGY,
                    f"{technology.category}:{technology.name}",
                    technology.name,
                    metadata={
                        "category": technology.category,
                        "confidence": technology.confidence
                    }
                )

                self.add_edge(
                    root_id,
                    technology_id,
                    EdgeType.USES_TECHNOLOGY
                )

        for url in scan.endpoints_discovered:

            if url not in endpoint_map:

                endpoint_map[url] = self.add_endpoint(
                    url,
                    root_id
                )

        for finding in scan.findings:

            if finding.verification_status == (
                VerificationStatus.FALSE_POSITIVE
            ):
                continue

            endpoint_id = endpoint_map.get(finding.url)

            if endpoint_id is None:
                continue

            finding_id = self.add_node(
                NodeType.FINDING,
                finding.id,
                finding.title,
                severity=finding.severity.value,
                metadata={
                    "module": finding.module,
                    "cwe_id": finding.cwe_id,
                    "fingerprint": finding.fingerprint,
                    "verification_status": (
                        finding.verification_status.value
                    )
                }
            )

            self.add_edge(
                endpoint_id,
                finding_id,
                EdgeType.HAS_FINDING
            )

        return AttackSurfaceGraph(
            nodes=list(self.nodes.values()),
            edges=list(self.edges.values())
        )