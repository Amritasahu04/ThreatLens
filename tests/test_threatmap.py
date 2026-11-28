import json

import pytest

from backend.models.target import Target
from backend.models.scan import ScanResult, ScanStatus
from backend.models.endpoint import Endpoint
from backend.models.recon import ReconResult
from backend.models.finding import (
    Finding,
    Severity,
    VerificationStatus
)
from backend.models.graph import NodeType, EdgeType

from backend.graph.engine import ThreatMap
from backend.graph.builder import GraphBuilder
from backend.scanner.engine import ScannerEngine


BASE_URL = "http://127.0.0.1:8001/"


def create_scan():

    return ScanResult(
        target=Target(
            url=BASE_URL,
            authorized=True
        ),
        endpoints_discovered=[
            BASE_URL,
            BASE_URL + "login"
        ],
        recon=ReconResult(
            endpoints=[
                Endpoint(
                    url=BASE_URL,
                    fetched=True
                ),
                Endpoint(
                    url=BASE_URL + "login",
                    depth=1,
                    discovered_from=BASE_URL,
                    fetched=True
                )
            ]
        )
    )


def create_finding():

    return Finding(
        title="Missing Content Security Policy",
        description="CSP header absent.",
        category="security_misconfiguration",
        module="security_headers",
        url=BASE_URL,
        severity=Severity.LOW,
        verification_status=VerificationStatus.VERIFIED
    )


def test_target_node():

    graph = ThreatMap().generate(create_scan())

    targets = [
        node for node in graph.nodes
        if node.type == NodeType.TARGET
    ]

    assert len(targets) == 1


def test_endpoint_nodes():

    graph = ThreatMap().generate(create_scan())

    endpoints = [
        node for node in graph.nodes
        if node.type == NodeType.ENDPOINT
    ]

    assert len(endpoints) == 2


def test_link_relationship():

    graph = ThreatMap().generate(create_scan())

    links = [
        edge for edge in graph.edges
        if edge.type == EdgeType.LINKS_TO
    ]

    assert len(links) == 1


def test_graph_integrity():

    graph = ThreatMap().generate(create_scan())

    node_ids = {
        node.id for node in graph.nodes
    }

    assert len(node_ids) == len(graph.nodes)

    edge_ids = {
        edge.id for edge in graph.edges
    }

    assert len(edge_ids) == len(graph.edges)

    for edge in graph.edges:

        assert edge.source in node_ids
        assert edge.target in node_ids


def test_finding_relationship():

    scan = create_scan()
    scan.findings.append(create_finding())

    graph = ThreatMap().generate(scan)

    assert graph.statistics.affected_endpoints == 1
    assert graph.statistics.node_distribution["finding"] == 1

    assert any(
        edge.type == EdgeType.HAS_FINDING
        for edge in graph.edges
    )


def test_false_positive_exclusion():

    scan = create_scan()

    finding = create_finding()
    finding.verification_status = (
        VerificationStatus.FALSE_POSITIVE
    )

    scan.findings.append(finding)

    graph = ThreatMap().generate(scan)

    assert not any(
        node.type == NodeType.FINDING
        for node in graph.nodes
    )

    assert len(scan.findings) == 1


def test_safe_url_label():

    label = GraphBuilder.safe_label(
        BASE_URL + "search?q=private-value&page=2"
    )

    assert label == "/search?page&q"
    assert "private-value" not in label


def test_graph_export():

    mapper = ThreatMap()
    graph = mapper.generate(create_scan())

    exported = mapper.export(graph, "cytoscape")

    assert "elements" in exported
    assert len(exported["elements"]["nodes"]) == 3

    json_export = mapper.export(graph, "json")

    assert len(json.loads(json_export)["nodes"]) == 3

    with pytest.raises(ValueError):
        mapper.export(graph, "unsupported")


@pytest.mark.asyncio
async def test_complete_threatmap_scan():

    engine = ScannerEngine(load_defaults=True)

    result = await engine.scan(
        Target(
            url=BASE_URL,
            authorized=True
        ),
        crawl=True
    )

    assert result.status == ScanStatus.COMPLETED
    assert not result.errors

    graph = result.attack_surface

    assert graph is not None

    counts = graph.statistics.node_distribution

    assert counts["target"] == 1
    assert counts["endpoint"] == 12
    assert counts["form"] == 3
    assert counts["parameter"] == 9
    assert counts["technology"] >= 2
    assert counts["finding"] == 27

    assert graph.statistics.affected_endpoints == 7
    assert graph.statistics.isolated_nodes == 0

    assert result.requests_sent == 7

    node_ids = {
        node.id for node in graph.nodes
    }

    for edge in graph.edges:
        assert edge.source in node_ids
        assert edge.target in node_ids


@pytest.mark.asyncio
async def test_mapping_disabled():

    engine = ScannerEngine(
        load_defaults=True,
        enable_mapping=False
    )

    result = await engine.scan(
        Target(
            url=BASE_URL,
            authorized=True
        )
    )

    assert result.status == ScanStatus.COMPLETED
    assert result.attack_surface is None
    assert result.verification_summary is not None