import hashlib
import json

from collections import defaultdict, Counter

from backend.models.scan import ScanResult
from backend.models.graph import NodeType

from backend.models.finding import VerificationStatus

from backend.models.correlation import (
    RiskCorrelation,
    CorrelationStatus,
    CorrelationSummary,
    ThreatChainResult
)

from backend.correlation.rules import RULES


class ThreatChain:

    def __init__(self):
        self.rules = RULES

    @staticmethod
    def generate_id(rule_id, endpoint, subject=""):

        identity = json.dumps(
            [rule_id, endpoint, subject],
            separators=(",", ":")
        )

        return hashlib.sha256(
            identity.encode("utf-8")
        ).hexdigest()[:32]

    @staticmethod
    def group_findings(scan):

        groups = defaultdict(list)

        for finding in scan.findings:

            if finding.verification_status == (
                VerificationStatus.FALSE_POSITIVE
            ):
                continue

            groups[finding.url].append(finding)

        return groups

    @staticmethod
    def get_graph_nodes(scan, finding_ids):

        if scan.attack_surface is None:
            return []

        fingerprints = {
            finding.fingerprint
            for finding in scan.findings
            if (
                finding.id in finding_ids
                and finding.fingerprint
            )
        }

        return sorted({
            node.id
            for node in scan.attack_surface.nodes
            if (
                node.type == NodeType.FINDING
                and node.metadata.get("fingerprint")
                in fingerprints
            )
        })

    @staticmethod
    def get_cookie_name(finding):

        return finding.title.partition(":")[2].strip()

    def match_rule(self, rule, findings):

        subjects = defaultdict(list)

        if rule.same_cookie:

            for finding in findings:

                if finding.module != "cookie_security":
                    continue

                name = self.get_cookie_name(finding)

                if name:
                    subjects[name].append(finding)

        else:
            subjects[""] = findings

        matches = []

        for subject, candidates in subjects.items():

            matched = {}

            for pattern in rule.patterns:

                matching = [
                    finding
                    for finding in candidates
                    if pattern.matches(finding)
                ]

                if not matching:
                    break

                for finding in matching:
                    matched[finding.id] = finding

            else:

                matches.append(
                    (subject, list(matched.values()))
                )

        return matches

    def analyze(self, scan: ScanResult):

        correlations = []

        groups = self.group_findings(scan)

        for endpoint, findings in groups.items():

            for rule in self.rules:

                for subject, matched in self.match_rule(
                    rule, findings
                ):

                    fully_verified = all(
                        finding.verification_status
                        == VerificationStatus.VERIFIED
                        for finding in matched
                    )

                    status = (
                        CorrelationStatus.SUPPORTED
                        if fully_verified
                        else CorrelationStatus.NEEDS_REVIEW
                    )

                    finding_ids = sorted(
                        finding.id
                        for finding in matched
                    )

                    reasoning = [
                        "Related observations share "
                        "the same endpoint."
                    ]

                    if rule.same_cookie:
                        reasoning.append(
                            "Observations refer to "
                            "the same cookie name."
                        )

                    reasoning.extend(
                        f"{finding.title}: "
                        f"{finding.verification_status.value}"
                        for finding in matched
                    )

                    correlation = RiskCorrelation(
                        id=self.generate_id(
                            rule.id,
                            endpoint,
                            subject
                        ),
                        rule_id=rule.id,
                        title=rule.title,
                        description=rule.description,
                        endpoint=endpoint,
                        priority=rule.priority,
                        status=status,
                        finding_ids=finding_ids,
                        graph_node_ids=self.get_graph_nodes(
                            scan, finding_ids
                        ),
                        reasoning=reasoning,
                        limitations=list(rule.limitations),
                        remediation=list(rule.remediation)
                    )

                    correlations.append(correlation)

        priority_order = {
            "high": 0,
            "medium": 1,
            "low": 2
        }

        correlations.sort(
            key=lambda item: (
                priority_order.get(item.priority, 3),
                item.rule_id,
                item.endpoint,
                item.id
            )
        )

        return ThreatChainResult(
            correlations=correlations,
            summary=self.summarize(correlations)
        )

    @staticmethod
    def summarize(correlations):

        priorities = Counter(
            item.priority
            for item in correlations
        )

        return CorrelationSummary(
            total=len(correlations),

            supported=sum(
                item.status == CorrelationStatus.SUPPORTED
                for item in correlations
            ),

            needs_review=sum(
                item.status == CorrelationStatus.NEEDS_REVIEW
                for item in correlations
            ),

            priority_distribution={
                priority: priorities.get(priority, 0)
                for priority in ("high", "medium", "low")
            }
        )