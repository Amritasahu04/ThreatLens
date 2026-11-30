import hashlib
import json

from collections import defaultdict, Counter

from backend.models.finding import VerificationStatus

from backend.models.remediation import (
    RemediationTask,
    RemediationSummary,
    ThreatFixResult,
    RemediationEffort,
    RemediationPriority,
    ImplementationExample
)

from backend.remediation.knowledge_base import get_rule
from backend.remediation.prioritizer import (
    RemediationPrioritizer
)


class ThreatFix:

    def __init__(self):

        self.prioritizer = RemediationPrioritizer()

    @staticmethod
    def generate_id(target, rule_id):

        identity = json.dumps(
            [target, rule_id],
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

            rule = get_rule(finding)

            if rule is not None:

                key = rule.id

            else:

                identity = (
                    f"{finding.module}:"
                    f"{finding.title}"
                )

                key = "CUSTOM-" + hashlib.sha256(
                    identity.encode("utf-8")
                ).hexdigest()[:12]

            groups[key].append(finding)

        return groups

    @staticmethod
    def related_correlations(scan, findings):

        if scan.correlation is None:
            return []

        finding_ids = {
            finding.id for finding in findings
        }

        return [
            item
            for item in scan.correlation.correlations
            if finding_ids.intersection(item.finding_ids)
        ]

    @staticmethod
    def implementation_examples(scan, rule_id):

        technologies = set()

        if scan.recon is not None:

            technologies = {
                item.name.lower()
                for item in scan.recon.technologies
            }

        examples = []

        # A Python ASGI server may host FastAPI,
        # Starlette or another compatible framework.
        asgi_detected = bool(
            technologies.intersection({
                "uvicorn",
                "fastapi",
                "starlette"
            })
        )

        if asgi_detected and rule_id == "TF-003":

            examples.append(
                ImplementationExample(
                    technology="FastAPI / Starlette (if used)",
                    language="python",
                    code=(
                        '@app.middleware("http")\n'
                        'async def security_headers(request, call_next):\n'
                        '    response = await call_next(request)\n'
                        '    response.headers["X-Content-Type-Options"] = "nosniff"\n'
                        '    return response'
                    ),
                    explanation=(
                        "Example middleware for compatible ASGI "
                        "frameworks. Confirm the framework first."
                    )
                )
            )

        if asgi_detected and rule_id == "TF-002":

            examples.append(
                ImplementationExample(
                    technology="FastAPI / Starlette (if used)",
                    language="python",
                    code=(
                        '@app.middleware("http")\n'
                        'async def framing_policy(request, call_next):\n'
                        '    response = await call_next(request)\n'
                        '    response.headers["X-Frame-Options"] = "DENY"\n'
                        '    return response'
                    ),
                    explanation=(
                        "Use only when the application does "
                        "not require legitimate framing."
                    )
                )
            )

        if rule_id == "TF-001":

            examples.append(
                ImplementationExample(
                    technology="HTTP response configuration",
                    language="http",
                    code=(
                        "Content-Security-Policy-Report-Only: "
                        "default-src 'self'; "
                        "object-src 'none'; "
                        "base-uri 'self'"
                    ),
                    explanation=(
                        "Illustrative report-only starting policy. "
                        "Customize it before enforcing CSP."
                    )
                )
            )

        if rule_id == "TF-003":

            examples.append(
                ImplementationExample(
                    technology="HTTP response configuration",
                    language="http",
                    code="X-Content-Type-Options: nosniff",
                    explanation=(
                        "Set this header alongside correct "
                        "response content types."
                    )
                )
            )

        return examples

    def generate(self, scan):

        tasks = []

        groups = self.group_findings(scan)

        for rule_id, findings in groups.items():

            first = findings[0]

            rule = get_rule(first)

            correlations = self.related_correlations(
                scan, findings
            )

            score, priority, reasoning = (
                self.prioritizer.calculate(
                    findings,
                    correlations
                )
            )

            requires_review = (
                rule is None
                or any(
                    finding.verification_status
                    != VerificationStatus.VERIFIED
                    for finding in findings
                )
            )

            if rule is not None:

                title = rule.title
                description = rule.description
                effort = rule.effort
                instructions = list(rule.instructions)
                validation = list(rule.validation)
                references = list(rule.references)

            else:

                title = first.title
                description = first.description
                effort = RemediationEffort.UNKNOWN

                instructions = [
                    first.remediation
                    or "Review the finding manually."
                ]

                validation = [
                    "Review the original evidence.",
                    "Validate the proposed security control.",
                    "Repeat the authorized security assessment."
                ]

                references = list(first.references)

            if requires_review:

                reasoning.append(
                    "One or more observations require "
                    "additional manual review."
                )

            if rule_id in ("TF-010", "TF-013"):

                if scan.target.hostname in (
                    "127.0.0.1", "::1", "localhost"
                ):

                    reasoning.append(
                        "HTTP on loopback may be intentional "
                        "during local development. Evaluate "
                        "production transport separately."
                    )

                    requires_review = True

            task = RemediationTask(
                id=self.generate_id(
                    scan.target.url,
                    rule_id
                ),
                rule_id=rule_id,
                title=title,
                description=description,
                priority=priority,
                priority_score=score,
                effort=effort,
                affected_endpoints=sorted({
                    finding.url
                    for finding in findings
                }),
                finding_ids=sorted({
                    finding.id
                    for finding in findings
                }),
                correlation_ids=sorted({
                    item.id
                    for item in correlations
                }),
                instructions=instructions,
                examples=self.implementation_examples(
                    scan, rule_id
                ),
                validation_steps=validation,
                references=references,
                reasoning=reasoning,
                requires_review=requires_review
            )

            tasks.append(task)

        tasks.sort(
            key=lambda task: (
                -task.priority_score,
                task.rule_id
            )
        )

        return ThreatFixResult(
            tasks=tasks,
            summary=self.summarize(tasks)
        )

    def summarize(self, tasks):

        priorities = Counter(
            task.priority.value
            for task in tasks
        )

        findings = {
            finding_id
            for task in tasks
            for finding_id in task.finding_ids
        }

        endpoints = {
            endpoint
            for task in tasks
            for endpoint in task.affected_endpoints
        }

        return RemediationSummary(
            total_tasks=len(tasks),
            findings_covered=len(findings),
            affected_endpoints=len(endpoints),

            quick_wins=sum(
                self.prioritizer.is_quick_win(task)
                for task in tasks
            ),

            review_required=sum(
                task.requires_review
                for task in tasks
            ),

            priority_distribution={
                priority.value: priorities.get(
                    priority.value, 0
                )
                for priority in RemediationPriority
            }
        )