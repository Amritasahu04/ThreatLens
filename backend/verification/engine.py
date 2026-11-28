from backend.models.finding import (
    Finding,
    VerificationStatus
)
from backend.models.verification import (
    VerificationResult,
    VerificationSummary
)

from backend.scanner.http_client import ScanResponse

from backend.verification.validator import EvidenceValidator
from backend.verification.scoring import ConfidenceScorer
from backend.verification.fingerprint import (
    FindingFingerprinter
)


class ThreatVerify:

    def __init__(self):

        self.validator = EvidenceValidator()
        self.scorer = ConfidenceScorer()
        self.fingerprinter = FindingFingerprinter()

    def verify(
        self,
        finding: Finding,
        response: ScanResponse | None
    ) -> Finding:

        verified_finding = finding.model_copy(deep=True)

        checks = self.validator.validate(
            verified_finding,
            response
        )

        score, confidence, status = self.scorer.evaluate(
            checks
        )

        # A mismatched response cannot establish
        # whether the original finding is false.
        if response is not None and finding.url != response.url:
            from backend.models.finding import Confidence

            score = 25
            confidence = Confidence.LOW
            status = VerificationStatus.INCONCLUSIVE

        verified_finding.confidence = confidence
        verified_finding.verification_status = status

        verified_finding.fingerprint = (
            self.fingerprinter.generate(verified_finding)
        )

        reasoning = [
            check.explanation
            for check in checks
        ]

        if status == VerificationStatus.VERIFIED:
            reasoning.append(
                "Observation verified; exploitability "
                "has not been established."
            )

        elif status == VerificationStatus.FALSE_POSITIVE:
            reasoning.append(
                "Available evidence contradicts the finding."
            )

        elif status == VerificationStatus.INCONCLUSIVE:
            reasoning.append(
                "Additional evidence or verification "
                "coverage is required."
            )

        verified_finding.verification = VerificationResult(
            confidence_score=score,
            checks=checks,
            reasoning=reasoning
        )

        return verified_finding

    def verify_all(
        self,
        findings: list[Finding],
        responses: list[ScanResponse]
    ) -> list[Finding]:

        response_map = {
            response.url: response
            for response in responses
        }

        return [
            self.verify(
                finding,
                response_map.get(finding.url)
            )
            for finding in findings
        ]

    @staticmethod
    def summarize(
        findings: list[Finding]
    ) -> VerificationSummary:

        summary = VerificationSummary(
            total=len(findings)
        )

        scores = []

        for finding in findings:

            status = finding.verification_status.value

            setattr(
                summary,
                status,
                getattr(summary, status) + 1
            )

            if finding.verification is not None:
                scores.append(
                    finding.verification.confidence_score
                )

        if scores:
            summary.average_confidence = round(
                sum(scores) / len(scores),
                2
            )

        return summary