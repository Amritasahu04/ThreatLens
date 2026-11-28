from backend.models.finding import (
    Confidence,
    VerificationStatus
)
from backend.models.verification import (
    ValidationCheck,
    EvidenceOutcome
)


class ConfidenceScorer:

    @staticmethod
    def evaluate(
        checks: list[ValidationCheck]
    ) -> tuple[int, Confidence, VerificationStatus]:

        outcomes = {
            check.outcome for check in checks
        }

        if EvidenceOutcome.CONTRADICTS in outcomes:

            return (
                0,
                Confidence.LOW,
                VerificationStatus.FALSE_POSITIVE
            )

        if (
            not checks
            or EvidenceOutcome.INSUFFICIENT in outcomes
        ):

            return (
                25,
                Confidence.LOW,
                VerificationStatus.INCONCLUSIVE
            )

        substantive_checks = [
            check
            for check in checks
            if check.rule != "endpoint_match"
        ]

        if substantive_checks and all(
            check.outcome == EvidenceOutcome.SUPPORTS
            for check in substantive_checks
        ):

            return (
                95,
                Confidence.HIGH,
                VerificationStatus.VERIFIED
            )

        return (
            50,
            Confidence.MEDIUM,
            VerificationStatus.SUSPECTED
        )