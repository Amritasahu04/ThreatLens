from backend.models.finding import VerificationStatus

from backend.models.remediation import (
    RemediationPriority,
    RemediationEffort
)


class RemediationPrioritizer:

    SEVERITY_SCORES = {
        "critical": 95,
        "high": 80,
        "medium": 55,
        "low": 25,
        "info": 5
    }

    @classmethod
    def calculate(cls, findings, correlations):

        if not findings:
            return 0, RemediationPriority.INFO, []

        score = max(
            cls.SEVERITY_SCORES.get(
                finding.severity.value, 0
            )
            for finding in findings
        )

        reasoning = [
            "Base priority reflects the highest "
            "severity among related findings."
        ]

        verified = any(
            finding.verification_status
            == VerificationStatus.VERIFIED
            for finding in findings
        )

        if verified:

            score += 5

            reasoning.append(
                "Supporting observations have been verified."
            )

        affected = len({
            finding.url for finding in findings
        })

        if affected > 1:

            score += min((affected - 1) * 2, 10)

            reasoning.append(
                f"Observation affects {affected} endpoints."
            )

        supported_correlations = [
            item for item in correlations
            if item.status.value == "supported"
        ]

        if supported_correlations:

            score += 10

            reasoning.append(
                "Related security weaknesses have "
                "supporting correlation evidence."
            )

        if not verified:

            reasoning.append(
                "Manual review is required before "
                "treating this observation as confirmed."
            )

        score = min(score, 100)

        if score >= 90:
            priority = RemediationPriority.CRITICAL

        elif score >= 70:
            priority = RemediationPriority.HIGH

        elif score >= 40:
            priority = RemediationPriority.MEDIUM

        elif score >= 20:
            priority = RemediationPriority.LOW

        else:
            priority = RemediationPriority.INFO

        return score, priority, reasoning

    @staticmethod
    def is_quick_win(task):

        return (
            task.effort == RemediationEffort.LOW
            and not task.requires_review
            and task.priority != RemediationPriority.INFO
        )