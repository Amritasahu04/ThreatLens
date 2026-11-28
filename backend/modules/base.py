from abc import ABC, abstractmethod

from backend.models.finding import (
    Finding,
    Evidence,
    Severity,
    Confidence,
    VerificationStatus
)
from backend.models.target import Target
from backend.scanner.http_client import ScanResponse


class BaseModule(ABC):

    name: str = "base"
    description: str = ""
    category: str = ""
    version: str = "1.0.0"
    enabled: bool = True

    @abstractmethod
    async def analyze(
        self,
        target: Target,
        response: ScanResponse
    ) -> list[Finding]:
        raise NotImplementedError

    def is_applicable(self, response: ScanResponse) -> bool:
        return self.enabled

    def metadata(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "category": self.category,
            "version": self.version,
            "enabled": self.enabled
        }

    def create_finding(
        self,
        response: ScanResponse,
        title: str,
        description: str,
        severity: Severity,
        cwe_id: str,
        impact: str,
        remediation: str,
        evidence: str,
        confidence: Confidence = Confidence.HIGH,
        verification_status: VerificationStatus = (
            VerificationStatus.SUSPECTED
        )
    ) -> Finding:

        return Finding(
            title=title,
            description=description,
            category=self.category,
            module=self.name,
            url=response.url,
            severity=severity,
            confidence=confidence,
            verification_status=verification_status,
            cwe_id=cwe_id,
            evidence=[
                Evidence(
                    description=evidence,
                    response_status=response.status_code
                )
            ],
            impact=impact,
            remediation=remediation
        )

    @staticmethod
    def is_html(response: ScanResponse) -> bool:
        return "text/html" in response.headers.get(
            "content-type", ""
        ).lower()