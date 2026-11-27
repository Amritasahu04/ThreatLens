from abc import ABC, abstractmethod

from backend.models.finding import Finding
from backend.models.target import Target
from backend.scanner.http_client import ScanResponse


class BaseModule(ABC):
    """Base interface for vulnerability detection modules."""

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
        """Analyze an HTTP response for security weaknesses."""
        raise NotImplementedError

    def is_applicable(self, response: ScanResponse) -> bool:
        """Determine whether the module should run."""
        return self.enabled

    def metadata(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "category": self.category,
            "version": self.version,
            "enabled": self.enabled
        }