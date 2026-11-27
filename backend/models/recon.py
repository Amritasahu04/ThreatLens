from pydantic import BaseModel, Field

from backend.models.endpoint import Endpoint


class Technology(BaseModel):
    name: str
    category: str
    version: str | None = None
    confidence: str = "low"

    evidence: list[str] = Field(default_factory=list)


class ReconResult(BaseModel):
    endpoints: list[Endpoint] = Field(default_factory=list)
    technologies: list[Technology] = Field(default_factory=list)

    pages_crawled: int = 0
    external_links: int = 0

    errors: list[str] = Field(default_factory=list)
    limits_reached: list[str] = Field(default_factory=list)

    @property
    def total_endpoints(self) -> int:
        return len(self.endpoints)

    @property
    def total_forms(self) -> int:
        return sum(
            len(endpoint.forms)
            for endpoint in self.endpoints
        )

    @property
    def total_parameters(self) -> int:
        return sum(
            len(endpoint.query_parameters)
            for endpoint in self.endpoints
        )