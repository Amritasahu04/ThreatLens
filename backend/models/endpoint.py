from pydantic import BaseModel, Field


class FormField(BaseModel):
    name: str
    field_type: str = "text"
    required: bool = False


class DiscoveredForm(BaseModel):
    page_url: str
    action: str
    method: str = "GET"
    in_scope: bool = False

    fields: list[FormField] = Field(default_factory=list)


class Endpoint(BaseModel):
    url: str
    method: str = "GET"
    depth: int = 0

    status_code: int | None = None
    content_type: str = ""

    query_parameters: list[str] = Field(default_factory=list)
    forms: list[DiscoveredForm] = Field(default_factory=list)

    discovered_from: str | None = None
    fetched: bool = False