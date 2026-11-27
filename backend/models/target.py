from urllib.parse import urlsplit

from pydantic import BaseModel, field_validator

from backend.utils.url_utils import normalize_url
from backend.core.exceptions import InvalidTargetError


class Target(BaseModel):
    url: str
    authorized: bool = False

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        try:
            return normalize_url(value)
        except InvalidTargetError as exc:
            raise ValueError(str(exc)) from exc

    @property
    def hostname(self) -> str:
        return urlsplit(self.url).hostname or ""

    @property
    def scheme(self) -> str:
        return urlsplit(self.url).scheme

    @property
    def port(self) -> int:
        parsed = urlsplit(self.url)

        return parsed.port or (
            443 if parsed.scheme == "https" else 80
        )