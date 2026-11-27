from urllib.parse import urljoin

from backend.models.target import Target
from backend.utils.url_utils import normalize_url, get_origin
from backend.core.exceptions import ScopeViolationError


class ScopeController:
    """Enforce authorized scan boundaries."""

    def __init__(self, target: Target):
        if not target.authorized:
            raise ScopeViolationError(
                "Target authorization is required."
            )

        self.target = target
        self.origin = get_origin(target.url)

    def is_allowed(self, url: str) -> bool:
        """Check whether a URL belongs to the target origin."""

        try:
            return get_origin(url) == self.origin
        except ValueError:
            return False
        except Exception:
            return False

    def validate(self, url: str) -> str:
        """Normalize a URL and enforce scan scope."""

        normalized = normalize_url(url)

        if not self.is_allowed(normalized):
            raise ScopeViolationError(
                "URL is outside the authorized scan scope."
            )

        return normalized

    def resolve(self, base_url: str, link: str) -> str:
        """Resolve a relative URL and validate its scope."""

        self.validate(base_url)
        resolved = urljoin(base_url, link)

        return self.validate(resolved)