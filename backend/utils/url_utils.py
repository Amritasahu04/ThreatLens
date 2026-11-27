from urllib.parse import urlsplit, urlunsplit

from backend.core.exceptions import InvalidTargetError


def normalize_url(url: str) -> str:
    """Validate and normalize an HTTP or HTTPS URL."""

    url = url.strip()

    if not url:
        raise InvalidTargetError("Target URL cannot be empty.")

    if any(char.isspace() or ord(char) < 32 for char in url):
        raise InvalidTargetError("URL contains invalid characters.")

    if "\\" in url:
        raise InvalidTargetError("Backslashes are not allowed.")

    if "://" not in url:
        url = f"https://{url}"

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise InvalidTargetError("Malformed target URL.") from exc

    if parsed.scheme not in ("http", "https"):
        raise InvalidTargetError("Only HTTP and HTTPS are supported.")

    if not hostname:
        raise InvalidTargetError("Invalid hostname.")

    if parsed.username is not None or parsed.password is not None:
        raise InvalidTargetError("Credentials in URLs are not allowed.")

    if "%" in hostname:
        raise InvalidTargetError("Invalid hostname encoding.")

    if port is not None and not 1 <= port <= 65535:
        raise InvalidTargetError("Invalid port number.")

    return urlunsplit((
        parsed.scheme,
        parsed.netloc.lower(),
        parsed.path or "/",
        parsed.query,
        ""
    ))


def get_origin(url: str) -> tuple[str, str, int]:
    """Return the scheme, hostname and effective port."""

    parsed = urlsplit(normalize_url(url))

    port = parsed.port or (
        443 if parsed.scheme == "https" else 80
    )

    return parsed.scheme, parsed.hostname, port