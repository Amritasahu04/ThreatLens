class ThreatLensError(Exception):
    """Base exception for ThreatLens."""


class InvalidTargetError(ThreatLensError):
    """Raised when a target URL is invalid."""


class ScopeViolationError(ThreatLensError):
    """Raised when a request violates the scan scope."""


class ScanError(ThreatLensError):
    """Raised when a scan fails."""


class RequestError(ThreatLensError):
    """Raised when an HTTP request fails."""


class ScanTimeoutError(RequestError):
    """Raised when a request exceeds its timeout."""


class ResponseTooLargeError(RequestError):
    """Raised when a response exceeds the size limit."""


class ModuleError(ThreatLensError):
    """Raised when a detection module fails."""