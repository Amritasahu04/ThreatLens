"""Local-only dashboard endpoints. Never expose this API to a public network."""
import asyncio
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from backend.core.config import settings
from backend.core.exceptions import InvalidTargetError
from backend.models.target import Target
from backend.scanner.engine import ScannerEngine
from backend.tracking.engine import ThreatTrack

ALLOWED_HOSTS = {"127.0.0.1:8000", "localhost:8000", "127.0.0.1:5173", "localhost:5173"}
ALLOWED_ORIGINS = {f"http://{host}" for host in ALLOWED_HOSTS}


def local_dashboard(request: Request):
    # Host validation helps prevent browser DNS-rebinding attacks.
    if request.headers.get("host", "").lower() not in ALLOWED_HOSTS:
        raise HTTPException(403, "Invalid dashboard host.")
    origin = request.headers.get("origin")
    if origin is not None and origin not in ALLOWED_ORIGINS:
        raise HTTPException(403, "Invalid dashboard origin.")
    if request.headers.get("sec-fetch-site") == "cross-site":
        raise HTTPException(403, "Cross-site requests are not allowed.")
    if request.headers.get("x-threatlens-client") != "dashboard":
        raise HTTPException(403, "Dashboard client header required.")


router = APIRouter(prefix="/api/v1", tags=["dashboard"], dependencies=[Depends(local_dashboard)])
scan_lock = asyncio.Lock()


class ScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    authorized: bool = False
    crawl: bool = True


def get_tracker():
    return ThreatTrack()


def summary(scan):
    return {
        "id": scan.id,
        "target": scan.target.url,
        "status": scan.status.value,
        "created_at": scan.created_at.isoformat(),
        "findings": scan.total_findings,
        "errors": len(scan.errors),
    }


@router.get("/settings")
def get_settings():
    keys = ("APP_VERSION", "REQUEST_TIMEOUT", "MAX_CONCURRENT_REQUESTS", "REQUESTS_PER_SECOND",
            "MAX_RESPONSE_SIZE", "MAX_SCAN_PAGES", "MAX_CRAWL_DEPTH", "MAX_REDIRECTS",
            "VERIFY_SSL", "FOLLOW_REDIRECTS")
    return {**{key: getattr(settings, key) for key in keys}, "target_policy": "Loopback only"}


@router.get("/scans")
def list_scans(limit: int = 100, tracker=Depends(get_tracker)):
    limit = max(1, min(limit, 500))
    # Read summaries without deserializing every full report.
    with tracker.repository.database.connect() as connection:
        rows = connection.execute(
            "SELECT id, target_url, status, created_at, total_findings FROM scans "
            "ORDER BY created_at DESC, id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [{"id": row["id"], "target": row["target_url"], "status": row["status"],
             "created_at": row["created_at"], "findings": row["total_findings"]} for row in rows]


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, tracker=Depends(get_tracker)):
    scan = tracker.get_scan(scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    return scan.model_dump(mode="json")


@router.get("/trends")
def trends(target: str, tracker=Depends(get_tracker)):
    try:
        return tracker.trends(target)
    except (ValueError, InvalidTargetError) as exc:
        raise HTTPException(422, "Invalid target URL.") from exc


@router.post("/scans", status_code=201)
async def create_scan(body: ScanRequest, tracker=Depends(get_tracker)):
    if not body.authorized:
        raise HTTPException(403, "Explicit scan authorization is required.")
    try:
        target = Target(url=body.url, authorized=True)
    except ValueError as exc:
        raise HTTPException(422, "Invalid HTTP or HTTPS target.") from exc
    parsed = urlsplit(target.url)
    if parsed.hostname not in ("127.0.0.1", "::1"):
        raise HTTPException(403, "Only explicit loopback addresses are enabled.")
    if parsed.query:
        raise HTTPException(422, "Use a starting URL without query parameters.")
    if scan_lock.locked():
        raise HTTPException(409, "A dashboard scan is already running.")
    async with scan_lock:
        scanner = ScannerEngine(load_defaults=True)
        # Existing networking restrictions, timeouts and scan limits remain active.
        result = await tracker.scan(scanner, target, crawl=body.crawl)
    return summary(result)
