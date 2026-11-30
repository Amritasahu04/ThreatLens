from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from backend.api.dashboard import local_dashboard, get_tracker
from backend.reporting.export import export_report

router = APIRouter(prefix='/api/v1', tags=['reports'], dependencies=[Depends(local_dashboard)])

@router.get('/scans/{scan_id}/export/{format}')
def download(scan_id: str, format: str, tracker=Depends(get_tracker)):
    scan = tracker.get_scan(scan_id)
    if scan is None: raise HTTPException(404, 'Scan not found.')
    try: data, mime, suffix = export_report(scan, format)
    except ValueError as exc: raise HTTPException(422, 'Unsupported report format.') from exc
    return Response(data, media_type=mime, headers={'Content-Disposition': f'attachment; filename="threatlens-{format}.{suffix}"', 'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff'})
