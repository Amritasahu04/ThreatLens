from fastapi.testclient import TestClient
from backend.dashboard_app import app
from backend.api.dashboard import get_tracker
from backend.database.connection import Database
from backend.database.repository import ScanRepository
from backend.tracking.engine import ThreatTrack
import pytest

@pytest.fixture
def client(tmp_path):
    tracker = ThreatTrack(ScanRepository(Database(tmp_path / 'dashboard.db')))
    app.dependency_overrides[get_tracker] = lambda: tracker
    try:
        with TestClient(app, base_url='http://127.0.0.1:8000', headers={'X-ThreatLens-Client':'dashboard'}) as c:
            yield c
    finally:
        app.dependency_overrides.pop(get_tracker, None)

def test_dashboard_empty_history(client):
    assert client.get('/api/v1/scans').json() == []

def test_dashboard_missing_scan(client):
    assert client.get('/api/v1/scans/missing').status_code == 404

def test_dashboard_requires_authorization(client):
    assert client.post('/api/v1/scans', json={'url':'http://127.0.0.1:8001/'}).status_code == 403

def test_dashboard_blocks_external(client):
    assert client.post('/api/v1/scans', json={'url':'https://example.com','authorized':True}).status_code == 403

def test_dashboard_blocks_cross_origin(client):
    assert client.get('/api/v1/scans', headers={'Origin':'https://example.com'}).status_code == 403

def test_dashboard_settings(client):
    assert client.get('/api/v1/settings').json()['target_policy'] == 'Loopback only'
