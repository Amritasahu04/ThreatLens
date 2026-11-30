import csv
import io
import json
import pytest
from backend.models.scan import ScanResult, ScanStatus
from backend.models.target import Target
from backend.models.finding import Finding, Severity
from backend.models.tracking import ModuleCoverage
from backend.reporting.export import export_report, safe_cell
from backend.reporting.gate import evaluate

@pytest.fixture
def scan():
    url='http://127.0.0.1:8001/'
    return ScanResult(target=Target(url=url, authorized=True), status=ScanStatus.COMPLETED, findings=[Finding(title='Test <header>',description='Example & evidence',category='test',module='test',url=url,severity=Severity.LOW)], module_coverage=[ModuleCoverage(url=url,module='test',version='1')])

@pytest.mark.parametrize('format', ['executive','technical'])
def test_pdf(scan,format):
    data,mime,suffix=export_report(scan,format)
    assert data.startswith(b'%PDF-') and mime=='application/pdf'

def test_json(scan):
    assert json.loads(export_report(scan,'json')[0])['id']==scan.id

def test_csv(scan):
    data=export_report(scan,'csv')[0].decode('utf-8-sig')
    assert next(csv.DictReader(io.StringIO(data)))['title']=='Test <header>'
    assert safe_cell(' =1+1').startswith("'")

def test_sarif(scan):
    data=json.loads(export_report(scan,'sarif')[0]); assert data['version']=='2.1.0'
    assert len(data['runs'][0]['results'])==1

def test_invalid_format(scan):
    with pytest.raises(ValueError): export_report(scan,'invalid')

def test_gate(scan):
    assert evaluate(scan,'high')==0
    assert evaluate(scan,'low')==1
    scan.errors.append('failed check')
    assert evaluate(scan)==2
