import csv
import io
import json
from collections import Counter
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer


def safe_cell(value):
    text = str(value or '')
    return "'" + text if text.lstrip().startswith(('=', '+', '-', '@')) or text.startswith(('\t', '\r', '\n')) else text


def export_csv(scan):
    out = io.StringIO(newline='')
    writer = csv.writer(out)
    fields = ['id', 'title', 'url', 'severity', 'verification_status', 'module', 'cwe_id', 'remediation']
    writer.writerow(fields)
    for finding in scan.findings:
        row = finding.model_dump(mode='json')
        writer.writerow([safe_cell(row.get(k)) for k in fields])
    return out.getvalue().encode('utf-8-sig')


def export_sarif(scan):
    rules, results = {}, []
    for f in scan.actionable_findings:
        rule = f.module + ':' + f.title
        rules[rule] = {'id': rule, 'shortDescription': {'text': f.title}}
        result = {'ruleId': rule, 'level': {'critical':'error','high':'error','medium':'warning','low':'note','info':'note'}[f.severity.value], 'message': {'text': f.description or f.title}, 'locations': [{'physicalLocation': {'artifactLocation': {'uri': f.url}}}], 'properties': {'verificationStatus': f.verification_status.value, 'severity': f.severity.value}}
        if f.fingerprint:
            result['partialFingerprints'] = {'threatlens/v1': f.fingerprint}
        results.append(result)
    return json.dumps({'$schema':'https://json.schemastore.org/sarif-2.1.0.json','version':'2.1.0','runs':[{'tool':{'driver':{'name':'ThreatLens','rules':list(rules.values())}},'results':results}]}, indent=2).encode()


def export_pdf(scan, technical=False):
    out = io.BytesIO()
    styles = getSampleStyleSheet()
    styles['Title'].textColor = colors.HexColor('#12334a')
    styles['Heading2'].textColor = colors.HexColor('#17677a')
    story = []
    def p(value, style='BodyText'):
        # Escape all report data before ReportLab's markup parser sees it.
        text = ''.join(c if ord(c)>=32 or c in '\n\t' else '?' for c in str(value))
        story.append(Paragraph(escape(text), styles[style]))
        story.append(Spacer(1, 5))
    p('ThreatLens | Security assessment', 'Title')
    p('Technical report' if technical else 'Executive report', 'Heading2')
    p(f'Target: {scan.target.url}')
    p(f'Scan ID: {scan.id} | Created: {scan.created_at.isoformat()}')
    p(f'Status: {scan.status.value} | HTTP requests: {scan.requests_sent} | Errors: {len(scan.errors)}')
    p('Scope and limitations', 'Heading2')
    p('Passive local assessment. Observations do not establish exploitability. Missing findings do not establish security. Confidence and remediation scores are heuristic. Review errors and coverage before interpreting results.')
    if scan.errors:
        p('This assessment has recorded errors; coverage may be incomplete.')
        if technical:
            for error in scan.errors: p(error)
    p('Assessment summary', 'Heading2')
    p(f'Raw observations: {len(scan.findings)} | Actionable observations: {len(scan.actionable_findings)}')
    counts = Counter(f.severity.value for f in scan.actionable_findings)
    p('Severity: ' + ' | '.join(f'{k}: {counts[k]}' for k in ('critical','high','medium','low','info')))
    for title, obj in [('ThreatVerify', scan.verification_summary), ('ThreatMap', scan.attack_surface.statistics if scan.attack_surface else None), ('ThreatChain', scan.correlation.summary if scan.correlation else None), ('ThreatTrack', scan.tracking.summary if scan.tracking else None), ('ThreatFix', scan.remediation.summary if scan.remediation else None)]:
        p(title, 'Heading2')
        if obj is None: p('Unavailable in this saved report.')
        else:
            for key, value in obj.model_dump(mode='json').items(): p(f'{key.replace("_", " ").capitalize()}: {value}')
    if scan.remediation:
        p('Remediation plan', 'Heading2')
        for task in scan.remediation.tasks:
            p(f'{task.priority.value.upper()} | {task.title}', 'Heading3')
            p(task.description)
            if task.requires_review: p('Manual review required.')
            for instruction in task.instructions: p(instruction)
            if technical:
                for step in task.validation_steps: p('Validation: '+step)
                for endpoint in task.affected_endpoints: p('Endpoint: '+endpoint)
    if technical:
        p('Technical findings (including audit-only false positives)', 'Heading2')
        for f in scan.findings:
            p(f'{f.severity.value.upper()} | {f.title}', 'Heading3')
            p(f'{f.url} | {f.verification_status.value} | {f.cwe_id or "No CWE"}')
            p(f.description)
            for e in f.evidence: p('Evidence: '+e.description)
            if f.verification:
                for reason in f.verification.reasoning: p(reason)
            p('Remediation: '+f.remediation)
    def footer(canvas, doc):
        canvas.setFont('Helvetica', 9)
        canvas.setFillColor(colors.HexColor('#526475'))
        canvas.drawString(42, 25, 'ThreatLens | Confidential assessment')
        canvas.drawRightString(A4[0]-42, 25, str(doc.page))
    SimpleDocTemplate(out, pagesize=A4, leftMargin=42, rightMargin=42, topMargin=42, bottomMargin=42).build(story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()


def export_report(scan, format):
    if format == 'json': return scan.model_dump_json(indent=2).encode(), 'application/json', 'json'
    if format == 'csv': return export_csv(scan), 'text/csv', 'csv'
    if format == 'sarif': return export_sarif(scan), 'application/sarif+json', 'sarif'
    if format in ('executive', 'technical'): return export_pdf(scan, format == 'technical'), 'application/pdf', 'pdf'
    raise ValueError('Unsupported report format.')
