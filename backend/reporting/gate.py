import argparse
from pathlib import Path
from backend.models.scan import ScanResult, ScanStatus


def evaluate(scan, threshold='high'):
    if scan.status != ScanStatus.COMPLETED or scan.errors or not scan.module_coverage:
        return 2
    ranks = {'info':0,'low':1,'medium':2,'high':3,'critical':4}
    return int(any(ranks[f.severity.value]>=ranks[threshold] for f in scan.actionable_findings))


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('report', type=Path)
    parser.add_argument('--threshold', choices=['info','low','medium','high','critical'], default='high')
    args=parser.parse_args()
    try: result=evaluate(ScanResult.model_validate_json(args.report.read_bytes()), args.threshold)
    except (ValueError,OSError): result=2
    print({0:'PASS: no reported observations meet threshold',1:'FAIL: observations meet threshold',2:'INCOMPLETE: report or coverage invalid'}[result])
    return result

if __name__=='__main__': raise SystemExit(main())
