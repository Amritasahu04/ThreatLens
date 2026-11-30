import argparse
import asyncio
import json

from backend.models.target import Target
from backend.scanner.engine import ScannerEngine
from backend.tracking.engine import ThreatTrack
from backend.remediation.engine import ThreatFix


async def run_scan(args):

    target = Target(
        url=args.url,
        authorized=args.authorized
    )

    scanner = ScannerEngine(load_defaults=True)

    tracker = ThreatTrack()

    result = await tracker.scan(
        scanner,
        target,
        crawl=args.crawl
    )

    output = {
        "scan_id": result.id,
        "target": result.target.url,
        "status": result.status.value,
        "findings": result.total_findings,
        "requests_sent": result.requests_sent,
        "errors": result.errors,

        "tracking": (
            result.tracking.model_dump(mode="json")
            if result.tracking else None
        ),

        "remediation": (
            result.remediation.summary.model_dump(mode="json")
            if result.remediation else None
        )
    }

    print(json.dumps(output, indent=2))

    return 0 if result.status.value == "completed" else 1


def main():

    parser = argparse.ArgumentParser(
        description="ThreatLens Security Assessment Platform"
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True
    )

    scan = commands.add_parser("scan")
    scan.add_argument("url")

    scan.add_argument(
        "--authorized",
        action="store_true",
        required=True
    )

    scan.add_argument(
        "--crawl",
        action="store_true"
    )

    history = commands.add_parser("history")
    history.add_argument("url")

    trends = commands.add_parser("trends")
    trends.add_argument("url")

    report = commands.add_parser("report")
    report.add_argument("scan_id")

    fixes = commands.add_parser("fixes")
    fixes.add_argument("scan_id")

    args = parser.parse_args()

    if args.command == "scan":
        return asyncio.run(run_scan(args))

    tracker = ThreatTrack()

    if args.command == "history":

        output = [
            {
                "scan_id": scan.id,
                "date": scan.created_at.isoformat(),
                "findings": scan.total_findings,
                "status": scan.status.value
            }
            for scan in tracker.get_history(args.url)
        ]

    elif args.command == "trends":

        output = tracker.trends(args.url)

    elif args.command in ("report", "fixes"):

        scan = tracker.get_scan(args.scan_id)

        if scan is None:

            print("Scan not found.")
            return 1

        if args.command == "report":

            output = scan.model_dump(mode="json")

        else:

            if scan.status.value != "completed":

                print("Remediation requires a completed scan.")
                return 1

            remediation = (
                scan.remediation
                or ThreatFix().generate(scan)
            )

            output = remediation.model_dump(mode="json")

    print(json.dumps(output, indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())