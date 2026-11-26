import argparse
import json
import sys

from .scan import scan_path

LEVELS = {"low": 0, "medium": 1, "high": 2}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Scan a folder for privacy and security leaks")
    parser.add_argument("path", help="folder to scan")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    parser.add_argument("--exclude", default="", help="comma separated path fragments to skip")
    parser.add_argument(
        "--fail-on",
        choices=sorted(LEVELS, key=LEVELS.get),
        default="high",
        help="lowest severity that makes the command fail, default high",
    )
    args = parser.parse_args(argv)

    excluded = [part.strip() for part in args.exclude.split(",") if part.strip()]
    try:
        report = scan_path(args.path, exclude=excluded)
    except ValueError as exc:
        print("Error: " + str(exc), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report))
    else:
        counts = report["counts"]
        print("PrivacyLint report")
        print("Path: " + report["path"])
        print("Files scanned: {}".format(report["files_scanned"]))
        print("High: {high}  Medium: {medium}  Low: {low}".format(**counts))
        for finding in report["findings"]:
            print("[{}] {} at {}".format(finding["severity"], finding["kind"], finding["location"]))
            print("  " + finding["advice"])
        print("Verdict: " + report["verdict"])
        print("Failing on: " + args.fail_on)
        print("No values are printed. Open the file yourself before changing anything.")

    threshold = LEVELS[args.fail_on]
    failed = any(LEVELS.get(f["severity"], 0) >= threshold for f in report["findings"])
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
