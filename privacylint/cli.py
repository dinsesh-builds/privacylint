import argparse
import json
import sys

from .scan import scan_path


def main(argv=None):
    parser = argparse.ArgumentParser(description="Scan a folder for privacy and security leaks")
    parser.add_argument("path", help="folder to scan")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = parser.parse_args(argv)

    try:
        report = scan_path(args.path)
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
        print("No values are printed. Open the file yourself before changing anything.")

    return 1 if report["counts"]["high"] else 0


if __name__ == "__main__":
    sys.exit(main())
