import argparse
import json
import sys
import requests

from .verdict import enrich
from .errors import RateLimitError

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ioc_bot",
        description="Enrich IOCs (IPs, domains, URLs, hashes) via VirusTotal and AbuseIPDB",
    )
    parser.add_argument("indicators", nargs="+", help="one or more IOCs to check")
    parser.add_argument("--json", action="store_true", help="print full results as JSON")
    args = parser.parse_args(argv)

    exit_code = 0
    for raw in args.indicators:
        try:
            result = enrich(raw)
        except (ValueError, RateLimitError, requests.RequestException) as exc:
            print(f"{raw}: error - {exc}", file=sys.stderr)
            exit_code = 1
            continue

        if args.json:
            print(json.dumps(result))
        else:
            print(f"{result['indicator']:<40} {result['type']:8} {result['verdict'].upper()}")

    return exit_code

if __name__ == "__main__":
    sys.exit(main())