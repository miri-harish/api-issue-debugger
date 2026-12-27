"""Command line: python -m apidebug 'curl https://...'"""
import argparse
import json
import sys

from .diagnose import diagnose, render
from .request import parse_curl, send


def main(argv=None):
    p = argparse.ArgumentParser(prog="apidebug", description="Replay a failing API request and explain the problem.")
    p.add_argument("curl", help="the curl command in quotes, or - to read it from standard input")
    p.add_argument("--no-send", action="store_true", help="check the request without sending it")
    p.add_argument("--allow-unsafe", action="store_true", help="also send POST, PUT, PATCH and DELETE, which can change data")
    p.add_argument("--allow-private", action="store_true", help="allow localhost and private addresses")
    p.add_argument("--timeout", type=float, default=10)
    p.add_argument("--json", action="store_true", help="print JSON")
    a = p.parse_args(argv)
    try:
        req = parse_curl(sys.stdin.read() if a.curl == "-" else a.curl)
        res = None if a.no_send else send(req, a.timeout, a.allow_unsafe, a.allow_private)
    except (ValueError, PermissionError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    report = diagnose(req, res)
    print(json.dumps(report, indent=2) if a.json else render(report))
    return 1 if report["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
