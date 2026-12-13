"""Command line: python -m scanner PATH [--html report.html] [--json] [--fail-on high]"""
from __future__ import annotations

import argparse
import sys

from .parser import load_path
from .report import to_console, to_html, to_json
from .rules import SEVERITY_ORDER, scan


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="scanner", description="Find security misconfigurations in AWS Terraform code.")
    p.add_argument("path", help="a .tf file or a folder of them")
    p.add_argument("--html", metavar="FILE", help="also write an HTML report")
    p.add_argument("--json", action="store_true", help="print JSON instead of text")
    p.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default="critical",
                   help="exit with code 1 if any finding is this severe or worse (default: critical)")
    args = p.parse_args(argv)

    resources = load_path(args.path)
    findings = scan(resources)
    print(to_json(resources, findings) if args.json else to_console(resources, findings))
    if args.html:
        to_html(resources, findings, args.html)
        print(f"\nHTML report written to {args.html}", file=sys.stderr)
    limit = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] <= limit for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
