"""CLI for gha-hardener."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from .auditor import scan_workflows


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gha-hardener", description="Audit GitHub Actions workflows")
    sub = parser.add_subparsers(dest="command")
    cmd = sub.add_parser("scan", help="Scan workflow YAML files")
    cmd.add_argument("target", nargs="?", default=".")
    cmd.add_argument("--json", action="store_true")
    cmd.add_argument("--strict", action="store_true")
    args = parser.parse_args(argv)
    findings = scan_workflows(Path(getattr(args, "target", ".")))
    if getattr(args, "json", False):
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        for item in findings:
            print(f"[{item.severity.upper()}] {item.file}:{item.line} — {item.title}")
    if any(f.severity == "critical" for f in findings) or (getattr(args, "strict", False) and findings):
        return 1
    return 0


def main() -> None:
    raise SystemExit(run_cli())
