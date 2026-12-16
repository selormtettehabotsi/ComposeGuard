import argparse
import sys
from pathlib import Path

from . import __version__
from .engine import RuleError, load_rules, scan_path
from .models import SEVERITY_ORDER
from .reporters import to_html, to_json, to_text


def build_parser(prog="composeguard"):
    p = argparse.ArgumentParser(
        prog=prog, description="Find security problems in docker-compose files and Dockerfiles."
    )
    p.add_argument("--version", action="version", version="composeguard " + __version__)
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    c = sub.add_parser("check", help="scan a file or directory")
    c.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: current directory)")
    c.add_argument("--format", choices=["text", "json", "html"], default="text", help="output format (default: text)")
    c.add_argument("-o", "--output", help="write the report to this file instead of printing it")
    c.add_argument(
        "--min-severity", choices=list(SEVERITY_ORDER), default="low",
        help="hide findings below this severity (default: low, show everything)",
    )
    c.add_argument(
        "--fail-on", choices=list(SEVERITY_ORDER) + ["never"], default="high",
        help="exit with status 1 if a finding at or above this severity exists (default: high)",
    )
    c.add_argument(
        "--ignore", action="append", default=[], metavar="IDS",
        help="rule IDs to skip, separated by commas, for example DC008,DC009",
    )

    sub.add_parser("rules", help="list every rule")
    sub.add_parser("install-plugin", help='make "docker composeguard" work on this computer')
    return p
