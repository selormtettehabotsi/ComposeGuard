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


def _check(args, rules):
    ignored = {i.strip().upper() for group in args.ignore for i in group.split(",") if i.strip()}
    unknown = ignored - {r.id for r in rules}
    if unknown:
        print("unknown rule ID: " + ", ".join(sorted(unknown)), file=sys.stderr)
        return 2
    if not Path(args.path).exists():
        print("path not found: " + args.path, file=sys.stderr)
        return 2

    findings, errors, scanned = scan_path(args.path, [r for r in rules if r.id not in ignored])
    if scanned == 0:
        print("no Dockerfiles or compose files found in " + args.path, file=sys.stderr)
        return 2
    # The exit code looks at every finding, including ones --min-severity hides.
    worst = max((SEVERITY_ORDER[f.severity] for f in findings), default=0)
    floor = SEVERITY_ORDER[args.min_severity]
    shown = [f for f in findings if SEVERITY_ORDER[f.severity] >= floor]
    report = {"json": to_json, "html": to_html, "text": to_text}[args.format](shown, errors, scanned)
    if args.output:
        try:
            Path(args.output).write_text(report + "\n", encoding="utf-8")
        except OSError as exc:
            print("cannot write report: " + str(exc), file=sys.stderr)
            return 2
    else:
        print(report)

    if args.fail_on == "never":
        return 0
    if worst >= SEVERITY_ORDER[args.fail_on]:
        return 1
    return 2 if errors else 0  # a file that could not be checked must not look clean


def main(argv=None, prog="composeguard"):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # older Windows consoles are not UTF-8
    args = build_parser(prog).parse_args(argv)
    if args.command == "install-plugin":
        from .plugin import install
        return install()
    try:
        rules = load_rules()
    except RuleError as exc:
        print("rule error: " + str(exc), file=sys.stderr)
        return 2
    if args.command == "rules":
        for r in sorted(rules, key=lambda r: r.id):
            print(r.id + "  " + r.severity.upper().ljust(8) + "  " + r.title)
        return 0
    return _check(args, rules)
