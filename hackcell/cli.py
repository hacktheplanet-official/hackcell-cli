"""HackCell CLI — v0.1 scaffolding.

`scan` is a dry run by default: it prints the plan and writes a
DRY-RUN Markdown report. Nothing executes unless `--execute` is given,
the target is allowlisted, and the user confirms interactively.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, allowlist, recon, report, scan


def _all_steps(target: str) -> list[list[str]]:
    return recon.planned_commands(target) + scan.planned_commands(target)


def cmd_check_tools(_args: argparse.Namespace) -> int:
    tools = {**recon.check_tools(), **scan.check_tools()}
    for name, ok in tools.items():
        print(f"{'OK  ' if ok else 'MISS'} {name}")
    missing = [t for t, ok in tools.items() if not ok]
    if missing:
        print(f"\nMissing on this machine: {', '.join(missing)}.")
        print("Install them before any --execute run; dry runs work without them.")
        return 1
    print("\nAll tools present.")
    return 0


def cmd_allowlist(_args: argparse.Namespace) -> int:
    for host in sorted(allowlist.load_allowlist()):
        print(f"- {host}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        host = allowlist.require_allowed(args.target)
    except PermissionError as exc:
        print(f"REFUSED — {exc}", file=sys.stderr)
        return 2
    steps = _all_steps(host)
    if not args.execute:
        print(f"Dry run for {host} — nothing will execute. Planned steps:")
        for cmd in steps:
            print(f"  {' '.join(cmd)}")
        path = report.write_report(host, steps, dry_run=True)
        print(f"\nDRY-RUN report written: {path}")
        return 0
    # --execute path: allowlist was already enforced above; missing
    # tools are checked before any confirmation is requested.
    missing = recon.missing_tools() + scan.missing_tools()
    if missing:
        print(f"Cannot execute: missing tools on this machine: {', '.join(missing)}", file=sys.stderr)
        return 1
    if not args.yes:
        if not sys.stdin.isatty():
            print("Refused: --execute needs --yes or an interactive terminal "
                  "for confirmation.", file=sys.stderr)
            return 2
        answer = input(f"Run the scan against allowlisted target {host}? Type YES to confirm: ").strip()
        if answer != "YES":
            print("Cancelled — nothing executed.")
            return 0

    print(f"Executing scan against {host} ...")
    workdir = Path("reports") / f"run-{host.replace('.', '-')}"
    workdir.mkdir(parents=True, exist_ok=True)
    results = recon.run_recon(host, workdir) + scan.run_scan(host, workdir)
    for result in results:
        cmd = " ".join(result["command"])
        if result.get("skipped"):
            status = "skipped"
        elif result.get("timed_out"):
            status = "TIMED OUT"
        elif result.get("missing_tool"):
            status = "tool missing"
        else:
            status = f"exit {result['returncode']}"
        print(f"  [{status}] {cmd}")
    path = report.write_report(
        host, steps, dry_run=False, results=results, suffix="-executed"
    )
    print(f"\nEXECUTED report written: {path}")
    print(f"Raw tool output saved in: {workdir}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hackcell",
        description="HackCell v0.1 — beginner pentesting agent (authorised testing only).",
    )
    p.add_argument("--version", action="version", version=f"hackcell {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="Dry-run (default) or execute a scan for an allowlisted target.")
    s.add_argument("target", help="Hostname, e.g. scanme.nmap.org")
    s.add_argument("--execute", action="store_true", help="Actually run the tools (asks first).")
    s.add_argument("--yes", action="store_true",
                   help="Skip the interactive confirmation (allowlist check still runs first).")
    s.set_defaults(func=cmd_scan)
    c = sub.add_parser("check-tools", help="Report which external tools are installed.")
    c.set_defaults(func=cmd_check_tools)
    a = sub.add_parser("allowlist", help="List the currently allowed targets.")
    a.set_defaults(func=cmd_allowlist)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
