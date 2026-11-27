"""Recon step: subdomain enumeration + liveness check.

planned_commands() builds the exact commands that would run (dry run).
run_recon() actually runs them — only ever called after the allowlist
check, with non-destructive flags only.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .allowlist import require_allowed

TOOLS = ("subfinder", "httpx")

SUBFINDER_TIMEOUT = 300   # seconds
HTTPX_TIMEOUT = 300


def planned_commands(target: str) -> list[list[str]]:
    host = require_allowed(target)
    return [
        ["subfinder", "-d", host, "-silent", "-o", "subdomains.txt"],
        ["httpx", "-l", "subdomains.txt", "-silent", "-status-code", "-title",
         "-no-color", "-timeout", "20", "-retries", "0", "-o", "httpx.txt"],
    ]


def check_tools() -> dict[str, bool]:
    return {tool: shutil.which(tool) is not None for tool in TOOLS}


def missing_tools() -> list[str]:
    return [t for t, ok in check_tools().items() if not ok]


def run_step(cmd: list[str], timeout: int, cwd: Path | str | None = None) -> dict:
    """Run one tool command and capture its output.

    Never raises on tool failure: a failed/timed-out step is reported
    as a result so the report shows what actually happened.
    """
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd
        )
        return {
            "command": cmd,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "timed_out": False,
            "skipped": False,
        }
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        return {
            "command": cmd,
            "returncode": None,
            "stdout": out,
            "stderr": err,
            "timed_out": True,
            "skipped": False,
        }
    except FileNotFoundError as exc:
        return {
            "command": cmd,
            "returncode": None,
            "stdout": "",
            "stderr": str(exc),
            "timed_out": False,
            "skipped": False,
            "missing_tool": True,
        }


def run_recon(target: str, workdir: Path | str) -> list[dict]:
    """Run subfinder then httpx for an allowlisted target.

    Subdomain list is written to <workdir>/subdomains.txt; httpx reads
    it and writes <workdir>/httpx.txt. If subfinder finds nothing,
    the httpx step is recorded as skipped, not faked.
    """
    host = require_allowed(target)
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)

    results: list[dict] = []
    sub_cmd = ["subfinder", "-d", host, "-silent", "-o", "subdomains.txt"]
    results.append(run_step(sub_cmd, SUBFINDER_TIMEOUT, cwd=workdir))

    subs_file = workdir / "subdomains.txt"
    subs = subs_file.read_text(encoding="utf-8").splitlines() if subs_file.exists() else []
    subs = [s.strip() for s in subs if s.strip()]
    if not subs:
        results.append({
            "command": ["httpx", "-l", "subdomains.txt", "-silent",
                        "-status-code", "-title", "-no-color", "-timeout", "20",
                        "-retries", "0", "-o", "httpx.txt"],
            "returncode": None,
            "stdout": "",
            "stderr": "Skipped: subfinder returned no subdomains, so httpx had no input.",
            "timed_out": False,
            "skipped": True,
        })
        return results

    httpx_cmd = ["httpx", "-l", "subdomains.txt", "-silent", "-status-code",
                 "-title", "-no-color", "-timeout", "20", "-retries", "0",
                 "-o", "httpx.txt"]
    results.append(run_step(httpx_cmd, HTTPX_TIMEOUT, cwd=workdir))
    return results
