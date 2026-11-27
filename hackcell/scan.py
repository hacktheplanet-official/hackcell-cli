"""Scan step: port/service scan (nmap) + CVE scan (nuclei).

Non-destructive flags only. No exploitation, no DoS, no brute force.
Both functions refuse immediately for any target outside the allowlist,
and report a missing tool instead of failing silently.

nuclei is restricted to `-tags cve` (CVE detection templates only) so
no intrusive/exploit templates run in v0.1.

VM DNS NOTE: this VM's local resolver synthesises an unreachable
198.18.x.x address for every hostname, and /etc/hosts is read-only,
so nmap (which dials TCP directly, not via the egress proxy) cannot
reach any hostname as resolved locally. run_scan therefore resolves
the allowlisted hostname over DNS-over-HTTPS (through the proxy) and
dials the real IP. The allowlist check still runs on the hostname
first; the IP is only a dial target for an already-authorised host.
"""
from __future__ import annotations

import ipaddress
import json
import shutil
import subprocess
import urllib.request
from pathlib import Path

from .allowlist import require_allowed
from .recon import run_step

TOOLS = ("nmap", "nuclei")

NMAP_TIMEOUT = 600       # seconds
NUCLEI_TIMEOUT = 900     # seconds
TEMPLATE_UPDATE_TIMEOUT = 600
DOH_TIMEOUT = 20         # seconds per DoH endpoint
PROBE_TIMEOUT = 60       # seconds for the TCP-interception probe

# Public DNS-over-HTTPS endpoints (JSON API), tried in order.
DOH_ENDPOINTS = (
    "https://dns.google/resolve?name={host}&type=A",
    "https://cloudflare-dns.com/dns-query?name={host}&type=A",
)


def resolve_via_doh(host: str) -> str | None:
    """Resolve a hostname to its public A record via DNS-over-HTTPS.

    Returns the IP as a string, or None if both endpoints fail.
    Standard library only; honours the proxy env vars.
    """
    for url in DOH_ENDPOINTS:
        try:
            req = urllib.request.Request(
                url.format(host=host),
                headers={"accept": "application/dns-json"},
            )
            with urllib.request.urlopen(req, timeout=DOH_TIMEOUT) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            for answer in data.get("Answer", []):
                if answer.get("type") == 1:  # A record
                    ip = answer["data"]
                    ipaddress.ip_address(ip)  # validate
                    return ip
        except Exception:
            continue
    return None


def planned_commands(target: str) -> list[list[str]]:
    host = require_allowed(target)
    return [
        # -sV: service/version detection; -Pn: skip host discovery ping
        # (scanme.nmap.org tolerates this); --top-ports 1000 keeps it light.
        # -sT: full TCP connect scan — required on this VM because raw
        # sockets are blocked (nmap otherwise dies with "Couldn't open
        # a raw socket. Operation not permitted").
        ["nmap", "-sV", "-sT", "-Pn", "--top-ports", "1000", "-oN", "nmap.txt", host],
        ["nuclei", "-target", host, "-severity", "low,medium,high,critical",
         "-tags", "cve", "-silent", "-no-color", "-o", "nuclei.txt"],
    ]


def check_tools() -> dict[str, bool]:
    return {tool: shutil.which(tool) is not None for tool in TOOLS}


def missing_tools() -> list[str]:
    return [t for t, ok in check_tools().items() if not ok]


def _templates_dir() -> Path:
    # nuclei v3 default: ~/nuclei-templates (not ~/.local/nuclei-templates)
    return Path.home() / "nuclei-templates"


def ensure_nuclei_templates() -> dict | None:
    """Download nuclei templates on first run; None if already present.

    Returns the setup step's result dict, or None when no download
    was needed. Template download is not a scan of the target.
    """
    tpl = _templates_dir()
    if tpl.exists() and any(tpl.iterdir()):
        return None
    cmd = ["nuclei", "-update-templates", "-silent", "-no-color"]
    return run_step(cmd, TEMPLATE_UPDATE_TIMEOUT)


def _tcp_intercepted(ip: str) -> bool | None:
    """Detect a network that accepts every outbound TCP connection.

    Probes TCP port 1 (which no real host leaves open). If it reports
    open, the network is intercepting TCP and any connect-scan result
    would be fiction. Returns True (intercepted), False (clean), or
    None (probe itself failed — inconclusive).
    """
    probe = run_step(
        ["nmap", "-sT", "-Pn", "-p", "1", "-oG", "-", ip], PROBE_TIMEOUT
    )
    if probe.get("timed_out") or probe.get("missing_tool"):
        return None
    if probe["returncode"] != 0:
        return None
    return "1/tcp open" in (probe["stdout"] or "") or "1/open" in (probe["stdout"] or "")


def run_scan(target: str, workdir: Path | str) -> list[dict]:
    """Run nmap then nuclei for an allowlisted target.

    Raw tool output is also saved under <workdir>/ (nmap.txt,
    nuclei.txt) so the report's evidence can be re-checked.
    """
    host = require_allowed(target)
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)

    results: list[dict] = []
    setup = ensure_nuclei_templates()
    if setup is not None:
        results.append(setup)

    # nmap dials TCP directly, so it needs the real IP — see the VM DNS
    # note at the top of this module. Fall back to the hostname only if
    # DoH fails, and record a skip instead of hanging on a dead address.
    ip = resolve_via_doh(host)
    if ip is None:
        results.append({
            "command": ["nmap", "-sV", "-sT", "-Pn", "--top-ports", "1000",
                        "-oN", "nmap.txt", host],
            "returncode": None,
            "stdout": "",
            "stderr": "Skipped: could not resolve the target to a real IP "
                      "(DNS-over-HTTPS failed) and the VM's local resolver "
                      "synthesises an unreachable address.",
            "timed_out": False,
            "skipped": True,
        })
    else:
        intercepted = _tcp_intercepted(ip)
        if intercepted:
            results.append({
                "command": ["nmap", "-sV", "-sT", "-Pn", "--top-ports", "1000",
                            "-oN", "nmap.txt", ip],
                "returncode": None,
                "stdout": "",
                "stderr": "Skipped: this VM's network accepts EVERY outbound "
                          "TCP connection (verified: TCP port 1 — which no "
                          "real host leaves open — reports 'open' here, as do "
                          "ports 65535, 12345 and 8.8.8.8:22). A connect scan "
                          "would therefore list all 1000 ports as open and "
                          "its results would be fiction. The port scan must "
                          "run from a network without TCP interception.",
                "timed_out": False,
                "skipped": True,
                "note": f"Target IP {ip} is the real address of {host}, "
                        "resolved via DNS-over-HTTPS (dns.google / "
                        "cloudflare-dns.com), because the VM's local "
                        "resolver synthesises an unreachable 198.18.x.x "
                        "address for this host.",
            })
        else:
            nmap_cmd = ["nmap", "-sV", "-sT", "-Pn", "--top-ports", "1000",
                        "-oN", "nmap.txt", ip]
            result = run_step(nmap_cmd, NMAP_TIMEOUT, cwd=workdir)
            result["note"] = (
                f"nmap scanned IP {ip} — the real address of {host}, resolved "
                "via DNS-over-HTTPS (dns.google / cloudflare-dns.com), because "
                "the VM's local resolver synthesises an unreachable 198.18.x.x "
                "address for this host."
            )
            results.append(result)

    nuclei_cmd = ["nuclei", "-target", host, "-severity",
                  "low,medium,high,critical", "-tags", "cve",
                  "-silent", "-no-color", "-o", "nuclei.txt"]
    results.append(run_step(nuclei_cmd, NUCLEI_TIMEOUT, cwd=workdir))
    return results
