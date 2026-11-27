"""Allowlist enforcement — the guardrail everything else goes through.

Only exact hostnames listed in allowlist.txt may be scanned.
No wildcards, no CIDR ranges, no "close enough" matching.
"""
from __future__ import annotations

import re
from pathlib import Path

DEFAULT_ALLOWLIST = Path(__file__).resolve().parent.parent / "allowlist.txt"

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")


def _normalise(target: str) -> str:
    """Strip scheme, port, path and trailing dot; lowercase."""
    t = target.strip().lower()
    for prefix in ("https://", "http://"):
        if t.startswith(prefix):
            t = t[len(prefix):]
            break
    t = t.split("/")[0].split(":")[0].rstrip(".")
    return t


def load_allowlist(path: Path | str = DEFAULT_ALLOWLIST) -> set[str]:
    allowed: set[str] = set()
    p = Path(path)
    if not p.exists():
        return allowed
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        allowed.add(_normalise(line))
    return allowed


def is_allowed(target: str, path: Path | str = DEFAULT_ALLOWLIST) -> bool:
    host = _normalise(target)
    if not host or not _HOST_RE.match(host):
        return False
    return host in load_allowlist(path)


def require_allowed(target: str, path: Path | str = DEFAULT_ALLOWLIST) -> str:
    """Return the normalised host, or raise if it is not allowlisted."""
    host = _normalise(target)
    if not is_allowed(target, path):
        raise PermissionError(
            f"Refused: '{target}' is NOT in allowlist.txt. "
            "Add it only when you have written authorisation for that target."
        )
    return host
