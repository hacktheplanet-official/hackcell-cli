"""Report writer: one Markdown report per scan, evidence-first."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

_MAX_OUTPUT_CHARS = 8000


def _render_result(result: dict) -> list[str]:
    cmd = " ".join(result["command"])
    lines = [f"### `$ {cmd}`", ""]
    if result.get("note"):
        lines.append(f"- Note: {result['note']}")
    if result.get("skipped"):
        lines.append("- Status: **skipped**")
    elif result.get("timed_out"):
        lines.append("- Status: **timed out** (killed after the step timeout)")
    elif result.get("missing_tool"):
        lines.append("- Status: **tool missing** — step did not run")
    else:
        lines.append(f"- Exit code: {result['returncode']}")
    if result.get("stderr"):
        err = result["stderr"].strip()
        if len(err) > _MAX_OUTPUT_CHARS:
            err = err[:_MAX_OUTPUT_CHARS] + "\n... (truncated)"
        lines += ["", "**stderr:**", "", "```", err, "```"]
    out = result.get("stdout", "").strip()
    if out:
        if len(out) > _MAX_OUTPUT_CHARS:
            out = out[:_MAX_OUTPUT_CHARS] + "\n... (truncated)"
        lines += ["", "**stdout:**", "", "```", out, "```"]
    elif not result.get("stderr"):
        lines.append("- Output: (empty)")
    lines.append("")
    return lines


def write_report(
    target: str,
    steps: list[list[str]],
    findings: list[dict] | None = None,
    dry_run: bool = True,
    out_dir: Path | str = "reports",
    results: list[dict] | None = None,
    suffix: str = "",
) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    safe = target.replace(".", "-")
    name = f"{safe}-{stamp}{suffix}.md" if suffix else f"{safe}-{stamp}.md"
    path = out / name
    lines = [
        f"# HackCell report — {target}",
        "",
        f"- When (UTC): {datetime.now(timezone.utc).isoformat()}",
        f"- Mode: {'DRY RUN — nothing was executed' if dry_run else 'EXECUTED'}",
        "- Scope: target was in allowlist.txt at scan time.",
        "",
        "## Planned steps",
        "",
    ]
    for cmd in steps:
        lines.append(f"- `{' '.join(cmd)}`")
    if results is not None:
        lines += ["", "## Tool output (evidence)", ""]
        for result in results:
            lines += _render_result(result)
    lines += ["", "## Findings", ""]
    for f in findings or []:
        lines.append(f"- **{f.get('severity', 'info')}** {f.get('title', '')}")
        if f.get("evidence"):
            lines.append(f"  - Evidence: {f['evidence']}")
    if not findings:
        if dry_run:
            lines.append("No findings — dry run, or no tool output to record.")
        else:
            lines.append(
                "No findings recorded — see the tool output above for what "
                "each tool actually returned."
            )
    lines += [
        "",
        "## Notes",
        "",
        "Authorised testing only. Do not scan a target you do not own "
        "or do not have written permission to test.",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path
