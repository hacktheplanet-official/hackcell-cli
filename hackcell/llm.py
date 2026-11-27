"""LLM client for HackCell — provider abstraction, $0 free tiers.

Providers (in priority order):
  1. Groq (primary) — OpenAI-compatible endpoint at
     https://api.groq.com/openai/v1. Groq hosts these models for
     free on the connected key (verified live 28 Nov 2026):
     openai/gpt-oss-120b (GPT-OSS 120B, default),
     openai/gpt-oss-20b (GPT-OSS 20B) and qwen/qwen3.8-27b
     (Qwen 3 27B). Auth is a single key read ONLY from the
     GROQ_API_KEY environment variable. NOTE: Kimi K2 and DeepSeek
     were decommissioned on Groq and return 404 — do not use them.
  2. Gemini (fallback) — the existing connected Gemini helper
     (~/workspace/custom-connectors/custom.gemini/bin/gemini.py),
     invoked as a subprocess. No key is handled here; the helper
     owns auth via the registered connector. A Gemini key with
     free-tier access is connected (verified working 28 Nov 2026).

Hard rules enforced here:
  - No key, token or password is ever stored, logged or embedded.
    GROQ_API_KEY is read from the environment at call time only.
  - When no provider is usable, every public function raises
    LLMUnavailableError naming exactly what is missing. Nothing
    here ever returns canned text pretending to be AI output.
  - Standard library only (urllib / subprocess / json).
"""

from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------------
# Provider configuration
# ---------------------------------------------------------------------------

GROQ_BASE_URL = "https://api.groq.com/openai/v1"
GROQ_CHAT_URL = GROQ_BASE_URL + "/chat/completions"

#: model id -> display name, Groq-hosted, OpenAI-compatible.
#: Verified live on the connected Groq key, 28 Nov 2026.
GROQ_MODELS = {
    "gpt-oss-120b": "openai/gpt-oss-120b",   # GPT-OSS 120B — primary
    "gpt-oss-20b": "openai/gpt-oss-20b",     # GPT-OSS 20B — alt
    "qwen": "qwen/qwen3.8-27b",              # Qwen 3 27B — alt
}
DEFAULT_MODEL = "gpt-oss-120b"

#: Path to the existing Gemini connector helper (owns its own auth).
GEMINI_HELPER = (
    Path.home()
    / "workspace/custom-connectors/custom.gemini/bin/gemini.py"
)

#: Prompt used by explain_findings(); kept here so tests can assert on it.
EXPLAIN_SYSTEM_PROMPT = (
    "You are HackCell, a friendly security mentor explaining a "
    "beginner penetration-test report. Explain each finding in plain, "
    "simple English: what it is, why it matters, and what to do next. "
    "Never invent findings, severities or evidence that are not in the "
    "input. If a finding has no evidence, say so."
)


class LLMUnavailableError(RuntimeError):
    """Raised when no LLM provider can answer — key missing or all
    providers failing. The message always says what is missing and
    what the user needs to do; it is never a substitute answer."""


# ---------------------------------------------------------------------------
# Status / discovery
# ---------------------------------------------------------------------------

def groq_key_configured() -> bool:
    """True only if a non-empty GROQ_API_KEY exists in the environment.

    The value itself is never read out, logged or returned.
    """
    return bool(os.environ.get("GROQ_API_KEY"))


def gemini_helper_exists() -> bool:
    """True if the Gemini connector helper script is present on disk."""
    return GEMINI_HELPER.is_file()


def status() -> dict:
    """Honest capability snapshot — what can answer right now.

    Returns {"groq": bool, "gemini_helper": bool, "detail": str}.
    Callers (e.g. the CLI) use this to decide whether to run in
    offline mode instead of guessing.
    """
    groq = groq_key_configured()
    gemini = gemini_helper_exists()
    if groq:
        detail = "Groq ready (GROQ_API_KEY set); Gemini helper present." \
            if gemini else "Groq ready (GROQ_API_KEY set)."
    elif gemini:
        detail = (
            "GROQ_API_KEY is not set — live GPT-OSS/Qwen answers need "
            "a free Groq API key. Gemini helper is present (works with "
            "a connected key that has free-tier access)."
        )
    else:
        detail = (
            "GROQ_API_KEY is not set — live GPT-OSS/Qwen answers need "
            "a free Groq API key. Gemini helper not found either."
        )
    return {"groq": groq, "gemini_helper": gemini, "detail": detail}


# ---------------------------------------------------------------------------
# Groq (primary)
# ---------------------------------------------------------------------------

def _groq_chat(messages: list[dict], model_id: str, api_key: str,
               timeout: float = 120.0,
               urlopen=urllib.request.urlopen) -> str:
    """One Groq chat-completions call. `urlopen` is injectable so
    tests can mock the HTTP layer without a network or a key."""
    payload = json.dumps({
        "model": model_id,
        "messages": messages,
        "temperature": 0.3,
        "max_tokens": 2048,
    }).encode("utf-8")
    request = urllib.request.Request(
        GROQ_CHAT_URL, data=payload, method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + api_key,
        },
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            body = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read().decode("utf-8", "replace")[:300]
        except Exception:
            detail = ""
        raise LLMUnavailableError(
            f"Groq request failed (HTTP {exc.code}). {detail}"
        ) from exc
    except urllib.error.URLError as exc:
        raise LLMUnavailableError(
            f"Groq request failed: could not reach {GROQ_BASE_URL} "
            f"({exc.reason})."
        ) from exc
    try:
        return body["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise LLMUnavailableError(
            "Groq returned an unexpected response shape."
        ) from exc


# ---------------------------------------------------------------------------
# Gemini (fallback, via existing connector helper)
# ---------------------------------------------------------------------------

def _flatten_messages(messages: list[dict]) -> str:
    """The Gemini helper takes a single prompt string, so render the
    chat history as role-labelled text."""
    lines = []
    for msg in messages:
        role = msg.get("role", "user")
        lines.append(f"{role}: {msg.get('content', '')}")
    return "\n\n".join(lines)


def _gemini_chat(messages: list[dict], timeout: float = 120.0,
                 runner=subprocess.run) -> str:
    """One Gemini answer via the connector helper subprocess.

    The helper owns authentication; no key is passed here at all.
    `runner` is injectable so tests can mock the subprocess.
    """
    if not gemini_helper_exists():
        raise LLMUnavailableError(
            "Gemini fallback unavailable: helper script not found at "
            f"{GEMINI_HELPER}."
        )
    prompt = _flatten_messages(messages)
    try:
        result = runner(
            ["python3", str(GEMINI_HELPER), "generate", prompt],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise LLMUnavailableError(
            "Gemini helper timed out."
        ) from exc
    except OSError as exc:
        raise LLMUnavailableError(
            f"Gemini helper could not be started: {exc}."
        ) from exc
    if result.returncode != 0:
        stderr = (result.stderr or "") + (result.stdout or "")
        if "403" in stderr or "Forbidden" in stderr:
            raise LLMUnavailableError(
                "Gemini generate failed with HTTP 403: the connected "
                "Gemini key's project has no free-tier access. Enable "
                "billing on that project or connect a key from a "
                "project with free-tier access."
            )
        raise LLMUnavailableError(
            "Gemini helper failed: "
            + stderr.strip().splitlines()[-1][:300]
            if stderr.strip() else "Gemini helper failed."
        )
    text = (result.stdout or "").strip()
    if not text:
        raise LLMUnavailableError("Gemini helper returned empty output.")
    return text


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def chat(messages: list[dict], model: str = DEFAULT_MODEL,
         provider: str = "groq", **kwargs) -> str:
    """Ask the LLM for a chat completion; returns the reply text.

    provider="groq" (default): GPT-OSS 120B (model="gpt-oss-120b"),
        GPT-OSS 20B (model="gpt-oss-20b") or Qwen 3 27B
        (model="qwen"). Needs GROQ_API_KEY in the environment.
    provider="gemini": fallback via the Gemini connector helper.
    provider="auto": try Groq, fall back to Gemini on failure.

    Raises LLMUnavailableError — never a fake answer — when no key
    is configured or every provider fails.
    """
    if provider == "gemini":
        return _gemini_chat(messages, **kwargs)

    if provider not in ("groq", "auto"):
        raise ValueError(f"Unknown provider: {provider!r} "
                         "(use 'groq', 'gemini' or 'auto').")

    model_id = GROQ_MODELS.get(model)
    if model_id is None:
        raise ValueError(
            f"Unknown model: {model!r} (use one of "
            f"{sorted(GROQ_MODELS)})."
        )

    api_key = os.environ.get("GROQ_API_KEY")
    if not api_key:
        if provider == "auto" and gemini_helper_exists():
            return _gemini_chat(messages, **kwargs)
        raise LLMUnavailableError(
            "GROQ_API_KEY is not set — live GPT-OSS/Qwen answers need "
            "a free Groq API key (free signup at console.groq.com; "
            "set it as the GROQ_API_KEY environment variable). "
            "HackCell runs in offline mode until then."
        )

    try:
        return _groq_chat(messages, model_id, api_key, **kwargs)
    except LLMUnavailableError:
        if provider == "auto":
            return _gemini_chat(messages, **kwargs)
        raise


def explain_findings(findings: list[dict], model: str = DEFAULT_MODEL,
                     provider: str = "groq", **kwargs) -> str:
    """Explain a list of scan findings in plain beginner English.

    `findings` is a list of dicts as produced by the report module
    (each carrying at least a title/severity/evidence). The dicts are
    rendered verbatim into the prompt — nothing is invented.
    Raises LLMUnavailableError when no provider can answer.
    """
    if not findings:
        raise ValueError("explain_findings needs at least one finding.")
    rendered = []
    for i, finding in enumerate(findings, 1):
        lines = [f"Finding {i}:"]
        for key, value in finding.items():
            lines.append(f"  {key}: {value}")
        rendered.append("\n".join(lines))
    user_prompt = (
        "Explain these penetration-test findings for a beginner:\n\n"
        + "\n\n".join(rendered)
    )
    return chat(
        [
            {"role": "system", "content": EXPLAIN_SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        model=model, provider=provider, **kwargs,
    )
