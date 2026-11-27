# HackCell LLM — status (2026-11-28)

## What is wired

`hackcell/llm.py` is a real provider-abstraction client (stdlib only).
No key, token or password appears anywhere in the code, files or logs.

| Provider | How it is called | Model(s) |
|---|---|---|
| **Groq — primary** | OpenAI-compatible chat completions at `https://api.groq.com/openai/v1/chat/completions`, key read ONLY from the `GROQ_API_KEY` env var at call time | `openai/gpt-oss-120b` (GPT-OSS 120B, default), `openai/gpt-oss-20b` (GPT-OSS 20B), `qwen/qwen3.8-27b` (Qwen 3 27B) |
| **Gemini — fallback** | Subprocess call to the connected Gemini helper; auth stays inside the helper, no key handled here | `gemini-2.5-flash` |

Public API: `chat(messages, model="gpt-oss-120b", provider="groq"|"gemini"|"auto") -> str`,
`explain_findings(findings, ...)` (plain-English beginner explanations,
findings rendered verbatim, nothing invented), `status()` (honest
capability snapshot for the CLI's offline-mode decision), and
`LLMUnavailableError` (raised — never a fake answer — when no provider
can answer).

Tests: `tests/test_llm.py` — 11 unit tests, all passing
(`python3 -m unittest discover -s tests -v`). They cover Groq request
construction (URL, auth header, model ids), the no-key error path, and
the Gemini-helper invocation path (mocked subprocess, incl. the 403
case). No live calls were made.

## Current status — verified 2026-11-28

**Both providers work.** The web app (https://hackcell.hackthepalnte.co.uk)
runs live on Groq + Gemini with these same models.

1. **Groq key:** a free Groq API key is connected and verified live —
   GPT-OSS 120B, GPT-OSS 20B and Qwen 3 27B all answer on it.
   To run the CLI with AI, set it in your own shell:
   `export GROQ_API_KEY=<key>` (free signup at console.groq.com).
2. **Gemini fallback:** a Gemini key with free-tier access is connected
   (verified working 28 Nov — a test generate returned OK). The helper
   path works whenever such a key is connected; if a key's project has
   no free-tier access, generate fails with HTTP 403 and the CLI raises
   `LLMUnavailableError` saying exactly that.

## Do not use

**Kimi K2 (`moonshotai/kimi-k2-instruct`) and DeepSeek
(`deepseek-r1-distill-llama-70b`) were decommissioned on Groq** and
return 404. The CLI used to default to them; it now defaults to
GPT-OSS 120B. Do not re-add the old model ids.
