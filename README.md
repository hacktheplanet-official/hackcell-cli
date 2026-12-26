[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

# HackCell — CLI (v0.1)

Beginner-friendly AI pentesting agent, CLI-first, RedCell-style.
**HackCell** is the final name.

- Web app (chat, CVE lookup, code review): https://hackcell.hackthepalnte.co.uk
- Desktop app (Windows + Linux): https://github.com/hacktheplanet-official/hackcell
- This repo is the **command-line scanner** — the same pipeline,
  runnable from a terminal.

## Rules — authorised testing only

- Only targets listed in `allowlist.txt` may ever be scanned.
  It starts with one entry: `scanme.nmap.org` (Nmap's own test host).
- `scan` is a **dry run by default**: it prints the planned steps and
  writes a DRY-RUN report, and executes nothing.
- `--execute` runs real tools only for an allowlisted target, only
  after an interactive `yes` confirmation (or `--yes` for scripted
  runs), and only with non-destructive flags. A non-TTY run without
  `--yes` is refused. No exploitation, no DoS, no destructive
  modules in v0.1.
- Every finding in a report must carry evidence (tool output).

## v0.1 pipeline

allowlist check → subdomain enum (subfinder) → liveness (httpx) →
port/service scan (nmap) → CVE scan (nuclei) → Markdown report.

## Stack — $0

Python 3.12, standard library only in this skeleton. The external
tools (nmap, nuclei, subfinder, httpx) are free. Install them on this
VM with the commands below (VM traffic goes through the egress proxy;
the proxy env vars are already set in the shell).

```bash
# nmap — apt (runs as root on this VM; `apt-get update` is slow
# through the proxy, ~10 min, be patient)
apt-get update && apt-get install -y nmap
nmap --version   # 7.94SVN

# nuclei / subfinder / httpx — prebuilt ProjectDiscovery releases
# (`go` is NOT installed, so no `go install` route)
mkdir -p /tmp/pd && cd /tmp/pd
curl -sL -o nuclei.zip   https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip
curl -sL -o subfinder.zip https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_linux_amd64.zip
curl -sL -o httpx.zip    https://github.com/projectdiscovery/httpx/releases/download/v1.12.0/httpx_1.12.0_linux_amd64.zip
for t in nuclei subfinder httpx; do unzip -o -q $t.zip; install -m 0755 $t /usr/local/bin/$t; done
nuclei -version     # v3.11.1
subfinder -version  # v2.17.0
httpx -version      # v1.12.0

# nuclei templates (downloaded on first scan run automatically, or now)
nuclei -update-templates   # -> ~/nuclei-templates (83 MB, 14,225 templates)
```

Verify everything with `python3 -m hackcell.cli check-tools`
(all four should read `OK`).

`--execute` runs real tools only for an allowlisted target, only
after an interactive `yes` confirmation (or `--yes` for scripted
runs — the allowlist check still runs first, and a non-TTY run
without `--yes` is refused). Non-destructive flags only: nmap
`-sV --top-ports 1000`, nuclei `-severity low,medium,high,critical
-tags cve` (CVE detection templates only), subfinder `-silent`,
httpx `-silent -status-code -title`. AI explanations are wired in
`hackcell/llm.py` (Groq primary: GPT-OSS 120B / 20B, Qwen 3 27B;
Gemini fallback) — set `GROQ_API_KEY` to enable them, otherwise the
CLI runs in offline mode and says so honestly. See `hackcell/LLM_STATUS.md`.

## Run it

```bash
cd hackcell-v01
python3 -m hackcell.cli --help
python3 -m hackcell.cli check-tools
python3 -m hackcell.cli scan scanme.nmap.org        # dry run, safe
python3 -m hackcell.cli scan example.com            # refused: not allowlisted
python3 -m hackcell.cli scan scanme.nmap.org --execute   # real run, asks first
python3 -m hackcell.cli scan scanme.nmap.org --execute --yes  # scripted run
```

Reports land in `reports/` as Markdown.
