# WebScout Agent

An AI agent that checks **websites you own** for security problems, confirms each finding with evidence, explains the fix in plain language, and proposes the fix as a reviewable change you approve.

> **Status:** early development. This is a portfolio project.

## What makes it different: "Proof, not guesses"

Ordinary scanners raise many false alarms and miss issues that need a follow-up step. WebScout runs proven open-source scanners (OWASP ZAP, Nuclei) plus its own checks, then an AI agent **re-tests each finding safely and attaches evidence**, so it reports confirmed issues, not guesses, with the exact fix for the site's stack.

## Safety first

This is a defensive tool. It only runs against targets you own or have written permission to test.

- **Ownership check** before any scan (DNS record or a file on the site).
- **Scope lock:** every request is restricted to the verified target; off-site redirects are blocked.
- **Safe checks only:** no denial-of-service, no destructive tests.
- **Rate limiting** so a target is never overwhelmed.
- **Audit log** of every request.
- **Website content is treated as data, never as instructions** (prompt-injection defence).

See [SECURITY.md](SECURITY.md) for responsible use.

## How it works

```
verify ownership -> scope guard -> scanners (ZAP, Nuclei, own checks)
                                -> AI agent: dedupe, re-test with evidence, rank, explain
                                -> report + fix proposed as a pull request you approve
```

## Pre-flight checks on every scan

Learned from building the test lab, every scan is verified before its results are trusted:
1. target is up, 2. authenticated if it should be, 3. the scan actually completed,
4. the output was written, 5. the load stayed safe.

## The app

```bash
python -m webscout engage http://127.0.0.1:3000
```

Opens a terminal app that shows the rules and a plan. Nothing is sent until you type `/run`. It then maps the site, runs the checks and confirms each issue one by one. Ctrl+C pauses, `/run` continues, `/report file.md` saves the result. Add `--zap` for the ZAP baseline. A step that fails is listed in the report, so it never looks like a clean result.

## AI verdicts

```bash
python -m webscout scan http://127.0.0.1:3000 --agent   # free: re-fetches evidence, no AI
pip install -e ".[live]"                      # once, for the Claude SDK
python -m webscout scan http://127.0.0.1:3000 --live    # Claude Haiku judges each finding
python -m webscout engage http://127.0.0.1:3000 --ollama qwen3:8b   # free: a model on your own PC
```

`--ollama` needs [Ollama](https://ollama.com) and a downloaded model that supports tools. Use one that thinks before it answers: `qwen3:8b` got 10 of 10 known findings right with thinking and 3 of 10 without. It fits an 8 GB graphics card. `--live` and `--ollama` work with both `scan` and `engage`.

`--live` costs money and sends the findings and fetched page text to the Claude API. Put `ANTHROPIC_API_KEY=...` in a local `.env` (gitignored). `max_cost_usd` in the RoE file stops the scan (default $0.50).

## Development

```bash
pip install -e .
pytest
```

Requires Python 3.11+. Practice targets (OWASP Juice Shop, DVWA) run locally in Docker and are never exposed beyond the local machine.
