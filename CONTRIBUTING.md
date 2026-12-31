# Contributing to WebScout Agent

Thanks for helping. Bug reports and wrong results are as useful as code.

## Report something

- **A bug or a wrong result:** [open an issue](https://github.com/Yashvardhan0505/webscout-agent/issues/new/choose). A false alarm or a missed problem counts as a bug.
- **A security problem in WebScout itself:** report it privately, as described in [SECURITY.md](SECURITY.md).

Before you paste output, remove passwords, tokens, cookies and the addresses of private sites.

## Set up

You need Python 3.11 or newer.

```bash
git clone https://github.com/Yashvardhan0505/webscout-agent.git
cd webscout-agent
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Run the same checks as CI:

```bash
ruff check .
pytest -q
```

The tests use fake responses, so they need no network, Docker or AI model. Tests for the web and Windows apps are skipped unless you install `".[dev,app,desktop]"`.

## Find your way around

| Where | What |
|---|---|
| `src/webscout/client.py` | `SafeClient`, which every request goes through |
| `src/webscout/engagement.py` | The order of a scan: map, check, confirm |
| `src/webscout/checks.py` | The header checks, and the code that confirms a finding |
| `src/webscout/cors.py`, `xss.py`, `sqli.py` and others | One file for each check |
| `tests/` | One test file for most modules |
| `lab/` | Practice targets and saved results |

`cors.py` with `tests/test_cors.py` is a good small example to read first.

## Add or change a check

1. Send requests only through the `SafeClient` you are given. It enforces the scope, rate limit and audit log.
2. Keep it harmless: GET requests only, nothing that changes data or slows the site down.
3. Report a `Finding` only with evidence that a safe site could not produce.
4. Add two tests: a weak page that must be found, and a fixed page that must not be.
5. Count an input you could not test in `client.untested`, so the report does not look clean when it isn't.

Checks that need a login or submit a form are optional and off by default. Please open an issue before writing one.

## Send a pull request

- Keep it to one change, and say what you tested.
- For anything large, open an issue first so we can agree on the approach.
- Add a line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md) if users will notice the change.

New here? Look for [good first issues](https://github.com/Yashvardhan0505/webscout-agent/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

Only test sites you own or have written permission to test.
