"""Active path-traversal / local-file-inclusion check: put a path to a known
system file into each input and see if that file's contents come back.

Read-only and safe: every probe is a GET that asks the page to read a file the
server already has (never writing, deleting or changing anything). A file whose
name the safety filter blocks, such as /etc/passwd, is never requested; the
proof files below are harmless and just as conclusive. A hit carries the URL and
the snippet that proves it, so it is evidence, not a guess.
"""
from __future__ import annotations

import re

from .findings import Finding
from .xss import _build, _snippet, _targets

# Known-safe files to read as proof. /etc/passwd is deliberately absent: its name
# trips the safety filter, and these prove the same bug.
_FILES = ("proc/version", "etc/os-release", "windows/win.ini")
# depth 0 is an absolute path; the rest climb out of the web folder. "....//"
# survives a filter that strips "../" once.
_PAYLOADS = tuple(
    prefix + f
    for f in _FILES
    for prefix in ("/", "../" * 8, "....//" * 8)
)
# text that only those files contain, so a plain page never matches by accident
_MARKER = re.compile(
    r"Linux version \d|PRETTY_NAME=|root:x:0:0|\[extensions\]|\[fonts\]|16-bit app",
)


def path_traversal_check(client, pages, *, max_requests: int = 40) -> list[Finding]:
    """Probe each GET input across the mapped pages; report inputs that read back
    a system file. Only content the probe newly reveals counts, so a page that
    already mentions one of these markers is not a false alarm."""
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    sent = 0
    for page_url, response in pages:
        for where, action, fields, param in _targets(page_url, response.text):
            if sent >= max_requests:
                return findings
            key = (action, param)
            if key in seen:
                continue
            seen.add(key)
            try:
                base = client.get(_build(action, fields)).text
                sent += 1
            except Exception:  # off-scope/risky/unreachable: skip this input
                continue
            if _MARKER.search(base):  # the page says this on its own; no signal here
                continue
            for payload in _PAYLOADS:
                if sent >= max_requests:
                    return findings
                url = _build(action, {**fields, param: payload})
                if client.is_risky(url):
                    continue
                try:
                    body = client.get(url).text
                    sent += 1
                except Exception:
                    continue
                hit = _MARKER.search(body)
                if hit:
                    findings.append(Finding(
                        "traversal", "high", "Path traversal / file inclusion", url,
                        f"The {where} is used to build a file path with no limit, so a crafted "
                        "value reads files outside the web folder (or runs them, if included).",
                        evidence=_snippet(body, hit.group(0)),
                    ))
                    break
    return findings
