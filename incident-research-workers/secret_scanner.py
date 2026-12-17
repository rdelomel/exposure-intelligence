"""Transient secret-pattern detection with redacted-only output.

This module deliberately has no network, filesystem, logging, or persistence
code. Callers must keep input in memory and discard it immediately after use.
Only detector category and 1-based line number are returned.
"""
from __future__ import annotations

import re

MAX_INPUT_BYTES = 1_000_000
MAX_FINDINGS = 100
MAX_LINE_CHARS = 16_384

_PATTERNS = (
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("stripe_live_secret", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("private_key_material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("credential_assignment", re.compile(
        r"\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\b"
        r"\s*[:=]\s*[\"']?([A-Za-z0-9_./+=-]{8,})",
        re.IGNORECASE,
    )),
)

_PLACEHOLDERS = {
    "changeme", "change_me", "example", "placeholder", "your_api_key",
    "your-secret", "redacted", "xxxxxxxx", "password123",
}


def scan_text(text: str) -> list[dict[str, int | str]]:
    """Return redacted detections only; never return matched text or snippets."""
    if not isinstance(text, str):
        raise TypeError("scan_input_must_be_text")
    if len(text.encode("utf-8")) > MAX_INPUT_BYTES:
        raise ValueError("scan_input_too_large")

    findings: list[dict[str, int | str]] = []
    seen: set[tuple[str, int]] = set()
    for line_number, line in enumerate(text.splitlines(), start=1):
        if len(line) > MAX_LINE_CHARS:
            continue
        for category, pattern in _PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            if category == "credential_assignment":
                candidate = match.group(1).strip().casefold()
                if candidate in _PLACEHOLDERS:
                    continue
            key = (category, line_number)
            if key in seen:
                continue
            seen.add(key)
            findings.append({"category": category, "line_number": line_number})
            if len(findings) >= MAX_FINDINGS:
                return findings
    return findings
