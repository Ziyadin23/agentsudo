from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any

from agentsudo.models import Finding

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "AWS access key-like value",
    ),
    (
        "github_token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,255}\b"),
        "GitHub token-like value",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,255}\b"),
        "Slack token-like value",
    ),
    (
        "openai_key",
        re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
        "OpenAI API key-like value",
    ),
    (
        "private_key",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        "private key block",
    ),
    (
        "generic_assignment",
        re.compile(
            r"(?i)\b(api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{8,}"
        ),
        "secret-looking assignment",
    ),
)


def flatten_values(value: Any) -> Iterable[tuple[str, str]]:
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = str(key)
            for nested_path, text in flatten_values(child):
                yield f"{child_path}.{nested_path}" if nested_path else child_path, text
    elif isinstance(value, list):
        for index, child in enumerate(value):
            for nested_path, text in flatten_values(child):
                yield f"{index}.{nested_path}" if nested_path else str(index), text
    elif value is not None:
        yield "", str(value)


def scan_text(text: str, *, path: str | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for code, pattern, message in SECRET_PATTERNS:
        if pattern.search(text):
            findings.append(
                Finding(
                    code=code,
                    message=f"Detected {message}",
                    severity="high",
                    path=path,
                )
            )
    return findings


def scan_json(value: Any) -> list[Finding]:
    findings: list[Finding] = []
    for path, text in flatten_values(value):
        findings.extend(scan_text(text, path=path or None))
    return findings


def redact_text(text: str) -> str:
    redacted = text
    for _, pattern, _ in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    return redacted


def redact_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: redact_json(child) for key, child in value.items()}
    if isinstance(value, list):
        return [redact_json(child) for child in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def dumps_redacted(value: Any) -> str:
    return json.dumps(redact_json(value), ensure_ascii=False, sort_keys=True)
