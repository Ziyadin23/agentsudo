from __future__ import annotations

from agentsudo.scanner import redact_json, scan_json


def test_detects_and_redacts_secret_like_values() -> None:
    value = {"env": "OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz123456"}

    findings = scan_json(value)
    redacted = redact_json(value)

    assert findings
    assert findings[0].code in {"openai_key", "generic_assignment"}
    assert redacted["env"] != value["env"]
