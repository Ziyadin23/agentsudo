from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from agentsudo.models import Evaluation, ToolCall
from agentsudo.scanner import redact_json


class AuditLog:
    def __init__(self, path: Path | None, *, redact: bool = True) -> None:
        self.path = path
        self.redact = redact
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        event: str,
        *,
        call: ToolCall | None = None,
        evaluation: Evaluation | None = None,
        payload: dict[str, Any] | None = None,
    ) -> None:
        if self.path is None:
            return

        data: dict[str, Any] = {
            "ts": round(time.time(), 3),
            "event": event,
        }
        if call is not None:
            data["tool"] = call.tool_name
            data["request_id"] = call.request_id
            data["arguments"] = redact_json(call.arguments) if self.redact else call.arguments
        if evaluation is not None:
            data["decision"] = evaluation.decision.value
            data["reasons"] = evaluation.reasons
            data["findings"] = [finding.__dict__ for finding in evaluation.findings]
        if payload:
            data.update(redact_json(payload) if self.redact else payload)

        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(data, ensure_ascii=False, sort_keys=True) + "\n")
