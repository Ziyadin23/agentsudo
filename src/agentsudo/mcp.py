from __future__ import annotations

import json
import subprocess
import sys
import threading
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from agentsudo.approvals import ApprovalPrompter
from agentsudo.audit import AuditLog
from agentsudo.models import Decision, Evaluation, ToolCall
from agentsudo.policy import Policy

JSONRPC_VERSION = "2.0"


@dataclass
class ProxyOptions:
    command: list[str]
    cwd: Path | None = None
    interactive: bool = True


class McpProxy:
    def __init__(
        self,
        policy: Policy,
        audit: AuditLog,
        options: ProxyOptions,
        *,
        prompter: ApprovalPrompter | None = None,
    ) -> None:
        self.policy = policy
        self.audit = audit
        self.options = options
        self.prompter = prompter or ApprovalPrompter(interactive=options.interactive)

    def run(self) -> int:
        if not self.options.command:
            raise ValueError("proxy command is required")

        process = subprocess.Popen(
            self.options.command,
            cwd=str(self.options.cwd) if self.options.cwd else None,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,
            text=True,
            bufsize=1,
        )
        if process.stdin is None or process.stdout is None:
            raise RuntimeError("failed to open child stdio pipes")

        server_to_client = threading.Thread(
            target=forward_stream,
            args=(process.stdout, sys.stdout),
            daemon=True,
        )
        server_to_client.start()

        try:
            self._client_to_server(sys.stdin, process.stdin)
        except KeyboardInterrupt:
            return 130
        finally:
            with suppress(OSError):
                process.stdin.close()

        server_to_client.join(timeout=1)
        return process.wait()

    def _client_to_server(self, source: TextIO, target: TextIO) -> None:
        for line in source:
            message = parse_json_line(line)
            if message is None:
                target.write(line)
                target.flush()
                continue

            call = extract_tool_call(message)
            if call is None:
                target.write(line)
                target.flush()
                continue

            evaluation = self.policy.evaluate_tool_call(call)
            self.audit.record("tool_call_evaluated", call=call, evaluation=evaluation)

            if evaluation.decision == Decision.DENY:
                self.audit.record("tool_call_denied", call=call, evaluation=evaluation)
                write_message(sys.stdout, rejection_response(message, evaluation))
                continue

            needs_approval = evaluation.decision == Decision.APPROVE
            if needs_approval and not self.prompter.approve(call, evaluation):
                denied = Evaluation(
                    Decision.DENY,
                    ["user did not approve tool call"],
                    evaluation.findings,
                )
                self.audit.record("tool_call_denied", call=call, evaluation=denied)
                write_message(sys.stdout, rejection_response(message, denied))
                continue

            target.write(line)
            target.flush()


def forward_stream(source: TextIO, target: TextIO) -> None:
    for line in source:
        target.write(line)
        target.flush()


def parse_json_line(line: str) -> dict[str, Any] | None:
    try:
        value = json.loads(line)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def write_message(target: TextIO, message: dict[str, Any]) -> None:
    target.write(json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n")
    target.flush()


def extract_tool_call(message: dict[str, Any]) -> ToolCall | None:
    if message.get("method") != "tools/call":
        return None
    params = message.get("params")
    if not isinstance(params, dict):
        return None
    tool_name = params.get("name")
    if not isinstance(tool_name, str):
        return None
    arguments = params.get("arguments") or {}
    if not isinstance(arguments, dict):
        arguments = {"value": arguments}
    return ToolCall(
        request_id=message.get("id"),
        tool_name=tool_name,
        arguments=arguments,
        raw=message,
    )


def rejection_response(message: dict[str, Any], evaluation: Evaluation) -> dict[str, Any]:
    request_id = message.get("id")
    reason = "; ".join(evaluation.reasons) or "blocked by AgentSudo policy"
    findings = [
        {
            "code": finding.code,
            "message": finding.message,
            "severity": finding.severity,
            "path": finding.path,
        }
        for finding in evaluation.findings
    ]
    return {
        "jsonrpc": message.get("jsonrpc", JSONRPC_VERSION),
        "id": request_id,
        "error": {
            "code": -32080,
            "message": "AgentSudo blocked this tool call",
            "data": {
                "reason": reason,
                "findings": findings,
            },
        },
    }
