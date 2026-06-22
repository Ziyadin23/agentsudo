from __future__ import annotations

import fnmatch
import os
import shlex
from dataclasses import dataclass, field
from typing import Any

from agentsudo.models import Decision, Evaluation, ToolCall
from agentsudo.scanner import scan_json

DEFAULT_POLICY_NAME = "agentsudo.yaml"


DEFAULT_POLICY = """# AgentSudo policy
# Modes:
#   observe - log only
#   warn    - warn on risky actions
#   block   - block risky actions unless explicitly allowed
mode: warn

secrets:
  scan_arguments: true
  redact_audit_log: true
  block_on_detect: true

files:
  deny:
    - "**/.env"
    - "**/.env.*"
    - "**/id_rsa"
    - "**/id_ed25519"
    - "**/.ssh/**"
    - "**/.aws/**"
    - "**/.config/gh/**"
  require_approval:
    - "**/package-lock.json"
    - "**/poetry.lock"
    - "**/Cargo.lock"
  allow:
    - "./**"

shell:
  deny:
    - "rm -rf /"
    - "curl * | sh"
    - "wget * | sh"
  require_approval:
    - "rm *"
    - "sudo *"
    - "curl *"
    - "wget *"
    - "git push *"
    - "npm publish *"
    - "python *"

network:
  deny_domains: []
  allow_domains: []

tools:
  deny: []
  require_approval: []
  allow: []
"""


@dataclass
class Policy:
    mode: str = "warn"
    secrets: dict[str, Any] = field(default_factory=dict)
    files: dict[str, list[str]] = field(default_factory=dict)
    shell: dict[str, list[str]] = field(default_factory=dict)
    network: dict[str, list[str]] = field(default_factory=dict)
    tools: dict[str, list[str]] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, data: dict[str, Any]) -> Policy:
        return cls(
            mode=str(data.get("mode", "warn")),
            secrets=as_dict(data.get("secrets")),
            files=as_list_dict(data.get("files")),
            shell=as_list_dict(data.get("shell")),
            network=as_list_dict(data.get("network")),
            tools=as_list_dict(data.get("tools")),
        )

    def evaluate_tool_call(self, call: ToolCall) -> Evaluation:
        evaluation = Evaluation(Decision.ALLOW)

        tool_eval = self._evaluate_named_rule("tool", call.tool_name, self.tools)
        evaluation = evaluation.merge(tool_eval)

        file_values = collect_file_values(call.arguments)
        for value in file_values:
            evaluation = evaluation.merge(self._evaluate_path(value))

        command_values = collect_command_values(call.arguments, call.tool_name)
        for value in command_values:
            evaluation = evaluation.merge(self._evaluate_shell(value))

        url_values = collect_url_values(call.arguments)
        for value in url_values:
            evaluation = evaluation.merge(self._evaluate_url(value))

        if self.secrets.get("scan_arguments", True):
            findings = scan_json(call.arguments)
            if findings:
                decision = (
                    Decision.DENY
                    if self.secrets.get("block_on_detect", True)
                    else Decision.WARN
                )
                evaluation = evaluation.merge(
                    Evaluation(
                        decision,
                        reasons=["secret-like value detected in tool arguments"],
                        findings=findings,
                    )
                )

        return self._apply_mode(evaluation)

    def _evaluate_named_rule(
        self,
        kind: str,
        value: str,
        rules: dict[str, list[str]],
    ) -> Evaluation:
        if matches_any(value, rules.get("deny", [])):
            return Evaluation(Decision.DENY, [f"{kind} matches deny rule: {value}"])
        if matches_any(value, rules.get("require_approval", [])):
            return Evaluation(Decision.APPROVE, [f"{kind} requires approval: {value}"])
        if rules.get("allow") and not matches_any(value, rules.get("allow", [])):
            return Evaluation(Decision.WARN, [f"{kind} is not in allow list: {value}"])
        return Evaluation(Decision.ALLOW)

    def _evaluate_path(self, raw_path: str) -> Evaluation:
        normalized = normalize_path(raw_path)
        rules = self.files
        if matches_any(normalized, rules.get("deny", [])) or matches_any(
            raw_path,
            rules.get("deny", []),
        ):
            return Evaluation(Decision.DENY, [f"file path matches deny rule: {raw_path}"])
        if matches_any(normalized, rules.get("require_approval", [])) or matches_any(
            raw_path, rules.get("require_approval", [])
        ):
            return Evaluation(Decision.APPROVE, [f"file path requires approval: {raw_path}"])
        if rules.get("allow") and not (
            matches_any(normalized, rules.get("allow", []))
            or matches_any(raw_path, rules.get("allow", []))
        ):
            return Evaluation(Decision.WARN, [f"file path is outside allow list: {raw_path}"])
        return Evaluation(Decision.ALLOW)

    def _evaluate_shell(self, command: str) -> Evaluation:
        if matches_any(command, self.shell.get("deny", [])):
            return Evaluation(Decision.DENY, [f"shell command matches deny rule: {command}"])
        if matches_any(command, self.shell.get("require_approval", [])):
            return Evaluation(Decision.APPROVE, [f"shell command requires approval: {command}"])
        return Evaluation(Decision.ALLOW)

    def _evaluate_url(self, value: str) -> Evaluation:
        host = extract_hostname(value)
        if not host:
            return Evaluation(Decision.ALLOW)
        if matches_any(host, self.network.get("deny_domains", [])):
            return Evaluation(Decision.DENY, [f"domain matches deny rule: {host}"])
        allow_domains = self.network.get("allow_domains", [])
        if allow_domains and not matches_any(host, allow_domains):
            return Evaluation(Decision.WARN, [f"domain is outside allow list: {host}"])
        return Evaluation(Decision.ALLOW)

    def _apply_mode(self, evaluation: Evaluation) -> Evaluation:
        if self.mode == "observe":
            if evaluation.decision != Decision.ALLOW:
                return Evaluation(
                    Decision.WARN,
                    [f"observe mode: would have {evaluation.decision.value}", *evaluation.reasons],
                    evaluation.findings,
                )
            return evaluation
        if self.mode == "block" and evaluation.decision == Decision.WARN:
            return Evaluation(Decision.DENY, evaluation.reasons, evaluation.findings)
        return evaluation


def as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def as_list_dict(value: Any) -> dict[str, list[str]]:
    if not isinstance(value, dict):
        return {}
    result: dict[str, list[str]] = {}
    for key, child in value.items():
        if isinstance(child, list):
            result[str(key)] = [str(item) for item in child]
        elif child is None:
            result[str(key)] = []
        else:
            result[str(key)] = [str(child)]
    return result


def matches_any(value: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(value, pattern) for pattern in patterns)


def normalize_path(value: str) -> str:
    expanded = os.path.expanduser(value).replace(os.sep, "/")
    if not expanded.startswith(("/", "./", "../")):
        expanded = f"./{expanded}"
    return expanded


def collect_file_values(arguments: dict[str, Any]) -> list[str]:
    keys = {"path", "file", "filename", "filepath", "dir", "directory", "root", "cwd"}
    values: list[str] = []

    def visit(value: Any, key: str | None = None) -> None:
        if isinstance(value, dict):
            for child_key, child in value.items():
                visit(child, str(child_key).lower())
        elif isinstance(value, list):
            for child in value:
                visit(child, key)
        elif key in keys and value is not None:
            values.append(str(value))

    visit(arguments)
    return values


def collect_command_values(arguments: dict[str, Any], tool_name: str) -> list[str]:
    keys = {"command", "cmd", "script", "shell"}
    values: list[str] = []

    def visit(value: Any, key: str | None = None) -> None:
        if isinstance(value, dict):
            for child_key, child in value.items():
                visit(child, str(child_key).lower())
        elif isinstance(value, list):
            if key in keys:
                values.append(" ".join(shlex.quote(str(item)) for item in value))
            else:
                for child in value:
                    visit(child, key)
        elif key in keys and value is not None:
            values.append(str(value))

    visit(arguments)
    if tool_name.lower() in {"shell", "bash", "run_command", "execute_command"} and not values:
        values.extend(str(value) for value in arguments.values() if isinstance(value, str))
    return values


def collect_url_values(arguments: dict[str, Any]) -> list[str]:
    keys = {"url", "uri", "endpoint", "host", "domain"}
    values: list[str] = []

    def visit(value: Any, key: str | None = None) -> None:
        if isinstance(value, dict):
            for child_key, child in value.items():
                visit(child, str(child_key).lower())
        elif isinstance(value, list):
            for child in value:
                visit(child, key)
        elif key in keys and value is not None:
            values.append(str(value))

    visit(arguments)
    return values


def extract_hostname(value: str) -> str | None:
    from urllib.parse import urlparse

    parsed = urlparse(value if "://" in value else f"//{value}")
    return parsed.hostname
