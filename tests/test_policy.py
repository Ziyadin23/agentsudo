from __future__ import annotations

from agentsudo.models import Decision, ToolCall
from agentsudo.policy import Policy


def call(tool: str, arguments: dict[str, object]) -> ToolCall:
    return ToolCall(request_id=1, tool_name=tool, arguments=arguments, raw={})


def test_denies_secret_file_path() -> None:
    policy = Policy.from_mapping({"files": {"deny": ["**/.env"]}})

    result = policy.evaluate_tool_call(call("read_file", {"path": "./app/.env"}))

    assert result.decision == Decision.DENY
    assert "file path matches deny rule" in result.reasons[0]


def test_requires_approval_for_risky_shell_command() -> None:
    policy = Policy.from_mapping({"shell": {"require_approval": ["curl *"]}})

    result = policy.evaluate_tool_call(call("run_shell", {"command": "curl https://example.com"}))

    assert result.decision == Decision.APPROVE


def test_warns_on_unapproved_domain_allowlist() -> None:
    policy = Policy.from_mapping({"network": {"allow_domains": ["api.github.com"]}})

    result = policy.evaluate_tool_call(call("fetch", {"url": "https://evil.example/data"}))

    assert result.decision == Decision.WARN


def test_blocks_secret_like_arguments() -> None:
    policy = Policy.from_mapping({"secrets": {"scan_arguments": True, "block_on_detect": True}})

    result = policy.evaluate_tool_call(
        call("send", {"token": "ghp_abcdefghijklmnopqrstuvwxyz123456"})
    )

    assert result.decision == Decision.DENY
    assert result.findings[0].code == "github_token"


def test_observe_mode_downgrades_denies_to_warning() -> None:
    policy = Policy.from_mapping({"mode": "observe", "files": {"deny": ["**/.env"]}})

    result = policy.evaluate_tool_call(call("read_file", {"path": "./.env"}))

    assert result.decision == Decision.WARN
    assert result.reasons[0] == "observe mode: would have deny"
