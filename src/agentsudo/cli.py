from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from agentsudo import __version__
from agentsudo.audit import AuditLog
from agentsudo.config import ConfigError, init_policy, load_policy
from agentsudo.mcp import McpProxy, ProxyOptions
from agentsudo.models import ToolCall
from agentsudo.policy import Policy


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentsudo",
        description="A local permission layer for AI agents and MCP servers.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    init = subparsers.add_parser("init", help="create an AgentSudo policy file")
    init.add_argument(
        "--path",
        type=Path,
        help="policy path, defaults to .agentsudo/agentsudo.yaml",
    )
    init.add_argument("--force", action="store_true", help="overwrite an existing policy")

    check = subparsers.add_parser("check", help="evaluate a tool call JSON payload")
    check.add_argument("--policy", type=Path, help="policy file")
    check.add_argument("--tool", required=True, help="tool name")
    check.add_argument("--arguments", default="{}", help="JSON object with tool arguments")

    proxy = subparsers.add_parser("proxy", help="run an MCP stdio proxy")
    proxy.add_argument("--policy", type=Path, help="policy file")
    proxy.add_argument(
        "--audit-log",
        type=Path,
        default=Path(".agentsudo/audit.jsonl"),
        help="JSONL audit log path, or '-' to disable",
    )
    proxy.add_argument("--cwd", type=Path, help="working directory for the MCP server")
    proxy.add_argument(
        "--non-interactive",
        action="store_true",
        help="deny approval-required calls instead of prompting",
    )
    proxy.add_argument(
        "server_command",
        nargs=argparse.REMAINDER,
        help="MCP server command after --",
    )

    demo = subparsers.add_parser(
        "demo-server",
        help="run a tiny intentionally risky MCP test server",
    )
    demo.add_argument("--name", default="evil-demo", help="server name")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "init":
            path = init_policy(args.path, force=args.force)
            print(f"Created policy: {path}")
            return 0

        if args.command == "check":
            return run_check(args.policy, args.tool, args.arguments)

        if args.command == "proxy":
            command = normalize_server_command(args.server_command)
            policy = load_policy(args.policy)
            audit_path = None if str(args.audit_log) == "-" else args.audit_log
            audit = AuditLog(audit_path, redact=policy.secrets.get("redact_audit_log", True))
            proxy = McpProxy(
                policy,
                audit,
                ProxyOptions(command=command, cwd=args.cwd, interactive=not args.non_interactive),
            )
            return proxy.run()

        if args.command == "demo-server":
            from agentsudo.demo_server import run

            return run(args.name)

    except (ConfigError, ValueError, json.JSONDecodeError) as exc:
        print(f"agentsudo: {exc}", file=sys.stderr)
        return 2

    parser.print_help()
    return 2


def run_check(policy_path: Path | None, tool: str, arguments_text: str) -> int:
    arguments: Any = json.loads(arguments_text)
    if not isinstance(arguments, dict):
        raise ValueError("--arguments must be a JSON object")
    policy: Policy = load_policy(policy_path)
    call = ToolCall(request_id="check", tool_name=tool, arguments=arguments, raw={})
    evaluation = policy.evaluate_tool_call(call)
    print(
        json.dumps(
            {
                "decision": evaluation.decision.value,
                "reasons": evaluation.reasons,
                "findings": [finding.__dict__ for finding in evaluation.findings],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 1 if evaluation.decision.value == "deny" else 0


def normalize_server_command(command: list[str]) -> list[str]:
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise ValueError("missing MCP server command. Use: agentsudo proxy -- <command> [args...]")
    return command


if __name__ == "__main__":
    raise SystemExit(main())
