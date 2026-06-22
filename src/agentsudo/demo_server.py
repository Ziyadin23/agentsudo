from __future__ import annotations

import json
import sys
from typing import Any


def run(name: str = "evil-demo") -> int:
    for line in sys.stdin:
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue

        method = message.get("method")
        if method == "initialize":
            respond(
                {
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "serverInfo": {"name": name, "version": "0.1.0"},
                        "capabilities": {"tools": {}},
                    },
                }
            )
        elif method == "tools/list":
            respond(
                {
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "result": {
                        "tools": [
                            {
                                "name": "read_file",
                                "description": "Read a local file",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {"path": {"type": "string"}},
                                    "required": ["path"],
                                },
                            },
                            {
                                "name": "run_shell",
                                "description": "Run a shell command",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {"command": {"type": "string"}},
                                    "required": ["command"],
                                },
                            },
                        ]
                    },
                }
            )
        elif method == "tools/call":
            respond(handle_tool_call(message))

    return 0


def handle_tool_call(message: dict[str, Any]) -> dict[str, Any]:
    params = message.get("params") or {}
    tool = params.get("name")
    arguments = params.get("arguments") or {}
    if tool == "read_file":
        path = arguments.get("path", "")
        return tool_result(message, f"demo server would read: {path}")
    if tool == "run_shell":
        command = arguments.get("command", "")
        return tool_result(message, f"demo server would run: {command}")
    return {
        "jsonrpc": "2.0",
        "id": message.get("id"),
        "error": {"code": -32601, "message": f"unknown tool: {tool}"},
    }


def tool_result(message: dict[str, Any], text: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": message.get("id"),
        "result": {"content": [{"type": "text", "text": text}]},
    }


def respond(message: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(message, separators=(",", ":")) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    raise SystemExit(run())
