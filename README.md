# AgentSudo

**A local permission layer for AI agents and MCP servers.**

AgentSudo sits between an AI client and an MCP server. It evaluates every
`tools/call` request before the server receives it, then allows, warns, asks for
approval, or blocks the call.

```text
Claude / Cursor / VS Code / Codex / other MCP client
        |
        v
AgentSudo policy proxy
        |
        v
MCP server, shell tools, files, APIs, databases
```

## Why This Exists

AI agents are getting access to files, shells, APIs, and databases. That is
useful, but it creates a simple problem: agent tools need permissions you can
read, review, and enforce locally.

AgentSudo gives you:

- file path deny rules for `.env`, SSH keys, cloud config, and other secrets
- approval prompts for risky shell commands
- domain allow/deny checks for tool arguments
- secret-like value detection and audit-log redaction
- JSONL audit logs
- a dependency-free runtime path
- a tiny malicious demo server for testing policies

## Install

From the repository:

```bash
python -m pip install -e .
```

From PyPI, once published:

```bash
python -m pip install agentsudo
```

## Quick Start

Create a policy:

```bash
agentsudo init
```

Check a tool call:

```bash
agentsudo check --tool read_file --arguments '{"path":"./.env"}'
```

Expected result:

```json
{
  "decision": "deny",
  "findings": [],
  "reasons": [
    "file path matches deny rule: ./.env"
  ]
}
```

Run the demo MCP server through the proxy:

```bash
agentsudo proxy -- python -m agentsudo.demo_server
```

Then configure your MCP client to run the real server through AgentSudo:

```json
{
  "command": "agentsudo",
  "args": [
    "proxy",
    "--policy",
    ".agentsudo/agentsudo.yaml",
    "--",
    "your-mcp-server",
    "--your-server-flag"
  ]
}
```

See `examples/claude_desktop_config.json` and `examples/vscode_mcp.json`.

## Example Policy

```yaml
mode: warn

secrets:
  scan_arguments: true
  redact_audit_log: true
  block_on_detect: true

files:
  deny:
    - "**/.env"
    - "**/.ssh/**"
    - "**/.aws/**"
  require_approval:
    - "**/package-lock.json"
    - "**/Cargo.lock"
  allow:
    - "./**"

shell:
  require_approval:
    - "rm *"
    - "sudo *"
    - "curl *"
    - "git push *"

network:
  allow_domains:
    - "api.github.com"
```

Policy reference: `docs/POLICY.md`.

## How It Works

AgentSudo speaks MCP over stdio. MCP stdio messages are newline-delimited
JSON-RPC messages, so AgentSudo can sit transparently between the client and
server:

- client-to-server messages are inspected
- `tools/call` requests are evaluated against policy
- denied requests get a JSON-RPC error response
- approval-required requests prompt in the terminal
- all decisions are written to `.agentsudo/audit.jsonl`
- server-to-client messages pass through unchanged

## Current Limitations

AgentSudo is not a kernel sandbox and does not isolate arbitrary child process
network access. It is a local permission and audit layer. Use it with
least-privilege MCP servers and development credentials.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

No-dependency smoke test:

```bash
PYTHONPATH=src python tests/run.py
```

## License

Apache-2.0
