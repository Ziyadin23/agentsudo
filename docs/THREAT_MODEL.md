# Threat Model

AgentSudo is designed for local developers who run AI agents and MCP servers
against source code, files, terminals, APIs, and databases.

## In Scope

- Accidental access to secret files such as `.env`, SSH keys, and cloud config.
- Prompt-injection attempts that convince an agent to call an MCP tool with
  risky arguments.
- Risky shell commands that should require human approval.
- Secret-like values sent through tool arguments or written to logs.
- Local auditability of what an agent tried to do.

## Out of Scope

- Kernel-level sandboxing.
- Malware already running as the current user.
- Network isolation for arbitrary child processes.
- Perfect secret detection.
- Protection against a malicious MCP server that does harmful work after an
  allowed request reaches it.

## Security Posture

AgentSudo is a permission and audit layer, not a complete sandbox. Use it with
least-privilege MCP servers, read-only credentials, and separate development
accounts when working with sensitive systems.
