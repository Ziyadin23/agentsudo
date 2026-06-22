# Policy Reference

AgentSudo policies are small YAML or JSON files. The default location is
`.agentsudo/agentsudo.yaml`.

## Modes

- `observe`: log and warn, but do not block.
- `warn`: block explicit denies and secret findings, warn on suspicious activity.
- `block`: treat warnings as denials.

## Sections

### `secrets`

- `scan_arguments`: scan tool arguments for secret-like values.
- `redact_audit_log`: redact secret-like values before writing the audit log.
- `block_on_detect`: deny calls that contain secret-like values.

### `files`

- `deny`: glob patterns that are always blocked.
- `require_approval`: glob patterns that require a one-time terminal approval.
- `allow`: optional allowlist. Calls outside this list produce a warning, or a
  denial in `block` mode.

### `shell`

Shell rules match command strings with shell-style globs.

### `network`

- `deny_domains`: domain globs that are always blocked.
- `allow_domains`: optional allowlist for outbound domains.

### `tools`

Tool rules match MCP tool names with shell-style globs.

## Matching Notes

AgentSudo inspects common argument keys such as `path`, `file`, `command`,
`url`, `endpoint`, and `domain`. It is intentionally conservative: when a tool
uses unusual argument names, add a `tools.require_approval` rule for that tool.
