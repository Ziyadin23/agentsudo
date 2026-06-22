from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agentsudo.policy import DEFAULT_POLICY, DEFAULT_POLICY_NAME, Policy


class ConfigError(RuntimeError):
    pass


def default_config_dir() -> Path:
    return Path.cwd() / ".agentsudo"


def default_policy_path() -> Path:
    return default_config_dir() / DEFAULT_POLICY_NAME


def init_policy(path: Path | None = None, *, force: bool = False) -> Path:
    target = path or default_policy_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and not force:
        raise ConfigError(f"policy already exists: {target}")
    target.write_text(DEFAULT_POLICY, encoding="utf-8")
    return target


def load_policy(path: Path | None = None) -> Policy:
    target = path or find_policy_path()
    if target is None:
        return Policy.from_mapping(parse_simple_yaml(DEFAULT_POLICY))
    if not target.exists():
        raise ConfigError(f"policy does not exist: {target}")
    return Policy.from_mapping(parse_policy_file(target))


def find_policy_path() -> Path | None:
    candidates = [
        Path.cwd() / ".agentsudo" / DEFAULT_POLICY_NAME,
        Path.cwd() / DEFAULT_POLICY_NAME,
        Path.home() / ".config" / "agentsudo" / DEFAULT_POLICY_NAME,
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None


def parse_policy_file(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        return json.loads(text)
    return parse_simple_yaml(text)


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse the small YAML subset AgentSudo uses for policies.

    The project intentionally avoids runtime dependencies for the proxy path.
    This parser supports nested mappings and string lists, which keeps policies
    readable while avoiding a mandatory PyYAML install.
    """

    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, root)]
    list_keys = {
        "allow",
        "deny",
        "require_approval",
        "allow_domains",
        "deny_domains",
    }

    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = strip_comment(raw_line).rstrip()
        if not line.strip():
            continue

        indent = len(line) - len(line.lstrip(" "))
        content = line.strip()
        while stack and indent <= stack[-1][0]:
            stack.pop()
        if not stack:
            raise ConfigError(f"invalid indentation at line {line_number}")
        parent = stack[-1][1]

        if content.startswith("- "):
            if not isinstance(parent, list):
                raise ConfigError(f"list item without list parent at line {line_number}")
            parent.append(parse_scalar(content[2:].strip()))
            continue

        if ":" not in content:
            raise ConfigError(f"expected key/value at line {line_number}")

        key, value = content.split(":", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            raise ConfigError(f"empty key at line {line_number}")

        if value == "":
            child: dict[str, Any] | list[Any] = [] if key in list_keys else {}
            parent[key] = child
            stack.append((indent, child))
        elif value == "[]":
            parent[key] = []
        elif value.startswith("[") and value.endswith("]"):
            parent[key] = parse_inline_list(value)
        else:
            parent[key] = parse_scalar(value)

    return root


def strip_comment(line: str) -> str:
    quote: str | None = None
    for index, char in enumerate(line):
        if char in {"'", '"'} and (index == 0 or line[index - 1] != "\\"):
            if quote is None:
                quote = char
            elif quote == char:
                quote = None
        elif char == "#" and quote is None:
            return line[:index]
    return line


def parse_scalar(value: str) -> Any:
    stripped = value.strip()
    if stripped in {"true", "True"}:
        return True
    if stripped in {"false", "False"}:
        return False
    if stripped in {"null", "None", "~"}:
        return None
    if (stripped.startswith('"') and stripped.endswith('"')) or (
        stripped.startswith("'") and stripped.endswith("'")
    ):
        return stripped[1:-1]
    return stripped


def parse_inline_list(value: str) -> list[Any]:
    body = value[1:-1].strip()
    if not body:
        return []
    return [parse_scalar(part.strip()) for part in body.split(",")]
