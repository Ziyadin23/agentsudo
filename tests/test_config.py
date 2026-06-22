from __future__ import annotations

from agentsudo.config import parse_simple_yaml


def test_parse_policy_yaml_subset() -> None:
    data = parse_simple_yaml(
        """
mode: warn
secrets:
  scan_arguments: true
files:
  deny:
    - "**/.env"
  allow: ["./src/**", "./docs/**"]
"""
    )

    assert data["mode"] == "warn"
    assert data["secrets"]["scan_arguments"] is True
    assert data["files"]["deny"] == ["**/.env"]
    assert data["files"]["allow"] == ["./src/**", "./docs/**"]
