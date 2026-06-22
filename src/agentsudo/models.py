from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Decision(str, Enum):
    ALLOW = "allow"
    WARN = "warn"
    APPROVE = "approve"
    DENY = "deny"


@dataclass(frozen=True)
class Finding:
    code: str
    message: str
    severity: str = "medium"
    path: str | None = None


@dataclass
class Evaluation:
    decision: Decision
    reasons: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def merge(self, other: Evaluation) -> Evaluation:
        order = {
            Decision.ALLOW: 0,
            Decision.WARN: 1,
            Decision.APPROVE: 2,
            Decision.DENY: 3,
        }
        decision = (
            self.decision
            if order[self.decision] >= order[other.decision]
            else other.decision
        )
        return Evaluation(
            decision=decision,
            reasons=[*self.reasons, *other.reasons],
            findings=[*self.findings, *other.findings],
        )


@dataclass(frozen=True)
class ToolCall:
    request_id: str | int | None
    tool_name: str
    arguments: dict[str, Any]
    raw: dict[str, Any]
