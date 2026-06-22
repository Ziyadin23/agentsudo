from __future__ import annotations

import sys

from agentsudo.models import Evaluation, ToolCall


class ApprovalPrompter:
    def __init__(self, *, interactive: bool = True) -> None:
        self.interactive = interactive

    def approve(self, call: ToolCall, evaluation: Evaluation) -> bool:
        if not self.interactive:
            return False

        print("", file=sys.stderr)
        print("AgentSudo approval required", file=sys.stderr)
        print(f"Tool: {call.tool_name}", file=sys.stderr)
        if evaluation.reasons:
            print("Reasons:", file=sys.stderr)
            for reason in evaluation.reasons:
                print(f"  - {reason}", file=sys.stderr)
        if evaluation.findings:
            print("Findings:", file=sys.stderr)
            for finding in evaluation.findings:
                location = f" at {finding.path}" if finding.path else ""
                print(f"  - {finding.severity}: {finding.message}{location}", file=sys.stderr)

        answer = input("Allow this tool call once? [y/N] ").strip().lower()
        return answer in {"y", "yes"}
