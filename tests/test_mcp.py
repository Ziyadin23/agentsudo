from __future__ import annotations

import io
import json

from agentsudo.mcp import extract_tool_call, rejection_response
from agentsudo.models import Decision, Evaluation, Finding


def test_extracts_mcp_tool_call() -> None:
    message = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": ".env"}},
    }

    call = extract_tool_call(message)

    assert call is not None
    assert call.request_id == 7
    assert call.tool_name == "read_file"
    assert call.arguments == {"path": ".env"}


def test_rejection_response_is_json_rpc_error() -> None:
    message = {"jsonrpc": "2.0", "id": 7}
    evaluation = Evaluation(
        Decision.DENY,
        ["file path matches deny rule: .env"],
        [Finding("secret_path", "secret file path", "high", "path")],
    )

    response = rejection_response(message, evaluation)

    assert response["id"] == 7
    assert response["error"]["code"] == -32080
    assert response["error"]["data"]["findings"][0]["path"] == "path"


def test_rejection_response_can_be_serialized_as_line() -> None:
    response = rejection_response({"id": "abc"}, Evaluation(Decision.DENY, ["blocked"], []))
    stream = io.StringIO()

    stream.write(json.dumps(response, separators=(",", ":")) + "\n")

    assert stream.getvalue().endswith("\n")
