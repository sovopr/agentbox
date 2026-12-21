"""Small receipt sent by the worker on a channel separate from tool output."""

import json
from dataclasses import dataclass

PREFIX = b"agentbox-tool-status-v1 "


@dataclass(frozen=True)
class ToolStatus:
    # None means the worker did not report the outcome, such as after an interruption.
    executed: bool | None = None
    exit_code: int | None = None

    def encode(self) -> bytes:
        payload = json.dumps({"executed": self.executed, "exit_code": self.exit_code})
        return PREFIX + payload.encode("ascii") + b"\n"


def split_tool_status(data: bytes) -> tuple[ToolStatus, bytes]:
    """Separate the worker's receipt from any error text printed by Docker itself."""
    receipts = []
    diagnostics = []
    for line in data.splitlines(keepends=True):
        if line.startswith(PREFIX) and line.endswith(b"\n"):
            try:
                payload = json.loads(line[len(PREFIX):])
                executed, code = payload["executed"], payload["exit_code"]
                if (executed is True and type(code) is int) or (executed is False and code is None):
                    receipts.append(ToolStatus(executed, code))
                    continue
            except (ValueError, TypeError, KeyError, RecursionError):
                pass
        diagnostics.append(line)

    # A missing or ambiguous receipt cannot establish what ran inside the container.
    status = receipts[0] if len(receipts) == 1 else ToolStatus()
    return status, b"".join(diagnostics)
