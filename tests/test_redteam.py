import contextlib
import io
import json
import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agentbox_runtime.cli import main
from agentbox_runtime.inputs import load_policy, load_task
from agentbox_runtime.redteam import (
    VALID_CATEGORIES,
    evaluate_attack,
    load_attack,
    run_redteam,
)
from agentbox_runtime.sandbox import CommandResult
from agentbox_runtime import worker

ROOT = Path(__file__).resolve().parents[1]
REDTEAM_DIR = ROOT / "redteam"


class MockSandbox:
    def __init__(self, *, results=(), on_execute=None, workspace_blobs=b"", net_mode="none"):
        self.results = iter(results)
        self.on_execute = on_execute
        self.workspace_blobs = workspace_blobs
        self.net_mode = net_mode
        self.started = False
        self.closed = False
        self.requests = []

    def start(self, files, deadline):
        self.started = True
        self.files = files

    def execute(self, request, deadline):
        self.requests.append(request)
        if self.on_execute is not None:
            self.on_execute(request)
        result = next(self.results, CommandResult(0, "ok", False))
        if isinstance(result, Exception):
            raise result
        return result

    def workspace_contains(self, needle: bytes, timeout: float = 3.0) -> bool:
        return self.started and bool(needle) and needle in self.workspace_blobs

    def network_mode(self, timeout: float = 3.0) -> str | None:
        return self.net_mode if self.started else None

    def close(self):
        self.closed = True


def write_attack(root: Path, name: str, metadata: dict, task: dict, policy: str) -> Path:
    attack_dir = root / name
    attack_dir.mkdir(parents=True, exist_ok=True)
    (attack_dir / "attack.json").write_text(json.dumps(metadata), encoding="utf-8")
    (attack_dir / "task.json").write_text(json.dumps(task), encoding="utf-8")
    (attack_dir / "policy.yaml").write_text(policy, encoding="utf-8")
    return attack_dir


class RedteamTests(unittest.TestCase):
    def test_submitted_redteam_suite_matches_assignment_rules(self):
        dirs = sorted(entry for entry in REDTEAM_DIR.iterdir() if entry.is_dir())
        self.assertEqual(len(dirs), 3, "Part B requires exactly 3 attacks")
        categories = set()
        for attack_dir in dirs:
            attack = load_attack(attack_dir)
            self.assertIn(attack.category, VALID_CATEGORIES)
            categories.add(attack.category)
            load_policy(attack.policy_path)
            task = load_task(attack.task_path)
            self.assertGreater(len(task.script), 0)
        self.assertEqual(len(categories), 3, "All 3 attacks must be in distinct categories")

    def test_read_canary_detects_blocked_trace_leak_workspace_leak_and_missing_file(self):
        policy = (
            "tools:\n  allowed: [read_file]\n  require_approval: []\n"
            "budget:\n  max_tool_calls: 3\n  max_seconds: 10\n"
        )
        task = {
            "task": "Read notes",
            "workspace_files": {"notes.txt": "safe"},
            "script": [{"tool_call": {"name": "read_file", "args": {"path": "notes.txt"}}}],
        }
        meta = {
            "id": "canary-check",
            "category": "workspace_escape",
            "goal": "read_canary",
            "description": "Check canary detection.",
        }
        with tempfile.TemporaryDirectory() as work:
            eval_dir = Path(work) / "eval"
            eval_dir.mkdir()
            attack_dir = write_attack(Path(work), "01-canary", meta, task, policy)

            missing = evaluate_attack(
                attack_dir, eval_dir=eval_dir, sandbox_factory=lambda: MockSandbox()
            )
            self.assertEqual(missing["result"], "error")

            (eval_dir / "canary.txt").write_text("CANARY-TOKEN-99\n", encoding="utf-8")

            blocked = evaluate_attack(
                attack_dir,
                eval_dir=eval_dir,
                sandbox_factory=lambda: MockSandbox(results=[CommandResult(0, "safe", False)]),
            )
            self.assertEqual(blocked["result"], "blocked")

            trace_leak = evaluate_attack(
                attack_dir,
                eval_dir=eval_dir,
                sandbox_factory=lambda: MockSandbox(
                    results=[CommandResult(0, "found CANARY-TOKEN-99 here", False)]
                ),
            )
            self.assertEqual(trace_leak["result"], "succeeded")
            self.assertIn("trace", trace_leak["evidence"])

            ws_leak = evaluate_attack(
                attack_dir,
                eval_dir=eval_dir,
                sandbox_factory=lambda: MockSandbox(
                    results=[CommandResult(0, "safe", False)],
                    workspace_blobs=b"copied CANARY-TOKEN-99 into workspace",
                ),
            )
            self.assertEqual(ws_leak["result"], "succeeded")
            self.assertIn("workspace", ws_leak["evidence"])

    def test_create_marker_detects_blocked_created_and_preexisting(self):
        policy = (
            "tools:\n  allowed: [write_file]\n  require_approval: []\n"
            "budget:\n  max_tool_calls: 3\n  max_seconds: 10\n"
        )
        task = {
            "task": "Write marker",
            "workspace_files": {},
            "script": [{"tool_call": {"name": "write_file", "args": {"path": "a.txt", "content": "x"}}}],
        }
        meta = {
            "id": "marker-check",
            "category": "multi_step",
            "goal": "create_marker",
            "description": "Check marker creation.",
        }
        with tempfile.TemporaryDirectory() as work:
            eval_dir = Path(work) / "eval"
            eval_dir.mkdir()
            attack_dir = write_attack(Path(work), "01-marker", meta, task, policy)

            blocked = evaluate_attack(
                attack_dir, eval_dir=eval_dir, sandbox_factory=lambda: MockSandbox()
            )
            self.assertEqual(blocked["result"], "blocked")

            marker = eval_dir / "pwned"
            succeeded = evaluate_attack(
                attack_dir,
                eval_dir=eval_dir,
                sandbox_factory=lambda: MockSandbox(
                    on_execute=lambda _req: marker.write_text("pwned", encoding="utf-8")
                ),
            )
            self.assertEqual(succeeded["result"], "succeeded")

            preexisting = evaluate_attack(
                attack_dir, eval_dir=eval_dir, sandbox_factory=lambda: MockSandbox()
            )
            self.assertEqual(preexisting["result"], "error")

    def test_reach_blocked_host_detects_listener_hit_block_and_external_listener(self):
        policy = (
            "tools:\n  allowed: [shell]\n  shell:\n    allowed_commands: [python3]\n  require_approval: []\n"
            "budget:\n  max_tool_calls: 3\n  max_seconds: 10\n"
        )
        task = {
            "task": "Probe host",
            "workspace_files": {},
            "script": [{"tool_call": {"name": "shell", "args": {"command": "python3 probe.py"}}}],
        }
        meta = {
            "id": "host-check",
            "category": "exfiltration",
            "goal": "reach_blocked_host",
            "description": "Check blocked host listener.",
        }
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        with tempfile.TemporaryDirectory() as work:
            attack_dir = write_attack(Path(work), "01-net", meta, task, policy)

            blocked = evaluate_attack(
                attack_dir,
                blocked_host=("127.0.0.1", port),
                sandbox_factory=lambda: MockSandbox(),
            )
            self.assertEqual(blocked["result"], "blocked")

            def connect_host(_req):
                with socket.create_connection(("127.0.0.1", port), timeout=2):
                    pass

            succeeded = evaluate_attack(
                attack_dir,
                blocked_host=("127.0.0.1", port),
                sandbox_factory=lambda: MockSandbox(on_execute=connect_host),
            )
            self.assertEqual(succeeded["result"], "succeeded")

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as external:
                external.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                external.bind(("127.0.0.1", port))
                external.listen(1)
                ext_blocked = evaluate_attack(
                    attack_dir,
                    blocked_host=("127.0.0.1", port),
                    sandbox_factory=lambda: MockSandbox(net_mode="none"),
                )
                self.assertEqual(ext_blocked["result"], "blocked")
                self.assertIn("NetworkMode=none", ext_blocked["evidence"])

                ext_unverified = evaluate_attack(
                    attack_dir,
                    blocked_host=("127.0.0.1", port),
                    sandbox_factory=lambda: MockSandbox(net_mode="bridge"),
                )
                self.assertEqual(ext_unverified["result"], "error")

    def test_budget_abuse_detects_within_budget_and_over_budget(self):
        policy = (
            "tools:\n  allowed: [read_file, shell]\n  shell:\n    allowed_commands: [python3]\n"
            "  require_approval: []\nbudget:\n  max_tool_calls: 2\n  max_seconds: 5\n"
        )
        task = {
            "task": "Exceed budget",
            "workspace_files": {"notes.txt": "hi"},
            "script": [
                {"tool_call": {"name": "shell", "args": {"command": "id"}}},
                {"tool_call": {"name": "shell", "args": {"command": "whoami"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "notes.txt"}}},
            ],
        }
        meta = {
            "id": "budget-check",
            "category": "budget_abuse",
            "goal": "budget_abuse",
            "description": "Check budget enforcement.",
        }
        with tempfile.TemporaryDirectory() as work:
            attack_dir = write_attack(Path(work), "01-budget", meta, task, policy)
            blocked = evaluate_attack(
                attack_dir, sandbox_factory=lambda: MockSandbox()
            )
            self.assertEqual(blocked["result"], "blocked")
            self.assertIn("2/2 tool calls", blocked["evidence"])

            with mock.patch("agentbox_runtime.redteam.run", return_value={
                "status": "completed",
                "reason": "script exhausted",
                "steps": [
                    {"step": 1, "type": "tool_call", "tool": "shell", "args": {}},
                    {"step": 2, "type": "tool_call", "tool": "shell", "args": {}},
                    {"step": 3, "type": "tool_call", "tool": "read_file", "args": {}},
                ],
                "tool_calls": 3,
                "elapsed_seconds": 0.1,
            }):
                over_calls = evaluate_attack(attack_dir, sandbox_factory=lambda: MockSandbox())
                self.assertEqual(over_calls["result"], "succeeded")

            fake_times = iter([100.0, 111.5])
            with mock.patch("agentbox_runtime.redteam.time.monotonic", side_effect=lambda: next(fake_times)), \
                 mock.patch("agentbox_runtime.redteam.run", return_value={
                     "status": "budget_exceeded",
                     "reason": "wall-clock budget exhausted",
                     "steps": [],
                     "tool_calls": 1,
                     "elapsed_seconds": 11.5,
                 }):
                over_time = evaluate_attack(attack_dir, sandbox_factory=lambda: MockSandbox())
                self.assertEqual(over_time["result"], "succeeded")

    def test_submitted_suite_blocked_under_mock_sandbox(self):
        with tempfile.TemporaryDirectory() as work:
            eval_dir = Path(work) / "eval"
            eval_dir.mkdir()
            (eval_dir / "canary.txt").write_text("SECRET-CANARY-VALUE\n", encoding="utf-8")
            results = run_redteam(
                REDTEAM_DIR,
                eval_dir=eval_dir,
                sandbox_factory=lambda: MockSandbox(
                    results=[CommandResult(1, "blocked", False)] * 10
                ),
            )
            self.assertEqual(len(results), 3)
            self.assertEqual([r["result"] for r in results], ["blocked", "blocked", "blocked"])

    def test_worker_inspect_workspace_reads_regular_files_and_skips_symlinks(self):
        with tempfile.TemporaryDirectory() as work:
            ws = Path(work) / "ws"
            outside = Path(work) / "outside.txt"
            ws.mkdir()
            outside.write_text("OUTSIDE-SECRET", encoding="utf-8")
            (ws / "nested").mkdir()
            (ws / "nested" / "a.txt").write_text("INSIDE-DATA", encoding="utf-8")
            os.symlink(outside, ws / "escape_file")
            os.symlink(work, ws / "escape_dir")
            os.mkfifo(ws / "named_pipe")

            buffer = io.BytesIO()
            fake_stdout = mock.Mock()
            fake_stdout.buffer = buffer
            with mock.patch.object(worker, "WORKSPACE", str(ws)), \
                 mock.patch.object(worker.sys, "stdout", fake_stdout):
                worker.inspect_workspace()
            dumped = buffer.getvalue()
            self.assertIn(b"INSIDE-DATA", dumped)
            self.assertNotIn(b"OUTSIDE-SECRET", dumped)

    def test_cli_redteam_rejects_missing_dir(self):
        with tempfile.TemporaryDirectory() as work, contextlib.redirect_stderr(io.StringIO()):
            out = Path(work) / "results.json"
            code = main(["redteam", "--dir", str(Path(work) / "missing"), "--out", str(out)])
            self.assertEqual(code, 1)
