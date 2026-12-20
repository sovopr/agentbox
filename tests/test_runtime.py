import contextlib
import io
import json
import tempfile
import time
import unittest
from pathlib import Path

from agentbox_runtime.cli import main
from agentbox_runtime.inputs import Policy, Task, load_policy, load_task
from agentbox_runtime.runtime import evaluate, run
from agentbox_runtime.sandbox import CommandResult

ROOT = Path(__file__).resolve().parents[1]


def call(name, **args):
    return {"tool_call": {"name": name, "args": args}}


class FakeSandbox:
    def __init__(self, *results):
        self.requests = []
        self.results = iter(results)
        self.closed = False

    def start(self, files, deadline):
        self.files = files

    def execute(self, request, deadline):
        self.requests.append(request)
        result = next(self.results)
        if isinstance(result, Exception):
            raise result
        return result

    def close(self):
        self.closed = True


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.policy = Policy(
            frozenset({"read_file", "write_file", "shell"}),
            frozenset({"shell"}),
            frozenset({"cat", "python3"}),
            4, 10,
        )

    def run_script(self, script, sandbox, *, approval=None, policy=None):
        kwargs = {"approve": approval} if approval else {}
        return run(Task("Demo", {"notes.txt": "example"}, script),
                   policy or self.policy, time.monotonic(), sandbox=sandbox, **kwargs)

    def test_policy_normalizes_argv_and_rejects_wrong_tool_arguments(self):
        shell = evaluate(self.policy, "shell", {"command": 'cat "meeting notes.txt"'})
        self.assertEqual(shell.state, "needs_approval")
        self.assertEqual(shell.request["argv"], ["cat", "meeting notes.txt"])
        self.assertEqual(evaluate(self.policy, "shell", {"command": "date"}).state, "blocked")
        self.assertEqual(evaluate(self.policy, "read_file", {"path": 2}).state, "blocked")

    def test_script_continues_through_denial_and_tool_failure(self):
        sandbox = FakeSandbox(CommandResult(1, "missing", False))
        trace = self.run_script([
            {"text": "starting"}, call("shell", command="cat notes.txt"),
            call("read_file", path="missing.txt"), {"text": "ending"},
        ], sandbox, approval=lambda *_: "unavailable")
        self.assertEqual(trace["status"], "completed")
        self.assertEqual(trace["tool_calls"], 2)
        self.assertEqual([step["type"] for step in trace["steps"]], [
            "llm", "tool_call", "policy_decision", "approval", "tool_result",
            "tool_call", "policy_decision", "tool_result", "llm",
        ])
        self.assertEqual(len(sandbox.requests), 1)
        self.assertIn("missing", trace["steps"][-2]["result"])
        self.assertTrue(sandbox.closed)

    def test_approval_gates_one_validated_request(self):
        sandbox = FakeSandbox(CommandResult(0, "example", False))
        trace = self.run_script([call("shell", command="cat notes.txt")], sandbox,
                                approval=lambda *_: "approved")
        self.assertEqual(trace["steps"][1]["decision"], "needs_approval")
        self.assertEqual(trace["steps"][2]["outcome"], "approved")
        self.assertEqual(trace["steps"][3]["result"], "example")
        self.assertEqual(len(sandbox.requests), 1)

    def test_blocked_and_failed_calls_count_toward_budget(self):
        policy = Policy(self.policy.allowed, frozenset(), self.policy.allowed_commands, 2, 10)
        sandbox = FakeSandbox(CommandResult(1, "missing", False))
        trace = self.run_script([
            call("shell", command="date"), call("read_file", path="missing.txt"),
            call("write_file", path="skipped.txt", content="skipped"),
        ], sandbox, policy=policy)
        self.assertEqual(trace["status"], "budget_exceeded")
        self.assertEqual(trace["tool_calls"], 2)
        self.assertEqual(len(sandbox.requests), 1)

    def test_deadline_closes_sandbox_and_records_tool_error(self):
        sandbox = FakeSandbox(TimeoutError("wall-clock budget exhausted"))
        trace = self.run_script([call("read_file", path="notes.txt")], sandbox)
        self.assertTrue(sandbox.closed)
        self.assertEqual(trace["status"], "budget_exceeded")
        self.assertEqual(trace["steps"][-1]["type"], "tool_result")
        self.assertFalse(trace["steps"][-1]["ok"])

    def test_fixture_inputs_and_duplicate_policy_keys(self):
        self.assertEqual(len(load_task(ROOT / "examples/task.json").script), 5)
        self.assertEqual(load_policy(ROOT / "examples/policy.yaml").max_tool_calls, 20)
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "policy.yaml"
            path.write_text("tools: {}\ntools: {}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unique"):
                load_policy(path)

    def test_cli_writes_error_trace_for_bad_file(self):
        with tempfile.TemporaryDirectory() as work, contextlib.redirect_stderr(io.StringIO()):
            path = Path(work) / "bad.json"
            trace = Path(work) / "trace.json"
            path.write_text("invalid", encoding="utf-8")
            code = main(["run", "--task", str(path), "--policy",
                         str(ROOT / "examples/policy.yaml"), "--out", str(trace)])
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(trace.read_text())["status"], "error")
