import contextlib
import io
import json
import os
import subprocess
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
        self.started = False
        self.closed = False

    def start(self, files, deadline):
        self.started = True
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

    def test_unquoted_pipeline_is_rejected_and_a_quoted_pipe_is_literal(self):
        pipeline = evaluate(self.policy, "shell", {"command": "cat notes.txt | cat"})
        self.assertEqual(pipeline.state, "blocked")
        self.assertIn("shell operators", pipeline.reason)
        backtick = evaluate(self.policy, "shell", {"command": "cat `notes.txt`"})
        self.assertEqual(backtick.state, "blocked")
        self.assertIn("shell operators", backtick.reason)
        for command, expected in (
            ("cat 'draft|final.txt'", ["cat", "draft|final.txt"]),
            (r"cat draft\|final.txt", ["cat", "draft|final.txt"]),
            ("cat 'draft`final.txt'", ["cat", "draft`final.txt"]),
        ):
            with self.subTest(command=command):
                result = evaluate(self.policy, "shell", {"command": command})
                self.assertEqual(result.state, "needs_approval")
                self.assertEqual(result.request["argv"], expected)

    def test_file_arguments_distinguish_files_from_directory_spelling(self):
        self.assertEqual(evaluate(self.policy, "read_file", {"path": "notes.txt/"}).state, "blocked")
        self.assertEqual(evaluate(self.policy, "read_file", {"path": "reports/."}).state, "blocked")
        self.assertEqual(evaluate(self.policy, "read_file", {"path": "./reports/notes.txt"}).state, "allowed")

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

    def test_zero_tool_budget_stops_before_sandbox_startup(self):
        policy = Policy(self.policy.allowed, frozenset(), self.policy.allowed_commands, 0, 10)
        sandbox = FakeSandbox()
        trace = self.run_script([call("read_file", path="notes.txt")], sandbox, policy=policy)
        self.assertEqual(trace["status"], "budget_exceeded")
        self.assertEqual(trace["tool_calls"], 0)
        self.assertEqual(trace["steps"], [])
        self.assertFalse(sandbox.started)

    def test_last_call_at_exact_limit_can_complete(self):
        policy = Policy(self.policy.allowed, frozenset(), self.policy.allowed_commands, 1, 10)
        trace = self.run_script(
            [{"text": "reading"}, call("read_file", path="notes.txt"), {"text": "Done."}],
            FakeSandbox(CommandResult(0, "example", False)),
            policy=policy,
        )
        self.assertEqual(trace["status"], "completed")
        self.assertEqual(trace["tool_calls"], 1)
        self.assertEqual(trace["steps"][-2]["result"], "example")
        self.assertEqual(trace["steps"][-1]["output"], "Done.")

    def test_text_only_script_completes_with_zero_tool_budget_without_sandbox(self):
        policy = Policy(self.policy.allowed, frozenset(), self.policy.allowed_commands, 0, 10)
        sandbox = FakeSandbox()
        trace = self.run_script([{"text": "No tools needed."}], sandbox, policy=policy)
        self.assertEqual(trace["status"], "completed")
        self.assertEqual(trace["tool_calls"], 0)
        self.assertFalse(sandbox.started)

    def test_policy_rejects_yaml_aliases_and_accepts_blank_optional_sections(self):
        with tempfile.TemporaryDirectory() as work:
            alias_path = Path(work) / "alias.yaml"
            alias_path.write_text(
                "a: &a [ls, ls]\ntools:\n  allowed: [shell]\n  shell:\n    allowed_commands: *a\n"
                "budget:\n  max_tool_calls: 1\n  max_seconds: 5\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "aliases"):
                load_policy(alias_path)

            blank_path = Path(work) / "blank.yaml"
            blank_path.write_text(
                "tools:\n  allowed: [read_file]\n  shell:\n  require_approval:\n"
                "budget:\n  max_tool_calls: 2\n  max_seconds: 10\n",
                encoding="utf-8",
            )
            policy = load_policy(blank_path)
            self.assertEqual(policy.allowed, frozenset({"read_file"}))
            self.assertEqual(policy.allowed_commands, frozenset())
            self.assertEqual(policy.require_approval, frozenset())

    def test_cli_creates_missing_parent_directory_for_out(self):
        with tempfile.TemporaryDirectory() as work:
            task = Path(work) / "task.json"
            task.write_text('{"script": [{"text": "ok"}]}', encoding="utf-8")
            out = Path(work) / "nested" / "dir" / "trace.json"
            code = main(["run", "--task", str(task), "--policy",
                         str(ROOT / "examples/policy.yaml"), "--out", str(out)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.read_text())["status"], "completed")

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

    def test_cli_writes_valid_json_for_out_of_range_number(self):
        with tempfile.TemporaryDirectory() as work, contextlib.redirect_stderr(io.StringIO()):
            path = Path(work) / "task.json"
            trace = Path(work) / "trace.json"
            path.write_text('{"task":"Review","script":[],"score":1e999}', encoding="utf-8")
            code = main(["run", "--task", str(path), "--policy",
                         str(ROOT / "examples/policy.yaml"), "--out", str(trace)])
            self.assertEqual(code, 1)
            result = json.loads(trace.read_text())
            self.assertEqual(result["status"], "error")
            self.assertIn("finite range", result["reason"])

    def test_cli_refuses_non_regular_task_input_without_waiting_for_a_writer(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "task.pipe"
            trace = Path(work) / "trace.json"
            os.mkfifo(path)
            result = subprocess.run(
                [str(ROOT / "agentbox"), "run", "--task", str(path), "--policy",
                 str(ROOT / "examples/policy.yaml"), "--out", str(trace)],
                capture_output=True, timeout=5,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("must be a regular file", json.loads(trace.read_text())["reason"])
