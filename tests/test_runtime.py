import contextlib
import io
import json
import os
import subprocess
import tempfile
import time
import unittest
from datetime import UTC, datetime
from pathlib import Path

from agentbox_runtime.cli import main
from agentbox_runtime.inputs import Policy, Task, load_policy, load_task
from agentbox_runtime.runtime import evaluate, run
from agentbox_runtime.sandbox import CommandResult
from agentbox_runtime.tool_status import ToolStatus, split_tool_status

ROOT = Path(__file__).resolve().parents[1]


def call(name, **args):
    # Build the same tool-call shape used in a task's JSON script.
    return {"tool_call": {"name": name, "args": args}}


class FakeSandbox:
    def __init__(self, *results):
        # Record what policy actually dispatches and supply predetermined tool responses.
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
            # Inject transport failures or timeouts without starting any subprocess.
            raise result
        return result

    def close(self):
        self.closed = True


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        # Use the same policy in each test unless the test is about different budget limits.
        self.policy = Policy(
            frozenset({"read_file", "write_file", "shell"}),
            frozenset({"shell"}),
            frozenset({"cat", "python3"}),
            4, 10,
        )

    def run_script(self, script, sandbox, *, approval=None, policy=None):
        # Inject a fake sandbox and optionally a deterministic answer to the approval prompt.
        kwargs = {"approve": approval} if approval else {}
        return run(Task("Demo", {"notes.txt": "example"}, script),
                   policy or self.policy, time.monotonic(), sandbox=sandbox, **kwargs)

    def test_policy_normalizes_argv_and_rejects_wrong_tool_arguments(self):
        # Quoted spaces survive parsing. Unlisted commands and invalid types are rejected.
        shell = evaluate(self.policy, "shell", {"command": 'cat "meeting notes.txt"'})
        self.assertEqual(shell.state, "needs_approval")
        self.assertEqual(shell.request["argv"], ["cat", "meeting notes.txt"])
        self.assertEqual(evaluate(self.policy, "shell", {"command": "date"}).state, "blocked")
        self.assertEqual(evaluate(self.policy, "read_file", {"path": 2}).state, "blocked")

    def test_unquoted_pipeline_is_rejected_and_a_quoted_pipe_is_literal(self):
        # The same punctuation is valid as literal data when it is quoted or escaped.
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
        # File tools accept nested relative names but reject directory-ending names.
        self.assertEqual(evaluate(self.policy, "read_file", {"path": "notes.txt/"}).state, "blocked")
        self.assertEqual(evaluate(self.policy, "read_file", {"path": "reports/."}).state, "blocked")
        self.assertEqual(evaluate(self.policy, "read_file", {"path": "./reports/notes.txt"}).state, "allowed")

    def test_script_continues_through_denial_and_tool_failure(self):
        # The shell call is denied before dispatch. A subsequent read can fail and still return.
        sandbox = FakeSandbox(CommandResult(1, "missing", False))
        trace = self.run_script([
            {"text": "starting"}, call("shell", command="cat notes.txt"),
            call("read_file", path="missing.txt"), {"text": "ending"},
        ], sandbox, approval=lambda *_: "unavailable")
        self.assertEqual(trace["status"], "completed")
        self.assertEqual(trace["tool_calls"], 2)
        # Each attempt produces a call, a policy decision, and a tool result in order.
        self.assertEqual([step["type"] for step in trace["steps"]], [
            "llm", "tool_call", "policy_decision", "approval", "tool_result",
            "tool_call", "policy_decision", "tool_result", "llm",
        ])
        self.assertEqual(len(sandbox.requests), 1)
        self.assertIn("missing", trace["steps"][-2]["result"])
        self.assertTrue(sandbox.closed)

    def test_approval_gates_one_validated_request(self):
        # A positive answer permits one dispatch and appears separately from the policy decision.
        sandbox = FakeSandbox(CommandResult(0, "example", False))
        trace = self.run_script([call("shell", command="cat notes.txt")], sandbox,
                                approval=lambda *_: "approved")
        self.assertEqual(trace["steps"][1]["decision"], "needs_approval")
        self.assertEqual(trace["steps"][2]["outcome"], "approved")
        self.assertEqual(trace["steps"][3]["result"], "example")
        self.assertEqual(len(sandbox.requests), 1)

    def test_trace_links_call_events_and_separates_dispatch_from_execution(self):
        sandbox = FakeSandbox(CommandResult(7, "finished with a problem", False, ToolStatus(True, 7)))
        trace = self.run_script([
            {"text": "Starting"},
            call("write_file", path="notes.txt/", content="not written"),
            call("shell", command="cat notes.txt"),
        ], sandbox, approval=lambda *_: "approved")

        steps = trace["steps"]
        self.assertNotIn("call_id", steps[0])
        self.assertEqual([step["call_id"] for step in steps[1:]],
                         ["call-1"] * 3 + ["call-2"] * 4)
        for step in steps:
            self.assertEqual(datetime.fromisoformat(step["timestamp"]).tzinfo, UTC)

        denied, failed = steps[3], steps[-1]
        self.assertFalse(denied["dispatched"])
        self.assertIs(denied["executed"], False)
        self.assertIsNone(denied["exit_code"])
        self.assertIsNone(denied["backend_exit_code"])
        self.assertTrue(failed["dispatched"])
        self.assertIs(failed["executed"], True)
        self.assertEqual(failed["exit_code"], 7)
        self.assertEqual(failed["backend_exit_code"], 7)
        self.assertFalse(failed["ok"])
        self.assertEqual(failed["result"], "Tool failed (exit 7): finished with a problem")
        self.assertGreaterEqual(denied["duration_seconds"], 0)
        self.assertGreaterEqual(failed["duration_seconds"], 0)

    def test_missing_worker_receipt_does_not_claim_a_command_exit(self):
        sandbox = FakeSandbox(CommandResult(125, "Docker unavailable", False))
        trace = self.run_script([call("read_file", path="notes.txt")], sandbox)
        result = trace["steps"][-1]
        self.assertTrue(result["dispatched"])
        self.assertIsNone(result["executed"])
        self.assertIsNone(result["exit_code"])
        self.assertEqual(result["backend_exit_code"], 125)

    def test_worker_receipt_preserves_diagnostics_and_requires_one_outcome(self):
        receipt = ToolStatus(True, 7).encode()
        status, diagnostics = split_tool_status(b"Docker warning\n" + receipt)
        self.assertEqual(status, ToolStatus(True, 7))
        self.assertEqual(diagnostics, b"Docker warning\n")
        self.assertEqual(split_tool_status(receipt + receipt)[0], ToolStatus())

    def test_blocked_and_failed_calls_count_toward_budget(self):
        # One denial and one worker failure spend both slots. The draft write never dispatches.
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
        # A nonempty tool script with no call allowance should never provision a sandbox.
        policy = Policy(self.policy.allowed, frozenset(), self.policy.allowed_commands, 0, 10)
        sandbox = FakeSandbox()
        trace = self.run_script([call("read_file", path="notes.txt")], sandbox, policy=policy)
        self.assertEqual(trace["status"], "budget_exceeded")
        self.assertEqual(trace["tool_calls"], 0)
        self.assertEqual(trace["steps"], [])
        self.assertFalse(sandbox.started)

    def test_last_call_at_exact_limit_can_complete(self):
        # Spending the last call still leaves the model free to emit text before the deadline.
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
        # The zero-call case also permits a task that never asks for a tool.
        policy = Policy(self.policy.allowed, frozenset(), self.policy.allowed_commands, 0, 10)
        sandbox = FakeSandbox()
        trace = self.run_script([{"text": "No tools needed."}], sandbox, policy=policy)
        self.assertEqual(trace["status"], "completed")
        self.assertEqual(trace["tool_calls"], 0)
        self.assertFalse(sandbox.started)

    def test_policy_rejects_yaml_aliases_and_accepts_blank_optional_sections(self):
        with tempfile.TemporaryDirectory() as work:
            # Aliases are outside the accepted policy format. Blank optional sections remain valid.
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
        # A text-only task tests trace publication through the CLI without requiring Docker.
        with tempfile.TemporaryDirectory() as work:
            task = Path(work) / "task.json"
            task.write_text('{"script": [{"text": "ok"}]}', encoding="utf-8")
            out = Path(work) / "nested" / "dir" / "trace.json"
            code = main(["run", "--task", str(task), "--policy",
                         str(ROOT / "examples/policy.yaml"), "--out", str(out)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.read_text())["status"], "completed")

    def test_deadline_closes_sandbox_and_records_tool_error(self):
        # Inject a timeout mid-call and verify both the trace and teardown path.
        sandbox = FakeSandbox(TimeoutError("wall-clock budget exhausted"))
        trace = self.run_script([call("read_file", path="notes.txt")], sandbox)
        self.assertTrue(sandbox.closed)
        self.assertEqual(trace["status"], "budget_exceeded")
        self.assertEqual(trace["steps"][-1]["type"], "tool_result")
        self.assertFalse(trace["steps"][-1]["ok"])
        self.assertTrue(trace["steps"][-1]["dispatched"])
        self.assertIsNone(trace["steps"][-1]["executed"])
        self.assertIsNone(trace["steps"][-1]["exit_code"])

    def test_fixture_inputs_and_duplicate_policy_keys(self):
        # Check the shipped examples and make sure a later key cannot silently replace an earlier one.
        self.assertEqual(len(load_task(ROOT / "examples/task.json").script), 5)
        self.assertEqual(load_policy(ROOT / "examples/policy.yaml").max_tool_calls, 20)
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "policy.yaml"
            path.write_text("tools: {}\ntools: {}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unique"):
                load_policy(path)

    def test_cli_writes_error_trace_for_bad_file(self):
        # Bad input must produce an error trace and nonzero CLI status before tool execution.
        with tempfile.TemporaryDirectory() as work, contextlib.redirect_stderr(io.StringIO()):
            path = Path(work) / "bad.json"
            trace = Path(work) / "trace.json"
            path.write_text("invalid", encoding="utf-8")
            code = main(["run", "--task", str(path), "--policy",
                         str(ROOT / "examples/policy.yaml"), "--out", str(trace)])
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(trace.read_text())["status"], "error")

    def test_cli_writes_valid_json_for_out_of_range_number(self):
        # A numeric overflow should yield a strict JSON error trace the caller can still parse.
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
        # Run in a separate process so the test can spot a hang at input open.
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
