import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agentbox_runtime.cli import main
from agentbox_runtime.review import review_trace


class ReviewTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.trace = Path(directory.name) / "trace.json"

    def save_trace(self, *steps, status="completed"):
        self.trace.write_text(json.dumps({"status": status, "steps": steps}), encoding="utf-8")

    def test_review_reads_events_in_order_without_dispatching_or_writing(self):
        self.save_trace(
            {"step": 1, "type": "llm", "output": "Reading the notes."},
            {"step": 2, "type": "tool_call", "tool": "read_file", "args": {"path": "notes.txt"}},
            {"step": 3, "type": "policy_decision", "decision": "needs_approval", "reason": "policy"},
            {"step": 4, "type": "approval", "outcome": "approved"},
            {"step": 5, "type": "tool_result", "result": "Meeting at nine.", "ok": True},
        )
        original = self.trace.read_bytes()
        output = io.StringIO()
        with patch("agentbox_runtime.cli.run") as run, contextlib.redirect_stdout(output):
            code = main(["review", "--trace", str(self.trace)])

        self.assertEqual(code, 0)
        run.assert_not_called()
        self.assertEqual(self.trace.read_bytes(), original)
        lines = output.getvalue().splitlines()
        self.assertEqual(lines[0], "Run completed (5 steps)")
        self.assertEqual([line.split()[1] for line in lines[1:]],
                         ["llm", "tool_call", "policy_decision", "approval", "tool_result"])
        self.assertIn('decision="needs_approval"', lines[3])
        self.assertIn('result="Meeting at nine."', lines[5])

    def test_review_escapes_terminal_controls_and_labels_shortened_output(self):
        self.save_trace(
            {"step": 1, "type": "llm", "output": "Alpha\nBeta\x1b"},
            {"step": 2, "type": "tool_result", "result": "x" * 300, "truncated": True},
        )
        output = review_trace(self.trace)
        self.assertIn(r'output="Alpha\nBeta\u001b"', output)
        self.assertNotIn("\x1b", output)
        self.assertIn("truncated=true", output)
        self.assertIn("[display clipped]", output)
        self.assertEqual(len(output.splitlines()), 3)

    def test_review_displays_receipt_and_timing_fields_when_present(self):
        self.save_trace({
            "step": 1, "type": "tool_result", "call_id": "call-1",
            "timestamp": "2026-12-21T12:00:00.000+00:00", "executed": True,
            "exit_code": 7, "backend_exit_code": 7, "duration_seconds": 0.025,
            "dispatched": True, "ok": False, "result": "Finished with a problem",
        })
        output = review_trace(self.trace)
        for field in ('call_id="call-1"', 'timestamp="2026-12-21T12:00:00.000+00:00"',
                      "executed=true", "exit_code=7", "backend_exit_code=7", "duration_seconds=0.025"):
            self.assertIn(field, output)

    def test_review_can_display_an_extended_trace_with_a_stopped_run(self):
        self.save_trace({"step": 1, "type": "checkpoint", "label": "Paused"}, status="stopped")
        output = review_trace(self.trace)
        self.assertIn("Run stopped (1 step)", output)
        self.assertIn('"type": "checkpoint"', output)
        self.assertIn('"label": "Paused"', output)

    def test_review_rejects_invalid_step_number_without_printing_a_partial_report(self):
        self.save_trace({"step": 1, "type": "llm", "output": "First"},
                        {"step": 4, "type": "llm", "output": "Out of sequence"})
        output, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            code = main(["review", "--trace", str(self.trace)])
        self.assertEqual(code, 1)
        self.assertEqual(output.getvalue(), "")
        self.assertIn("step 2 must have the matching number", error.getvalue())
