"""Offline checks for document grading and evidence integrity."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import document_checks
import document_probe as probe
import platform_report as report
import verify
from report_fixtures import REV_A, make_all_reports, write_report_dir


class DocumentTests(unittest.TestCase):
    def test_field_verdicts_and_redaction(self):
        text = {"kind": "text", "text": "private"}
        link = {"kind": "link", "text": "label", "href": "hidden"}
        answer = {"title": "sensitive", "items": [text, link]}
        for changed, failed in (
            (answer, set()),
            (dict(answer, title="other"), {"index_title"}),
            (dict(answer, items=[link, text]), {"index_items", "index_links"}),
            (dict(answer, items=[text, dict(link, href="other")]), {"index_links"}),
            (dict(answer, items=[text, dict(link, text="other")]), {"index_items"}),
        ):
            cases = list(probe.grade("index", answer, changed))
            self.assertEqual({c["id"] for c in cases if c["outcome"] == "failed"}, failed)
            for value in ("sensitive", "private", "hidden", "label", "other"):
                self.assertNotIn(value, json.dumps(cases))

    def test_strict_cli_result(self):
        def run(out, error=b"", code=0):
            return subprocess.CompletedProcess([], code, out, error)
        valid = b'{"title":"","items":[]}'
        self.assertIsNotNone(probe.content(run(valid)))
        for result in (run(valid, code=1), run(valid, b"warning"), run(valid + valid),
                       run(b'{"title":"","items":[{"kind":"link","text":"label"}]}'),
                       run(b'{"title":"","items":[{"kind":"text","text":"label","href":""}]}')):
            self.assertIsNone(probe.content(result))
        self.assertTrue(probe.refused(run(b"", b"refused\n", 1)))
        self.assertFalse(probe.refused(run(b"x", b"refused\n", 1)))
        self.assertFalse(probe.refused(run(b"", b"refused\nextra\n", 1)))

    def test_trace_counts_failed_calls_and_rejects_truncation(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "trace"
            bins = {"headless": "client", "browser-renderer": "child"}
            path.write_text('execve("child", [], []) = 0\nsocket(AF_INET, SOCK_STREAM, 0) = -1 EPERM\n')
            self.assertEqual(probe.network_counts([path], bins), {})
            path.write_text(path.read_text() + "+++ exited with 0 +++\n")
            self.assertEqual(probe.network_counts([path], bins), {"renderer": 1})
        lines = ['openat(3</root>, "link", O_RDONLY) = 4</outside>', 'open("x", O_RDONLY) = -1 ENOENT']
        self.assertEqual(probe.resolved_opens(lines), ["/outside"])

    def test_reply_cases_require_exact_code_and_child_cleanup(self):
        for name, code in document_checks.REPLY_CODES.items():
            row = probe.case(name, 4, code, code, child_gone=True)
            self.assertTrue(document_checks.consistent(row, "linux"))
            for change in (dict(child_gone=False), dict(child_gone=1), dict(observed="wrong"),
                           dict(observed="wrong", expected="wrong")):
                self.assertFalse(document_checks.consistent(dict(row, **change), "linux"))
            del row["child_gone"]
            self.assertFalse(document_checks.consistent(row, "linux"))

    def test_mandatory_on_both_platforms(self):
        self.assertIn("document", dict(verify.STEPS))
        self.assertIn("document", report.MANDATORY_CHECKS)
        for target in report.VALID_OS:
            table = report.load_expected_cases()[target]
            self.assertIn("document", table["verify"]["ids"])
            self.assertEqual(set(table["document"]["ids"]), set(document_checks.VERDICTS))
            with tempfile.TemporaryDirectory() as folder:
                reports = make_all_reports(target)
                write_report_dir(folder, reports)
                result = report.build_platform_report(target, REV_A, folder)
                evidence = result["evidence"]["access_decisions"]["document"]
                self.assertEqual(evidence["outcome"], "passed")
                self.assertEqual({c["id"] for c in evidence["decisions"]}, set(document_checks.VERDICTS))
                path = Path(folder) / "document.json"
                path.unlink()
                self.assertEqual(report.build_platform_report(target, REV_A, folder)["outcome"], "untested")
                data = reports["document"]
                outbound = next(c for c in data["cases"] if c["id"] == "outbound")
                for change in (dict(observed="allowed"), dict(expected="allowed", observed="allowed"),
                               dict(observed=None), dict(control_connected=False), dict(errno=0),
                               dict(outcome="not_applicable")):
                    row = dict(outbound, **change)
                    bad = [c if c is not outbound else row for c in data["cases"]]
                    path.write_text(json.dumps(dict(data, cases=bad)))
                    self.assertEqual(report.validate_check("document", path, target, REV_A)[0]["outcome"], "failed")
                path.write_text(json.dumps(dict(data, cases=data["cases"][:-1])))
                self.assertEqual(report.validate_check("document", path, target, REV_A)[0]["outcome"], "failed")
