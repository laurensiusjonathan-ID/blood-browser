"""Unit tests for the pure checks of tools/ipc_probe.py (E00-S6)."""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import ipc_checks as checks  # noqa: E402

REFERENCE = json.loads((ROOT / "tests" / "fixtures" / "pattern" / "reference.json").read_text())
RED, GREEN, BLUE, WHITE = (bytes.fromhex(h) for h in ("ff0000ff", "00ff00ff", "0000ffff", "ffffffff"))


def observed(**changes):
    line = {
        "decisions": [{"by": "controller", "op": "ping", "allowed": False, "reason": "timeout"}],
        "effects": 0,
        "discarded": 0,
        "alive": False,
        "replies": [""],
        "exit": "",
        "stderr_bytes": 0,
        "timings": [{"elapsed_ms": 700, "deadline_ms": 700}],
    }
    line.update(changes)
    return line


TIMEOUT = checks.case("E00-REQ-16", ["controller:ping:timeout"], [""], alive=False)


class Wire(unittest.TestCase):
    def test_message_layout_matches_bytes_written_by_hand(self):
        got = checks.message(1, 2, 0x0102030405060708, 9, 2**64 - 1, b"abc")
        want = bytes.fromhex(
            "4242493101020000" "0102030405060708" "0000000000000009" "ffffffffffffffff" "0000000300000000"
        )
        self.assertEqual(got, want + b"abc")

    def test_announced_length_can_differ_from_the_payload(self):
        self.assertEqual(checks.message(1, 1, 0, 0, 0, length=65537)[32:36], (65537).to_bytes(4, "big"))


class Pixels(unittest.TestCase):
    def test_reference_size_is_the_reference(self):
        self.assertEqual(checks.expected_pixels(REFERENCE, 2, 2), RED + GREEN + BLUE + WHITE)

    def test_scaling_repeats_blocks(self):
        top = RED * 2 + GREEN * 2
        bottom = BLUE * 2 + WHITE * 2
        self.assertEqual(checks.expected_pixels(REFERENCE, 4, 4), top * 2 + bottom * 2)

    def test_odd_and_single_sizes_take_the_centre(self):
        self.assertEqual(checks.expected_pixels(REFERENCE, 3, 1), BLUE + WHITE + WHITE)
        self.assertEqual(checks.expected_pixels(REFERENCE, 1, 1), WHITE)

    def test_large_summary_counts_each_quadrant(self):
        text = checks.large_summary(REFERENCE, 4, 4)
        self.assertIn("pixels=16 red=4 green=4 blue=4 white=4 other=0", text)
        self.assertTrue(text.startswith("desc=00000004000000040000001000000001 "))


class Processes(unittest.TestCase):
    def test_ps_lines_are_parsed_and_noise_is_skipped(self):
        table = checks.parse_ps("  10     1    10 Ss\n 11 10 11 Z+\nPID PPID PGID STAT\n")
        self.assertEqual(table, [(10, 1, 10, "S"), (11, 10, 11, "Z")])

    def test_proc_stat_name_may_hold_spaces_and_parentheses(self):
        self.assertEqual(checks.parse_proc_stat("12 (a) R 9 9) S 3 12 12 0"), (12, 3, 12, "S"))

    def test_survivors_include_zombies_and_group_members(self):
        table = [
            (100, 1, 100, "S"),
            (101, 100, 101, "Z"),  # an unreaped child
            (102, 1, 101, "S"),  # a living member of the child's group
            (103, 1, 103, "S"),  # unrelated
            (104, 1, 101, "Z"),  # a dead grandchild that init has yet to reap
        ]
        self.assertEqual(checks.survivors(table, 100, {101}), [101, 102])
        self.assertEqual(checks.survivors([(100, 1, 100, "S")], 100, {101}), [])

    def test_lsof_output_gives_numbers_only(self):
        self.assertEqual(checks.parse_lsof_fds("p5\nfcwd\nftxt\nf0\nf2\nf7\n"), [0, 2, 7])

    def test_environ_splits_on_nul(self):
        self.assertEqual(checks.parse_environ(b"B=2\0A=1\0"), ["A=1", "B=2"])
        self.assertEqual(checks.parse_environ(b""), [])


class Hygiene(unittest.TestCase):
    def test_marker_is_found_as_text_and_as_hex(self):
        blobs = {"a": b"x marker-1 y", "b": b"marker-1".hex().encode(), "c": b"clean"}
        self.assertEqual(checks.leaked("marker-1", blobs), ["a", "b"])

    def test_only_the_fixed_log_forms_pass(self):
        good = (
            "controller: denied by=child op=read_resource reason=denied\n"
            "controller: child ended reason=closed stderr_bytes=247 codes=[]\n"
            "controller: child ended reason=closed stderr_bytes=12 codes=[BBR-IO]\n"
        )
        self.assertEqual(checks.bad_log_lines(good), [])
        for line in (
            "controller: denied by=child op=read_resource reason=denied name=secret",
            "thread panicked at src/main.blood",
            "controller: child ended reason=closed stderr_bytes=1 codes=[\x1b[31m]",
        ):
            self.assertEqual(checks.bad_log_lines(line), [line])


class Judging(unittest.TestCase):
    def test_a_matching_case_has_no_problems(self):
        self.assertEqual(checks.judge(TIMEOUT, observed()), [])

    def test_each_difference_is_reported(self):
        allowed = {"by": "controller", "op": "ping", "allowed": True, "reason": "ok"}
        for changes, word in (
            ({"decisions": [allowed]}, "operations"),
            ({"effects": 1}, "effects"),
            ({"discarded": 1}, "discarded"),
            ({"alive": True}, "alive"),
            ({"replies": ["00"]}, "replies"),
            ({"stderr_bytes": 1}, "stderr"),
            ({"timings": [{"elapsed_ms": 1701, "deadline_ms": 700}]}, "deadline"),
            ({"timings": []}, "timing"),
        ):
            problems = checks.judge(TIMEOUT, observed(**changes))
            self.assertTrue(any(word in p for p in problems), (changes, problems))

    def test_an_allowed_flag_that_contradicts_its_reason_is_caught(self):
        wrong = {"by": "controller", "op": "ping", "allowed": True, "reason": "timeout"}
        self.assertTrue(checks.judge(TIMEOUT, observed(decisions=[wrong])))

    def test_fast_last_operation_cannot_hide_first_overrun(self):
        line = observed(replies=["", ""], timings=[
            {"elapsed_ms": 1701, "deadline_ms": 700},
            {"elapsed_ms": 1, "deadline_ms": 10000},
        ])
        problems = checks.judge(TIMEOUT, line)
        self.assertTrue(any("operation 1" in p and "deadline" in p for p in problems))

    def test_deadline_grace_is_one_second(self):
        self.assertTrue(checks.within_deadline(1700, 700))
        self.assertFalse(checks.within_deadline(1701, 700))

    def test_case_decision(self):
        self.assertEqual(checks.case_decision(["controller:ping:ok"]), "allowed")
        self.assertEqual(checks.case_decision(["controller:ping:ok", "child:read_resource:denied"]), "denied")

    def test_every_expected_case_names_a_requirement_of_this_story(self):
        files = {"granted": b"g", "other": b"o"}
        cases = checks.expected_cases(REFERENCE, files)
        self.assertEqual(
            {c["requirement"] for c in cases.values()},
            {"E00-REQ-14", "E00-REQ-15", "E00-REQ-16", "E00-REQ-17"},
        )


if __name__ == "__main__":
    unittest.main()
