"""Unit tests for tools/stats.py (E00-S5, E00-REQ-13).

Known values for n=1, 20 and 30: p95 must be an actual sample at the
nearest rank, never interpolated.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import stats  # noqa: E402


class StatsTestCase(unittest.TestCase):
    def test_single_sample(self):
        self.assertEqual(stats.p95([7.5]), 7.5)
        self.assertEqual(stats.median([7.5]), 7.5)

    def test_p95_of_20_is_the_19th_sorted_sample(self):
        samples = [100 - i for i in range(20)]  # unsorted on purpose
        self.assertEqual(sorted(samples)[18], 99)
        self.assertEqual(stats.p95(samples), 99)  # sorted[ceil(0.95*20)-1]

    def test_median_of_20_averages_the_two_middle_samples(self):
        self.assertEqual(stats.median(list(range(20))), 9.5)

    def test_p95_of_30_is_the_29th_sorted_sample(self):
        self.assertEqual(stats.p95(list(range(30))), 28)

    def test_median_of_30_is_the_middle_sample(self):
        self.assertEqual(stats.median(list(range(30))), 14.5)

    def test_empty_list_is_rejected(self):
        with self.assertRaises(ValueError):
            stats.p95([])
        with self.assertRaises(ValueError):
            stats.median([])


if __name__ == "__main__":
    unittest.main()
