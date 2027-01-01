"""Percentiles and medians for the E00-S5 probe reports.

Nearest-rank statistics only, so a report value is always one actual sample:
p95 is sorted[ceil(0.95*n)-1]. The median averages the two middle samples
when n is even.
"""

import math


def _checked(samples):
    if not samples:
        raise ValueError("empty sample list")
    return sorted(samples)


def p95(samples):
    """The nearest-rank 95th percentile: sorted[ceil(0.95*n)-1]."""
    ordered = _checked(samples)
    rank = max(1, math.ceil(0.95 * len(ordered)))
    return ordered[rank - 1]


def median(samples):
    """The middle sample; for even n the mean of the two middle samples."""
    ordered = _checked(samples)
    n = len(ordered)
    if n % 2 == 1:
        return ordered[n // 2]
    return (ordered[n // 2 - 1] + ordered[n // 2]) / 2
