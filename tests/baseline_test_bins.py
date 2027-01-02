"""Build Blood test executables once per Python test process (E00-S8).

Never reuses an existing binary on disk from an earlier process run so source
edits between test runs cannot silently pass against stale executables.
"""

import os
from pathlib import Path

import common

ROOT = common.ROOT
_BUILT_THIS_PROCESS = {}


def ensure_session_bin(compiler, entry, path):
    """Build `entry` -> `path` once per test process; return the built Path."""
    resolved = Path(path).resolve()
    key = (entry, resolved)
    if key in _BUILT_THIS_PROCESS and resolved.is_file() and os.access(resolved, os.X_OK):
        return resolved
    resolved.parent.mkdir(parents=True, exist_ok=True)
    res = common.run_child([compiler, "build", "--release", entry, "-o", str(resolved)], cwd=ROOT)
    if res.returncode != 0 or not resolved.is_file() or not os.access(resolved, os.X_OK):
        err = res.stderr.decode("utf-8", "replace")
        raise AssertionError(f"failed to build {entry} -> {resolved} (exit {res.returncode}): {err}")
    _BUILT_THIS_PROCESS[key] = True
    return resolved
