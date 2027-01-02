"""Shared helpers for the Blood Browser tools (E00-S2).

Everything here is standard library only and takes no arguments from the
environment except through child_env(). Tools print results to stdout and
diagnostics to stderr.
"""

import hashlib
import json
import os
import platform
import re
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN_PATH = ROOT / "toolchain" / "blood.json"
TOOLCHAIN_DIR = ROOT / ".toolchain"
CHILD_ENV_KEYS = (
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "BLOOD_CC",
    "BLOOD_CPU",
    "SDKROOT",
    "DEVELOPER_DIR",
    "XDG_CACHE_HOME",
)
CHILD_TIMEOUT_S = 600


def die(code, message):
    print(f"toolchain: {message}", file=sys.stderr)
    sys.exit(code)


def load_pin(override=None):
    path = Path(override) if override else PIN_PATH
    try:
        with open(path, "rb") as f:
            pin = json.load(f)
        version = pin["version"]
        archives = pin["archives"]
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            raise ValueError("bad version")
        for entry in archives.values():
            entry["url"] = str(entry["url"])
            entry["sha256"] = str(entry["sha256"]).lower()
            if not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]):
                raise ValueError("bad sha256")
    except (OSError, ValueError, KeyError, TypeError):
        die(1, f"pin_unreadable: {path}")
    return pin


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def wgpu_wrapper():
    """The wgpu-clang wrapper path when it is installed (E00-S3)."""
    return TOOLCHAIN_DIR / "wgpu" / "bin" / "wgpu-clang"


def child_env(extra=None):
    env = {key: os.environ[key] for key in CHILD_ENV_KEYS if key in os.environ}
    # On Linux the ui renderer needs the wgpu-native wrapper as BLOOD_CC when
    # the caller did not choose a compiler (E00-S3). macOS uses the system clang.
    if (
        platform.system() == "Linux"
        and "BLOOD_CC" not in env
        and not os.environ.get("BLOOD_CC")
    ):
        wrapper = wgpu_wrapper()
        if wrapper.is_file() and os.access(wrapper, os.X_OK):
            env["BLOOD_CC"] = str(wrapper)
    if extra:
        env.update(extra)
    return env


def exit_on_signals():
    """Ends with SystemExit on SIGTERM and SIGHUP, so run_child can stop its child."""
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda received, _frame: sys.exit(128 + received))


def run_child(argv, cwd, extra_env=None):
    """Like subprocess.run, but a timeout also kills what the child started."""
    argv = [str(a) for a in argv]
    child = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=child_env(extra_env),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        stdout, stderr = child.communicate(timeout=CHILD_TIMEOUT_S)
    except BaseException:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        # Not communicate(): a process that left the group may still hold the pipes.
        child.wait()
        child.stdout.close()
        child.stderr.close()
        raise
    return subprocess.CompletedProcess(argv, child.returncode, stdout, stderr)


def git_revision():
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(ROOT),
            env=child_env(),
            capture_output=True,
            timeout=30,
        )
        value = result.stdout.decode("ascii", "replace").strip()
        return value if re.fullmatch(r"[0-9a-f]{40}", value) else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def platform_info():
    return {
        "os": platform.system().lower(),
        "arch": platform.machine(),
        "os_version": platform.mac_ver()[0] or platform.release(),
    }


def os_key():
    """Short platform name used for report directories: "linux" or "macos"."""
    system = platform.system()
    if system == "Linux":
        return "linux"
    if system == "Darwin":
        return "macos"
    print(f"common: unsupported platform: {system}", file=sys.stderr)
    sys.exit(2)


def compiler_path(pin_override=None):
    """The installed pinned compiler path, or die(3) with install instructions."""
    pin = load_pin(pin_override)
    compiler = TOOLCHAIN_DIR / pin["version"] / "blood"
    if not compiler.is_file() or not os.access(compiler, os.X_OK):
        die(3, f"compiler_missing: expected Blood {pin['version']}; run tools/toolchain.py install")
    return compiler


def overall(cases):
    """Only an explicit not_applicable case can be omitted without penalty."""
    outcomes = {case["outcome"] for case in cases}
    if not outcomes or outcomes - {"passed", "untested", "not_applicable"}:
        return "failed"
    return "passed" if "passed" in outcomes and "untested" not in outcomes else "untested"


def write_report(path, check, outcome, cases, **data):
    """Write {schema:1, check, outcome, revision, platform, cases, ...data} as JSON.

    outcome is "passed", "failed" or "untested". Each case is a dict with at
    least id, requirement, expected, observed and outcome. A case may also
    be "not_applicable" with a reason in observed.
    """
    report = {
        "schema": 1,
        "check": check,
        "outcome": outcome,
        "revision": git_revision(),
        "platform": platform_info(),
        "cases": cases,
    }
    report.update(data)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n")
