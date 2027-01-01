#!/usr/bin/env python3
"""Pinned, checksum-verified Blood toolchain installer and probe (E00-S1).

Subcommands:
  install [--pin FILE]  download, verify and unpack the pinned compiler; replaces
                        an installation whose files no longer match its receipt
  path                  print the installed compiler path
  probe [--compiler P] [--out FILE]
                        verify the compiler and build/run probe/ twice

Exit codes: 1 unexpected error, 2 unsupported platform, 3 compiler missing
or not runnable, 4 version mismatch, 5 integrity/checksum failure, 6 build failure,
7 probe binary or output mismatch.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN_PATH = ROOT / "toolchain" / "blood.json"
TOOLCHAIN_DIR = ROOT / ".toolchain"
PROBE_DIR = ROOT / "probe"

VERSION_RE = re.compile(r"^blood (\d+\.\d+\.\d+)\b")
EXPECTED_OUTPUT = b"blood-probe 1\nchecksum 2426689733\n"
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


def child_env(extra=None):
    env = {key: os.environ[key] for key in CHILD_ENV_KEYS if key in os.environ}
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


def platform_key():
    system = platform.system()
    machine = platform.machine()
    if system == "Linux" and machine == "x86_64":
        return "linux-x86_64"
    if system == "Darwin" and machine == "arm64":
        return "macos-arm64"
    die(2, f"unsupported_platform: {system} {machine}")


def tree_sha256(target):
    """One hash over every installed file's path and content, receipt excluded."""
    h = hashlib.sha256()
    for path in sorted(target.rglob("*")):
        name = path.relative_to(target).as_posix()
        if name == "receipt.json":
            continue
        if path.is_symlink():
            h.update(f"link {name}\0{os.readlink(path)}\0".encode())
        elif path.is_file():
            h.update(f"file {name}\0{sha256_file(path)}\0".encode())
    return h.hexdigest()


def receipt_ok(target, pin, key):
    receipt = target / "receipt.json"
    blood = target / "blood"
    try:
        with open(receipt, "rb") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return False
        pinned = pin["archives"][key]
        return (
            data.get("version") == pin["version"]
            and data.get("platform") == key
            and data.get("archive_sha256") == pinned["sha256"]
            and data.get("url") == pinned["url"]
            and blood.is_file()
            and os.access(blood, os.X_OK)
            and data.get("blood_sha256") == sha256_file(blood)
            and data.get("tree_sha256") == tree_sha256(target)
        )
    except (OSError, ValueError):
        return False


def download(url, dest):
    request = urllib.request.Request(url, headers={"User-Agent": "blood-browser-toolchain"})
    with urllib.request.urlopen(request, timeout=300) as response, open(dest, "wb") as f:
        shutil.copyfileobj(response, f, length=1 << 20)


def cmd_install(args):
    key = platform_key()
    pin = load_pin(args.pin)
    if key not in pin["archives"]:
        die(2, f"unsupported_platform: no pinned archive for {key}")
    entry = pin["archives"][key]
    target = TOOLCHAIN_DIR / pin["version"]

    if receipt_ok(target, pin, key):
        print("already installed")
        return 0
    if target.exists():
        shutil.rmtree(target)
    TOOLCHAIN_DIR.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(dir=TOOLCHAIN_DIR, prefix=".dl-"))
    try:
        archive = work / "archive"
        try:
            download(entry["url"], archive)
        except OSError as e:
            die(1, f"download_failed: {type(e).__name__}")
        found = sha256_file(archive)
        if found != entry["sha256"]:
            die(5, f"checksum_mismatch: archive sha256 {found} != pinned {entry['sha256']}")
        unpacked = work / "unpacked"
        unpacked.mkdir()
        with tarfile.open(archive, "r:gz") as tf:
            try:
                tf.extractall(unpacked, filter="data")
            except TypeError:
                tf.extractall(unpacked)
        candidates = sorted(p for p in unpacked.rglob("blood") if p.is_file())
        if not candidates:
            die(1, "install_failed: no blood binary in archive")
        blood = candidates[0]
        os.chmod(blood, 0o755)
        receipt = {
            "version": pin["version"],
            "platform": key,
            "url": entry["url"],
            "archive_sha256": entry["sha256"],
            "blood_sha256": sha256_file(blood),
            "tree_sha256": tree_sha256(blood.parent),
        }
        (blood.parent / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        os.rename(blood.parent, target)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"installed blood {pin['version']} at {target}")
    return 0


def cmd_path(args):
    pin = load_pin(args.pin)
    compiler = TOOLCHAIN_DIR / pin["version"] / "blood"
    if not compiler.is_file() or not os.access(compiler, os.X_OK):
        die(3, f"compiler_missing: expected Blood {pin['version']}; run tools/toolchain.py install")
    print(compiler)
    return 0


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


def probe_run(compiler, index):
    run_root = Path(tempfile.mkdtemp(prefix=f"probe-run-{index}-"))
    try:
        copy = run_root / "probe"
        cache = run_root / "cache"
        shutil.copytree(PROBE_DIR, copy)
        cache.mkdir(mode=0o700)
        binary = run_root / "probe-bin"
        extra = {"BLOOD_CACHE_DIR": str(cache)}
        start = time.monotonic()
        build = run_child([compiler, "build", "-o", binary], cwd=copy, extra_env=extra)
        build_ms = int((time.monotonic() - start) * 1000)
        if build.returncode != 0:
            die(6, f"build_failed (status {build.returncode})")
        if not binary.is_file():
            die(6, "build_failed (status 0, no binary produced)")
        run = run_child([binary], cwd=copy, extra_env=extra)
        if run.returncode != 0:
            die(7, f"probe_run_failed (status {run.returncode})")
        return {
            "build_ms": build_ms,
            "binary_sha256": sha256_file(binary),
            "output_sha256": hashlib.sha256(run.stdout).hexdigest(),
        }, run.stdout
    finally:
        shutil.rmtree(run_root, ignore_errors=True)


def cmd_probe(args):
    # First, so that no failure below can leave an old "passed" report behind.
    out_path = Path(args.out) if args.out else ROOT / "out" / "toolchain.json"
    try:
        out_path.unlink()
    except FileNotFoundError:
        pass
    except OSError as e:
        die(1, f"report_not_removable: {type(e).__name__}")
    pin = load_pin()
    key = platform_key()

    if args.compiler:
        compiler = Path(args.compiler).resolve()
    else:
        compiler = TOOLCHAIN_DIR / pin["version"] / "blood"
    if not compiler.is_file() or not os.access(compiler, os.X_OK):
        die(3, f"compiler_missing: expected Blood {pin['version']}; run tools/toolchain.py install")

    unverified = "integrity_unverified: the receipt does not match the pin and the installed files"
    # The installed compiler must be proven intact before it runs at all. A path the
    # caller chose is asked for its version first, to name a wrong version as such.
    if not args.compiler and not receipt_ok(compiler.parent, pin, key):
        die(5, f"{unverified}; run tools/toolchain.py install")
    try:
        version_out = run_child([compiler, "--version"], cwd=ROOT)
    except OSError as e:
        die(3, f"compiler_not_runnable: {type(e).__name__} (errno {e.errno})")
    text = version_out.stdout.decode("utf-8", "replace")
    banner = ""
    for line in text.splitlines():
        if VERSION_RE.match(line):
            banner = line.strip()[:120]
            break
    match = VERSION_RE.search(text)
    found = match.group(1) if match else "unknown"
    if version_out.returncode != 0 or found != pin["version"]:
        die(4, f"compiler_version_mismatch: expected {pin['version']}, found {found}")

    if args.compiler and (compiler.name != "blood" or not receipt_ok(compiler.parent, pin, key)):
        die(5, unverified)
    receipt = json.loads((compiler.parent / "receipt.json").read_text())

    runs = []
    outputs = []
    for index in range(2):
        run_record, output = probe_run(compiler, index)
        runs.append(run_record)
        outputs.append(output)
    identical = outputs[0] == outputs[1] == EXPECTED_OUTPUT
    if not identical:
        die(7, "output_mismatch: probe output does not match the expected bytes")
    if runs[0]["binary_sha256"] != runs[1]["binary_sha256"]:
        die(7, "binary_mismatch: two clean builds gave different binaries")

    report = {
        "schema": 1,
        "check": "toolchain",
        "outcome": "passed",
        "revision": git_revision(),
        "platform": {
            "os": platform.system().lower(),
            "arch": platform.machine(),
            "os_version": platform.mac_ver()[0] or platform.release(),
        },
        "compiler": {
            "version": pin["version"],
            "banner": banner,
            "target": f"{platform.machine()}-{platform.system().lower()}",
            "source_url": receipt.get("url"),
            "archive_sha256": receipt.get("archive_sha256"),
            "blood_sha256": receipt.get("blood_sha256"),
        },
        "runs": runs,
        "output": outputs[0].decode("utf-8", "replace"),
        "identical": True,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n")
    print(
        f"probe passed: blood {pin['version']} on {report['compiler']['target']}, "
        f"{len(runs)} identical runs -> {out_path}"
    )
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="toolchain.py", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    install = sub.add_parser("install", help="install the pinned compiler")
    install.add_argument("--pin", help="alternate pin file")
    install.set_defaults(func=cmd_install)

    path = sub.add_parser("path", help="print the installed compiler path")
    path.add_argument("--pin", help="alternate pin file")
    path.set_defaults(func=cmd_path)

    probe = sub.add_parser("probe", help="verify the compiler and run the probe")
    probe.add_argument("--compiler", help="compiler path (default .toolchain/<version>/blood)")
    probe.add_argument("--out", help="report path (default out/toolchain.json)")
    probe.set_defaults(func=cmd_probe)

    args = parser.parse_args(argv)
    exit_on_signals()
    try:
        return args.func(args)
    except subprocess.TimeoutExpired:
        die(6, f"child_timeout: a child ran longer than {CHILD_TIMEOUT_S} s")


if __name__ == "__main__":
    sys.exit(main())
