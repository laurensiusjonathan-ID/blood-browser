"""E01-S1. Run the real headless client with synthetic documents only."""

import argparse
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import common
import document_checks
import ipc_checks
import sandbox_fixture
import sandbox_probe

ATLAS = common.ROOT / "tests/fixtures/atlas"
PROGRAMS = {
    "headless": "browser.headless.main",
    "browser-renderer": "browser.renderer.main",
    "hostile": "testchild.ipc.main",
    "sandbox": "testchild.sandbox.main",
    "unconfined": "testchild.unconfined.main",
}


def case(name, req, expected, observed, outcome=None, **details):
    return dict(id=name, requirement=f"E01-REQ-{req:02}", expected=expected, observed=observed,
                outcome=outcome or ("passed" if expected == observed else "failed"), **details)


def build():
    bins = {}
    for name, entry in PROGRAMS.items():
        target = common.ROOT / "out/bin/document" / name
        result = common.run_child([common.compiler_path(), "build", entry, "-o", target], cwd=common.ROOT)
        if result.returncode:
            raise RuntimeError("build failed")
        bins[name] = target
    return bins


def invoke(bins, root, name, renderer=None, prefix=(), timeout=25):
    argv = [*prefix, bins["headless"], "--read-document", name, "--root", root]
    if renderer:
        argv.extend(["--renderer", renderer])
    return subprocess.run(argv, env={}, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout)


def refused(result, code=b"refused", status=1):
    return (result.returncode, result.stdout, result.stderr) == (status, b"", code + b"\n")


def content(result):
    if result.returncode or result.stderr:
        return None
    try:
        value = json.loads(result.stdout.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if (not isinstance(value, dict) or set(value) != {"title", "items"}
            or not isinstance(value["title"], str) or not isinstance(value["items"], list)):
        return None
    for item in value["items"]:
        if not isinstance(item, dict) or not all(isinstance(v, str) for v in item.values()):
            return None
        if item.get("kind") == "text" and set(item) == {"kind", "text"}:
            continue
        if item.get("kind") != "link" or set(item) != {"kind", "text", "href"}:
            return None
    return value


def grade(page, answer, actual):
    """Keep field verdicts only. A correct link in the wrong position must fail."""
    def fields(value):
        rows = value["items"]
        return {
            "title": value["title"],
            "items": [(i["kind"], i["text"]) for i in rows],
            "links": [(n, i["href"]) for n, i in enumerate(rows) if i["kind"] == "link"],
        }

    got = fields(actual) if actual is not None else {}
    for key, expected in fields(answer).items():
        yield case(f"{page}_{key}", 2 if key == "links" else 1, "match",
                   "match" if got.get(key) == expected else "mismatch")


def atlas_cases(bins):
    pages = json.loads(ATLAS.with_suffix(".expected.json").read_text())["pages"]
    for page in ("index", "instalasi"):
        name = page + ".html"
        answer = pages[name]
        actual = content(invoke(bins, ATLAS, name))
        yield case(page + "_access", 7, "allowed", "allowed" if actual is not None else "failed")
        results = list(grade(page, answer, actual))
        yield from results
        if page == "index":
            changed = dict(answer, title=answer["title"] + "!")
            rejected = all(c["outcome"] == "passed" for c in results) and any(
                c["outcome"] == "failed" for c in grade(page, changed, actual))
            yield case("changed_answer", 6, "rejected", "rejected" if rejected else "invalid control")


def local_cases(bins, root):
    nested = root / "guide"
    nested.mkdir()
    refs = [("./next", "guide/next"), ("../home", "home"), ("?k=v", "guide/doc?k=v"),
            ("#part", "guide/doc#part"), ("../home?q#ref", "home?q#ref")]
    (nested / "doc").write_text("".join(f'<a href="{src}">go</a>' for src, _ in refs))
    expected = {"title": "", "items": [{"kind": "link", "text": "go", "href": dest} for _, dest in refs]}
    got = content(invoke(bins, root, "guide/doc"))
    yield case("relative_links", 2, "match", "match" if got == expected else "mismatch")
    alias = root.parent / "alias"
    alias.symlink_to(root)
    yield case("root_symlink", 3, "allowed",
               "allowed" if content(invoke(bins, alias, "guide/doc")) == expected else "failed")
    # The implicit html/head/body account for three nodes. Body is at depth two.
    empty = {"title": "", "items": []}
    for key, data, answer in (
        ("empty", b"", empty),
        ("bytes", b"x" * 1048576, {"title": "", "items": [{"kind": "text", "text": "x" * 1048576}]}),
        ("nodes", b"<br>" * 49997, empty),
        ("depth", b"<div>" * 254, empty),
    ):
        path = root / "boundary"
        path.write_bytes(data)
        actual = content(invoke(bins, root, path.name))
        yield case(key, 5, "allowed", "allowed" if actual == answer else "incorrect")
        if key == "empty":
            continue
        path.write_bytes(data + {"nodes": b"<br>", "depth": b"<div>", "bytes": b"x"}[key])
        result = invoke(bins, root, path.name)
        ok = refused(result, b"limit" if key == "bytes" else b"refused")
        yield case(key + "_over", 5, "denied", "denied" if ok else "unexpected result")
    (root / "invalid").write_bytes(b"\xff")
    ok = refused(invoke(bins, root, "invalid"))
    yield case("not_utf8", 5, "denied", "denied" if ok else "unexpected result")


def refusal_names(root):
    outside = root.parent / "marker"
    (root / "out").symlink_to(outside)
    (root / "in").symlink_to("safe")
    (root / "parent").symlink_to("guide")
    (root / "escape").symlink_to(root.parent)
    os.mkfifo(root / "fifo")
    (root / "a\\b").touch()
    return {
        "absolute": str(outside), "traversal": "../marker", "empty_name": "",
        "empty_component": "guide//doc", "dot": "./safe", "backslash": "a\\b",
        "long_name": "a" * 1025, "symlink_out": "out", "symlink_in": "in",
        "symlink_parent": "parent/doc", "marker": "escape/marker",
        "directory": "guide", "fifo": "fifo", "missing": "missing",
    }


def trace_missing(name, req, expected, linux):
    return case(name, req, expected, "strace unavailable" if linux else "Linux strace only",
                "untested" if linux else "not_applicable")


def resolved_opens(lines):
    # -yy annotates the returned descriptor with the resolved object even
    # when the argument of openat is relative or a symlink.
    return [m[1] for line in lines if (m := re.search(r" = \d+<(.+)>$", line))]


def refusal_cases(bins, root, marker, linux, tracer):
    path = root.parent / "open.trace"
    prefix = [tracer, "-yy", "-s", "0", "-e", "trace=open,openat,openat2,creat", "-o", path] if tracer else []
    traced = True
    attempts = 0
    if tracer:
        # Positive control exercises resolution on the same directory.
        control = invoke(bins, root, "safe", prefix=prefix)
        lines = path.read_text().splitlines()
        traced = (content(control) is not None and sandbox_probe.trace_complete(lines)
                  and str(root / "safe") in resolved_opens(lines))
    for key, name in refusal_names(root).items():
        try:
            result = invoke(bins, root, name, prefix=prefix, timeout=4)
        except subprocess.TimeoutExpired:
            yield case(key, 3, "denied", "timeout")
            traced = False
            continue
        clean = marker not in result.stdout + result.stderr
        ok = refused(result) and clean
        if tracer:
            lines = path.read_text().splitlines()
            opened = resolved_opens(lines)
            if key in ("absolute", "traversal", "empty_name", "empty_component", "dot", "backslash", "long_name"):
                ok = ok and str(root) not in opened
            traced &= (sandbox_probe.trace_complete(lines) and str(root.parent / "marker") not in opened
                       and marker not in path.read_bytes() and clean)
            attempts += 1
        yield case(key, 3, "denied", "denied" if ok else "unexpected result")
    if tracer:
        yield case("marker_trace", 3, "never opened", "never opened" if traced else "unexpected trace",
                   attempts=attempts)
    else:
        yield trace_missing("marker_trace", 3, "never opened", linux)


def race_case(bins, root, marker):
    stop = threading.Event()
    swaps = 0
    live, tmp = root / "changing", root / "staged"
    live.symlink_to(root.parent / "marker")

    def swap():
        nonlocal swaps
        while not stop.is_set():
            os.link(root / "safe", tmp)
            tmp.replace(live)
            tmp.symlink_to(root.parent / "marker")
            tmp.replace(live)
            swaps += 1

    worker = threading.Thread(target=swap)
    worker.start()
    accepted = denied = 0
    try:
        for _ in range(64):
            result = invoke(bins, root, live.name)
            if marker in result.stdout + result.stderr:
                break
            if refused(result):
                denied += 1
            elif content(result) == {"title": "", "items": [{"kind": "text", "text": "safe"}]}:
                accepted += 1
            else:
                break
    finally:
        stop.set()
        worker.join()
    ok = swaps > 0 and accepted > 0 and denied > 0 and accepted + denied == 64
    return case("symlink_swap", 3, "safe or denied", "safe or denied" if ok else "unexpected race",
                accepted=accepted, denied=denied, swaps=swaps)


def confinement_cases(bins, root, linux, tracer):
    wrapper = root.parent / "liar"
    wrapper.write_text('#!/bin/sh\nexec ' + shlex.quote(str(bins["unconfined"])) + ' "$@" liar\n')
    wrapper.chmod(0o700)
    path = root.parent / "writes"
    prefix = [tracer, "-s", "0", "-e", "trace=write,writev", "-o", path] if tracer else []
    result = invoke(bins, root, "safe", renderer=wrapper, prefix=prefix)
    # The controller emits this code only with both Launch counters zero.
    ok = refused(result, b"unconfined", 3)
    yield case("no_sandbox", 4, "zero bytes", "zero bytes" if ok else "unexpected result")
    if tracer:
        lines = path.read_text().splitlines()
        writes = [s for s in lines if s.startswith(("write(", "writev("))]
        only_stderr = writes and all(re.match(r"writev?\(2,", s) for s in writes)
        valid = ok and only_stderr and sandbox_probe.trace_complete(lines)
        yield case("no_sandbox_trace", 4, "stderr only", "stderr only" if valid else "unexpected writes")
    else:
        yield trace_missing("no_sandbox_trace", 4, "stderr only", linux)


def network_counts(paths, bins):
    result = {}
    for path in paths:
        lines = path.read_text().splitlines()
        if not lines or lines[-1] != "+++ exited with 0 +++":
            return {}
        calls = [line for line in lines if not line.startswith(("--- ", "+++ "))]
        for role, binary in (("controller", bins["headless"]), ("renderer", bins["browser-renderer"])):
            if calls and calls[0].startswith(f'execve("{binary}",') and calls[0].endswith("= 0"):
                if role in result:
                    return {}
                result[role] = len(calls) - 1
                break
        else:
            return {}
    return result


def network_cases(bins, root, linux, tracer):
    counts = {}
    if tracer:
        # Observe the whole process tree, keeping one complete log per PID.
        path = root.parent / "net"
        prefix = [tracer, "-ff", "-s", "0", "-e", "trace=execve,%network", "-o", path]
        result = invoke(bins, ATLAS, "index.html", prefix=prefix)
        if content(result) is not None:
            counts = network_counts(path.parent.glob("net.*"), bins)
    for role in ("controller", "renderer"):
        key = role + "_network"
        if tracer:
            yield case(key, 7, 0, counts.get(role, "missing trace"))
        else:
            yield trace_missing(key, 7, 0, linux)

    # Reuse the E00 calibrated loopback attempt. Require the companion
    # control to connect successfully and the confined child to have no grant.
    result = common.run_child(
        ["/usr/bin/env", "-i", "SYNTHETIC=fixture", sys.executable, sandbox_fixture.__file__,
         bins["sandbox"], bins["unconfined"], "connect", "no_grant"], cwd=common.ROOT)
    if result.returncode:
        yield case("outbound", 7, "denied", "fixture unavailable", "untested")
    else:
        pair = sandbox_probe.operation("connect", *json.loads(result.stdout), linux, no_grant=True)
        yield case("outbound", 7, "denied", pair["observed"], pair["outcome"],
                   errno=pair["errno"], control_connected=pair["control"]["connected"])


def transfer_cases(bins):
    def request(op, payload=b""):
        return ipc_checks.message(1, op, 1, 1, 1, payload)

    begin = request(4, b"\0\0\0\1n")
    chunk = request(5, b"\0\0\0\0x")
    end = request(6)
    for key, data in (
        ("wrong_order", chunk + begin + end), ("overlap", begin + chunk * 2 + end),
        ("excess", begin + request(5, b"\0\0\0\0xx") + end),
        ("missing_end", begin + chunk), ("early_end", begin + end),
    ):
        result = subprocess.run([bins["browser-renderer"], str(os.getpid())], input=data, env={},
                                capture_output=True, timeout=10)
        ok = (result.returncode == 4 and result.stderr == b"BBR-PROTOCOL\n"
              and len(result.stdout) == 52 and result.stdout.startswith(b"BBI1\x04"))
        yield case(key, 4, "protocol error", "protocol error" if ok else "unexpected result")


def reply_case(bins, root, mode):
    # exec preserves the PID of this wrapper. Record it before the child
    # confines itself so even a silent renderer can be checked for leaks.
    pidfile = root.parent / (mode + ".pid")
    wrapper = root.parent / mode
    wrapper.write_text('#!/bin/sh\necho "$$" > ' + shlex.quote(str(pidfile)) +
                       '\nexec ' + shlex.quote(str(bins["hostile"])) + ' "$@" ' + mode + '\n')
    wrapper.chmod(0o700)
    expected = document_checks.REPLY_CODES[mode]
    name = "large" if mode == "reply_early" else "safe"
    try:
        result = invoke(bins, root, name, renderer=wrapper, timeout=16)
        # Compare the entire stderr line. Never forward an unknown diagnostic.
        observed = next((code for code in set(document_checks.REPLY_CODES.values())
                         if refused(result, code.encode())), "unexpected result")
    except subprocess.TimeoutExpired:
        observed = "harness timeout"
    gone = False
    if pidfile.exists():
        pid = int(pidfile.read_text())
        if pid > 1:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                gone = True
    return case(mode, 4, expected, observed, "passed" if gone and expected == observed else "failed",
                child_gone=gone)


def reply_cases(bins, root):
    (root / "large").write_bytes(b"x" * 1048576)
    # Only the silent child should consume the controller's ten-second deadline.
    with ThreadPoolExecutor(max_workers=3) as pool:
        yield from pool.map(lambda mode: reply_case(bins, root, mode), document_checks.REPLY_CODES)


def probe(bins, root, marker, linux):
    tracer = shutil.which("strace") if linux else None
    (root.parent / "marker").write_bytes(marker)
    (root / "safe").write_text("safe")
    yield from atlas_cases(bins)
    yield from local_cases(bins, root)
    yield from refusal_cases(bins, root, marker, linux, tracer)
    yield race_case(bins, root, marker)
    yield from confinement_cases(bins, root, linux, tracer)
    yield from network_cases(bins, root, linux, tracer)
    yield from transfer_cases(bins)
    yield from reply_cases(bins, root)


def run_check(out_path):
    path = Path(out_path)
    path.unlink(missing_ok=True)
    cases = []
    marker = secrets.token_hex(24).encode()
    try:
        bins = build()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "root"
            root.mkdir()
            cases.extend(probe(bins, root, marker, common.os_key() == "linux"))
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        cases.append(case("harness", 7, "complete", type(error).__name__))
    if marker in json.dumps(cases).encode():
        cases = [case("marker", 3, "absent", "leaked")]
    outcome = common.overall(cases)
    common.write_report(path, "document", outcome, cases)
    for row in cases:
        if row["outcome"] in ("failed", "untested"):
            print(f"document: {row['id']} {row['outcome']} ({row['observed']})", file=sys.stderr)
    print("document: " + ", ".join(f"{sum(c['outcome'] == k for c in cases)} {k}"
                                   for k in ("passed", "failed", "untested", "not_applicable")))
    return {"passed": 0, "failed": 1, "untested": 3}[outcome]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    common.exit_on_signals()
    sys.exit(run_check(args.out or common.ROOT / "out" / common.os_key() / "document.json"))
