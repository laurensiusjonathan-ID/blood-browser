"""Pure checks and expected results for tools/ipc_probe.py (E00-S6).

Nothing here starts a process or uses Blood code, so tests/test_ipc_probe.py can
check it alone and it serves as an independent reference.
"""

import re
import struct

# On macOS a child cannot let a process of its choice trace it.
LINUX_ONLY = ("traced_hang", "traced_close")
ALLOWED_ENV = "BBI_ALLOWED=synthetic-allowed"
GRACE_MS = 1000

# The only diagnostics the controller may write.
LOG_LINES = (
    re.compile(r"controller: denied by=(child|controller) op=[a-z_]+ reason=[a-z_]+"),
    re.compile(r"controller: child not reaped in time"),
    re.compile(r"controller: child ended reason=[a-z_]+ stderr_bytes=\d+ codes=\[[A-Z -]*\]"),
)

HEADER = struct.Struct(">4sBBHQQQII")
KIND_REQUEST, KIND_REPLY, KIND_ERROR, KIND_READY = 1, 2, 3, 4
OP_PING, OP_RENDER = 1, 2


def message(kind, op, session, origin, request, payload=b"", magic=b"BBI1", length=None):
    """One protocol message, built independently of the Blood codec."""
    size = len(payload) if length is None else length
    return HEADER.pack(magic, kind, op, 0, session, origin, request, size, 0) + payload


def expected_pixels(reference, width, height):
    """The reference pattern scaled by nearest neighbour (pixel centres)."""
    colors = [[bytes.fromhex(cell) for cell in row] for row in reference["rows"]]
    rows, columns = reference["height"], reference["width"]
    xs = [int((x + 0.5) * columns / width) for x in range(width)]
    lines = [b"".join(colors[r][c] for c in xs) for r in range(rows)]
    return b"".join(lines[int((y + 0.5) * rows / height)] for y in range(height))


def frame_desc(width, height):
    return struct.pack(">IIII", width, height, width * 4, 1)


def large_summary(reference, width, height):
    """The probe's text for a large frame, computed from the reference."""
    pixels = expected_pixels(reference, width, height)
    counts = {}
    for at in range(0, len(pixels), 4):
        color = pixels[at : at + 4]
        counts[color] = counts.get(color, 0) + 1
    names = ("red", "green", "blue", "white")
    order = [bytes.fromhex(h) for h in ("ff0000ff", "00ff00ff", "0000ffff", "ffffffff")]
    parts = [f"{name}={counts.get(color, 0)}" for name, color in zip(names, order)]
    other = sum(n for color, n in counts.items() if color not in order)
    return (
        f"desc={frame_desc(width, height).hex()} pixels={width * height} "
        f"{' '.join(parts)} other={other}"
    )


def parse_ps(text):
    """`ps -o pid=,ppid=,pgid=,stat=` lines as (pid, ppid, pgid, state)."""
    table = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 4 and all(f.isdigit() for f in fields[:3]):
            table.append((int(fields[0]), int(fields[1]), int(fields[2]), fields[3][0]))
    return table


def parse_proc_stat(text):
    """One /proc/<pid>/stat line; the command name may contain spaces and ')'."""
    pid = int(text[: text.index(" ")])
    rest = text[text.rindex(")") + 2 :].split()
    return (pid, int(rest[1]), int(rest[2]), rest[0])


def survivors(table, controller, child_pids):
    """Anything left of the controller's children: by parent or by process group.

    A zombie child of the controller counts: it was not reaped. A zombie of another
    parent (a grandchild awaiting init) is dead and not the controller's to reap.
    """
    return sorted(
        pid
        for pid, ppid, pgid, state in table
        if pid != controller and (ppid == controller or (pgid in child_pids and state != "Z"))
    )


def parse_lsof_fds(text):
    """Numeric descriptors from `lsof -F f` output."""
    return sorted({int(line[1:]) for line in text.splitlines() if re.fullmatch(r"f\d+", line)})


def parse_environ(data):
    return sorted(part.decode("utf-8", "replace") for part in data.split(b"\0") if part)


def leaked(marker, blobs):
    """Names of the blobs holding the marker, as text or hex."""
    needles = (marker.encode(), marker.encode().hex().encode())
    return sorted(name for name, blob in blobs.items() if any(n in blob for n in needles))


def bad_log_lines(text):
    """Controller stderr lines that are not one of the fixed forms."""
    return [
        line for line in text.splitlines() if not any(p.fullmatch(line) for p in LOG_LINES)
    ]


def operations(decisions):
    return [
        {
            "by": d["by"],
            "op": d["op"],
            "decision": "allowed" if d["allowed"] else "denied",
            "reason": d["reason"],
        }
        for d in decisions
    ]


def case_decision(codes):
    """The case-level decision: denied when any of its operations is denied."""
    return "denied" if any(not c.endswith(":ok") for c in codes) else "allowed"


def within_deadline(elapsed_ms, deadline_ms):
    return elapsed_ms <= deadline_ms + GRACE_MS


def judge(expected, observed):
    """Problems of one finished case. `observed` is the probe's job_end line."""
    problems = []
    codes = [f"{d['by']}:{d['op']}:{d['reason']}" for d in observed["decisions"]]
    if codes != expected["ops"]:
        problems.append(f"operations: expected {expected['ops']}, observed {codes}")
    for d in observed["decisions"]:
        if d["allowed"] != (d["reason"] == "ok"):
            problems.append(f"allowed flag contradicts reason {d['reason']}")
    for key in ("effects", "discarded", "alive"):
        if observed[key] != expected[key]:
            problems.append(f"{key}: expected {expected[key]}, observed {observed[key]}")
    if expected.get("replies") is not None:
        want = [r if isinstance(r, str) else r.hex() for r in expected["replies"]]
        if observed["replies"] != want:
            problems.append("replies differ from the independent reference")
    if expected.get("exit") is not None and observed["exit"] != expected["exit"]:
        problems.append(f"exit: expected {expected['exit']!r}, observed {observed['exit']!r}")
    low, high = expected.get("stderr", (0, 0))
    if not low <= observed["stderr_bytes"] <= high:
        problems.append(f"stderr bytes {observed['stderr_bytes']} outside {low}..{high}")
    if len(observed["timings"]) != len(observed["replies"]):
        problems.append("expected one timing per operation")
    for index, timing in enumerate(observed["timings"], 1):
        elapsed, deadline = timing["elapsed_ms"], timing["deadline_ms"]
        if deadline <= 0 or elapsed < 0 or not within_deadline(elapsed, deadline):
            problems.append(f"operation {index} took {elapsed} ms against a {deadline} ms deadline")
    return problems


def case(requirement, ops, replies=None, effects=0, discarded=0, alive=True, **more):
    if "exit" not in more:
        more["exit"] = "code 0" if alive else None
    return dict(
        requirement=requirement,
        ops=ops,
        replies=replies,
        effects=effects,
        discarded=discarded,
        alive=alive,
        **more,
    )


def expected_cases(reference, files, linux=True):
    """Every case the probe must report, in order. `files` maps name to bytes."""
    ping_ok = "controller:ping:ok"
    read_ok = ["child:read_resource:ok", "controller:read_resource:ok"]
    denied = ["child:read_resource:denied", "controller:read_resource:refused"]
    hello = b"hello"
    r15, r16, r17, r14 = "E00-REQ-15", "E00-REQ-16", "E00-REQ-17", "E00-REQ-14"

    def broken(reason, requirement=r15, op="ping", **more):
        return case(requirement, [f"controller:{op}:{reason}"], [""], alive=False, **more)

    cases = {
        "ping": case(r15, [ping_ok], [bytes([0, 255, 128, 10, 13, 69])]),
        "env_renderer": case(r14, [ping_ok], [hello], env=[ALLOWED_ENV]),
        "render_small": case(
            r15, ["controller:render:ok"], [frame_desc(4, 4) + expected_pixels(reference, 4, 4)]
        ),
        "render_large": case(
            r15, ["controller:render:ok"], [large_summary(reference, 1024, 1024)]
        ),
        "render_refused": case(r15, ["controller:render:limit", ping_ok], ["", hello]),
        "request_limit": case(r15, ["controller:ping:limit", ping_ok], ["", b"\x07" * 65536]),
        "read_granted": case(r15, read_ok, [files["granted"]], effects=1),
        "read_ungranted": case(r15, denied * 3 + [ping_ok], ["", "", "", hello]),
        "read_unmapped": case(
            r15, ["child:read_resource:not_found", "controller:read_resource:refused"], [""]
        ),
        "read_too_large": case(
            r15,
            ["child:read_resource:too_large", "controller:read_resource:refused"],
            [""],
            effects=1,
        ),
        "unknown_op": case(r15, ["controller:unknown:refused", ping_ok], ["", hello]),
        "cancel_read": case(
            r17,
            ["child:read_resource:cancelled", "controller:read_resource:cancelled", ping_ok],
            ["", hello],
            discarded=1,
        ),
        "cancel_render": case(
            r17, ["controller:render:cancelled", ping_ok], ["", hello], discarded=1
        ),
        "cancel_full": case(
            r17, ["controller:ping:cancelled"] * 8 + [ping_ok], [""] * 8 + [hello], discarded=8
        ),
        "cancel_busy": case(
            r17, ["controller:ping:busy"], [""] * 9, exit="", bound_ms=1500
        ),
        "request_state": case(
            r17,
            ["controller:ping:busy", ping_ok, "controller:ready:limit", ping_ok],
            ["", hello, "", hello],
        ),
        "expired": case(
            r15, [ping_ok, "controller:read_resource:expired"], [hello, ""], alive=False
        ),
        "spawn_missing": broken("spawn", r16, op="ready", children=0),
        "plain": case(r15, [ping_ok], [hello]),
        "truncated": broken("truncated"),
        "oversized": broken("size"),
        "bad_magic": broken("framing"),
        "wrong_session": broken("session"),
        "wrong_origin": broken("origin"),
        "unknown_reply": broken("request_id"),
        "wrong_length": broken("size", op="render"),
        "stray_request": broken("request_id"),
        "unknown_request": case(
            r15, ["child:unknown:unknown_op", ping_ok, ping_ok], [b"error", hello]
        ),
        "ungranted": case(
            r15,
            ["child:read_resource:denied"] * 3 + ["child:read_resource:not_found", ping_ok],
            [b"content=0"],
        ),
        "request_flood": case(
            r15,
            ["child:read_resource:denied"] * 16 + ["controller:ping:flood"],
            [""],
            alive=False,
        ),
        "duplicate_reply": case(
            r17, [ping_ok, "controller:ping:request_id"], [hello, ""], alive=False
        ),
        "late_reply": case(
            r17, ["controller:ping:cancelled", ping_ok], ["", b"second"], discarded=1
        ),
        "hang": broken("timeout", r16),
        "dribble": broken("timeout", r16),
        # The reply is the grandchild's pid; the harness checks that it died.
        "grandchild": case(r16, [ping_ok], grandchild=True),
        # The child left its group, so only a kill of the child itself ends it.
        "escape_hang": broken("timeout", r16),
        "escape_close": case(r16, [ping_ok], [hello], exit="", bound_ms=1500),
        # A wait reports a child stopped under ptrace, although it is alive. The first one
        # also left its group.
        "stopped_hang": broken("timeout", r16),
        "stopped_close": case(r16, [ping_ok], [hello], exit="unknown", bound_ms=1500),
        # A tracer outside the group hides the dead child from the controller's wait, so
        # a zombie is left until the tracer ends. Giving up in time is what is checked.
        "traced_hang": broken("timeout", r16, exit="unreaped", hidden=True),
        "traced_close": case(r16, [ping_ok], [hello], exit="unreaped", hidden=True, bound_ms=1500),
        # 26 full replies may wait; the 27th is opened but not queued.
        "never_read": case(
            r16,
            ["child:read_resource:ok"] * 16
            + [ping_ok]
            + ["child:read_resource:ok"] * 11
            + ["controller:ping:backlog"],
            [hello, ""],
            effects=27,
            alive=False,
        ),
        "session_deadline": broken("timeout", r16, bound_ms=4000),
        "stop_reading": broken("timeout", r16),
        "crash": broken("closed", r16, exit="code 101", stderr=(1, 65536)),
        "close_channel": broken("closed", r16),
        "garbage_stderr": broken("stderr_limit", r16, stderr=(65537, 1 << 30)),
        "stderr_flood": broken("stderr_limit", r16, stderr=(65537, 1 << 30)),
        "no_ready": broken("timeout", r16, op="ready", children=0),
        "env_dump": case(r14, [ping_ok], [ALLOWED_ENV.encode() + b"\n"], env=[ALLOWED_ENV]),
        "env_empty": case(r14, [ping_ok], [b""]),
        "fd_list": case(r14, [ping_ok], [b"0\n1\n2\n"]),
        # Session A's records, then session B's; the harness kills A.
        "sessions": case(
            r16,
            read_ok + denied + ["controller:ping:closed"] + read_ok + denied + [ping_ok],
            [files["granted"], "", "", files["other"], "", hello],
            effects=2,
            children=2,
            exit="signal 9",
        ),
    }
    if not linux:
        for name in LINUX_ONLY:
            del cases[name]
    return cases
