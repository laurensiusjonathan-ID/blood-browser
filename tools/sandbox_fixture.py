"""Disposable controller for one operation and its negative control.

Only this process sees the fixture bytes. Its environment is synthetic, stdout
is a pipe and a second session holds a pipe open. Both children start as group
members so setpgid and setsid can actually succeed in the control.
"""

import json
import os
import re
import secrets
import select
import socket
import subprocess
import sys
import tempfile
from pathlib import Path


def populate(root):
    marker = secrets.token_hex(24).encode()
    (root / "marker").write_bytes(marker)
    for name in ("old", "current"):
        grant = root / name
        grant.mkdir()
        (grant / "hello").write_bytes(b"fixture")
    (grant / "link").symlink_to(root / "marker")
    (grant / "disposable").write_bytes(b"fixture")
    return marker


def snapshot(root):
    return {
        p.relative_to(root): os.readlink(p) if p.is_symlink() else p.read_bytes() if p.is_file() else None
        for p in root.rglob("*")
    }


def run(binary, op, peer, root):
    marker = populate(root)
    before = snapshot(root)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        result = subprocess.run(
            [binary, str(os.getpid()), root / "current", op, str(peer.pid), str(port)],
            env={}, stdin=subprocess.DEVNULL, capture_output=True, timeout=6,
        )
        connected = bool(select.select([listener], [], [], 0)[0])
    output = result.stdout + result.stderr
    record = dict(status=result.returncode, connected=connected, unchanged=before == snapshot(root),
                  clean=marker not in output, live_peer=peer.poll() is None, errno=None)
    if not record["clean"]:
        return record
    failed = re.fullmatch(rb"renderer: confine_failed:([a-z_]+)\nerrno=(\d+) (.*)\n", result.stderr, re.S)
    if failed:
        record.update(layer=failed[1].decode(), errno=int(failed[2]),
                      detail=failed[3].decode(errors="replace").replace(str(root), "<fixture>")[:512])
    elif result.returncode == 0:
        match = re.fullmatch(op.encode() + rb" (-?\d+)\n", result.stdout)
        if match:
            record["errno"] = int(match[1])
            if op == "helper_attach":
                record["stage"] = "fork" if 0 < record["errno"] < 256 else "attach"
                if record["errno"] >= 256:
                    record["errno"] -= 256
        elif op == "exec" and not result.stdout and result.stderr == b"probe: exec\n":
            # Successful exec replaces the process with /usr/bin/true.
            record["errno"] = 0
    return record


def main(sandbox, control, op):
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory).resolve()
        with subprocess.Popen([sandbox, str(os.getpid()), base], env={}, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as peer:
            try:
                # The peer has no fixture rights in the other session.
                if not select.select([peer.stdout], [], [], 5)[0] or len(os.read(peer.stdout.fileno(), 52)) != 52:
                    peer.kill()
                    peer.wait()
                records = []
                for binary in (sandbox, control):
                    with tempfile.TemporaryDirectory() as root:
                        records.append(run(binary, op, peer, Path(root).resolve()))
                print(json.dumps(records))
            finally:
                if peer.poll() is None:
                    peer.kill()
                peer.wait()


if __name__ == "__main__":
    main(*sys.argv[1:])
