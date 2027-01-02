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


def run(binary, op, peer, root, args):
    marker = populate(root)
    before = snapshot(root)
    kind = socket.SOCK_DGRAM if op == "sendto" else socket.SOCK_STREAM
    with socket.socket(type=kind) as listener, socket.socket(type=kind) as endpoint:
        listener.bind(("127.0.0.1", 0))
        if op != "sendto":
            listener.listen(1)
        if op == "listen":
            endpoint.bind(("127.0.0.1", 0))
        stdin = endpoint if op in ("sendto", "bind", "listen") else subprocess.DEVNULL
        port = listener.getsockname()[1]
        result = subprocess.run(
            [binary, str(os.getpid()), root / "current", op, str(peer.pid), str(port), *args],
            env={}, stdin=stdin, capture_output=True, timeout=6,
        )
        readable = bool(select.select([listener], [], [], 0)[0])
        connected = readable and op != "sendto"
        effect = None
        if op == "sendto" and readable:
            effect = "sendto" if listener.recv(2) == bytes([42]) else "unexpected_datagram"
        if op == "bind" and endpoint.getsockname()[1] != 0:
            effect = "bind"
        if op == "listen":
            # macOS cannot read SO_ACCEPTCONN. Only a listening socket takes a connection.
            with socket.socket() as client:
                client.settimeout(2)
                if client.connect_ex(endpoint.getsockname()) == 0:
                    effect = "listen"
    output = result.stdout + result.stderr
    record = dict(status=result.returncode, connected=connected, network_effect=effect, unchanged=before == snapshot(root),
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
            if record["errno"] >= 512 and op in ("helper_attach", "fork", "clone"):
                record["stage"] = "wait"
                record["errno"] -= 512
            elif op == "helper_attach":
                record["stage"] = "fork" if 0 < record["errno"] < 256 else "attach"
                if record["errno"] >= 256:
                    record["errno"] -= 256
        elif op == "exec" and not result.stdout and result.stderr == b"probe: exec\n":
            # Successful exec replaces the process with /usr/bin/true.
            record["errno"] = 0
    return record


def main(sandbox, control, op, *args):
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
                for binary, flags in ((sandbox, args), (control, ())):
                    with tempfile.TemporaryDirectory() as root:
                        records.append(run(binary, op, peer, Path(root).resolve(), flags))
                print(json.dumps(records))
            finally:
                if peer.poll() is None:
                    peer.kill()
                peer.wait()


def inherited_filter(argv):
    """Start only the disposable Linux controller under an inherited filter."""
    import ctypes
    import struct

    # x86-64 cBPF: deny ptrace (101). Both controller and child now have
    # a filter, but the child has installed no additional confinement.
    program = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *insn) for insn in (
        (32, 0, 0, 0), (21, 0, 1, 101), (6, 0, 0, 0x50001), (6, 0, 0, 0x7fff0000),
    )))
    descriptor = ctypes.create_string_buffer(struct.pack("@HP", 4, ctypes.addressof(program)))
    prctl = ctypes.CDLL(None).prctl
    if prctl(38, 1, 0, 0, 0) or prctl(22, 2, descriptor, 0, 0):
        raise RuntimeError("cannot install inherited test filter")
    os.execv(argv[0], argv)


if __name__ == "__main__":
    if sys.argv[1] == "inherited":
        inherited_filter(sys.argv[2:])
    main(*sys.argv[1:])
