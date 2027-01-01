"""wgpu-native installer (E00-S3).

`wgpu.py install` downloads the wgpu-native release pinned in
toolchain/wgpu.json, verifies the sha256 before extracting, unpacks it into
.toolchain/wgpu/native/ and writes the Clang wrapper .toolchain/wgpu/bin/
wgpu-clang described in pkg/ui/README.md "Linux: install wgpu-native"
(prefers clang-19, then clang). `wgpu.py path` prints the wrapper path.

On macOS, ui renders through Metal and needs no wgpu-native: both
subcommands are no-ops that exit 0. Everything is standard library only.
"""

import argparse
import hashlib
import json
import os
import platform
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN_PATH = ROOT / "toolchain" / "wgpu.json"
WGPU_DIR = ROOT / ".toolchain" / "wgpu"
BIN_DIR = WGPU_DIR / "bin"
STAMP_PATH = WGPU_DIR / "install.json"
# The zip unpacks include/, lib/ and wgpu-native-meta/ at its root; they land
# directly in WGPU_DIR so it becomes the `prefix` from pkg/ui/README.md, with
# the wrapper inside prefix/bin, which lets Blood use prefix/include as a
# toolchain header root for the external `ui` package.
ARCHIVE_DIRS = ("include", "lib", "wgpu-native-meta")


def die(code, message):
    print(f"wgpu: {message}", file=sys.stderr)
    sys.exit(code)


def load_pin():
    try:
        with open(PIN_PATH, "rb") as f:
            pin = json.load(f)
        version = pin["version"]
        archives = pin["archives"]
        if not isinstance(version, str) or not version:
            raise ValueError("bad version")
        for entry in archives.values():
            entry["url"] = str(entry["url"])
            entry["sha256"] = str(entry["sha256"]).lower()
        return pin
    except (OSError, ValueError, KeyError, TypeError):
        die(1, f"pin_unreadable: {PIN_PATH}")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def preferred_compiler():
    for name in ("clang-19", "clang"):
        found = shutil.which(name)
        if found:
            return found
    die(4, "compiler_missing: need clang-19 or clang on PATH for the wgpu-clang wrapper")


def wrapper_text(prefix, compiler):
    return (
        "#!/bin/sh\n"
        f'prefix="{prefix}"\n'
        f'exec "{compiler}" -DUI_LINUX_HAS_WGPU=1'
        ' -I"$prefix/include" -L"$prefix/lib" -Wl,-rpath,"$prefix/lib" "$@"\n'
    )


def write_wrapper():
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    wrapper = BIN_DIR / "wgpu-clang"
    wrapper.write_text(wrapper_text(str(WGPU_DIR), preferred_compiler()))
    os.chmod(wrapper, 0o755)
    return wrapper


def install():
    if platform.system() == "Darwin":
        print("wgpu: no-op on macOS (ui renders through Metal)", file=sys.stderr)
        return
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        die(2, "unsupported_platform: wgpu-native is pinned for Linux x86-64 only")
    pin = load_pin()
    entry = pin["archives"]["linux-x86_64"]
    lib = WGPU_DIR / "lib" / "libwgpu_native.so"

    stamp = {}
    try:
        stamp = json.loads(STAMP_PATH.read_text())
    except (OSError, ValueError):
        pass
    if stamp.get("sha256") == entry["sha256"] and lib.is_file():
        print(write_wrapper())
        return

    WGPU_DIR.mkdir(parents=True, exist_ok=True)
    download = WGPU_DIR / "wgpu-native.zip"
    try:
        with urllib.request.urlopen(entry["url"], timeout=300) as resp, open(download, "wb") as f:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                f.write(chunk)
    except OSError as e:
        die(2, f"download_failed: {e}")

    got = sha256_file(download)
    if got != entry["sha256"]:
        download.unlink(missing_ok=True)
        die(3, f"hash_mismatch: expected {entry['sha256']}, got {got}")

    for name in ARCHIVE_DIRS:
        shutil.rmtree(WGPU_DIR / name, ignore_errors=True)
    WGPU_DIR.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(download) as zf:
        for name in zf.namelist():
            if name.startswith("/") or ".." in Path(name).parts:
                die(5, f"unsafe_archive_entry: {name}")
        zf.extractall(WGPU_DIR)
    download.unlink(missing_ok=True)
    if not lib.is_file():
        die(6, f"archive_incomplete: missing {lib}")
    STAMP_PATH.write_text(json.dumps({"version": pin["version"], "sha256": entry["sha256"]}) + "\n")
    print(write_wrapper())


def path():
    if platform.system() != "Linux":
        return
    wrapper = BIN_DIR / "wgpu-clang"
    if not wrapper.is_file() or not os.access(wrapper, os.X_OK):
        die(3, "wrapper_missing: run tools/wgpu.py install")
    print(wrapper)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="wgpu.py", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("install", help="download, verify and unpack wgpu-native; write the wrapper")
    sub.add_parser("path", help="print the wgpu-clang wrapper path")
    args = parser.parse_args(argv)
    if args.command == "install":
        install()
    else:
        path()
    return 0


if __name__ == "__main__":
    sys.exit(main())
