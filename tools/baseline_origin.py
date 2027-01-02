"""Unmeasured frame-origin checks for desktop and PNG modes (E00-S8).

Each runs once per harness invocation with the confined testchild.altered
renderer: the client must display or encode the child's altered pixel, so a
client that requests the frame and draws its own pattern is caught.
"""

import os
import subprocess
import tempfile
import time
from pathlib import Path

import baseline_stats as bs
import baseline_sys as bsys
import frame_checks as fc
import png_system
import pngread
import window_checks as wc
from baseline_runs import (
    DEFAULT_H_PT,
    DEFAULT_W_PT,
    BaselineApp,
    TccBlocked,
    _desktop_env,
    _extract_error,
)


def _sandbox_verdict_ok(ev, os_key):
    if not ev or ev.get("sandbox") != "verified":
        return False
    if ev.get("sandbox_os") != bs.EXPECTED_OS_CODE.get(os_key):
        return False
    if ev.get("sandbox_layers") != bs.EXPECTED_LAYERS.get(os_key):
        return False
    abi = ev.get("sandbox_abi")
    return (type(abi) is int and abi >= 1) if os_key == "linux" else (abi == 0)


def run_frame_origin_desktop(bins, os_key, conn, screens_dir, frame_state, cache_dir=None):
    """Unmeasured warmup + frame-origin check using confined testchild.altered."""
    env = _desktop_env(os_key, cache_dir)
    altered_bin = bins["altered"]
    argv = [str(bins["desktop"]), "--baseline-probe", "--renderer", str(altered_bin)]
    before = bsys.live_processes_of([altered_bin])
    app = BaselineApp(argv, env)
    checked_leftovers = False
    try:
        ready = app.next_event("ready", timeout=15.0)
        if not ready:
            rc, no_left, _ = app.finish(timeout=5.0)
            left_r = bsys.new_processes_of([altered_bin], before)
            checked_leftovers = True
            if left_r:
                bsys.stop_processes_of(altered_bin, keep=before)
            return {
                "id": "frame-origin-desktop", "requirement": "E00-REQ-22, E00-REQ-23",
                "expected": "window displays altered pixel (3,1) cyan from confined testchild.altered with matching hash",
                "observed": {"exit_code": rc, "error": _extract_error(app.err_lines, "desktop: ") or "no_ready",
                             "leftover_renderers": left_r, "no_leftover": no_left and left_r == []},
                "outcome": "failed",
            }
        w, h = ready["width"], ready["height"]
        if frame_state["size"] is None:
            frame_state["size"] = (w, h)
            frame_state["scale_milli"] = ready["scale_milli"]
            frame_state["titlebar_milli"] = ready["titlebar_milli"]
        alt_bytes = fc.expected_pattern_bytes(w, h, [bs.ALTERED_PIXEL])
        alt_sha = fc.fnv1a64(alt_bytes)
        rect = ready["rect"]
        exp_rect = fc.expected_page_rect(ready["w"], ready["h"], ready["scale_milli"], ready["titlebar_milli"])
        rect_ok = rect == exp_rect and rect[2] == w and rect[3] == h
        ext = bsys.verify_desktop_renderer_external(app.proc.pid, ready["renderer_pid"], len(alt_bytes), os_key)
        ext_ok = ext.get("verified") is True if os_key == "linux" else ext.get("child_of_desktop") is True

        wid = None
        if os_key == "linux":
            import x11

            wid = x11.wait_for_window(app.proc.pid, timeout=10.0)
            conn.move_window(wid, 0, 0)
            time.sleep(0.1)
            sw, sh = x11.screen_size()
            deadline = time.monotonic() + 2.0
            pix_ok, details = False, {"error": "capture_too_small"}
            while True:
                rgb = x11.grab_rgb(os.environ["DISPLAY"], sw, sh)
                if rect[0] + rect[2] <= sw and rect[1] + rect[3] <= sh:
                    pix_ok, details = bs.verify_frame_origin_grab(rgb, sw, rect, w, h, tol=0)
                    if pix_ok:
                        break
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.05)
            if not pix_ok:
                wc.write_png(screens_dir / "baseline_frame_origin_desktop_failed.png", sw, sh, rgb)
            conn.send_wm_delete(wid)
        else:
            import macwin

            grab_path = screens_dir / "baseline_origin_mac_tmp.png"
            pix_ok, details = False, {"error": "capture_too_small"}
            try:
                x, y, bw, bh = macwin.window_bounds(app.proc.pid)
                extra = bh - DEFAULT_H_PT
                if bw != DEFAULT_W_PT or extra < 0:
                    extra = 0
                deadline = time.monotonic() + 2.0
                while True:
                    grab_path.unlink(missing_ok=True)
                    macwin.capture_region(x, y + extra, bw, bh - extra, grab_path)
                    gw, gh, rgb = wc.read_png(grab_path)
                    profile = fc.png_profile_name(grab_path.read_bytes())
                    if rect[0] + rect[2] <= gw and rect[1] + rect[3] <= gh:
                        pix_ok, details = bs.verify_frame_origin_grab(
                            rgb, gw, rect, w, h, tol=2, convert=fc.profile_converter(profile)
                        )
                        details["profile"] = profile
                        if pix_ok:
                            break
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(0.05)
            except macwin.MacWinError as e:
                if e.errclass.startswith("tcc_"):
                    raise TccBlocked(f"{e.errclass}: {e.detail}") from None
                details = {"error": f"{e.errclass}: {e.detail}"}
            finally:
                grab_path.unlink(missing_ok=True)
            try:
                macwin.close_window(app.proc.pid)
            except macwin.MacWinError:
                pass

        rc, no_left, no_leaks = app.finish(timeout=10.0)
        left_pids, _ = bsys.discover_run_pids(app.proc.pid, app.mark, os_key)
        left_r = bsys.new_processes_of([altered_bin], before)
        checked_leftovers = True
        if left_r:
            bsys.stop_processes_of(altered_bin, keep=before)
        hash_ok = ready["frame_sha"] == alt_sha
        ok = (
            rc == 0 and _sandbox_verdict_ok(ready, os_key) and ext_ok and rect_ok
            and pix_ok and hash_ok and no_left and not left_pids and left_r == [] and no_leaks
        )
        return {
            "id": "frame-origin-desktop", "requirement": "E00-REQ-22, E00-REQ-23",
            "expected": "window displays altered pixel (3,1) cyan from confined testchild.altered with matching hash",
            "observed": {
                "exit_code": rc, "rect_ok": rect_ok, "hash_ok": hash_ok,
                "reported_sha": ready["frame_sha"], "expected_altered_sha": alt_sha,
                "external_sandbox_ok": ext_ok, "no_leftover": no_left and not left_pids and left_r == [],
                "pixels": details,
            },
            "outcome": "passed" if ok else "failed",
        }
    finally:
        app.kill()
        if not checked_leftovers:
            bsys.stop_processes_of(altered_bin, keep=before)


def run_frame_origin_png(bins, os_key, width, height, env):
    """Unmeasured frame-origin check for headless --isolated using testchild.altered."""
    altered_bin = bins["altered"]
    alt_bytes = fc.expected_pattern_bytes(width, height, [bs.ALTERED_PIXEL])
    alt_sha = fc.fnv1a64(alt_bytes)
    before = bsys.live_processes_of([bins["headless"], altered_bin])
    with tempfile.TemporaryDirectory(prefix="baseline-origin-png-") as tmp:
        target = Path(tmp) / "origin.png"
        argv = [
            str(bins["headless"]), "--isolated", "--output", str(target),
            "--width", str(width), "--height", str(height), "--renderer", str(altered_bin),
        ]
        try:
            code, out, err, _, _ = png_system.run_once(argv, env)
        except subprocess.TimeoutExpired:
            left = bsys.new_processes_of([bins["headless"], altered_bin], before)
            if left:
                bsys.stop_processes_of(altered_bin, keep=before)
            return {
                "id": "frame-origin-png", "requirement": "E00-REQ-22, E00-REQ-23",
                "expected": "PNG encodes altered pixel (3,1) cyan from confined testchild.altered with matching hash",
                "observed": {"error": "timeout", "leftover": left},
                "outcome": "failed",
            }
        left = bsys.new_processes_of([bins["headless"], altered_bin], before)
        if left:
            bsys.stop_processes_of(altered_bin, keep=before)
        out_lines = [l for l in out.decode("utf-8", "replace").splitlines() if l.strip()]
        ev = bs.parse_png_event(out_lines[0]) if len(out_lines) == 1 else None
        pix_ok, details = False, {"error": "png_missing"}
        if target.is_file():
            try:
                dw, dh, rows = pngread.decode_file(target)
                rgba = bytes(c for row in rows for px in row for c in px)
                if (dw, dh) == (width, height):
                    pix_ok, details = bs.verify_frame_origin_png_bytes(rgba, width, height)
                else:
                    details = {"error": f"dimensions {dw}x{dh} != {width}x{height}"}
            except pngread.PngError as e:
                details = {"error": str(e)}
        hash_ok = ev is not None and ev["frame_sha"] == alt_sha and details.get("decoded_sha") == alt_sha
        ok = code == 0 and _sandbox_verdict_ok(ev, os_key) and pix_ok and hash_ok and left == []
        return {
            "id": "frame-origin-png", "requirement": "E00-REQ-22, E00-REQ-23",
            "expected": "PNG encodes altered pixel (3,1) cyan from confined testchild.altered with matching hash",
            "observed": {
                "exit_code": code, "sandbox_ok": _sandbox_verdict_ok(ev, os_key),
                "hash_ok": hash_ok, "reported_sha": ev["frame_sha"] if ev else None,
                "expected_altered_sha": alt_sha, "no_leftover": left == [],
                "stderr_lines": len(err.splitlines()), "pixels": details,
            },
            "outcome": "passed" if ok else "failed",
        }
