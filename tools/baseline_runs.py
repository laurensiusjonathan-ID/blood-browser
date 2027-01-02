"""Single-run drivers and series runner for desktop and PNG baselines (E00-S8)."""

import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

import baseline_stats as bs
import baseline_sys as bsys
import common
import frame_checks as fc
import frame_platforms as fp
import png_probe
import png_system
import pngread
import window_checks as wc
import window_probe

DEFAULT_W_PT, DEFAULT_H_PT = 480, 360
TYPED_CHAR = "a"


class TccBlocked(Exception):
    """macOS Accessibility or Screen Recording permission denied."""


class BaselineApp(window_probe.App):
    """browser.desktop --baseline-probe runner with cursor-tracked events."""

    def __init__(self, argv, env):
        super().__init__(argv, env)
        self.cursor = 0

    def next_event(self, name, timeout=15.0, predicate=None):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                for i in range(self.cursor, len(self.lines)):
                    ev = bs.parse_desktop_event(self.lines[i])
                    if ev and ev["event"] == name and (predicate is None or predicate(ev)):
                        self.cursor = i + 1
                        return ev
            if self.proc.poll() is not None:
                break
            time.sleep(0.005)
        return None

    def finish(self, timeout=10.0, typed=""):
        """Wait for clean exit, join stdout/stderr threads, and verify zero leaks/leftovers."""
        try:
            rc = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.kill()
            return -1, False, False
        self._t_out.join(timeout=2.0)
        self._t_err.join(timeout=2.0)
        pipes_closed = not (self._t_out.is_alive() or self._t_err.is_alive())
        no_leftovers = pipes_closed and not window_probe.processes_with_mark(self.mark)
        no_leaks = not bs.desktop_log_leaks(self.lines, self.err_lines, typed)
        return rc, no_leftovers, no_leaks

    def kill(self):
        """Stop the app, its process group, and any marked descendant (EPERM-safe on macOS)."""
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        for pid in window_probe.processes_with_mark(self.mark):
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        self._t_out.join(timeout=1.0)
        self._t_err.join(timeout=1.0)
        for thread, pipe in ((self._t_out, self.proc.stdout), (self._t_err, self.proc.stderr)):
            if pipe and not thread.is_alive():
                try:
                    pipe.close()
                except OSError:
                    pass


def _extract_error(err_lines, prefix):
    for line in reversed(err_lines):
        if line.startswith(prefix):
            return line[len(prefix):].strip()
    return None


def _desktop_env(os_key, cache_dir=None):
    env = fp.linux_env() if os_key == "linux" else common.child_env()
    if cache_dir is not None:
        cache_path = Path(cache_dir)
        cache_path.mkdir(parents=True, exist_ok=True)
        env["XDG_CACHE_HOME"] = str(cache_path)
        if os_key == "linux":
            mesa_dir = cache_path / "mesa_shader_cache"
            mesa_dir.mkdir(parents=True, exist_ok=True)
            env["MESA_SHADER_CACHE_DIR"] = str(mesa_dir)
    return env


def _grab_and_compare_desktop(os_key, conn, pid, ready_ev, expected_bytes, screens_dir, save_state):
    """Grab the desktop window and compare every pixel in the page area against S2."""
    rect = ready_ev["rect"]
    w, h = ready_ev["width"], ready_ev["height"]
    scale_milli = ready_ev["scale_milli"]
    titlebar_milli = ready_ev["titlebar_milli"]
    exp_rect = fc.expected_page_rect(ready_ev["w"], ready_ev["h"], scale_milli, titlebar_milli)
    rect_ok = (rect == exp_rect and rect[2] == w and rect[3] == h)

    if os_key == "linux":
        import x11

        sw, sh = x11.screen_size()
        deadline = time.monotonic() + 2.0
        result = None
        rgb = None
        while True:
            rgb = x11.grab_rgb(os.environ["DISPLAY"], sw, sh)
            if rect[0] + rect[2] <= sw and rect[1] + rect[3] <= sh:
                result = fc.compare_rect(
                    rgb, sw, (rect[0], rect[1], rect[0] + rect[2], rect[1] + rect[3]),
                    expected_bytes, tol=0,
                )
                if result["matches"]:
                    break
            if time.monotonic() >= deadline:
                break
            time.sleep(0.05)
        if result is None:
            return False, rect[2] * rect[3], rect_ok, "capture_too_small"
        if result["matches"] and not save_state.get("ok"):
            wc.write_png(screens_dir / "baseline_desktop.png", sw, sh, rgb)
            save_state["ok"] = True
        elif not result["matches"] and not save_state.get("bad"):
            wc.write_png(screens_dir / "baseline_desktop_failed.png", sw, sh, rgb)
            save_state["bad"] = True
        return result["matches"] and rect_ok, result["bad_count"], rect_ok, "none"

    import macwin

    grab_path = screens_dir / "baseline_mac_tmp.png"
    try:
        x, y, bw, bh = macwin.window_bounds(pid)
        extra = bh - DEFAULT_H_PT
        if bw != DEFAULT_W_PT or extra < 0:
            extra = 0
        deadline = time.monotonic() + 2.0
        result = None
        profile = "none"
        while True:
            grab_path.unlink(missing_ok=True)
            macwin.capture_region(x, y + extra, bw, bh - extra, grab_path)
            gw, gh, rgb = wc.read_png(grab_path)
            profile = fc.png_profile_name(grab_path.read_bytes())
            if rect[0] + rect[2] <= gw and rect[1] + rect[3] <= gh:
                result = fc.compare_rect(
                    rgb, gw, (rect[0], rect[1], rect[0] + rect[2], rect[1] + rect[3]),
                    expected_bytes, tol=2, convert=fc.profile_converter(profile),
                )
                if result["matches"]:
                    break
            if time.monotonic() >= deadline:
                break
            time.sleep(0.05)
        if result is None:
            return False, rect[2] * rect[3], rect_ok, profile
        if result["matches"] and not save_state.get("ok"):
            shutil.copyfile(grab_path, screens_dir / "baseline_desktop.png")
            save_state["ok"] = True
        elif not result["matches"] and not save_state.get("bad"):
            shutil.copyfile(grab_path, screens_dir / "baseline_desktop_failed.png")
            save_state["bad"] = True
        return result["matches"] and rect_ok, result["bad_count"], rect_ok, profile
    except macwin.MacWinError as e:
        if e.errclass.startswith("tcc_"):
            raise TccBlocked(f"{e.errclass}: {e.detail}") from None
        return False, rect[2] * rect[3], rect_ok, f"error:{e.errclass}"
    finally:
        grab_path.unlink(missing_ok=True)


def _base_desktop_sample(attempt, ready, app, renderer_bin=None):
    sample = {
        "attempt": attempt,
        "exit_code": None,
        "sandbox": None,
        "sandbox_error": None,
        "sandbox_os": None,
        "sandbox_layers": None,
        "sandbox_abi": None,
        "renderer_pid": None,
        "width": None,
        "height": None,
        "frame_sha": None,
        "scale_milli": None,
        "titlebar_milli": None,
        "field_focused": False,
        "pixels_matched": False,
        "mismatched_pixels": None,
        "external_sandbox": {"verified": False, "reasons": ["no_ready_event"]},
        "no_leftover_processes": False,
        "no_log_leaks": False,
    }
    if ready:
        sample.update(
            sandbox=ready["sandbox"],
            sandbox_os=ready["sandbox_os"],
            sandbox_layers=ready["sandbox_layers"],
            sandbox_abi=ready["sandbox_abi"],
            renderer_pid=ready["renderer_pid"],
            width=ready["width"],
            height=ready["height"],
            frame_sha=ready["frame_sha"],
            scale_milli=ready["scale_milli"],
            titlebar_milli=ready["titlebar_milli"],
            field_focused=ready["focused"],
        )
    else:
        rc, no_left, _ = app.finish(timeout=5.0)
        left_r = bsys.live_processes_of([renderer_bin]) if renderer_bin else []
        if left_r:
            bsys.stop_processes_of(renderer_bin)
        err = _extract_error(app.err_lines, "desktop: ")
        sample["exit_code"] = rc
        sample["leftover_renderers"] = left_r
        sample["no_leftover_processes"] = no_left and left_r == []
        if err and err.startswith("sandbox_refused:"):
            sample["sandbox"] = "refused"
            sample["sandbox_error"] = err
        else:
            sample["sandbox"] = "failed"
            sample["sandbox_error"] = err or "no_ready_event"
    return sample


def run_desktop_startup_once(attempt, bins, os_key, conn, screens_dir, save_state, frame_state, cache_dir=None):
    """One short desktop run measuring spawn -> accepted first key on one monotonic clock."""
    env = _desktop_env(os_key, cache_dir)
    argv = [str(bins["desktop"]), "--baseline-probe", "--renderer", str(bins["renderer"])]
    t_spawn = time.monotonic_ns()
    app = BaselineApp(argv, env)
    checked_leftovers = False
    try:
        ready = app.next_event("ready", timeout=15.0)
        t_ready = time.monotonic_ns()
        sample = _base_desktop_sample(attempt, ready, app, bins["renderer"])
        if not ready:
            checked_leftovers = True
            return sample

        w, h = ready["width"], ready["height"]
        if frame_state["size"] is None:
            frame_state["size"] = (w, h)
            frame_state["scale_milli"] = ready["scale_milli"]
            frame_state["titlebar_milli"] = ready["titlebar_milli"]

        t_type_start = time.monotonic_ns()
        wid = None
        if os_key == "linux":
            import x11

            wid = x11.wait_for_window(app.proc.pid, timeout=10.0)
            conn.move_window(wid, 0, 0)
            conn.focus_window(wid)
            x11.type_key(TYPED_CHAR)
        else:
            import macwin

            try:
                macwin.focus_app(app.proc.pid)
                macwin.type_text(TYPED_CHAR)
            except macwin.MacWinError as e:
                if e.errclass.startswith("tcc_"):
                    raise TccBlocked(f"{e.errclass}: {e.detail}") from None
                sample["input_error"] = f"{e.errclass}: {e.detail}"
        t_type_done = time.monotonic_ns()

        fc_ev = app.next_event("first_char", timeout=5.0, predicate=lambda e: e.get("len") == 1)
        t_first_char = time.monotonic_ns()

        # The /proc-or-ps scan and the pattern computation are harness work, so
        # they run after t_first_char and must never delay the typed key; the
        # renderer is still alive here. The check stays required for a valid
        # run and also happens when first_char never arrives.
        expected_bytes = fc.expected_pattern_bytes(w, h)
        ext = bsys.verify_desktop_renderer_external(app.proc.pid, ready["renderer_pid"], len(expected_bytes), os_key)
        sample["external_sandbox"] = ext

        sample["first_char_accepted"] = fc_ev is not None
        sample["harness_ready_ms"] = round((t_ready - t_spawn) / 1e6, 3)
        sample["harness_input_tool_ms"] = round((t_type_done - t_type_start) / 1e6, 3)
        sample["app_ready_ms"] = round(ready["ready_us"] / 1000.0, 3)
        sample["app_sandbox_ms"] = round(ready["sandbox_us"] / 1000.0, 3)
        sample["app_render_ms"] = round(ready["render_us"] / 1000.0, 3)
        if fc_ev is not None:
            sample["startup_to_input_ms"] = round((t_first_char - t_spawn) / 1e6, 3)
            sample["app_first_char_ms"] = round(fc_ev["t_us"] / 1000.0, 3)
            sample["app_input_ms"] = round(fc_ev["input_us"] / 1000.0, 3)
        else:
            sample["startup_to_input_ms"] = None

        matched, bad_count, rect_ok, profile = _grab_and_compare_desktop(
            os_key, conn, app.proc.pid, ready, expected_bytes, screens_dir, save_state
        )
        sample["pixels_matched"] = matched
        sample["mismatched_pixels"] = bad_count
        sample["rect_as_expected"] = rect_ok
        sample["capture_profile"] = profile

        if os_key == "linux" and wid is not None:
            conn.send_wm_delete(wid)
        elif os_key == "macos":
            import macwin

            try:
                macwin.close_window(app.proc.pid)
            except macwin.MacWinError:
                pass
        rc, no_left, no_leaks = app.finish(timeout=10.0, typed=TYPED_CHAR)
        close_ev = app.next_event("close", timeout=0.5)
        left_pids, _ = bsys.discover_run_pids(app.proc.pid, app.mark, os_key)
        left_renderers = bsys.live_processes_of([bins["renderer"]])
        checked_leftovers = True
        sample["exit_code"] = rc
        sample["close_reason"] = close_ev["reason"] if close_ev else None
        sample["leftover_renderers"] = left_renderers
        sample["no_leftover_processes"] = no_left and not left_pids and left_renderers == []
        sample["no_log_leaks"] = no_leaks
        if left_renderers:
            bsys.stop_processes_of(bins["renderer"])
        return sample
    finally:
        app.kill()
        if not checked_leftovers:
            bsys.stop_processes_of(bins["renderer"])


def run_desktop_memory_once(attempt, bins, os_key, conn, settle_s, screens_dir, save_state, frame_state, cache_dir=None):
    """One desktop run settled for `settle_s` seconds measuring combined memory and idle CPU."""
    env = _desktop_env(os_key, cache_dir)
    argv = [str(bins["desktop"]), "--baseline-probe", "--renderer", str(bins["renderer"])]
    app = BaselineApp(argv, env)
    checked_leftovers = False
    try:
        ready = app.next_event("ready", timeout=15.0)
        sample = _base_desktop_sample(attempt, ready, app, bins["renderer"])
        if not ready:
            checked_leftovers = True
            return sample

        w, h = ready["width"], ready["height"]
        if frame_state["size"] is None:
            frame_state["size"] = (w, h)
            frame_state["scale_milli"] = ready["scale_milli"]
            frame_state["titlebar_milli"] = ready["titlebar_milli"]
        expected_bytes = fc.expected_pattern_bytes(w, h)

        wid = None
        if os_key == "linux":
            import x11

            wid = x11.wait_for_window(app.proc.pid, timeout=10.0)
            conn.move_window(wid, 0, 0)
            time.sleep(0.1)

        ext1 = bsys.verify_desktop_renderer_external(app.proc.pid, ready["renderer_pid"], len(expected_bytes), os_key)
        matched, bad_count, rect_ok, profile = _grab_and_compare_desktop(
            os_key, conn, app.proc.pid, ready, expected_bytes, screens_dir, save_state
        )
        sample["pixels_matched"] = matched
        sample["mismatched_pixels"] = bad_count
        sample["rect_as_expected"] = rect_ok
        sample["capture_profile"] = profile

        t0 = time.monotonic()
        cpu0, cpu_method = bsys.snapshot_tree_cpu(app.proc.pid, app.mark, os_key)
        deadline = t0 + settle_s
        while time.monotonic() < deadline:
            if app.proc.poll() is not None:
                break
            time.sleep(min(0.25, max(0.0, deadline - time.monotonic())))
        t1 = time.monotonic()
        cpu1, _ = bsys.snapshot_tree_cpu(app.proc.pid, app.mark, os_key)

        ext2 = bsys.verify_desktop_renderer_external(app.proc.pid, ready["renderer_pid"], len(expected_bytes), os_key)
        sample["external_sandbox"] = ext2 if ext1.get("verified") else ext1
        mem = bsys.measure_tree_memory(app.proc.pid, ready["renderer_pid"], app.mark, os_key)
        interval = max(0.0, t1 - t0)
        if cpu0 is None or cpu1 is None or cpu1 < cpu0:
            idle_cpu_s = None
            idle_cpu_pct = None
        else:
            cpu_delta = cpu1 - cpu0
            idle_cpu_s = round(cpu_delta, 4)
            idle_cpu_pct = round(100.0 * cpu_delta / interval, 3) if interval > 0 else None
        sample.update(
            memory_method=mem["memory_method"],
            combined_memory_bytes=mem["combined_memory_bytes"],
            combined_pss_bytes=mem["combined_pss_bytes"],
            combined_rss_bytes=mem["combined_rss_bytes"],
            process_count=mem["process_count"],
            all_processes_measured=mem["all_processes_measured"],
            renderer_in_memory_sum=mem["renderer_in_memory_sum"],
            processes=mem["processes"],
            cpu_method=cpu_method,
            idle_interval_s=round(interval, 3),
            idle_cpu_s=idle_cpu_s,
            idle_cpu_pct=idle_cpu_pct,
        )

        if os_key == "linux" and wid is not None:
            conn.send_wm_delete(wid)
        elif os_key == "macos":
            import macwin

            try:
                macwin.close_window(app.proc.pid)
            except macwin.MacWinError:
                pass
        rc, no_left, no_leaks = app.finish(timeout=10.0)
        close_ev = app.next_event("close", timeout=0.5)
        left_pids, _ = bsys.discover_run_pids(app.proc.pid, app.mark, os_key)
        left_renderers = bsys.live_processes_of([bins["renderer"]])
        checked_leftovers = True
        sample["exit_code"] = rc
        sample["close_reason"] = close_ev["reason"] if close_ev else None
        sample["leftover_renderers"] = left_renderers
        sample["no_leftover_processes"] = no_left and not left_pids and left_renderers == []
        sample["no_log_leaks"] = no_leaks
        if left_renderers:
            bsys.stop_processes_of(bins["renderer"])
        return sample
    finally:
        app.kill()
        if not checked_leftovers:
            bsys.stop_processes_of(bins["renderer"])


def run_png_once(attempt, bins, width, height, expected_bytes, env, external_sandbox, *, memory=False):
    """One isolated headless PNG run (duration or independent peak RSS)."""
    with tempfile.TemporaryDirectory(prefix="baseline-png-") as tmp:
        target = Path(tmp) / f"run_{attempt}.png"
        argv = [
            str(bins["headless"]), "--isolated", "--output", str(target),
            "--width", str(width), "--height", str(height),
            "--renderer", str(bins["renderer"]),
        ]
        duration_ms = None
        peak_rss = None
        try:
            if memory:
                res = png_probe.run_measured(argv, env)
                if res is None:
                    return None
                code, out, err, peak_rss = res
            else:
                code, out, err, dur_s, _ = png_system.run_once(argv, env)
                duration_ms = round(dur_s * 1000.0, 3)
        except subprocess.TimeoutExpired:
            leftover = bsys.live_processes_of([bins["headless"], bins["renderer"]])
            if leftover:
                bsys.stop_processes_of(bins["renderer"])
            return {
                "attempt": attempt,
                "exit_code": -1,
                "sandbox": "timeout",
                "sandbox_error": "timeout",
                "external_sandbox": external_sandbox,
                "output_written": False,
                "pixels_matched": False,
                "mismatched_pixels": width * height,
                "no_leftover_processes": leftover == [],
            }
        left_procs = bsys.live_processes_of([bins["headless"], bins["renderer"]])
        no_leftover = left_procs == []
        if left_procs:
            bsys.stop_processes_of(bins["renderer"])

        out_lines = [l for l in out.decode("utf-8", "replace").splitlines() if l.strip()]
        err_lines = [l for l in err.decode("utf-8", "replace").splitlines() if l.strip()]
        ev = bs.parse_png_event(out_lines[0]) if len(out_lines) == 1 else None
        sample = {
            "attempt": attempt,
            "exit_code": code,
            "sandbox": ev["sandbox"] if ev else "refused",
            "sandbox_error": None if ev else (_extract_error(err_lines, "headless: ") or "no_json_event"),
            "sandbox_os": ev["sandbox_os"] if ev else None,
            "sandbox_layers": ev["sandbox_layers"] if ev else None,
            "sandbox_abi": ev["sandbox_abi"] if ev else None,
            "renderer_pid": ev["renderer_pid"] if ev else None,
            "width": ev["width"] if ev else None,
            "height": ev["height"] if ev else None,
            "frame_sha": ev["frame_sha"] if ev else None,
            "external_sandbox": external_sandbox,
            "output_written": target.is_file(),
            "pixels_matched": False,
            "mismatched_pixels": width * height,
            "decoded_png_sha": None,
            "no_leftover_processes": no_leftover,
        }
        if memory:
            sample["peak_rss_bytes"] = peak_rss
        else:
            sample["duration_ms"] = duration_ms
            if ev:
                sample["app_total_ms"] = round(ev["total_us"] / 1000.0, 3)
                sample["app_open_ms"] = round(ev["open_us"] / 1000.0, 3)
                sample["app_render_ms"] = round(ev["render_us"] / 1000.0, 3)
                sample["app_encode_ms"] = round(ev["encode_us"] / 1000.0, 3)

        if target.is_file():
            try:
                dw, dh, rows = pngread.decode_file(target)
                rgba = bytes(c for row in rows for px in row for c in px)
                sample["decoded_width"] = dw
                sample["decoded_height"] = dh
                sample["decoded_png_sha"] = fc.fnv1a64(rgba)
                if (dw, dh) == (width, height):
                    if rgba == expected_bytes:
                        sample["pixels_matched"] = True
                        sample["mismatched_pixels"] = 0
                    else:
                        bad = sum(
                            1 for i in range(0, len(rgba), 4)
                            if rgba[i:i + 4] != expected_bytes[i:i + 4]
                        )
                        sample["mismatched_pixels"] = bad
            except pngread.PngError as e:
                sample["decode_error"] = str(e)
        return sample


def run_series(kind, target_runs, os_key, runner, expected_sha_fn, expected_size_fn, budget,
               samples=None, on_sample=None):
    """Run sequential attempts, replacing invalid runs at most MAX_REPLACEMENTS total.

    Appends each finished attempt to `samples` immediately (and calls `on_sample`
    if provided) so completed samples survive exceptions in later attempts or series.
    """
    if samples is None:
        samples = []
    valid_count = 0
    attempt = 0
    allowed = target_runs
    while valid_count < target_runs and attempt < allowed:
        sample = runner(attempt)
        if sample is None:
            break
        expected_size = expected_size_fn()
        expected_sha = expected_sha_fn()
        ok, reasons = bs.validate_sample(sample, kind, os_key, expected_sha, expected_size)
        sample["valid"] = ok
        sample["invalid_reasons"] = reasons
        samples.append(sample)
        if on_sample is not None:
            on_sample()
        attempt += 1
        if ok:
            valid_count += 1
        else:
            if budget["remaining"] > 0:
                budget["remaining"] -= 1
                budget["used"] += 1
                allowed += 1
            elif valid_count == 0:
                break
    return samples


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
    app = BaselineApp(argv, env)
    checked_leftovers = False
    try:
        ready = app.next_event("ready", timeout=15.0)
        if not ready:
            rc, no_left, _ = app.finish(timeout=5.0)
            left_r = bsys.live_processes_of([altered_bin])
            checked_leftovers = True
            if left_r:
                bsys.stop_processes_of(altered_bin)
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
        left_r = bsys.live_processes_of([altered_bin])
        checked_leftovers = True
        if left_r:
            bsys.stop_processes_of(altered_bin)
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
            bsys.stop_processes_of(altered_bin)


def run_frame_origin_png(bins, os_key, width, height, env):
    """Unmeasured frame-origin check for headless --isolated using testchild.altered."""
    altered_bin = bins["altered"]
    alt_bytes = fc.expected_pattern_bytes(width, height, [bs.ALTERED_PIXEL])
    alt_sha = fc.fnv1a64(alt_bytes)
    with tempfile.TemporaryDirectory(prefix="baseline-origin-png-") as tmp:
        target = Path(tmp) / "origin.png"
        argv = [
            str(bins["headless"]), "--isolated", "--output", str(target),
            "--width", str(width), "--height", str(height), "--renderer", str(altered_bin),
        ]
        try:
            code, out, err, _, _ = png_system.run_once(argv, env)
        except subprocess.TimeoutExpired:
            left = bsys.live_processes_of([bins["headless"], altered_bin])
            if left:
                bsys.stop_processes_of(altered_bin)
            return {
                "id": "frame-origin-png", "requirement": "E00-REQ-22, E00-REQ-23",
                "expected": "PNG encodes altered pixel (3,1) cyan from confined testchild.altered with matching hash",
                "observed": {"error": "timeout", "leftover": left},
                "outcome": "failed",
            }
        left = bsys.live_processes_of([bins["headless"], altered_bin])
        if left:
            bsys.stop_processes_of(altered_bin)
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
