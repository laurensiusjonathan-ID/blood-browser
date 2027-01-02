"""Isolated desktop and headless PNG baseline harness (E00-S8, E00-REQ-22 to E00-REQ-26).

Builds release binaries of browser.renderer, browser.desktop and browser.headless,
runs sequential measurements with the sandbox active, verifies confinement and
output pixels from outside the app, saves raw samples first to baseline_raw.json,
then computes statistics strictly from valid raw samples into baseline.json.

Smoke mode: `python3 tools/baseline.py --runs 3 --settle 2` (reports `incomplete`,
never `passed`; used by tests and normal CI).
Full baseline: `python3 tools/baseline.py --runs 30 --settle 30`.

Exit codes: 0 complete baseline passed (or smoke checks all passed with report
marked incomplete/untested), 1 any check failed, 3 required OS tool or macOS
TCC permission unavailable.
"""

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import baseline_origin as bo  # noqa: E402
import baseline_runs as br  # noqa: E402
import baseline_stats as bs  # noqa: E402
import baseline_sys as bsys  # noqa: E402
import common  # noqa: E402
import frame_checks as fc  # noqa: E402
import frame_platforms as fp  # noqa: E402
import png_probe  # noqa: E402
import png_system  # noqa: E402
import window_probe  # noqa: E402

XVFB_GUARD = "BASELINE_UNDER_XVFB"
XVFB_SCREEN = window_probe.XVFB_SCREEN
DEFAULT_FRAME_SIZE = (448, 284)
BIN_DIR = common.ROOT / "out" / "bin"


def _build_release_one(compiler, entry, out_bin):
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    result = common.run_child([compiler, "build", "--release", entry, "-o", str(out_bin)], cwd=common.ROOT)
    if result.returncode != 0 or not out_bin.is_file():
        sys.stderr.write(result.stdout.decode("utf-8", "replace"))
        sys.stderr.write(result.stderr.decode("utf-8", "replace"))
        return False, f"build failed (exit {result.returncode})"
    return True, str(out_bin.relative_to(common.ROOT)) if out_bin.is_relative_to(common.ROOT) else str(out_bin)


def build_binaries(modes, args, cases):
    """Build needed release binaries one at a time, plus confined testchild.altered."""
    compiler = common.compiler_path()
    targets = {
        "renderer": Path(args.renderer).resolve() if args.renderer else BIN_DIR / "baseline-renderer",
        "altered": BIN_DIR / "baseline-altered-renderer",
    }
    if "desktop" in modes:
        targets["desktop"] = Path(args.desktop_bin).resolve() if args.desktop_bin else BIN_DIR / "baseline-desktop"
    if "png" in modes:
        targets["headless"] = Path(args.headless_bin).resolve() if args.headless_bin else BIN_DIR / "baseline-headless"

    to_build = []
    if not args.renderer:
        to_build.append(("renderer", "browser.renderer.main", targets["renderer"]))
    to_build.append(("altered", "testchild.altered.main", targets["altered"]))
    if "desktop" in modes and not args.desktop_bin:
        to_build.append(("desktop", "browser.desktop.main", targets["desktop"]))
    if "png" in modes and not args.headless_bin:
        to_build.append(("headless", "browser.headless.main", targets["headless"]))

    built_info = {}
    ok_all = True
    for name, entry, path in to_build:
        ok, detail = _build_release_one(compiler, entry, path)
        built_info[name] = detail
        ok_all = ok_all and ok
        if not ok:
            break
    for name, path in targets.items():
        if not path.is_file():
            built_info[name] = f"missing binary: {path}"
            ok_all = False
        elif name not in built_info:
            built_info[name] = "provided_override"
    cases.append({
        "id": "build-release",
        "requirement": "E00-REQ-22",
        "expected": "release binaries built and available",
        "observed": built_info,
        "outcome": "passed" if ok_all else "failed",
    })
    return targets if ok_all else None


def _make_config(host, mode, frame_size, scale_milli, settle_s=None):
    w, h = frame_size
    if mode == "desktop" and host["os"] == "linux":
        cache_state = {
            "state": "warm_shader_cache_private_dir",
            "how_ensured": (
                "private XDG_CACHE_HOME and MESA_SHADER_CACHE_DIR created by the harness and "
                "removed on exit; filled by one unmeasured warmup run (frame-origin-desktop at "
                "the same window and viewport size) before measured runs; fresh process per run; "
                "OS page cache warm after build"
            ),
        }
    elif mode == "desktop":
        cache_state = {
            "state": "warm_shader_cache_system_metal",
            "how_ensured": (
                "one unmeasured warmup run (frame-origin-desktop at the same window and viewport "
                "size) before measured runs; private XDG_CACHE_HOME created and removed on exit, "
                "but macOS system Metal shader cache is not under harness control; fresh process per run"
            ),
        }
    else:
        cache_state = {
            "state": "warm_fs_cold_process",
            "how_ensured": (
                "fresh process per run with clean minimal environment and disposable temp output "
                "directory; OS page cache warm after build; PNG mode does not initialize GPU or shader caches"
            ),
        }
    cfg = {
        "os": host["os"],
        "os_version": host["os_version"],
        "arch": host["arch"],
        "cpu": host["cpu"],
        "memory_bytes": host["memory_bytes"],
        "mode": mode,
        "build_type": "release",
        "revision": host["revision"],
        "git_dirty": host["git_dirty"],
        "scale": round(scale_milli / 1000.0, 3) if scale_milli else 1.0,
        "font": "OutlineText (ui built-in, advance 8.5pt)" if mode == "desktop" else "none (synthetic pattern)",
        "viewport": f"{w}x{h}",
        "cache_state": cache_state,
        "device_class": host["device_class"],
        "device_note": host["device_note"],
        "frame_kind": host["frame_kind"],
        "thresholds": host["thresholds"],
    }
    if mode == "desktop":
        cfg["window_pt"] = f"{br.DEFAULT_W_PT}x{br.DEFAULT_H_PT}"
        cfg["settle_s"] = settle_s
    return cfg


def reexec_under_xvfb(args):
    cmd = ["xvfb-run", "-a", "-s", XVFB_SCREEN, sys.executable, str(Path(__file__).resolve()), *args]
    env = {**os.environ, XVFB_GUARD: "1"}
    wrapper = subprocess.Popen(cmd, env=env, start_new_session=True)
    try:
        return wrapper.wait()
    finally:
        if wrapper.poll() is None:
            try:
                os.killpg(wrapper.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            wrapper.wait()


def _finalize_groups(groups, os_key, expected_sha, frame_size, settle_s):
    for g in groups.values():
        mode = g["config"]["mode"]
        if mode == "desktop":
            s_stat = bs.summarize_series(g["raw_samples"]["startup"], "desktop_startup", os_key, expected_sha, frame_size)
            m_stat = bs.summarize_series(
                g["raw_samples"]["memory"], "desktop_memory", os_key, expected_sha, frame_size, settle_s=settle_s
            )
            g["statistics"] = {"startup": s_stat, "memory": m_stat}
            g["status"] = "complete" if (s_stat["complete"] and m_stat["complete"]) else "incomplete"
        else:
            d_stat = bs.summarize_series(g["raw_samples"]["duration"], "png_duration", os_key, expected_sha, frame_size)
            m_stat = bs.summarize_series(g["raw_samples"]["memory"], "png_memory", os_key, expected_sha, frame_size)
            g["statistics"] = {"duration": d_stat, "memory": m_stat}
            g["status"] = "complete" if (d_stat["complete"] and m_stat["complete"]) else "incomplete"


def _append_cases(cases, groups, modes, os_key, args, is_smoke, host, expected_sha,
                  tcc_untested_reason, png_audit, png_mem_method, png_floor, overrides=()):
    prov_ok = host["baseline_eligible"]
    cases.append({
        "id": "baseline-provenance",
        "requirement": "E00-REQ-22",
        "expected": "clean git tree and valid pinned toolchain",
        "observed": {
            "revision": host["revision"],
            "git_dirty": host["git_dirty"],
            "pin_valid": host["pin_valid"],
            "pin_version": host["pin_version"],
            "baseline_eligible": prov_ok,
        },
        "outcome": "passed" if prov_ok else ("untested" if is_smoke else "failed"),
    })
    both_modes = set(modes) == {"desktop", "png"}
    if overrides or not both_modes:
        reasons = [f"binary_override:{flag}" for flag in overrides]
        if not both_modes:
            reasons.append(f"single_mode:{','.join(modes)}")
        cases.append({
            "id": "baseline-configuration-scope",
            "requirement": "E00-REQ-22",
            "expected": "both desktop and png modes run with workspace release binaries and no overrides",
            "observed": {"status": "incomplete", "reasons": reasons},
            "outcome": "untested",
        })
    need = args.runs if is_smoke else bs.MIN_BASELINE_RUNS
    if "desktop" in modes:
        if tcc_untested_reason:
            desk = groups.get(f"{os_key}_desktop") or {}
            desk_stats = desk.get("statistics") or {}
            desk_raw = desk.get("raw_samples") or {}
            for cid, req, skey in (
                ("frame-origin-desktop", "E00-REQ-22, E00-REQ-23", None),
                ("desktop-startup", "E00-REQ-24", "startup"),
                ("desktop-memory", "E00-REQ-25", "memory"),
            ):
                if any(c["id"] == cid for c in cases):
                    continue
                if skey is None:
                    cases.append({
                        "id": cid, "requirement": req, "expected": f"{need} valid desktop runs",
                        "observed": {"untested_reason": tcc_untested_reason}, "outcome": "untested",
                    })
                    continue
                stats = desk_stats.get(skey) or {}
                samples = desk_raw.get(skey) or []
                if stats.get("valid_runs", 0) >= need:
                    outcome, obs = "passed", stats
                elif any(not s.get("valid") for s in samples):
                    outcome, obs = "failed", stats
                else:
                    outcome = "untested"
                    obs = {**stats, "untested_reason": tcc_untested_reason}
                cases.append({
                    "id": cid, "requirement": req, "expected": f"{need} valid desktop runs",
                    "observed": obs, "outcome": outcome,
                })
        elif f"{os_key}_desktop" in groups:
            st = groups[f"{os_key}_desktop"]["statistics"]["startup"]
            me = groups[f"{os_key}_desktop"]["statistics"]["memory"]
            cases.append({
                "id": "desktop-startup", "requirement": "E00-REQ-24",
                "expected": f"{need} valid runs with p95 latency", "observed": st,
                "outcome": "passed" if st["valid_runs"] >= need else "failed",
            })
            cases.append({
                "id": "desktop-memory", "requirement": "E00-REQ-25",
                "expected": f"{need} valid runs at {args.settle}s settle", "observed": me,
                "outcome": "passed" if me["valid_runs"] >= need else "failed",
            })
    png_audit_unavailable = os_key == "linux" and bool(png_audit) and not png_audit.get("available")
    if "png" in modes and f"{os_key}_png" in groups:
        du = groups[f"{os_key}_png"]["statistics"]["duration"]
        pm = groups[f"{os_key}_png"]["statistics"]["memory"]
        sandbox_evidence = "external_strace_audit" if os_key == "linux" else "controller_only"
        du_obs = dict(du)
        pm_obs = {**pm, "memory_method": png_mem_method, "floor_peak_rss_bytes": png_floor}
        if png_audit_unavailable:
            reason = ",".join(png_audit.get("reasons") or ["audit_unavailable"])
            du_obs["untested_reason"] = reason
            pm_obs["untested_reason"] = reason
            du_out = pm_out = "untested"
        else:
            du_out = "passed" if du["valid_runs"] >= need else "failed"
            pm_out = "untested" if png_mem_method is None else ("passed" if pm["valid_runs"] >= need else "failed")
        cases.append({
            "id": "png-duration", "requirement": "E00-REQ-26",
            "expected": f"{need} valid runs with p95 elapsed time", "observed": du_obs, "outcome": du_out,
            "sandbox_evidence": sandbox_evidence,
        })
        cases.append({
            "id": "png-memory", "requirement": "E00-REQ-26",
            "expected": f"{need} valid runs with peak process memory",
            "observed": pm_obs,
            "outcome": pm_out,
            "sandbox_evidence": sandbox_evidence,
        })
    if groups:
        hash_ok, by_mode, hash_problems = bs.check_cross_mode_hashes(groups, expected_sha)
        untested_modes = set()
        if tcc_untested_reason:
            untested_modes.add("desktop")
        if png_audit_unavailable:
            untested_modes.add("png")
        if hash_ok:
            hash_out = "passed"
        elif untested_modes and all(
            by_mode.get(m) == [expected_sha] for m in by_mode if m not in untested_modes
        ):
            hash_out = "untested"
        else:
            hash_out = "failed"
        cases.append({
            "id": "frame-hash-match", "requirement": "E00-REQ-22, E00-REQ-23",
            "expected": f"identical FNV-1a frame hash {expected_sha} across modes matching reference.json",
            "observed": {"expected_sha": expected_sha, "by_mode": by_mode, "problems": hash_problems},
            "outcome": hash_out,
        })
    if is_smoke:
        cases.append({
            "id": "baseline-sample-requirement", "requirement": "E00-REQ-24, E00-REQ-25, E00-REQ-26",
            "expected": "at least 30 valid runs per series and 30s desktop settle for a complete baseline",
            "observed": {
                "status": "incomplete",
                "reason": f"smoke mode ({args.runs} runs, {args.settle}s settle); fewer than 30 valid runs is incomplete",
            },
            "outcome": "untested",
        })


def run_baseline(args):
    os_key = common.os_key()
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    if not modes or set(modes) - {"desktop", "png"}:
        common.die(2, f"invalid --modes: {args.modes!r} (expected subset of desktop,png)")
    if args.runs < 1 or args.settle < 0:
        common.die(2, "--runs must be >= 1 and --settle >= 0")

    out_dir = Path(args.out) if args.out else common.ROOT / "out" / os_key
    screens_dir = out_dir / "screens"
    screens_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / "baseline.json"
    raw_path = out_dir / "baseline_raw.json"
    report_path.unlink(missing_ok=True)
    raw_path.unlink(missing_ok=True)
    for p in screens_dir.glob("baseline_*.png"):
        p.unlink()

    if os_key == "linux" and "desktop" in modes and os.environ.get(XVFB_GUARD) != "1":
        if not shutil.which("xvfb-run"):
            common.die(3, "xvfb_missing: xvfb-run is required for desktop baseline on Linux")
        return reexec_under_xvfb(args._raw_argv)

    is_smoke = args.runs < bs.MIN_BASELINE_RUNS or args.settle < bs.MIN_SETTLE_S
    overrides = [
        flag for flag, val in (
            ("--renderer", args.renderer),
            ("--desktop-bin", args.desktop_bin),
            ("--headless-bin", args.headless_bin),
        )
        if val
    ]
    both_modes = set(modes) == {"desktop", "png"}
    full_scope = (not overrides) and both_modes
    host = bsys.collect_host_info(os_key)
    cases, groups = [], {}
    frame_state = {"size": None, "scale_milli": 1000, "titlebar_milli": 0}
    budget = {"remaining": bs.MAX_REPLACEMENTS, "used": 0}
    tool_untested = False
    tcc_untested_reason = None
    png_audit = png_floor = png_mem_method = unexpected_error = None
    cache_tmp = (
        tempfile.TemporaryDirectory(prefix="baseline-cache-", ignore_cleanup_errors=True)
        if "desktop" in modes else None
    )
    cache_dir = Path(cache_tmp.name) if cache_tmp else None

    def cur_size():
        return frame_state["size"] or DEFAULT_FRAME_SIZE

    def cur_sha():
        w, h = cur_size()
        return fc.fnv1a64(fc.expected_pattern_bytes(w, h))

    def _run_into(kind, target_runs, runner, target_list, on_sample):
        ret = br.run_series(
            kind, target_runs, os_key, runner, cur_sha, cur_size, budget,
            samples=target_list, on_sample=on_sample,
        )
        if ret is not target_list and ret:
            target_list.extend(ret)
            on_sample()
        return target_list

    try:
        bins = build_binaries(modes, args, cases)
        if bins is not None:
            if "desktop" in modes:
                conn, save_state = None, {}
                startup_raw, memory_raw = [], []
                desktop_key = f"{os_key}_desktop"

                def register_desktop():
                    if desktop_key not in groups and (startup_raw or memory_raw):
                        groups[desktop_key] = {
                            "config": _make_config(host, "desktop", cur_size(), frame_state["scale_milli"], args.settle),
                            "raw_samples": {"startup": startup_raw, "memory": memory_raw},
                            "statistics": {},
                        }

                try:
                    if os_key == "linux":
                        import x11

                        fp.set_linux_scale(1)
                        conn = x11.X11()
                    # Unmeasured warmup + frame-origin check (Decision 1 & 3): fills private shader cache.
                    cases.append(bo.run_frame_origin_desktop(bins, os_key, conn, screens_dir, frame_state, cache_dir))
                    _run_into(
                        "desktop_startup", args.runs,
                        lambda i: br.run_desktop_startup_once(
                            i, bins, os_key, conn, screens_dir, save_state, frame_state, cache_dir
                        ),
                        startup_raw, register_desktop,
                    )
                    _run_into(
                        "desktop_memory", args.runs,
                        lambda i: br.run_desktop_memory_once(
                            i, bins, os_key, conn, args.settle, screens_dir, save_state, frame_state, cache_dir
                        ),
                        memory_raw, register_desktop,
                    )
                except br.TccBlocked as e:
                    tcc_untested_reason = str(e)
                    tool_untested = True
                finally:
                    if conn is not None and not isinstance(sys.exc_info()[1], (SystemExit, KeyboardInterrupt)):
                        conn.close()

            if "png" in modes:
                w, h = cur_size()
                expected_bytes = fc.expected_pattern_bytes(w, h)
                expected_sha = fc.fnv1a64(expected_bytes)
                png_env = png_system.minimal_env()
                cases.append(bo.run_frame_origin_png(bins, os_key, w, h, png_env))
                if os_key == "linux":
                    png_audit = bsys.audit_png_linux(
                        bins["headless"], bins["renderer"], w, h, expected_bytes, expected_sha, png_env
                    )
                    if not png_audit.get("available"):
                        tool_untested = True
                else:
                    png_audit = {
                        "available": False,
                        "verified": None,
                        "method": "macos_controller_sandbox_check_only",
                        "reasons": ["no_external_audit_on_macos"],
                    }
                dur_raw, mem_raw = [], []
                png_key = f"{os_key}_png"

                def register_png():
                    if png_key not in groups and (dur_raw or mem_raw):
                        groups[png_key] = {
                            "config": _make_config(host, "png", (w, h), frame_state["scale_milli"]),
                            "raw_samples": {"duration": dur_raw, "memory": mem_raw},
                            "statistics": {},
                            "external_audit": png_audit,
                            "memory_method": png_mem_method,
                            "floor_peak_rss_bytes": png_floor,
                        }

                if os_key == "linux" and not png_audit.get("available"):
                    groups[png_key] = {
                        "config": _make_config(host, "png", (w, h), frame_state["scale_milli"]),
                        "raw_samples": {"duration": dur_raw, "memory": mem_raw},
                        "statistics": {},
                        "external_audit": png_audit,
                        "memory_method": None,
                        "floor_peak_rss_bytes": None,
                    }
                else:
                    _run_into(
                        "png_duration", args.runs,
                        lambda i: br.run_png_once(i, bins, w, h, expected_bytes, png_env, png_audit, memory=False),
                        dur_raw, register_png,
                    )
                    png_mem_method = png_probe.memory_method_name()
                    if png_mem_method is None:
                        tool_untested = True
                    else:
                        png_floor = png_probe.measure_floor(png_env)
                        if png_key in groups:
                            groups[png_key]["memory_method"] = png_mem_method
                            groups[png_key]["floor_peak_rss_bytes"] = png_floor
                        _run_into(
                            "png_memory", args.runs,
                            lambda i: br.run_png_once(i, bins, w, h, expected_bytes, png_env, png_audit, memory=True),
                            mem_raw, register_png,
                        )
                    if png_key in groups:
                        groups[png_key]["memory_method"] = png_mem_method
                        groups[png_key]["floor_peak_rss_bytes"] = png_floor
    except Exception as exc:  # noqa: BLE001
        unexpected_error = f"{type(exc).__name__}: {exc}"
        cases.append({
            "id": "harness-runtime", "requirement": "E00-REQ-22",
            "expected": "baseline harness completes without unexpected exception",
            "observed": {"error": type(exc).__name__}, "outcome": "failed",
        })
    finally:
        w, h = cur_size()
        expected_sha = cur_sha()
        requested_meta = {
            "runs": args.runs, "settle_s": args.settle, "modes": modes,
            "smoke_mode": is_smoke, "overrides": overrides, "both_modes": both_modes,
        }
        raw_payload = {
            "schema": 1, "check": "baseline_raw", "revision": host["revision"], "provenance": host,
            "frame": {"width": w, "height": h, "expected_sha": expected_sha},
            "requested": requested_meta,
            "replacements": {"used": budget["used"], "max": bs.MAX_REPLACEMENTS},
            "groups": {k: {"config": g["config"], "raw_samples": g["raw_samples"]} for k, g in groups.items()},
        }
        try:
            raw_path.write_text(json.dumps(raw_payload, indent=2) + "\n")

            _finalize_groups(groups, os_key, expected_sha, (w, h), args.settle)
            _append_cases(
                cases, groups, modes, os_key, args, is_smoke, host, expected_sha,
                tcc_untested_reason, png_audit, png_mem_method, png_floor, overrides=overrides,
            )
            all_complete = bool(groups) and all(g["status"] == "complete" for g in groups.values())
            any_failed = any(c["outcome"] == "failed" for c in cases)
            if any_failed:
                baseline_status = "failed"
            elif all_complete and host["baseline_eligible"] and full_scope and not tool_untested:
                baseline_status = "complete"
            else:
                baseline_status = "incomplete"

            methods = {
                "p95": bs.P95_METHOD, "median": bs.MEDIAN_METHOD,
                "outliers": bs.OUTLIER_POLICY, "png_child_memory": bs.CHILD_MEMORY_NOTE,
                "desktop_memory_limit": (
                    "a helper that detaches from the process tree, changes its process group "
                    "and clears its environment is not counted"
                ),
            }
            report_data = {
                "schema": 1, "check": "baseline", "outcome": common.overall(cases),
                "baseline_status": baseline_status, "revision": host["revision"],
                "platform": common.platform_info(), "provenance": host,
                "frame": {"width": w, "height": h, "expected_sha": expected_sha},
                "requested": requested_meta,
                "replacements": {"used": budget["used"], "max": bs.MAX_REPLACEMENTS},
                "methods": methods, "groups": groups, "cases": cases,
            }
            integrity_problems = bs.verify_report_stats(report_data)
            cases.append({
                "id": "stats-integrity", "requirement": "E00-REQ-22, E00-REQ-23",
                "expected": "all reported statistics match values recomputed strictly from raw_samples",
                "observed": "verified" if not integrity_problems else integrity_problems,
                "outcome": "passed" if not integrity_problems else "failed",
            })
            outcome = common.overall(cases)
            if outcome == "failed":
                baseline_status = "failed"
            common.write_report(
                report_path, "baseline", outcome, cases,
                baseline_status=baseline_status, provenance=host,
                frame={"width": w, "height": h, "expected_sha": expected_sha},
                requested=requested_meta,
                replacements={"used": budget["used"], "max": bs.MAX_REPLACEMENTS},
                methods=methods, groups=groups, raw_samples_file=raw_path.name,
                screenshots=sorted(p.name for p in screens_dir.glob("baseline_*.png")),
            )
        finally:
            if cache_tmp is not None:
                cache_tmp.cleanup()

    for c in cases:
        if c["outcome"] == "failed":
            print(f"FAIL {c['id']}: {json.dumps(c['observed'])[:300]}", file=sys.stderr)
    if unexpected_error:
        print(f"baseline: unexpected error: {unexpected_error}", file=sys.stderr)
    print(f"baseline: status={baseline_status} outcome={outcome} runs={args.runs} settle={args.settle}s "
          f"replacements={budget['used']}/{bs.MAX_REPLACEMENTS}")
    for gname, g in groups.items():
        st = g["statistics"]
        if g["config"]["mode"] == "desktop":
            s, m = st["startup"], st["memory"]
            print(f"  {gname}: startup p95={s['p95_startup_to_input_ms']}ms "
                  f"({s['valid_runs']}/{s['attempted_runs']} valid, {s['excluded_runs']} excluded); "
                  f"memory median={m['median_combined_memory_bytes']}B "
                  f"rss_median={m['median_combined_rss_bytes']}B "
                  f"idle_cpu_median={m['median_idle_cpu_s']}s "
                  f"({m['valid_runs']}/{m['attempted_runs']} valid, {m['excluded_runs']} excluded)")
        else:
            d, m = st["duration"], st["memory"]
            print(f"  {gname}: duration p95={d['p95_duration_ms']}ms "
                  f"({d['valid_runs']}/{d['attempted_runs']} valid, {d['excluded_runs']} excluded); "
                  f"peak_rss p95={m['p95_peak_rss_bytes']}B "
                  f"({m['valid_runs']}/{m['attempted_runs']} valid, {m['excluded_runs']} excluded)")

    if any(c["outcome"] == "failed" for c in cases):
        return 1
    if tool_untested or (not is_smoke and outcome != "passed"):
        return 3
    return 0


def main(argv=None):
    common.exit_on_signals()
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    parser = argparse.ArgumentParser(prog="baseline.py", description=__doc__)
    parser.add_argument("--runs", type=int, default=30, help="valid runs per series (default 30; smoke 3)")
    parser.add_argument("--modes", default="desktop,png", help="comma-separated modes: desktop,png")
    parser.add_argument("--settle", type=float, default=30, help="desktop memory settle seconds (default 30; smoke 2)")
    parser.add_argument("--out", help="report directory (default out/<os>)")
    parser.add_argument("--renderer", help="override renderer binary path (still verified by controller)")
    parser.add_argument("--desktop-bin", help="override prebuilt desktop binary path")
    parser.add_argument("--headless-bin", help="override prebuilt headless binary path")
    args = parser.parse_args(raw_argv)
    args._raw_argv = raw_argv
    return run_baseline(args)


if __name__ == "__main__":
    sys.exit(main())
