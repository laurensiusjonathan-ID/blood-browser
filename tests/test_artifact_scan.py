"""Offline unit tests for tools/artifact_scan.py with planted secrets (E00-S9)."""

import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import artifact_scan as asc  # noqa: E402
import common  # noqa: E402


def _png_chunk(ctype, body):
    ctype_b = ctype.encode("ascii")
    crc = zlib.crc32(ctype_b + body) & 0xFFFFFFFF
    return struct.pack(">I", len(body)) + ctype_b + body + struct.pack(">I", crc)


def _make_png(extra_chunks=()):
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
    raw = b"\x00\xff\x00\x00\xff"
    idat = zlib.compress(raw)
    parts = [asc.PNG_SIGNATURE, _png_chunk("IHDR", ihdr), *extra_chunks, _png_chunk("IDAT", idat), _png_chunk("IEND", b"")]
    return b"".join(parts)


class ArtifactScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artifact-scan-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_clean_json_markdown_and_png_pass(self):
        (self.tmp / "report.json").write_text(
            '{"os_version": "Ubuntu 24.04.3 LTS", "device_class": "ci_runner_not_reference_device", '
            '"note": "the runner always has one"}\n',
            encoding="utf-8",
        )
        (self.tmp / "summary.md").write_text("# Summary\nAll checks clean.\n", encoding="utf-8")
        # Include a realistic macOS dimension-only eXIf chunk and Display P3 iCCP header.
        iccp_body = b"Display P3\x00\x00" + zlib.compress(b"ICC-DATA")
        exif_body = b"MM\x00*\x00\x00\x00\x08\x00\x00"
        (self.tmp / "screen.png").write_bytes(_make_png([_png_chunk("iCCP", iccp_body), _png_chunk("eXIf", exif_body)]))

        for env in (
            {"HOME": "/home/ubuntu", "USER": "ubuntu", "LOGNAME": "ubuntu"},
            {"HOME": "/home/runner", "USER": "runner", "LOGNAME": "runner", "GITHUB_ACTOR": "octocat-dev"},
            {"HOME": "/Users/runner", "USER": "runner", "LOGNAME": "runner", "GITHUB_ACTOR": "octocat-dev"},
        ):
            count, findings = asc.scan_paths([self.tmp], env=env, include_hostname=False)
            self.assertEqual(count, 3)
            self.assertEqual(findings, [], f"unexpected findings for env {env}: {findings}")

    def test_planted_home_paths_fail(self):
        samples = [
            ("linux_home.json", '{"path": "/home/alice/blood-browser/out"}'),
            ("macos_home.json", '{"path": "/Users/bob/Desktop/shot.png"}'),
            ("win_home.json", '{"path": "C:\\\\Users\\\\carol\\\\work"}'),
            ("env_home.json", '{"path": "/custom/home/place"}'),
        ]
        env = {"HOME": "/custom/home/place", "USER": "runner"}
        for name, content in samples:
            p = self.tmp / name
            p.write_text(content, encoding="utf-8")
            _, findings = asc.scan_paths([p], env=env, include_hostname=False)
            self.assertTrue(any(f["rule"] == "home_path" for f in findings), f"{name} missed: {findings}")

    def test_planted_usernames_fail(self):
        p1 = self.tmp / "actor.json"
        p1.write_text('{"note": "triggered by octocat_dev"}', encoding="utf-8")
        _, f1 = asc.scan_paths([p1], env={"GITHUB_ACTOR": "octocat_dev", "USER": "runner"}, include_hostname=False)
        self.assertTrue(any(f["rule"] == "username" for f in f1))

        p2 = self.tmp / "email.json"
        p2.write_text('{"contact": "runner@buildbox.internal"}', encoding="utf-8")
        _, f2 = asc.scan_paths([p2], env={"USER": "runner"}, include_hostname=False)
        self.assertTrue(any(f["rule"] == "username" for f in f2))

    def test_planted_tokens_and_env_secrets_fail_without_echoing_value(self):
        secret_tok = "ghp_0123456789abcdef0123456789abcdef"
        env_secret = "super-secret-value-99887766"
        p = self.tmp / "leak.json"
        p.write_text(f'{{"a": "{secret_tok}", "b": "{env_secret}"}}\n', encoding="utf-8")
        res = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "artifact_scan.py"), "--path", str(self.tmp)],
            env={"PATH": "/usr/bin:/bin", "MY_API_TOKEN": env_secret},
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 1)
        self.assertNotIn(secret_tok, res.stdout)
        self.assertNotIn(secret_tok, res.stderr)
        self.assertNotIn(env_secret, res.stdout)
        self.assertNotIn(env_secret, res.stderr)
        # Must NOT delete the file silently.
        self.assertTrue(p.is_file())

    def test_planted_runner_env_and_markers_fail(self):
        env = {
            "GITHUB_WORKSPACE": "/work/secret-workspace-dir",
            "RUNNER_NAME": "GitHub Actions 987654",
            "SYNTHETIC_SECRET": "planted-syn-value",
        }
        cases = [
            ("runner_dump.txt", "GITHUB_TOKEN=abc123\n", "runner_env"),
            ("runner_ws.txt", "built in /work/secret-workspace-dir/out\n", "runner_env_value"),
            ("runner_name.txt", "host GitHub Actions 987654\n", "runner_env_value"),
            ("var_folders.txt", "/private/var/folders/ab/cd123/T/file\n", "runner_path"),
            ("marker_hex.json", '{"leaked": "marker-0123456789abcdef"}\n', "synthetic_marker"),
            ("marker_env.json", '{"leaked": "planted-syn-value"}\n', "synthetic_marker"),
            ("marker_key.json", '{"key": "SYNTHETIC_SECRET"}\n', "synthetic_marker"),
            ("win_mark.txt", "WINDOW_PROBE_RUN=0123456789abcdef\n", "synthetic_marker"),
        ]
        for fname, text, expected_rule in cases:
            p = self.tmp / fname
            p.write_text(text, encoding="utf-8")
            _, findings = asc.scan_paths([p], env=env, include_hostname=False)
            self.assertTrue(
                any(f["rule"] == expected_rule for f in findings),
                f"{fname}: expected rule {expected_rule}, got {findings}",
            )

    def test_planted_secrets_in_png_text_and_metadata_chunks_fail(self):
        env = {"USER": "jdoe_secret", "HOME": "/home/jdoe_secret"}

        # tEXt chunk with home path
        p_text = self.tmp / "text.png"
        p_text.write_bytes(_make_png([_png_chunk("tEXt", b"Comment\x00/home/jdoe_secret/shot.png")]))
        _, f_text = asc.scan_paths([p_text], env=env, include_hostname=False)
        self.assertTrue(any(f["location"] == "chunk:tEXt" and f["rule"] == "home_path" for f in f_text))

        # zTXt chunk (compressed) with GitHub token
        p_ztxt = self.tmp / "ztxt.png"
        zbody = b"Secret\x00\x00" + zlib.compress(b"token=github_pat_0123456789abcdef0123456789")
        p_ztxt.write_bytes(_make_png([_png_chunk("zTXt", zbody)]))
        _, f_ztxt = asc.scan_paths([p_ztxt], env=env, include_hostname=False)
        self.assertTrue(any(f["location"] == "chunk:zTXt" and f["rule"] == "token" for f in f_ztxt))

        # iTXt chunk (compressed) with synthetic marker and username
        p_itxt = self.tmp / "itxt.png"
        ibody = b"Description\x00\x01\x00en\x00\x00" + zlib.compress(b"created by jdoe_secret marker-deadbeef")
        p_itxt.write_bytes(_make_png([_png_chunk("iTXt", ibody)]))
        _, f_itxt = asc.scan_paths([p_itxt], env=env, include_hostname=False)
        self.assertTrue(any(f["location"] == "chunk:iTXt" and f["rule"] == "synthetic_marker" for f in f_itxt))
        self.assertTrue(any(f["location"] == "chunk:iTXt" and f["rule"] == "username" for f in f_itxt))

        # iTXt chunk (uncompressed) with home path
        p_itxt_raw = self.tmp / "itxt_raw.png"
        ibody_raw = b"Source\x00\x00\x00en\x00\x00/home/jdoe_secret/repo"
        p_itxt_raw.write_bytes(_make_png([_png_chunk("iTXt", ibody_raw)]))
        _, f_itxt_raw = asc.scan_paths([p_itxt_raw], env=env, include_hostname=False)
        self.assertTrue(any(f["location"] == "chunk:iTXt" and f["rule"] == "home_path" for f in f_itxt_raw))

        # eXIf chunk with macOS home path
        p_exif = self.tmp / "exif.png"
        p_exif.write_bytes(_make_png([_png_chunk("eXIf", b"MM\x00*/Users/alice/Pictures/screen.png")]))
        _, f_exif = asc.scan_paths([p_exif], env=env, include_hostname=False)
        self.assertTrue(any(f["location"] == "chunk:eXIf" and f["rule"] == "home_path" for f in f_exif))

        # iCCP profile name with synthetic secret
        p_iccp = self.tmp / "iccp.png"
        p_iccp.write_bytes(_make_png([_png_chunk("iCCP", b"SYNTHETIC_SECRET\x00\x00" + zlib.compress(b"x"))]))
        _, f_iccp = asc.scan_paths([p_iccp], env=env, include_hostname=False)
        self.assertTrue(any(f["location"] == "chunk:iCCP" and f["rule"] == "synthetic_marker" for f in f_iccp))

    def test_corrupt_png_and_symlink_fail(self):
        bad_png = self.tmp / "bad.png"
        data = bytearray(_make_png())
        data[-1] ^= 0xFF  # corrupt IEND CRC
        bad_png.write_bytes(bytes(data))
        _, f_bad = asc.scan_paths([bad_png], env={}, include_hostname=False)
        self.assertTrue(any(f["rule"] == "png_corrupt" for f in f_bad))

        target = self.tmp / "clean.txt"
        target.write_text("clean\n", encoding="utf-8")
        link = self.tmp / "link.txt"
        link.symlink_to(target)
        _, f_link = asc.scan_paths([self.tmp], env={}, include_hostname=False)
        self.assertTrue(any(f["rule"] == "symlink_not_allowed" for f in f_link))

    def test_runs_under_faked_darwin_arm64_platform(self):
        (self.tmp / "ok.json").write_text('{"ok": true}\n', encoding="utf-8")
        with mock.patch.object(common, "os_key", return_value="macos"), mock.patch.object(
            common, "platform_info", return_value={"os": "darwin", "arch": "arm64", "os_version": "15.8.3"}
        ):
            count, findings = asc.scan_paths([self.tmp], env={"HOME": "/Users/runner", "USER": "runner"}, include_hostname=False)
            self.assertEqual(count, 1)
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
