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

    def test_json_escapes_and_credential_key_values_fail(self):
        tok = "ghs_0123456789abcdef0123456789abcdef"
        aws = "AKIAIOSFODNN7EXAMPLE"
        payloads = [
            ("nl_tok.json", f'{{"stderr": "auth failed\\n{tok}"}}'),
            ("tab_tok.json", f'{{"stderr": "auth failed\\t{tok}"}}'),
            ("nl_aws.json", f'{{"stderr": "line1\\n{aws}"}}'),
            ("nl_user.json", '{"stderr": "line1\\nUSER=alice"}'),
            ("nl_path.json", '{"stderr": "line1\\n/Users/alice/work"}'),
            ("nl_marker.json", '{"stderr": "line1\\nmarker-deadbeef"}'),
            ("esc_slash.json", '{"path": "\\/Users\\/alice\\/file"}'),
            ("uni_slash.json", '{"path": "\\u002fUsers\\u002falice\\u002ffile"}'),
            ("auth_kv.json", '{"Authorization": "Bearer opaquevalue123"}'),
            ("aws_kv.json", '{"AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}'),
            ("pw_kv.json", '{"password": "my-secret-password"}'),
            ("cookie_kv.json", '{"cookie": "session=abcdef1234"}'),
        ]
        for fname, raw in payloads:
            p = self.tmp / fname
            p.write_text(raw, encoding="utf-8")
            _, findings = asc.scan_paths([p], env={}, include_hostname=False)
            self.assertTrue(findings, f"{fname} was missed by scanner")

        # JSON embedded inside PNG tEXt and zTXt chunks
        p_t = self.tmp / "json_text.png"
        p_t.write_bytes(_make_png([_png_chunk("tEXt", b'Comment\x00{"Authorization": "Bearer opaquevalue123"}')]))
        _, ft = asc.scan_paths([p_t], env={}, include_hostname=False)
        self.assertTrue(any(f["location"] == "chunk:tEXt" for f in ft), f"PNG tEXt JSON missed: {ft}")

        p_z = self.tmp / "json_ztxt.png"
        p_z.write_bytes(_make_png([_png_chunk("zTXt", b"Meta\x00\x00" + zlib.compress(b'{"password": "topsecret123"}'))]))
        _, fz = asc.scan_paths([p_z], env={}, include_hostname=False)
        self.assertTrue(any(f["location"] == "chunk:zTXt" for f in fz), f"PNG zTXt JSON missed: {fz}")

    def test_plain_text_patterns_match_after_literal_escapes(self):
        tok = "ghs_0123456789abcdef0123456789abcdef"
        samples = [
            ("lit_n.txt", f"plain text not json\\n{tok}"),
            ("lit_t.txt", "plain text\\tmarker-deadbeef"),
            ("lit_r.txt", "plain text\\r/Users/alice/work"),
        ]
        for fname, raw in samples:
            p = self.tmp / fname
            p.write_text(raw, encoding="utf-8")
            _, findings = asc.scan_paths([p], env={}, include_hostname=False)
            self.assertTrue(findings, f"{fname} missed literal escape match")

    def test_relative_file_and_directory_names_scanned_and_redacted(self):
        scan_dir = self.tmp / "scan_root"
        scan_dir.mkdir()
        # Clean file whose name carries a marker
        f_marker = scan_dir / "marker-deadbeef.json"
        f_marker.write_text('{"ok": true}\n', encoding="utf-8")
        res1 = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "artifact_scan.py"), "--path", str(scan_dir)],
            env={"PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
        )
        self.assertEqual(res1.returncode, 1)
        self.assertIn("<redacted name #1>", res1.stderr)
        self.assertNotIn("marker-deadbeef", res1.stdout)
        self.assertNotIn("marker-deadbeef", res1.stderr)

        # File with content finding inside a directory named with a token: neither path nor token echoed!
        tok = "ghp_0123456789abcdef0123456789abcdef"
        scan_dir2 = self.tmp / "scan_root2"
        bad_dir = scan_dir2 / tok
        bad_dir.mkdir(parents=True)
        (bad_dir / "report.json").write_text('{"secret_key": "value-long-enough"}\n', encoding="utf-8")
        res2 = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "artifact_scan.py"), "--path", str(scan_dir2)],
            env={"PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
        )
        self.assertEqual(res2.returncode, 1)
        self.assertIn("<redacted name #", res2.stderr)
        self.assertNotIn(tok, res2.stdout)
        self.assertNotIn(tok, res2.stderr)
        self.assertNotIn("value-long-enough", res2.stderr)

    def test_iccp_profile_body_scanned_and_bad_compression_or_oversize_rejected(self):
        # 1. Secret hidden in compressed iCCP profile body
        p_body = self.tmp / "iccp_body.png"
        p_body.write_bytes(_make_png([
            _png_chunk("iCCP", b"ICC Profile\x00\x00" + zlib.compress(b"ICC\x00/home/alice/secret.icc"))
        ]))
        _, f_body = asc.scan_paths([p_body], env={}, include_hostname=False)
        self.assertTrue(any(f["location"] == "chunk:iCCP" and f["rule"] == "home_path" for f in f_body), f_body)

        # 2. JSON credential hidden in compressed iCCP profile body
        p_json = self.tmp / "iccp_json.png"
        p_json.write_bytes(_make_png([
            _png_chunk("iCCP", b"ICC Profile\x00\x00" + zlib.compress(b'{"Authorization": "Bearer secretvalue123"}'))
        ]))
        _, f_json = asc.scan_paths([p_json], env={}, include_hostname=False)
        self.assertTrue(any(f["location"] == "chunk:iCCP" and f["rule"] == "credential_key" for f in f_json), f_json)

        # 3. Unsupported iCCP compression method -> corrupt PNG
        p_cm = self.tmp / "iccp_bad_cm.png"
        p_cm.write_bytes(_make_png([
            _png_chunk("iCCP", b"ICC Profile\x00\x01" + zlib.compress(b"ICC-DATA"))
        ]))
        _, f_cm = asc.scan_paths([p_cm], env={}, include_hostname=False)
        self.assertTrue(any(f["rule"] == "png_corrupt" and "iCCP" in f["detail"] for f in f_cm), f_cm)

        # 4. Decompressed iCCP exceeding size limit -> corrupt PNG
        p_big = self.tmp / "iccp_big.png"
        p_big.write_bytes(_make_png([
            _png_chunk("iCCP", b"ICC Profile\x00\x00" + zlib.compress(b"A" * 2048))
        ]))
        with mock.patch.object(asc, "MAX_DECOMPRESSED_BYTES", 1024):
            _, f_big = asc.scan_paths([p_big], env={}, include_hostname=False)
        self.assertTrue(any(f["rule"] == "png_corrupt" and "safety limit" in f["detail"] for f in f_big), f_big)

    def test_nested_json_jsonl_log_credentials_name_value_and_bare_bearer(self):
        import json as _json

        # 1. Nested JSON object inside a decoded string (depths 1 and 5 clean vs secret; depth 6 fails)
        def wrap_json(inner_obj, depth):
            cur = inner_obj
            for _ in range(depth):
                cur = {"nested": _json.dumps(cur)}
            return _json.dumps(cur)

        # Depth 5 clean passes
        p_clean5 = self.tmp / "depth5_clean.json"
        p_clean5.write_text(wrap_json({"ok": True}, 5), encoding="utf-8")
        _, f_c5 = asc.scan_paths([p_clean5], env={}, include_hostname=False)
        self.assertEqual(f_c5, [], f"depth 5 clean failed: {f_c5}")

        # Depth 5 with hidden name/value credential pair fails
        p_sec5 = self.tmp / "depth5_secret.json"
        p_sec5.write_text(wrap_json({"name": "Authorization", "value": "opaquevalue123"}, 5), encoding="utf-8")
        _, f_s5 = asc.scan_paths([p_sec5], env={}, include_hostname=False)
        self.assertTrue(any(f["rule"] == "credential_key" for f in f_s5), f"depth 5 secret missed: {f_s5}")

        # Depth 6 even without a secret is a finding, not a pass
        p_d6 = self.tmp / "depth6_clean.json"
        p_d6.write_text(wrap_json({"ok": True}, 6), encoding="utf-8")
        _, f_d6 = asc.scan_paths([p_d6], env={}, include_hostname=False)
        self.assertTrue(any(f["rule"] == "nested_json_depth" for f in f_d6), f"depth 6 missed: {f_d6}")

        # 2. JSON lines (NDJSON) starting with { or [
        p_jsonl = self.tmp / "events.jsonl"
        p_jsonl.write_text(
            '{"event": "start"}\n'
            '[{"name": "api_key", "value": "supersecret99"}]\n',
            encoding="utf-8",
        )
        _, f_jl = asc.scan_paths([p_jsonl], env={}, include_hostname=False)
        self.assertTrue(any(f["rule"] == "credential_key" for f in f_jl), f"JSONL missed: {f_jl}")

        # 3. Log lines with plain and escaped quotes, name/value pairs, and bare Bearer
        cases = (
            ("log_plain.txt", '2027-01-02 ERROR {"Authorization": "opaquevalue123"}\n', "credential_key"),
            ("log_esc.txt", '2027-01-02 ERROR {\\"api_key\\": \\"opaquevalue123\\"}\n', "credential_key"),
            ("log_nv_plain.txt", '2027-01-02 req {"name": "cookie", "value": "session=123456"}\n', "credential_key"),
            ("log_nv_esc.txt", '2027-01-02 req {\\"name\\": \\"password\\", \\"value\\": \\"my-pass-1234\\"}\n', "credential_key"),
            ("json_nv.json", '{"headers": [{"name": "Authorization", "value": "opaquevalue123"}]}\n', "credential_key"),
            ("bare_bearer.txt", "sent Bearer abcdef0123456789xyz to server\n", "token"),
        )
        for fname, content, want_rule in cases:
            p = self.tmp / fname
            p.write_text(content, encoding="utf-8")
            _, findings = asc.scan_paths([p], env={}, include_hostname=False)
            self.assertTrue(any(f["rule"] == want_rule for f in findings), f"{fname} missed {want_rule}: {findings}")

        # Short Bearer (<16 chars) without Authorization header is not flagged
        p_short = self.tmp / "short_bearer.txt"
        p_short.write_text("Bearer shorttoken\n", encoding="utf-8")
        _, f_short = asc.scan_paths([p_short], env={}, include_hostname=False)
        self.assertEqual(f_short, [])

    def test_json_string_encoded_layers_are_scanned_to_the_depth_limit(self):
        import json as _json

        # A secret with a non-ASCII character inside two JSON-string encodings is found.
        secret = "synthétique-clé-9876543210"
        p_encoded = self.tmp / "encoded_secret.json"
        p_encoded.write_text(_json.dumps({"message": _json.dumps(_json.dumps({"note": secret}))}),
                             encoding="utf-8")
        _, f_enc = asc.scan_paths([p_encoded], env={"SYNTHETIC_SECRET": secret}, include_hostname=False)
        self.assertTrue(any(f["rule"] == "env_secret" for f in f_enc), f"encoded secret missed: {f_enc}")

        # Encoding a string more times than MAX_JSON_NESTING_DEPTH is a depth finding.
        wrapped = _json.dumps({"note": "plain filler value"})
        for _ in range(asc.MAX_JSON_NESTING_DEPTH + 2):
            wrapped = _json.dumps(wrapped)
        p_deep = self.tmp / "encoded_deep.json"
        p_deep.write_text(_json.dumps({"message": wrapped}), encoding="utf-8")
        _, f_deep = asc.scan_paths([p_deep], env={}, include_hostname=False)
        self.assertTrue(
            any(f["rule"] == "nested_json_depth" and f["detail"] == "json_nesting_limit" for f in f_deep),
            f"deep encoding missed: {f_deep}",
        )

        # An ordinary quoted word is decoded without any finding.
        p_quoted = self.tmp / "quoted_word.json"
        p_quoted.write_text('"\\"hello\\""', encoding="utf-8")
        _, f_quoted = asc.scan_paths([p_quoted], env={}, include_hostname=False)
        self.assertEqual(f_quoted, [], f"quoted word flagged: {f_quoted}")

    def test_iccp_mluc_utf16be_and_control_char_split_secrets(self):
        def build_icc_with_mluc(records):
            header_size = 16 + len(records) * 12
            rec_entries = bytearray()
            str_blob = bytearray()
            for lang_country, text in records:
                enc = text.encode("utf-16-be")
                rec_entries.extend(lang_country.encode("ascii"))
                rec_entries.extend(struct.pack(">II", len(enc), header_size + len(str_blob)))
                str_blob.extend(enc)
            mluc = b"mluc\x00\x00\x00\x00" + struct.pack(">II", len(records), 12) + bytes(rec_entries) + bytes(str_blob)
            return bytes(bytearray(128)) + struct.pack(">I", 1) + struct.pack(">4sII", b"desc", 144, len(mluc)) + mluc

        # Control: normal display name in localized mluc records passes clean
        icc_ok = build_icc_with_mluc([("enUS", "Display P3"), ("jaJP", "Apple Virtual Display")])
        p_ok = self.tmp / "mluc_ok.png"
        p_ok.write_bytes(_make_png([_png_chunk("iCCP", b"Display P3\x00\x00" + zlib.compress(icc_ok))]))
        _, f_ok = asc.scan_paths([p_ok], env={"USER": "runner"}, include_hostname=False)
        self.assertEqual(f_ok, [], f"control mluc failed: {f_ok}")

        # Secret/home path in a non-first localized mluc record (UTF-16BE) is caught
        icc_secret = build_icc_with_mluc([("enUS", "Display P3"), ("deDE", "/Users/alice/Display")])
        p_sec = self.tmp / "mluc_secret.png"
        p_sec.write_bytes(_make_png([_png_chunk("iCCP", b"Display P3\x00\x00" + zlib.compress(icc_secret))]))
        _, f_sec = asc.scan_paths([p_sec], env={}, include_hostname=False)
        self.assertTrue(
            any(f["location"] == "chunk:iCCP:mluc" and f["rule"] == "home_path" for f in f_sec),
            f"mluc UTF-16BE secret missed: {f_sec}",
        )

        # Non-ASCII localized secret + JSON credential in mluc UTF-16BE is caught
        icc_json = build_icc_with_mluc([("frFR", '{"Authorization": "Bearer opaquevalue123"}')])
        p_js = self.tmp / "mluc_json.png"
        p_js.write_bytes(_make_png([_png_chunk("iCCP", b"ICC\x00\x00" + zlib.compress(icc_json))]))
        _, f_js = asc.scan_paths([p_js], env={}, include_hostname=False)
        self.assertTrue(any(f["location"] == "chunk:iCCP:mluc" and f["rule"] == "credential_key" for f in f_js), f_js)

        # Token and home path split by control characters (e.g. BEL \x07) in plain text and JSON
        p_bel = self.tmp / "bel_token.txt"
        p_bel.write_text("ghp_0123456789\x07abcdef0123456789abcdef\n", encoding="utf-8")
        _, f_bel = asc.scan_paths([p_bel], env={}, include_hostname=False)
        self.assertTrue(any(f["rule"] == "token" for f in f_bel), f"BEL-split token missed: {f_bel}")

        p_bel_json = self.tmp / "bel_token.json"
        p_bel_json.write_text('{"reason": "/Users/\\u0007alice/work"}\n', encoding="utf-8")
        _, f_bj = asc.scan_paths([p_bel_json], env={}, include_hostname=False)
        self.assertTrue(any(f["rule"] == "home_path" for f in f_bj), f"JSON BEL-split path missed: {f_bj}")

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
