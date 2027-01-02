#!/usr/bin/env python3
"""Artifact secret, path and metadata scanner (E00-S9).

Scans every file that CI uploads (reports, Markdown summaries, JSON samples
and PNG chunks including tEXt, zTXt, iTXt, eXIf and iCCP) for:
  - home directory paths (/home/..., /Users/..., C:\\Users\\..., $HOME)
  - user names (current USER/LOGNAME/GITHUB_ACTOR, user@host, ~user/)
  - tokens and credentials (GitHub/AWS/Bearer/private keys, secret env values)
  - runner environment variables and paths
  - synthetic secret markers (SYNTHETIC_SECRET, marker-*, WINDOW_PROBE_RUN=*)

Never modifies or deletes any file. Never echoes secret values to stdout or
stderr. Exits 0 only when every file is readable, valid and clean; exits 1 on
any finding, corrupt PNG, symlink or unreadable file.
"""

import argparse
import json
import os
import re
import socket
import struct
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import common  # noqa: E402

PNG_SIGNATURE = bytes([137, 80, 78, 71, 13, 10, 26, 10])
MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024
MAX_JSON_NESTING_DEPTH = 5
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]+")

# Common OS/CI nouns that legitimately appear in English prose or os_version
# strings ("Ubuntu 24.04", "ci_runner_not_reference_device"). Even when USER
# equals one of these, paths (/home/runner, /Users/runner), assignments
# (USER=runner), ~runner/ and runner@host are still flagged.
GENERIC_COLLIDING_USERS = frozenset({
    "ubuntu",
    "runner",
    "root",
    "user",
    "admin",
    "linux",
    "macos",
    "darwin",
    "ci",
    "test",
    "build",
    "nobody",
    "daemon",
    "default",
})

RUNNER_ENV_VALUE_KEYS = (
    "HOME",
    "GITHUB_WORKSPACE",
    "RUNNER_TEMP",
    "RUNNER_WORKSPACE",
    "RUNNER_TOOL_CACHE",
    "RUNNER_NAME",
    "ACTIONS_RUNTIME_URL",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_CACHE_URL",
    "ACTIONS_RESULTS_URL",
    "SSH_AUTH_SOCK",
    "GITHUB_STEP_SUMMARY",
    "GITHUB_ENV",
    "GITHUB_OUTPUT",
    "GITHUB_PATH",
)

SECRET_ENV_NAME_RE = re.compile(
    r"(?:TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|API_KEY|PRIVATE_KEY|COOKIE|AUTH)",
    re.IGNORECASE,
)

CREDENTIAL_KEY_RE = re.compile(
    r"(?:authorization|token|secret|password|passwd|api[\s_-]*key|private[\s_-]*key|"
    r"cookie|credential|aws[\s_-]*access[\s_-]*key[\s_-]*id|aws[\s_-]*secret[\s_-]*access[\s_-]*key|"
    r"aws[\s_-]*session[\s_-]*token|gcp[\s_-]*credentials|google[\s_-]*application[\s_-]*credentials|"
    r"azure[\s_-]*client[\s_-]*secret)",
    re.IGNORECASE,
)

STATIC_RULES = (
    ("home_path", re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users)/[A-Za-z0-9._-]+")),
    ("home_path", re.compile(r"(?<![A-Za-z0-9_])/root/[A-Za-z0-9._-]+")),
    ("home_path", re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:[/\\]+Users[/\\]+[A-Za-z0-9._-]+")),
    ("runner_path", re.compile(r"(?<![A-Za-z0-9_])/(?:private/)?var/folders/[A-Za-z0-9/_.-]+")),
    (
        "runner_env",
        re.compile(
            r"\b(?:GITHUB_TOKEN|GH_TOKEN|GITHUB_ENV|GITHUB_OUTPUT|GITHUB_PATH|GITHUB_STEP_SUMMARY|"
            r"GITHUB_WORKSPACE|GITHUB_ACTOR|GITHUB_API_URL|ACTIONS_RUNTIME_TOKEN|ACTIONS_RUNTIME_URL|"
            r"ACTIONS_ID_TOKEN_REQUEST_TOKEN|ACTIONS_ID_TOKEN_REQUEST_URL|ACTIONS_CACHE_URL|"
            r"ACTIONS_RESULTS_URL|RUNNER_TEMP|RUNNER_WORKSPACE|RUNNER_TOOL_CACHE|RUNNER_NAME|"
            r"RUNNER_TRACKING_ID|SSH_AUTH_SOCK|SSH_AGENT_PID|AWS_ACCESS_KEY_ID|"
            r"AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|NPM_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)"
            r"\s*=\s*\S+"
        ),
    ),
    (
        "runner_env",
        re.compile(r"\b(?:USER|LOGNAME|USERNAME|HOME|SHELL|PWD|OLDPWD|TMPDIR)\s*=\s*(?:/\S+|[A-Za-z0-9._-]{2,})"),
    ),
    ("token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b")),
    ("token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("token", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("token", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("token", re.compile(r"(?i)\bAuthorization\s*:\s*(?:Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("token", re.compile(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("token", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("synthetic_marker", re.compile(r"\bSYNTHETIC_SECRET\b")),
    ("synthetic_marker", re.compile(r"\bmarker-[0-9a-f]{4,}\b")),
    ("synthetic_marker", re.compile(r"\bWINDOW_PROBE_RUN=[0-9a-f]{8,}\b")),
)

QUOTED_KV_RE = re.compile(r'"([^"\\\r\n]{1,80})"\s*:\s*"((?:[^"\\\r\n]|\\.){8,})"')
ESCAPED_QUOTED_KV_RE = re.compile(
    r'\\+"([^"\\\r\n]{1,80})\\+"\s*:\s*\\+"((?:[^"\\\r\n]|\\[^"\\\r\n]){8,})\\+"'
)
QUOTED_NV_RE = re.compile(
    r'"name"\s*:\s*"([^"\\\r\n]{1,80})"\s*,\s*"value"\s*:\s*"((?:[^"\\\r\n]|\\.){8,})"'
    r'|"value"\s*:\s*"((?:[^"\\\r\n]|\\.){8,})"\s*,\s*"name"\s*:\s*"([^"\\\r\n]{1,80})"',
    re.IGNORECASE,
)
ESCAPED_QUOTED_NV_RE = re.compile(
    r'\\+"name\\+"\s*:\s*\\+"([^"\\\r\n]{1,80})\\+"\s*,\s*\\+"value\\+"\s*:\s*\\+"((?:[^"\\\r\n]|\\[^"\\\r\n]){8,})\\+"'
    r'|\\+"value\\+"\s*:\s*\\+"((?:[^"\\\r\n]|\\[^"\\\r\n]){8,})\\+"\s*,\s*\\+"name\\+"\s*:\s*\\+"([^"\\\r\n]{1,80})\\+"',
    re.IGNORECASE,
)

STANDARD_BINARY_PNG_CHUNKS = frozenset({
    "IHDR", "PLTE", "IDAT", "IEND", "tRNS", "cHRM", "gAMA", "sBIT", "sRGB",
    "bKGD", "hIST", "pHYs", "sPLT", "tIME",
})


def _decompress_bounded(data):
    decomp = zlib.decompressobj()
    out = decomp.decompress(data, MAX_DECOMPRESSED_BYTES + 1)
    if len(out) > MAX_DECOMPRESSED_BYTES:
        raise ValueError("compressed PNG chunk exceeds safety limit")
    if not decomp.eof:
        raise ValueError("incomplete zlib stream in PNG chunk")
    return out


def build_dynamic_rules(env, markers=(), extra_users=(), hostname=None):
    """Build literal and regex rules derived from the active environment and flags."""
    literals = []
    regexes = []

    for key in RUNNER_ENV_VALUE_KEYS:
        val = env.get(key)
        if not val or not isinstance(val, str):
            continue
        if key == "HOME":
            if len(val) >= 4 and val != "/":
                literals.append(("home_path", f"env:{key}", val))
        elif len(val) >= 6:
            literals.append(("runner_env_value", f"env:{key}", val))

    for key, val in env.items():
        if not isinstance(val, str) or len(val) < 8:
            continue
        if SECRET_ENV_NAME_RE.search(key):
            literals.append(("env_secret", f"env:{key}", val))

    if hostname and len(hostname) >= 6 and hostname.lower() not in GENERIC_COLLIDING_USERS:
        regexes.append((
            "runner_hostname",
            "hostname",
            re.compile(r"(?<![A-Za-z0-9_-])" + re.escape(hostname) + r"(?![A-Za-z0-9_-])"),
        ))

    users = []
    for key in ("USER", "LOGNAME", "USERNAME", "GITHUB_ACTOR"):
        val = env.get(key)
        if isinstance(val, str) and val.strip():
            users.append((key, val.strip()))
    for u in extra_users:
        if isinstance(u, str) and u.strip():
            users.append(("extra_user", u.strip()))

    seen_users = set()
    for src, user in users:
        if user in seen_users or len(user) < 2:
            continue
        seen_users.add(user)
        esc = re.escape(user)
        regexes.append(("username", f"{src}:email_or_tilde", re.compile(rf"(?:\b{esc}@[A-Za-z0-9.-]+|~{esc}/)")))
        if len(user) >= 3 and user.lower() not in GENERIC_COLLIDING_USERS:
            regexes.append((
                "username",
                src,
                re.compile(rf"(?<![A-Za-z0-9_-]){esc}(?![A-Za-z0-9_-])"),
            ))

    for idx, marker in enumerate(markers):
        if isinstance(marker, str) and marker:
            literals.append(("synthetic_marker", f"marker:{idx}", marker))
    syn = env.get("SYNTHETIC_SECRET")
    if isinstance(syn, str) and syn:
        literals.append(("synthetic_marker", "env:SYNTHETIC_SECRET", syn))

    return literals, regexes


def scan_text(text, literals, regexes):
    """Return list of (rule, detail) hits found in text without echoing matched values."""
    hits = []
    seen = set()

    def add(rule, detail):
        key = (rule, detail)
        if key not in seen:
            seen.add(key)
            hits.append(key)

    variants = [text]
    if "\\n" in text or "\\t" in text or "\\r" in text:
        variants.append(text.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r"))
    for sample in list(variants):
        no_ctrl = CONTROL_CHARS_RE.sub("", sample)
        if no_ctrl != sample and no_ctrl not in variants:
            variants.append(no_ctrl)

    for sample in variants:
        for rule, pattern in STATIC_RULES:
            if pattern.search(sample):
                add(rule, "static_pattern")

        for rule, detail, needle in literals:
            if needle in sample:
                add(rule, detail)

        for rule, detail, pattern in regexes:
            if pattern.search(sample):
                add(rule, detail)

        for m in QUOTED_KV_RE.finditer(sample):
            if CREDENTIAL_KEY_RE.search(m.group(1)) and len(m.group(2).strip()) >= 8:
                add("credential_key", "quoted_key_value")

        for m in ESCAPED_QUOTED_KV_RE.finditer(sample):
            if CREDENTIAL_KEY_RE.search(m.group(1)) and len(m.group(2).strip()) >= 8:
                add("credential_key", "escaped_quoted_key_value")

        for detail, pat in (("quoted_name_value", QUOTED_NV_RE), ("escaped_quoted_name_value", ESCAPED_QUOTED_NV_RE)):
            for m in pat.finditer(sample):
                n, v = (m.group(1), m.group(2)) if m.group(1) is not None else (m.group(4), m.group(3))
                if CREDENTIAL_KEY_RE.search(n) and len(v.strip()) >= 8:
                    add("credential_key", detail)

    return hits


def _try_parse_json_container(text):
    stripped = text.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        parsed = json.loads(stripped)
    except ValueError:
        return None
    return parsed if isinstance(parsed, (dict, list)) else None


def _try_parse_json_str(text):
    stripped = text.strip()
    if len(stripped) < 2 or stripped[0] != '"' or stripped[-1] != '"':
        return None
    try:
        parsed = json.loads(stripped)
    except ValueError:
        return None
    return parsed if isinstance(parsed, str) else None


def scan_json_text(text, literals, regexes):
    """Scan JSON documents, JSON lines, nested JSON strings (to depth 5), and credential pairs."""
    hits = []
    seen = set()

    def add(rule, detail):
        key = (rule, detail)
        if key not in seen:
            seen.add(key)
            hits.append(key)

    def scan_nested_json_str(s, depth):
        inner = _try_parse_json_container(s)
        if inner is not None:
            if depth >= MAX_JSON_NESTING_DEPTH:
                add("nested_json_depth", "json_nesting_limit")
            else:
                walk(inner, depth + 1)
            return
        inner_text = _try_parse_json_str(s)
        if inner_text is not None:
            if depth >= MAX_JSON_NESTING_DEPTH:
                add("nested_json_depth", "json_nesting_limit")
            else:
                for hit in scan_text(inner_text, literals, regexes):
                    add(*hit)
                scan_nested_json_str(inner_text, depth + 1)
            return
        if "\n" in s:
            for line in s.splitlines():
                line_obj = _try_parse_json_container(line)
                if line_obj is not None:
                    if depth >= MAX_JSON_NESTING_DEPTH:
                        add("nested_json_depth", "json_nesting_limit")
                    else:
                        walk(line_obj, depth + 1)

    def walk(obj, depth):
        if isinstance(obj, str):
            for hit in scan_text(obj, literals, regexes):
                add(*hit)
            scan_nested_json_str(obj, depth)
        elif isinstance(obj, dict):
            lower_map = {}
            for k, v in obj.items():
                if isinstance(k, str):
                    lower_map[k.lower()] = v
                    for hit in scan_text(k, literals, regexes):
                        add(*hit)
                    if CREDENTIAL_KEY_RE.search(k) and isinstance(v, str) and len(v.strip()) >= 8:
                        add("credential_key", "json_key_value")
                walk(v, depth)
            pair_name = lower_map.get("name")
            pair_val = lower_map.get("value")
            if (
                isinstance(pair_name, str)
                and CREDENTIAL_KEY_RE.search(pair_name)
                and isinstance(pair_val, str)
                and len(pair_val.strip()) >= 8
            ):
                add("credential_key", "json_name_value")
        elif isinstance(obj, list):
            for item in obj:
                walk(item, depth)

    stripped = text.strip()
    parsed_whole = False
    if stripped and stripped[0] in '{["':
        try:
            parsed = json.loads(stripped)
            parsed_whole = True
        except ValueError:
            parsed = None
        if parsed_whole:
            walk(parsed, 0)

    if not parsed_whole:
        for line in text.splitlines():
            line_obj = _try_parse_json_container(line)
            if line_obj is not None:
                walk(line_obj, 0)

    return hits


def scan_text_and_json(text, literals, regexes):
    """Scan raw text (plus literal escapes) and, if valid JSON, all decoded JSON keys/values."""
    hits = list(scan_text(text, literals, regexes))
    seen = set(hits)
    for hit in scan_json_text(text, literals, regexes):
        if hit not in seen:
            seen.add(hit)
            hits.append(hit)
    return hits


def _extract_icc_mluc_strings(icc):
    """Extract UTF-16BE localized strings from every `mluc` tag in an ICC profile."""
    if len(icc) < 132:
        return []
    (tag_count,) = struct.unpack(">I", icc[128:132])
    if tag_count > 10000 or 132 + tag_count * 12 > len(icc):
        return []
    out = []
    seen_tags = set()
    for i in range(tag_count):
        base = 132 + i * 12
        _, off, size = struct.unpack(">4sII", icc[base : base + 12])
        if size < 16 or off + size > len(icc) or (off, size) in seen_tags:
            continue
        seen_tags.add((off, size))
        tag = icc[off : off + size]
        if tag[:4] != b"mluc":
            continue
        rec_count, rec_size = struct.unpack(">II", tag[8:16])
        if rec_size < 12 or rec_count > 10000 or 16 + rec_count * rec_size > len(tag):
            continue
        for r in range(rec_count):
            ro = 16 + r * rec_size
            rlen, roff = struct.unpack(">II", tag[ro + 4 : ro + 12])
            if rlen > 0 and roff + rlen <= len(tag):
                out.append(tag[roff : roff + rlen].decode("utf-16-be", "replace"))
    return out


def extract_png_text_segments(data):
    """Validate PNG framing/CRCs and yield (location, text) for every metadata/text chunk."""
    if len(data) < 8 or data[:8] != PNG_SIGNATURE:
        raise ValueError("invalid PNG signature")
    pos = 8
    seen_iend = False
    segments = []
    while pos < len(data):
        if pos + 8 > len(data):
            raise ValueError("truncated PNG chunk header")
        (length,) = struct.unpack(">I", data[pos : pos + 4])
        ctype_bytes = data[pos + 4 : pos + 8]
        end = pos + 8 + length
        if length > 0x7FFFFFFF or end + 4 > len(data):
            raise ValueError("PNG chunk overruns file")
        body = data[pos + 8 : end]
        (crc,) = struct.unpack(">I", data[end : end + 4])
        if zlib.crc32(ctype_bytes + body) & 0xFFFFFFFF != crc:
            raise ValueError(f"bad CRC in chunk {ctype_bytes.decode('ascii', 'replace')!r}")
        pos = end + 4
        ctype = ctype_bytes.decode("ascii", "replace")
        if ctype == "IEND":
            if length != 0:
                raise ValueError("IEND chunk must be empty")
            if pos != len(data):
                raise ValueError("trailing bytes after IEND")
            seen_iend = True
            break
        if ctype == "tEXt":
            nul = body.find(b"\x00")
            if nul >= 0:
                segments.append(("chunk:tEXt", body[:nul].decode("latin-1")))
                segments.append(("chunk:tEXt", body[nul + 1 :].decode("latin-1")))
            else:
                segments.append(("chunk:tEXt", body.decode("latin-1")))
        elif ctype == "zTXt":
            nul = body.find(b"\x00")
            if nul < 0 or nul + 2 > len(body):
                raise ValueError("malformed zTXt chunk")
            keyword = body[:nul].decode("latin-1")
            if body[nul + 1] != 0:
                raise ValueError("unsupported zTXt compression method")
            inflated = _decompress_bounded(body[nul + 2 :])
            segments.append(("chunk:zTXt", keyword))
            segments.append(("chunk:zTXt", inflated.decode("latin-1")))
        elif ctype == "iTXt":
            nul = body.find(b"\x00")
            if nul < 0 or nul + 3 > len(body):
                raise ValueError("malformed iTXt chunk")
            keyword = body[:nul].decode("latin-1")
            comp_flag = body[nul + 1]
            comp_method = body[nul + 2]
            rest = body[nul + 3 :]
            lang_nul = rest.find(b"\x00")
            if lang_nul < 0:
                raise ValueError("malformed iTXt language tag")
            lang = rest[:lang_nul].decode("ascii", "replace")
            rest2 = rest[lang_nul + 1 :]
            tr_nul = rest2.find(b"\x00")
            if tr_nul < 0:
                raise ValueError("malformed iTXt translated keyword")
            translated = rest2[:tr_nul].decode("utf-8", "replace")
            payload = rest2[tr_nul + 1 :]
            if comp_flag == 1:
                if comp_method != 0:
                    raise ValueError("unsupported iTXt compression method")
                payload = _decompress_bounded(payload)
            elif comp_flag != 0:
                raise ValueError("invalid iTXt compression flag")
            text = payload.decode("utf-8", "replace")
            for part in (keyword, lang, translated, text):
                if part:
                    segments.append(("chunk:iTXt", part))
        elif ctype == "iCCP":
            nul = body.find(b"\x00")
            if nul < 0 or nul + 2 > len(body):
                raise ValueError("malformed iCCP chunk")
            profile_name = body[:nul].decode("latin-1")
            if body[nul + 1] != 0:
                raise ValueError("unsupported iCCP compression method")
            inflated = _decompress_bounded(body[nul + 2 :])
            segments.append(("chunk:iCCP", profile_name))
            segments.append(("chunk:iCCP", inflated.decode("latin-1")))
            for mluc_text in _extract_icc_mluc_strings(inflated):
                segments.append(("chunk:iCCP:mluc", mluc_text))
        elif ctype == "eXIf":
            segments.append(("chunk:eXIf", body.decode("latin-1")))
        elif ctype not in STANDARD_BINARY_PNG_CHUNKS:
            segments.append((f"chunk:{ctype}", body.decode("latin-1")))
    if not seen_iend:
        raise ValueError("missing IEND chunk")
    return segments


def scan_file(path, rel_label, literals, regexes):
    """Scan one file (PNG or text/JSON). Returns list of finding dicts."""
    findings = []
    p = Path(path)
    if p.is_symlink():
        return [{"file": rel_label, "location": "filesystem", "rule": "symlink_not_allowed", "detail": "symlink"}]
    try:
        data = p.read_bytes()
    except OSError as exc:
        return [{"file": rel_label, "location": "filesystem", "rule": "unreadable_file", "detail": type(exc).__name__}]

    is_png = p.suffix.lower() == ".png" or data.startswith(PNG_SIGNATURE)
    if is_png:
        try:
            segments = extract_png_text_segments(data)
        except (ValueError, zlib.error) as exc:
            return [{"file": rel_label, "location": "png", "rule": "png_corrupt", "detail": str(exc)}]
        for loc, text in segments:
            for rule, detail in scan_text_and_json(text, literals, regexes):
                findings.append({"file": rel_label, "location": loc, "rule": rule, "detail": detail})
        return findings

    text = data.decode("utf-8", "replace")
    for rule, detail in scan_text_and_json(text, literals, regexes):
        findings.append({"file": rel_label, "location": "content", "rule": rule, "detail": detail})
    return findings


def _iter_targets(paths):
    """Collect relative dir labels, (Path, rel_label) files, and filesystem errors."""
    dir_labels = []
    targets = []
    errors = []
    for raw in paths:
        root = Path(raw)
        if root.is_symlink():
            errors.append({"file": root.name, "location": "filesystem", "rule": "symlink_not_allowed", "detail": "symlink"})
            continue
        if not root.exists():
            errors.append({"file": root.name, "location": "filesystem", "rule": "missing_path", "detail": "path does not exist"})
            continue
        if root.is_file():
            targets.append((root, root.name))
            continue
        if root.is_dir():
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dirnames.sort()
                filenames.sort()
                base = Path(dirpath)
                kept_dirs = []
                for d in dirnames:
                    dp = base / d
                    rel = dp.relative_to(root).as_posix()
                    if dp.is_symlink():
                        errors.append({"file": rel, "location": "filesystem", "rule": "symlink_not_allowed", "detail": "symlink"})
                    else:
                        dir_labels.append(rel)
                        kept_dirs.append(d)
                dirnames[:] = kept_dirs
                for fn in filenames:
                    fp = base / fn
                    rel = fp.relative_to(root).as_posix()
                    targets.append((fp, rel))
            continue
        errors.append({"file": root.name, "location": "filesystem", "rule": "unsupported_file_type", "detail": "special file"})
    return dir_labels, targets, errors


def _scan_path_label(rel_label, literals, regexes):
    hits = list(scan_text(rel_label, literals, regexes))
    seen = set(hits)
    for part in Path(rel_label).parts:
        for hit in scan_text(part, literals, regexes):
            if hit not in seen:
                seen.add(hit)
                hits.append(hit)
    return hits


def _current_os_user():
    try:
        import pwd

        return pwd.getpwuid(os.getuid()).pw_name
    except (ImportError, KeyError, OSError, AttributeError):
        return None


def scan_paths(paths, *, env=None, markers=(), extra_users=(), include_hostname=True):
    """Scan all files and relative paths in `paths`. Returns (scanned_count, findings)."""
    use_env = os.environ if env is None else env
    hostname = None
    users = list(extra_users)
    if env is None:
        os_user = _current_os_user()
        if os_user:
            users.append(os_user)
        if include_hostname:
            try:
                hostname = socket.gethostname()
            except OSError:
                hostname = None
    literals, regexes = build_dynamic_rules(use_env, markers=markers, extra_users=users, hostname=hostname)
    dir_labels, targets, raw_errors = _iter_targets(paths)

    redacted = {}
    findings = []

    def safe_label(rel_label):
        if rel_label in redacted:
            return redacted[rel_label], []
        name_hits = _scan_path_label(rel_label, literals, regexes)
        if name_hits:
            token = f"<redacted name #{len(redacted) + 1}>"
            redacted[rel_label] = token
            return token, name_hits
        return rel_label, []

    for err in raw_errors:
        display, name_hits = safe_label(err["file"])
        for rule, detail in name_hits:
            findings.append({"file": display, "location": "path", "rule": rule, "detail": detail})
        findings.append({**err, "file": display})

    for drel in dir_labels:
        display, name_hits = safe_label(drel)
        for rule, detail in name_hits:
            findings.append({"file": display, "location": "path", "rule": rule, "detail": detail})

    for fp, label in targets:
        display, name_hits = safe_label(label)
        for rule, detail in name_hits:
            findings.append({"file": display, "location": "path", "rule": rule, "detail": detail})
        findings.extend(scan_file(fp, display, literals, regexes))
    return len(targets), findings


def main(argv=None):
    common.exit_on_signals()
    parser = argparse.ArgumentParser(prog="artifact_scan.py", description=__doc__)
    parser.add_argument("--path", action="append", required=True, help="file or directory to scan (repeatable)")
    parser.add_argument("--marker", action="append", default=[], help="additional synthetic secret marker to reject")
    parser.add_argument("--extra-user", action="append", default=[], help="additional username to reject")
    args = parser.parse_args(argv)

    count, findings = scan_paths(args.path, markers=args.marker, extra_users=args.extra_user)
    if findings:
        for f in findings:
            print(
                f"FAIL {f['file']} ({f['location']}): {f['rule']} [{f['detail']}]",
                file=sys.stderr,
            )
        print(f"artifact_scan: FAILED ({len(findings)} finding(s) across {count} file(s))", file=sys.stderr)
        return 1
    if count == 0:
        print("artifact_scan: FAILED (no files found to scan)", file=sys.stderr)
        return 1
    print(f"artifact_scan: clean ({count} file(s) scanned)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
