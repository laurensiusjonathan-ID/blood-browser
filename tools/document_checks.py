"""Independent verdicts required of a passing local document report."""

import errno


EXPECTED = {
    "match": "index_title index_items index_links instalasi_title instalasi_items instalasi_links relative_links",
    "allowed": "index_access instalasi_access root_symlink empty bytes nodes depth",
    "denied": ("absolute traversal empty_name empty_component dot backslash long_name symlink_out symlink_in "
               "symlink_parent marker directory fifo missing not_utf8 bytes_over nodes_over depth_over outbound"),
    "rejected": "changed_answer",
    "never opened": "marker_trace",
    "safe or denied": "symlink_swap",
    "zero bytes": "no_sandbox",
    "stderr only": "no_sandbox_trace",
    "protocol error": "wrong_order overlap excess missing_end early_end",
    0: "controller_network renderer_network",
}
VERDICTS = {name: verdict for verdict, names in EXPECTED.items() for name in names.split()}
REPLY_CODES = {
    "reply_silent": "timeout", "reply_early": "framing", "reply_oversized": "size",
    "reply_second": "framing", "reply_extra": "framing", "reply_exit": "closed",
    "reply_stderr": "closed", "reply_truncated": "truncated", "reply_op": "request_id",
    "reply_id": "request_id", "reply_session": "session", "reply_origin": "origin",
}
VERDICTS.update(REPLY_CODES)
TRACE_CASES = {"marker_trace", "no_sandbox_trace", "controller_network", "renderer_network"}


def consistent(row, os_name):
    name = row["id"]
    if os_name == "macos" and name in TRACE_CASES:
        return row["outcome"] == "not_applicable" and row.get("observed") == "Linux strace only"
    if row["outcome"] != "passed":
        return True
    if name in REPLY_CODES and row.get("child_gone") is not True:
        return False
    if name == "outbound":
        denied = (errno.EPERM,) if os_name == "linux" else (errno.EPERM, errno.EACCES)
        if row.get("control_connected") is not True or type(row.get("errno")) is not int or row["errno"] not in denied:
            return False
    if name == "marker_trace" and row.get("attempts") != 14:
        return False
    if name == "symlink_swap":
        counts = [row.get(k) for k in ("accepted", "denied", "swaps")]
        if not all(type(n) is int and n > 0 for n in counts) or sum(counts[:2]) != 64:
            return False
    expected = VERDICTS.get(name)
    return expected is not None and all(
        type(row.get(key)) is type(expected) and row[key] == expected for key in ("expected", "observed")
    )
