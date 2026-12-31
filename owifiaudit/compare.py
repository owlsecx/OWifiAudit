from __future__ import annotations

import csv
import html
import io
import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

from .colours import C
from .colours import color
from .html_report import place
from .htmlkit import html_chip, html_page, html_table, html_tiles
from .identity import __author__
from .identity import __version__
from .identity import __website__
from .severity import SEVERITIES
from .severity import sev_label
from .ui import ok
from .ui import print_header
from .ui import section
from .view import findings_of, head_of

# ═══════════════════════════════════════════════════════════════
# COMPARISON OF TWO REPORTS
# ═══════════════════════════════════════════════════════════════


def _levels(floor: str) -> List[str]:
    levels = [s for s in SEVERITIES if s not in ("pass", "info")]
    return levels[:levels.index(floor) + 1] if floor in levels else levels


def read_report(path: str) -> Dict[str, Any]:
    """Read a saved JSON report; raises ValueError / OSError."""
    try:
        doc = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except ValueError as e:
        raise ValueError(f"{path}: not valid JSON ({e})") from None
    try:
        if doc.get("tool") != "OWifiAudit":
            raise ValueError
        findings_of(doc), head_of(doc)
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ValueError(f"{path}: not a JSON report of OWifiAudit") from None
    return doc


def _index(rep: Dict[str, Any], findings: List[Dict[str, Any]], floor: str) -> Dict[Tuple, Dict[str, Any]]:
    """Findings by what they say; a line that only moved is the same finding."""
    root = str(head_of(rep)["root"] or "").rstrip("/")
    def name(f: Dict[str, Any]) -> str:
        if root and f["file"].startswith(root + "/"):
            return f["file"][len(root):]
        return Path(f["file"]).name if f["file"] and not root else f["file"]
    cut = (lambda t: t.replace(root + "/", "/")) if root else (lambda t: t)
    return {(f["rule"], name(f), cut(f["target"]) if "/" not in f["target"] or root else Path(f["target"]).name,
             cut(f["same"])): f for f in findings if f["severity"] in _levels(floor)}


def compare_reports(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """Findings that are new and findings that are gone."""
    # a report saved with --min-severity does not know the findings below it
    floor = min((r.get("min_severity") or "info" for r in (old, new)),
                key=lambda s: SEVERITIES.index(s) if s in SEVERITIES else len(SEVERITIES))
    a, b  = _index(old, findings_of(old), floor), _index(new, findings_of(new), floor)
    excused = _index(new, new.get("accepted") or [], floor)
    head  = lambda rep: {k: head_of(rep)[k] for k in ("generated", "grade", "score")}
    order = lambda f: (SEVERITIES.index(f["severity"]), f["rule"], f["file"], f["line"])
    return {"tool": "OWifiAudit", "version": __version__, "type": "comparison", "min_severity": floor,
            "old": head(old), "new": head(new),
            "added": sorted((f for k, f in b.items() if k not in a), key=order),
            "resolved": sorted((f for k, f in a.items() if k not in b and k not in excused), key=order)}


_PARTS = (("added", "New since the old report"), ("resolved", "Resolved"))


def _head_lines(diff: Dict[str, Any]) -> List[str]:
    return [f"{t}: {diff[k]['generated']}  grade {diff[k]['grade']} ({diff[k]['score']})"
            for t, k in (("Old", "old"), ("New", "new"))]


def render_diff(diff: Dict[str, Any]) -> None:
    print_header("OWifiAudit — comparison")
    for line in _head_lines(diff):
        print("  " + line)
    if not diff["added"] and not diff["resolved"]:
        print()
        ok("No differences.")
    for key, title in _PARTS:
        if diff[key]:
            section(f"{title} ({len(diff[key])})")
        for f in diff[key]:
            print("  │ " + sev_label(f["severity"]) + " " + color(f["rule"], C.CYAN) + "  " + f["title"])
            print(color(f"  │      {place(f)}  {f['evidence']}", C.DIM))
    print()


def _diff_txt(diff: Dict[str, Any]) -> str:
    lines = [f"OWifiAudit {__version__} — comparison"] + _head_lines(diff)
    for key, title in _PARTS:
        lines += ["", f"{title.upper()} ({len(diff[key])})", "-" * 70]
        for f in diff[key]:
            lines += [f"[{f['severity'].upper()}] {f['rule']}  {f['title']}", f"    {place(f)}  {f['evidence']}"]
    return "\n".join(lines) + "\n"


def _diff_md(diff: Dict[str, Any]) -> str:
    lines = ["# OWifiAudit comparison", ""] + [f"- {x}" for x in _head_lines(diff)]
    for key, title in _PARTS:
        lines += ["", f"## {title} ({len(diff[key])})", ""]
        lines += [f"- **[{f['severity'].upper()}] {f['rule']}** {f['title']} — `{place(f)}`" for f in diff[key]]
    return "\n".join(lines) + "\n"


def _diff_csv(diff: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ("rule", "severity", "title", "target", "file", "line", "evidence")
    w.writerow(("change",) + cols)
    for key, _ in _PARTS:
        for f in diff[key]:
            w.writerow([key] + [f[k] for k in cols])
    return buf.getvalue()


def _diff_html(diff: Dict[str, Any]) -> str:
    body = html_tiles([
        ("Old grade", diff["old"]["grade"], f"{diff['old']['score']}/100"),
        ("New grade", diff["new"]["grade"], f"{diff['new']['score']}/100"),
        ("New findings", len(diff["added"]), ""), ("Resolved", len(diff["resolved"]), "")])
    for key, title in _PARTS:
        if diff[key]:
            body += f"<h2>{title}</h2>" + html_table(["Severity", "Rule", "Finding", "Where", "Evidence"], [
                [(html_chip(f["severity"], f["severity"]), "n"), f["rule"], f["title"], place(f),
                 (html.escape(f["evidence"]), "b")] for f in diff[key]])
    if not diff["added"] and not diff["resolved"]:
        body += "<h2>No differences</h2>"
    return html_page("OWifiAudit", __version__, f"{__author__} · {__website__}", "audit comparison",
                     [("Old", diff["old"]["generated"]), ("New", diff["new"]["generated"])], body)


DIFF_FORMATS: Dict[str, Callable[[Dict[str, Any]], str]] = {
    "txt": _diff_txt, "md": _diff_md, "csv": _diff_csv, "html": _diff_html,
    "json": lambda diff: json.dumps(diff, indent=2, default=str) + "\n"}


def show_diff(diff: Dict[str, Any], fmt: str, output: str, floor: str, emit: Callable[[str, str], int]) -> int:
    """Print or save a comparison; `floor` (--fail-on) looks at the new findings."""
    if fmt not in DIFF_FORMATS:
        print(f"[ERROR] a comparison cannot be written as {fmt}", file=sys.stderr)
        return 1
    rc = 0
    if fmt != "txt" or output:
        rc = emit(DIFF_FORMATS[fmt](diff), output)
    else:
        render_diff(diff)
    levels = [s for s in SEVERITIES if s != "pass"]
    if floor in levels and any(f["severity"] in levels[:levels.index(floor) + 1] for f in diff["added"]):
        print(f"[FAIL] new finding at or above --fail-on '{floor}'", file=sys.stderr)
        return 2
    return rc
