from __future__ import annotations

import html
from typing import Any, Dict

from .severity import SEVERITIES
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .identity import __author__
from .identity import __version__
from .identity import __website__
from .view import findings_of, head_of

# ═══════════════════════════════════════════════════════════════
# HTML REPORT
# ═══════════════════════════════════════════════════════════════


def place(f: Dict[str, Any]) -> str:
    where = f["file"] + (":" + str(f["line"]) if f["line"] else "")
    return where or f["target"]


def _finding(f: Dict[str, Any]) -> str:
    e = html.escape
    return (f'<details class="find"><summary>{html_chip(f["severity"], f["severity"])} {e(f["rule"])} '
            f'{e(f["title"])} — {e(place(f))}</summary>'
            + (f'<p><b>Target:</b> {e(f["target"])}</p>' if f["target"] and f["target"] != place(f) else "")
            + (f'<p><b>Evidence:</b> <code>{e(f["evidence"])}</code></p>' if f["evidence"] else "")
            + (f'<p>{e(f["detail"])}</p>' if f["detail"] else "")
            + (f'<p><b>Fix:</b> {e(f["fix"])}</p>' if f["fix"] and f["fix"] != "—" else "")
            + (f'<p>{e(f["refs"])}</p>' if f["refs"] else "") + "</details>\n")


def report_to_html(rep: Dict[str, Any], min_sev: str = "info") -> str:
    head, found = head_of(rep), findings_of(rep)
    levels = [s for s in SEVERITIES if s != "pass"]
    floor = levels.index(min_sev) if min_sev in levels else len(levels)
    found = [f for f in found if f["severity"] in levels[:floor + 1]]
    body = html_tiles([("Grade", head["grade"], f"score {head['score']}/100")]
                      + [(s.capitalize(), sum(1 for f in found if f["severity"] == s), "findings") for s in levels])
    if head["targets"]:
        body += "<h2>Networks</h2>" + html_table(["Network", "Address", "Security"], head["targets"])
    if head["notes"]:
        body += "<h2>Notes</h2>" + html_table(["Note"], [[n] for n in head["notes"]])
    body += "<h2>Findings</h2>" + html_search("Filter by rule, file, text…") if found else "<h2>No findings</h2>"
    body += "".join(_finding(f) for f in found)
    if rep.get("accepted"):
        body += "<h2>Accepted, not counted</h2>" + html_table(
            ["Severity", "Rule", "Finding", "Where", "Reason", "Until"],
            [[(html_chip(f["severity"], f["severity"]), "n"), f["rule"], f["title"], place(f), f["reason"],
              f["expires"] or "–"] for f in rep["accepted"]])
    return html_page("OWifiAudit", __version__, f"{__author__} · {__website__}", "audit report",
                     [("Generated", head["generated"])] + ([("Root", head["root"])] if head["root"] else []),
                     body, "; ".join(rep.get("accept_notes") or []))
