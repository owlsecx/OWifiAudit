from __future__ import annotations

import json
from datetime import date
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Dict, List

from .view import findings_of, with_findings

# ═══════════════════════════════════════════════════════════════
# ACCEPTED FINDINGS
# ═══════════════════════════════════════════════════════════════


# One JSON list; each entry accepts one rule in some places:
#   {"rule": "open", "where": "*", "reason": "...", "expires": "2027-06-30"}
# "where" is compared with the file, "file:line", the target and the evidence
# of a finding and may use * and ?; "expires" is optional. Accepted findings
# leave the score but stay listed in every report.

def load_accepted(path: str) -> List[Dict[str, str]]:
    """Read and check an accepted-findings file; raises ValueError / OSError."""
    text = Path(path).expanduser().read_text(encoding="utf-8-sig")
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ValueError(f"{path}: not valid JSON ({e})") from None
    if not isinstance(data, list):
        raise ValueError(f"{path}: expected a list of entries")
    for i, e in enumerate(data, 1):
        if not isinstance(e, dict) or not all(isinstance(e.get(k), str) and e[k].strip()
                                              for k in ("rule", "where", "reason")):
            raise ValueError(f"{path}: entry {i} needs rule, where and reason")
        e["rule"] = e["rule"].strip()
        if e.get("expires"):
            try:
                date.fromisoformat(str(e["expires"]))
            except ValueError:
                raise ValueError(f"{path}: entry {i}: expires must be YYYY-MM-DD") from None
    return data


def _matches(entry: Dict[str, str], f: Dict[str, Any]) -> bool:
    where = entry["where"].strip()
    return entry["rule"] == f["rule"] and any(
        fnmatchcase(text, where) for text in (f["file"], f"{f['file']}:{f['line']}", f["target"], f["evidence"]) if text)


def apply_accepted(rep: Dict[str, Any], entries: List[Dict[str, str]]) -> Dict[str, Any]:
    """The report without the accepted findings, which move to rep["accepted"]."""
    today  = date.today().isoformat()
    active = [e for e in entries if not e.get("expires") or str(e["expires"]) >= today]
    notes  = [f"acceptance expired on {e['expires']}: {e['rule']} {e['where']}"
              for e in entries if e not in active]
    accepted: List[Dict[str, Any]] = []
    used: List[Dict[str, str]] = []
    for f in findings_of(rep):
        hit = next((e for e in active if _matches(e, f)), None)
        if hit is not None:
            used.append(hit)
            accepted.append(dict(f, reason=hit["reason"], expires=hit.get("expires", "")))
    notes += [f"acceptance matched nothing: {e['rule']} {e['where']}" for e in active if e not in used]
    rep = with_findings(rep, lambda f: not any(_matches(e, f) for e in active))
    return dict(rep, accepted=accepted, accept_notes=notes)


def accepted_text(rep: Dict[str, Any], mark: str = "") -> str:
    """The accepted findings and the notes about the list; mark="md" for Markdown."""
    lines, code = [], "`" if mark else ""
    if rep.get("accepted"):
        head = f"Accepted, not counted ({len(rep['accepted'])})"
        lines += ["", "## " + head, ""] if mark else ["", head]
        for f in rep["accepted"]:
            where = f["file"] + (":" + str(f["line"]) if f["line"] else "") or f["target"]
            until = f" (until {f['expires']})" if f["expires"] else ""
            lines.append(f"{'- **' + f['rule'] + '**' if mark else '  ' + f['rule']} {f['title']} — "
                         f"{code}{where}{code} — {f['reason']}{until}")
    if rep.get("accept_notes") and mark:
        lines.append("")
    lines += [("- " if mark else "") + "Note: " + n for n in rep.get("accept_notes") or []]
    return "\n".join(lines) + "\n" if lines else ""
