from __future__ import annotations

import re
from typing import Any, Callable, Dict, List

from .severity import count_by_severity, posture_score, score_grade

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    return {"rule": f["check"], "severity": f["severity"], "title": f["title"], "file": "", "line": 0,
            "target": str(f.get("target") or ""), "evidence": str(f.get("evidence") or ""),
            "same": re.sub(r"(?:-?\d+|None) dBm|\d+ ?%", "", str(f.get("evidence") or "")),
            "detail": str(f.get("detail") or ""), "fix": str(f.get("fix") or ""), "refs": ""}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for f in rep["findings"] if f["severity"] != "pass"]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    kept  = [f for f in rep["findings"] if f["severity"] == "pass" or keep(_plain(f))]
    score = posture_score(kept)
    return dict(rep, findings=kept, summary=count_by_severity(kept), score=score, grade=score_grade(score))


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    nets = (rep.get("scan") or {}).get("networks") or []
    return {"generated": rep["generated"], "root": "", "score": rep["score"], "grade": rep["grade"],
            "targets": [[n["ssid"] or "<hidden>", n["bssid"], n["security"]] for n in nets], "notes": []}
