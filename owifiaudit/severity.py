from __future__ import annotations

from typing import Dict, List, Tuple

from .colours import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_RANK: Dict[str, int] = {
    "critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "pass": 0,
}

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 10, "low": 4, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

CATEGORIES: Dict[str, str] = {
    "interface":   "Wireless Interfaces",
    "encryption":  "Encryption & Authentication",
    "wps":         "Wi-Fi Protected Setup",
    "visibility":  "Hidden / Broadcast SSIDs",
    "rogue":       "Rogue AP / Evil-Twin",
    "lure":        "Karma / Lure SSIDs",
    "channel":     "Channel Congestion",
    "connection":  "Current Connection",
    "privacy":     "Client Privacy",
    "profiles":    "Saved Profiles",
    "tooling":     "Tooling / Environment",
}

def finding(category: str, check: str, severity: str, title: str,
            detail: str = "", fix: str = "", evidence: str = "",
            target: str = "") -> Dict[str, str]:
    if severity not in _SEV_RANK:
        severity = "info"
    return {
        "category": category, "check": check, "severity": severity,
        "title": title, "detail": detail, "fix": fix, "evidence": evidence,
        "target": target,
    }

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, threshold: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(threshold, 99)

def sort_findings(ff: List[Dict[str, str]]) -> List[Dict[str, str]]:
    return sorted(ff, key=lambda f: (-_SEV_RANK.get(f["severity"], 0),
                                     f["category"], f.get("target", ""), f["title"]))

def count_by_severity(ff: List[Dict[str, str]]) -> Dict[str, int]:
    out = {s: 0 for s in SEVERITIES}
    for f in ff:
        out[f["severity"]] = out.get(f["severity"], 0) + 1
    return out

def posture_score(ff: List[Dict[str, str]]) -> int:
    """0–100 environment score; penalties are de-duplicated per (check, severity)."""
    seen: Dict[Tuple[str, str], int] = {}
    for f in ff:
        key = (f["check"], f["severity"])
        seen[key] = seen.get(key, 0) + 1
    total = 0.0
    for (_chk, sev), n in seen.items():
        p = _SEV_PENALTY.get(sev, 0)
        # diminishing returns for repeated identical findings
        total += p + p * 0.25 * min(n - 1, 4)
    return max(0, min(100, int(round(100 - total))))

def score_grade(score: int) -> str:
    for lim, g in ((90, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= lim:
            return g
    return "F"

def grade_color(g: str) -> str:
    return {"A": C.GREEN, "B": C.GREEN, "C": C.YELLOW, "D": C.ORANGE,
            "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)
