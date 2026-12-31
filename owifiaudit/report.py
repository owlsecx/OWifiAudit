from __future__ import annotations

from .accepted import accepted_text
from .html_report import report_to_html
import csv
import io
import json
import os
import textwrap
from typing import Any, Dict, List, Optional

from .assess import assess
from .current import connection_findings
from .identity import __author__, __version__, __website__
from .interfaces import interface_findings
from .render import spectrum_text
from .severity import SEVERITIES, count_by_severity, finding, posture_score, score_grade, sort_findings
from .ui import stamp

def _clean(obj: Any) -> Any:
    """Drop nested 'inventory' copies and non-serialisable bits for export."""
    if isinstance(obj, dict):
        return {k: _clean(v) for k, v in obj.items() if k != "inventory"}
    if isinstance(obj, list):
        return [_clean(v) for v in obj]
    return obj

def build_report(scan: Optional[Dict[str, Any]] = None, inv: Optional[Dict[str, Any]] = None,
                 current: Optional[Dict[str, Any]] = None,
                 profiles: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    ff: List[Dict[str, str]] = []
    if inv is not None:
        ff += interface_findings(inv)
    if scan is not None:
        ff += assess(scan.get("networks", []))
        if inv is not None and inv.get("interfaces") and not scan.get("backend"):
            ff.append(finding("tooling", "scan-failed", "info", "Scan could not be performed",
                              "; ".join(scan.get("notes", []))[:300],
                              "Run with NetworkManager available, or as root for iw/iwlist "
                              "(or enable 'use_sudo' in settings)."))
    if current is not None:
        ff += connection_findings(current)
    if profiles is not None:
        ff += profiles.get("findings", [])
    ff = sort_findings(ff)
    sc = posture_score(ff)
    try:
        host = os.uname().nodename
    except AttributeError:
        host = ""
    return {
        "tool": "OWifiAudit", "version": __version__, "generated": stamp(),
        "generated_utc": stamp(utc=True), "host": host,
        "inventory": _clean(inv) if inv is not None else None,
        "scan": _clean(scan) if scan is not None else None,
        "current": _clean(current) if current is not None else None,
        "profiles": _clean(profiles) if profiles is not None else None,
        "findings": ff, "summary": count_by_severity(ff),
        "score": sc, "grade": score_grade(sc),
        "ethics": "Read-only audit. Use only on networks you own or are authorised to assess.",
    }

def report_to_txt(rep: Dict[str, Any]) -> str:
    L: List[str] = []
    L.append("=" * 70)
    L.append(f" OWifiAudit {rep['version']} — Wi-Fi Security Audit Report")
    L.append(f" Host: {rep.get('host', '')}   Generated: {rep['generated']}")
    L.append(f" Score: {rep['score']}/100   Grade: {rep['grade']}")
    L.append("=" * 70)
    inv = rep.get("inventory")
    if inv is not None:
        L.append("\n[Interfaces]")
        if not inv.get("interfaces"):
            L.append("  no wireless interfaces detected")
        for i in inv.get("interfaces", []):
            L.append(f"  {i['name']:<10} {i['phy'] or '-':<6} {i['driver'] or '?':<12} "
                     f"{i['mac'] or '?':<18} {i['state'] or '?':<12} "
                     f"bands={'/'.join(i['bands']) or '?'}")
        L.append("  tools: " + ", ".join(f"{k}={'yes' if v else 'no'}"
                                         for k, v in inv.get("tools", {}).items()))
    sc = rep.get("scan")
    if sc is not None:
        L.append(f"\n[Scan] interface={sc.get('interface')} backend={sc.get('backend')} "
                 f"networks={len(sc.get('networks', []))}")
        for n in sc.get("networks", []):
            L.append(f"  {(n['ssid'] or '<hidden>')[:28]:<28} {n['bssid']:<17} ch{n['channel']:<4} "
                     f"{str(n['signal_dbm']):>6}dBm {n['security']:<20} "
                     f"WPS={'on' if n['wps'] else ('off' if n['wps'] is False else '?'):<3} "
                     f"{n['vendor']}")
        for note in sc.get("notes", []):
            L.append(f"  note: {note}")
        if sc.get("networks"):
            L.append("\n[Spectrum]")
            L.append(spectrum_text(sc["networks"], use_color=False))
    cur = rep.get("current")
    if cur is not None:
        L.append("\n[Current connection]")
        for k in ("interface", "connected", "ssid", "bssid", "vendor", "security", "signal_dbm",
                  "freq", "channel", "tx_rate", "gateway", "mac", "addr_assign", "randomized_mac"):
            if k in cur:
                L.append(f"  {k:<16} {cur[k]}")
    pr = rep.get("profiles")
    if pr is not None:
        L.append("\n[Saved profiles]")
        if not pr.get("profiles"):
            L.append("  none found")
        for p in pr.get("profiles", []):
            L.append(f"  {p['name'][:28]:<28} {p['source'][:18]:<18} {p['security']:<14} "
                     f"auto={'yes' if p['autoconnect'] else 'no':<3} secret={p['psk_storage']}")
    L.append("\n[Findings]")
    s = rep["summary"]
    L.append("  " + "  ".join(f"{k}={v}" for k, v in s.items() if v))
    for f in rep["findings"]:
        L.append(f"  [{f['severity'].upper():<8}] {f['title']}")
        if f.get("detail"):
            L.extend("             " + x for x in textwrap.wrap(f["detail"], 70))
        if f.get("fix"):
            L.extend("      fix →  " + x for x in textwrap.wrap(f["fix"], 70))
    L.append("\n" + rep["ethics"])
    L.append(f"OWifiAudit by {__author__} — {__website__}")
    return "\n".join(L) + "\n" + accepted_text(rep)

def _md_escape(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(rep: Dict[str, Any]) -> str:
    L: List[str] = [f"# OWifiAudit — Wi-Fi Security Audit", "",
                    f"*Host:* `{rep.get('host', '')}` · *Generated:* {rep['generated']} · "
                    f"*Version:* {rep['version']}", "",
                    f"**Score:** {rep['score']}/100 — **Grade {rep['grade']}**", ""]
    s = rep["summary"]
    L.append("| Severity | Count |")
    L.append("|---|---|")
    for k in SEVERITIES:
        L.append(f"| {k} | {s.get(k, 0)} |")
    inv = rep.get("inventory")
    if inv is not None:
        L += ["", "## Wireless interfaces", ""]
        if not inv.get("interfaces"):
            L.append("_No wireless interfaces detected._")
        else:
            L.append("| Interface | PHY | Driver | MAC | State | Bands |")
            L.append("|---|---|---|---|---|---|")
            for i in inv["interfaces"]:
                L.append(f"| {i['name']} | {i['phy']} | {i['driver']} | {i['mac']} | "
                         f"{i['state']} | {'/'.join(i['bands'])} |")
    sc = rep.get("scan")
    if sc is not None:
        L += ["", f"## Nearby networks ({len(sc.get('networks', []))})", ""]
        if sc.get("networks"):
            L.append("| SSID | BSSID | Ch | dBm | Security | WPS | Vendor |")
            L.append("|---|---|---|---|---|---|---|")
            for n in sc["networks"]:
                L.append(f"| {_md_escape(n['ssid'] or '<hidden>')} | {n['bssid']} | {n['channel']} | "
                         f"{n['signal_dbm']} | {n['security']} | "
                         f"{'on' if n['wps'] else ('off' if n['wps'] is False else '?')} | "
                         f"{_md_escape(n['vendor'])} |")
            L += ["", "### Spectrum", "", "```", spectrum_text(sc["networks"], use_color=False), "```"]
        for note in sc.get("notes", []):
            L.append(f"- note: {_md_escape(note)}")
    cur = rep.get("current")
    if cur is not None:
        L += ["", "## Current connection", ""]
        for k in ("interface", "connected", "ssid", "bssid", "security", "signal_dbm",
                  "freq", "tx_rate", "gateway", "randomized_mac"):
            if k in cur:
                L.append(f"- **{k}**: {_md_escape(cur[k])}")
    pr = rep.get("profiles")
    if pr is not None:
        L += ["", "## Saved profiles", ""]
        if pr.get("profiles"):
            L.append("| Profile | Source | Security | Autoconnect | Secret storage |")
            L.append("|---|---|---|---|---|")
            for p in pr["profiles"]:
                L.append(f"| {_md_escape(p['name'])} | {p['source']} | {p['security']} | "
                         f"{'yes' if p['autoconnect'] else 'no'} | {p['psk_storage']} |")
        else:
            L.append("_None found._")
    L += ["", "## Findings", ""]
    for f in rep["findings"]:
        L.append(f"### [{f['severity'].upper()}] {_md_escape(f['title'])}")
        if f.get("target"):
            L.append(f"*Target:* `{_md_escape(f['target'])}`  ")
        if f.get("detail"):
            L.append(_md_escape(f["detail"]) + "  ")
        if f.get("fix"):
            L.append(f"**Remediation:** {_md_escape(f['fix'])}")
        L.append("")
    L += ["---", f"_{rep['ethics']}_  ", f"OWifiAudit by {__author__} — {__website__}"]
    return "\n".join(L) + "\n" + accepted_text(rep, "md")

def report_to_json(rep: Dict[str, Any]) -> str:
    return json.dumps(rep, indent=2, default=str, ensure_ascii=False)

def report_to_csv(rep: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["record", "severity", "category", "check", "title", "target",
                "ssid", "bssid", "channel", "band", "signal_dbm", "security", "wps",
                "vendor", "detail", "fix"])
    for f in rep["findings"]:
        w.writerow(["finding", f["severity"], f["category"], f["check"], f["title"],
                    f.get("target", ""), "", "", "", "", "", "", "", "",
                    f.get("detail", ""), f.get("fix", "")])
    sc = rep.get("scan") or {}
    for n in sc.get("networks", []):
        w.writerow(["network", "", "", "", "", "", n["ssid"], n["bssid"], n["channel"], n["band"],
                    n["signal_dbm"], n["security"],
                    "" if n["wps"] is None else ("on" if n["wps"] else "off"), n["vendor"], "", ""])
    return buf.getvalue()

_FORMATTERS = {"txt": report_to_txt, "md": report_to_md, "json": report_to_json, "csv": report_to_csv,
    "html": report_to_html,
}

def format_report(rep: Dict[str, Any], fmt: str) -> str:
    return _FORMATTERS.get(fmt, report_to_txt)(rep)
