from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .networks import _add_unique
from .oui import vendor_is_suspicious
from .radio import _DFS_5GHZ, _UNII1_5GHZ, _UNII3_5GHZ
from .severity import finding, sort_findings

_LURE_SSIDS = [
    "xfinitywifi", "attwifi", "free wifi", "freewifi", "free_wifi", "free public wifi",
    "free internet", "public wifi", "guest", "guest wifi", "starbucks", "google starbucks",
    "mcdonalds free wifi", "airport free wifi", "airport wifi", "hotel wifi",
    "boingo hotspot", "optimumwifi", "cablewifi", "twcwifi", "spectrumwifi",
    "btwifi", "btwifi-with-fon", "wifi4eu", "eduroam", "_the cloud", "telekom",
    "hotspot", "wi-fi", "wifi", "iphone", "androidap", "linksys", "netgear",
    "default", "dlink", "tp-link", "setup", "test",
]

# Patterns of factory-default SSIDs (unconfigured routers).
_DEFAULT_SSID_PATTERNS = [
    r"^linksys(\d{0,5})?$", r"^netgear\d{0,3}$", r"^dlink(-[0-9a-f]{4})?$", r"^default$",
    r"^tp-link_[0-9a-f]{4,6}(_5g)?$", r"^asus(_[0-9a-f]{2})?(_5g)?$", r"^belkin\.[0-9a-f]{3,4}$",
    r"^huawei-[0-9a-z]{4,6}$", r"^zte_[0-9a-z]{4,6}$", r"^fritz!box \d{4}",
    r"^tenda_[0-9a-f]{6}$", r"^mikrotik(-[0-9a-f]{6})?$", r"^vodafone[0-9a-f]{4}$",
    r"^skyhub-|^bthub|^virginmedia\d+$", r"^upc\d{6,7}$", r"^ubnt$",
]

_EVIL_TWIN_IGNORE = {"eduroam"}

def _ssid_disp(n: Dict[str, Any]) -> str:
    return n["ssid"] if n["ssid"] else "<hidden>"

def _tgt(n: Dict[str, Any]) -> str:
    return f"{_ssid_disp(n)} [{n['bssid']}]"

def _net_findings(n: Dict[str, Any]) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    sec = n["security"]
    t = _tgt(n)
    ev = f"ch {n['channel']} · {n['signal_dbm']} dBm · {n['vendor'] or 'vendor ?'}"
    if sec == "OPEN":
        ff.append(finding("encryption", "open", "critical", f"Open network: {_ssid_disp(n)}",
                          "Traffic is unencrypted; anyone nearby can read and inject frames.",
                          "Enable WPA3-SAE (or WPA2-AES at minimum). For guest Wi-Fi use "
                          "OWE (Enhanced Open) with client isolation.", ev, t))
    elif sec == "WEP":
        ff.append(finding("encryption", "wep", "critical", f"WEP encryption: {_ssid_disp(n)}",
                          "WEP keys can be recovered within minutes by passive analysis.",
                          "Replace WEP with WPA3-SAE / WPA2-AES; upgrade hardware if needed.",
                          ev, t))
    elif sec in ("WPA", "WPA-Enterprise"):
        ff.append(finding("encryption", "wpa1", "high", f"Legacy WPA (v1): {_ssid_disp(n)}",
                          "WPA1 relies on TKIP and is deprecated by the Wi-Fi Alliance.",
                          "Switch the AP to WPA2-AES (CCMP) or WPA3.", ev, t))
    elif sec in ("WPA/WPA2", "WPA/WPA2-Enterprise"):
        ff.append(finding("encryption", "wpa-mixed", "medium",
                          f"WPA/WPA2 mixed mode: {_ssid_disp(n)}",
                          "Mixed mode keeps WPA1/TKIP enabled for legacy clients.",
                          "Disable WPA1/TKIP — use WPA2-only (AES) or WPA2/WPA3 transition.",
                          ev, t))
    if "TKIP" in n["ciphers"] and sec not in ("WPA", "WPA-Enterprise", "OPEN", "WEP"):
        ff.append(finding("encryption", "tkip", "medium", f"TKIP cipher enabled: {_ssid_disp(n)}",
                          "TKIP is weak (Beck-Tews / Ohigashi-Morii) and limits rates to 54 Mbps.",
                          "Set cipher to AES/CCMP only.", ev, t))
    if sec == "WPA2" and not n["enterprise"]:
        ff.append(finding("encryption", "wpa2-psk", "low", f"WPA2-PSK only: {_ssid_disp(n)}",
                          "WPA2-PSK handshakes allow offline dictionary attacks on weak passphrases.",
                          "Prefer WPA3-SAE or WPA2/WPA3 transition; use a 16+ char random passphrase.",
                          ev, t))
    if sec == "WPA2/WPA3":
        ff.append(finding("encryption", "transition", "info",
                          f"WPA2/WPA3 transition mode: {_ssid_disp(n)}",
                          "Transition mode allows downgrade to WPA2-PSK for legacy clients.",
                          "Move to WPA3-only once all clients support SAE.", ev, t))
    if sec.startswith("WPA3") and n.get("pmf") == "capable":
        ff.append(finding("encryption", "pmf-optional", "low",
                          f"WPA3 without mandatory PMF: {_ssid_disp(n)}",
                          "WPA3 requires 802.11w Protected Management Frames.",
                          "Set PMF/802.11w to 'required'.", ev, t))
    if sec in ("WPA2",) and n.get("pmf") == "" and n["source"] == "iw":
        ff.append(finding("encryption", "no-pmf", "low", f"No PMF (802.11w): {_ssid_disp(n)}",
                          "Without PMF, management frames (deauth/disassoc) can be spoofed.",
                          "Enable PMF 'optional' or 'required' on the AP.", ev, t))
    if n.get("wps"):
        locked = n.get("wps_locked")
        sev = "medium" if locked else "high"
        st = n.get("wps_state") or "enabled"
        ff.append(finding("wps", "wps", sev, f"WPS enabled: {_ssid_disp(n)}",
                          f"WPS ({st}{', AP setup locked' if locked else ''}) — the PIN method is "
                          "vulnerable to online brute force and Pixie-Dust offline attacks.",
                          "Disable WPS entirely in the router's admin interface.", ev, t))
    if n["hidden"]:
        ff.append(finding("visibility", "hidden", "low", f"Hidden SSID at {n['bssid']}",
                          "Hiding an SSID is not a security control; clients probe for it by "
                          "name everywhere, leaking it and aiding evil-twin attacks.",
                          "Broadcast the SSID and rely on strong encryption instead.", ev, t))
    if n["mode"].lower().startswith("ad-hoc"):
        ff.append(finding("rogue", "adhoc", "medium", f"Ad-hoc (IBSS) network: {_ssid_disp(n)}",
                          "Peer-to-peer networks are unmanaged and frequently malicious lures.",
                          "Do not join unknown ad-hoc networks.", ev, t))
    if sec == "OWE":
        ff.append(finding("encryption", "owe", "pass", f"Enhanced Open (OWE): {_ssid_disp(n)}",
                          "Unauthenticated but encrypted — appropriate for public hotspots.",
                          evidence=ev, target=t))
    if sec.startswith("WPA3") and sec != "WPA2/WPA3":
        ff.append(finding("encryption", "wpa3", "pass", f"WPA3 network: {_ssid_disp(n)}",
                          "SAE resists offline dictionary attacks.", evidence=ev, target=t))
    return ff

def _lure_findings(nets: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    seen = set()
    for n in nets:
        s = n["ssid"].strip().lower()
        if not s or s in seen:
            continue
        seen.add(s)
        if s in _LURE_SSIDS and n["security"] in ("OPEN", "OWE"):
            ff.append(finding("lure", "karma-ssid", "medium",
                              f"Common auto-join SSID broadcast open: {n['ssid']}",
                              "Generic/open hotspot names are typical karma / 'KARMA-style' lures "
                              "that devices join automatically from their saved list.",
                              "Forget generic open hotspot profiles; disable auto-join on "
                              "devices for open networks.", _tgt(n), _tgt(n)))
        elif any(re.search(p, s) for p in _DEFAULT_SSID_PATTERNS):
            ff.append(finding("lure", "default-ssid", "low",
                              f"Factory-default SSID: {n['ssid']}",
                              "Default names suggest an unconfigured router (default admin "
                              "credentials, outdated firmware, possibly WPS on).",
                              "Rename the SSID, change admin password, update firmware.",
                              _tgt(n), _tgt(n)))
    return ff

def _evil_twin_findings(nets: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for n in nets:
        if n["ssid"]:
            groups.setdefault(n["ssid"], []).append(n)
    for ssid, grp in groups.items():
        if len(grp) < 2 or ssid.lower() in _EVIL_TWIN_IGNORE:
            continue
        secs = sorted({g["security"] for g in grp})
        vendors = sorted({(g["vendor"] or "Unknown").replace(" (virtual BSSID)", "") for g in grp})
        bssids = ", ".join(g["bssid"] for g in grp[:6])
        weak = [g for g in grp if g["security"] in ("OPEN", "WEP")]
        strong = [g for g in grp if g["security"] not in ("OPEN", "WEP", "OWE")]
        if weak and strong:
            ff.append(finding("rogue", "twin-downgrade", "high",
                              f"Possible evil twin: '{ssid}' seen both secured and open/WEP",
                              f"Security differs between BSSIDs ({' / '.join(secs)}). A rogue AP "
                              "cloning a trusted SSID without encryption is a classic evil-twin.",
                              "Verify every BSSID belongs to your infrastructure; enable WIPS / "
                              "rogue-AP detection on the controller.", bssids, ssid))
        elif len(secs) > 1:
            ff.append(finding("rogue", "twin-secmismatch", "medium",
                              f"Inconsistent security for SSID '{ssid}'",
                              f"BSSIDs advertise different modes: {', '.join(secs)}.",
                              "Make all APs of one SSID use identical security settings.",
                              bssids, ssid))
        known = [v for v in vendors if v not in ("Unknown", "Randomised/LAA")]
        sus = [g for g in grp if vendor_is_suspicious(g["vendor"]) or g["vendor"] == "Randomised/LAA"]
        if sus and len(grp) > len(sus):
            ff.append(finding("rogue", "twin-vendor", "high",
                              f"Suspicious BSSID cloning '{ssid}'",
                              "One or more BSSIDs come from dev-board / pentest / randomised "
                              f"hardware ({', '.join(sorted({g['vendor'] for g in sus}))}) while "
                              "others look like regular infrastructure.",
                              "Locate and physically verify the suspicious transmitter.",
                              ", ".join(g["bssid"] for g in sus), ssid))
        elif len(known) > 1:
            ff.append(finding("rogue", "twin-multivendor", "medium",
                              f"SSID '{ssid}' served by multiple vendors",
                              f"Vendors: {', '.join(vendors)}. Mixed hardware is unusual for a "
                              "single managed WLAN and may indicate a cloned SSID.",
                              "Confirm that each BSSID is an authorised access point.",
                              bssids, ssid))
        else:
            chans = sorted({g["channel"] for g in grp})
            ff.append(finding("rogue", "multi-bssid", "info",
                              f"'{ssid}' broadcast by {len(grp)} BSSIDs",
                              f"Same vendor on channel(s) {', '.join(map(str, chans))} — "
                              "consistent with a mesh / multi-AP / dual-band deployment.",
                              evidence=bssids, target=ssid))
    return ff

# ── channel analysis ───────────────────────────────────────────

def _weight(dbm: Optional[float]) -> float:
    """Interference weight from signal strength (stronger = more airtime impact)."""
    if dbm is None:
        return 0.5
    return max(0.1, min(3.0, (dbm + 100) / 20.0))

def channel_usage(nets: List[Dict[str, Any]]) -> Dict[str, Dict[int, Dict[str, Any]]]:
    out: Dict[str, Dict[int, Dict[str, Any]]] = {"2.4": {}, "5": {}, "6": {}}
    for n in nets:
        b, ch = n["band"], n["channel"]
        if b not in out or not ch:
            continue
        slot = out[b].setdefault(ch, {"count": 0, "best": -200.0, "weight": 0.0, "ssids": []})
        slot["count"] += 1
        slot["weight"] += _weight(n["signal_dbm"])
        if n["signal_dbm"] is not None and n["signal_dbm"] > slot["best"]:
            slot["best"] = n["signal_dbm"]
        _add_unique(slot["ssids"], _ssid_disp(n))
    return out

def interference_24(usage: Dict[int, Dict[str, Any]], ch: int) -> float:
    """Co- and adjacent-channel interference for 2.4 GHz (20 MHz channels overlap ±4)."""
    score = 0.0
    for c, slot in usage.items():
        d = abs(c - ch)
        if d == 0:
            score += slot["weight"]
        elif d < 5:
            score += slot["weight"] * (1 - d / 5.0) * 1.2  # adjacent overlap hurts more
    return score

def recommend_channels(nets: List[Dict[str, Any]]) -> Dict[str, Any]:
    use = channel_usage(nets)
    rec: Dict[str, Any] = {"2.4": None, "5": None, "scores_24": {}, "scores_5": {}}
    s24 = {c: round(interference_24(use["2.4"], c), 2) for c in (1, 6, 11)}
    rec["scores_24"] = s24
    rec["2.4"] = min(s24, key=lambda c: (s24[c], c))
    cands = _UNII1_5GHZ + _UNII3_5GHZ
    s5 = {c: round(use["5"].get(c, {}).get("weight", 0.0), 2) for c in cands}
    rec["scores_5"] = s5
    best5 = min(s5, key=lambda c: (s5[c], c))
    if s5[best5] > 0:
        dfs = {c: round(use["5"].get(c, {}).get("weight", 0.0), 2) for c in sorted(_DFS_5GHZ)}
        best_dfs = min(dfs, key=lambda c: (dfs[c], c))
        if dfs[best_dfs] < s5[best5]:
            rec["5_dfs_alternative"] = best_dfs
    rec["5"] = best5
    rec["usage"] = use
    return rec

def _channel_findings(nets: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    rec = recommend_channels(nets)
    use = rec["usage"]
    for ch, slot in sorted(use["2.4"].items()):
        if slot["count"] >= 5:
            ff.append(finding("channel", "crowded-24", "low",
                              f"2.4 GHz channel {ch} is congested ({slot['count']} BSSIDs)",
                              "Heavy co-channel contention reduces throughput and raises latency.",
                              f"Move your AP to channel {rec['2.4']} or to 5 GHz.",
                              ", ".join(slot["ssids"][:5]), f"ch {ch}"))
        if ch not in (1, 6, 11) and ch <= 13:
            ff.append(finding("channel", "non-standard-24", "info",
                              f"Network(s) on overlapping 2.4 GHz channel {ch}",
                              "Channels other than 1/6/11 overlap two neighbours and cause "
                              "adjacent-channel interference.",
                              "Use only channels 1, 6 or 11 in 2.4 GHz.",
                              ", ".join(slot["ssids"][:5]), f"ch {ch}"))
    for ch, slot in sorted(use["5"].items()):
        if slot["count"] >= 4:
            ff.append(finding("channel", "crowded-5", "low",
                              f"5 GHz channel {ch} is congested ({slot['count']} BSSIDs)",
                              "Many BSSIDs share this 5 GHz channel.",
                              f"Consider channel {rec['5']}" + (
                                  f" or DFS channel {rec['5_dfs_alternative']}"
                                  if rec.get("5_dfs_alternative") else "") + ".",
                              ", ".join(slot["ssids"][:5]), f"ch {ch}"))
    if use["2.4"] or use["5"]:
        ff.append(finding("channel", "recommendation", "info",
                          f"Recommended channels: 2.4 GHz → {rec['2.4']}, 5 GHz → {rec['5']}",
                          "Based on co/adjacent-channel load weighted by signal strength.",
                          "Apply on your own AP; prefer 5/6 GHz for capable clients."))
    return ff

def assess(nets: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    for n in nets:
        ff.extend(_net_findings(n))
    ff.extend(_lure_findings(nets))
    ff.extend(_evil_twin_findings(nets))
    ff.extend(_channel_findings(nets))
    return sort_findings(ff)
