from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .oui import normalize_mac, oui_lookup
from .radio import channel_to_freq, dbm_to_pct, freq_band, freq_to_channel, pct_to_dbm

def new_network() -> Dict[str, Any]:
    return {
        "ssid": "", "bssid": "", "hidden": False, "channel": 0, "freq": 0,
        "band": "?", "signal_dbm": None, "signal_pct": None, "mode": "Infra",
        "rate": "", "privacy": None, "rsn": False, "wpa": False,
        "akms": [], "ciphers": [], "group_cipher": "", "pmf": "",
        "wps": None, "wps_state": "", "wps_locked": None, "wps_methods": "",
        "in_use": False, "vendor": "", "security": "", "enterprise": False,
        "source": "", "raw_security": "",
    }

def _add_unique(lst: List[str], *items: str) -> None:
    for it in items:
        if it and it not in lst:
            lst.append(it)

def normalize_akm(token: str) -> str:
    t = (token or "").strip().upper()
    if not t:
        return ""
    if "SUITE-B" in t or "SUITE_B" in t:
        return "SUITE-B-192"
    if "OWE" in t:
        return "OWE"
    if "SAE" in t:
        return "SAE"
    if "802.1X" in t or "8021X" in t or "EAP" in t or t == "IEEE":
        return "802.1X"
    if "PSK" in t:
        return "PSK"
    m = re.match(r"UNKNOWN\s*\((\d+)\)", t)
    if m:
        return {"8": "SAE", "9": "SAE", "18": "OWE", "12": "SUITE-B-192",
                "1": "802.1X", "2": "PSK", "6": "PSK", "5": "802.1X"}.get(m.group(1), "")
    return ""

def normalize_cipher(token: str) -> str:
    t = (token or "").strip().upper()
    for key in ("CCMP-256", "GCMP-256", "GCMP", "CCMP", "TKIP", "WEP-104", "WEP-40", "WEP"):
        if key in t:
            return "WEP" if key.startswith("WEP") else key
    if t == "AES":
        return "CCMP"
    return ""

_HEX_ESC = re.compile(r"\\x([0-9A-Fa-f]{2})")

def decode_ssid(raw: str) -> Tuple[str, bool]:
    """Decode iw-style \\xNN escapes. Returns (ssid, hidden)."""
    s = raw or ""
    if "\\x" in s:
        try:
            b = bytearray()
            i = 0
            while i < len(s):
                m = _HEX_ESC.match(s, i)
                if m:
                    b.append(int(m.group(1), 16)); i = m.end()
                else:
                    b.extend(s[i].encode("utf-8")); i += 1
            s = b.decode("utf-8", errors="replace")
        except (ValueError, UnicodeError):
            pass
    hidden = (s.strip("\x00").strip() == "")
    return ("" if hidden else s), hidden

def classify_security(net: Dict[str, Any]) -> str:
    """Return a canonical security label from parsed flags."""
    akms = set(net.get("akms") or [])
    ciph = set(net.get("ciphers") or [])
    if net.get("group_cipher"):
        ciph.add(net["group_cipher"])
    rsn, wpa = bool(net.get("rsn")), bool(net.get("wpa"))
    ent = "802.1X" in akms or "SUITE-B-192" in akms
    net["enterprise"] = ent
    if "OWE" in akms and not (akms - {"OWE"}):
        return "OWE"
    if rsn or wpa or akms:
        if "SUITE-B-192" in akms:
            return "WPA3-Enterprise-192"
        if "SAE" in akms and "PSK" in akms:
            return "WPA2/WPA3"
        if "SAE" in akms:
            return "WPA3"
        if rsn and wpa:
            base = "WPA/WPA2"
        elif rsn:
            base = "WPA2"
        else:
            base = "WPA"
        if not rsn and not wpa and "OWE" in akms:
            return "OWE"
        if ent:
            return base + "-Enterprise"
        return base
    if net.get("privacy") or "WEP" in ciph:
        return "WEP"
    return "OPEN"

def finalize_network(net: Dict[str, Any], source: str) -> Dict[str, Any]:
    net["source"] = source
    net["bssid"] = normalize_mac(net["bssid"]) or net["bssid"]
    if net["freq"] and not net["channel"]:
        net["channel"] = freq_to_channel(net["freq"])
    if net["channel"] and not net["freq"]:
        net["freq"] = channel_to_freq(net["channel"])
    net["band"] = freq_band(net["freq"]) if net["freq"] else "?"
    if net["signal_dbm"] is not None and net["signal_pct"] is None:
        net["signal_pct"] = dbm_to_pct(net["signal_dbm"])
    if net["signal_pct"] is not None and net["signal_dbm"] is None:
        net["signal_dbm"] = pct_to_dbm(net["signal_pct"])
    if not net["ssid"]:
        net["hidden"] = True
    net["vendor"] = oui_lookup(net["bssid"])
    net["security"] = classify_security(net)
    return net
