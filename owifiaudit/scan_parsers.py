from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .interfaces import parse_nmcli_terse
from .networks import _add_unique, decode_ssid, finalize_network, new_network, normalize_akm, normalize_cipher
from .radio import parse_freq

NMCLI_SCAN_FIELDS = ["IN-USE", "BSSID", "SSID", "MODE", "CHAN", "FREQ", "RATE",
                     "SIGNAL", "SECURITY", "WPA-FLAGS", "RSN-FLAGS"]

def _nmcli_flags(net: Dict[str, Any], flags: str, kind: str) -> None:
    toks = [t.strip() for t in re.split(r"[\s,]+", flags or "") if t.strip() and t.strip() != "--"]
    if not toks:
        return
    if kind == "rsn":
        net["rsn"] = True
    else:
        net["wpa"] = True
    for t in toks:
        tl = t.lower()
        if tl.startswith("pair_") or tl.startswith("group_"):
            c = normalize_cipher(tl.split("_", 1)[1])
            if c:
                if tl.startswith("group_"):
                    net["group_cipher"] = net["group_cipher"] or c
                _add_unique(net["ciphers"], c)
        else:
            a = normalize_akm(t)
            if a:
                _add_unique(net["akms"], a)

def parse_nmcli_scan(text: str, fields: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """Parse `nmcli -t -f <fields> dev wifi list` output."""
    fields = fields or NMCLI_SCAN_FIELDS
    nets: List[Dict[str, Any]] = []
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        vals = parse_nmcli_terse(line)
        if len(vals) < len(fields):
            vals += [""] * (len(fields) - len(vals))
        row = dict(zip(fields, vals))
        net = new_network()
        inuse = row.get("IN-USE", row.get("ACTIVE", ""))
        net["in_use"] = inuse.strip() in ("*", "yes")
        net["bssid"] = row.get("BSSID", "")
        net["ssid"], net["hidden"] = decode_ssid(row.get("SSID", ""))
        if row.get("SSID", "").strip() == "--":
            net["ssid"], net["hidden"] = "", True
        net["mode"] = row.get("MODE", "") or "Infra"
        try:
            net["channel"] = int(re.sub(r"\D", "", row.get("CHAN", "")) or 0)
        except ValueError:
            pass
        net["freq"] = parse_freq(row.get("FREQ", ""))
        net["rate"] = row.get("RATE", "").strip()
        try:
            net["signal_pct"] = int(row.get("SIGNAL", "").strip())
        except ValueError:
            pass
        sec = row.get("SECURITY", "").strip()
        net["raw_security"] = sec
        sec_toks = [t.upper() for t in sec.split() if t and t != "--"]
        net["privacy"] = bool(sec_toks)
        _nmcli_flags(net, row.get("WPA-FLAGS", ""), "wpa")
        _nmcli_flags(net, row.get("RSN-FLAGS", ""), "rsn")
        # nmcli SECURITY tokens fill gaps when flags are absent (older versions)
        for t in sec_toks:
            if t == "WPA1":
                net["wpa"] = True
            elif t == "WPA2":
                net["rsn"] = True
            elif t == "WPA3":
                net["rsn"] = True; _add_unique(net["akms"], "SAE")
            elif t == "OWE":
                _add_unique(net["akms"], "OWE")
            elif t == "802.1X":
                _add_unique(net["akms"], "802.1X")
            elif t == "WEP":
                _add_unique(net["ciphers"], "WEP")
        if (net["rsn"] or net["wpa"]) and not net["akms"]:
            _add_unique(net["akms"], "PSK")
        nets.append(finalize_network(net, "nmcli"))
    return nets

# ── iw ─────────────────────────────────────────────────────────

def parse_iw_scan(text: str) -> List[Dict[str, Any]]:
    """Parse `iw dev <if> scan` / `scan dump` output."""
    nets: List[Dict[str, Any]] = []
    net: Optional[Dict[str, Any]] = None
    sec = ""
    for raw in (text or "").splitlines():
        m = re.match(r"^BSS\s+([0-9A-Fa-f:]{17})", raw)
        if m:
            if net is not None:
                nets.append(finalize_network(net, "iw"))
            net = new_network()
            net["bssid"] = m.group(1)
            net["in_use"] = "associated" in raw
            net["privacy"] = False
            sec = ""
            continue
        if net is None:
            continue
        line = raw.strip()
        if not line:
            continue
        # section switching: headers are 'RSN:', 'WPA:', 'WPS:' at the first indent level
        hm = re.match(r"^(RSN|WPA|WPS|HT operation|VHT operation|HE operation|"
                      r"Extended capabilities|BSS Load|RM enabled capabilities)\s*:", line)
        if hm:
            sec = hm.group(1)
            if sec == "RSN":
                net["rsn"] = True
            elif sec == "WPA":
                net["wpa"] = True
            elif sec == "WPS":
                net["wps"] = True
            line = line[hm.end():].strip()
            if not line:
                continue
        elif not line.startswith("*"):
            sec = ""
        if line.startswith("freq:"):
            net["freq"] = parse_freq(line.split(":", 1)[1])
        elif line.startswith("signal:"):
            m2 = re.search(r"(-?\d+(?:\.\d+)?)\s*dBm", line)
            if m2:
                net["signal_dbm"] = float(m2.group(1))
        elif line.startswith("SSID:"):
            net["ssid"], net["hidden"] = decode_ssid(line[5:].strip())
        elif line.startswith("capability:"):
            net["privacy"] = "Privacy" in line
            if "IBSS" in line:
                net["mode"] = "Ad-Hoc"
        elif line.startswith("DS Parameter set:"):
            m2 = re.search(r"channel\s+(\d+)", line)
            if m2:
                net["channel"] = int(m2.group(1))
        elif line.startswith("* primary channel:") and not net["channel"]:
            m2 = re.search(r"(\d+)", line)
            if m2:
                net["channel"] = int(m2.group(1))
        elif sec in ("RSN", "WPA") and line.startswith("*"):
            body = line[1:].strip()
            if body.startswith("Group cipher:"):
                c = normalize_cipher(body.split(":", 1)[1])
                if c:
                    net["group_cipher"] = net["group_cipher"] or c
                    _add_unique(net["ciphers"], c)
            elif body.startswith("Pairwise ciphers:"):
                for tok in body.split(":", 1)[1].split():
                    _add_unique(net["ciphers"], normalize_cipher(tok))
            elif body.startswith("Authentication suites:"):
                for tok in re.split(r"\s+(?=[A-Z])", body.split(":", 1)[1].strip()):
                    _add_unique(net["akms"], normalize_akm(tok))
            elif body.startswith("Capabilities:") and sec == "RSN":
                if "MFP-required" in body:
                    net["pmf"] = "required"
                elif "MFP-capable" in body:
                    net["pmf"] = "capable"
        elif sec == "WPS" and line.startswith("*"):
            body = line[1:].strip()
            if body.startswith("Wi-Fi Protected Setup State"):
                net["wps_state"] = body.split(":", 1)[1].strip()
            elif body.startswith("AP setup locked"):
                net["wps_locked"] = "0x01" in body or body.endswith("1")
            elif body.startswith("Config methods") or body.startswith("Selected Registrar Config methods"):
                net["wps_methods"] = body.split(":", 1)[1].strip()
    if net is not None:
        nets.append(finalize_network(net, "iw"))
    for n in nets:
        if n["wps"] is None:
            n["wps"] = False
    return nets

# ── iwlist ─────────────────────────────────────────────────────

def parse_iwlist_scan(text: str) -> List[Dict[str, Any]]:
    """Parse `iwlist <if> scan` (wireless-tools) output."""
    nets: List[Dict[str, Any]] = []
    net: Optional[Dict[str, Any]] = None
    ie = ""
    for raw in (text or "").splitlines():
        line = raw.strip()
        m = re.match(r"^Cell\s+\d+\s*-\s*Address:\s*([0-9A-Fa-f:]{17})", line)
        if m:
            if net is not None:
                nets.append(finalize_network(net, "iwlist"))
            net = new_network()
            net["bssid"] = m.group(1)
            net["wps"] = False
            ie = ""
            continue
        if net is None or not line:
            continue
        if line.startswith("Channel:"):
            try:
                net["channel"] = int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith("Frequency:"):
            net["freq"] = parse_freq(line.split(":", 1)[1])
            m2 = re.search(r"Channel\s+(\d+)", line)
            if m2 and not net["channel"]:
                net["channel"] = int(m2.group(1))
        elif "Signal level" in line:
            m2 = re.search(r"Signal level[=:]\s*(-?\d+(?:\.\d+)?)\s*dBm", line)
            if m2:
                net["signal_dbm"] = float(m2.group(1))
            else:
                m3 = re.search(r"Signal level[=:]\s*(\d+)\s*/\s*(\d+)", line)
                if m3 and int(m3.group(2)):
                    net["signal_pct"] = int(100 * int(m3.group(1)) / int(m3.group(2)))
        elif line.startswith("Encryption key:"):
            net["privacy"] = line.split(":", 1)[1].strip().lower() == "on"
        elif line.startswith("ESSID:"):
            v = line.split(":", 1)[1].strip()
            if v.startswith('"') and v.endswith('"') and len(v) >= 2:
                v = v[1:-1]
            net["ssid"], net["hidden"] = decode_ssid(v)
        elif line.startswith("Mode:"):
            md = line.split(":", 1)[1].strip()
            net["mode"] = "Ad-Hoc" if md.lower().startswith("ad-hoc") else "Infra"
        elif line.startswith("IE:"):
            body = line[3:].strip()
            if "WPA2" in body or "802.11i" in body:
                ie = "RSN"; net["rsn"] = True
            elif body.startswith("WPA Version"):
                ie = "WPA"; net["wpa"] = True
            elif "0050F204" in body.upper().replace(" ", ""):
                ie = ""; net["wps"] = True
            else:
                ie = ""
        elif ie and line.startswith("Group Cipher"):
            c = normalize_cipher(line.split(":", 1)[1])
            if c:
                net["group_cipher"] = net["group_cipher"] or c
                _add_unique(net["ciphers"], c)
        elif ie and line.startswith("Pairwise Ciphers"):
            for tok in line.split(":", 1)[1].split():
                _add_unique(net["ciphers"], normalize_cipher(tok))
        elif ie and line.startswith("Authentication Suites"):
            rest = line.split(":", 1)[1]
            for tok in re.findall(r"unknown\s*\(\d+\)|[A-Za-z0-9./-]+", rest):
                _add_unique(net["akms"], normalize_akm(tok))
    if net is not None:
        nets.append(finalize_network(net, "iwlist"))
    return nets
