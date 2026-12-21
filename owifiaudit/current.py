from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from .commands import run_cmd, which
from .interfaces import discover_interfaces, pick_interface
from .networks import decode_ssid
from .oui import normalize_mac, oui_lookup
from .radio import freq_band, freq_to_channel, parse_freq
from .scan_parsers import NMCLI_SCAN_FIELDS, parse_iw_scan, parse_nmcli_scan
from .severity import finding

def parse_iw_link(text: str) -> Dict[str, Any]:
    """Parse `iw dev <if> link`."""
    d: Dict[str, Any] = {"connected": False, "bssid": "", "ssid": "", "freq": 0,
                         "signal_dbm": None, "tx_rate": "", "rx_rate": ""}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if line.lower().startswith("not connected"):
            return d
        m = re.match(r"^Connected to\s+([0-9A-Fa-f:]{17})", line)
        if m:
            d["connected"] = True
            d["bssid"] = normalize_mac(m.group(1))
        elif line.startswith("SSID:"):
            d["ssid"], _ = decode_ssid(line[5:].strip())
        elif line.startswith("freq:"):
            d["freq"] = parse_freq(line.split(":", 1)[1])
        elif line.startswith("signal:"):
            m2 = re.search(r"(-?\d+(?:\.\d+)?)\s*dBm", line)
            if m2:
                d["signal_dbm"] = float(m2.group(1))
        elif line.startswith("tx bitrate:"):
            d["tx_rate"] = line.split(":", 1)[1].strip()
        elif line.startswith("rx bitrate:"):
            d["rx_rate"] = line.split(":", 1)[1].strip()
    return d

def parse_nmcli_kv(text: str) -> Dict[str, str]:
    """Parse `nmcli -t ... show` key:value output (multi-valued keys get [n] suffixes)."""
    d: Dict[str, str] = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        v = v.replace("\\:", ":").strip()
        base = re.sub(r"\[\d+\]$", "", k)
        if base != k and base in d and d[base]:
            d[base] += ", " + v
        else:
            d[base] = v
    return d

def default_gateway(iface: str = "") -> str:
    """Read the IPv4 default route from /proc/net/route (no tools needed)."""
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            next(f, None)
            for line in f:
                p = line.split()
                if len(p) < 3 or p[1] != "00000000":
                    continue
                if iface and p[0] != iface:
                    continue
                gw = int(p[2], 16)
                return ".".join(str((gw >> (8 * i)) & 0xFF) for i in range(4))
    except (OSError, ValueError):
        pass
    return ""

def nm_global_randomization() -> Dict[str, str]:
    """Look for NetworkManager MAC-randomisation defaults in its config files."""
    out: Dict[str, str] = {}
    files = [Path("/etc/NetworkManager/NetworkManager.conf")]
    for d in ("/etc/NetworkManager/conf.d", "/usr/lib/NetworkManager/conf.d"):
        try:
            files += sorted(Path(d).glob("*.conf"))
        except OSError:
            pass
    for f in files:
        try:
            txt = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in txt.splitlines():
            line = line.strip()
            for key in ("wifi.scan-rand-mac-address", "wifi.cloned-mac-address",
                        "ethernet.cloned-mac-address"):
                if line.startswith(key) and "=" in line:
                    out[key] = line.split("=", 1)[1].strip()
    return out

def current_connection(iface: Optional[str] = None,
                       inv: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    inv = inv if inv is not None else discover_interfaces()
    res: Dict[str, Any] = {"interface": None, "connected": False, "notes": [], "inventory": inv}
    if not inv["interfaces"]:
        res["notes"].append("no wireless interfaces detected")
        return res
    name = pick_interface(inv, iface or "")
    if not name:
        res["notes"].append(f"interface '{iface}' not found")
        return res
    res["interface"] = name
    itf = next((i for i in inv["interfaces"] if i["name"] == name), {})
    res["mac"] = itf.get("mac", "")
    res["addr_assign"] = itf.get("addr_assign", "")
    res["randomized_mac"] = itf.get("randomized_mac")
    r = run_cmd(["iw", "dev", name, "link"], timeout=8)
    link = parse_iw_link(r.out) if r.ok else {}
    if not r.ok and not r.missing:
        res["notes"].append(r.summary())
    res.update({k: v for k, v in link.items() if v not in (None, "", 0) or k == "connected"})
    r = run_cmd(["nmcli", "-t", "device", "show", name], timeout=8)
    if r.ok:
        kv = parse_nmcli_kv(r.out)
        conn = kv.get("GENERAL.CONNECTION", "")
        if conn and conn != "--":
            res["profile"] = conn
            res["connected"] = True
        res["ip4"] = kv.get("IP4.ADDRESS", "")
        res["gateway"] = kv.get("IP4.GATEWAY", "") or res.get("gateway", "")
        res["dns"] = kv.get("IP4.DNS", "")
        res["nm_state"] = kv.get("GENERAL.STATE", "")
        if conn and conn != "--":
            r2 = run_cmd(["nmcli", "-t", "connection", "show", conn], timeout=8)
            if r2.ok:
                pk = parse_nmcli_kv(r2.out)
                res["key_mgmt"] = pk.get("802-11-wireless-security.key-mgmt", "")
                res["cloned_mac"] = pk.get("802-11-wireless.cloned-mac-address", "")
                res["pmf_setting"] = pk.get("802-11-wireless-security.pmf", "")
                res["ssid"] = res.get("ssid") or pk.get("802-11-wireless.ssid", "")
    if not res.get("gateway"):
        res["gateway"] = default_gateway(name)
    if res.get("freq"):
        res["channel"] = freq_to_channel(res["freq"])
        res["band"] = freq_band(res["freq"])
    # derive security from a cached scan entry if possible
    if res.get("bssid") or res.get("ssid"):
        cands: List[Dict[str, Any]] = []
        if not cands and which("nmcli"):
            r3 = run_cmd(["nmcli", "-t", "-e", "yes", "-f", ",".join(NMCLI_SCAN_FIELDS),
                          "dev", "wifi", "list", "ifname", name], timeout=10)
            cands = parse_nmcli_scan(r3.out) if r3.ok else []
        if not cands and which("iw"):
            r4 = run_cmd(["iw", "dev", name, "scan", "dump"], timeout=8)
            cands = parse_iw_scan(r4.out) if r4.ok else []
        for n in cands:
            if (res.get("bssid") and n["bssid"] == res["bssid"]) or n.get("in_use"):
                res["security"] = n["security"]
                res["wps"] = n.get("wps")
                res["vendor"] = n["vendor"]
                res["bssid"] = res.get("bssid") or n["bssid"]
                if res.get("signal_dbm") is None:
                    res["signal_dbm"] = n["signal_dbm"]
                if not res.get("freq"):
                    res["freq"], res["channel"], res["band"] = n["freq"], n["channel"], n["band"]
                break
    if not res.get("security") and res.get("key_mgmt"):
        res["security"] = {"none": "OPEN/WEP", "wpa-psk": "WPA2", "sae": "WPA3",
                           "wpa-eap": "WPA2-Enterprise", "owe": "OWE",
                           "wpa-eap-suite-b-192": "WPA3-Enterprise-192"}.get(res["key_mgmt"],
                                                                              res["key_mgmt"])
    if res.get("bssid") and not res.get("vendor"):
        res["vendor"] = oui_lookup(res["bssid"])
    res["connected"] = bool(res.get("connected") or link.get("connected"))
    res["nm_global"] = nm_global_randomization()
    return res

def connection_findings(c: Dict[str, Any]) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    if not c.get("interface"):
        return ff
    n = c["interface"]
    if not c.get("connected"):
        ff.append(finding("connection", "not-connected", "info", f"{n} is not connected",
                          "No active Wi-Fi association to assess.", target=n))
    else:
        sec = c.get("security", "")
        tgt = f"{c.get('ssid') or '?'} via {n}"
        if sec in ("OPEN", "OPEN/WEP"):
            ff.append(finding("connection", "conn-open", "critical",
                              "Currently connected to an unencrypted network",
                              "All non-TLS traffic is visible to anyone in radio range.",
                              "Use a VPN immediately or switch to a WPA2/WPA3 network.",
                              target=tgt))
        elif sec == "WEP":
            ff.append(finding("connection", "conn-wep", "critical",
                              "Currently connected to a WEP network",
                              "WEP offers no practical confidentiality.",
                              "Disconnect or use a VPN; upgrade the AP.", target=tgt))
        elif sec.startswith("WPA") and not sec.startswith("WPA2") and not sec.startswith("WPA3"):
            ff.append(finding("connection", "conn-wpa1", "high", "Connected via legacy WPA/TKIP",
                              "WPA1 is deprecated.", "Reconfigure the AP for WPA2/WPA3.",
                              target=tgt))
        elif sec.startswith("WPA3") or sec == "OWE":
            ff.append(finding("connection", "conn-strong", "pass",
                              f"Connection uses {sec}", target=tgt))
        if c.get("wps"):
            ff.append(finding("connection", "conn-wps", "medium",
                              "Your current AP has WPS enabled",
                              "WPS PIN attacks can reveal the network passphrase.",
                              "Disable WPS on the router.", target=tgt))
        sig = c.get("signal_dbm")
        if sig is not None and sig < -75:
            ff.append(finding("connection", "weak-signal", "low",
                              f"Weak signal ({int(sig)} dBm)",
                              "Weak links fall back to low rates and are easier to disrupt.",
                              "Move closer to the AP or add a mesh node / access point.",
                              target=tgt))
        if c.get("band") == "2.4":
            ff.append(finding("connection", "band-24", "info", "Connected on 2.4 GHz",
                              "2.4 GHz is congested and slower.",
                              "Prefer 5/6 GHz if the AP and adapter support it.", target=tgt))
        pmf = c.get("pmf_setting", "")
        if pmf.startswith("1") or "disable" in pmf:
            ff.append(finding("connection", "pmf-disabled", "low", "PMF disabled in profile",
                              "Management-frame protection is turned off for this profile.",
                              "nmcli con mod <name> 802-11-wireless-security.pmf required",
                              target=tgt))
    cm = (c.get("cloned_mac") or "").lower()
    glob = (c.get("nm_global") or {}).get("wifi.cloned-mac-address", "").lower()
    eff = cm or glob
    if c.get("randomized_mac") or eff in ("random", "stable"):
        ff.append(finding("privacy", "mac-random", "pass",
                          f"MAC address randomisation active ({eff or c.get('addr_assign') or 'LAA'})",
                          "Your hardware address is not exposed to the network.", target=n))
    else:
        ff.append(finding("privacy", "mac-permanent", "low",
                          f"{n} uses its permanent MAC address",
                          "A fixed hardware MAC lets venues and observers track this device "
                          "across networks.",
                          "nmcli con mod <name> 802-11-wireless.cloned-mac-address stable "
                          "(or 'random' for untrusted networks).",
                          c.get("mac", ""), n))
    scan_rand = (c.get("nm_global") or {}).get("wifi.scan-rand-mac-address", "")
    if scan_rand.lower() in ("no", "false", "0"):
        ff.append(finding("privacy", "scan-rand-off", "low",
                          "Probe-request MAC randomisation disabled",
                          "NetworkManager is configured to scan with the real MAC.",
                          "Remove 'wifi.scan-rand-mac-address=no' from NetworkManager config.",
                          target="NetworkManager"))
    return ff
