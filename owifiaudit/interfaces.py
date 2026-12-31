from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from .commands import read_sysfs, run_cmd, tools_available
from .config_store import CONFIG
from .oui import is_locally_administered, normalize_mac
from .radio import freq_band, freq_to_channel
from .severity import finding

def _new_iface(name: str) -> Dict[str, Any]:
    return {"name": name, "phy": "", "mac": "", "driver": "", "type": "",
            "state": "", "connection": "", "ssid": "", "channel": 0, "freq": 0,
            "txpower": "", "bands": [], "modes": [], "sources": [],
            "rfkill": "", "randomized_mac": None, "addr_assign": ""}

def parse_iw_dev(text: str) -> List[Dict[str, Any]]:
    """Parse `iw dev` output into interface dicts."""
    out: List[Dict[str, Any]] = []
    phy = ""
    cur: Optional[Dict[str, Any]] = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^phy#(\d+)", line)
        if m:
            phy = f"phy{m.group(1)}"
            continue
        m = re.match(r"^Interface\s+(\S+)", line)
        if m:
            cur = _new_iface(m.group(1))
            cur["phy"] = phy
            cur["sources"].append("iw")
            out.append(cur)
            continue
        if cur is None:
            continue
        if line.startswith("addr "):
            cur["mac"] = normalize_mac(line.split()[1])
        elif line.startswith("type "):
            cur["type"] = line.split(None, 1)[1]
        elif line.startswith("ssid "):
            cur["ssid"] = line.split(None, 1)[1]
        elif line.startswith("channel "):
            m = re.match(r"channel\s+(\d+)\s+\((\d+)\s*MHz\)", line)
            if m:
                cur["channel"], cur["freq"] = int(m.group(1)), int(m.group(2))
        elif line.startswith("txpower "):
            cur["txpower"] = line.split(None, 1)[1]
    return out

def parse_nmcli_terse(line: str) -> List[str]:
    """Split one `nmcli -t` line on unescaped ':' and unescape '\\:' / '\\\\'."""
    fields: List[str] = []
    buf: List[str] = []
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            buf.append(line[i + 1])
            i += 2
            continue
        if ch == ":":
            fields.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    fields.append("".join(buf))
    return fields

def parse_nmcli_devices(text: str) -> List[Dict[str, str]]:
    """Parse `nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device`."""
    rows: List[Dict[str, str]] = []
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        f = parse_nmcli_terse(line)
        while len(f) < 4:
            f.append("")
        rows.append({"device": f[0], "type": f[1], "state": f[2], "connection": f[3]})
    return rows

def parse_iw_phy_bands(text: str) -> Dict[str, Dict[str, Any]]:
    """Parse `iw phy` / `iw list` → {phyN: {bands:[..], modes:[..], channels:{band:[ch]}}}."""
    phys: Dict[str, Dict[str, Any]] = {}
    cur: Optional[Dict[str, Any]] = None
    band_freqs: List[int] = []
    in_modes = False
    in_freqs = False

    def _flush() -> None:
        if cur is None or not band_freqs:
            return
        b = freq_band(band_freqs[0])
        if b != "?" and b not in cur["bands"]:
            cur["bands"].append(b)
        cur["channels"].setdefault(b, [])
        for fq in band_freqs:
            ch = freq_to_channel(fq)
            if ch and ch not in cur["channels"][b]:
                cur["channels"][b].append(ch)

    for raw in (text or "").splitlines():
        line = raw.strip()
        m = re.match(r"^Wiphy\s+(\S+)", line)
        if m:
            _flush(); band_freqs = []
            cur = {"bands": [], "modes": [], "channels": {}, "wpa3": False, "he": False}
            phys[m.group(1)] = cur
            in_modes = in_freqs = False
            continue
        if cur is None:
            continue
        if re.match(r"^Band\s+\d+:", line):
            _flush(); band_freqs = []
            in_freqs = False
            continue
        if line.startswith("Supported interface modes"):
            in_modes, in_freqs = True, False
            continue
        if line.startswith("Frequencies:"):
            in_freqs, in_modes = True, False
            continue
        if line.startswith("* ") and in_modes:
            cur["modes"].append(line[2:].strip())
            continue
        if line.startswith("* ") and in_freqs:
            m = re.match(r"\*\s+(\d+(?:\.\d+)?)\s*MHz", line)
            if m and "disabled" not in line:
                band_freqs.append(int(float(m.group(1))))
            continue
        if not line.startswith("*"):
            in_modes = False
            if not line.startswith("Frequencies"):
                in_freqs = False
        if "SAE" in line or "00-0f-ac:8" in line:
            cur["wpa3"] = True
        if "HE Iftypes" in line or "HE PHY" in line:
            cur["he"] = True
    _flush()
    for p in phys.values():
        p["bands"].sort(key=lambda b: float(b) if b != "?" else 99)
    return phys

def parse_rfkill(text: str) -> Dict[str, str]:
    """Parse `rfkill list` → {'phy0': 'soft-blocked' | 'hard-blocked' | 'unblocked'}."""
    out: Dict[str, str] = {}
    name = ""
    soft = hard = False
    is_wlan = False
    lines = (text or "").splitlines() + ["0: end: end"]
    for raw in lines:
        m = re.match(r"^\d+:\s*(\S+):\s*(.+)$", raw.strip())
        if m:
            if name and is_wlan:
                out[name] = "hard-blocked" if hard else ("soft-blocked" if soft else "unblocked")
            name, is_wlan = m.group(1), "wireless" in m.group(2).lower() or "wlan" in m.group(2).lower()
            soft = hard = False
            continue
        s = raw.strip().lower()
        if s.startswith("soft blocked:"):
            soft = s.endswith("yes")
        elif s.startswith("hard blocked:"):
            hard = s.endswith("yes")
    return out

def sysfs_wireless_ifaces() -> List[str]:
    base = Path("/sys/class/net")
    names: List[str] = []
    try:
        for p in sorted(base.iterdir()):
            if (p / "wireless").exists() or (p / "phy80211").exists():
                names.append(p.name)
    except OSError:
        pass
    return names

def _sysfs_enrich(iface: Dict[str, Any]) -> None:
    n = iface["name"]
    base = f"/sys/class/net/{n}"
    if not iface["mac"]:
        iface["mac"] = normalize_mac(read_sysfs(f"{base}/address"))
    if not iface["state"]:
        iface["state"] = read_sysfs(f"{base}/operstate")
    try:
        drv = os.path.realpath(f"{base}/device/driver")
        if drv and os.path.basename(drv) not in ("driver", ""):
            iface["driver"] = os.path.basename(drv)
    except OSError:
        pass
    if not iface["phy"]:
        phy_name = read_sysfs(f"{base}/phy80211/name")
        if phy_name:
            iface["phy"] = phy_name
    aat = read_sysfs(f"{base}/addr_assign_type")
    iface["addr_assign"] = {"0": "permanent", "1": "random", "2": "stolen",
                            "3": "set"}.get(aat, aat)
    if iface["mac"]:
        iface["randomized_mac"] = is_locally_administered(iface["mac"]) or aat in ("1", "3")

def discover_interfaces() -> Dict[str, Any]:
    """Merge iw dev + nmcli device + sysfs into a single interface inventory."""
    result: Dict[str, Any] = {"interfaces": [], "tools": tools_available(),
                              "errors": [], "phys": {}}
    by_name: Dict[str, Dict[str, Any]] = {}

    r = run_cmd(["iw", "dev"], timeout=8)
    if r.ok:
        for itf in parse_iw_dev(r.out):
            by_name[itf["name"]] = itf
    elif not r.missing:
        result["errors"].append(r.summary())

    r = run_cmd(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device"], timeout=8)
    if r.ok:
        for row in parse_nmcli_devices(r.out):
            if row["type"] != "wifi":
                continue
            itf = by_name.setdefault(row["device"], _new_iface(row["device"]))
            itf["sources"].append("nmcli")
            itf["state"] = row["state"] or itf["state"]
            itf["connection"] = row["connection"] if row["connection"] not in ("--",) else ""
    elif not r.missing:
        result["errors"].append(r.summary())

    for name in sysfs_wireless_ifaces():
        itf = by_name.setdefault(name, _new_iface(name))
        if "sysfs" not in itf["sources"]:
            itf["sources"].append("sysfs")

    r = run_cmd(["iw", "phy"], timeout=8)
    phys = parse_iw_phy_bands(r.out) if r.ok else {}
    result["phys"] = phys
    rk = run_cmd(["rfkill", "list"], timeout=5)
    rf = parse_rfkill(rk.out) if rk.ok else {}

    for itf in by_name.values():
        _sysfs_enrich(itf)
        p = phys.get(itf["phy"]) or {}
        itf["bands"] = list(p.get("bands", []))
        itf["modes"] = list(p.get("modes", []))
        itf["wpa3_capable"] = bool(p.get("wpa3"))
        itf["wifi6"] = bool(p.get("he"))
        itf["rfkill"] = rf.get(itf["phy"], "")
        if not itf["type"]:
            itf["type"] = "managed"
    result["interfaces"] = sorted(by_name.values(), key=lambda i: i["name"])
    return result

def pick_interface(inv: Dict[str, Any], wanted: str = "") -> Optional[str]:
    names = [i["name"] for i in inv.get("interfaces", [])]
    wanted = wanted or CONFIG.get("interface", "")
    if wanted:
        return wanted if wanted in names else None
    for i in inv.get("interfaces", []):
        if i.get("type") == "managed" and i.get("state") in ("connected", "up"):
            return i["name"]
    return names[0] if names else None

def interface_findings(inv: Dict[str, Any]) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    tools = inv.get("tools", {})
    if not any(tools.get(t) for t in ("nmcli", "iw", "iwlist")):
        ff.append(finding("tooling", "no-tools", "info",
                          "No wireless tooling found (nmcli / iw / iwlist)",
                          "OWifiAudit relies on the system's wireless utilities.",
                          "Install NetworkManager (nmcli) and/or the 'iw' and "
                          "'wireless-tools' packages."))
    if not inv.get("interfaces"):
        ff.append(finding("interface", "no-iface", "info", "No wireless interfaces detected",
                          "No 802.11 device was found via iw, nmcli or sysfs.",
                          "Attach a Wi-Fi adapter or run on a host with wireless hardware."))
        return ff
    for itf in inv["interfaces"]:
        n = itf["name"]
        if itf.get("rfkill") in ("soft-blocked", "hard-blocked"):
            ff.append(finding("interface", "rfkill", "low", f"{n} is {itf['rfkill']}",
                              "The radio is disabled by rfkill; scans will return nothing.",
                              "rfkill unblock wifi (soft block) or toggle the hardware switch.",
                              target=n))
        if itf.get("type") == "monitor":
            ff.append(finding("interface", "monitor-mode", "medium",
                              f"{n} is in monitor mode",
                              "Monitor-mode interfaces are not needed for normal use.",
                              "Return to managed mode: iw dev <if> set type managed.", target=n))
        if itf.get("type") == "AP":
            ff.append(finding("interface", "ap-mode", "info",
                              f"{n} is operating as an access point",
                              "This host is broadcasting a network — audit it like any other AP.",
                              target=n))
        if itf.get("bands") and "5" not in itf["bands"] and "6" not in itf["bands"]:
            ff.append(finding("interface", "band-24-only", "low", f"{n} supports 2.4 GHz only",
                              "Single-band adapters are limited to the congested 2.4 GHz band.",
                              "Consider a dual-band (5 GHz) or Wi-Fi 6E adapter.", target=n))
        if itf.get("modes") and not itf.get("wpa3_capable"):
            ff.append(finding("interface", "no-sae", "info",
                              f"{n}: SAE/WPA3 capability not advertised",
                              "iw did not report SAE support; WPA3-only networks may fail.",
                              "Update driver/firmware and wpa_supplicant.", target=n))
    return ff
