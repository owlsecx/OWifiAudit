from __future__ import annotations

from typing import Any, Dict, List, Optional

from .commands import run_cmd, which
from .config_store import CONFIG
from .interfaces import discover_interfaces, pick_interface
from .scan_parsers import NMCLI_SCAN_FIELDS, parse_iw_scan, parse_iwlist_scan, parse_nmcli_scan
from .ui import stamp

def _merge_wps(primary: List[Dict[str, Any]], extra: List[Dict[str, Any]]) -> int:
    """Copy WPS / PMF data from an iw scan dump into nmcli results (by BSSID)."""
    idx = {n["bssid"]: n for n in extra if n.get("bssid")}
    merged = 0
    for n in primary:
        e = idx.get(n["bssid"])
        if not e:
            continue
        if e.get("wps") is not None:
            n["wps"] = e["wps"]
            n["wps_state"] = e.get("wps_state", "")
            n["wps_locked"] = e.get("wps_locked")
            n["wps_methods"] = e.get("wps_methods", "")
        if e.get("pmf") and not n.get("pmf"):
            n["pmf"] = e["pmf"]
        if e.get("group_cipher") and not n.get("group_cipher"):
            n["group_cipher"] = e["group_cipher"]
        merged += 1
    return merged

def _scan_nmcli(iface: Optional[str], notes: List[str]) -> Optional[List[Dict[str, Any]]]:
    if not which("nmcli"):
        notes.append("nmcli not installed")
        return None
    base = ["nmcli", "-t", "-e", "yes"]
    tail = ["dev", "wifi", "list"]
    if iface:
        tail += ["ifname", iface]
    if CONFIG.get("rescan", True):
        tail += ["--rescan", "yes"]
    r = run_cmd(base + ["-f", ",".join(NMCLI_SCAN_FIELDS)] + tail)
    fields = NMCLI_SCAN_FIELDS
    if not r.ok and ("invalid field" in (r.err + r.out).lower() or "IN-USE" in r.err):
        fields = ["ACTIVE"] + NMCLI_SCAN_FIELDS[1:]
        r = run_cmd(base + ["-f", ",".join(fields)] + tail)
    if not r.ok and "--rescan" in tail:
        # rescans may be refused (rate limit / polkit) — fall back to cached list
        tail = [t for t in tail if t not in ("--rescan", "yes")]
        r = run_cmd(base + ["-f", ",".join(fields)] + tail)
    if r.timed_out:
        notes.append(r.summary()); return None
    if not r.ok:
        notes.append(r.summary()); return None
    return parse_nmcli_scan(r.out, fields)

def _scan_iw(iface: Optional[str], notes: List[str], dump_only: bool = False
             ) -> Optional[List[Dict[str, Any]]]:
    if not which("iw"):
        notes.append("iw not installed"); return None
    if not iface:
        notes.append("iw: no interface to scan with"); return None
    sudo = bool(CONFIG.get("use_sudo"))
    if not dump_only:
        r = run_cmd(["iw", "dev", iface, "scan"], sudo=sudo)
        if r.ok and r.out.strip():
            return parse_iw_scan(r.out)
        if r.permission_denied:
            notes.append(f"iw scan needs root/CAP_NET_ADMIN on {iface} — trying cached results")
        elif not r.ok:
            notes.append(r.summary())
    r = run_cmd(["iw", "dev", iface, "scan", "dump"], sudo=sudo)
    if r.ok:
        return parse_iw_scan(r.out)
    notes.append(r.summary())
    return None

def _scan_iwlist(iface: Optional[str], notes: List[str]) -> Optional[List[Dict[str, Any]]]:
    if not which("iwlist"):
        notes.append("iwlist not installed"); return None
    if not iface:
        notes.append("iwlist: no interface to scan with"); return None
    r = run_cmd(["iwlist", iface, "scan"], sudo=bool(CONFIG.get("use_sudo")))
    if not r.ok:
        notes.append(r.summary())
        if "doesn't support scanning" in (r.err + r.out):
            notes.append(f"{iface} does not support scanning")
        return None
    return parse_iwlist_scan(r.out)

def scan_networks(iface: Optional[str] = None, backend: Optional[str] = None,
                  inv: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Run a read-only scan with the requested or best available backend."""
    inv = inv if inv is not None else discover_interfaces()
    notes: List[str] = []
    result: Dict[str, Any] = {"interface": None, "backend": None, "networks": [],
                              "notes": notes, "timestamp": stamp(), "inventory": inv}
    if not inv["interfaces"]:
        notes.append("no wireless interfaces detected")
        return result
    chosen = pick_interface(inv, iface or "")
    if iface and not chosen:
        notes.append(f"interface '{iface}' is not a wireless interface on this host")
        return result
    result["interface"] = chosen
    backend = (backend or CONFIG.get("scan_backend", "auto")).lower()
    order = ["nmcli", "iw", "iwlist"] if backend == "auto" else [backend]
    nets: Optional[List[Dict[str, Any]]] = None
    for b in order:
        if b == "nmcli":
            nets = _scan_nmcli(chosen, notes)
        elif b == "iw":
            nets = _scan_iw(chosen, notes)
        elif b == "iwlist":
            nets = _scan_iwlist(chosen, notes)
        if nets is not None:
            result["backend"] = b
            break
    if nets is None:
        notes.append("all scan backends failed — see notes above")
        return result
    if result["backend"] == "nmcli" and nets:
        extra = _scan_iw(chosen, [], dump_only=True) or []
        if extra:
            k = _merge_wps(nets, extra)
            if k:
                notes.append(f"WPS/PMF details merged from iw scan dump for {k} BSSID(s)")
        else:
            notes.append("WPS state unavailable via nmcli (iw scan dump gave no data)")
    floor = int(CONFIG.get("min_signal", -95))
    kept = [n for n in nets if n["signal_dbm"] is None or n["signal_dbm"] >= floor]
    if not CONFIG.get("show_hidden", True):
        kept = [n for n in kept if not n["hidden"]]
    kept.sort(key=lambda n: (-(n["signal_dbm"] if n["signal_dbm"] is not None else -200),
                             n["ssid"].lower()))
    result["networks"] = kept
    return result
