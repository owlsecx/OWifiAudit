from __future__ import annotations

from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .accepted import accepted_text
from .accepted import load_accepted
from .accepted import apply_accepted
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .assess import _channel_findings, _evil_twin_findings, _lure_findings, _net_findings, _ssid_disp, recommend_channels
from .colours import C, color
from .commands import tools_available
from .config_store import CONFIG, _ALLOWED_BACKENDS, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .current import connection_findings, current_connection
from .identity import __author__, __version__, __website__
from .interfaces import discover_interfaces, interface_findings, pick_interface
from .oui import OUI_TABLE, is_locally_administered, is_multicast_mac, normalize_mac, oui_lookup, vendor_is_suspicious
from .output import offer_clipboard, offer_export, offer_save, offline_scan_result
from .profiles import audit_profiles
from .radio import signal_colored, signal_quality
from .render import render_current, render_findings, render_inventory, render_networks, render_profiles, render_severity_summary, render_spectrum, sec_colored, spectrum_text
from .report import build_report
from .scan import scan_networks
from .scan_parsers import NMCLI_SCAN_FIELDS
from .severity import sort_findings
from .ui import ask, confirm, err, hint, info, ok, print_header, section, warn

_LAST: Dict[str, Any] = {"inv": None, "scan": None, "report": None}

def _inventory(refresh: bool = False) -> Dict[str, Any]:
    if refresh or _LAST["inv"] is None:
        info("Enumerating wireless interfaces (iw / nmcli / sysfs)…")
        _LAST["inv"] = discover_interfaces()
    return _LAST["inv"]

def _do_scan(force: bool = True) -> Optional[Dict[str, Any]]:
    inv = _inventory(refresh=force)
    if not inv["interfaces"]:
        warn("No wireless interfaces detected — nothing to scan.")
        hint("OWifiAudit needs a Wi-Fi adapter; use 'Offline Analysis' for captured output.")
        return None
    if _LAST["scan"] is not None and not force:
        return _LAST["scan"]
    iface = pick_interface(inv)
    info(f"Scanning with {iface} (backend: {CONFIG.get('scan_backend')}) — passive/read-only…")
    t0 = time.time()
    sc = scan_networks(iface, inv=inv)
    info(f"Scan finished in {time.time() - t0:.1f}s via {sc.get('backend') or 'none'}")
    for n in sc["notes"]:
        hint(n)
    _LAST["scan"] = sc
    return sc

def _ask_rescan() -> Optional[Dict[str, Any]]:
    if _LAST["scan"] is not None and not confirm("Run a fresh scan?", True):
        return _LAST["scan"]
    return _do_scan(True)

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return rep


def module_interfaces() -> None:
    print_header("Wireless Interface Discovery")
    inv = _inventory(refresh=True)
    render_inventory(inv)
    ff = interface_findings(inv)
    if ff:
        section("Notes")
        render_findings(ff)
    rep = _without_accepted(build_report(inv=inv))
    _LAST["report"] = rep
    print(accepted_text(rep), end="")
    offer_export(rep, "interfaces")

def module_scan() -> None:
    print_header("Scan Nearby Networks")
    sc = _do_scan(True)
    if sc is None:
        return
    print()
    render_networks(sc["networks"])
    if sc["networks"] and confirm("Show details for one network?", False):
        q = ask("SSID or BSSID")
        for n in sc["networks"]:
            if q and (q.lower() == n["ssid"].lower() or normalize_mac(q) == n["bssid"]):
                _network_detail(n)
    rep = _without_accepted(build_report(scan=sc, inv=_LAST["inv"]))
    _LAST["report"] = rep
    print(accepted_text(rep), end="")
    offer_export(rep, "scan")

def _network_detail(n: Dict[str, Any]) -> None:
    section(f"{_ssid_disp(n)}  [{n['bssid']}]")
    for k, v in (("Vendor", n["vendor"]), ("Channel", f"{n['channel']} ({n['freq']} MHz, {n['band']} GHz)"),
                 ("Signal", f"{n['signal_dbm']} dBm · {n['signal_pct']}% · {signal_quality(n['signal_dbm'])}"),
                 ("Security", n["security"]), ("AKM", ", ".join(n["akms"]) or "-"),
                 ("Ciphers", ", ".join(n["ciphers"]) or "-"), ("Group", n["group_cipher"] or "-"),
                 ("PMF", n["pmf"] or "?"),
                 ("WPS", "?" if n["wps"] is None else ("ON " + n["wps_state"] if n["wps"] else "off")),
                 ("Mode", n["mode"]), ("Rate", n["rate"] or "?"), ("Source", n["source"])):
        print(f"  │ {color(k.ljust(10), C.DIM)} {v}")
    ff = _net_findings(n)
    if ff:
        print()
        render_findings(ff)

def module_assess() -> None:
    print_header("Security Assessment")
    sc = _ask_rescan()
    if sc is None:
        return
    rep = _without_accepted(build_report(scan=sc, inv=_LAST["inv"]))
    _LAST["report"] = rep
    section("Summary")
    render_severity_summary(rep["findings"])
    print()
    render_findings(rep["findings"], show_pass=False)
    print(accepted_text(rep), end="")
    offer_export(rep, "assessment")

def module_rogue() -> None:
    print_header("Rogue AP / Evil-Twin / Karma Check")
    sc = _ask_rescan()
    if sc is None:
        return
    nets = sc["networks"]
    ff = _evil_twin_findings(nets) + _lure_findings(nets)
    ff += [f for n in nets for f in _net_findings(n) if f["check"] in ("hidden", "adhoc")]
    section("SSID groups")
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for n in nets:
        if n["ssid"]:
            groups.setdefault(n["ssid"], []).append(n)
    multi = {k: v for k, v in groups.items() if len(v) > 1}
    if not multi:
        info("No SSID is broadcast by more than one BSSID.")
    for ssid, grp in sorted(multi.items()):
        print(f"  │ {color(ssid, C.CYAN)}")
        for g in grp:
            sus = color(" ⚠", C.RED) if vendor_is_suspicious(g["vendor"]) else ""
            print(f"  │    {g['bssid']}  ch{str(g['channel']).ljust(4)} {signal_colored(g['signal_dbm'])}  "
                  f"{sec_colored(g['security']).ljust(10)}  {color(g['vendor'], C.DIM)}{sus}")
    section("Findings")
    render_findings(sort_findings(ff))

def module_spectrum() -> None:
    print_header("Channel Analysis & Spectrum")
    sc = _ask_rescan()
    if sc is None:
        return
    render_spectrum(sc["networks"])
    rec = recommend_channels(sc["networks"])
    section("2.4 GHz interference scores (lower is better)")
    for ch, s in rec["scores_24"].items():
        mark = color("  ← recommended", C.GREEN) if ch == rec["2.4"] else ""
        print(f"  │ ch {str(ch).rjust(2)}: {s:6.2f}{mark}")
    section("5 GHz non-DFS load")
    print("  │ " + "  ".join(f"{c}:{s:.1f}" for c, s in rec["scores_5"].items()))
    render_findings(_channel_findings(sc["networks"]), verbose=False)
    if confirm("Copy spectrum chart to clipboard / save?", False):
        txt = spectrum_text(sc["networks"], use_color=False)
        offer_save(txt, f"owifiaudit-spectrum-{datetime.now():%Y%m%d-%H%M%S}.txt", ask_first=False)
        offer_clipboard(txt)

def module_current() -> None:
    print_header("Current Connection & Privacy")
    inv = _inventory(refresh=True)
    cur = current_connection(inv=inv)
    render_current(cur)
    ff = connection_findings(cur)
    if ff:
        section("Findings")
        render_findings(ff)
    rep = _without_accepted(build_report(inv=inv, current=cur))
    _LAST["report"] = rep
    print(accepted_text(rep), end="")
    offer_export(rep, "current")

def module_profiles() -> None:
    print_header("Saved Profiles Audit")
    info("Reading NetworkManager / iwd / wpa_supplicant profiles (secrets are never shown)…")
    pa = audit_profiles()
    render_profiles(pa)
    section("Findings")
    render_findings(pa["findings"])
    rep = _without_accepted(build_report(profiles=pa))
    _LAST["report"] = rep
    print(accepted_text(rep), end="")
    offer_export(rep, "profiles")

def run_full_audit(iface: Optional[str] = None, do_scan: bool = True,
                   live: bool = False) -> Dict[str, Any]:
    if live:
        info("Interfaces…")
    inv = discover_interfaces()
    sc = None
    if do_scan:
        if live:
            info("Scanning…")
        sc = scan_networks(iface, inv=inv)
    if live:
        info("Current connection…")
    cur = current_connection(iface, inv=inv)
    if live:
        info("Saved profiles…")
    pa = audit_profiles()
    return build_report(scan=sc, inv=inv, current=cur, profiles=pa)

def module_full() -> None:
    print_header("Full Wi-Fi Audit Report")
    rep = run_full_audit(live=True)
    _LAST["report"] = rep
    inv = rep["inventory"]
    render_inventory(inv)
    if rep["scan"] and rep["scan"].get("networks"):
        section("Nearby networks")
        render_networks(rep["scan"]["networks"])
        render_spectrum(rep["scan"]["networks"])
    if rep["current"] and rep["current"].get("interface"):
        render_current(rep["current"])
    render_profiles(rep["profiles"])
    section("Findings")
    render_severity_summary(rep["findings"])
    print()
    render_findings(rep["findings"], show_pass=False)
    print(accepted_text(rep), end="")
    offer_export(rep, "full")

def module_oui() -> None:
    print_header("OUI Vendor Lookup")
    info(f"Embedded table: {len(OUI_TABLE)} prefixes")
    while True:
        q = ask("MAC / BSSID / OUI (blank = back)")
        if not q:
            return
        mac = normalize_mac(q) or normalize_mac(q + ":00:00:00")
        if not mac:
            err("Not a valid MAC address or OUI."); continue
        v = oui_lookup(mac)
        laa = is_locally_administered(mac)
        print(f"  │ {color(mac[:8], C.CYAN)} → {color(v, C.WHITE + C.BOLD)}"
              + (color("  (locally administered)", C.YELLOW) if laa else "")
              + (color("  (multicast)", C.YELLOW) if is_multicast_mac(mac) else "")
              + (color("  ⚠ dev-board/pentest hardware", C.RED) if vendor_is_suspicious(v) else ""))

def module_offline() -> None:
    print_header("Offline Analysis (captured scan output)")
    hint("Accepts output of: nmcli -t -e yes -f " + ",".join(NMCLI_SCAN_FIELDS) + " dev wifi list")
    hint("                   iw dev <if> scan   |   iwlist <if> scan")
    path = ask("File path (blank = paste, end with a line containing only '.')")
    if path:
        try:
            text = Path(path).expanduser().read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            err(f"Cannot read file: {e}"); return
    else:
        lines: List[str] = []
        while True:
            try:
                ln = input()
            except EOFError:
                break
            if ln.strip() == ".":
                break
            lines.append(ln)
        text = "\n".join(lines)
    sc = offline_scan_result(text)
    ok(sc["notes"][0])
    if not sc["networks"]:
        return
    render_networks(sc["networks"])
    rep = _without_accepted(build_report(scan=sc))
    section("Findings")
    render_severity_summary(rep["findings"])
    print()
    render_findings(rep["findings"], show_pass=False)
    render_spectrum(sc["networks"])
    _LAST["report"] = rep
    print(accepted_text(rep), end="")
    offer_export(rep, "offline")

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OWifiAudit; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "owifiaudit-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<14} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "use_sudo" and CONFIG[k]:
                warn("sudo -n is used non-interactively; configure sudoers for iw/iwlist if needed.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 2 <= nv <= 120:
                        raise ValueError("timeout must be 2–120s")
                elif isinstance(cur, int):
                    nv = int(v)
                    if not -100 <= nv <= 0:
                        raise ValueError("signal floor must be -100…0 dBm")
                elif k == "scan_backend":
                    nv = v.lower()
                    if nv not in _ALLOWED_BACKENDS:
                        raise ValueError("one of " + ", ".join(_ALLOWED_BACKENDS))
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OWifiAudit")
    print()
    info(f"Version : {__version__}  — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("What it does")
    for line in ("Enumerates wireless interfaces and their capabilities",
                 "Scans nearby networks using nmcli / iw / iwlist (read-only)",
                 "Flags OPEN/WEP/WPA-TKIP, WPS, hidden SSIDs, evil-twin and karma hints",
                 "Recommends the least congested channels (2.4 / 5 GHz)",
                 "Audits the current link, MAC privacy and saved profiles"):
        print(f"  │ • {line}")
    section("Tooling detected")
    for t, v in tools_available().items():
        print(f"  │ {t:<10} {color('yes', C.GREEN) if v else color('no', C.DIM)}")
    print()
    warn("ETHICS: OWifiAudit performs passive, read-only enumeration only.")
    hint("No deauthentication, cracking, injection or monitor-mode attacks are implemented.")
    hint("Audit only networks you own or are explicitly authorised to assess.")
