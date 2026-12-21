from __future__ import annotations

from typing import Any, Dict, List

from .assess import channel_usage, interference_24, recommend_channels
from .colours import C, color, no_color
from .radio import is_dfs_channel, signal_colored, signal_quality
from .severity import SEVERITIES, _SEV_COLOR, count_by_severity, grade_color, posture_score, score_grade, sev_label, sort_findings
from .ui import hint, info, ok, section, table, terminal_width, warn, wrap_print

_SEC_COLOR = {
    "OPEN": C.RED + C.BOLD, "WEP": C.RED + C.BOLD, "WPA": C.RED, "WPA-Enterprise": C.RED,
    "WPA/WPA2": C.ORANGE, "WPA/WPA2-Enterprise": C.ORANGE, "WPA2": C.YELLOW,
    "WPA2-Enterprise": C.GREEN, "WPA2/WPA3": C.GREEN, "WPA3": C.GREEN,
    "WPA3-Enterprise-192": C.GREEN, "OWE": C.CYAN,
}

def sec_colored(sec: str) -> str:
    return color(sec or "?", _SEC_COLOR.get(sec, C.WHITE))

def render_inventory(inv: Dict[str, Any]) -> None:
    section("Tooling")
    tl = inv.get("tools", {})
    print("  │ " + "   ".join(
        f"{t} {color('✔', C.GREEN) if v else color('✘', C.RED)}" for t, v in tl.items()))
    section("Wireless Interfaces")
    if not inv.get("interfaces"):
        print("  │")
        warn("No wireless interfaces detected on this host.")
        hint("Checked: iw dev, nmcli device, /sys/class/net/*/wireless")
        for e in inv.get("errors", []):
            info(e)
        return
    rows = []
    for i in inv["interfaces"]:
        bands = "/".join(i["bands"]) + " GHz" if i["bands"] else "?"
        mac = i["mac"] or "?"
        if i.get("randomized_mac"):
            mac += color(" (rand)", C.GREEN)
        st = i["state"] or "?"
        stc = color(st, C.GREEN if st in ("connected", "up") else C.YELLOW)
        rows.append([color(i["name"], C.CYAN), i["phy"] or "-", i["driver"] or "?", mac,
                     stc, i["type"] or "?", bands, i.get("connection") or i.get("ssid") or "-"])
    table(["IFACE", "PHY", "DRIVER", "MAC", "STATE", "MODE", "BANDS", "CONNECTION"], rows)
    for i in inv["interfaces"]:
        extra = []
        if i.get("channel"):
            extra.append(f"channel {i['channel']} ({i['freq']} MHz)")
        if i.get("txpower"):
            extra.append(f"txpower {i['txpower']}")
        if i.get("rfkill"):
            extra.append(f"rfkill {i['rfkill']}")
        if i.get("wifi6"):
            extra.append("Wi-Fi 6 (HE)")
        if i.get("wpa3_capable"):
            extra.append("SAE/WPA3")
        if i.get("modes"):
            extra.append("modes: " + ", ".join(i["modes"][:6]))
        if extra:
            print(f"  │ {color(i['name'], C.CYAN)}: " + color(" · ".join(extra), C.DIM))
        print(f"  │ {color(i['name'], C.CYAN)} sources: " + color(", ".join(i["sources"]), C.DIM))

def render_networks(nets: List[Dict[str, Any]]) -> None:
    if not nets:
        warn("No networks in scan results.")
        return
    rows = []
    for n in nets:
        ssid = n["ssid"] if n["ssid"] else color("<hidden>", C.DIM)
        if n["in_use"]:
            ssid = color("* ", C.GREEN + C.BOLD) + ssid
        wps = color("ON", C.RED) if n["wps"] else (color("off", C.DIM) if n["wps"] is False
                                                   else color("?", C.DIM))
        rows.append([ssid, n["bssid"], str(n["channel"] or "?"), n["band"],
                     signal_colored(n["signal_dbm"]), sec_colored(n["security"]),
                     wps, (n["vendor"] or "?")[:20]])
    table(["SSID", "BSSID", "CH", "GHz", "dBm", "SECURITY", "WPS", "VENDOR"], rows, max_col=32)
    tot = len(nets)
    by: Dict[str, int] = {}
    for n in nets:
        by[n["security"]] = by.get(n["security"], 0) + 1
    print()
    info(f"{tot} BSSID(s) · " + ", ".join(f"{k}: {v}" for k, v in sorted(by.items())))

def render_findings(ff: List[Dict[str, str]], show_pass: bool = True,
                    verbose: bool = True) -> None:
    if not ff:
        ok("No findings.")
        return
    cur_cat = ""
    for f in sort_findings(ff):
        if f["severity"] == "pass" and not show_pass:
            continue
        if f["category"] != cur_cat and not verbose:
            pass
        print(f"  {sev_label(f['severity'])} {color(f['title'], C.WHITE)}")
        if verbose:
            if f.get("detail"):
                wrap_print(f["detail"], 8)
            if f.get("evidence"):
                wrap_print("evidence: " + f["evidence"], 8, C.DIM)
            if f.get("fix"):
                wrap_print("fix → " + f["fix"], 8, C.CYAN)

def render_severity_summary(ff: List[Dict[str, str]]) -> None:
    cnt = count_by_severity(ff)
    parts = []
    for s in SEVERITIES:
        if cnt.get(s):
            parts.append(color(f"{s}: {cnt[s]}", _SEV_COLOR[s]))
    print("  " + ("  ".join(parts) if parts else color("no findings", C.DIM)))
    sc = posture_score(ff)
    g = score_grade(sc)
    bar_w = 30
    filled = int(bar_w * sc / 100)
    print(f"  Score {color(str(sc).rjust(3), grade_color(g))}/100  "
          f"{color('█' * filled, grade_color(g))}{color('░' * (bar_w - filled), C.DIM)}  "
          f"Grade {color(g, grade_color(g) + C.BOLD)}")

def render_current(c: Dict[str, Any]) -> None:
    section("Current Connection")
    if not c.get("interface"):
        for n in c.get("notes", []):
            warn(n)
        return
    def row(k: str, v: Any) -> None:
        print(f"  │ {color(k.ljust(16), C.DIM)} {v}")
    row("Interface", color(c["interface"], C.CYAN))
    row("Connected", color("yes", C.GREEN) if c.get("connected") else color("no", C.YELLOW))
    if c.get("connected"):
        row("SSID", c.get("ssid") or "?")
        row("BSSID", f"{c.get('bssid') or '?'}  {color(c.get('vendor', ''), C.DIM)}")
        row("Security", sec_colored(c.get("security", "?")))
        if c.get("key_mgmt"):
            row("Key mgmt", c["key_mgmt"])
        sig = c.get("signal_dbm")
        row("Signal", f"{signal_colored(sig)}  {signal_quality(sig)}")
        if c.get("freq"):
            row("Frequency", f"{c['freq']} MHz · ch {c.get('channel', '?')} · {c.get('band', '?')} GHz")
        if c.get("tx_rate"):
            row("TX rate", c["tx_rate"])
        if c.get("rx_rate"):
            row("RX rate", c["rx_rate"])
        if c.get("ip4"):
            row("IPv4", c["ip4"])
        row("Gateway", c.get("gateway") or "?")
        if c.get("dns"):
            row("DNS", c["dns"])
        if c.get("profile"):
            row("Profile", c["profile"])
        if c.get("wps") is not None:
            row("AP WPS", color("ON", C.RED) if c["wps"] else "off")
    section("Privacy Posture")
    row("MAC", c.get("mac") or "?")
    row("Addr assign", c.get("addr_assign") or "?")
    rnd = c.get("randomized_mac")
    row("Randomised", color("yes", C.GREEN) if rnd else color("no", C.YELLOW) if rnd is False else "?")
    if c.get("cloned_mac"):
        row("Profile MAC", c["cloned_mac"])
    for k, v in (c.get("nm_global") or {}).items():
        row(k[:16], v)
    for n in c.get("notes", []):
        info(n)

def render_profiles(pa: Dict[str, Any]) -> None:
    section("Saved Wi-Fi Profiles")
    profs = pa.get("profiles", [])
    if not profs:
        warn("No saved profiles found (or stores not readable).")
    else:
        rows = []
        for p in profs:
            rows.append([p["name"][:28], p["source"][:18], sec_colored(p["security"])
                         if p["security"] in _SEC_COLOR else p["security"],
                         color("yes", C.YELLOW) if p["autoconnect"] else "no",
                         "yes" if p.get("hidden") else "-", p.get("psk_storage", ""),
                         p.get("eap") or "-", p.get("cloned_mac") or "default"])
        table(["PROFILE", "SOURCE", "SECURITY", "AUTO", "HIDDEN", "SECRET", "EAP", "MAC"], rows)
        info("Secrets are never displayed — only where/whether they are stored.")
    for n in pa.get("notes", []):
        info(n)

# ═══════════════════════════════════════════════════════════════
# MODULE — SPECTRUM VIEW
# ═══════════════════════════════════════════════════════════════

def spectrum_text(nets: List[Dict[str, Any]], use_color: bool = True, width: int = 40) -> str:
    """ASCII per-channel occupancy chart for 2.4 / 5 / 6 GHz."""
    clr = (lambda t, *c: color(t, *c)) if use_color else (lambda t, *c: str(t))
    use = channel_usage(nets)
    lines: List[str] = []
    for band, chans in (("2.4", list(range(1, 15))), ("5", None), ("6", None)):
        data = use.get(band, {})
        if band != "2.4" and not data:
            continue
        if chans is None:
            chans = sorted(data)
        # interference spill for 2.4: show overlap load too
        maxw = max([interference_24(data, c) if band == "2.4" else data.get(c, {}).get("weight", 0)
                    for c in chans] + [0.01])
        lines.append(clr(f"  {band} GHz band", C.BOLD + C.YELLOW))
        for ch in chans:
            slot = data.get(ch, {"count": 0, "best": -200, "weight": 0.0, "ssids": []})
            if band == "2.4" and ch == 14 and not slot["count"]:
                continue
            load = interference_24(data, ch) if band == "2.4" else slot["weight"]
            n = int(round(width * load / maxw)) if maxw else 0
            own = int(round(width * slot["weight"] / maxw)) if maxw else 0
            own = min(own, n)
            bar = "█" * own + "▒" * (n - own)
            bc = C.GREEN if load < maxw * 0.34 else (C.YELLOW if load < maxw * 0.67 else C.RED)
            tag = ""
            if band == "5" and is_dfs_channel(ch):
                tag = " DFS"
            best = f"{int(slot['best'])}dBm" if slot["count"] else ""
            names = ", ".join(slot["ssids"][:3]) + ("…" if len(slot["ssids"]) > 3 else "")
            lines.append(f"  {str(ch).rjust(3)}{tag:<4} │{clr(bar.ljust(width), bc)}│ "
                         f"{str(slot['count']).rjust(2)} {best:>7} {clr(names, C.DIM)}")
        lines.append("")
    if not any(use.values()):
        lines.append("  (no channel data — run a scan first)")
    else:
        lines.append(clr("  █ = BSSIDs on channel (weighted by signal)   ▒ = adjacent-channel overlap",
                         C.DIM))
        rec = recommend_channels(nets)
        lines.append(f"  Recommended: 2.4 GHz → ch {rec['2.4']}   5 GHz → ch {rec['5']}"
                     + (f" (DFS alt: {rec['5_dfs_alternative']})"
                        if rec.get("5_dfs_alternative") else ""))
    return "\n".join(lines)

def render_spectrum(nets: List[Dict[str, Any]]) -> None:
    section("Spectrum — channel occupancy")
    w = max(20, min(40, terminal_width() - 50))
    print(spectrum_text(nets, use_color=not no_color(), width=w))
