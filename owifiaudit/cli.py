from __future__ import annotations

from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import accepted_text
from .accepted import apply_accepted
from .accepted import load_accepted
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .colours import C, color
from .config_store import CONFIG, _ALLOWED_BACKENDS
from .current import current_connection
from .identity import __version__, __website__
from .interfaces import discover_interfaces
from .oui import is_locally_administered, normalize_mac, oui_lookup, vendor_is_suspicious
from .output import offline_scan_result
from .profiles import audit_profiles
from .render import render_current, render_findings, render_inventory, render_networks, render_profiles, render_severity_summary, render_spectrum
from .report import _FORMATTERS, build_report, format_report
from .scan import scan_networks
from .severity import sev_at_least
from .ui import info, section

_EPILOG = """examples:
  OWifiAudit --interfaces                    list wireless adapters
  OWifiAudit --scan                          scan + security assessment
  OWifiAudit --scan --iface wlan0 --spectrum channel chart too
  OWifiAudit --current                       current link & MAC privacy
  OWifiAudit --profiles                      audit saved Wi-Fi profiles
  OWifiAudit --all -o report.md              full audit to Markdown
  OWifiAudit --scan --json --fail-on high    CI gate (exit 2 on high+)
  OWifiAudit --parse capture.txt             offline nmcli/iw/iwlist output
  OWifiAudit --oui 00:13:37:aa:bb:cc         vendor lookup

ethics: read-only auditor — use only on networks you own or are authorised to assess.
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _fmt_from_output(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    ext = Path(path).suffix.lower().lstrip(".")
    return {"markdown": "md"}.get(ext, ext) if ext in ("txt", "md", "markdown", "json", "csv", "html") else None

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OWifiAudit", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OWifiAudit — Wi-Fi environment & security auditor (read-only)")
    parser.add_argument("--interfaces", action="store_true", help="list wireless interfaces")
    parser.add_argument("--scan", action="store_true", help="scan nearby networks and assess them")
    parser.add_argument("--iface", metavar="IF", help="wireless interface to use")
    parser.add_argument("--current", action="store_true", help="current connection & privacy posture")
    parser.add_argument("--profiles", action="store_true", help="audit saved Wi-Fi profiles")
    parser.add_argument("--all", action="store_true", help="full audit (all of the above)")
    parser.add_argument("--spectrum", action="store_true", help="show ASCII channel occupancy")
    parser.add_argument("--backend", choices=list(_ALLOWED_BACKENDS), help="scan backend")
    parser.add_argument("--no-rescan", action="store_true", help="use nmcli's cached scan list")
    parser.add_argument("--sudo", action="store_true", help="use 'sudo -n' for iw/iwlist scans")
    parser.add_argument("--parse", metavar="FILE", help="analyse captured nmcli/iw/iwlist output ('-' = stdin)")
    parser.add_argument("--oui", metavar="MAC", help="look up the vendor of a MAC/BSSID")
    parser.add_argument("--json", action="store_true", help="output JSON")
    parser.add_argument("--format", choices=list(_FORMATTERS), help="report format (txt|md|json|csv)")
    parser.add_argument("-o", "--output", help="write report to file (format from extension)")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info"],
                        help="exit 2 if any finding is at least this severe")
    parser.add_argument("--timeout", type=float, help="per-command timeout in seconds")
    parser.add_argument("-q", "--quiet", action="store_true", help="hide passed checks / details")
    parser.add_argument("--version", action="version",
                        version=f"OWifiAudit {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.timeout is not None:
        if not 1 <= args.timeout <= 300:
            parser.error("--timeout must be between 1 and 300")
        CONFIG["timeout"] = args.timeout
    if args.backend:
        CONFIG["scan_backend"] = args.backend
    if args.no_rescan:
        CONFIG["rescan"] = False
    if args.sudo:
        CONFIG["use_sudo"] = True
    fmt = "json" if args.json else (args.format or _fmt_from_output(args.output) or "txt")

    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    if args.oui:
        mac = normalize_mac(args.oui) or normalize_mac(args.oui + ":00:00:00")
        if not mac:
            print(f"[ERROR] invalid MAC: {args.oui}", file=sys.stderr); return 1
        v = oui_lookup(mac)
        if fmt == "json":
            return _emit(json.dumps({"mac": mac, "oui": mac[:8], "vendor": v,
                                     "locally_administered": is_locally_administered(mac),
                                     "suspicious": vendor_is_suspicious(v)}, indent=2), args.output)
        return _emit(f"{mac[:8]}  {v}" + ("  [locally administered]" if is_locally_administered(mac)
                                          else ""), args.output)

    want_any = args.interfaces or args.scan or args.current or args.profiles or args.all \
        or args.parse or args.spectrum
    if not want_any:
        parser.print_help()
        return 0

    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    inv = sc = cur = pa = None
    if args.parse:
        try:
            text = sys.stdin.read() if args.parse == "-" else Path(args.parse).expanduser().read_text(
                encoding="utf-8", errors="replace")
        except OSError as e:
            print(f"[ERROR] cannot read {args.parse}: {e}", file=sys.stderr); return 1
        sc = offline_scan_result(text, label=Path(args.parse).name if args.parse != "-" else "stdin")
        if not sc["networks"]:
            print(f"[ERROR] not graded: {args.parse} (no Wi-Fi network in it)", file=sys.stderr)
            return 1
    else:
        inv = discover_interfaces()
        if args.iface and inv["interfaces"] and args.iface not in [i["name"] for i in inv["interfaces"]]:
            print(f"[ERROR] '{args.iface}' is not a wireless interface on this host", file=sys.stderr)
            return 1
        if args.scan or args.all or args.spectrum:
            sc = scan_networks(args.iface, inv=inv)
        if args.current or args.all:
            cur = current_connection(args.iface, inv=inv)
        if args.profiles or args.all:
            pa = audit_profiles()
    rep = build_report(scan=sc, inv=inv, current=cur, profiles=pa)
    if accepted:
        rep = apply_accepted(rep, accepted)
    if args.baseline:
        try:
            diff = compare_reports(read_report(args.baseline), rep)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(format_report(rep, fmt), args.output)
    else:
        print(color(f"OWifiAudit {__version__} — {rep['generated']}", C.CYAN + C.BOLD))
        if inv is not None and (args.interfaces or args.all or not inv["interfaces"]):
            render_inventory(inv)
        if sc is not None:
            if sc.get("networks"):
                section(f"Nearby networks ({sc.get('backend')}, {sc.get('interface')})")
                render_networks(sc["networks"])
                if args.spectrum or args.all:
                    render_spectrum(sc["networks"])
            elif inv is not None and inv["interfaces"]:
                section("Scan")
            for n in sc.get("notes", []):
                info(n)
        if cur is not None and cur.get("interface"):
            render_current(cur)
        if pa is not None:
            render_profiles(pa)
        section("Findings")
        render_severity_summary(rep["findings"])
        print()
        render_findings(rep["findings"], show_pass=not args.quiet, verbose=not args.quiet)
        print(accepted_text(rep), end="")
        print()
        print(color("  Read-only audit — use only on networks you own or are authorised to assess.",
                    C.DIM))
    if args.fail_on:
        bad = [f for f in rep["findings"] if sev_at_least(f["severity"], args.fail_on)]
        if bad:
            print(f"[FAIL] {len(bad)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            rc = 2
    return rc
